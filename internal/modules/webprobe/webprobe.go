package webprobe

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/yohannes18/goaudit/internal/findings"
)

type WebprobeModule struct{}

func (m *WebprobeModule) Name() string {
	return "webprobe"
}

func (m *WebprobeModule) Run(ctx context.Context, target string) ([]findings.Finding, error) {
	u, err := url.Parse(target)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("webprobe: target must be a full URL, got %q", target)
	}

	now := time.Now()
	var out []findings.Finding

	// --- Redirect chain + final response ---
	chain, final, err := followRedirects(ctx, target)
	if err != nil {
		out = append(out, findings.Finding{
			ID:        "webprobe-fetch-error",
			Module:    "webprobe",
			Target:    target,
			Severity:  findings.SeverityUnknown,
			Title:     "webprobe HTTP fetch failed",
			Evidence:  err.Error(),
			Timestamp: now,
		})
		return out, nil
	}

	// Redirect chain finding
	if len(chain) > 1 {
		out = append(out, findings.Finding{
			ID:        "webprobe-redirect-chain",
			Module:    "webprobe",
			Target:    target,
			Severity:  findings.SeverityInfo,
			Title:     "HTTP redirect chain observed",
			Evidence:  fmt.Sprintf("%d hops: %s", len(chain)-1, strings.Join(chain, " -> ")),
			Timestamp: now,
		})
	}

	// Final response summary
	out = append(out, findings.Finding{
		ID:        "webprobe-response",
		Module:    "webprobe",
		Target:    target,
		Severity:  findings.SeverityInfo,
		Title:     "HTTP response fingerprint",
		Evidence:  fmt.Sprintf("status=%d title=%q server=%q x-powered-by=%q", final.StatusCode, extractTitle(final), final.Header.Get("Server"), final.Header.Get("X-Powered-By")),
		Timestamp: now,
	})

	// Error/debug pattern matching against the already-fetched body
	// sample — passive, no extra requests, reuses the body captured
	// during followRedirects for title extraction.
	bodySample := final.Header.Get("X-Goaudit-Body-Sample")
	out = append(out, detectErrorPatterns(bodySample, target, now)...)

	// Technology fingerprint from headers/cookies
	techFindings := fingerprintTech(final, target, now)
	out = append(out, techFindings...)

	// WAF detection
	if waf := detectWAF(final); waf != "" {
		out = append(out, findings.Finding{
			ID:        "webprobe-waf-detected",
			Module:    "webprobe",
			Target:    target,
			Severity:  findings.SeverityInfo,
			Title:     "WAF detected",
			Evidence:  waf,
			Timestamp: now,
		})
	}

	// TLS probe (only if HTTPS)
	if u.Scheme == "https" || final.TLS != nil {
		tlsTarget := target
		if u.Scheme == "http" {
			// Final response ended up on HTTPS via redirect
			tlsTarget = final.Request.URL.String()
		}
		tlsFindings := probeTLS(ctx, tlsTarget, now)
		out = append(out, tlsFindings...)
	}

	return out, nil
}

// followRedirects manually follows redirects so we can record the chain.
// stdlib http.Client follows silently — we need visibility into each hop.
func followRedirects(ctx context.Context, target string) ([]string, *http.Response, error) {
	client := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 10 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: false},
		},
	}

	// First pass: collect chain by disabling redirect following temporarily
	noRedirectClient := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: false},
		},
	}

	chain := []string{target}
	current := target
	for i := 0; i < 10; i++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, current, nil)
		if err != nil {
			break
		}
		req.Header.Set("User-Agent", "goaudit/1.0")
		resp, err := noRedirectClient.Do(req)
		if err != nil {
			break
		}
		resp.Body.Close()
		if resp.StatusCode < 300 || resp.StatusCode >= 400 {
			break
		}
		loc := resp.Header.Get("Location")
		if loc == "" {
			break
		}
		// Resolve relative redirects
		base, _ := url.Parse(current)
		next, err := base.Parse(loc)
		if err != nil {
			break
		}
		current = next.String()
		chain = append(chain, current)
	}

	// Second pass: get the final response with full body
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, current, nil)
	if err != nil {
		return chain, nil, err
	}
	req.Header.Set("User-Agent", "goaudit/1.0")
	final, err := client.Do(req)
	if err != nil {
		return chain, nil, err
	}
	defer final.Body.Close()

	// Read a small chunk of body for title extraction
	buf := make([]byte, 4096)
	n, _ := final.Body.Read(buf)
	final.Header.Set("X-Goaudit-Body-Sample", string(buf[:n]))

	return chain, final, nil
}

func extractTitle(resp *http.Response) string {
	body := resp.Header.Get("X-Goaudit-Body-Sample")
	lower := strings.ToLower(body)
	start := strings.Index(lower, "<title>")
	end := strings.Index(lower, "</title>")
	if start == -1 || end == -1 || end <= start {
		return ""
	}
	return strings.TrimSpace(body[start+7 : end])
}

func fingerprintTech(resp *http.Response, target string, now time.Time) []findings.Finding {
	var out []findings.Finding

	// X-Powered-By disclosure
	if xpb := resp.Header.Get("X-Powered-By"); xpb != "" {
		out = append(out, findings.Finding{
			ID:        "webprobe-tech-xpoweredby",
			Module:    "webprobe",
			Target:    target,
			Severity:  findings.SeverityInfo,
			Title:     "Technology disclosed via X-Powered-By",
			Evidence:  fmt.Sprintf("X-Powered-By: %s", xpb),
			Timestamp: now,
		})
	}

	// Cookie fingerprinting
	for _, cookie := range resp.Cookies() {
		name := strings.ToLower(cookie.Name)
		switch {
		case name == "phpsessid":
			out = append(out, techFinding("webprobe-tech-php", target, "PHP detected via session cookie", "Cookie: "+cookie.Name, now))
		case name == "aspsessionid" || strings.HasPrefix(name, "asp.net"):
			out = append(out, techFinding("webprobe-tech-aspnet", target, "ASP.NET detected via session cookie", "Cookie: "+cookie.Name, now))
		case name == "jsessionid":
			out = append(out, techFinding("webprobe-tech-java", target, "Java/Tomcat detected via session cookie", "Cookie: "+cookie.Name, now))
		case name == "rack.session":
			out = append(out, techFinding("webprobe-tech-ruby", target, "Ruby/Rack detected via session cookie", "Cookie: "+cookie.Name, now))
		}

		// Security flag checks on any cookie
		// Reconsidered per risk matrix reference: was Low, bumped to
		// Medium since missing Secure/HttpOnly directly affects session
		// token exposure.
		if !cookie.Secure {
			out = append(out, findings.Finding{
				ID:        fmt.Sprintf("webprobe-cookie-nosecure-%s", cookie.Name),
				Module:    "webprobe",
				Target:    target,
				Severity:  findings.SeverityMedium,
				Title:     "Cookie missing Secure flag",
				Evidence:  fmt.Sprintf("cookie %q has no Secure flag", cookie.Name),
				Timestamp: now,
			})
		}
		if !cookie.HttpOnly {
			out = append(out, findings.Finding{
				ID:        fmt.Sprintf("webprobe-cookie-nohttponly-%s", cookie.Name),
				Module:    "webprobe",
				Target:    target,
				Severity:  findings.SeverityMedium,
				Title:     "Cookie missing HttpOnly flag",
				Evidence:  fmt.Sprintf("cookie %q has no HttpOnly flag", cookie.Name),
				Timestamp: now,
			})
		}
	}

	return out
}

func techFinding(id, target, title, evidence string, now time.Time) findings.Finding {
	return findings.Finding{
		ID:        id,
		Module:    "webprobe",
		Target:    target,
		Severity:  findings.SeverityInfo,
		Title:     title,
		Evidence:  evidence,
		Timestamp: now,
	}
}

// detectWAF inspects response headers and cookies for WAF signatures.
func detectWAF(resp *http.Response) string {
	headers := map[string]string{
		"cf-ray":               "Cloudflare",
		"x-sucuri-id":          "Sucuri",
		"x-sucuri-cache":       "Sucuri",
		"x-akamai-transformed": "Akamai",
		"x-cdn":                "CDN (generic)",
		"x-shield":             "F5 BIG-IP",
		"x-wa-info":            "Barracuda WAF",
		"x-fw-hash":            "Fortiweb",
	}
	for header, waf := range headers {
		if resp.Header.Get(header) != "" {
			return fmt.Sprintf("%s (header: %s)", waf, header)
		}
	}
	for _, cookie := range resp.Cookies() {
		switch strings.ToLower(cookie.Name) {
		case "__cfduid", "cf_clearance":
			return "Cloudflare (cookie)"
		case "incap_ses", "visid_incap":
			return "Imperva Incapsula (cookie)"
		case "barra_counter_session":
			return "Barracuda WAF (cookie)"
		}
	}
	server := strings.ToLower(resp.Header.Get("Server"))
	switch {
	case strings.Contains(server, "cloudflare"):
		return "Cloudflare (Server header)"
	case strings.Contains(server, "awselb") || strings.Contains(server, "awsalb"):
		return "AWS ELB/ALB"
	case strings.Contains(server, "sucuri"):
		return "Sucuri (Server header)"
	}
	return ""
}

// probeTLS connects directly to the TLS endpoint and extracts cert info.
func probeTLS(ctx context.Context, target string, now time.Time) []findings.Finding {
	u, err := url.Parse(target)
	if err != nil {
		return nil
	}

	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}

	dialer := &tls.Dialer{
		Config: &tls.Config{
			InsecureSkipVerify: false,
			ServerName:         host,
		},
	}

	conn, err := dialer.DialContext(ctx, "tcp", fmt.Sprintf("%s:%s", host, port))
	if err != nil {
		return []findings.Finding{{
			ID:        "webprobe-tls-error",
			Module:    "webprobe",
			Target:    target,
			Severity:  findings.SeverityInfo,
			Title:     "TLS probe failed",
			Evidence:  err.Error(),
			Timestamp: now,
		}}
	}
	defer conn.Close()

	tlsConn := conn.(*tls.Conn)
	state := tlsConn.ConnectionState()
	cert := state.PeerCertificates[0]

	var out []findings.Finding

	// TLS version
	tlsVersion := tlsVersionString(state.Version)
	out = append(out, findings.Finding{
		ID:        "webprobe-tls-version",
		Module:    "webprobe",
		Target:    target,
		Severity:  findings.SeverityInfo,
		Title:     "TLS version negotiated",
		Evidence:  fmt.Sprintf("%s (cipher: %s)", tlsVersion, tls.CipherSuiteName(state.CipherSuite)),
		Timestamp: now,
	})

	// Cert expiry. Severity for an already-EXPIRED cert was previously
	// Critical; adjusted to High per the risk matrix reference — an
	// expired cert breaks trust/causes browser warnings but by itself
	// isn't the same class of "immediate compromise" as e.g. a leaked
	// private key. Still serious, no longer the top tier.
	daysLeft := int(time.Until(cert.NotAfter).Hours() / 24)
	certSeverity := findings.SeverityInfo
	certTitle := "TLS certificate valid"
	if daysLeft < 0 {
		certSeverity = findings.SeverityHigh
		certTitle = "TLS certificate EXPIRED"
	} else if daysLeft < 14 {
		certSeverity = findings.SeverityHigh
		certTitle = "TLS certificate expiring soon"
	} else if daysLeft < 30 {
		certSeverity = findings.SeverityMedium
		certTitle = "TLS certificate expiring within 30 days"
	}
	out = append(out, findings.Finding{
		ID:        "webprobe-tls-cert-expiry",
		Module:    "webprobe",
		Target:    target,
		Severity:  certSeverity,
		Title:     certTitle,
		Evidence:  fmt.Sprintf("expires at %s (%d days remaining)", cert.NotAfter.UTC().Format(time.RFC3339), daysLeft),
		Timestamp: now,
	})

	// Weak TLS version check — split by version per the risk matrix
	// reference: TLS 1.1 is Medium (deprecated but not immediately
	// dangerous), TLS 1.0 is High (actively weak, PCI-DSS disallows it).
	// Previously this was one bucket (<TLS1.2 = High); the split gives
	// a more accurate severity gradient.
	switch state.Version {
	case tls.VersionTLS11:
		out = append(out, findings.Finding{
			ID:        "webprobe-tls-weak",
			Module:    "webprobe",
			Target:    target,
			Severity:  findings.SeverityMedium,
			Title:     "Deprecated TLS version in use (TLS 1.1)",
			Evidence:  fmt.Sprintf("%s is deprecated; TLS 1.2+ is recommended", tlsVersion),
			Timestamp: now,
		})
	case tls.VersionTLS10:
		out = append(out, findings.Finding{
			ID:        "webprobe-tls-weak",
			Module:    "webprobe",
			Target:    target,
			Severity:  findings.SeverityHigh,
			Title:     "Weak TLS version in use (TLS 1.0)",
			Evidence:  fmt.Sprintf("%s is actively weak and disallowed by PCI-DSS; TLS 1.2+ is recommended", tlsVersion),
			Timestamp: now,
		})
	default:
		if state.Version < tls.VersionTLS10 {
			out = append(out, findings.Finding{
				ID:        "webprobe-tls-weak",
				Module:    "webprobe",
				Target:    target,
				Severity:  findings.SeverityCritical,
				Title:     "Critically outdated TLS/SSL version in use",
				Evidence:  fmt.Sprintf("%s predates TLS 1.0 and should never be used", tlsVersion),
				Timestamp: now,
			})
		}
	}

	// Self-signed certificate check: issuer == subject means the cert
	// signed itself rather than being issued by a trusted CA.
	if cert.Issuer.CommonName != "" && cert.Issuer.CommonName == cert.Subject.CommonName {
		out = append(out, findings.Finding{
			ID:        "webprobe-tls-selfsigned",
			Module:    "webprobe",
			Target:    target,
			Severity:  findings.SeverityMedium,
			Title:     "Self-signed TLS certificate",
			Evidence:  fmt.Sprintf("certificate issuer and subject are identical (%q) — not issued by a trusted CA", cert.Subject.CommonName),
			Timestamp: now,
		})
	}

	// Invalid hostname check: does the cert actually cover the host we
	// connected to? state.VerifiedChains will be empty if verification
	// failed for any reason (including hostname mismatch), since
	// InsecureSkipVerify is false in the dialer config above.
	if len(state.VerifiedChains) == 0 && len(state.PeerCertificates) > 0 {
		if err := cert.VerifyHostname(host); err != nil {
			out = append(out, findings.Finding{
				ID:        "webprobe-tls-hostname-mismatch",
				Module:    "webprobe",
				Target:    target,
				Severity:  findings.SeverityMedium,
				Title:     "TLS certificate hostname mismatch",
				Evidence:  fmt.Sprintf("certificate does not cover %q: %v (cert SANs: %v)", host, err, cert.DNSNames),
				Timestamp: now,
			})
		}
	}

	return out
}

func tlsVersionString(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("unknown (0x%x)", v)
	}
}
