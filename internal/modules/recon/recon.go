package recon

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yohannes18/goaudit/internal/findings"
)

type ReconModule struct{}

func (m *ReconModule) Name() string {
	return "recon"
}

// lookupResult carries one DNS lookup's outcome through the fan-in channel.
type lookupResult struct {
	kind string // "A", "MX", "NS", "TXT"
	data []string
	err  error
}

func (m *ReconModule) Run(ctx context.Context, target string) ([]findings.Finding, error) {
	host := extractHost(target)
	if host == "" {
		return nil, fmt.Errorf("recon: could not determine host from target %q", target)
	}

	var out []findings.Finding
	now := time.Now()

	// --- DNS lookups, fanned out over goroutines, fanned in over a channel ---
	apexHost := extractApexDomain(host)
	resultCh := make(chan lookupResult, 8)
	var wg sync.WaitGroup

	wg.Add(4)
	go func() { defer wg.Done(); resultCh <- lookupA(ctx, host) }()
	go func() { defer wg.Done(); resultCh <- lookupMXWithFallback(ctx, host, apexHost) }()
	go func() { defer wg.Done(); resultCh <- lookupNSWithFallback(ctx, host, apexHost) }()
	go func() { defer wg.Done(); resultCh <- lookupTXTWithFallback(ctx, host, apexHost) }()

	go func() {
		wg.Wait()
		close(resultCh)
	}()

	for res := range resultCh {
		if res.err != nil {
			// A missing record type isn't a failure of the module —
			// it's just information. Record it as INFO, don't abort.
			out = append(out, findings.Finding{
				ID:        fmt.Sprintf("recon-dns-%s-error", res.kind),
				Module:    "recon",
				Target:    host,
				Severity:  findings.SeverityUnknown,
				Title:     fmt.Sprintf("%s record lookup failed", res.kind),
				Evidence:  res.err.Error(),
				Timestamp: now,
			})
			continue
		}
		if len(res.data) == 0 {
			continue
		}
		out = append(out, findings.Finding{
			ID:        fmt.Sprintf("recon-dns-%s", res.kind),
			Module:    "recon",
			Target:    host,
			Severity:  findings.SeverityUnknown,
			Title:     fmt.Sprintf("%s records found", res.kind),
			Evidence:  fmt.Sprintf("%v", res.data),
			Timestamp: now,
		})
	}

	// --- External passive lookups (CT logs, OTX, Wayback, WHOIS, HTTP
	// headers), fanned out over goroutines just like the DNS block above.
	// These previously ran SEQUENTIALLY, which meant their individual
	// timeouts stacked additively (up to 15s + 10s + WHOIS's subprocess
	// time + OTX + HTTP fetch) and could exceed the engine's per-module
	// timeout budget entirely — causing later lookups in the chain to
	// fail instantly with "context deadline exceeded" even when they
	// individually would have succeeded fast, simply because the parent
	// context had already expired before they got a turn. Running them
	// concurrently bounds total real time to whichever single lookup is
	// slowest, not the sum of all of them — same fix already applied to
	// the engine's per-module timeout, one layer deeper.
	type namedFinding struct {
		finding *findings.Finding
	}
	extResultCh := make(chan namedFinding, 5)
	var extWg sync.WaitGroup

	extWg.Add(5)
	go func() { defer extWg.Done(); extResultCh <- namedFinding{lookupCTLogs(ctx, host, now)} }()
	go func() { defer extWg.Done(); extResultCh <- namedFinding{lookupAlienVaultOTX(ctx, host, now)} }()
	go func() { defer extWg.Done(); extResultCh <- namedFinding{lookupWayback(ctx, host, now)} }()
	go func() { defer extWg.Done(); extResultCh <- namedFinding{lookupWHOIS(ctx, host, now)} }()
	go func() { defer extWg.Done(); extResultCh <- namedFinding{grabHeaders(ctx, target, now)} }()

	go func() {
		extWg.Wait()
		close(extResultCh)
	}()

	for res := range extResultCh {
		if res.finding != nil {
			out = append(out, *res.finding)
		}
	}

	return out, nil
}

func extractHost(target string) string {
	if u, err := url.Parse(target); err == nil && u.Host != "" {
		return u.Hostname()
	}
	// Not a URL — assume it's already a bare host.
	return target
}

func lookupA(ctx context.Context, host string) lookupResult {
	ips, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil {
		return lookupResult{kind: "A", err: err}
	}
	return lookupResult{kind: "A", data: ips}
}

func lookupMX(ctx context.Context, host string) lookupResult {
	mxs, err := net.DefaultResolver.LookupMX(ctx, host)
	if err != nil {
		return lookupResult{kind: "MX", err: err}
	}
	var data []string
	for _, mx := range mxs {
		data = append(data, fmt.Sprintf("%s (priority %d)", mx.Host, mx.Pref))
	}
	return lookupResult{kind: "MX", data: data}
}

func lookupMXWithFallback(ctx context.Context, host, apex string) lookupResult {
	res := lookupMX(ctx, host)
	if (res.err != nil || len(res.data) == 0) && apex != "" && apex != host {
		apexRes := lookupMX(ctx, apex)
		if apexRes.err == nil && len(apexRes.data) > 0 {
			for i, d := range apexRes.data {
				apexRes.data[i] = fmt.Sprintf("%s (apex: %s)", d, apex)
			}
			return apexRes
		}
	}
	return res
}

func lookupNS(ctx context.Context, host string) lookupResult {
	nss, err := net.DefaultResolver.LookupNS(ctx, host)
	if err != nil {
		return lookupResult{kind: "NS", err: err}
	}
	var data []string
	for _, ns := range nss {
		data = append(data, ns.Host)
	}
	return lookupResult{kind: "NS", data: data}
}

func lookupNSWithFallback(ctx context.Context, host, apex string) lookupResult {
	res := lookupNS(ctx, host)
	if (res.err != nil || len(res.data) == 0) && apex != "" && apex != host {
		apexRes := lookupNS(ctx, apex)
		if apexRes.err == nil && len(apexRes.data) > 0 {
			for i, d := range apexRes.data {
				apexRes.data[i] = fmt.Sprintf("%s (apex: %s)", d, apex)
			}
			return apexRes
		}
	}
	return res
}

func lookupTXT(ctx context.Context, host string) lookupResult {
	txts, err := net.DefaultResolver.LookupTXT(ctx, host)
	if err != nil {
		return lookupResult{kind: "TXT", err: err}
	}
	return lookupResult{kind: "TXT", data: txts}
}

func lookupTXTWithFallback(ctx context.Context, host, apex string) lookupResult {
	res := lookupTXT(ctx, host)
	if (res.err != nil || len(res.data) == 0) && apex != "" && apex != host {
		apexRes := lookupTXT(ctx, apex)
		if apexRes.err == nil && len(apexRes.data) > 0 {
			for i, d := range apexRes.data {
				apexRes.data[i] = fmt.Sprintf("%s (apex: %s)", d, apex)
			}
			return apexRes
		}
	}
	return res
}

func grabHeaders(ctx context.Context, target string, now time.Time) *findings.Finding {
	u, err := url.Parse(target)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil // not a usable URL, skip header grab
	}

	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: false},
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return &findings.Finding{
			ID:        "recon-http-error",
			Module:    "recon",
			Target:    target,
			Severity:  findings.SeverityUnknown,
			Title:     "HTTP request build failed",
			Evidence:  err.Error(),
			Timestamp: now,
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return &findings.Finding{
			ID:        "recon-http-error",
			Module:    "recon",
			Target:    target,
			Severity:  findings.SeverityUnknown,
			Title:     "HTTP request failed",
			Evidence:  err.Error(),
			Timestamp: now,
		}
	}
	defer resp.Body.Close()

	headerSummary := fmt.Sprintf("status=%d server=%q content-type=%q",
		resp.StatusCode,
		resp.Header.Get("Server"),
		resp.Header.Get("Content-Type"),
	)

	return &findings.Finding{
		ID:        "recon-http-headers",
		Module:    "recon",
		Target:    target,
		Severity:  findings.SeverityUnknown,
		Title:     "HTTP headers grabbed",
		Evidence:  headerSummary,
		Timestamp: now,
	}
}

// crtshEntry mirrors the JSON crt.sh returns per certificate.
type crtshEntry struct {
	NameValue string `json:"name_value"`
}

// lookupCTLogs queries crt.sh's public JSON API for all certificates
// ever issued for the domain, extracting unique subdomains from the
// cert names. This is entirely passive — the request goes to crt.sh,
// never to the target itself.
func lookupCTLogs(ctx context.Context, host string, now time.Time) *findings.Finding {
	apexDomain := extractApexDomain(host)
	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", apexDomain)

	client := &http.Client{Timeout: 15 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "goaudit/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return &findings.Finding{
			ID:        "recon-ctlog-error",
			Module:    "recon",
			Target:    host,
			Severity:  findings.SeverityInfo,
			Title:     "CT log lookup failed",
			Evidence:  err.Error(),
			Timestamp: now,
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return &findings.Finding{
			ID:        "recon-ctlog-error",
			Module:    "recon",
			Target:    host,
			Severity:  findings.SeverityInfo,
			Title:     "CT log lookup failed",
			Evidence:  fmt.Sprintf("crt.sh returned status %d", resp.StatusCode),
			Timestamp: now,
		}
	}

	var entries []crtshEntry
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		return &findings.Finding{
			ID:        "recon-ctlog-error",
			Module:    "recon",
			Target:    host,
			Severity:  findings.SeverityInfo,
			Title:     "CT log lookup failed",
			Evidence:  fmt.Sprintf("could not parse crt.sh response: %v", err),
			Timestamp: now,
		}
	}

	seen := make(map[string]bool)
	var subdomains []string
	for _, e := range entries {
		for _, name := range strings.Split(e.NameValue, "\n") {
			name = strings.TrimSpace(strings.ToLower(name))
			name = strings.TrimPrefix(name, "*.")
			if name != "" && !seen[name] {
				seen[name] = true
				subdomains = append(subdomains, name)
			}
		}
	}
	sort.Strings(subdomains)

	if len(subdomains) == 0 {
		return nil
	}

	sev := findings.SeverityInfo
	title := "subdomains discovered via Certificate Transparency logs"
	evidence := fmt.Sprintf("%d unique names found: %v", len(subdomains), truncateList(subdomains, 20))

	return &findings.Finding{
		ID:        "recon-ctlog-subdomains",
		Module:    "recon",
		Target:    host,
		Severity:  sev,
		Title:     title,
		Evidence:  evidence,
		Timestamp: now,
	}
}

// lookupWHOIS shells out to the system `whois` binary (present on Kali
// by default) since Go's stdlib has no WHOIS client and public WHOIS
// APIs are inconsistent/rate-limited. Passive: queries the registrar,
// never the target's own infrastructure.
func lookupWHOIS(ctx context.Context, host string, now time.Time) *findings.Finding {
	apexDomain := extractApexDomain(host)

	cmd := exec.CommandContext(ctx, "whois", apexDomain)
	output, err := cmd.Output()
	if err != nil {
		return &findings.Finding{
			ID:        "recon-whois-error",
			Module:    "recon",
			Target:    host,
			Severity:  findings.SeverityInfo,
			Title:     "WHOIS lookup failed",
			Evidence:  fmt.Sprintf("%v (is 'whois' installed? try: sudo apt install whois)", err),
			Timestamp: now,
		}
	}

	summary := extractWHOISFields(string(output))
	if summary == "" {
		return nil
	}

	return &findings.Finding{
		ID:        "recon-whois",
		Module:    "recon",
		Target:    host,
		Severity:  findings.SeverityInfo,
		Title:     "WHOIS registration info",
		Evidence:  summary,
		Timestamp: now,
	}
}

// extractWHOISFields pulls a few common fields out of raw WHOIS text.
// WHOIS output format varies wildly by registrar/TLD, so this is
// best-effort line matching, not a full parser.
func extractWHOISFields(raw string) string {
	var registrar, created, expires string
	for _, line := range strings.Split(raw, "\n") {
		lower := strings.ToLower(line)
		switch {
		case strings.Contains(lower, "registrar:") && registrar == "":
			registrar = strings.TrimSpace(afterColon(line))
		case (strings.Contains(lower, "creation date") || strings.Contains(lower, "created on")) && created == "":
			created = strings.TrimSpace(afterColon(line))
		case (strings.Contains(lower, "registry expiry date") || strings.Contains(lower, "expiration date")) && expires == "":
			expires = strings.TrimSpace(afterColon(line))
		}
	}

	if registrar == "" && created == "" && expires == "" {
		return ""
	}
	return fmt.Sprintf("registrar=%q created=%q expires=%q", registrar, created, expires)
}

func afterColon(line string) string {
	idx := strings.Index(line, ":")
	if idx == -1 {
		return ""
	}
	return line[idx+1:]
}

// extractApexDomain extracts the apex/root domain from a host.
// Handles IP addresses, standard subdomains, and common two-part TLDs (.co.uk, .com.au, etc.).
func extractApexDomain(host string) string {
	if net.ParseIP(host) != nil {
		return host
	}
	host = strings.TrimPrefix(host, "www.")
	parts := strings.Split(host, ".")
	if len(parts) <= 2 {
		return host
	}
	// Check for common two-part TLDs
	secondToLast := strings.ToLower(parts[len(parts)-2])
	if len(parts) > 3 && (secondToLast == "co" || secondToLast == "com" || secondToLast == "org" || secondToLast == "net" || secondToLast == "gov" || secondToLast == "edu") {
		return strings.Join(parts[len(parts)-3:], ".")
	}
	return strings.Join(parts[len(parts)-2:], ".")
}

func truncateList(items []string, max int) []string {
	if len(items) <= max {
		return items
	}
	return append(items[:max], fmt.Sprintf("... and %d more", len(items)-max))
}

type otxResponse struct {
	PassiveDNS []struct {
		Hostname string `json:"hostname"`
	} `json:"passive_dns"`
}

// lookupAlienVaultOTX queries AlienVault OTX's public passive DNS API for known subdomains.
func lookupAlienVaultOTX(ctx context.Context, host string, now time.Time) *findings.Finding {
	apexDomain := extractApexDomain(host)
	url := fmt.Sprintf("https://otx.alienvault.com/api/v1/indicators/domain/%s/passive_dns", apexDomain)

	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "goaudit/1.0")

	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		return nil
	}
	defer resp.Body.Close()

	var otx otxResponse
	if err := json.NewDecoder(resp.Body).Decode(&otx); err != nil {
		return nil
	}

	seen := make(map[string]bool)
	var subdomains []string
	for _, entry := range otx.PassiveDNS {
		name := strings.TrimSpace(strings.ToLower(entry.Hostname))
		name = strings.TrimPrefix(name, "*.")
		if name != "" && strings.HasSuffix(name, apexDomain) && !seen[name] {
			seen[name] = true
			subdomains = append(subdomains, name)
		}
	}
	sort.Strings(subdomains)

	if len(subdomains) == 0 {
		return nil
	}

	return &findings.Finding{
		ID:        "recon-otx-subdomains",
		Module:    "recon",
		Target:    host,
		Severity:  findings.SeverityInfo,
		Title:     "subdomains discovered via AlienVault OTX",
		Evidence:  fmt.Sprintf("%d unique names found: %v", len(subdomains), truncateList(subdomains, 20)),
		Timestamp: now,
	}
}

// lookupWayback queries archive.org's CDX API for all URLs ever
// archived under *.domain — a good source for HISTORICAL subdomains
// (old dev/staging servers, decommissioned services) that crt.sh and
// OTX won't have since they never had a public cert or don't currently
// resolve in DNS. Entirely passive: the request goes to archive.org,
// never to the target.
func lookupWayback(ctx context.Context, host string, now time.Time) *findings.Finding {
	apexDomain := extractApexDomain(host)
	cdxURL := fmt.Sprintf("https://web.archive.org/cdx/search/cdx?url=*.%s/*&output=json&fl=original&collapse=urlkey&limit=200", apexDomain)

	// Independent sub-timeout, not just whatever remains of the shared
	// per-module budget (engine.perModuleTimeout, currently 25s). Wayback
	// CDX responses can be large/slow, and recon dispatches several other
	// external lookups (crt.sh, WHOIS, OTX) before this one — without its
	// own bounded timeout, Wayback was inheriting whatever time happened
	// to be left, which was frequently not enough. 10s is a hard,
	// predictable budget: it either succeeds quickly or fails fast and
	// clearly, rather than sometimes-timing-out based on dispatch order.
	waybackCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(waybackCtx, http.MethodGet, cdxURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "goaudit/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return &findings.Finding{
			ID:        "recon-wayback-error",
			Module:    "recon",
			Target:    host,
			Severity:  findings.SeverityInfo,
			Title:     "Wayback Machine lookup failed",
			Evidence:  err.Error(),
			Timestamp: now,
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return &findings.Finding{
			ID:        "recon-wayback-error",
			Module:    "recon",
			Target:    host,
			Severity:  findings.SeverityInfo,
			Title:     "Wayback Machine lookup failed",
			Evidence:  fmt.Sprintf("archive.org returned status %d", resp.StatusCode),
			Timestamp: now,
		}
	}

	var rows [][]string
	if err := json.NewDecoder(resp.Body).Decode(&rows); err != nil {
		return &findings.Finding{
			ID:        "recon-wayback-error",
			Module:    "recon",
			Target:    host,
			Severity:  findings.SeverityInfo,
			Title:     "Wayback Machine lookup failed",
			Evidence:  fmt.Sprintf("could not parse CDX response: %v", err),
			Timestamp: now,
		}
	}

	// Row 0 is the header (["original"]) if any rows came back at all.
	if len(rows) <= 1 {
		return nil
	}

	seen := make(map[string]bool)
	var subdomains []string
	for _, row := range rows[1:] {
		if len(row) == 0 {
			continue
		}
		hostname := extractHostFromURL(row[0])
		if hostname == "" || seen[hostname] {
			continue
		}
		if !strings.HasSuffix(hostname, apexDomain) {
			continue
		}
		seen[hostname] = true
		subdomains = append(subdomains, hostname)
	}
	sort.Strings(subdomains)

	if len(subdomains) == 0 {
		return nil
	}

	return &findings.Finding{
		ID:        "recon-wayback-subdomains",
		Module:    "recon",
		Target:    host,
		Severity:  findings.SeverityInfo,
		Title:     "subdomains discovered via Wayback Machine",
		Evidence:  fmt.Sprintf("%d unique names found: %v", len(subdomains), truncateList(subdomains, 20)),
		Timestamp: now,
	}
}

// extractHostFromURL pulls just the hostname out of a full archived URL
// like "http://old.example.com/page?x=1" -> "old.example.com".
func extractHostFromURL(rawURL string) string {
	if !strings.Contains(rawURL, "://") {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}