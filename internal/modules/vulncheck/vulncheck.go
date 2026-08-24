package vulncheck

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/yohannes18/goaudit/internal/findings"
)

type VulncheckModule struct {
	DBPath string // path to vulns.json
	Online bool   // if true, query NVD for CVEs based on Server/X-Powered-By headers
}

func (m *VulncheckModule) Name() string {
	return "vulncheck"
}

// --- Data structures mirroring vulns.json ---

type headerPair struct {
	Header1 string `json:"header1"`
	Value1  string `json:"value1"`
	Header2 string `json:"header2"`
	Value2  string `json:"value2"`
}

type headerContains struct {
	Header string `json:"header"`
	Value  string `json:"value"`
}

type headerEquals struct {
	Header string `json:"header"`
	Value  string `json:"value"`
}

type check struct {
	ID            string         `json:"id"`
	Title         string         `json:"title"`
	Description   string         `json:"description"`
	Severity      string         `json:"severity"`
	HeaderAbsent  string         `json:"header_absent"`
	HeaderContains *headerContains `json:"header_contains"`
	HeaderEquals  *headerEquals  `json:"header_equals"`
	HeaderPair    *headerPair    `json:"header_pair"`
	BodyContains  string         `json:"body_contains"`
}

type vulnDB struct {
	Checks []check `json:"checks"`
}

func (m *VulncheckModule) Run(ctx context.Context, target string) ([]findings.Finding, error) {
	dbPath := m.DBPath
	if dbPath == "" {
		dbPath = "data/vulns.json"
	}

	db, err := loadDB(dbPath)
	if err != nil {
		return nil, fmt.Errorf("vulncheck: loading vuln db: %w", err)
	}

	u, err := url.Parse(target)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("vulncheck: target must be a full URL with scheme, got %q", target)
	}

	headers, body, err := fetchResponse(ctx, target)
	if err != nil {
		return []findings.Finding{{
			ID:        "vulncheck-fetch-error",
			Module:    "vulncheck",
			Target:    target,
			Severity:  findings.SeverityUnknown,
			Title:     "vulncheck HTTP fetch failed",
			Evidence:  err.Error(),
			Timestamp: time.Now(),
		}}, nil
	}

	now := time.Now()
	var out []findings.Finding

	for _, c := range db.Checks {
		f := evalCheck(c, headers, body, target, now)
		if f != nil {
			out = append(out, *f)
		}
	}

	if corsFinding := checkCORSReflection(ctx, target, now); corsFinding != nil {
		out = append(out, *corsFinding)
	}

	// Opt-in online mode: query NVD for CVEs matching the Server banner.
	if m.Online {
		if banner := headers.Get("Server"); banner != "" {
			out = append(out, queryNVDForBanner(ctx, banner, target, now)...)
		}
	}

	return out, nil
}

func checkCORSReflection(ctx context.Context, target string, now time.Time) *findings.Finding {
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	testOrigin := "https://evil-attacker.com"

	// Always test with GET first — this is what actually matters for
	// most real exploitation (simple credentialed requests), and every
	// server handles GET. OPTIONS preflight support varies too much
	// (many servers return 404/405/501 for OPTIONS, which is a
	// perfectly valid HTTP response, not an error — a naive
	// "fall back only on transport error" check misses this and
	// silently never re-tries with GET, producing false negatives).
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Origin", testOrigin)
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	allowOrigin := resp.Header.Get("Access-Control-Allow-Origin")
	allowCredentials := strings.ToLower(resp.Header.Get("Access-Control-Allow-Credentials")) == "true"

	if allowOrigin == testOrigin {
		if allowCredentials {
			return &findings.Finding{
				ID:        "vulncheck-cors-reflection-creds",
				Module:    "vulncheck",
				Target:    target,
				Severity:  findings.SeverityCritical,
				Title:     "CORS origin reflection with credentials allowed",
				Evidence:  fmt.Sprintf("Header 'Origin: %s' reflected in Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true", testOrigin),
				Timestamp: now,
			}
		}
		return &findings.Finding{
			ID:        "vulncheck-cors-reflection",
			Module:    "vulncheck",
			Target:    target,
			Severity:  findings.SeverityMedium,
			Title:     "CORS arbitrary origin reflection detected",
			Evidence:  fmt.Sprintf("Header 'Origin: %s' reflected in Access-Control-Allow-Origin", testOrigin),
			Timestamp: now,
		}
	}
	return nil
}

func loadDB(path string) (*vulnDB, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var db vulnDB
	if err := json.Unmarshal(data, &db); err != nil {
		return nil, err
	}
	return &db, nil
}

func fetchResponse(ctx context.Context, target string) (http.Header, string, error) {
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: false},
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()

	var bodyBytes []byte
	if resp.Body != nil {
		bodyBytes, _ = io.ReadAll(io.LimitReader(resp.Body, 65536))
	}
	return resp.Header, string(bodyBytes), nil
}

func evalCheck(c check, headers http.Header, body, target string, now time.Time) *findings.Finding {
	matched := false
	evidence := ""

	switch {
	case c.HeaderAbsent != "":
		if headers.Get(c.HeaderAbsent) == "" {
			matched = true
			evidence = fmt.Sprintf("header %q not present in response", c.HeaderAbsent)
		}

	case c.HeaderContains != nil:
		val := headers.Get(c.HeaderContains.Header)
		if val != "" && strings.Contains(val, c.HeaderContains.Value) {
			matched = true
			evidence = fmt.Sprintf("%s: %s", c.HeaderContains.Header, val)
		}

	case c.HeaderEquals != nil:
		val := headers.Get(c.HeaderEquals.Header)
		if strings.EqualFold(val, c.HeaderEquals.Value) {
			matched = true
			evidence = fmt.Sprintf("%s: %s", c.HeaderEquals.Header, val)
		}

	case c.HeaderPair != nil:
		v1 := headers.Get(c.HeaderPair.Header1)
		v2 := headers.Get(c.HeaderPair.Header2)
		if strings.EqualFold(v1, c.HeaderPair.Value1) &&
			strings.EqualFold(v2, c.HeaderPair.Value2) {
			matched = true
			evidence = fmt.Sprintf("%s: %s + %s: %s",
				c.HeaderPair.Header1, v1,
				c.HeaderPair.Header2, v2)
		}

	case c.BodyContains != "":
		if body != "" && strings.Contains(strings.ToLower(body), strings.ToLower(c.BodyContains)) {
			matched = true
			evidence = fmt.Sprintf("response body contains matching signature %q", c.BodyContains)
		}
	}

	if !matched {
		return nil
	}

	return &findings.Finding{
		ID:        c.ID,
		Module:    "vulncheck",
		Target:    target,
		Severity:  parseSeverity(c.Severity),
		Title:     c.Title,
		Evidence:  evidence,
		Timestamp: now,
	}
}

func parseSeverity(s string) findings.Severity {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return findings.SeverityCritical
	case "HIGH":
		return findings.SeverityHigh
	case "MEDIUM":
		return findings.SeverityMedium
	case "LOW":
		return findings.SeverityLow
	default:
		return findings.SeverityInfo
	}
}