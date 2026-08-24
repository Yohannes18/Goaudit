package apiscanner

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/yohannes18/goaudit/internal/findings"
)

type APIScannerModule struct{}

func (m *APIScannerModule) Name() string {
	return "apiscanner"
}

// apiProbe is one discovered API endpoint with metadata.
type apiProbe struct {
	path       string
	method     string
	statusCode int
	bodySnip   string
	headers    http.Header
	isSpec     bool   // true if this looks like an OpenAPI/Swagger spec
	specType   string // "openapi", "swagger", "graphql"
}

// commonAPIPaths is the set of paths the scanner probes for API surface.
var commonAPIPaths = []string{
	// Versioned REST roots
	"api", "api/v1", "api/v2", "api/v3",
	"v1", "v2", "v3",
	// Spec / documentation endpoints
	"swagger.json", "swagger.yaml", "swagger/v1/swagger.json",
	"openapi.json", "openapi.yaml", "openapi/v1/openapi.json",
	"api-docs", "api/docs", "api/swagger",
	"docs/api", "redoc",
	// GraphQL
	"graphql", "graphiql", "api/graphql", "graphql/console",
	// Common REST collections (high signal)
	"api/users", "api/user", "api/accounts", "api/account",
	"api/admin", "api/config", "api/settings", "api/health",
	"api/status", "api/ping", "api/version", "api/info",
	"api/v1/users", "api/v1/admin", "api/v1/health",
	"api/v2/users", "api/v2/admin", "api/v2/health",
	// Spring Boot actuator
	"actuator", "actuator/health", "actuator/info",
	"actuator/env", "actuator/mappings", "actuator/beans",
	// Django / Flask / Rails common
	"api/token", "api/auth", "api/login", "api/register",
	"api/me", "api/profile", "api/search",
}

// graphqlIntrospectionQuery is a minimal introspection query to detect
// if GraphQL introspection is enabled. Structural check only — no mutation.
var graphqlIntrospectionQuery = `{"query":"{__schema{queryType{name}}}"}`

func (m *APIScannerModule) Run(ctx context.Context, target string) ([]findings.Finding, error) {
	u, err := url.Parse(target)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("apiscanner: target must be a full URL, got %q", target)
	}

	base := fmt.Sprintf("%s://%s", u.Scheme, u.Host)
	now := time.Now()

	// --- Phase 1: probe common API paths concurrently ---
	probes := probeAPIPaths(ctx, base)
	soft404 := detectAPISoft404(ctx, base)

	var out []findings.Finding

	for _, p := range probes {
		if p.statusCode == 0 {
			continue
		}

		// Skip uninteresting 404/400 or soft-404 baseline
		if p.statusCode == 404 || p.statusCode == 400 {
			continue
		}
		if soft404.isSoft404(int64(len(p.bodySnip))) {
			continue
		}
		// Filter redirect-based soft-404s (301 to error pages)
		if p.headers != nil && soft404.isRedirectSoft404(p.headers.Get("Location")) {
			continue
		}

		// --- Spec detection ---
		if p.isSpec {
			sev, title := classifySpec(p)
			out = append(out, findings.Finding{
				ID:        fmt.Sprintf("api-spec-%s", sanitize(p.path)),
				Module:    "apiscanner",
				Target:    base,
				Severity:  sev,
				Title:     title,
				Evidence:  fmt.Sprintf("GET /%s -> %d, type=%s snippet=%q", p.path, p.statusCode, p.specType, truncate(p.bodySnip, 120)),
				Endpoint:  p.path,
				Timestamp: now,
			})
			continue
		}

		// --- GraphQL endpoint ---
		if isGraphQLPath(p.path) && p.statusCode == 200 {
			// Try introspection
			introspection := testGraphQLIntrospection(ctx, base, p.path)
			sev := findings.SeverityInfo
			title := "GraphQL endpoint found"
			evidence := fmt.Sprintf("POST /%s -> %d", p.path, p.statusCode)
			if introspection {
				sev = findings.SeverityHigh
				title = "GraphQL introspection enabled"
				evidence += " (introspection query succeeded — full schema exposed)"
			}
			out = append(out, findings.Finding{
				ID:        fmt.Sprintf("api-graphql-%s", sanitize(p.path)),
				Module:    "apiscanner",
				Target:    base,
				Severity:  sev,
				Title:     title,
				Evidence:  evidence,
				Endpoint:  p.path,
				Timestamp: now,
			})
			continue
		}

		// --- Actuator endpoints ---
		if isActuatorPath(p.path) && (p.statusCode == 200 || p.statusCode == 401) {
			sev := findings.SeverityMedium
			if strings.Contains(p.path, "env") || strings.Contains(p.path, "beans") {
				sev = findings.SeverityHigh
			}
			out = append(out, findings.Finding{
				ID:        fmt.Sprintf("api-actuator-%s", sanitize(p.path)),
				Module:    "apiscanner",
				Target:    base,
				Severity:  sev,
				Title:     "Spring Boot actuator endpoint found",
				Evidence:  fmt.Sprintf("GET /%s -> %d", p.path, p.statusCode),
				Endpoint:  p.path,
				Timestamp: now,
			})
			continue
		}

		// --- Auth endpoints ---
		if isAuthPath(p.path) && p.statusCode == 200 {
			out = append(out, findings.Finding{
				ID:        fmt.Sprintf("api-auth-%s", sanitize(p.path)),
				Module:    "apiscanner",
				Target:    base,
				Severity:  findings.SeverityLow,
				Title:     "API auth endpoint found",
				Evidence:  fmt.Sprintf("GET /%s -> %d — test for weak auth, rate limiting, enumeration", p.path, p.statusCode),
				Endpoint:  p.path,
				Timestamp: now,
			})
			continue
		}

		// --- Generic API endpoint ---
		sev := findings.SeverityInfo
		title := "API endpoint found"
		if p.statusCode == 200 && isDataPath(p.path) {
			sev = findings.SeverityLow
			title = "API data endpoint found"
		}
		out = append(out, findings.Finding{
			ID:        fmt.Sprintf("api-endpoint-%s", sanitize(p.path)),
			Module:    "apiscanner",
			Target:    base,
			Severity:  sev,
			Title:     title,
			Evidence:  fmt.Sprintf("GET /%s -> %d", p.path, p.statusCode),
			Endpoint:  p.path,
			Timestamp: now,
		})
	}

	// --- Phase 2: header analysis on discovered endpoints ---
	headerFindings := analyzeAPIHeaders(probes, base, now)
	out = append(out, headerFindings...)

	if len(out) == 0 {
		out = append(out, findings.Finding{
			ID:        "api-nothing-found",
			Module:    "apiscanner",
			Target:    base,
			Severity:  findings.SeverityInfo,
			Title:     "no API endpoints found",
			Evidence:  fmt.Sprintf("probed %d common API paths", len(commonAPIPaths)),
			Timestamp: now,
		})
	}

	return out, nil
}

func probeAPIPaths(ctx context.Context, base string) []apiProbe {
	client := &http.Client{
		Timeout: 8 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: false},
		},
	}

	type result struct {
		probe apiProbe
	}

	taskCh := make(chan string)
	resultCh := make(chan result)

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range taskCh {
				p := fetchAPIPath(ctx, client, base, path)
				resultCh <- result{probe: p}
				select {
				case <-time.After(30 * time.Millisecond):
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	go func() {
		defer close(taskCh)
		for _, p := range commonAPIPaths {
			select {
			case taskCh <- p:
			case <-ctx.Done():
				return
			}
		}
	}()

	go func() {
		wg.Wait()
		close(resultCh)
	}()

	var probes []apiProbe
	for r := range resultCh {
		probes = append(probes, r.probe)
	}
	return probes
}

func fetchAPIPath(ctx context.Context, client *http.Client, base, path string) apiProbe {
	target := fmt.Sprintf("%s/%s", base, path)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return apiProbe{path: path}
	}
	req.Header.Set("User-Agent", "goaudit/1.0")
	req.Header.Set("Accept", "application/json, text/html, */*")

	resp, err := client.Do(req)
	if err != nil {
		return apiProbe{path: path}
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	bodyStr := string(body)

	p := apiProbe{
		path:       path,
		method:     "GET",
		statusCode: resp.StatusCode,
		bodySnip:   bodyStr,
		headers:    resp.Header,
	}

	// Detect spec type
	ct := resp.Header.Get("Content-Type")
	lower := strings.ToLower(bodyStr)
	switch {
	case strings.Contains(lower, `"openapi"`) || strings.Contains(lower, `"swagger"`):
		p.isSpec = true
		if strings.Contains(lower, `"openapi"`) {
			p.specType = "openapi"
		} else {
			p.specType = "swagger"
		}
	case strings.Contains(ct, "json") && strings.Contains(lower, `"paths"`):
		p.isSpec = true
		p.specType = "openapi-like"
	}

	return p
}

func testGraphQLIntrospection(ctx context.Context, base, path string) bool {
	client := &http.Client{Timeout: 6 * time.Second}
	target := fmt.Sprintf("%s/%s", base, path)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target,
		strings.NewReader(graphqlIntrospectionQuery))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "goaudit/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		return false
	}
	_, hasData := result["data"]
	return hasData
}

func analyzeAPIHeaders(probes []apiProbe, base string, now time.Time) []findings.Finding {
	var out []findings.Finding
	seen := make(map[string]bool)

	for _, p := range probes {
		if p.statusCode != 200 || p.headers == nil {
			continue
		}
		ct := p.headers.Get("Content-Type")
		if !strings.Contains(ct, "json") {
			continue
		}

		// Check for missing API-specific security headers
		if p.headers.Get("X-Content-Type-Options") == "" && !seen["xcto"] {
			seen["xcto"] = true
			out = append(out, findings.Finding{
				ID:        "api-header-missing-xcto",
				Module:    "apiscanner",
				Target:    base,
				Severity:  findings.SeverityLow,
				Title:     "API endpoint missing X-Content-Type-Options",
				Evidence:  fmt.Sprintf("JSON endpoint /%s lacks X-Content-Type-Options: nosniff", p.path),
				Endpoint:  p.path,
				Timestamp: now,
			})
		}

		// CORS on API endpoints is more sensitive than on web pages
		acao := p.headers.Get("Access-Control-Allow-Origin")
		if acao == "*" && !seen["cors-api"] {
			seen["cors-api"] = true
			out = append(out, findings.Finding{
				ID:        "api-cors-wildcard",
				Module:    "apiscanner",
				Target:    base,
				Severity:  findings.SeverityHigh,
				Title:     "API endpoint has CORS wildcard origin",
				Evidence:  fmt.Sprintf("JSON endpoint /%s has Access-Control-Allow-Origin: * — any origin can read API responses", p.path),
				Endpoint:  p.path,
				Timestamp: now,
			})
		}
	}
	return out
}

func classifySpec(p apiProbe) (findings.Severity, string) {
	switch p.specType {
	case "openapi":
		return findings.SeverityMedium, "OpenAPI spec exposed"
	case "swagger":
		return findings.SeverityMedium, "Swagger spec exposed"
	default:
		return findings.SeverityLow, "API spec/docs exposed"
	}
}

func isGraphQLPath(path string) bool {
	return strings.Contains(strings.ToLower(path), "graphql") ||
		strings.Contains(strings.ToLower(path), "graphiql")
}

func isActuatorPath(path string) bool {
	return strings.HasPrefix(path, "actuator")
}

func isAuthPath(path string) bool {
	lower := strings.ToLower(path)
	for _, kw := range []string{"auth", "login", "token", "register", "oauth"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func isDataPath(path string) bool {
	lower := strings.ToLower(path)
	for _, kw := range []string{"user", "account", "admin", "config", "setting", "profile", "me"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func sanitize(path string) string {
	r := strings.NewReplacer("/", "-", ".", "-", "_", "-")
	return r.Replace(path)
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

type apiSoft404 struct {
	// 200-based soft-404 detection
	has200       bool
	baselineSize int64
	// redirect-based soft-404 detection
	hasRedirect     bool
	redirectTargets []string
}

func detectAPISoft404(ctx context.Context, base string) apiSoft404 {
	var bl apiSoft404

	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// Probe several DIFFERENTLY-SHAPED fake paths, not just random
	// alphanumeric strings of the same shape.
	ts := time.Now().UnixNano()
	probePaths := []string{
		fmt.Sprintf("api/_goaudit_s404_%d_a", ts),
		fmt.Sprintf("api/.goaudit_s404_%d_b", ts),
		fmt.Sprintf("api/_goaudit_s404_%d_c.php", ts),
		fmt.Sprintf("api/_goaudit_s404_%d_d/nested", ts),
	}

	redirectTargetSet := make(map[string]bool)
	for _, randPath := range probePaths {
		target := fmt.Sprintf("%s/%s", base, randPath)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "goaudit/1.0")
		req.Header.Set("Accept", "application/json, text/html, */*")

		resp, err := client.Do(req)
		if err != nil {
			continue
		}

		switch {
		case resp.StatusCode == http.StatusOK:
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
			bl.has200 = true
			bl.baselineSize = int64(len(body))
		case resp.StatusCode == http.StatusMovedPermanently ||
			resp.StatusCode == http.StatusFound ||
			resp.StatusCode == http.StatusTemporaryRedirect ||
			resp.StatusCode == http.StatusPermanentRedirect:
			loc := resp.Header.Get("Location")
			if loc != "" {
				redirectTargetSet[loc] = true
			}
		}
		resp.Body.Close()
	}

	if len(redirectTargetSet) > 0 {
		bl.hasRedirect = true
		for t := range redirectTargetSet {
			bl.redirectTargets = append(bl.redirectTargets, t)
		}
	}

	return bl
}

func (b apiSoft404) isSoft404(size int64) bool {
	if !b.has200 {
		return false
	}
	diff := size - b.baselineSize
	if diff < 0 {
		diff = -diff
	}
	tolerance := b.baselineSize / 10
	if tolerance < 50 {
		tolerance = 50
	}
	return diff <= tolerance
}

func (b apiSoft404) isRedirectSoft404(redirectTarget string) bool {
	if !b.hasRedirect || redirectTarget == "" {
		return false
	}
	for _, t := range b.redirectTargets {
		if redirectTarget == t {
			return true
		}
	}
	return false
}