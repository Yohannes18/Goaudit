package findings

import (
	"fmt"
	"strings"
	"time"
)

type Severity int

const (
	SeverityUnknown Severity = iota
	SeverityInfo
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

func (s Severity) String() string {
	switch s {
	case SeverityInfo:
		return "INFO"
	case SeverityLow:
		return "LOW"
	case SeverityMedium:
		return "MEDIUM"
	case SeverityHigh:
		return "HIGH"
	case SeverityCritical:
		return "CRITICAL"
	default:
		return "UNKNOWN"
	}
}

type Finding struct {
	ID        string
	Module    string
	Target    string
	Severity  Severity
	Title     string
	Evidence  string
	Timestamp time.Time

	// Port and Endpoint are optional context used by the dedup key.
	// Modules that don't deal in ports/endpoints (like recon's DNS
	// checks) can leave these blank.
	Port     string
	Endpoint string
}

// dedupKey builds the merge key from section 4.3:
// (target + finding-type + port + endpoint).
// "finding-type" uses Title, since that's the closest stable label
// a Finding currently carries that identifies *what* was found,
// independent of which module found it or what the evidence text says.
func dedupKey(f Finding) string {
	return strings.Join([]string{f.Target, f.Title, f.Port, f.Endpoint}, "|")
}

// Dedup merges Findings that share the same (target, type, port, endpoint)
// key. The first occurrence is kept; if a later duplicate carries a higher
// severity, the kept Finding's severity is upgraded — so a module that
// found something INFO-level isn't allowed to hide a HIGH-level finding
// of the same thing detected by another module.
func Dedup(in []Finding) []Finding {
	seen := make(map[string]int) // key -> index in out
	var out []Finding

	for _, f := range in {
		key := dedupKey(f)
		if idx, ok := seen[key]; ok {
			if f.Severity > out[idx].Severity {
				out[idx].Severity = f.Severity
			}
			continue
		}
		seen[key] = len(out)
		out = append(out, f)
	}
	return out
}

// severityRule is one entry in the declarative rule table from section 4.6.
// Match is intentionally simple (substring match on Title) for now —
// good enough for the rules we have today, and easy to extend later
// without changing the calling code.
type severityRule struct {
	titleContains string
	severity      Severity
}

// rules is the single place severity logic lives, per section 4.6.
// Add new rules here as new modules/checks are built — do not hardcode
// severity inside individual modules.
var rules = []severityRule{
	{titleContains: "HTTP request failed", severity: SeverityInfo},
	{titleContains: "record lookup failed", severity: SeverityInfo},
	{titleContains: "records found", severity: SeverityInfo},
	{titleContains: "HTTP headers grabbed", severity: SeverityInfo},

	// Portscan: an open port alone is not inherently a vulnerability —
	// it's a fact worth knowing. Specific risky services get bumped
	// higher; everything else defaults to LOW. This list is intentionally
	// ordered most-specific-first since ApplySeverity stops at the first
	// match.
	{titleContains: "open TCP port found, banner", severity: SeverityLow}, // banner-grabbed = more exposure surface than silent port
	{titleContains: "open TCP port found", severity: SeverityInfo},
	{titleContains: "no open ports found", severity: SeverityInfo},

	// Examples for future modules (not active yet, just documenting shape):
	// {titleContains: "missing HSTS", severity: SeverityLow},
	// {titleContains: "CORS wildcard with credentials", severity: SeverityHigh},
	// {titleContains: "exposed admin panel", severity: SeverityMedium},
	// Vulncheck: severity is set directly by parseSeverity() from the
	// JSON rule file, so these are fallback rules only for anything
	// that slips through as Unknown.
	{titleContains: "Missing HSTS", severity: SeverityLow},
	{titleContains: "Missing Content-Security-Policy", severity: SeverityMedium},
	{titleContains: "Missing X-Content-Type-Options", severity: SeverityLow},
	{titleContains: "Missing X-Frame-Options", severity: SeverityLow},
	{titleContains: "Server version disclosed", severity: SeverityLow},
	{titleContains: "CORS wildcard with credentials", severity: SeverityCritical},
	{titleContains: "CORS origin reflection with credentials allowed", severity: SeverityCritical},
	{titleContains: "CORS arbitrary origin reflection detected", severity: SeverityMedium},
	{titleContains: "CORS wildcard origin", severity: SeverityMedium},
	{titleContains: "subdomains discovered", severity: SeverityInfo},
	{titleContains: "Wayback Machine lookup failed", severity: SeverityInfo},
	{titleContains: "Laravel Ignition debug mode", severity: SeverityHigh},
	{titleContains: "Django debug page", severity: SeverityHigh},
	{titleContains: "Spring Boot Whitelabel Error Page", severity: SeverityMedium},
	{titleContains: "ASP.NET stack trace", severity: SeverityHigh},
	{titleContains: "MySQL syntax error", severity: SeverityHigh},
	{titleContains: "PostgreSQL query error", severity: SeverityHigh},
	{titleContains: "vulncheck HTTP fetch failed", severity: SeverityInfo},
	// Webprobe
	{titleContains: "webprobe HTTP fetch failed", severity: SeverityInfo},
	{titleContains: "HTTP redirect chain observed", severity: SeverityInfo},
	{titleContains: "HTTP response fingerprint", severity: SeverityInfo},
	{titleContains: "WAF detected", severity: SeverityInfo},
	{titleContains: "TLS version negotiated", severity: SeverityInfo},
	{titleContains: "TLS certificate valid", severity: SeverityInfo},
	{titleContains: "TLS certificate EXPIRED", severity: SeverityHigh},
	{titleContains: "TLS certificate expiring soon", severity: SeverityHigh},
	{titleContains: "TLS certificate expiring within 30 days", severity: SeverityMedium},
	{titleContains: "Weak TLS version", severity: SeverityHigh},
	{titleContains: "TLS probe failed", severity: SeverityInfo},
	{titleContains: "Technology disclosed", severity: SeverityInfo},
	{titleContains: "Deprecated TLS version in use", severity: SeverityMedium},
	{titleContains: "Weak TLS version in use (TLS 1.0)", severity: SeverityHigh},
	{titleContains: "Critically outdated TLS/SSL version", severity: SeverityCritical},
	{titleContains: "Self-signed TLS certificate", severity: SeverityMedium},
	{titleContains: "TLS certificate hostname mismatch", severity: SeverityMedium},
	{titleContains: "detected via session cookie", severity: SeverityInfo},
	{titleContains: "Cookie missing Secure flag", severity: SeverityMedium},
	{titleContains: "Cookie missing HttpOnly flag", severity: SeverityMedium},
	// Dirscan
	{titleContains: "high-value path exposed", severity: SeverityHigh},
	{titleContains: "sensitive path accessible", severity: SeverityMedium},
	{titleContains: "auth-protected path found", severity: SeverityLow},
	{titleContains: "forbidden path found", severity: SeverityLow},
	{titleContains: "directory/file found", severity: SeverityInfo},
	{titleContains: "path redirects", severity: SeverityInfo},
	{titleContains: "no interesting paths found", severity: SeverityInfo},
	// API scanner
	{titleContains: "OpenAPI spec exposed", severity: SeverityMedium},
	{titleContains: "Swagger spec exposed", severity: SeverityMedium},
	{titleContains: "API spec/docs exposed", severity: SeverityLow},
	{titleContains: "GraphQL introspection enabled", severity: SeverityHigh},
	{titleContains: "GraphQL endpoint found", severity: SeverityInfo},
	{titleContains: "Spring Boot actuator endpoint found", severity: SeverityMedium},
	{titleContains: "API auth endpoint found", severity: SeverityLow},
	{titleContains: "API data endpoint found", severity: SeverityLow},
	{titleContains: "API endpoint found", severity: SeverityInfo},
	{titleContains: "API endpoint has CORS wildcard", severity: SeverityHigh},
	{titleContains: "API endpoint missing X-Content-Type-Options", severity: SeverityLow},
	{titleContains: "no API endpoints found", severity: SeverityInfo},
}

// ApplySeverity walks the Findings and assigns a severity from the rule
// table to any Finding still at SeverityUnknown. Findings that already
// have an explicit severity (set deliberately by a module) are left alone.
func ApplySeverity(in []Finding) []Finding {
	for i, f := range in {
		if f.Severity != SeverityUnknown {
			continue
		}
		for _, r := range rules {
			if strings.Contains(f.Title, r.titleContains) {
				in[i].Severity = r.severity
				break
			}
		}
	}
	return in
}

// Process runs the standard post-processing pipeline a ScanRun's raw
// results should go through before being handed to the output layer:
// severity assignment first, then dedup (so the merge in Dedup sees
// real severities, not all-Unknown).
func Process(in []Finding) []Finding {
	withSeverity := ApplySeverity(in)
	return Dedup(withSeverity)
}

// Summary is a quick count-by-severity helper, useful for terminal output
// and will be reused by the Report struct in Phase 5 (section 4.7).
func Summary(in []Finding) string {
	counts := make(map[Severity]int)
	for _, f := range in {
		counts[f.Severity]++
	}
	return fmt.Sprintf("CRITICAL=%d HIGH=%d MEDIUM=%d LOW=%d INFO=%d UNKNOWN=%d",
		counts[SeverityCritical], counts[SeverityHigh], counts[SeverityMedium],
		counts[SeverityLow], counts[SeverityInfo], counts[SeverityUnknown])
}