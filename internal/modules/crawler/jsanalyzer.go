package crawler

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"time"

	"github.com/yohannes18/goaudit/internal/findings"
)

// endpointPattern looks for quoted string literals that look like API
// paths — a common way frontend JS embeds backend routes.
var endpointPattern = regexp.MustCompile(`["'](\/(?:api|v1|v2|v3|graphql|admin|internal)[a-zA-Z0-9_\-\/]{0,60})["']`)

// secretSignature is one recognizable pattern for an accidentally
// hardcoded credential/key in client-side JS. Passive: only regex
// matching against already-fetched JS text, no requests sent using
// any matched value.
type secretSignature struct {
	title    string
	pattern  *regexp.Regexp
	severity findings.Severity
}

var secretSignatures = []secretSignature{
	{"AWS Access Key ID exposed in JavaScript", regexp.MustCompile(`AKIA[0-9A-Z]{16}`), findings.SeverityCritical},
	{"Google API key exposed in JavaScript", regexp.MustCompile(`AIza[0-9A-Za-z\-_]{35}`), findings.SeverityHigh},
	{"Slack token exposed in JavaScript", regexp.MustCompile(`xox[baprs]-[0-9A-Za-z-]{10,}`), findings.SeverityHigh},
	{"Possible JWT exposed in JavaScript", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`), findings.SeverityMedium},
	{"Possible hardcoded secret/API key in JavaScript", regexp.MustCompile(`(?i)(api[_-]?key|secret|token|password)["']?\s*[:=]\s*["'][A-Za-z0-9\-_]{16,}["']`), findings.SeverityMedium},
}

func analyzeJS(body, jsURL, target string, now time.Time) []findings.Finding {
	var out []findings.Finding

	// Endpoints referenced in JS — informational, expands the mapped
	// API surface beyond what apiscanner's wordlist alone would find.
	matches := endpointPattern.FindAllStringSubmatch(body, -1)
	seen := map[string]bool{}
	var endpoints []string
	for _, m := range matches {
		if len(m) > 1 && !seen[m[1]] {
			seen[m[1]] = true
			endpoints = append(endpoints, m[1])
		}
	}
	if len(endpoints) > 0 {
		out = append(out, findings.Finding{
			ID:        "crawler-js-endpoints-" + shortHash(jsURL),
			Module:    "crawler",
			Target:    target,
			Severity:  findings.SeverityLow,
			Title:     "API endpoints referenced in JavaScript",
			Evidence:  fmt.Sprintf("found in %s: %v", jsURL, truncateStrList(endpoints, 15)),
			Endpoint:  jsURL,
			Timestamp: now,
		})
	}

	// Hardcoded secrets — the value is redacted in the evidence string;
	// goaudit's own report should not become a second place a leaked
	// key ends up printed in full.
	for _, sig := range secretSignatures {
		if m := sig.pattern.FindString(body); m != "" {
			out = append(out, findings.Finding{
				ID:        "crawler-js-secret-" + shortHash(jsURL+sig.title),
				Module:    "crawler",
				Target:    target,
				Severity:  sig.severity,
				Title:     sig.title,
				Evidence:  fmt.Sprintf("found in %s — matched value (redacted): %s", jsURL, redact(m)),
				Endpoint:  jsURL,
				Timestamp: now,
			})
		}
	}

	return out
}

// redact shows just enough of a matched secret to confirm the finding
// is real without printing the full usable credential in the report.
func redact(s string) string {
	if len(s) <= 10 {
		return "[redacted]"
	}
	return s[:6] + "..." + s[len(s)-4:] + fmt.Sprintf(" (%d chars)", len(s))
}

func shortHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])[:10]
}