package webprobe

import (
	"regexp"
	"strings"
	"time"

	"github.com/yohannes18/goaudit/internal/findings"
)

// errorSignature is one recognizable error/debug pattern that can leak
// framework, language, or query details when a server mishandles an
// error condition. Passive: only looks at response bodies already
// fetched during the normal probe, sends no additional requests.
type errorSignature struct {
	title    string
	pattern  *regexp.Regexp
	severity findings.Severity
}

var errorSignatures = []errorSignature{
	{
		title:    "SQL error disclosed in response",
		pattern:  regexp.MustCompile(`(?i)(sql syntax.*mysql|warning.*mysqli|unclosed quotation mark|quoted string not properly terminated|pg_query\(\)|ORA-\d{5}|SQLSTATE\[)`),
		severity: findings.SeverityHigh,
	},
	{
		title:    "Stack trace disclosed in response",
		pattern:  regexp.MustCompile(`(?i)(stack trace:|traceback \(most recent call last\)|at [\w.$]+\([\w]+\.java:\d+\)|System\.Exception|Fatal error:.*on line \d+)`),
		severity: findings.SeverityMedium,
	},
	{
		title:    "Framework debug page disclosed",
		pattern:  regexp.MustCompile(`(?i)(whoops!? there was an error|django (debug|traceback)|this page is showing.*because.*debug.*true|werkzeug debugger|rails.*application trace|symfony.*exception)`),
		severity: findings.SeverityHigh,
	},
	{
		title:    "Java exception disclosed in response",
		pattern:  regexp.MustCompile(`(?i)(java\.lang\.[a-z]+exception|java\.sql\.sqlexception|org\.springframework\.[\w.]+exception)`),
		severity: findings.SeverityMedium,
	},
}

// detectErrorPatterns scans a response body for known error/debug
// signatures. bodySample should be a reasonably-sized snippet (a few KB
// is enough — these signatures tend to appear early in error pages),
// not the full body, to keep this cheap.
func detectErrorPatterns(bodySample, target string, now time.Time) []findings.Finding {
	var out []findings.Finding
	seen := make(map[string]bool)

	for _, sig := range errorSignatures {
		if seen[sig.title] {
			continue
		}
		if match := sig.pattern.FindString(bodySample); match != "" {
			seen[sig.title] = true
			out = append(out, findings.Finding{
				ID:        "webprobe-errorpattern-" + sanitizeTitle(sig.title),
				Module:    "webprobe",
				Target:    target,
				Severity:  sig.severity,
				Title:     sig.title,
				Evidence:  "matched pattern in response body: " + truncateMatch(match, 150),
				Timestamp: now,
			})
		}
	}
	return out
}

func sanitizeTitle(s string) string {
	r := strings.NewReplacer(" ", "-", "/", "-")
	return strings.ToLower(r.Replace(s))
}

func truncateMatch(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}