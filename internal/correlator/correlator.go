package correlator

import (
	"fmt"
	"time"

	"github.com/yohannes18/goaudit/internal/attacksurface"
	"github.com/yohannes18/goaudit/internal/findings"
)

// Correlate runs after dedup/severity (findings.Process) and after
// attacksurface.Build. It looks for meaningful COMBINATIONS of findings
// that are individually low-signal but collectively higher-risk, and
// appends composite findings describing the combination. It never
// removes or mutates existing findings — only adds new ones referencing
// what triggered them, so the underlying evidence stays intact and
// auditable.
func Correlate(target string, in []findings.Finding, surface attacksurface.AttackSurface) []findings.Finding {
	now := time.Now()
	out := in

	// Rule 1: CORS wildcard + a real auth endpoint present.
	// A wildcard CORS policy is MEDIUM on its own (vulncheck/apiscanner
	// already flag it), but if the target also has a login/auth endpoint,
	// the practical risk is credential/session data readable cross-origin.
	if surface.CORSWildcard && surface.HasLogin {
		out = append(out, findings.Finding{
			ID:        "correlated-cors-auth",
			Module:    "correlator",
			Target:    target,
			Severity:  findings.SeverityHigh,
			Title:     "CORS wildcard combined with authentication endpoint",
			Evidence:  fmt.Sprintf("CORS wildcard origin detected alongside %d auth endpoint(s): %v — cross-origin requests may be able to read authenticated responses", len(surface.AuthEndpoints), surface.AuthEndpoints),
			Timestamp: now,
		})
	}

	// Rule 2: insecure cookies + a login endpoint present.
	// Missing Secure/HttpOnly is LOW on its own, but on a site with an
	// actual login flow it means session tokens are more exposed to
	// theft (XSS-readable, sent over plaintext channels if Secure missing).
	if surface.InsecureCookies && surface.HasLogin {
		out = append(out, findings.Finding{
			ID:        "correlated-cookie-auth",
			Module:    "correlator",
			Target:    target,
			Severity:  findings.SeverityMedium,
			Title:     "Insecure cookie flags combined with authentication endpoint",
			Evidence:  "cookies missing Secure/HttpOnly flags were found alongside a login/auth endpoint — session tokens are more exposed to theft than the isolated cookie finding alone suggests",
			Timestamp: now,
		})
	}

	// Rule 3: GraphQL introspection enabled + broad HTTP endpoint surface.
	// Introspection alone is HIGH (already flagged by apiscanner). If the
	// target also has a wide endpoint surface, the practical impact of
	// the schema disclosure (attacker now knows every field/mutation
	// name to target) is larger.
	if surface.GraphQLIntrospection && len(surface.HTTPEndpoints) >= 5 {
		out = append(out, findings.Finding{
			ID:        "correlated-graphql-surface",
			Module:    "correlator",
			Target:    target,
			Severity:  findings.SeverityHigh,
			Title:     "GraphQL introspection enabled on a target with broad endpoint surface",
			Evidence:  fmt.Sprintf("GraphQL schema disclosure combined with %d discovered HTTP endpoints — attacker has full API map plus GraphQL schema for targeted follow-up testing", len(surface.HTTPEndpoints)),
			Timestamp: now,
		})
	}

	// Rule 4: weak/missing TLS hardening + a login endpoint present.
	// Missing HSTS or weak TLS is INFO/HIGH depending on the specific
	// finding, but combined with an actual login flow it's a stronger
	// signal — credentials could be exposed to downgrade/MITM attacks.
	if (surface.MissingHSTS || surface.WeakTLS) && surface.HasLogin {
		reason := "missing HSTS"
		if surface.WeakTLS {
			reason = "weak TLS configuration"
		}
		out = append(out, findings.Finding{
			ID:        "correlated-tls-auth",
			Module:    "correlator",
			Target:    target,
			Severity:  findings.SeverityMedium,
			Title:     "TLS hardening gap combined with authentication endpoint",
			Evidence:  fmt.Sprintf("%s detected on a target with a login/auth endpoint — connections carrying credentials are more exposed than the isolated TLS finding alone suggests", reason),
			Timestamp: now,
		})
	}

	// Rule 5: many open ports + web server present.
	// A wide-open port surface (5+ non-web ports open) alongside a web
	// application suggests the host itself, not just the app, deserves
	// a closer look — this bumps visibility, doesn't imply exploitation.
	nonWebPorts := 0
	for _, p := range surface.OpenPorts {
		if p != "80" && p != "443" && p != "8080" && p != "8443" {
			nonWebPorts++
		}
	}
	if nonWebPorts >= 5 && len(surface.HTTPEndpoints) > 0 {
		out = append(out, findings.Finding{
			ID:        "correlated-wide-surface",
			Module:    "correlator",
			Target:    target,
			Severity:  findings.SeverityMedium,
			Title:     "Wide network attack surface alongside active web application",
			Evidence:  fmt.Sprintf("%d non-web ports open plus an active web app with %d endpoints — host-level exposure warrants review beyond the web application alone", nonWebPorts, len(surface.HTTPEndpoints)),
			Timestamp: now,
		})
	}

	// Rule 6: any genuinely downloadable sensitive file (.env, config, backup, db dump — 200 status, not just present-but-blocked) is
	// severe on its own (dirscan already flags it high-value), but
	// combined with a real API/auth surface it means source code or
	// credentials found in that file could directly compromise the
	// rest of what's been mapped. This is the highest-confidence
	// composite finding goaudit can produce.
	if len(surface.SensitiveFilesExposed) > 0 && (surface.HasLogin || len(surface.HTTPEndpoints) > 0) {
		out = append(out, findings.Finding{
			ID:        "correlated-sensitive-file-surface",
			Module:    "correlator",
			Target:    target,
			Severity:  findings.SeverityCritical,
			Title:     "Downloadable sensitive file combined with active application surface",
			Evidence: fmt.Sprintf("%d directly downloadable sensitive file(s) found (%v) on a target with an active API/auth surface — credentials or source code in these files could directly compromise the rest of the mapped surface",
				len(surface.SensitiveFilesExposed), surface.SensitiveFilesExposed),
			Timestamp: now,
		})
	}

	return out
}