package chainbuilder

import (
	"fmt"
	"strings"

	"github.com/yohannes18/goaudit/internal/attacksurface"
	"github.com/yohannes18/goaudit/internal/findings"
)

// Build evaluates all chain rules against a finished finding set +
// attack surface, returning any chains whose preconditions matched.
// Each rule is a simple Go function — no DAG engine, no dependency
// resolver. That complexity isn't earned yet; these 6 rules cover
// what goaudit can currently detect, and a simple function-per-rule
// approach is easier to verify correctly than a generic rule engine
// would be at this stage.
func Build(target string, fs []findings.Finding, surface attacksurface.AttackSurface) []AttackChain {
	var chains []AttackChain

	if c := corsCredentialChain(target, surface); c != nil {
		chains = append(chains, *c)
	}
	if c := graphqlIntrospectionChain(target, fs, surface); c != nil {
		chains = append(chains, *c)
	}
	if c := sensitiveFileChain(target, fs, surface); c != nil {
		chains = append(chains, *c)
	}
	if c := tlsAuthChain(target, surface); c != nil {
		chains = append(chains, *c)
	}
	if c := cookieAuthChain(target, surface); c != nil {
		chains = append(chains, *c)
	}
	if c := adminSurfaceChain(target, fs, surface); c != nil {
		chains = append(chains, *c)
	}

	return chains
}

func findRefs(fs []findings.Finding, titleContains string) []string {
	var refs []string
	for _, f := range fs {
		if strings.Contains(strings.ToLower(f.Title), strings.ToLower(titleContains)) {
			refs = append(refs, f.ID)
		}
	}
	return refs
}

// --- Chain 1: CORS wildcard/credentials + auth surface ---
func corsCredentialChain(target string, s attacksurface.AttackSurface) *AttackChain {
	if !s.CORSWildcard || !s.HasLogin {
		return nil
	}
	return &AttackChain{
		ID:       "cors-auth-exposure",
		Name:     "CORS Misconfiguration Combined With Authentication Surface",
		Severity: findings.SeverityHigh,
		RiskNote: "A permissive CORS policy on a site with real login/auth endpoints means cross-origin requests may be able to read authenticated responses if a victim visits a malicious page while logged in.",
		Steps: []ChainStep{
			{
				Order:        1,
				Title:        "CORS policy allows broad cross-origin access",
				Description:  "vulncheck/apiscanner detected a permissive Access-Control-Allow-Origin policy.",
				ChecklistRef: "N/A — this class of finding is auto-detected, not on the manual checklist",
			},
			{
				Order:        2,
				Title:        fmt.Sprintf("Application has %d real authentication endpoint(s)", len(s.AuthEndpoints)),
				Description:  fmt.Sprintf("Auth endpoints found: %v — combined with the CORS finding above, this is worth manual verification of whether credentialed cross-origin requests actually succeed.", s.AuthEndpoints),
				ChecklistRef: "auth-01",
			},
		},
	}
}

// --- Chain 2: GraphQL introspection + broad surface ---
func graphqlIntrospectionChain(target string, fs []findings.Finding, s attacksurface.AttackSurface) *AttackChain {
	if !s.GraphQLIntrospection {
		return nil
	}
	return &AttackChain{
		ID:       "graphql-schema-exposure",
		Name:     "GraphQL Schema Disclosure",
		Severity: findings.SeverityHigh,
		RiskNote: "A fully introspectable GraphQL schema hands an attacker the complete map of every query, mutation, and field name the API supports — turning blind API testing into targeted testing.",
		Steps: []ChainStep{
			{
				Order:        1,
				Title:        "GraphQL introspection is enabled",
				Description:  "apiscanner confirmed the introspection query succeeded, meaning the full schema is retrievable.",
				FindingRefs:  findRefs(fs, "introspection"),
				ChecklistRef: "api-01",
			},
			{
				Order:        2,
				Title:        fmt.Sprintf("Target has %d discovered HTTP endpoint(s) for additional context", len(s.HTTPEndpoints)),
				Description:  "A disclosed schema combined with a broad endpoint surface increases the value of the disclosure — worth reviewing the schema manually for sensitive type/field names (e.g. anything resembling user PII, admin operations, or internal-only mutations).",
				ChecklistRef: "api-02",
			},
		},
	}
}

// --- Chain 3: downloadable sensitive file + active surface ---
func sensitiveFileChain(target string, fs []findings.Finding, s attacksurface.AttackSurface) *AttackChain {
	if len(s.SensitiveFilesExposed) == 0 {
		return nil
	}
	return &AttackChain{
		ID:       "sensitive-file-exposure",
		Name:     "Downloadable Sensitive File On Active Application",
		Severity: findings.SeverityCritical,
		RiskNote: "A genuinely downloadable sensitive file (not just present-but-blocked) alongside a real API/auth surface means whatever it contains could directly compromise the rest of what's been mapped.",
		Steps: []ChainStep{
			{
				Order:        1,
				Title:        fmt.Sprintf("%d sensitive file(s) confirmed downloadable", len(s.SensitiveFilesExposed)),
				Description:  fmt.Sprintf("Files: %v — this needs manual review of contents (credentials, source code, config values).", s.SensitiveFilesExposed),
				FindingRefs:  findRefs(fs, "high-value path exposed"),
				ChecklistRef: "N/A — reviewing file contents is standard evidence handling, not on the injection-class checklist",
			},
		},
	}
}

// --- Chain 4: weak/missing TLS + auth surface ---
func tlsAuthChain(target string, s attacksurface.AttackSurface) *AttackChain {
	if (!s.MissingHSTS && !s.WeakTLS) || !s.HasLogin {
		return nil
	}
	reason := "missing HSTS"
	if s.WeakTLS {
		reason = "weak TLS configuration"
	}
	return &AttackChain{
		ID:       "tls-auth-exposure",
		Name:     "TLS Hardening Gap On Authenticated Application",
		Severity: findings.SeverityMedium,
		RiskNote: fmt.Sprintf("%s on a target with real login endpoints means connections carrying credentials are more exposed to downgrade/interception risk than the isolated TLS finding alone suggests.", reason),
		Steps: []ChainStep{
			{Order: 1, Title: "TLS hardening gap detected", Description: reason, ChecklistRef: "N/A — auto-detected"},
			{Order: 2, Title: "Authentication endpoints present", Description: fmt.Sprintf("%v", s.AuthEndpoints), ChecklistRef: "auth-01"},
		},
	}
}

// --- Chain 5: insecure cookies + auth surface ---
func cookieAuthChain(target string, s attacksurface.AttackSurface) *AttackChain {
	if !s.InsecureCookies || !s.HasLogin {
		return nil
	}
	return &AttackChain{
		ID:       "cookie-auth-exposure",
		Name:     "Insecure Session Cookies On Authenticated Application",
		Severity: findings.SeverityMedium,
		RiskNote: "Missing Secure/HttpOnly flags on a site with real login endpoints means session tokens are more exposed to theft (via network interception or XSS-style access) than the isolated cookie finding alone suggests.",
		Steps: []ChainStep{
			{Order: 1, Title: "Session cookies missing security flags", ChecklistRef: "N/A — auto-detected"},
			{Order: 2, Title: "Authentication endpoints present", Description: fmt.Sprintf("%v", s.AuthEndpoints), ChecklistRef: "auth-01"},
		},
	}
}

// --- Chain 6: admin surface exposure ---
func adminSurfaceChain(target string, fs []findings.Finding, s attacksurface.AttackSurface) *AttackChain {
	adminRefs := findRefs(fs, "admin")
	if len(adminRefs) == 0 {
		return nil
	}
	return &AttackChain{
		ID:       "admin-surface-exposure",
		Name:     "Administrative Surface Discovered",
		Severity: findings.SeverityMedium,
		RiskNote: "One or more admin-pattern endpoints were found accessible. Worth manually verifying whether these require proper authentication/authorization, and whether privilege escalation or IDOR checks apply — see checklist.",
		Steps: []ChainStep{
			{
				Order:        1,
				Title:        fmt.Sprintf("%d admin-pattern finding(s) discovered", len(adminRefs)),
				FindingRefs:  adminRefs,
				ChecklistRef: "idor-01",
			},
		},
	}
}
