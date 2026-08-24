package attacksurface

import (
	"strings"

	"github.com/yohannes18/goaudit/internal/findings"
)

// AttackSurface is a structured, cross-module summary of what a target
// actually exposes, derived from the finished finding set of a scan.
// It exists so severity and correlation logic can reason about context
// ("this is the login endpoint") instead of only single findings in
// isolation.
type AttackSurface struct {
	OpenPorts      []string
	HTTPEndpoints  []string
	AuthEndpoints  []string
	TechStack      []string
	HasLogin       bool
	HasGraphQL     bool
	GraphQLIntrospection bool
	CORSWildcard   bool
	MissingHSTS    bool
	WeakTLS        bool
	InsecureCookies bool
	SensitiveFilesExposed []string // downloadable (200), not just 403-blocked
	SensitiveFilesBlocked []string // exist but return 403 — present, not exposed
}

// Build inspects a finished finding set and derives the attack surface. This is intentionally string/field-matching based (Title/Evidence/Port/
// Endpoint) rather than requiring module changes — it reads what modules
// already report rather than asking them to report differently.
func Build(in []findings.Finding) AttackSurface {
	var s AttackSurface
	seenPort := make(map[string]bool)
	seenEndpoint := make(map[string]bool)
	seenTech := make(map[string]bool)

	for _, f := range in {
		if f.Port != "" && !seenPort[f.Port] {
			seenPort[f.Port] = true
			s.OpenPorts = append(s.OpenPorts, f.Port)
		}
		if f.Endpoint != "" && !seenEndpoint[f.Endpoint] {
			seenEndpoint[f.Endpoint] = true
			s.HTTPEndpoints = append(s.HTTPEndpoints, f.Endpoint)
		}

		title := f.Title
		lowerTitle := strings.ToLower(title)
		lowerEvidence := strings.ToLower(f.Evidence)

		switch {
		case f.Module == "apiscanner" && strings.Contains(lowerTitle, "auth endpoint"):
			s.HasLogin = true
			if f.Endpoint != "" {
				s.AuthEndpoints = append(s.AuthEndpoints, f.Endpoint)
			}
		case f.Module == "dirscan" && strings.Contains(lowerTitle, "high-value path exposed"):
			s.SensitiveFilesExposed = append(s.SensitiveFilesExposed, f.Endpoint)
		case f.Module == "dirscan" && strings.Contains(lowerTitle, "forbidden path found"):
			s.SensitiveFilesBlocked = append(s.SensitiveFilesBlocked, f.Endpoint)
		case strings.Contains(lowerTitle, "graphql"):
			s.HasGraphQL = true
			if strings.Contains(lowerTitle, "introspection enabled") {
				s.GraphQLIntrospection = true
			}
		case strings.Contains(lowerTitle, "cors wildcard"):
			s.CORSWildcard = true
		case strings.Contains(lowerTitle, "missing hsts"):
			s.MissingHSTS = true
		case strings.Contains(lowerTitle, "weak tls"):
			s.WeakTLS = true
		case strings.Contains(lowerTitle, "cookie missing"):
			s.InsecureCookies = true
		case strings.Contains(lowerTitle, "technology disclosed"),
			strings.Contains(lowerTitle, "detected via session cookie"):
			if !seenTech[lowerEvidence] {
				seenTech[lowerEvidence] = true
				s.TechStack = append(s.TechStack, f.Evidence)
			}
		}
	}

	return s
}