package chainbuilder

import (
	"testing"

	"github.com/yohannes18/goaudit/internal/attacksurface"
	"github.com/yohannes18/goaudit/internal/findings"
)

func TestBuildAttackChains(t *testing.T) {
	testFindings := []findings.Finding{
		{
			ID:       "f1",
			Module:   "apiscanner",
			Target:   "https://example.com",
			Severity: findings.SeverityHigh,
			Title:    "GraphQL introspection enabled",
		},
		{
			ID:       "f2",
			Module:   "dirscan",
			Target:   "https://example.com",
			Severity: findings.SeverityHigh,
			Title:    "high-value path exposed",
		},
		{
			ID:       "f3",
			Module:   "apiscanner",
			Target:   "https://example.com",
			Severity: findings.SeverityMedium,
			Title:    "admin-pattern API endpoint found",
		},
	}

	surface := attacksurface.AttackSurface{
		CORSWildcard:          true,
		HasLogin:              true,
		AuthEndpoints:         []string{"/api/v1/login"},
		GraphQLIntrospection:  true,
		HTTPEndpoints:         []string{"/api/v1/users", "/api/v1/admin"},
		SensitiveFilesExposed: []string{"/.git/config"},
		MissingHSTS:           true,
		WeakTLS:               true,
		InsecureCookies:       true,
	}

	chains := Build("https://example.com", testFindings, surface)
	if len(chains) == 0 {
		t.Fatalf("expected attack chains to be identified, got 0")
	}

	chainIDs := make(map[string]bool)
	for _, c := range chains {
		chainIDs[c.ID] = true
	}

	expectedIDs := []string{
		"cors-auth-exposure",
		"graphql-schema-exposure",
		"sensitive-file-exposure",
		"tls-auth-exposure",
		"cookie-auth-exposure",
		"admin-surface-exposure",
	}

	for _, expected := range expectedIDs {
		if !chainIDs[expected] {
			t.Errorf("expected chain %s to fire, but it did not", expected)
		}
	}
}
