package dirscan

import (
	"testing"
)

func TestSoft404Baseline_isSoft404(t *testing.T) {
	baseline := soft404Baseline{
		has200:       true,
		baselineSize: 1000,
	}

	tests := []struct {
		name        string
		size        int64
		shouldMatch bool
	}{
		{"exact match", 1000, true},
		{"within tolerance +5%", 1050, true},
		{"within tolerance -5%", 950, true},
		{"exactly on lower boundary -10%", 900, true},
		{"exactly on upper boundary +10%", 1100, true},
		{"outside tolerance +15%", 1150, false},
		{"outside tolerance -15%", 850, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := baseline.isSoft404(tc.size)
			if got != tc.shouldMatch {
				t.Errorf("isSoft404(%d) = %v; want %v", tc.size, got, tc.shouldMatch)
			}
		})
	}
}

func TestSoft404Baseline_isRedirectSoft404(t *testing.T) {
	baseline := soft404Baseline{
		hasRedirect:     true,
		redirectTargets: []string{"http://example.com/pages/errors/404.php", "http://example.com/errors/403.php"},
	}

	tests := []struct {
		name        string
		target      string
		shouldMatch bool
	}{
		{"matches 404 error page", "http://example.com/pages/errors/404.php", true},
		{"matches 403 error page", "http://example.com/errors/403.php", true},
		{"does not match standard location", "http://example.com/dashboard", false},
		{"does not match empty target", "", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := baseline.isRedirectSoft404(tc.target)
			if got != tc.shouldMatch {
				t.Errorf("isRedirectSoft404(%q) = %v; want %v", tc.target, got, tc.shouldMatch)
			}
		})
	}
}
