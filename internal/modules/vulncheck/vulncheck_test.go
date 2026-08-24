package vulncheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/yohannes18/goaudit/internal/findings"
)

func TestEvalCheckBodyContains(t *testing.T) {
	tests := []struct {
		name         string
		check        check
		body         string
		shouldMatch  bool
		expectedSev  findings.Severity
	}{
		{
			name: "Laravel Ignition debug mode exposed",
			check: check{
				ID:           "vuln-laravel-ignition",
				Title:        "Laravel Ignition debug mode exposed",
				Severity:     "HIGH",
				BodyContains: "ignition\\vendor\\laravel",
			},
			body:        "Error in ignition\\vendor\\laravel\\framework...",
			shouldMatch: true,
			expectedSev: findings.SeverityHigh,
		},
		{
			name: "Django debug page exposed",
			check: check{
				ID:           "vuln-django-debug",
				Title:        "Django debug page exposed",
				Severity:     "HIGH",
				BodyContains: "you're seeing this error because you have debug = true",
			},
			body:        "You're seeing this error because you have DEBUG = True in your settings file.",
			shouldMatch: true,
			expectedSev: findings.SeverityHigh,
		},
		{
			name: "Spring Boot Whitelabel Error Page exposed",
			check: check{
				ID:           "vuln-springboot-trace",
				Title:        "Spring Boot Whitelabel Error Page exposed",
				Severity:     "MEDIUM",
				BodyContains: "whitelabel error page",
			},
			body:        "This application has no explicit mapping for /error, so you are seeing this as a fallback. Whitelabel Error Page",
			shouldMatch: true,
			expectedSev: findings.SeverityMedium,
		},
		{
			name: "ASP.NET stack trace disclosed",
			check: check{
				ID:           "vuln-aspnet-stacktrace",
				Title:        "ASP.NET stack trace disclosed",
				Severity:     "HIGH",
				BodyContains: "an unhandled exception was generated during the execution of the current web request",
			},
			body:        "An unhandled exception was generated during the execution of the current web request. Information regarding the origin and location of the exception can be identified using the exception stack trace below.",
			shouldMatch: true,
			expectedSev: findings.SeverityHigh,
		},
		{
			name: "MySQL syntax error disclosed",
			check: check{
				ID:           "vuln-sqli-error-mysql",
				Title:        "MySQL syntax error disclosed",
				Severity:     "HIGH",
				BodyContains: "you have an error in your sql syntax",
			},
			body:        "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version...",
			shouldMatch: true,
			expectedSev: findings.SeverityHigh,
		},
		{
			name: "PostgreSQL query error disclosed",
			check: check{
				ID:           "vuln-sqli-error-pg",
				Title:        "PostgreSQL query error disclosed",
				Severity:     "HIGH",
				BodyContains: "syntax error at or near",
			},
			body:        "ERROR: syntax error at or near \"$\" at character 15",
			shouldMatch: true,
			expectedSev: findings.SeverityHigh,
		},
		{
			name: "No match - unrelated body",
			check: check{
				ID:           "vuln-sqli-error-mysql",
				Title:        "MySQL syntax error disclosed",
				Severity:     "HIGH",
				BodyContains: "you have an error in your sql syntax",
			},
			body:        "Welcome to our secure database-backed website!",
			shouldMatch: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			headers := make(http.Header)
			f := evalCheck(tc.check, headers, tc.body, "http://example.com", time.Now())
			if tc.shouldMatch {
				if f == nil {
					t.Fatalf("expected check %s to match, but it did not", tc.check.ID)
				}
				if f.Severity != tc.expectedSev {
					t.Errorf("expected severity %v, got %v", tc.expectedSev, f.Severity)
				}
				if f.ID != tc.check.ID {
					t.Errorf("expected ID %s, got %s", tc.check.ID, f.ID)
				}
			} else {
				if f != nil {
					t.Fatalf("expected check %s not to match, but got finding: %v", tc.check.ID, f)
				}
			}
		})
	}
}

func TestCheckCORSReflection(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "https://evil-attacker.com" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	finding := checkCORSReflection(context.Background(), server.URL, time.Now())
	if finding == nil {
		t.Fatalf("expected CORS reflection finding, got nil")
	}
	if finding.Severity != findings.SeverityCritical {
		t.Errorf("expected Critical severity for CORS reflection with credentials, got %v", finding.Severity)
	}
}
