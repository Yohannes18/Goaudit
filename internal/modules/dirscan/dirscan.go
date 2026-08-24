package dirscan

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/yohannes18/goaudit/internal/findings"
)

type DirscanModule struct {
	Wordlist []string // if empty, defaultWordlist is used
	Threads  int      // if 0, defaults to 10
}

func (m *DirscanModule) Name() string {
	return "dirscan"
}

// defaultWordlist is a small, high-signal set of paths that are almost
// always worth checking. Not exhaustive — that's what --wordlist is for.
var defaultWordlist = []string{
	// Admin & management
	"admin", "administrator", "admin.php", "admin.html", "admin/login",
	"wp-admin", "wp-login.php", "phpmyadmin", "manage", "manager",
	"cpanel", "controlpanel", "dashboard", "portal",
	// Config & sensitive files
	".env", ".git/config", ".htaccess", "config.php", "config.yml",
	"configuration.php", "settings.php", "database.php", "db.php",
	"wp-config.php", "web.config", "app.config", "appsettings.json",
	"composer.json", "package.json", "Dockerfile", "docker-compose.yml",
	// Backup & info disclosure
	"backup", "backup.zip", "backup.tar.gz", "db.sql", "dump.sql",
	"robots.txt", "sitemap.xml", "crossdomain.xml", "clientaccesspolicy.xml",
	".well-known/security.txt", "security.txt",
	// API & docs
	"api", "api/v1", "api/v2", "swagger.json", "swagger.yaml",
	"openapi.json", "openapi.yaml", "graphql", "graphiql",
	"api-docs", "api/docs", "redoc",
	// Common app paths
	"login", "logout", "signin", "signup", "register", "reset",
	"forgot-password", "change-password", "profile", "account",
	"upload", "uploads", "files", "assets", "static", "media",
	"images", "img", "css", "js", "scripts", "includes",
	// Server info
	"server-status", "server-info", "status", "health", "ping",
	"info.php", "phpinfo.php", "test.php", "debug", "trace",
	// Logs & monitoring
	"logs", "log", "error.log", "access.log",
	"metrics", "actuator", "actuator/health", "actuator/env",
	"actuator/mappings", "actuator/beans",
}

type scanTask struct {
	path string
}

type scanResult struct {
	path       string
	statusCode int
	redirect   string
	size       int64
	err        error
}

func (m *DirscanModule) Run(ctx context.Context, target string) ([]findings.Finding, error) {
	u, err := url.Parse(target)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("dirscan: target must be a full URL, got %q", target)
	}

	base := fmt.Sprintf("%s://%s", u.Scheme, u.Host)

	wordlist := m.Wordlist
	if len(wordlist) == 0 {
		wordlist = defaultWordlist
	}

	threads := m.Threads
	if threads == 0 {
		threads = 10
	}

	taskCh := make(chan scanTask)
	resultCh := make(chan scanResult)

	var wg sync.WaitGroup
	for i := 0; i < threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for task := range taskCh {
				resultCh <- probeURL(ctx, base, task.path)
				// Rate limiting — same pattern as portscan
				select {
				case <-time.After(50 * time.Millisecond):
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	go func() {
		defer close(taskCh)
		for _, p := range wordlist {
			select {
			case taskCh <- scanTask{path: p}:
			case <-ctx.Done():
				return
			}
		}
	}()

	go func() {
		wg.Wait()
		close(resultCh)
	}()

	soft404 := detectSoft404Baseline(ctx, base)

	now := time.Now()
	var out []findings.Finding

	for res := range resultCh {
		if res.err != nil {
			continue // connection errors are noise in dirscan context
		}

		// Only report interesting status codes — skip 404 and 400.
		// 403 is interesting (path exists but access denied).
		// 401 is interesting (auth required — endpoint exists).
		// 200/301/302 are findings.
		switch res.statusCode {
		case http.StatusOK:
			if soft404.isSoft404(res.size) {
				continue // skip soft-404 false positive page
			}
			sev := findings.SeverityInfo
			title := "directory/file found"

			// Bump severity for high-value paths
			path := strings.ToLower(res.path)
			switch {
			case isHighValue(path):
				sev = findings.SeverityHigh
				title = "high-value path exposed"
			case isMediumValue(path):
				sev = findings.SeverityMedium
				title = "sensitive path accessible"
			}

			out = append(out, findings.Finding{
				ID:       fmt.Sprintf("dirscan-%s", sanitizeID(res.path)),
				Module:   "dirscan",
				Target:   base,
				Severity: sev,
				Title:    title,
				Evidence: fmt.Sprintf("GET /%s -> %d (size: %d bytes)",
					res.path, res.statusCode, res.size),
				Endpoint:  res.path,
				Timestamp: now,
			})

		case http.StatusMovedPermanently, http.StatusFound,
			http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
			if soft404.isRedirectSoft404(res.redirect) {
				continue // redirect goes to the same error page as non-existent paths
			}
			out = append(out, findings.Finding{
				ID:       fmt.Sprintf("dirscan-%s", sanitizeID(res.path)),
				Module:   "dirscan",
				Target:   base,
				Severity: findings.SeverityInfo,
				Title:    "path redirects",
				Evidence: fmt.Sprintf("GET /%s -> %d -> %s",
					res.path, res.statusCode, res.redirect),
				Endpoint:  res.path,
				Timestamp: now,
			})

		case http.StatusUnauthorized:
			out = append(out, findings.Finding{
				ID:       fmt.Sprintf("dirscan-%s", sanitizeID(res.path)),
				Module:   "dirscan",
				Target:   base,
				Severity: findings.SeverityLow,
				Title:    "auth-protected path found (401)",
				Evidence: fmt.Sprintf("GET /%s -> 401 (endpoint exists, auth required)",
					res.path),
				Endpoint:  res.path,
				Timestamp: now,
			})

		case http.StatusForbidden:
			out = append(out, findings.Finding{
				ID:       fmt.Sprintf("dirscan-%s", sanitizeID(res.path)),
				Module:   "dirscan",
				Target:   base,
				Severity: findings.SeverityLow,
				Title:    "forbidden path found (403)",
				Evidence: fmt.Sprintf("GET /%s -> 403 (path exists, access denied)",
					res.path),
				Endpoint:  res.path,
				Timestamp: now,
			})
		}
	}

	if len(out) == 0 {
		out = append(out, findings.Finding{
			ID:        "dirscan-nothing-found",
			Module:    "dirscan",
			Target:    base,
			Severity:  findings.SeverityInfo,
			Title:     "no interesting paths found",
			Evidence:  fmt.Sprintf("checked %d paths, all returned 404/400 or soft-404 baseline", len(wordlist)),
			Timestamp: now,
		})
	}

	return out, nil
}

func probeURL(ctx context.Context, base, path string) scanResult {
	target := fmt.Sprintf("%s/%s", base, path)

	client := &http.Client{
		Timeout: 8 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // don't follow, capture redirect
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return scanResult{path: path, err: err}
	}
	req.Header.Set("User-Agent", "goaudit/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return scanResult{path: path, err: err}
	}
	defer resp.Body.Close()

	redirect := resp.Header.Get("Location")
	size := resp.ContentLength
	if size <= 0 && resp.Body != nil {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
		size = int64(len(body))
	}

	return scanResult{
		path:       path,
		statusCode: resp.StatusCode,
		redirect:   redirect,
		size:       size,
	}
}

type soft404Baseline struct {
	// 200-based soft-404 detection
	has200       bool
	baselineSize int64
	// redirect-based soft-404 detection (301/302 to an error page)
	hasRedirect       bool
	redirectTargets   []string // error page URLs the server redirects missing paths to
}

func detectSoft404Baseline(ctx context.Context, base string) soft404Baseline {
	var bl soft404Baseline

	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// Probe several DIFFERENTLY-SHAPED fake paths, not just random
	// alphanumeric strings of the same shape. Real servers often route
	// missing paths to different error pages based on the path's shape
	// (e.g. dotfiles -> 403.php, everything else -> 404.php) — probing
	// only visually-identical random strings risks capturing just one
	// of those branches and missing the others.
	ts := time.Now().UnixNano()
	probePaths := []string{
		fmt.Sprintf("_goaudit_s404_%d_a", ts),          // plain random path
		fmt.Sprintf(".goaudit_s404_%d_b", ts),           // dotfile-shaped
		fmt.Sprintf("_goaudit_s404_%d_c.php", ts),       // PHP-extension-shaped
		fmt.Sprintf("_goaudit_s404_%d_d/nested", ts),    // nested-path-shaped
	}

	redirectTargetSet := make(map[string]bool)
	for _, randPath := range probePaths {
		target := fmt.Sprintf("%s/%s", base, randPath)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "goaudit/1.0")

		resp, err := client.Do(req)
		if err != nil {
			continue
		}

		switch {
		case resp.StatusCode == http.StatusOK:
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
			sz := resp.ContentLength
			if sz <= 0 {
				sz = int64(len(body))
			}
			bl.has200 = true
			bl.baselineSize = sz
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

// isSoft404 checks whether a 200 response matches the soft-404 baseline
// (same-ish content length as a known-bad random path that also got 200).
func (b soft404Baseline) isSoft404(size int64) bool {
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

// isRedirectSoft404 checks whether a redirect's Location matches one of
// the error page URLs the server sends for non-existent paths. A redirect
// to a DIFFERENT location is a real endpoint redirect and should be kept.
func (b soft404Baseline) isRedirectSoft404(redirectTarget string) bool {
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

// isHighValue returns true for paths that represent critical exposures
// if accessible — git config, env files, db dumps, admin panels etc.
func isHighValue(path string) bool {
	highValue := []string{
		".git", ".env", "wp-config", "config.php", "database.php",
		"db.php", "db.sql", "dump.sql", "backup.zip", "backup.tar",
		"phpinfo", "info.php", "actuator/env", "actuator/beans",
		"docker-compose", "dockerfile",
	}
	for _, h := range highValue {
		if strings.Contains(path, h) {
			return true
		}
	}
	return false
}

// isMediumValue returns true for paths worth investigating but not
// immediately critical — admin panels, API docs, upload dirs etc.
func isMediumValue(path string) bool {
	medValue := []string{
		"admin", "phpmyadmin", "cpanel", "dashboard", "manager",
		"swagger", "openapi", "graphql", "api-docs",
		"upload", "backup", "server-status", "actuator",
	}
	for _, m := range medValue {
		if strings.Contains(path, m) {
			return true
		}
	}
	return false
}

func sanitizeID(path string) string {
	r := strings.NewReplacer("/", "-", ".", "-", "_", "-")
	return r.Replace(path)
}