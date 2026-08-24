package crawler

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yohannes18/goaudit/internal/findings"
)

type CrawlerModule struct{}

func (m *CrawlerModule) Name() string {
	return "crawler"
}

// Deliberately small and bounded — this is a passive discovery aid, not
// an exhaustive site mirror. Same-origin only (never follows links to a
// different host), depth capped at 1 (start page + pages linked from
// it), and result counts capped so a single module stays comfortably
// inside its 25s per-module timeout budget even on link-heavy pages.
const (
	maxPages   = 15
	maxDepth   = 1
	maxJSFiles = 10
	concurrency = 6
)

var (
	linkPattern   = regexp.MustCompile(`(?i)<a\s+[^>]*href=["']([^"'#][^"']*)["']`)
	scriptPattern = regexp.MustCompile(`(?i)<script\s+[^>]*src=["']([^"']+)["']`)
)

func (m *CrawlerModule) Run(ctx context.Context, target string) ([]findings.Finding, error) {
	u, err := url.Parse(target)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("crawler: target must be a full URL, got %q", target)
	}
	baseHost := u.Host

	client := &http.Client{Timeout: 6 * time.Second}

	visited := map[string]bool{normalizeURL(target): true}
	var discoveredPages []string
	jsSet := map[string]bool{}

	frontier := []string{target}

	for depth := 0; depth <= maxDepth && len(frontier) > 0 && len(discoveredPages) < maxPages; depth++ {
		var nextFrontier []string
		var mu sync.Mutex
		var wg sync.WaitGroup
		sem := make(chan struct{}, concurrency)

		for _, pageURL := range frontier {
			if len(discoveredPages) >= maxPages {
				break
			}
			wg.Add(1)
			sem <- struct{}{}
			go func(pu string) {
				defer wg.Done()
				defer func() { <-sem }()

				body, err := fetchBody(ctx, client, pu)
				if err != nil {
					return
				}

				links := linkPattern.FindAllStringSubmatch(body, -1)
				scripts := scriptPattern.FindAllStringSubmatch(body, -1)

				mu.Lock()
				discoveredPages = append(discoveredPages, pu)
				for _, l := range links {
					abs := resolveURL(pu, l[1])
					if abs != "" && sameHost(abs, baseHost) && !visited[normalizeURL(abs)] {
						visited[normalizeURL(abs)] = true
						nextFrontier = append(nextFrontier, abs)
					}
				}
				for _, s := range scripts {
					abs := resolveURL(pu, s[1])
					if abs != "" && sameHost(abs, baseHost) {
						jsSet[abs] = true
					}
				}
				mu.Unlock()

				time.Sleep(30 * time.Millisecond) // light rate limit, same pattern as dirscan/portscan
			}(pageURL)
		}
		wg.Wait()
		frontier = nextFrontier
	}

	now := time.Now()
	var out []findings.Finding

	out = append(out, findings.Finding{
		ID:        "crawler-sitemap",
		Module:    "crawler",
		Target:    target,
		Severity:  findings.SeverityInfo,
		Title:     "Pages discovered via crawl",
		Evidence:  fmt.Sprintf("%d page(s) discovered (same-origin, depth<=%d): %v", len(discoveredPages), maxDepth, truncateStrList(discoveredPages, 15)),
		Timestamp: now,
	})

	if len(jsSet) == 0 {
		return out, nil
	}

	var jsList []string
	for j := range jsSet {
		jsList = append(jsList, j)
	}
	sort.Strings(jsList)

	out = append(out, findings.Finding{
		ID:        "crawler-js-files",
		Module:    "crawler",
		Target:    target,
		Severity:  findings.SeverityInfo,
		Title:     "JavaScript files discovered",
		Evidence:  fmt.Sprintf("%d JS file(s) found: %v", len(jsList), truncateStrList(jsList, 15)),
		Timestamp: now,
	})

	limit := len(jsList)
	if limit > maxJSFiles {
		limit = maxJSFiles
	}
	for _, jsURL := range jsList[:limit] {
		body, err := fetchBody(ctx, client, jsURL)
		if err != nil {
			continue
		}
		out = append(out, analyzeJS(body, jsURL, target, now)...)
		time.Sleep(30 * time.Millisecond)
	}

	return out, nil
}

func fetchBody(ctx context.Context, client *http.Client, target string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "goaudit/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 300*1024)) // cap at 300KB per file
	if err != nil {
		return "", err
	}
	return string(body), nil
}

func resolveURL(base, ref string) string {
	if strings.HasPrefix(ref, "javascript:") || strings.HasPrefix(ref, "mailto:") ||
		strings.HasPrefix(ref, "tel:") || strings.HasPrefix(ref, "#") {
		return ""
	}
	baseURL, err := url.Parse(base)
	if err != nil {
		return ""
	}
	refURL, err := baseURL.Parse(ref)
	if err != nil {
		return ""
	}
	return refURL.String()
}

func sameHost(target, host string) bool {
	u, err := url.Parse(target)
	if err != nil {
		return false
	}
	return u.Host == host
}

func normalizeURL(u string) string {
	if idx := strings.Index(u, "#"); idx != -1 {
		u = u[:idx]
	}
	return strings.TrimSuffix(strings.ToLower(u), "/")
}

func truncateStrList(items []string, max int) []string {
	if len(items) <= max {
		return items
	}
	return append(items[:max], fmt.Sprintf("... and %d more", len(items)-max))
}