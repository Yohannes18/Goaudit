package vulncheck

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/yohannes18/goaudit/internal/findings"
)

const nvdBaseURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

// nvdResponse mirrors the subset of the NVD 2.0 API response we use.
type nvdResponse struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics struct {
				CvssMetricV31 []cvssMetric `json:"cvssMetricV31"`
				CvssMetricV30 []cvssMetric `json:"cvssMetricV30"`
				CvssMetricV2  []cvssMetric `json:"cvssMetricV2"`
			} `json:"metrics"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

type cvssMetric struct {
	CvssData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
}

// serverBannerPattern extracts "Product/Version" from a Server header
// like "Apache/2.4.7 (Ubuntu)" -> product="Apache" version="2.4.7".
var serverBannerPattern = regexp.MustCompile(`^([A-Za-z0-9_-]+)/([0-9][A-Za-z0-9.\-]*)`)

// broadProductDisambiguators maps a product name that is too generic on
// its own (it's an entire foundation/org with many unrelated sub-projects,
// e.g. Apache Kafka, Apache Struts, Apache Groovy, Apache CXF, Apache
// Tomcat) to a list of terms that MUST appear in a CVE's description for
// that CVE to be considered a real match. If a product isn't listed here,
// no extra filtering is applied — most product names (OpenSSH, nginx,
// PHP) are specific enough on their own that this isn't needed.
var broadProductDisambiguators = map[string][]string{
	"apache": {"httpd", "http server", "apache2", "apache 2"},
}

// isRelevantMatch checks whether a CVE description is actually about the
// detected product, not just a keyword collision with an unrelated
// project that happens to share the vendor name.
func isRelevantMatch(product, description string) bool {
	terms, needsFilter := broadProductDisambiguators[strings.ToLower(product)]
	if !needsFilter {
		return true
	}
	lowerDesc := strings.ToLower(description)
	for _, t := range terms {
		if strings.Contains(lowerDesc, t) {
			return true
		}
	}
	return false
}

// queryNVDForBanner takes a raw Server (or X-Powered-By) header value,
// extracts a product/version pair if possible, and queries NVD for
// matching CVEs. Returns nil findings (not an error) if the header
// doesn't look like a versioned product string — most banners don't,
// and that's not a failure, just nothing to query.
func queryNVDForBanner(ctx context.Context, banner, target string, now time.Time) []findings.Finding {
	m := serverBannerPattern.FindStringSubmatch(banner)
	if m == nil {
		return nil
	}
	product, version := m[1], m[2]

	query := fmt.Sprintf("%s %s", product, version)
	reqURL := fmt.Sprintf("%s?keywordSearch=%s&resultsPerPage=10", nvdBaseURL, url.QueryEscape(query))

	client := &http.Client{Timeout: 12 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "goaudit/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return []findings.Finding{{
			ID:        "vulncheck-nvd-error",
			Module:    "vulncheck",
			Target:    target,
			Severity:  findings.SeverityInfo,
			Title:     "NVD lookup failed",
			Evidence:  err.Error(),
			Timestamp: now,
		}}
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		return []findings.Finding{{
			ID:        "vulncheck-nvd-error",
			Module:    "vulncheck",
			Target:    target,
			Severity:  findings.SeverityInfo,
			Title:     "NVD lookup failed",
			Evidence:  fmt.Sprintf("NVD returned status %d (rate limited — consider a free NVD API key for higher limits)", resp.StatusCode),
			Timestamp: now,
		}}
	}
	if resp.StatusCode != http.StatusOK {
		return []findings.Finding{{
			ID:        "vulncheck-nvd-error",
			Module:    "vulncheck",
			Target:    target,
			Severity:  findings.SeverityInfo,
			Title:     "NVD lookup failed",
			Evidence:  fmt.Sprintf("NVD returned status %d", resp.StatusCode),
			Timestamp: now,
		}}
	}

	var nvd nvdResponse
	if err := json.NewDecoder(resp.Body).Decode(&nvd); err != nil {
		return []findings.Finding{{
			ID:        "vulncheck-nvd-error",
			Module:    "vulncheck",
			Target:    target,
			Severity:  findings.SeverityInfo,
			Title:     "NVD lookup failed",
			Evidence:  fmt.Sprintf("could not parse NVD response: %v", err),
			Timestamp: now,
		}}
	}

	if len(nvd.Vulnerabilities) == 0 {
		return []findings.Finding{{
			ID:        "vulncheck-nvd-none",
			Module:    "vulncheck",
			Target:    target,
			Severity:  findings.SeverityInfo,
			Title:     "No known CVEs found for detected banner",
			Evidence:  fmt.Sprintf("queried NVD for %q, 0 results", query),
			Timestamp: now,
		}}
	}

	// Filter for relevance BEFORE capping — otherwise 5 false positives
	// could crowd out a real hit that happened to be result #6+.
	var relevant []nvdResponse
	_ = relevant // placeholder removed below; see filtered slice logic

	type scoredResult struct {
		cve  nvdResponse
		desc string
	}
	_ = scoredResult{}

	var filteredVulns []struct {
		CVE struct {
			ID           string `json:"id"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics struct {
				CvssMetricV31 []cvssMetric `json:"cvssMetricV31"`
				CvssMetricV30 []cvssMetric `json:"cvssMetricV30"`
				CvssMetricV2  []cvssMetric `json:"cvssMetricV2"`
			} `json:"metrics"`
		} `json:"cve"`
	}

	filteredOut := 0
	for _, v := range nvd.Vulnerabilities {
		desc := ""
		for _, d := range v.CVE.Descriptions {
			if d.Lang == "en" {
				desc = d.Value
				break
			}
		}
		if isRelevantMatch(product, desc) {
			filteredVulns = append(filteredVulns, v)
		} else {
			filteredOut++
		}
	}

	var out []findings.Finding

	if len(filteredVulns) == 0 {
		ev := fmt.Sprintf("queried NVD for %q, %d raw results, all filtered out as unrelated to %s (name collision with other projects)", query, len(nvd.Vulnerabilities), product)
		if filteredOut == 0 {
			ev = fmt.Sprintf("queried NVD for %q, 0 results", query)
		}
		out = append(out, findings.Finding{
			ID:        "vulncheck-nvd-none",
			Module:    "vulncheck",
			Target:    target,
			Severity:  findings.SeverityInfo,
			Title:     "No relevant CVEs found for detected banner",
			Evidence:  ev,
			Timestamp: now,
		})
		return out
	}

	// Cap at 5 findings even after filtering — avoids flooding the
	// report with every CVE ever filed against a broad keyword match.
	// NVD keywordSearch is not a precise CPE match, so results can still
	// be noisy even after filtering; capping plus clear labeling
	// ("keyword match, verify manually") keeps this honest about its
	// own remaining imprecision.
	limit := len(filteredVulns)
	if limit > 5 {
		limit = 5
	}
	for _, v := range filteredVulns[:limit] {
		score, sevLabel := extractCVSS(v.CVE.Metrics)
		desc := ""
		for _, d := range v.CVE.Descriptions {
			if d.Lang == "en" {
				desc = d.Value
				break
			}
		}
		desc = truncateStr(desc, 200)

		out = append(out, findings.Finding{
			ID:        fmt.Sprintf("vulncheck-nvd-%s", v.CVE.ID),
			Module:    "vulncheck",
			Target:    target,
			Severity:  severityFromCVSS(score, sevLabel),
			Title:     fmt.Sprintf("Possible CVE match: %s", v.CVE.ID),
			Evidence:  fmt.Sprintf("keyword match on %q (banner: %s) — CVSS %.1f (%s) — %s — VERIFY MANUALLY, keyword search is not a precise version match", query, banner, score, sevLabel, desc),
			Timestamp: now,
		})
	}

	if filteredOut > 0 {
		out = append(out, findings.Finding{
			ID:        "vulncheck-nvd-filtered-note",
			Module:    "vulncheck",
			Target:    target,
			Severity:  findings.SeverityInfo,
			Title:     "Some NVD keyword matches filtered as unrelated",
			Evidence:  fmt.Sprintf("%d of %d raw NVD results for %q were filtered out as name collisions with unrelated projects (e.g. Apache Kafka/Groovy/CXF vs Apache HTTP Server)", filteredOut, len(nvd.Vulnerabilities), query),
			Timestamp: now,
		})
	}

	return out
}

func extractCVSS(m struct {
	CvssMetricV31 []cvssMetric `json:"cvssMetricV31"`
	CvssMetricV30 []cvssMetric `json:"cvssMetricV30"`
	CvssMetricV2  []cvssMetric `json:"cvssMetricV2"`
}) (float64, string) {
	if len(m.CvssMetricV31) > 0 {
		d := m.CvssMetricV31[0].CvssData
		return d.BaseScore, d.BaseSeverity
	}
	if len(m.CvssMetricV30) > 0 {
		d := m.CvssMetricV30[0].CvssData
		return d.BaseScore, d.BaseSeverity
	}
	if len(m.CvssMetricV2) > 0 {
		d := m.CvssMetricV2[0].CvssData
		return d.BaseScore, d.BaseSeverity
	}
	return 0, "UNKNOWN"
}

func severityFromCVSS(score float64, label string) findings.Severity {
	switch strings.ToUpper(label) {
	case "CRITICAL":
		return findings.SeverityCritical
	case "HIGH":
		return findings.SeverityHigh
	case "MEDIUM":
		return findings.SeverityMedium
	case "LOW":
		return findings.SeverityLow
	}
	// Fallback if NVD didn't supply a label (older CVSS v2-only entries).
	switch {
	case score >= 9.0:
		return findings.SeverityCritical
	case score >= 7.0:
		return findings.SeverityHigh
	case score >= 4.0:
		return findings.SeverityMedium
	case score > 0:
		return findings.SeverityLow
	default:
		return findings.SeverityInfo
	}
}

func truncateStr(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}