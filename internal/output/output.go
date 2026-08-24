package output

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/fatih/color"

	"github.com/yohannes18/goaudit/internal/findings"
)

// Summary is a count-by-severity snapshot, used by all renderers.
type Summary struct {
	Critical int
	High     int
	Medium   int
	Low      int
	Info     int
	Unknown  int
}

// Stats carries scan metadata that isn't a Finding but belongs in a report.
type Stats struct {
	Target   string
	Duration time.Duration
	Modules  []string
}

// RiskScore is a 0-100 score plus the label a human reads.
type RiskScore struct {
	Score int
	Label string // "Low", "Moderate", "High", "Critical"
}

// Report is the single intermediate model every renderer consumes.
// Per section 4.7: renderers must not contain report-building logic —
// if how a report is assembled needs to change, it changes once here.
type Report struct {
	ScanID      string
	Status      string
	Summary     Summary
	Findings    []findings.Finding
	Stats       Stats
	Risk        RiskScore
	ExecSummary string
}

// BuildReport assembles a Report from raw scan results. This is the one
// place report-construction logic lives.
func BuildReport(scanID, status, target string, started, finished time.Time, modules []string, results []findings.Finding) Report {
	s := Summary{}
	for _, f := range results {
		switch f.Severity {
		case findings.SeverityCritical:
			s.Critical++
		case findings.SeverityHigh:
			s.High++
		case findings.SeverityMedium:
			s.Medium++
		case findings.SeverityLow:
			s.Low++
		case findings.SeverityInfo:
			s.Info++
		default:
			s.Unknown++
		}
	}

	risk := calculateRisk(s)

	return Report{
		ScanID:   scanID,
		Status:   status,
		Summary:  s,
		Findings: results,
		Stats: Stats{
			Target:   target,
			Duration: finished.Sub(started),
			Modules:  modules,
		},
		Risk:        risk,
		ExecSummary: buildExecSummary(target, s, risk, results),
	}
}

// calculateRisk produces a 0-100 score from severity counts.
// Weighting is deliberately front-loaded on CRITICAL/HIGH — a single
// CRITICAL should dominate the score, not get averaged away by a pile
// of INFO findings. This is a heuristic, not a formal risk model; it
// exists to give a fast at-a-glance signal, not a precise calculation.
// calculateRisk produces a numeric Risk Score (0-100) and a separate
// categorical Risk Rating. These are deliberately independent concepts:
// the Score reflects accumulated severity-weighted volume, while the
// Rating reflects "what is the most serious thing present" — a single
// Critical or High finding always forces that Rating regardless of
// what the Score computes to. This is goaudit's own internal heuristic,
// not a standardized methodology like CVSS — render it labeled as such.
//
// Low-severity contribution to the Score is capped at 20 points total.
// Uncapped, a long tail of minor findings (missing headers etc.) can
// mathematically dominate the score and drown out what a single real
// High/Medium finding should represent — the cap keeps volume from
// outweighing severity.
func calculateRisk(s Summary) RiskScore {
	lowContribution := s.Low * 2
	if lowContribution > 20 {
		lowContribution = 20
	}

	raw := s.Critical*30 + s.High*15 + s.Medium*6 + lowContribution
	score := raw
	if score > 100 {
		score = 100
	}

	label := "Informational"
	switch {
	case s.Critical > 0:
		label = "Critical"
	case s.High > 0:
		label = "High"
	case s.Medium >= 2 || score >= 25:
		label = "Moderate"
	case s.Low > 0:
		label = "Low"
	}

	return RiskScore{Score: score, Label: label}
}

// buildExecSummary writes a short, non-technical paragraph a client
// could read without touching the findings list. Pure string
// construction from already-computed data — no new logic beyond what
// Summary/RiskScore already captured.
func buildExecSummary(target string, s Summary, risk RiskScore, results []findings.Finding) string {
	total := s.Critical + s.High + s.Medium + s.Low + s.Info + s.Unknown

	var b strings.Builder
	fmt.Fprintf(&b, "This scan of %s identified %d total findings. ", target, total)
	fmt.Fprintf(&b, "goaudit Internal Risk Rating: %s (heuristic score: %d/100). ", risk.Label, risk.Score)

	switch {
	case s.Critical > 0:
		fmt.Fprintf(&b, "%d critical issue(s) require immediate attention. ", s.Critical)
	case s.High > 0:
		fmt.Fprintf(&b, "%d high-severity issue(s) should be prioritized for remediation. ", s.High)
	case s.Medium > 0:
		fmt.Fprintf(&b, "%d medium-severity issue(s) were found and should be reviewed. ", s.Medium)
	default:
		fmt.Fprintf(&b, "No critical or high-severity issues were identified in this scan. ")
	}

	// Call out correlated (composite) findings specifically — these are
	// the most report-worthy since they represent contextual risk, not
	// just an isolated missing header.
	var composite []string
	for _, f := range results {
		if f.Module == "correlator" {
			composite = append(composite, f.Title)
		}
	}
	if len(composite) > 0 {
		fmt.Fprintf(&b, "Notably, %d combined risk pattern(s) were identified: %s.",
			len(composite), strings.Join(composite, "; "))
	}

	return b.String()
}

// --- Renderers below. Each is a pure function: Report in, text out. ---

// RenderTerminal produces colored terminal output.
func RenderTerminal(r Report) string {
	var b strings.Builder

	bold := color.New(color.Bold)
	cyan := color.New(color.FgCyan)
	red := color.New(color.FgRed, color.Bold)
	yellow := color.New(color.FgYellow)
	green := color.New(color.FgGreen)
	gray := color.New(color.FgHiBlack)

	bold.Fprintf(&b, "scan run %s\n", r.ScanID)
	fmt.Fprintf(&b, "target: %s   status: %s   duration: %v\n", r.Stats.Target, r.Status, r.Stats.Duration)
	fmt.Fprintf(&b, "modules: %s\n\n", strings.Join(r.Stats.Modules, ", "))

	riskColor := green
	switch r.Risk.Label {
	case "Critical", "High":
		riskColor = red
	case "Moderate":
		riskColor = yellow
	}
	fmt.Fprint(&b, "risk (goaudit internal heuristic): ")
	riskColor.Fprintf(&b, "%s (%d/100)\n", r.Risk.Label, r.Risk.Score)
	fmt.Fprintf(&b, "\n%s\n\n", r.ExecSummary)

	fmt.Fprint(&b, "summary: ")
	red.Fprintf(&b, "CRITICAL=%d ", r.Summary.Critical)
	yellow.Fprintf(&b, "HIGH=%d ", r.Summary.High)
	yellow.Fprintf(&b, "MEDIUM=%d ", r.Summary.Medium)
	cyan.Fprintf(&b, "LOW=%d ", r.Summary.Low)
	gray.Fprintf(&b, "INFO=%d ", r.Summary.Info)
	gray.Fprintf(&b, "UNKNOWN=%d\n\n", r.Summary.Unknown)

	fmt.Fprintf(&b, "findings (%d):\n", len(r.Findings))
	for _, f := range r.Findings {
		sevColor := gray
		switch f.Severity {
		case findings.SeverityCritical, findings.SeverityHigh:
			sevColor = red
		case findings.SeverityMedium, findings.SeverityLow:
			sevColor = yellow
		case findings.SeverityInfo:
			sevColor = green
		}
		fmt.Fprintf(&b, "  [%s] ", f.Module)
		sevColor.Fprintf(&b, "%-8s", f.Severity.String())
		fmt.Fprintf(&b, " %s — %s\n", f.Title, f.Evidence)
	}

	return b.String()
}

// RenderJSON produces a JSON encoding of the Report. Pure passthrough —
// no logic, json.MarshalIndent does the work.
func RenderJSON(r Report) (string, error) {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", fmt.Errorf("rendering JSON report: %w", err)
	}
	return string(b), nil
}

// RenderMarkdown produces a Markdown report suitable for saving to a file.
func RenderMarkdown(r Report) string {
	var b strings.Builder

	fmt.Fprintf(&b, "# Scan Report — %s\n\n", r.ScanID)
	fmt.Fprintf(&b, "- **Target:** %s\n", r.Stats.Target)
	fmt.Fprintf(&b, "- **Status:** %s\n", r.Status)
	fmt.Fprintf(&b, "- **Duration:** %v\n", r.Stats.Duration)
	fmt.Fprintf(&b, "- **Modules:** %s\n", strings.Join(r.Stats.Modules, ", "))
	fmt.Fprintf(&b, "- **Risk (goaudit internal heuristic):** %s (%d/100)\n\n", r.Risk.Label, r.Risk.Score)

	fmt.Fprintf(&b, "## Executive Summary\n\n%s\n\n", r.ExecSummary)

	fmt.Fprintf(&b, "## Summary\n\n")
	fmt.Fprintf(&b, "| Severity | Count |\n|---|---|\n")
	fmt.Fprintf(&b, "| CRITICAL | %d |\n", r.Summary.Critical)
	fmt.Fprintf(&b, "| HIGH | %d |\n", r.Summary.High)
	fmt.Fprintf(&b, "| MEDIUM | %d |\n", r.Summary.Medium)
	fmt.Fprintf(&b, "| LOW | %d |\n", r.Summary.Low)
	fmt.Fprintf(&b, "| INFO | %d |\n", r.Summary.Info)
	fmt.Fprintf(&b, "| UNKNOWN | %d |\n\n", r.Summary.Unknown)

	fmt.Fprintf(&b, "## Findings (%d)\n\n", len(r.Findings))
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "### [%s] %s — %s\n\n", f.Module, f.Severity.String(), f.Title)
		fmt.Fprintf(&b, "- **Evidence:** %s\n", f.Evidence)
		if f.Port != "" {
			fmt.Fprintf(&b, "- **Port:** %s\n", f.Port)
		}
		fmt.Fprintf(&b, "- **Timestamp:** %s\n\n", f.Timestamp.Format(time.RFC3339))
	}

	return b.String()
}