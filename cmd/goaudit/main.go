package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/yohannes18/goaudit/config"
	"github.com/yohannes18/goaudit/db"
	"github.com/yohannes18/goaudit/internal/attacksurface"
	"github.com/yohannes18/goaudit/internal/chainbuilder"
	"github.com/yohannes18/goaudit/internal/correlator"
	"github.com/yohannes18/goaudit/internal/engine"
	"github.com/yohannes18/goaudit/internal/findings"
	"github.com/yohannes18/goaudit/internal/modules/apiscanner"
	"github.com/yohannes18/goaudit/internal/modules/dirscan"
	"github.com/yohannes18/goaudit/internal/modules/portscan"
	"github.com/yohannes18/goaudit/internal/modules/recon"
	"github.com/yohannes18/goaudit/internal/modules/vulncheck"
	"github.com/yohannes18/goaudit/internal/modules/webprobe"
	"github.com/yohannes18/goaudit/internal/modules/crawler"
	"github.com/yohannes18/goaudit/internal/output"
)

var (
	cfgFile string
	profile string
)

const dbPath = "goaudit.db"

var rootCmd = &cobra.Command{
	Use:   "goaudit",
	Short: "goaudit - personal pentest recon and audit tool",
	Long:  "goaudit is a local, self-contained CLI for reconnaissance, vulnerability checks, and report generation.",
}

var reconCmd = &cobra.Command{
	Use:   "recon",
	Short: "Run reconnaissance against a target",
	Run: func(cmd *cobra.Command, args []string) {
		target, _ := cmd.Flags().GetString("target")
		if target == "" {
			fmt.Println("error: --target is required")
			os.Exit(1)
		}
		jsonOut, _ := cmd.Flags().GetBool("json")
		reportFmt, _ := cmd.Flags().GetString("report")
		reportOut, _ := cmd.Flags().GetString("out")
		modulesFlag, _ := cmd.Flags().GetStringSlice("modules")

		allModules := []string{"recon", "portscan", "vulncheck", "webprobe", "dirscan", "apiscanner", "crawler"}
		modules := allModules // default: run everything

		// Profile from config file — lower precedence than CLI flag.
		if cfgFile != "" {
			cfg, err := config.Load(cfgFile)
			if err != nil {
				fmt.Printf("warning: %v (continuing with default modules)\n", err)
			} else if profile != "" {
				if pm := cfg.ModulesForProfile(profile); len(pm) > 0 {
					modules = pm
					fmt.Printf("using profile '%s': %v\n", profile, modules)
				} else {
					fmt.Printf("warning: profile '%s' not found in %s, using defaults\n", profile, cfgFile)
				}
			}
		}

		// CLI flag always wins over profile — section 4.5.
		if len(modulesFlag) > 0 {
			modules = modulesFlag
			fmt.Printf("using --modules override: %v\n", modules)
		}

		// Open DB and persist scan at start — job-state-machine pattern.
		store, err := db.NewStore(dbPath)
		if err != nil {
			fmt.Printf("warning: could not open db: %v (scan will not be saved)\n", err)
		}
		defer func() {
			if store != nil {
				store.Close()
			}
		}()

		e := engine.New()
		e.Register(&recon.ReconModule{})
		e.Register(&portscan.PortscanModule{})
		onlineFlag, _ := cmd.Flags().GetBool("online")
		e.Register(&vulncheck.VulncheckModule{Online: onlineFlag})
		e.Register(&webprobe.WebprobeModule{})
		e.Register(&dirscan.DirscanModule{})
		e.Register(&apiscanner.APIScannerModule{})
		e.Register(&crawler.CrawlerModule{})

		scanID := uuid.NewString()

		// Write "running" row immediately — crash/kill still shows in history.
		if store != nil {
			if err := store.SaveRun(scanID, target, profile, "running", modules, time.Now()); err != nil {
				fmt.Printf("warning: could not save scan run: %v\n", err)
			}
		}

		var tasks []engine.Task
		for _, m := range modules {
			tasks = append(tasks, engine.Task{Module: m, Target: target})
		}

		run := &engine.ScanRun{
			ID:     scanID,
			Target: target,
			Status: "running",
			Tasks:  tasks,
		}

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()

		result := e.Run(ctx, run, 4)
		result.Status = "finished"
		result.Results = findings.Process(result.Results)
		surface := attacksurface.Build(result.Results)
		result.Results = correlator.Correlate(result.Target, result.Results, surface)

		// Update row with findings and finished status.
		if store != nil {
			if err := store.UpdateRun(result.ID, result.Status, result.Results, result.Finished); err != nil {
				fmt.Printf("warning: could not update scan run: %v\n", err)
			}
		}

		report := output.BuildReport(result.ID, result.Status, result.Target,
			result.Started, result.Finished, modules, result.Results)

		switch {
		case jsonOut:
			j, err := output.RenderJSON(report)
			if err != nil {
				fmt.Println("error rendering JSON:", err)
				os.Exit(1)
			}
			fmt.Println(j)
		case reportFmt == "markdown":
			md := output.RenderMarkdown(report)
			if reportOut != "" {
				if err := os.WriteFile(reportOut, []byte(md), 0644); err != nil {
					fmt.Println("error writing report file:", err)
					os.Exit(1)
				}
				fmt.Printf("report written to %s\n", reportOut)
			} else {
				fmt.Println(md)
			}
		default:
			fmt.Print(output.RenderTerminal(report))
		}
	},
}

var historyCmd = &cobra.Command{
	Use:   "history",
	Short: "List past scan runs",
	Run: func(cmd *cobra.Command, args []string) {
		store, err := db.NewStore(dbPath)
		if err != nil {
			fmt.Printf("error opening db: %v\n", err)
			os.Exit(1)
		}
		defer store.Close()

		records, err := store.ListRuns()
		if err != nil {
			fmt.Printf("error listing runs: %v\n", err)
			os.Exit(1)
		}
		if len(records) == 0 {
			fmt.Println("no scan runs found.")
			return
		}

		fmt.Printf("%-38s  %-35s  %-10s  %s\n", "ID", "TARGET", "STATUS", "STARTED")
		fmt.Printf("%-38s  %-35s  %-10s  %s\n",
			"--------------------------------------",
			"-----------------------------------",
			"----------", "-------------------")
		for _, r := range records {
			started := r.StartedAt.Local().Format("2006-01-02 15:04:05")
			if r.StartedAt.IsZero() {
				started = "—"
			}
			fmt.Printf("%-38s  %-35s  %-10s  %s\n",
				r.ID, r.Target, r.Status, started)
		}
	},
}

var showCmd = &cobra.Command{
	Use:   "show <scan-id>",
	Short: "Show full report for a past scan run",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		scanID := args[0]
		jsonOut, _ := cmd.Flags().GetBool("json")
		reportFmt, _ := cmd.Flags().GetString("report")
		reportOut, _ := cmd.Flags().GetString("out")

		store, err := db.NewStore(dbPath)
		if err != nil {
			fmt.Printf("error opening db: %v\n", err)
			os.Exit(1)
		}
		defer store.Close()

		rec, err := store.GetRun(scanID)
		if err != nil {
			fmt.Printf("error: %v\n", err)
			os.Exit(1)
		}

		report := output.BuildReport(rec.ID, rec.Status, rec.Target,
			rec.StartedAt, rec.FinishedAt, rec.Modules, rec.Findings)

		switch {
		case jsonOut:
			j, err := output.RenderJSON(report)
			if err != nil {
				fmt.Println("error:", err)
				os.Exit(1)
			}
			fmt.Println(j)
		case reportFmt == "markdown":
			md := output.RenderMarkdown(report)
			if reportOut != "" {
				if err := os.WriteFile(reportOut, []byte(md), 0644); err != nil {
					fmt.Println("error writing file:", err)
					os.Exit(1)
				}
				fmt.Printf("report written to %s\n", reportOut)
			} else {
				fmt.Println(md)
			}
		default:
			fmt.Print(output.RenderTerminal(report))
		}
	},
}

var checklistCmd = &cobra.Command{
	Use:   "checklist",
	Short: "Print manual test checklist for an engagement",
	Run: func(cmd *cobra.Command, args []string) {
		target, _ := cmd.Flags().GetString("target")
		category, _ := cmd.Flags().GetString("category")
		dbPath := "data/checklist.json"

		data, err := os.ReadFile(dbPath)
		if err != nil {
			fmt.Printf("error reading checklist: %v\n", err)
			os.Exit(1)
		}

		var cl struct {
			Categories []struct {
				ID          string `json:"id"`
				Name        string `json:"name"`
				Description string `json:"description"`
				Items       []struct {
					ID    string `json:"id"`
					Title string `json:"title"`
					Hint  string `json:"hint"`
				} `json:"items"`
			} `json:"categories"`
		}
		if err := json.Unmarshal(data, &cl); err != nil {
			fmt.Printf("error parsing checklist: %v\n", err)
			os.Exit(1)
		}

		if target != "" {
			fmt.Printf("checklist for target: %s\n\n", target)
		}

		total := 0
		for _, cat := range cl.Categories {
			if category != "" && cat.ID != category {
				continue
			}
			fmt.Printf("[ %s ] %s\n", cat.Name, cat.Description)
			fmt.Println(strings.Repeat("─", 60))
			for _, item := range cat.Items {
				fmt.Printf("  [ ] %s\n", item.Title)
				fmt.Printf("      hint: %s\n\n", item.Hint)
				total++
			}
		}
		fmt.Printf("─── total: %d checks\n", total)
	},
}

var chainsCmd = &cobra.Command{
	Use:   "chains <scan-id>",
	Short: "Show attack chain narrative for a past scan",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		scanID := args[0]

		store, err := db.NewStore(dbPath)
		if err != nil {
			fmt.Printf("error opening db: %v\n", err)
			os.Exit(1)
		}
		defer store.Close()

		rec, err := store.GetRun(scanID)
		if err != nil {
			fmt.Printf("error: %v\n", err)
			os.Exit(1)
		}

		surface := attacksurface.Build(rec.Findings)
		chains := chainbuilder.Build(rec.Target, rec.Findings, surface)

		if len(chains) == 0 {
			fmt.Println("No attack chains identified for this target — this is a GOOD sign, or consider a deeper scan (more modules/paths).")
			return
		}

		fmt.Printf("goaudit attack chains — %s\n", rec.Target)
		fmt.Printf("%d chain(s) identified from %d findings\n\n", len(chains), len(rec.Findings))

		for _, c := range chains {
			fmt.Printf("=== [%s] %s ===\n", c.Severity, c.Name)
			fmt.Printf("%s\n\n", c.RiskNote)
			for _, s := range c.Steps {
				fmt.Printf("  %d. %s\n", s.Order, s.Title)
				if s.Description != "" {
					fmt.Printf("     %s\n", s.Description)
				}
				if s.ChecklistRef != "" {
					fmt.Printf("     checklist ref: %s\n", s.ChecklistRef)
				}
				if len(s.FindingRefs) > 0 {
					fmt.Printf("     supporting findings: %v\n", s.FindingRefs)
				}
			}
			fmt.Println()
		}
	},
}

func init() {
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "path to YAML config file")
	rootCmd.PersistentFlags().StringVar(&profile, "profile", "", "named profile from config file")

	reconCmd.Flags().StringP("target", "t", "", "target domain or IP (required)")
	reconCmd.Flags().Bool("json", false, "output as JSON")
	reconCmd.Flags().String("report", "", "report format: markdown")
	reconCmd.Flags().String("out", "", "write report to file (used with --report)")
	reconCmd.Flags().StringSlice("modules", nil, "comma-separated modules to run recon,portscan,vulncheck,webprobe,dirscan,apiscanner,crawler (default:all)")
	reconCmd.Flags().Bool("online", false, "enable live NVD CVE lookup in vulncheck (opt-in, offline is default)")

	showCmd.Flags().Bool("json", false, "output as JSON")
	showCmd.Flags().String("report", "", "report format: markdown")
	showCmd.Flags().String("out", "", "write report to file (used with --report)")
	checklistCmd.Flags().StringP("target", "t", "", "target for the engagement (informational)")
	checklistCmd.Flags().String("category", "", "filter by category id: injection, access-control, injection-client, ssrf-and-traversal, api-and-logic, advanced")

	rootCmd.AddCommand(reconCmd)
	rootCmd.AddCommand(historyCmd)
	rootCmd.AddCommand(showCmd)
	rootCmd.AddCommand(checklistCmd)
	rootCmd.AddCommand(chainsCmd)
}

func main() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}
