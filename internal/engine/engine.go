package engine

import (
	"context"
	"sync"
	"time"

	"github.com/yohannes18/goaudit/internal/findings"
)

// perModuleTimeout is the execution budget given to EACH module
// individually, not shared across the whole ScanRun. A module that
// hangs or is slow only affects itself, not modules dispatched after
// it. Chosen to comfortably cover the slowest observed module (recon's
// external CT log/WHOIS lookups, dirscan/apiscanner's ~70-90 path
// probes) with margin, while still failing fast enough that a scan
// doesn't hang indefinitely if a target is unreachable.
const perModuleTimeout = 25 * time.Second

// Module is the contract every scanner module must satisfy.
// Defined here too (mirrors plugins.Module) so the engine has
// no import dependency on the plugins package.
type Module interface {
	Name() string
	Run(ctx context.Context, target string) ([]findings.Finding, error)
}

type Task struct {
	Module string
	Target string
}

type ScanRun struct {
	ID       string
	Target   string
	Profile  string
	Status   string // "queued" | "running" | "finished" | "error"
	Tasks    []Task
	Results  []findings.Finding
	Started  time.Time
	Finished time.Time
}

// Engine owns the registered modules and executes a ScanRun against them.
type Engine struct {
	modules map[string]Module
}

func New() *Engine {
	return &Engine{modules: make(map[string]Module)}
}

// Register adds a module so it can be referenced by name in a ScanRun's Tasks.
func (e *Engine) Register(m Module) {
	e.modules[m.Name()] = m
}

// taskResult carries one task's outcome back through the fan-in channel.
type taskResult struct {
	findings []findings.Finding
	err      error
	module   string
}

// Run executes every task in the ScanRun concurrently, bounded by a
// worker pool, and aggregates all findings into run.Results.
// One module erroring does not stop the others — isolation per section 4.1.
func (e *Engine) Run(ctx context.Context, run *ScanRun, maxConcurrency int) *ScanRun {
	run.Started = time.Now()

	taskCh := make(chan Task)
	resultCh := make(chan taskResult)

	var wg sync.WaitGroup
	for i := 0; i < maxConcurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for task := range taskCh {
				mod, ok := e.modules[task.Module]
				if !ok {
					resultCh <- taskResult{module: task.Module, err: errModuleNotFound(task.Module)}
					continue
				}

				// Per-module timeout: derived fresh from the parent ctx
				// at the moment THIS task starts, not shared across all
				// tasks in the ScanRun. This fixes a real bug where a
				// slow module dispatched early (e.g. recon's external
				// CT log/WHOIS lookups) could exhaust a scan-wide
				// deadline before later modules got a real chance to
				// run. The parent ctx is still the source for
				// cancellation (Ctrl+C / explicit scan-wide timeout
				// still propagates immediately to every in-flight
				// module), it just no longer ALSO acts as each
				// individual module's execution budget.
				taskCtx, cancel := context.WithTimeout(ctx, perModuleTimeout)
				f, err := mod.Run(taskCtx, task.Target)
				cancel()

				resultCh <- taskResult{module: task.Module, findings: f, err: err}
			}
		}()
	}

	// Feed tasks in, respecting cancellation.
	go func() {
		defer close(taskCh)
		for _, t := range run.Tasks {
			select {
			case taskCh <- t:
			case <-ctx.Done():
				return
			}
		}
	}()

	// Close resultCh once all workers finish.
	go func() {
		wg.Wait()
		close(resultCh)
	}()

	for res := range resultCh {
		if res.err != nil {
			// Isolation: log and continue, don't abort the whole run.
			// A real logger comes later; for now this is a placeholder.
			continue
		}
		run.Results = append(run.Results, res.findings...)
	}

	run.Finished = time.Now()
	return run
}

type errModuleNotFoundType string

func (e errModuleNotFoundType) Error() string {
	return "module not registered: " + string(e)
}

func errModuleNotFound(name string) error {
	return errModuleNotFoundType(name)
}