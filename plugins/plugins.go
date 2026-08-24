package plugins

import (
	"context"

	"github.com/yohannes18/goaudit/internal/findings"
)

// Module is the contract every goaudit scanner module must satisfy.
//
// To add a new module:
//  1. Create a new package under internal/modules/<name>/
//  2. Define a struct that implements Name() and Run()
//  3. Register it with engine.Register() in cmd/goaudit/main.go
//  4. Add it to the ScanRun Tasks slice
//  5. Add severity rules for its Finding titles in internal/findings/findings.go
//
// No changes to the engine, findings, or output layers are required.
// That is the point of this interface.
type Module interface {
	Name() string
	Run(ctx context.Context, target string) ([]findings.Finding, error)
}