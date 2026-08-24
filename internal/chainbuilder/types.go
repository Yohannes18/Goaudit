package chainbuilder

import (
	"github.com/yohannes18/goaudit/internal/findings"
)

// ChainStep is one step in an attack narrative. It explains WHAT was
// found and WHY it matters — it never contains a ready-to-run command
// that performs an exploitation or data-extraction action. That
// boundary is deliberate: goaudit detects and explains, it does not
// assemble exploit tooling. See project plan section on chain
// narrative scope for the full reasoning.
type ChainStep struct {
	Order        int
	Title        string
	Description  string
	Evidence     string
	ChecklistRef string // references a data/checklist.json item ID, not a command
	FindingRefs  []string
}

// AttackChain is a ranked narrative built from a combination of
// findings that together represent a bigger risk than any one alone.
type AttackChain struct {
	ID        string
	Name      string
	Severity  findings.Severity
	RiskNote  string
	Steps     []ChainStep
}
