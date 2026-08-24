# goaudit

goaudit is a local, self-contained CLI for reconnaissance, lightweight audit reporting, scan history, and manual test checklist support. It is designed to run from a workstation or lab environment and keep scan history in a local SQLite database rather than a remote service.

## What It Does

- Runs modular reconnaissance and audit checks against a target.
- Stores scan runs and findings in a local `goaudit.db` file.
- Renders reports in terminal, JSON, or Markdown format.
- Provides a searchable history of past runs.
- Prints a curated manual testing checklist for common web and API issues.

## Requirements

- Go 1.26.2 or newer.
- A shell in the `project/goaudit` directory.
- No external database is required; SQLite is bundled through the Go driver dependency.

## Quick Start

Build the binary and view the help output:

```bash
go build ./cmd/goaudit
./goaudit --help
```

Or run it directly without building:

```bash
go run ./cmd/goaudit --help
```

Run your first scan:

```bash
goaudit recon --target example.com
```

## Commands

### recon

Runs the scan pipeline against a target.

Required flag:

- `--target, -t` target domain or IP address.

Useful flags:

- `--json` print the final report as JSON.
- `--report markdown` render the final report as Markdown.
- `--out <file>` write the Markdown report to a file.
- `--modules <list>` restrict the scan to selected modules.
- `--online` enable live NVD lookup in the vulncheck module.

Default modules:

- `recon`
- `portscan`
- `vulncheck`
- `webprobe`
- `dirscan`
- `apiscanner`

Example:

```bash
goaudit recon --target 192.168.1.10 --report markdown --out report.md
```

Example with explicit module selection:

```bash
goaudit recon --target app.local --modules recon,webprobe,vulncheck
```

### history

Lists past scan runs, newest first.

```bash
goaudit history
```

The table includes the scan ID, target, status, and start time.

### show

Displays a stored scan report by scan ID.

```bash
goaudit show <scan-id>
```

Useful flags:

- `--json` print the stored report as JSON.
- `--report markdown` render the report as Markdown.
- `--out <file>` write the Markdown report to a file.

Example:

```bash
goaudit show 7f5f1f64-7d1b-4a47-9f9f-9d6f1f8d8d42 --report markdown --out scan-report.md
```

### checklist

Prints the manual testing checklist bundled with the project.

```bash
goaudit checklist
```

Useful flags:

- `--target, -t` annotate the checklist with a target name.
- `--category <id>` filter the output by category id.

Available category ids:

- `injection`
- `access-control`
- `injection-client`
- `ssrf-and-traversal`
- `api-and-logic`
- `advanced`

Example:

```bash
goaudit checklist --category api-and-logic
```

## Configuration

goaudit accepts a YAML config file for named module profiles.

```yaml
profiles:
  webapp:
    modules:
      - recon
      - webprobe
      - vulncheck
      - dirscan
      - apiscanner
```

Use it with:

```bash
goaudit recon --config config/profiles.yaml --profile webapp --target app.local
```

The repository includes sample profiles in `config/profiles.yaml`:

- `quick`
- `webapp`
- `full`

If `--modules` is also provided, it overrides the selected profile.

## Output And Storage

Terminal output is the default. Use `--json` for structured output or `--report markdown` to render a report suitable for saving.

Scan data is stored in `goaudit.db` in the current working directory. If the database cannot be opened, scans still run, but history will not be saved.

Bundled data files:

- `data/checklist.json` contains the manual checklist categories and test ideas.
- `data/vulns.json` contains the HTTP header and configuration checks used by the vuln module.

## Project Layout

- `cmd/goaudit` holds the CLI entry point.
- `config` loads YAML profiles.
- `db` manages the SQLite history store.
- `internal/modules` contains the scan modules.
- `internal/output` renders terminal, JSON, and Markdown reports.
- `data` holds bundled checklist and vulnerability reference data.

## Typical Workflow

1. Run a recon scan.
2. Check `history` for the scan ID.
3. Open the stored report with `show`.
4. Export Markdown if you need to hand the result off to another tool or a client.

## Help

```bash
goaudit --help
goaudit recon --help
goaudit history --help
goaudit show --help
goaudit checklist --help
```