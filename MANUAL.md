# goaudit Manual

`goaudit` is a local CLI for reconnaissance, lightweight audit reporting, scan history, and a manual testing checklist.

## Requirements

- Go 1.26.2 or newer
- A shell with access to the project directory: `project/goaudit`
- SQLite is bundled through the Go driver used by the project

## Build And Run

From the project root:

```bash
go build ./cmd/goaudit
./goaudit --help
```

Or run it directly without building first:

```bash
go run ./cmd/goaudit --help
```

The CLI stores scan history in a local SQLite file named `goaudit.db` in the directory where you run the command.

## Global Flags

These flags are available at the root command level:

- `--config <file>` load a YAML config file containing named module profiles
- `--profile <name>` select a profile from the loaded config

Profile selection happens before command-level overrides. If a profile is loaded and a `--modules` value is also provided to `recon`, the explicit module list wins.

## Commands

### `recon`

Run a scan against a target.

```bash
goaudit recon --target example.com
```

Required flag:

- `--target, -t` target domain or IP

Optional flags:

- `--json` print the report as JSON
- `--report markdown` render the report as Markdown
- `--out <file>` write the Markdown report to a file
- `--modules <list>` run only the selected modules
- `--online` enable live NVD CVE lookup in vulncheck

Default modules:

- `recon`
- `portscan`
- `vulncheck`
- `webprobe`
- `dirscan`
- `apiscanner`

What the command does:

1. Generates a scan ID.
2. Writes a `running` row immediately to `goaudit.db`.
3. Executes the enabled modules with a 3 minute timeout.
4. Processes and correlates findings.
5. Updates the database row with the final status and findings.
6. Prints the report in terminal, JSON, or Markdown form.

Example:

```bash
goaudit recon --target 192.168.1.10 --report markdown --out report.md
```

Example with a profile and a module override:

```bash
goaudit recon --config config/profiles.yaml --profile webapp --modules recon,webprobe --target app.local
```

### `history`

List past scan runs, newest first.

```bash
goaudit history
```

The output includes:

- `ID` scan ID
- `TARGET` scanned target
- `STATUS` run status
- `STARTED` start time

### `show <scan-id>`

Display the stored report for a specific scan.

```bash
goaudit show <scan-id>
```

Optional flags:

- `--json` print the stored report as JSON
- `--report markdown` render the report as Markdown
- `--out <file>` write the Markdown report to a file

Example:

```bash
goaudit show 7f5f1f64-7d1b-4a47-9f9f-9d6f1f8d8d42
```

### `checklist`

Print a manual test checklist from `data/checklist.json`.

```bash
goaudit checklist
```

Optional flags:

- `--target, -t` annotate the checklist with a target name
- `--category <id>` filter by category id

Available checklist categories:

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

## Output Formats

- Terminal output is the default.
- JSON output is available with `--json`.
- Markdown output is available with `--report markdown`.

The scan ID appears in the report header and in the history table.

## Data Files

- `goaudit.db` stores scan history and findings.
- `data/checklist.json` stores the manual test checklist.
- `data/vulns.json` stores HTTP header and configuration checks used by the vuln module.
- `config/profiles.yaml` stores example module profiles.

## Example Workflow

1. Run a scan:

   ```bash
   goaudit recon --target example.com
   ```

2. View past runs:

   ```bash
   goaudit history
   ```

3. Open a stored report:

   ```bash
   goaudit show <scan-id>
   ```

4. Save Markdown to disk when needed:

   ```bash
   goaudit show <scan-id> --report markdown --out scan-report.md
   ```

## Quick Help

For built-in CLI help:

```bash
goaudit --help
goaudit recon --help
goaudit history --help
goaudit show --help
goaudit checklist --help
```