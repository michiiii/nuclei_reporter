# Nuclei Report Generator

Generate a **static HTML report** from [Nuclei](https://github.com/projectdiscovery/nuclei) JSON output. Single file, no server, no build step.

**Repo:** [github.com/michiiii/nuclei_reporter](https://github.com/michiiii/nuclei_reporter)

- Filter by severity, host, or template
- Click a finding for a detail view (request/response, cURL with syntax highlighting)
- Copy to clipboard for Request, Response, and cURL
- Dark theme only

## Install (pipx)

From GitHub:

```bash
pipx install git+https://github.com/michiiii/nuclei_reporter.git
```

From a local clone:

```bash
git clone https://github.com/michiiii/nuclei_reporter.git && cd nuclei_reporter
pipx install .
```

## Generate the JSON input

Run [Nuclei](https://github.com/projectdiscovery/nuclei) with `-json-export` to produce the JSON file this tool reads:

```bash
nuclei -severity high,critical,medium -o nuclei_scan.txt -json-export output.json -u https://example.com
```

Then run `nuclei-report` (see below) to turn `output.json` into an HTML report.

## Usage

```bash
# Default: read output.json, write report.html
nuclei-report

# Custom input/output
nuclei-report -i output.json -o report.html

# Options
nuclei-report --help
```

Open the generated `report.html` in a browser (no HTTP server required).

## Requirements

- Python 3.7+
- No extra dependencies (stdlib only)

## Input / output

- **Input:** Nuclei JSON (array of findings or NDJSON). Defensive parsing for schema differences.
- **Output:** Self-contained HTML with embedded data, client-side filtering, and syntax-highlighted code blocks.
