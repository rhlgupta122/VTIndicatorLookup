# IndicatorLookup

A cross-platform Python GUI application to query VirusTotal for multiple indicator types (hashes, URLs, domains, IPs) and export results to CSV. It also supports submitting files to VirusTotal, auto-submitting URLs for analysis when not found, and running predefined mixed indicator test cases via a separate command.

## Features
- Basic mode: indicator, type, detection prevalence (malicious+suspicious over total vendors)
- Advanced mode: full VirusTotal response flattened to CSV columns
- Auto-classifies inputs: SHA‑1, SHA‑256, MD5, URL, domain, IPv4/IPv6
- Auto‑submit URLs not yet present in VirusTotal, wait for analysis, then fetch results
- File submission from GUI (single files or ZIP archives); ZIPs are unpacked and files submitted individually. If ZIP is password‑protected, the app tries the password "infected".
- Outputs CSV to `output/` as `<YYYYmmdd_HHMMSS>_<HOSTNAME>.csv`
- Separate CLI to run predefined 5–10 indicator mix test cases with CSV output to `output/tests/`
- Works on Windows, macOS, Linux

## Installation
1) Ensure Python 3.9+ is installed.
2) Create and activate a virtual environment.
3) From the project root, install dependencies:

```bash
python -m pip install --upgrade pip
python -m pip install .
```

Alternatively for dev tools:
```bash
python -m pip install .[dev]
```

## API Key Setup
Set your VirusTotal API key in an environment variable or a `.env` file in the project root.

- Environment variable:
```bash
setx VT_API_KEY "<YOUR_API_KEY>"   # Windows (new shells)
# or for current PowerShell session
$env:VT_API_KEY = "<YOUR_API_KEY>"
```
```bash
export VT_API_KEY="<YOUR_API_KEY>" # macOS/Linux (bash/zsh)
```

- `.env` file (create in project root):
```
VT_API_KEY=<YOUR_API_KEY>
```

Note: Do not commit your `.env` or API keys.

## Running the App
From the project root:

```bash
python -m indicator_lookup
```

### GUI usage
1) Enter comma‑separated indicators in the large text box.
2) Choose output mode: "Basic" or "Advanced".
3) Click "Submit Indicators" to query VirusTotal and write results to CSV.
4) To submit files for analysis, click "Submit File...", choose a file:
   - For normal files, the app uploads and waits for analysis to complete before showing status.
   - For ZIP archives, the app extracts and submits each contained file. If entries are password‑protected, the app retries with password `infected`.
5) To bulk submit from a CSV, click "Submit CSV..." and pick a CSV. The app will look for an `indicator` or `value` column, or else use the first column.

Notes:
- If a URL is not found in VirusTotal, the app auto‑submits it for analysis and waits before fetching the results.
- If a file hash (MD5/SHA1/SHA256) is not found, the app records `FILE_NOT_FOUND` in Basic mode or `{ "error": "FILE_NOT_FOUND" }` in Advanced mode; it does not upload binaries implicitly for hashes.
 - After file submission, the app saves a CSV row per file with prevalence counts (in Advanced mode, prevalence columns are included at the front of the CSV).

## Running Predefined Test Cases (separate command)
The project includes extensive mixed indicator test cases (5–10 per case). They query VirusTotal and export CSVs under `output/tests/`.

```bash
indicator-lookup-tests --mode basic     # or advanced / both
# Optionally run specific cases by name (defaults to all):
indicator-lookup-tests --mode both --cases all_types_small web_mixed
```

Requires `VT_API_KEY` to be set (see API Key Setup). Each case runs in Basic and/or Advanced mode and creates timestamped CSV files.

## Usage Guide
1) Launch the app. Enter comma-separated indicators in the multi-line box.
   - Examples: `8.8.8.8, example.com, https://example.com, d41d8cd98f00b204e9800998ecf8427e`
2) Select mode: Basic or Advanced.
3) Click Submit. The app will query VirusTotal and create a CSV in `output/`.
4) A success dialog shows the path to the CSV file.

### CSV Structure
- Basic mode columns: `indicator,type,detection_prevalence`
  - `detection_prevalence` is `malicious+suspicious / total_engines` when available; otherwise `N/A`.
- Advanced mode columns: `indicator,type,<flattened VirusTotal fields...>`
  - Nested objects are flattened with dot notation (e.g., `attributes.last_analysis_stats.malicious`). Lists are indexed (e.g., `attributes.tags[0]`). Columns are the union across all rows.

### Special values in Basic mode
- `NOT_FOUND`: Lookup returned no record (domains/IPs/URLs before auto‑submit completes).
- `FILE_NOT_FOUND`: No record for the given file hash (MD5/SHA1/SHA256). The app does not auto‑upload binaries for hash inputs.
- `ERROR: <message>`: An error occurred (e.g., rate limit, network issue). See message for details.

## API Quota Considerations
- VirusTotal has rate limits per API key and endpoint.
- Avoid large batches in one run to prevent throttling.
- If rate-limited, the app will surface the error returned by the API. Try again later or reduce batch size.

### Analysis polling
- For URL submissions and file uploads, the app polls the analysis status until `completed` or until a timeout (about 2 minutes) is reached, then proceeds to fetch the object (URL or file). Results may still evolve over time as more engines report.

## Troubleshooting
- Missing API key: Set `VT_API_KEY` via environment or `.env`.
- Permission errors on output: Ensure write access to the project directory.
- Network/HTTP errors: Check connectivity and that your API key is valid and active.
- URL lookups require a canonical ID; the app handles encoding automatically.
- ZIP extraction errors: Ensure the archive is valid; if password‑protected, the app tries `infected`. Unsupported/unknown passwords will fail extraction for that entry.
- Executables and sensitive data: Verify you have permission to upload binaries to VirusTotal before using file submission features.

## Command reference

### GUI
```bash
indicator-lookup
```

### Test cases CLI
```bash
indicator-lookup-tests --mode {basic|advanced|both} [--cases CASE [CASE ...]]
```
Options:
- `--mode`: Output format to generate.
- `--cases`: Optional subset of cases to run. Omit to run all.

## Future Enhancements
- Integration with urlscan.io for deeper URL analysis
- Option to batch process from an uploaded CSV
- Multi-threading for faster queries

## Development
- Lint: `ruff check .`
- Format: `black .`
- Type check: `mypy src/`
- Tests: `pytest`
