# Bug Bounty Recon Framework

A scope-aware reconnaissance orchestrator for bug bounty work. It chains six
open-source tools into one workflow and saves everything in an organized
workspace per target.

> **Authorized use only.** Run this only against assets that a bug bounty
> program or the asset owner has explicitly permitted. Discovering a host does
> not authorize testing it. You are responsible for following each program's
> rules on scope, automated scanning and rate limits.

## What it does

```
Scope check -> subfinder -> dnsx -> httpx -> gau + katana -> endpoint filtering -> gowitness -> reports
```

| Step | Tool | Purpose |
|------|------|---------|
| 1 | (built in) | Authorization confirmation and scope validation |
| 2 | subfinder | Passive subdomain enumeration |
| 3 | dnsx | DNS resolution |
| 4 | httpx | Live hosts, status, title, technologies |
| 5 | gau | Historical URLs from public archives |
| 6 | katana | Crawling and JavaScript endpoint discovery |
| 7 | gowitness | Screenshots of live hosts |

It does not exploit, brute-force or attack anything. Its output is a list of
**candidates for manual testing**, not confirmed vulnerabilities.

## Screenshots

Example output using the placeholder domain `example.com`.

### Main Interface

![Recon Interface](screenshot-menu.png)

### Running Reconnaissance

![Recon Execution](screenshot-run.png)

### Generated Report

![Recon Report](screenshot-report.png)

## Scope safety

- Default deny: only hosts matching an in-scope rule enter the pipeline.
- Out-of-scope rules always override in-scope rules.
- Redirects are checked against scope. Hosts that redirect out of scope are
  recorded but never crawled or screenshotted.
- Every tool's output is filtered against scope again before it is saved.

Scope entries (one per line, `#` for comments):

```
example.com        # that exact host only
*.example.com      # any subdomain (not example.com itself)
```

An out-of-scope entry also excludes everything beneath it
(`dev.example.com` excludes `a.dev.example.com`).

## Requirements

- Python 3.8+
- Go, to install the tools below
- Chrome or Chromium (needed by gowitness for screenshots)

```bash
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/sensepost/gowitness@latest
```

Make sure `~/go/bin` is on your `PATH`, then verify:

```bash
python3 recon.py --check-tools
```

## Usage

```bash
python3 recon.py
```

```
[1] Add New Target
[2] Run Recon
[3] View Previous Targets
[4] Update Target Scope
[5] View Recon Results
[6] Exit
```

1. **Add New Target**: enter the domain, program name, and the in-scope and
   out-of-scope entries from the program's policy page.
2. **Run Recon**: pick the target and confirm you are authorized.
3. **View Recon Results**: read the summary and browse the output files.

Non-interactive:

```bash
python3 recon.py --target example.com --run --confirm-authorized
```

## Configuration

`config/settings.json` is created on first run.

```json
{
  "threads": 5,
  "rate_limit": 10,
  "rate_limits": { "httpx": 5, "katana": 3 },
  "timeout_seconds": 10,
  "tool_timeout_seconds": 3600,
  "katana_depth": 2,
  "katana_crawl_duration": "5m",
  "gau_threads": 5,
  "gowitness_threads": 2,
  "custom_headers": ["X-Bug-Bounty: yourhandle"]
}
```

- `rate_limit` is the default requests per second. `rate_limits` overrides it
  per tool (`subfinder`, `dnsx`, `httpx`, `katana`). `0` means no limit.
- `custom_headers` is sent by httpx and katana, for programs that require an
  identifying header.
- Start low and raise values only if the program's policy allows it.

## Output layout

```
targets/example.com/
├── scope/              in-scope.txt, out-of-scope.txt
├── 01-subdomains/      all.txt, resolved.txt, new-assets.txt, excluded-by-scope.txt
├── 02-live-hosts/      live-hosts.json, live-urls.txt, safe-urls.txt
├── 03-urls/            historical.txt, all-urls.txt
├── 04-crawling/        endpoints.jsonl, crawled-urls.txt
├── 05-parameters/      parameter-urls.txt, endpoint-categories.json
├── 06-screenshots/     screenshots/ and the gowitness database
└── reports/            summary.txt, recon.json
```

View screenshots in a browser:

```bash
cd targets/example.com/06-screenshots
gowitness report server
```

## Notes

- Redirects are checked one hop at a time. A chain that leaves scope after a
  second hop is not caught, and gowitness uses a real browser.
- Do not commit `targets/`, `logs/` or `config/` to a public repository. They
  contain program data and your handle.

## Disclaimer

Provided for lawful, authorized security testing. The author accepts no
responsibility for misuse.
