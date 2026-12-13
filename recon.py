#!/usr/bin/env python3
"""
Bug Bounty Recon Framework  v1.0
================================
Scope-aware orchestration of:
    subfinder -> dnsx -> httpx -> (gau + katana) -> endpoint filtering -> gowitness

FOR AUTHORIZED TESTING ONLY. Only run this against assets that a bug bounty
program (or the asset owner) has explicitly permitted. Discovery is not
authorization: only hosts matching your in-scope rules enter the active
pipeline, and out-of-scope rules always win.

Usage
-----
    python3 recon.py                       # interactive menu
    python3 recon.py --check-tools         # verify the six tools are installed
    python3 recon.py --target example.com --run [--confirm-authorized]

Scope file syntax (targets/<domain>/scope/*.txt), one entry per line, '#' = comment
    example.com        exact host only
    *.example.com      any subdomain of example.com (NOT example.com itself)
    out-of-scope: an entry excludes that host AND everything beneath it
                  (dev.example.com also excludes a.dev.example.com).

Required tools (Go): subfinder, dnsx, httpx (ProjectDiscovery), gau, katana, gowitness
"""

import argparse
import json
import logging
import os
import re
import shutil
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urljoin, urlparse

VERSION = "1.0"
BASE_DIR = Path(os.environ.get("BBRECON_HOME", Path(__file__).resolve().parent))
CONFIG_DIR = BASE_DIR / "config"
TARGETS_DIR = BASE_DIR / "targets"
LOGS_DIR = BASE_DIR / "logs"

DEFAULT_SETTINGS = {
    "threads": 20,
    "rate_limit": 50,                 # requests/second passed to tools that support it
    "timeout_seconds": 10,            # per-request timeout
    "tool_timeout_seconds": 3600,     # hard cap per tool invocation
    "katana_depth": 3,
    "katana_crawl_duration": "10m",   # per-target crawl cap
    "gau_threads": 5,
    "gowitness_threads": 4,
    "custom_headers": [],             # e.g. ["X-Bug-Bounty: yourhandle"] if the program requires it
    "static_extensions": "png,jpg,jpeg,gif,css,woff,woff2,ttf,eot,svg,ico,mp4,mp3,webp",
}

DEFAULT_TOOLS = {
    "subfinder": {"path": "subfinder",
                  "install": "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"},
    "dnsx": {"path": "dnsx",
             "install": "go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest"},
    "httpx": {"path": "httpx",
              "install": "go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest"},
    "gau": {"path": "gau",
            "install": "go install github.com/lc/gau/v2/cmd/gau@latest"},
    "katana": {"path": "katana",
               "install": "go install github.com/projectdiscovery/katana/cmd/katana@latest"},
    "gowitness": {"path": "gowitness",
                  "install": "go install github.com/sensepost/gowitness@latest"},
}

ENDPOINT_CATEGORIES = {
    "api": r"/api(/|$)|/v\d+(/|$)|/graphql|/rest/|/gql",
    "api-docs": r"swagger|openapi|api-docs|/redoc|/docs?(/|$)",
    "login": r"login|signin|sign-in|/auth|/sso|/oauth|logout",
    "registration": r"regist|signup|sign-up|/join|/enroll",
    "user-profile": r"/(user|users|profile|profiles|account|accounts|member|members|me|settings)(/|$)",
    "admin": r"admin|/manage|/dashboard|/console|/backoffice|/cpanel",
    "javascript": r"\.js$",
    "json": r"\.json$",
}

DOMAIN_RE = re.compile(r"^([a-z0-9-]+\.)+[a-z0-9-]{2,}$")
RULE_RE = re.compile(r"^(\*\.)?([a-z0-9-]+\.)+[a-z0-9-]{2,}$")

log = logging.getLogger("recon")


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #
def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def info(msg): print(f"[+] {msg}")
def warn(msg): print(f"[!] {msg}")
def fail(msg): print(f"[-] {msg}")


def setup_logging():
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    logfile = LOGS_DIR / f"recon-{datetime.now().strftime('%Y%m%d')}.log"
    handler = logging.FileHandler(logfile, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(handler)
    log.setLevel(logging.INFO)


def read_lines(path):
    p = Path(path)
    if not p.exists():
        return []
    return [l.strip() for l in p.read_text(encoding="utf-8", errors="ignore").splitlines() if l.strip()]


def write_lines(path, items, keep_order=False):
    items = [i for i in items if i]
    data = list(dict.fromkeys(items)) if keep_order else sorted(set(items))
    Path(path).write_text("\n".join(data) + ("\n" if data else ""), encoding="utf-8")
    return len(data)


def load_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def save_json(path, data):
    Path(path).write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def iter_jsonl(path):
    for line in read_lines(path):
        try:
            yield json.loads(line)
        except ValueError:
            continue


def host_of(value):
    """Extract a normalised hostname from a URL, host:port or bare host."""
    value = (value or "").strip().lower()
    if not value:
        return ""
    if "://" not in value:
        value = "//" + value
    try:
        host = urlparse(value).hostname
    except ValueError:
        return ""
    return (host or "").rstrip(".")


def ensure_config():
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    if not (CONFIG_DIR / "settings.json").exists():
        save_json(CONFIG_DIR / "settings.json", DEFAULT_SETTINGS)
    if not (CONFIG_DIR / "tools.json").exists():
        save_json(CONFIG_DIR / "tools.json", DEFAULT_TOOLS)
    TARGETS_DIR.mkdir(parents=True, exist_ok=True)
    LOGS_DIR.mkdir(parents=True, exist_ok=True)


def load_settings():
    s = dict(DEFAULT_SETTINGS)
    s.update(load_json(CONFIG_DIR / "settings.json", {}) or {})
    return s


def load_tools():
    t = {k: dict(v) for k, v in DEFAULT_TOOLS.items()}
    for k, v in (load_json(CONFIG_DIR / "tools.json", {}) or {}).items():
        t.setdefault(k, {}).update(v)
    return t


# --------------------------------------------------------------------------- #
# Scope
# --------------------------------------------------------------------------- #
def clean_rule(line):
    line = line.split("#", 1)[0].strip().lower()
    line = re.sub(r"^[a-z]+://", "", line)
    line = line.split("/", 1)[0].split(":", 1)[0].rstrip(".")
    return line


def valid_rule(rule):
    return bool(RULE_RE.match(rule))


class Scope:
    """Out-of-scope always overrides in-scope. Default is deny."""

    def __init__(self, in_rules, out_rules):
        self.in_rules = sorted(set(in_rules))
        self.out_rules = sorted(set(out_rules))

    @classmethod
    def load(cls, scope_dir):
        def parse(name):
            rules = []
            for line in read_lines(Path(scope_dir) / name):
                r = clean_rule(line)
                if r and valid_rule(r):
                    rules.append(r)
                elif r:
                    warn(f"Ignoring invalid scope entry in {name}: {line!r}")
            return rules
        return cls(parse("in-scope.txt"), parse("out-of-scope.txt"))

    def _in(self, host):
        for r in self.in_rules:
            if r.startswith("*."):
                if host.endswith(r[1:]):            # '.example.com'
                    return True
            elif host == r:
                return True
        return False

    def _out(self, host):
        for r in self.out_rules:
            base = r[2:] if r.startswith("*.") else r
            if host == base or host.endswith("." + base):
                return True
        return False

    def allowed(self, host):
        host = host_of(host)
        if not host:
            return False
        if self._out(host):
            return False
        return self._in(host)

    def allowed_url(self, url):
        return self.allowed(host_of(url))

    def seeds(self):
        """Root domains handed to passive enumeration."""
        out = set()
        for r in self.in_rules:
            base = r[2:] if r.startswith("*.") else r
            if not self._out(base):
                out.add(base)
        return sorted(out)


# --------------------------------------------------------------------------- #
# Workspace
# --------------------------------------------------------------------------- #
class Workspace:
    def __init__(self, domain):
        self.domain = domain
        self.root = TARGETS_DIR / domain
        self.scope = self.root / "scope"
        self.subs = self.root / "01-subdomains"
        self.live = self.root / "02-live-hosts"
        self.urls = self.root / "03-urls"
        self.crawl = self.root / "04-crawling"
        self.params = self.root / "05-parameters"
        self.shots = self.root / "06-screenshots"
        self.reports = self.root / "reports"

    def exists(self):
        return self.scope.exists()

    def create(self):
        for d in (self.scope, self.subs, self.live, self.urls, self.crawl,
                  self.params, self.shots / "screenshots", self.reports):
            d.mkdir(parents=True, exist_ok=True)


def list_targets():
    if not TARGETS_DIR.exists():
        return []
    return sorted(p.name for p in TARGETS_DIR.iterdir() if (p / "scope").exists())


# --------------------------------------------------------------------------- #
# Recon pipeline
# --------------------------------------------------------------------------- #
class Recon:
    TOTAL_STEPS = 7

    def __init__(self, domain):
        self.ws = Workspace(domain)
        self.settings = load_settings()
        self.tools = load_tools()
        self.scope = Scope.load(self.ws.scope)
        self.stats = {"errors": [], "skipped_steps": []}
        self.live_records = []

    # -- tool execution ---------------------------------------------------- #
    def tool_path(self, name):
        return shutil.which(self.tools[name]["path"])

    def run_tool(self, name, args, stdin=None, cwd=None):
        exe = self.tool_path(name)
        if not exe:
            warn(f"{name} not found. Install: {self.tools[name].get('install', '')}")
            self.stats["errors"].append(f"{name} not installed")
            return None
        cmd = [exe] + [str(a) for a in args]
        log.info("RUN %s", " ".join(cmd))
        try:
            proc = subprocess.run(cmd, input=stdin, capture_output=True, text=True,
                                  timeout=self.settings["tool_timeout_seconds"], cwd=cwd)
        except subprocess.TimeoutExpired:
            warn(f"{name} hit the time limit; using partial output if any")
            self.stats["errors"].append(f"{name} timed out")
            return -1
        except OSError as exc:
            fail(f"{name} failed to start: {exc}")
            self.stats["errors"].append(f"{name}: {exc}")
            return None
        if proc.stderr.strip():
            log.info("%s stderr: %s", name, proc.stderr.strip()[-2000:])
        if proc.returncode != 0:
            warn(f"{name} exited with code {proc.returncode} (see logs)")
            self.stats["errors"].append(f"{name} exit {proc.returncode}")
        return proc.returncode

    def headers(self, flag="-H"):
        out = []
        for h in self.settings.get("custom_headers", []):
            out += [flag, h]
        return out

    def step(self, n, title):
        print(f"\n[{n}/{self.TOTAL_STEPS}] {title}")
        log.info("STEP %s %s", n, title)

    # -- 1. authorization + scope ------------------------------------------ #
    def step_authorization(self, confirmed):
        self.step(1, "Authorization and scope validation")
        auth = load_json(self.ws.scope / "authorization.json")
        if not auth:
            fail("No authorization record. Re-add the target or update its scope.")
            return False
        if not self.scope.in_rules:
            fail("in-scope.txt is empty. Nothing is authorized for testing.")
            return False
        overlap = [r for r in self.scope.in_rules if self.scope._out(r.lstrip("*."))]
        for r in overlap:
            warn(f"'{r}' is in scope but covered by an out-of-scope rule; out-of-scope wins.")
        print(f"    Program : {auth.get('program', '?')} {auth.get('program_url', '')}")
        print(f"    In scope: {', '.join(self.scope.in_rules)}")
        print(f"    Excluded: {', '.join(self.scope.out_rules) or '(none)'}")
        if not confirmed:
            ans = input("    Confirm you are authorized to test the in-scope assets above [yes/no]: ")
            if ans.strip().lower() != "yes":
                warn("Not confirmed. Aborting.")
                return False
        self.stats["authorization_confirmed_at"] = now()
        log.info("Authorization confirmed for %s", self.ws.domain)
        return True

    # -- 2. subdomains ------------------------------------------------------ #
    def step_subdomains(self):
        self.step(2, "Subdomain enumeration (passive)")
        ws = self.ws
        seeds = self.scope.seeds()
        write_lines(ws.subs / "seeds.txt", seeds)
        raw = ws.subs / "subfinder-raw.txt"
        raw.write_text("")
        self.run_tool("subfinder", ["-dL", ws.subs / "seeds.txt", "-silent", "-o", raw,
                                    "-rl", self.settings["rate_limit"]])
        candidates = set(read_lines(raw)) | set(seeds)
        in_scope = sorted(h for h in (host_of(c) for c in candidates) if self.scope.allowed(h))
        excluded = sorted(set(host_of(c) for c in candidates) - set(in_scope))
        previous = set(read_lines(ws.subs / "all.txt"))
        write_lines(ws.subs / "all.txt", in_scope)
        write_lines(ws.subs / "excluded-by-scope.txt", excluded)
        new_assets = sorted(set(in_scope) - previous) if previous else []
        write_lines(ws.subs / "new-assets.txt", new_assets)
        self.stats.update(subdomains_found=len(in_scope), subdomains_excluded=len(excluded),
                          new_assets=len(new_assets))
        info(f"{len(in_scope)} in-scope hosts, {len(excluded)} excluded, {len(new_assets)} new")
        return in_scope

    # -- 3. DNS ------------------------------------------------------------- #
    def step_dns(self, hosts):
        self.step(3, "DNS resolution")
        ws = self.ws
        if not hosts:
            self.stats["skipped_steps"].append("dns")
            return []
        out = ws.subs / "dns-records.jsonl"
        out.write_text("")
        rc = self.run_tool("dnsx", ["-l", ws.subs / "all.txt", "-silent", "-json", "-a", "-cname",
                                    "-resp", "-t", self.settings["threads"],
                                    "-rl", self.settings["rate_limit"], "-o", out])
        if rc is None:
            warn("dnsx unavailable: treating all discovered hosts as resolved")
            resolved = hosts
        else:
            resolved = sorted({host_of(r.get("host", "")) for r in iter_jsonl(out)
                               if r.get("a") or r.get("cname")})
            resolved = [h for h in resolved if self.scope.allowed(h)]
        write_lines(ws.subs / "resolved.txt", resolved)
        self.stats["resolved"] = len(resolved)
        info(f"{len(resolved)} hosts resolved")
        return resolved

    # -- 4. live hosts + redirect scope check ------------------------------- #
    def step_live(self, resolved):
        self.step(4, "Live host detection")
        ws = self.ws
        raw = ws.live / "httpx-raw.jsonl"
        raw.write_text("")
        if resolved:
            self.run_tool("httpx", ["-l", ws.subs / "resolved.txt", "-silent", "-json",
                                    "-status-code", "-title", "-tech-detect", "-web-server",
                                    "-location", "-threads", self.settings["threads"],
                                    "-rl", self.settings["rate_limit"],
                                    "-timeout", self.settings["timeout_seconds"],
                                    "-o", raw] + self.headers())
        records, safe_urls, all_urls = [], [], []
        for r in iter_jsonl(raw):
            url = r.get("url") or r.get("input")
            if not url or not self.scope.allowed_url(url):
                continue
            location = r.get("location") or ""
            redirect_target, redirect_ok = "", True
            if location:
                redirect_target = urljoin(url, location)
                redirect_ok = self.scope.allowed_url(redirect_target)
            records.append({
                "url": url,
                "host": host_of(url),
                "status_code": r.get("status_code"),
                "title": r.get("title", ""),
                "technologies": r.get("tech") or [],
                "webserver": r.get("webserver", ""),
                "redirect_to": redirect_target,
                "redirect_in_scope": redirect_ok,
            })
            all_urls.append(url)
            if redirect_ok:
                safe_urls.append(url)
        self.live_records = records
        save_json(ws.live / "live-hosts.json", records)
        write_lines(ws.live / "live-urls.txt", all_urls)
        write_lines(ws.live / "safe-urls.txt", safe_urls)   # redirects stay in scope
        blocked = [r for r in records if not r["redirect_in_scope"]]
        self.stats.update(live_hosts=len(records), redirects_out_of_scope=len(blocked))
        info(f"{len(records)} live, {len(blocked)} redirect out of scope (not crawled or screenshotted)")
        return records

    # -- 5. gau ------------------------------------------------------------- #
    def step_gau(self):
        self.step(5, "Historical URL collection (gau)")
        ws = self.ws
        hosts = sorted({r["host"] for r in self.live_records})
        raw = ws.urls / "gau-raw.txt"
        raw.write_text("")
        if hosts:
            self.run_tool("gau", ["--threads", self.settings["gau_threads"],
                                  "--blacklist", self.settings["static_extensions"],
                                  "--o", raw], stdin="\n".join(hosts) + "\n")
        urls = [u for u in read_lines(raw) if self.scope.allowed_url(u)]
        n = write_lines(ws.urls / "historical.txt", urls)
        self.stats["historical_urls"] = n
        info(f"{n} in-scope historical URLs")
        return urls

    # -- 6. katana ---------------------------------------------------------- #
    def step_katana(self):
        self.step(6, "Website crawling (katana)")
        ws = self.ws
        out = ws.crawl / "endpoints.jsonl"
        out.write_text("")
        seeds = ws.live / "safe-urls.txt"
        if read_lines(seeds):
            self.run_tool("katana", ["-list", seeds, "-silent", "-jsonl", "-jc",
                                     "-d", self.settings["katana_depth"],
                                     "-fs", "fqdn",                 # stay on the exact host
                                     "-ct", self.settings["katana_crawl_duration"],
                                     "-c", self.settings["threads"],
                                     "-rl", self.settings["rate_limit"],
                                     "-timeout", self.settings["timeout_seconds"],
                                     "-ef", self.settings["static_extensions"],
                                     "-o", out] + self.headers())
        urls = []
        for r in iter_jsonl(out):
            req = r.get("request") or {}
            u = req.get("endpoint") or req.get("url")
            if u and self.scope.allowed_url(u):
                urls.append(u)
        n = write_lines(ws.crawl / "crawled-urls.txt", urls)
        self.stats["crawled_urls"] = n
        info(f"{n} in-scope crawled URLs")
        return urls

    # -- URL merge + endpoint filtering -------------------------------------- #
    def filter_endpoints(self, historical, crawled):
        ws = self.ws
        merged = set(historical) | set(crawled) | set(read_lines(ws.live / "live-urls.txt"))
        merged = {u for u in merged if self.scope.allowed_url(u)}
        write_lines(ws.urls / "all-urls.txt", merged)

        static = tuple("." + e for e in self.settings["static_extensions"].split(","))
        categories = {k: [] for k in ENDPOINT_CATEGORIES}
        patterns, param_counter = {}, Counter()
        for u in sorted(merged):
            p = urlparse(u)
            path = p.path.lower()
            for cat, rx in ENDPOINT_CATEGORIES.items():
                if re.search(rx, path):
                    categories[cat].append(u)
            if p.query and not path.endswith(static):
                names = tuple(sorted({k for k, _ in parse_qsl(p.query, keep_blank_values=True)}))
                if names:
                    patterns.setdefault((p.hostname, p.path, names), u)   # one URL per shape
                    param_counter.update(names)
        write_lines(ws.params / "parameter-urls.txt", patterns.values())
        save_json(ws.params / "endpoint-categories.json",
                  {k: sorted(set(v)) for k, v in categories.items()})
        save_json(ws.params / "parameter-names.json", dict(param_counter.most_common()))
        self.stats.update(total_urls=len(merged), parameter_urls=len(patterns),
                          category_counts={k: len(set(v)) for k, v in categories.items()})
        info(f"{len(merged)} unique URLs, {len(patterns)} parameterised endpoints")

    # -- 7. gowitness -------------------------------------------------------- #
    def step_screenshots(self):
        self.step(7, "Screenshot collection (gowitness)")
        ws = self.ws
        targets = ws.live / "safe-urls.txt"
        if not read_lines(targets):
            warn("No safe live URLs to screenshot")
            self.stats["skipped_steps"].append("screenshots")
            return
        rc = self.run_tool("gowitness", ["scan", "file", "-f", targets.resolve(),
                                         "-s", "./screenshots", "--write-db",
                                         "--threads", self.settings["gowitness_threads"]],
                           cwd=ws.shots)
        if rc is not None:
            shots = list((ws.shots / "screenshots").glob("*"))
            self.stats["screenshots"] = len(shots)
            info(f"{len(shots)} screenshot files. Browse: cd {ws.shots} && gowitness report server")

    # -- reports -------------------------------------------------------------- #
    def write_reports(self):
        ws = self.ws
        st = self.stats
        status = Counter(str(r["status_code"]) for r in self.live_records)
        tech = Counter(t for r in self.live_records for t in r["technologies"])
        data = {
            "target": ws.domain,
            "framework_version": VERSION,
            "generated_at": now(),
            "scope": {"in": self.scope.in_rules, "out": self.scope.out_rules},
            "stats": st,
            "status_codes": dict(status),
            "top_technologies": dict(tech.most_common(15)),
            "live_hosts": self.live_records,
        }
        save_json(ws.reports / "recon.json", data)

        lines = [
            "BUG BOUNTY RECON SUMMARY",
            "=" * 40,
            f"Target        : {ws.domain}",
            f"Generated     : {data['generated_at']}",
            f"In scope      : {', '.join(self.scope.in_rules)}",
            f"Out of scope  : {', '.join(self.scope.out_rules) or '(none)'}",
            "",
            f"Subdomains (in scope)   : {st.get('subdomains_found', 0)}",
            f"Excluded by scope       : {st.get('subdomains_excluded', 0)}",
            f"New assets since last   : {st.get('new_assets', 0)}",
            f"Resolved                : {st.get('resolved', 0)}",
            f"Live hosts              : {st.get('live_hosts', 0)}",
            f"Redirects out of scope  : {st.get('redirects_out_of_scope', 0)}",
            f"Historical URLs         : {st.get('historical_urls', 0)}",
            f"Crawled URLs            : {st.get('crawled_urls', 0)}",
            f"Unique URLs total       : {st.get('total_urls', 0)}",
            f"Parameterised endpoints : {st.get('parameter_urls', 0)}",
            f"Screenshots             : {st.get('screenshots', 0)}",
            "",
            "Status codes: " + (", ".join(f"{k}={v}" for k, v in sorted(status.items())) or "-"),
            "Top technologies: " + (", ".join(f"{k}({v})" for k, v in tech.most_common(10)) or "-"),
            "",
            "Endpoint categories:",
        ]
        for k, v in (st.get("category_counts") or {}).items():
            lines.append(f"  {k:<14}{v}")
        if st["errors"]:
            lines += ["", "Warnings/errors:"] + [f"  - {e}" for e in st["errors"]]
        lines += ["", "NOTE: parameters and endpoints are candidates for manual testing,",
                  "not confirmed vulnerabilities."]
        (ws.reports / "summary.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # -- orchestration -------------------------------------------------------- #
    def run(self, confirmed=False):
        print(f"\nTarget: {self.ws.domain}")
        if not self.step_authorization(confirmed):
            return False
        hosts = self.step_subdomains()
        resolved = self.step_dns(hosts)
        self.step_live(resolved)
        historical = self.step_gau()
        crawled = self.step_katana()
        self.filter_endpoints(historical, crawled)
        self.step_screenshots()
        print("\nGenerating reports...")
        self.write_reports()
        info(f"Recon completed. See {self.ws.reports / 'summary.txt'}")
        return True


# --------------------------------------------------------------------------- #
# Interactive UI
# --------------------------------------------------------------------------- #
def banner():
    print("""
╔══════════════════════════════════════╗
║       BUG BOUNTY RECON FRAMEWORK     ║
║               Version %s            ║
╚══════════════════════════════════════╝
""" % VERSION)


def prompt_rules(label):
    print(f"Enter {label} entries, one per line (e.g. example.com or *.example.com). Blank line to finish.")
    rules = []
    while True:
        line = input("  > ").strip()
        if not line:
            return rules
        r = clean_rule(line)
        if valid_rule(r):
            rules.append(r)
        else:
            warn(f"Invalid entry ignored: {line!r}")


def save_scope(ws, in_rules, out_rules):
    write_lines(ws.scope / "in-scope.txt", in_rules)
    write_lines(ws.scope / "out-of-scope.txt", out_rules)


def pick_target(prompt="Select target"):
    targets = list_targets()
    if not targets:
        warn("No targets yet. Add one first.")
        return None
    for i, t in enumerate(targets, 1):
        print(f"  [{i}] {t}")
    choice = input(f"{prompt} (number or name): ").strip().lower()
    if choice.isdigit() and 1 <= int(choice) <= len(targets):
        return targets[int(choice) - 1]
    return choice if choice in targets else None


def add_target():
    domain = host_of(input("Enter target domain: "))
    if not DOMAIN_RE.match(domain):
        fail("Invalid domain.")
        return
    ws = Workspace(domain)
    if ws.exists():
        warn("Target already exists. Use 'Update Target Scope'.")
        return
    program = input("Bug bounty program name: ").strip()
    url = input("Program policy URL (optional): ").strip()
    print("\nOnly list assets the program explicitly permits. Use *.domain to allow all subdomains.")
    in_rules = prompt_rules("in-scope")
    if not in_rules:
        fail("At least one in-scope entry is required.")
        return
    out_rules = prompt_rules("out-of-scope")
    info("Creating target workspace")
    ws.create()
    save_scope(ws, in_rules, out_rules)
    save_json(ws.scope / "authorization.json",
              {"program": program, "program_url": url, "created_at": now(),
               "statement": "User attests authorization to test the in-scope assets."})
    info("Scope configuration saved")
    info("Target successfully added.")


def run_recon(target=None):
    target = target or pick_target()
    if not target:
        return
    Recon(target).run()


def view_targets():
    targets = list_targets()
    if not targets:
        warn("No targets.")
        return
    for t in targets:
        ws = Workspace(t)
        rep = load_json(ws.reports / "recon.json")
        last = rep["generated_at"] if rep else "never run"
        live = rep["stats"].get("live_hosts", 0) if rep else "-"
        print(f"  {t:<35} last run: {last:<27} live hosts: {live}")


def update_scope():
    target = pick_target()
    if not target:
        return
    ws = Workspace(target)
    scope = Scope.load(ws.scope)
    in_rules, out_rules = list(scope.in_rules), list(scope.out_rules)
    while True:
        print(f"\nIn scope : {in_rules}\nOut scope: {out_rules}")
        print("[1] Add in-scope  [2] Add out-of-scope  [3] Remove entry  [4] Save and back")
        c = input("Select: ").strip()
        if c == "1":
            in_rules += prompt_rules("in-scope")
        elif c == "2":
            out_rules += prompt_rules("out-of-scope")
        elif c == "3":
            r = clean_rule(input("Entry to remove: "))
            in_rules = [x for x in in_rules if x != r]
            out_rules = [x for x in out_rules if x != r]
        elif c == "4":
            save_scope(ws, in_rules, out_rules)
            info("Scope updated")
            return


def view_results():
    target = pick_target()
    if not target:
        return
    ws = Workspace(target)
    summary = ws.reports / "summary.txt"
    if not summary.exists():
        warn("No results yet. Run recon first.")
        return
    print("\n" + summary.read_text(encoding="utf-8"))
    while True:
        print("[1] Live hosts  [2] Parameterised endpoints (first 50)  [3] Endpoint categories  [4] Back")
        c = input("Select: ").strip()
        if c == "1":
            for r in load_json(ws.live / "live-hosts.json", []):
                tech = ",".join(r["technologies"][:4])
                flag = "" if r["redirect_in_scope"] else "  [REDIRECT OUT OF SCOPE]"
                print(f"  {r['status_code']!s:<5}{r['url']:<50}{r['title'][:30]:<32}{tech}{flag}")
        elif c == "2":
            for u in read_lines(ws.params / "parameter-urls.txt")[:50]:
                print("  " + u)
        elif c == "3":
            for k, v in (load_json(ws.params / "endpoint-categories.json", {}) or {}).items():
                print(f"  {k:<14}{len(v)}  -> {ws.params / 'endpoint-categories.json'}")
        else:
            return


def check_tools(verbose=True):
    tools = load_tools()
    missing = False
    for name, meta in tools.items():
        path = shutil.which(meta["path"])
        if path:
            msg = f"[+] {name:<10} {path}"
            if name == "httpx":
                try:
                    h = subprocess.run([path, "-h"], capture_output=True, text=True, timeout=15)
                    if "tech-detect" not in (h.stdout + h.stderr):
                        msg += "   WARNING: not ProjectDiscovery httpx (Python 'httpx' CLI shadows it?)"
                        missing = True
                except (OSError, subprocess.TimeoutExpired):
                    pass
            print(msg)
        else:
            missing = True
            print(f"[-] {name:<10} MISSING -> {meta.get('install', '')}")
    return not missing


def menu():
    banner()
    actions = {"1": add_target, "2": run_recon, "3": view_targets, "4": update_scope, "5": view_results}
    while True:
        print("""
[1] Add New Target
[2] Run Recon
[3] View Previous Targets
[4] Update Target Scope
[5] View Recon Results
[6] Exit
""")
        choice = input("Select option: ").strip()
        if choice == "6":
            return
        action = actions.get(choice)
        if not action:
            warn("Invalid option")
            continue
        try:
            action()
        except KeyboardInterrupt:
            warn("Interrupted")
        except Exception as exc:  # keep the menu alive
            log.exception("Unhandled error")
            fail(f"Error: {exc}")


def main():
    ap = argparse.ArgumentParser(description="Scope-aware bug bounty recon framework")
    ap.add_argument("--target", help="existing target domain")
    ap.add_argument("--run", action="store_true", help="run recon on --target")
    ap.add_argument("--confirm-authorized", action="store_true",
                    help="skip the interactive authorization prompt (you attest authorization)")
    ap.add_argument("--check-tools", action="store_true", help="verify required tools are installed")
    args = ap.parse_args()

    ensure_config()
    setup_logging()

    if args.check_tools:
        sys.exit(0 if check_tools() else 1)
    if args.run:
        if not args.target or not Workspace(args.target).exists():
            fail("--run needs an existing --target (create it from the menu first).")
            sys.exit(2)
        ok = Recon(args.target).run(confirmed=args.confirm_authorized)
        sys.exit(0 if ok else 1)
    menu()


if __name__ == "__main__":
    main()
