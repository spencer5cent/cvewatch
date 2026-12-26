#!/usr/bin/env python3
"""
cve_watch.py — Web-focused CVE watcher for security researchers.

Alert logic:
  1. CVSS >= min (default 8.5), AV:N (network reachable), PR:N (no auth required)
  2. NOT excluded (kernel, firmware, Apple iOS/Android, physical-access-only, ICS/SCADA)
  3. Matches a WEB-tier product AND a web-exploitable vuln type  → [WEB] alert
     OR matches a NETWORK-tier product AND a network vuln type   → [NETWORK] alert
  4. Dedup: skip already-seen CVEs unless a PoC signal newly appeared in the description
  5. CISA KEV pass (added 2026-10-08): every CVSS/product/vuln-type gate above is bypassed
     for anything CISA's Known Exploited Vulnerabilities catalog added recently. A 2026-10-08
     audit found the gates above missed ~65 of 69 web/network KEV additions over one month —
     NVD descriptions routinely omit the exact product/vuln-type phrase the keyword lists
     require, or AC:H drops the score below the CVSS floor — so a CVE already confirmed
     exploited in the wild was still silently dropped. See kev_alerts().
"""
import os, sys, json, argparse, requests, datetime, re, time, subprocess

import intelligence

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATE_FILE = os.path.join(BASE_DIR, "state.json")
SUMMARY_FILE = os.getenv("CVEWATCH_SUMMARY_FILE", "/var/cache/cve-watch/kindle-summary.json")
INTELLIGENCE_FILE = os.getenv("CVEWATCH_INTELLIGENCE_FILE", "/var/cache/cve-watch/fleet-feed.json")
UTC = datetime.timezone.utc
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_LEN = 1900  # Discord message limit with safety margin

# ── PoC detection ─────────────────────────────────────────────────────────────
POC_RE = re.compile(
    r"proof[- ]?of[- ]?concept|poc available|exploit code|actively exploit|"
    r"in the wild|public exploit|working exploit|metasploit|nuclei|exploit-db|"
    r"github\.com.*exploit",
    re.I,
)
POC_URL_RE = re.compile(
    r"(?:exploit-db\.com|packetstormsecurity\.com|metasploit|/poc(?:/|[-_])|"
    r"(?:^|[/_-])exploit(?:[/_.-]|$)|github\.com/[^/]+/(?:cve[-_]?\d{4}[-_]\d+|[^/]*(?:poc|exploit)[^/]*))",
    re.I,
)

# ── Web-tier products ─────────────────────────────────────────────────────────
# Web-tier: common externally-exposed apps and frameworks seen in real-world scopes.
WEB_PRODUCTS = [
    # Java / Spring ecosystem
    "spring boot", "spring framework", "spring security", "spring mvc",
    "spring core", "spring data", "spring cloud",
    "node.js", "nodejs",
    "fastify",
    "express.js", "expressjs",
    "graphql", "apollo server", "apollo gateway",
    "apache kafka", "kafka",
    "kubernetes", "k8s",
    "docker",
    "nginx",
    "redis",
    "memcached",
    "cassandra", "apache cassandra",
    "openstack",
    "apache pinot",
    "cloudflare",
    # Java ecosystem
    "apache tomcat", "tomcat",
    "apache struts", "struts",
    "apache solr", "solr",
    "apache airflow", "airflow",
    "apache shiro", "shiro",
    "apache log4j", "log4j", "log4shell",
    "apache activemq", "activemq",
    "apache dubbo", "dubbo",
    "apache cxf",
    "oracle weblogic", "weblogic",
    "jboss", "wildfly", "undertow",
    "glassfish",
    "ibm websphere", "websphere",
    "coldfusion",
    "grails",
    "quarkus",
    "micronaut",
    # PHP (specific named products only — bare "php" matches every obscure app)
    "php-fpm", "php fpm",           # PHP engine itself
    "mysqlnd", "mod_php", "apache2handler", "escapeshellcmd", "escapeshellarg",  # named PHP engine parts
    "phpmailer",
    "phpmyadmin",
    "laravel", "symfony", "codeigniter", "yii", "cakephp",
    "wordpress",
    "kali forms",
    "drupal",
    "joomla",
    "magento",
    "prestashop",
    "typo3",
    "moodle",
    "opencart",
    "roundcube",
    "squirrelmail",
    "dolibarr",
    # Python
    "django",
    "flask",
    "fastapi",
    "marimo",
    # Ruby
    "ruby on rails", "rails",
    # Node / JS
    "nestjs",
    "nuxt",
    "next.js", "nextjs",
    # .NET / Microsoft
    "asp.net", "aspnet",
    "microsoft exchange", "exchange server",
    "sharepoint",
    "iis",
    # Atlassian
    "jira", "confluence", "bitbucket", "atlassian",
    # DevOps / CI/CD
    "gitlab",
    "jenkins",
    "github enterprise", "github actions",
    "bamboo",
    "teamcity",
    "sonarqube",
    "nexus repository",
    "artifactory",
    "argocd", "argo cd",
    # Observability / search
    "grafana",
    "kibana", "elasticsearch", "opensearch",
    "zabbix",
    "netdata",
    # Auth / secrets
    "keycloak",
    "openam", "forgerock", "wren:am", "pingam", "ping am",  # whole-word only, see WHOLE_WORD_TERMS
    "python3-saml",
    "hashicorp vault",
    "consul",
    # Object storage / cloud-native
    "minio",
    "harbor",
    "rancher",
    # VDI / remote access
    "vmware vcenter", "vcenter server",
    "vmware horizon", "horizon view",
    "citrix workspace",
    "guacamole",
    # CMS / portals
    "liferay",
    "adobe experience manager", " aem ",
    "strapi",
    "directus",
    "ghost",
    "bookstack",
    # AI / LLM infra
    "litellm",
    "langflow",
    "convex",
    # Enterprise SaaS
    "zoho",
    "servicenow",
    "sap netweaver", "sap web",
    # File transfer
    "moveit",
    "goanywhere",
    "fortra",
    # Reverse proxies / LB
    "varnish",
    "traefik",
    "haproxy",
    # Misc
    "nextcloud", "owncloud",
    "mattermost",
    "rocketchat",
    "solarwinds orion",
    "filemaker", "claris",
    "vert.x", "vertx",
    "movable type", "movabletype",
    "nu html checker", "vnu",
    "yootheme",
    "apache traffic server", "trafficserver",
]

# ── Network-tier products ─────────────────────────────────────────────────────
# VPN gateways, firewalls, ADCs — devices commonly exposed to the internet.
# Stricter vuln-type requirements than web tier.
NETWORK_PRODUCTS = [
    "cisco asa", "cisco ios", "cisco rv", "cisco ftd", "cisco firepower",
    "cisco anyconnect", "cisco vmanage", "cisco sd-wan",
    "fortinet", "fortigate", "fortimanager", "fortianalyzer", "fortiproxy", "fortios",
    "citrix adc", "netscaler", "citrix gateway",
    "ivanti connect", "ivanti pulse", "pulse secure", "pulse connect",
    "f5 big-ip", "f5 bigip",
    "palo alto networks", "pan-os",
    "sonicwall",
    "juniper srx", "juniper junos",
    "watchguard",
    "barracuda",
    "check point", "checkpoint",
    "globalprotect",
    "openvpn",
]

# ── Vuln types ────────────────────────────────────────────────────────────────
WEB_VULN_TYPES = [
    "remote code execution", " rce ", "rce)",
    "code execution",
    "authentication bypass", "auth bypass", "unauthenticated access",
    "sql injection",
    "server-side request forgery", "ssrf",
    "xml external entity", " xxe",
    "path traversal", "directory traversal",
    "arbitrary file read", "arbitrary file write", "arbitrary file upload",
    "local file inclusion", "remote file inclusion",
    "deserialization", "deserializ",
    "unrestricted file upload", "file upload",
    "command injection", "os command",
    "template injection", "ssti",
    "code injection",
    "expression language injection",
    "jndi injection",
    "prototype pollution",
    "object injection",
    "ognl injection",
    "ldap injection",
    "privilege escalation",
    "open redirect",
    "arbitrary code",
    "use-after-free",
    "impersonat",
    "signature wrapping",
    "smuggling", "request smuggling",
]

# Stricter for network tier — must be unauthenticated RCE/bypass level
NETWORK_VULN_TYPES = [
    "remote code execution", " rce ", "rce)",
    "authentication bypass", "auth bypass",
    "pre-authentication",
    "unauthenticated remote",
    "arbitrary code execution",
    "command injection",
]

# ── Hard exclusions ───────────────────────────────────────────────────────────
# Skip these regardless of product/vuln match.
EXCLUDE_KEYWORDS = [
    "openamp",  # embedded multicore framework; also stops "openam" matching it
    "windows kernel",
    "linux kernel",
    "kernel privilege",
    "kernel memory",
    "uefi",
    "apple ios",
    "iphone",
    "ipad",
    " android ",
    "macos",
    "mac os x",
    "physical access",
    "requires physical",
    "local access required",
    "requires local access",
    "industrial control system",
    "scada",
    "programmable logic controller",
]

# ─────────────────────────────────────────────────────────────────────────────


def load_env():
    for p in (".env", "../.env"):
        fp = os.path.join(BASE_DIR, p)
        if os.path.exists(fp):
            for line in open(fp):
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                os.environ.setdefault(k, v.strip().strip('"'))


load_env()
NVD_KEY = os.getenv("NVD_API_KEY")
WEBHOOK = os.getenv("DISCORD_WEBHOOK_CVES") or os.getenv("DISCORD_WEBHOOK_URL")
CVEWATCH_DISCORD_SETTINGS_FILE = os.getenv(
    "CVEWATCH_DISCORD_SETTINGS_FILE",
    "",
)


def utcnow():
    return datetime.datetime.now(UTC)


def load_state():
    try:
        raw = json.load(open(STATE_FILE))
    except Exception:
        return {"sent": {}, "poc": {}, "poc_refs": {}, "nvd_cursor_end": ""}
    sent = raw.get("sent", {})
    poc = raw.get("poc", {})
    poc_refs = raw.get("poc_refs", {})
    # Migrate old format where sent values were dicts (first_seen, had_poc, etc.)
    new_sent = {}
    for k, v in sent.items():
        if isinstance(v, dict):
            new_sent[k] = v.get("first_seen", utcnow().isoformat())
            if k not in poc:
                poc[k] = v.get("had_poc", False)
        else:
            new_sent[k] = v
    return {"sent": new_sent, "poc": poc, "poc_refs": poc_refs,
            "nvd_cursor_end": str(raw.get("nvd_cursor_end") or "")}


def save_state(state):
    tmp = STATE_FILE + ".tmp"
    json.dump(state, open(tmp, "w"), indent=2)
    os.replace(tmp, STATE_FILE)


FETCH_FAILED = False


def fetch_nvd(params):
    global FETCH_FAILED
    headers = {"apiKey": NVD_KEY} if NVD_KEY else {}
    start = 0
    while True:
        p = dict(params, resultsPerPage=200, startIndex=start)
        last_error = None
        for attempt in range(5):
            try:
                r = requests.get(NVD_URL, params=p, headers=headers, timeout=45)
                r.raise_for_status()
                last_error = None
                break
            except Exception as e:
                last_error = e
                if attempt < 4:
                    time.sleep(2 ** (attempt + 1))
        if last_error is not None:
            FETCH_FAILED = True
            print(f"NVD fetch failed after 5 attempts at startIndex={start}: {last_error}", file=sys.stderr)
            return
        data = r.json()
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            return
        for v in vulns:
            yield v
        start += 200
        if start >= data.get("totalResults", 0):
            return
        # NVD permits 50 requests/30 seconds with a key and 5/30 without one.
        # Long catch-up windows must pace every page, not rely on 503 retries.
        time.sleep(0.75 if NVD_KEY else 6.5)


def best_cvss(metrics):
    """Return (score, vector) for the highest available CVSS v3/v4 entry."""
    best_s, best_v = 0.0, ""
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for m in metrics.get(k, []):
            d = m.get("cvssData", {})
            s = d.get("baseScore", 0.0)
            if s > best_s:
                best_s = s
                best_v = d.get("vectorString", "")
    return best_s, best_v


# Substring terms that also occur inside ordinary words ("shippingAmount", "shopping amount").
WHOLE_WORD_TERMS = {"pingam", "ping am"}


def find_all(text, lst):
    t = text.lower()
    return [item for item in lst if item in t and (
        item not in WHOLE_WORD_TERMS or re.search(r"\b" + re.escape(item) + r"\b", t))]


def find_one(text, lst):
    t = text.lower()
    for item in lst:
        if item in t:
            return item
    return None


def poc_reference_urls(cve):
    """Return strong PoC/exploit references without treating every GitHub patch as a PoC."""
    found = []
    for ref in cve.get("references", []):
        url = (ref.get("url") or "").strip()
        tags = {str(tag).lower() for tag in ref.get("tags", [])}
        if not url:
            continue
        if "exploit" in tags or POC_URL_RE.search(url):
            found.append(url)
    return sorted(set(found))


def send_discord(text):
    if not WEBHOOK or not cvewatch_discord_enabled():
        return True
    # Chunk if over Discord's limit
    chunks, buf = [], ""
    for line in text.split("\n"):
        candidate = (buf + "\n" + line) if buf else line
        if len(candidate) > MAX_LEN:
            if buf:
                chunks.append(buf)
            buf = line
        else:
            buf = candidate
    if buf:
        chunks.append(buf)
    for chunk in chunks:
        import subprocess, json as json_module
        payload = json_module.dumps({"content": chunk})
        result = subprocess.run(
            ["curl", "--fail", "--silent", "--show-error", "-o", "/dev/null",
             "-X", "POST", WEBHOOK,
             "-H", "Content-Type: application/json", "-d", payload],
            timeout=15
        )
        if result.returncode != 0:
            return False
        if len(chunks) > 1:
            time.sleep(0.5)
    return True


def cvewatch_discord_enabled():
    if not CVEWATCH_DISCORD_SETTINGS_FILE:
        return True
    try:
        with open(CVEWATCH_DISCORD_SETTINGS_FILE) as fp:
            saved = json.load(fp)
        return saved.get("enabled", True) is not False
    except (OSError, ValueError, AttributeError):
        return True


# ─────────────────────────────────────────────────────────────────────────────
# ── CISA KEV pass ─────────────────────────────────────────────────────────────
# Known-exploited CVEs bypass the CVSS/product/description gates above: the 2026
# audit found ~65 of 69 web/network KEV additions (Artifactory, PaperCut, GitLab,
# WordPress core, Zimbra, ...) never matched them (NVD descriptions often lack the
# product or vuln-type phrase, or AC:H drops the score under the floor).
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_EXCLUDE_VENDORS = {"apple", "linux", "mozilla"}
KEV_EXCLUDE_RE = re.compile(
    r"\blocal(?:ly)? (?:attacker|user|privilege)|\bchromium\b|\bandroid\b|\bpixel\b|"
    r"\bwindows (?:kernel|win32k|common log|ale|alpc|update stack)", re.I)


def kev_alerts(sent, poc_state, window_hours, dry_run, run_alerts):
    try:
        # This is a public catalog feed, not target traffic. Use the system curl
        # explicitly so the scanner's PATH/request gate cannot turn a scheduled
        # metadata refresh into a failed target probe.
        raw = subprocess.check_output(
            ["/usr/bin/curl", "--fail", "--silent", "--show-error",
             "--location", "--max-time", "45", KEV_URL],
            timeout=50,
        )
        vulns = json.loads(raw).get("vulnerabilities", [])
    except Exception as e:
        print(f"KEV fetch failed: {e}", file=sys.stderr)
        return 0, True
    cutoff = (utcnow() - datetime.timedelta(hours=window_hours + 24)).date().isoformat()
    n = 0
    for v in sorted(vulns, key=lambda x: x.get("dateAdded", "")):
        cid = v.get("cveID", "")
        if v.get("dateAdded", "") < cutoff or cid in sent:
            continue
        text = " ".join(str(v.get(k, "")) for k in ("vendorProject", "product", "vulnerabilityName", "shortDescription"))
        if v.get("vendorProject", "").lower() in KEV_EXCLUDE_VENDORS or KEV_EXCLUDE_RE.search(text):
            continue
        msg = (f"[KEV] 🔥 **{cid}** {v.get('vendorProject')} {v.get('product')}"
               f"{' (ransomware use)' if v.get('knownRansomwareCampaignUse') == 'Known' else ''}\n"
               f"{v.get('shortDescription', '')}\nhttps://nvd.nist.gov/vuln/detail/{cid}")
        print(msg)
        print()
        n += 1
        run_alerts.append({
            "id": cid,
            "kind": "KEV",
            "product": " ".join(filter(None, [v.get("vendorProject", ""), v.get("product", "")])),
            "score": None,
            "poc": True,
            "at": utcnow().isoformat(),
        })
        if not dry_run:
            if send_discord(msg):
                sent[cid] = utcnow().isoformat()
                poc_state[cid] = True
            else:
                print(f"Discord delivery failed for {cid}; leaving it eligible for retry", file=sys.stderr)
    return n, False


def save_kindle_summary(run_alerts, sent=None, poc_state=None):
    """Keep a small, secret-free seven-day alert window for passive displays."""
    cutoff = utcnow() - datetime.timedelta(days=7)
    previous = []
    try:
        with open(SUMMARY_FILE) as fp:
            previous = json.load(fp).get("alerts", [])
    except (OSError, ValueError, AttributeError):
        pass
    merged = {}
    # The first deployment can seed identifiers/timestamps from the existing
    # dedup state; subsequent runs enrich newly observed alerts with product,
    # tier, and score.
    for cid, when in (sent or {}).items():
        try:
            seen_at = datetime.datetime.fromisoformat(str(when).replace("Z", "+00:00"))
        except (TypeError, ValueError):
            continue
        if seen_at >= cutoff:
            merged[str(cid)] = {"id": str(cid), "kind": "", "product": "", "score": None,
                                "poc": bool((poc_state or {}).get(cid)), "at": str(when)}
    for row in previous + run_alerts:
        try:
            when = datetime.datetime.fromisoformat(str(row.get("at", "")).replace("Z", "+00:00"))
        except (TypeError, ValueError):
            continue
        if when >= cutoff and row.get("id"):
            merged[str(row["id"])] = row
    alerts = sorted(merged.values(), key=lambda row: str(row.get("at", "")), reverse=True)[:20]
    os.makedirs(os.path.dirname(SUMMARY_FILE), mode=0o755, exist_ok=True)
    tmp = SUMMARY_FILE + ".tmp"
    with open(tmp, "w") as fp:
        json.dump({"generated_at": utcnow().isoformat(), "alerts": alerts}, fp, indent=2)
        fp.write("\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, SUMMARY_FILE)


ap = argparse.ArgumentParser(description="Web-focused CVE watcher for security researchers")
ap.add_argument("-min", type=float, default=8.5,
                help="Minimum CVSS score (default: 8.5)")
ap.add_argument("-window", type=int, default=25,
                help="Hours back to query NVD (default: 25)")
ap.add_argument("-tier", choices=["web", "network", "all"], default="all",
                help="Product tier to check (default: all)")
ap.add_argument("-why", action="store_true",
                help="Show which product/vuln keywords matched")
ap.add_argument("-new-only", action="store_true",
                help="Only alert on first-seen CVEs (skip PoC-upgrade alerts)")
ap.add_argument("-dry-run", action="store_true",
                help="Print matches but don't send to Discord or update state")
ap.add_argument("-debug", action="store_true",
                help="Print every CVE evaluated with its skip reason")
ap.add_argument("-clear-state", action="store_true",
                help="Reset dedup state and exit")
ap.add_argument("-send-test", action="store_true",
                help="Send a test Discord message and exit")
ap.add_argument("-refresh-summary", action="store_true",
                help="Refresh the passive-display summary from existing state and exit")
args = ap.parse_args()

if args.clear_state:
    json.dump({"sent": {}, "poc": {}, "poc_refs": {}}, open(STATE_FILE, "w"), indent=2)
    print("State cleared.")
    sys.exit(0)

if args.send_test:
    if not WEBHOOK:
        print("No Discord webhook configured.")
        sys.exit(1)
    send_discord("🧪 CVEWatch test message")
    print("Test message sent.")
    sys.exit(0)

if args.refresh_summary:
    saved = load_state()
    save_kindle_summary([], saved["sent"], saved["poc"])
    print(f"Summary refreshed at {SUMMARY_FILE}.")
    sys.exit(0)

# ── Fetch ─────────────────────────────────────────────────────────────────────
now = utcnow()
state = load_state()
params = {
    "lastModStartDate": intelligence.nvd_window_start(
        now, args.window, state.get("nvd_cursor_end", "")).isoformat(),
    "lastModEndDate": now.isoformat(),
}

sent = state["sent"]
poc_state = state["poc"]
poc_refs_state = state["poc_refs"]
alerted, checked = 0, 0
run_alerts = []
intelligence_rows = []
kev_n, kev_failed = kev_alerts(sent, poc_state, args.window, args.dry_run, run_alerts)
alerted += kev_n

for item in fetch_nvd(params):
    c = item.get("cve", {})
    cid = c.get("id", "")
    if not cid:
        continue

    checked += 1

    desc_obj = next((d for d in c.get("descriptions", []) if d.get("lang") == "en"), {})
    desc = desc_obj.get("value", "") or c.get("descriptions", [{}])[0].get("value", "")

    score, vector = best_cvss(c.get("metrics", {}))

    # Durable fleet intelligence is deliberately recorded before every alert
    # policy gate. Android/iOS/client/kernel, old, low/medium, authenticated,
    # and non-network records remain available for exact downstream joins.
    intelligence_row = intelligence.compact_record(
        c, observed_at=now.isoformat(), poc_urls=poc_reference_urls(c))
    if intelligence_row:
        intelligence_rows.append(intelligence_row)

    def skip(reason):
        if args.debug:
            print(f"  SKIP {cid} (cvss={score}) — {reason}")

    # 1. CVSS + network + no-auth
    if score < args.min:
        skip(f"cvss {score} < {args.min}")
        continue
    if "AV:N" not in vector:
        skip("AV!=N")
        continue
    if "PR:N" not in vector:
        skip("PR!=N (requires auth)")
        continue

    # 2. Hard exclusion
    excl = find_one(desc, EXCLUDE_KEYWORDS)
    if excl:
        skip(f"excluded: {excl!r}")
        continue

    # 3. PoC / dedup logic
    has_poc_text = bool(POC_RE.search(desc))
    reference_pocs = poc_reference_urls(c)
    has_poc = has_poc_text or bool(reference_pocs)
    prev_seen = cid in sent
    prev_poc = poc_state.get(cid, False)
    refs_were_baselined = cid in poc_refs_state
    previous_refs = set(poc_refs_state.get(cid, []))
    new_poc_refs = sorted(set(reference_pocs) - previous_refs) if refs_were_baselined else []
    # Existing state predates reference tracking. Baseline its current references
    # without flooding Discord; future reference additions will create an upgrade.
    poc_refs_state[cid] = reference_pocs
    poc_new = (has_poc_text and not prev_poc) or bool(new_poc_refs)

    # NVD backfills old CVEs when updating metadata (CVSS scores, references), causing them
    # to surface in lastModStartDate queries. Skip pre-2022 CVEs unless they have an active
    # PoC signal — those are worth knowing about even if old.
    try:
        cve_year = int(cid.split("-")[1])
        if cve_year < 2022 and not has_poc:
            skip(f"year {cve_year} < 2022 and no PoC (NVD backfill noise)")
            continue
    except (IndexError, ValueError):
        pass

    if args.new_only and prev_seen:
        skip("already seen (new-only mode)")
        continue
    if not args.new_only and prev_seen and not poc_new:
        skip("already alerted, no new PoC signal")
        continue

    # 4. Product + vuln type matching
    tier_label = None
    matched_products, matched_vulns = [], []

    if args.tier in ("web", "all"):
        wp = find_all(desc, WEB_PRODUCTS)
        wv = find_all(desc, WEB_VULN_TYPES)
        if wp and wv:
            tier_label = "WEB"
            matched_products, matched_vulns = wp, wv

    if tier_label is None and args.tier in ("network", "all"):
        np_ = find_all(desc, NETWORK_PRODUCTS)
        nv = find_all(desc, NETWORK_VULN_TYPES)
        if np_ and nv:
            tier_label = "NETWORK"
            matched_products, matched_vulns = np_, nv

    if tier_label is None:
        skip("no relevant product+vuln match")
        continue

    # ── Build alert ───────────────────────────────────────────────────────────
    poc_tag = " 🧨 PoC signal" if poc_new else (" 💥 PoC" if has_poc else "")
    header = f"[{tier_label}]{poc_tag} **{cid}** (CVSS {score})"
    msg = f"{header}\n{desc}\nhttps://nvd.nist.gov/vuln/detail/{cid}"
    if args.why:
        msg += f"\n**Products:** {', '.join(matched_products[:3])}"
        msg += f"\n**Vuln:** {', '.join(matched_vulns[:3])}"
        if new_poc_refs:
            msg += f"\n**New exploit reference:** {new_poc_refs[0]}"

    print(msg)
    print()
    alerted += 1
    run_alerts.append({
        "id": cid,
        "kind": tier_label,
        "product": matched_products[0] if matched_products else "",
        "score": score,
        "poc": bool(has_poc),
        "at": now.isoformat(),
    })

    if not args.dry_run:
        if send_discord(msg):
            sent[cid] = now.isoformat()
            poc_state[cid] = has_poc
            state.update({"sent": sent, "poc": poc_state, "poc_refs": poc_refs_state})
            save_state(state)
        else:
            print(f"Discord delivery failed for {cid}; leaving it eligible for retry", file=sys.stderr)

state["sent"] = sent
state["poc"] = poc_state
state["poc_refs"] = poc_refs_state
if not args.dry_run:
    if not FETCH_FAILED:
        state["nvd_cursor_end"] = now.isoformat()
        intelligence.update_feed(
            INTELLIGENCE_FILE, intelligence_rows, generated_at=now.isoformat(),
            cursor_end=now.isoformat())
    save_state(state)
    save_kindle_summary(run_alerts, sent, poc_state)

print(f"Done — {alerted} alert(s) from {checked} CVEs evaluated.")
if FETCH_FAILED or kev_failed:
    sys.exit(1)
