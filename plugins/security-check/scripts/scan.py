#!/usr/bin/env python3
"""security-check scanner: read-only. Looks through a project folder (or a folder of projects)
for the holes small builders leave behind. It never changes a file and never prints a secret:
every secret is shown as file:line plus a masked hint (first 4 characters and the length).

    python3 scan.py <folder> [--json] [--no-history] [--max-commits 3000]

Python 3.8+, standard library only. Exit code 0 always (it is a report, not a gate).
"""
import argparse
import collections
import hashlib
import json
import os
import re
import subprocess
import sys

SKIP_DIRS = {"node_modules", ".git", "venv", ".venv", "env", "dist", "build", "__pycache__", ".next", ".nuxt",
             "vendor", ".cache", "coverage", ".turbo", ".pytest_cache", ".mypy_cache", "site-packages",
             ".svelte-kit", "out", ".output", "bower_components", ".idea", ".vscode-server", "Pods"}
CODE_EXT = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".rb", ".php", ".go", ".java", ".sh", ".json",
            ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".env", ".txt", ".md", ".html", ".vue", ".svelte",
            ".tf", ".properties", ".xml", ".sql", ".service"}
MAX_FILE = 1_500_000

# name -> regex. Kept tight to avoid noise; the generic one needs a long quoted value.
SECRET_PATTERNS = [
    ("AWS access key", r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("Stripe live secret key", r"\b(sk|rk)_live_[0-9a-zA-Z]{20,}\b"),
    ("Stripe test secret key", r"\bsk_test_[0-9a-zA-Z]{20,}\b"),
    ("Stripe webhook secret", r"\bwhsec_[0-9a-zA-Z]{20,}\b"),
    ("Anthropic API key", r"\bsk-ant-[0-9a-zA-Z_\-]{20,}"),
    ("OpenAI API key", r"\bsk-(proj-|svcacct-)?[0-9a-zA-Z_\-]{32,}"),
    ("GitHub token", r"\b(ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{30,}\b|\bgithub_pat_[0-9A-Za-z_]{40,}"),
    ("Slack token", r"\bxox[abprs]-[0-9A-Za-z\-]{10,}"),
    ("Slack/Discord webhook", r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+|https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w\-]+"),
    ("Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("Google OAuth client secret", r"\bGOCSPX-[0-9A-Za-z_\-]{20,}"),
    ("Twilio API key", r"\bSK[0-9a-f]{32}\b"),
    ("SendGrid key", r"\bSG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}\b"),
    ("Mailgun key", r"\bkey-[0-9a-f]{32}\b"),
    ("Telegram bot token", r"\b\d{8,10}:AA[0-9A-Za-z_\-]{33}\b"),
    ("Private key block", r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    ("JWT (may hold a secret session)", r"\beyJ[A-Za-z0-9_\-]{15,}\.eyJ[A-Za-z0-9_\-]{15,}\.[A-Za-z0-9_\-]{20,}"),
    ("Database URL with password", r"\b(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/'\"]+:[^@\s'\"]{4,}@"),
    ("Hard-coded password or key", r"(?i)\b(api[_-]?key|secret|passw(or)?d|auth[_-]?token|access[_-]?token|client[_-]?secret)\b\s*[:=]\s*['\"][^'\"\s$\{]{12,}['\"]"),
]
SECRET_RE = [(n, re.compile(p)) for n, p in SECRET_PATTERNS]
PLACEHOLDER = re.compile(r"(?i)x{6,}|your[_-]|example|changeme|placeholder|dummy|<[^>]+>|\.\.\.|process\.env|os\.environ|getenv|test_?key|fake|sample|redacted|\*{4,}")


def mask(v):
    v = v.strip().strip("'\"")
    return f"{v[:4]}... ({len(v)} chars)"


def walk(root):
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS and not d.startswith(".git")]
        for fn in fns:
            p = os.path.join(dp, fn)
            ext = os.path.splitext(fn)[1].lower()
            if ext in CODE_EXT or fn.startswith(".env") or fn in ("Dockerfile", "Procfile") or ".env" in fn:
                try:
                    if os.path.getsize(p) <= MAX_FILE and not os.path.islink(p):
                        yield p
                except OSError:
                    pass


def read(p):
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except Exception:
        return ""


def rel(root, p):
    return os.path.relpath(p, root)


def git(root, *args, timeout=120):
    try:
        r = subprocess.run(["git", "-C", root] + list(args), capture_output=True, text=True, timeout=timeout, errors="replace")
        return r.stdout if r.returncode == 0 else ""
    except Exception:
        return ""


def git_roots(root):
    roots = []
    for dp, dns, fns in os.walk(root):
        if ".git" in dns or ".git" in fns:
            roots.append(dp)
        dns[:] = [d for d in dns if d not in SKIP_DIRS and not d.startswith(".")]
        if len(roots) > 60:
            break
    return roots


def is_env_file(name):
    b = os.path.basename(name)
    return bool(re.match(r"^\.env($|\.)", b) or b.endswith(".env")) and not re.search(r"example|sample|template|dist|defaults", b, re.I)


def scan(root, history=True, max_commits=3000):
    root = os.path.abspath(root)
    R = collections.OrderedDict()
    files = list(walk(root))
    texts = {}
    for p in files:
        texts[p] = read(p)

    # 1. Secrets in files (not .env files: those are supposed to hold secrets; checked separately)
    secrets_found = []
    for p, t in texts.items():
        if is_env_file(p) or "/.claude/" in p:
            continue
        for i, line in enumerate(t.splitlines(), 1):
            if len(line) > 2000:
                continue
            for name, rx in SECRET_RE:
                m = rx.search(line)
                if m and not PLACEHOLDER.search(m.group(0)):
                    secrets_found.append({"file": rel(root, p), "line": i, "kind": name, "masked": mask(m.group(0))})
                    break
    tracked = set()
    for g in git_roots(root):
        for f in git(g, "ls-files").splitlines():
            tracked.add(rel(root, os.path.join(g, f)))
    for x in secrets_found:
        x["in_git"] = x["file"] in tracked
    R["secrets_in_code"] = secrets_found

    # 2. .env files: tracked by git? ignored? backup copies lying around?
    envs = [p for p in files if is_env_file(p) or re.search(r"\.env.*(bak|old|backup|orig|save|copy|~)$|\.env\.\d", os.path.basename(p), re.I)]
    gr = git_roots(root)
    tracked_env, unignored_env, history_env = [], [], []
    for g in gr:
        for f in git(g, "ls-files").splitlines():
            if is_env_file(f) or re.search(r"(^|/)\.env[^/]*$", f) and not re.search(r"example|sample|template", f, re.I):
                tracked_env.append(rel(root, os.path.join(g, f)))
        for e in envs:
            if e.startswith(g + os.sep):
                r = subprocess.run(["git", "-C", g, "check-ignore", "-q", os.path.relpath(e, g)], capture_output=True)
                if r.returncode == 1 and rel(root, e) not in tracked_env:
                    unignored_env.append(rel(root, e))
        if history:
            names = git(g, "log", "--all", "--diff-filter=A", "--name-only", "--format=", timeout=120).splitlines()
            for f in sorted(set(names)):
                if re.search(r"(^|/)\.env($|\.)", f) and not re.search(r"example|sample|template", f, re.I):
                    history_env.append(rel(root, os.path.join(g, f)))
    backups = [rel(root, p) for p in envs if re.search(r"(bak|old|backup|orig|save|copy|~|\.\d+)$", os.path.basename(p), re.I)]
    R["env_files"] = {"found": [rel(root, p) for p in envs], "tracked_by_git": tracked_env,
                      "not_ignored": unignored_env, "ever_committed": history_env, "backup_copies": backups,
                      "git_repos": [rel(root, g) or "." for g in gr]}

    # 3. Secrets in git history (added lines only), capped so huge repos still finish
    hist = []
    if history:
        for g in gr:
            out = git(g, "log", "--all", "-p", "--no-color", "--unified=0", f"--max-count={max_commits}",
                      "--format=@@COMMIT %h %ad", "--date=short", timeout=240)
            commit, fname = "", ""
            seen = set()
            for line in out.splitlines():
                if line.startswith("@@COMMIT "):
                    commit = line[9:]
                elif line.startswith("+++ b/"):
                    fname = line[6:]
                elif line.startswith("+") and not line.startswith("+++") and len(line) < 2000:
                    for name, rx in SECRET_RE:
                        m = rx.search(line)
                        if m and not PLACEHOLDER.search(m.group(0)):
                            key = (fname, m.group(0))
                            if key not in seen:
                                seen.add(key)
                                hist.append({"repo": rel(root, g) or ".", "commit": commit, "file": fname, "kind": name,
                                             "masked": mask(m.group(0))})
                            break
    R["secrets_in_git_history"] = hist[:200]

    # 4. Same secret value reused across several apps (one master key everywhere)
    by_hash = collections.defaultdict(set)
    for p in envs:
        for line in read(p).splitlines():
            m = re.match(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=\s*['\"]?([^'\"\s#]+)", line)
            if not m:
                continue
            name, val = m.group(1), m.group(2)
            if len(val) < 16 or not re.search(r"KEY|SECRET|TOKEN|PASS|AUTH", name):
                continue
            h = hashlib.sha256(val.encode()).hexdigest()[:12]
            by_hash[h].add((name, os.path.dirname(rel(root, p)) or "."))
    shared = []
    for h, uses in by_hash.items():
        folders = sorted({f for _, f in uses})
        if len(folders) >= 2:
            shared.append({"names": sorted({n for n, _ in uses}), "projects": folders, "fingerprint": h})
    R["shared_keys_across_apps"] = sorted(shared, key=lambda x: -len(x["projects"]))

    # 5. Routes, and whether anything that looks like a login check sits on them
    AUTH = re.compile(r"(?i)auth|login_required|requireUser|protect|verify|session|apiKey|api_key|bearer|passport|"
                      r"isLoggedIn|ensure|guard|jwt|token|permission|admin_only|Depends\(|current_user|clerk|getServerSession|currentUser")
    routes = []
    file_auth = {}
    for p, t in texts.items():
        if os.path.splitext(p)[1] not in (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py"):
            continue
        lines = t.splitlines()
        global_auth = bool(re.search(r"(?:app|router)\.use\(\s*(?:['\"][^'\"]*['\"]\s*,\s*)?[\w.]*(?:auth|Auth|protect|requireUser|verify|apiKey|bearer)", t))
        file_auth[p] = global_auth
        for i, line in enumerate(lines):
            m = re.search(r"\b(app|router|api|server|[a-zA-Z]+Router)\.(get|post|put|patch|delete|all)\(\s*['\"`]([^'\"`]+)", line)
            fw = "Express"
            if not m:
                m2 = re.search(r"@\w+\.(route|get|post|put|patch|delete)\(\s*['\"]([^'\"]+)", line)
                if m2:
                    window = " ".join(lines[i:i + 6])
                    fw = "FastAPI" if m2.group(1) != "route" else "Flask"
                    routes.append({"file": rel(root, p), "line": i + 1, "framework": fw, "method": m2.group(1).upper(),
                                   "path": m2.group(2), "auth_hint": bool(AUTH.search(window))})
                continue
            window = line + " " + (lines[i + 1] if i + 1 < len(lines) else "")
            routes.append({"file": rel(root, p), "line": i + 1, "framework": fw, "method": m.group(2).upper(),
                           "path": m.group(3), "auth_hint": bool(AUTH.search(window)) or global_auth})
    for p in files:
        rp = rel(root, p).replace(os.sep, "/")
        if re.search(r"(^|/)(app/.*?/route\.(t|j)sx?|pages/api/.+\.(t|j)sx?)$", rp):
            t = texts.get(p, "")
            routes.append({"file": rp, "line": 1, "framework": "Next.js", "method": "ANY",
                           "path": "/" + re.sub(r"^.*?(app|pages)/", "", rp).rsplit("/route.", 1)[0].rsplit(".", 1)[0],
                           "auth_hint": bool(AUTH.search(t))})
    open_routes = [r for r in routes if not r["auth_hint"]]
    R["routes"] = {"total": len(routes), "no_auth_seen": open_routes[:300],
                   "no_auth_count": len(open_routes),
                   "sensitive_open": [r for r in open_routes if re.search(
                       r"(?i)admin|api/|user|account|export|download|delete|upload|config|settings|db|backup|send|sms|email|invoice|pay", r["path"])][:100]}

    # 6. Path traversal patterns: user input reaching the file system
    PT = re.compile(r"(sendFile|res\.download|createReadStream|readFile(?:Sync)?|fs\.\w+|send_file|send_from_directory|"
                    r"FileResponse|open)\s*\(.*(req\.(params|query|body)|request\.(args|form|values|files|path_params|query_params)|"
                    r"params\[|\bpath_param)")
    pt = []
    for p, t in texts.items():
        if os.path.splitext(p)[1] not in (".js", ".mjs", ".cjs", ".ts", ".py", ".php", ".rb", ".go"):
            continue
        lines = t.splitlines()
        for i, line in enumerate(lines):
            joined = line
            if re.search(r"path\.(join|resolve)\(.*req\.(params|query|body)", line):
                before = " ".join(lines[max(0, i - 4):i])
                verdicts = []
                for src, prm in re.findall(r"req\.(params|query|body)\.(\w+)", line):
                    if re.search(r"(router|app)\.param\(\s*['\"]%s['\"]" % re.escape(prm), t):
                        verdicts.append((1, f"req.{src}.{prm}: a router.param check exists, confirm it blocks ../"))
                    elif re.search(r"\.test\(\s*req\.%s\.%s\s*\)|basename|startsWith" % (src, re.escape(prm)), before) or \
                            re.search(r"Number\(\s*req\.%s\.%s" % (src, re.escape(prm)), line):
                        verdicts.append((0, f"req.{src}.{prm}: checked, likely safe"))
                    else:
                        verdicts.append((2, f"req.{src}.{prm}: NO check seen (Express decodes %2F, so ../ can get in)"))
                verdicts.sort(reverse=True)
                why = "path.join with " + "; ".join(v for _, v in verdicts)
                pt.append({"file": rel(root, p), "line": i + 1, "why": why})
                continue
            if PT.search(joined):
                ctx = " ".join(lines[max(0, i - 6):i + 2])
                guarded = bool(re.search(r"normalize|startsWith\(|realpath|safe_join|secure_filename|basename|\.\.|resolve\(.*\)\.startsWith|is_relative_to", ctx))
                pt.append({"file": rel(root, p), "line": i + 1, "why": "file read with request input" + (" (some guard nearby)" if guarded else "")})
    R["path_traversal_review"] = pt[:100]

    # 7. Webhooks without signature checks
    allcode = "\n".join(t for p, t in texts.items() if os.path.splitext(p)[1] in (".js", ".mjs", ".cjs", ".ts", ".py", ".tsx"))
    WH = {
        "Twilio": (r"(?i)twilio", r"validateRequest|webhook\(|X-Twilio-Signature|RequestValidator|validateExpressRequest"),
        "Stripe": (r"(?i)\bstripe\b", r"constructEvent|Stripe-Signature|construct_event|stripe-signature"),
        "Meta (Instagram/WhatsApp/Facebook)": (r"(?i)graph\.facebook\.com|hub\.verify_token|hub\.challenge|whatsapp|instagram",
                                              r"(?i)x-hub-signature|X-Hub-Signature-256|appsecret_proof|verifySignature"),
        "Telegram": (r"(?i)api\.telegram\.org|setWebhook|telegraf|node-telegram-bot-api|python-telegram-bot",
                     r"(?i)secret_token|X-Telegram-Bot-Api-Secret-Token"),
        "GitHub": (r"(?i)x-github-event", r"(?i)x-hub-signature-256"),
        "Shopify": (r"(?i)x-shopify-hmac|shopify", r"(?i)x-shopify-hmac-sha256|verifyWebhook"),
    }
    wh = []
    has_webhook_routes = [r for r in routes if re.search(r"(?i)webhook|hook|/sms|/twilio|/stripe|/telegram|/meta|/instagram|/whatsapp|/voice|/inbound", r["path"])]
    for prov, (uses, verify) in WH.items():
        if re.search(uses, allcode):
            ok = bool(re.search(verify, allcode))
            wh.append({"provider": prov, "signature_check_found": ok})
    R["webhooks"] = {"providers": wh, "webhook_routes": has_webhook_routes[:40]}

    # 8. Misc settings: API docs, debug, CORS, rate limits, watch-only switches, public alert channels
    def grep(rx, exts=None, limit=40, flags=0):
        out = []
        c = re.compile(rx, flags)
        for p, t in texts.items():
            if exts and os.path.splitext(p)[1] not in exts:
                continue
            for i, line in enumerate(t.splitlines(), 1):
                if len(line) < 1000 and c.search(line):
                    out.append({"file": rel(root, p), "line": i, "text": line.strip()[:140] if not is_env_file(p) else line.split("=")[0]})
                    if len(out) >= limit:
                        return out
        return out

    JSPY = (".js", ".mjs", ".cjs", ".ts", ".py", ".tsx")
    fastapi = grep(r"FastAPI\(", (".py",))
    R["api_docs"] = {
        "fastapi_apps": fastapi,
        "fastapi_docs_left_on": [f for f in fastapi if "docs_url=None" not in f["text"] and "openapi_url=None" not in f["text"]],
        "swagger_or_redoc": grep(r"swagger-ui-express|swaggerUi\.|flasgger|drf_yasg|redoc|/api-docs", JSPY),
    }
    R["debug_on"] = grep(r"(?i)debug\s*=\s*True|app\.run\(.*debug\s*=\s*True|FLASK_DEBUG\s*=\s*1|^DEBUG\s*=\s*(1|true)|NODE_ENV\s*=\s*development",
                         JSPY + (".env", ".cfg", ".ini", ".toml", ".yml", ".yaml"))
    R["debug_on"] += [{"file": rel(root, p), "line": 0, "text": "DEBUG / NODE_ENV=development"} for p in envs
                      if re.search(r"(?im)^(DEBUG\s*=\s*(1|true)|NODE_ENV\s*=\s*development|FLASK_DEBUG\s*=\s*1)", read(p))]
    R["cors_wide_open"] = grep(r"cors\(\s*\)|origin\s*:\s*['\"]\*['\"]|origin\s*:\s*true|Access-Control-Allow-Origin['\"]?\s*,\s*['\"]\*|allow_origins\s*=\s*\[\s*['\"]\*|CORS\(app\)\s*$", JSPY)
    limiter = bool(re.search(r"express-rate-limit|rateLimit\(|rate_limit|slowapi|flask_limiter|Limiter\(|@upstash/ratelimit|throttle|express-slow-down|limiter", allcode))
    risky_paths = [r for r in routes if re.search(r"(?i)login|signin|sign-in|auth|otp|password|reset|sms|text|verify|chat|ai|generate|completion|ask|prompt|email|contact|signup|register", r["path"])]
    R["rate_limits"] = {"limiter_library_found": limiter, "endpoints_needing_limits": risky_paths[:60]}
    watch = []
    for p in envs:
        for line in read(p).splitlines():
            m = re.match(r"^\s*([A-Z][A-Z0-9_]*(MODE|ENFORCE|ENABLED|BLOCK|PROTECT|GUARD)[A-Z0-9_]*)\s*=\s*['\"]?(monitor|watch|log|report|report-only|audit|shadow|dry.?run|off|false|0|disabled|warn)['\"]?\s*$", line, re.I)
            if m and re.search(r"(?i)auth|webhook|guard|protect|security|firewall|csp|enforce|block|verify|signature|rate", m.group(1)):
                watch.append({"file": rel(root, p), "setting": m.group(1), "value": m.group(3)})
    watch += [{"file": f["file"], "setting": f["text"][:80], "value": "in code"} for f in
              grep(r"(?i)(report-?only|reportOnly\s*:\s*true|mode\s*[:=]\s*['\"](monitor|log|warn|shadow)['\"])", JSPY, limit=20)]
    R["protections_watch_only"] = watch
    R["public_alert_channels"] = [{"file": x["file"], "line": x["line"]} for x in  # topic name is the only "password", never print it
                                  grep(r"ntfy\.sh/[\w\-]+|https://ntfy\.sh", JSPY + (".sh", ".env", ".yml", ".yaml"), limit=20)]
    return R


def summarize(R):
    s = R["secrets_in_code"]
    lines = []
    add = lines.append
    add(f"SECRETS IN CODE: {len(s)}")
    for x in s[:40]:
        add(f"  {x['file']}:{x['line']}  {x['kind']}  {x['masked']}  [{'COMMITTED to git' if x.get('in_git') else 'not in git'}]")
    h = R["secrets_in_git_history"]
    add(f"SECRETS IN GIT HISTORY: {len(h)}")
    for x in h[:40]:
        add(f"  [{x['repo']}] {x['commit']}  {x['file']}  {x['kind']}  {x['masked']}")
    e = R["env_files"]
    add(f".ENV FILES: {len(e['found'])} found | tracked by git: {e['tracked_by_git'] or 'none'} | not ignored: {e['not_ignored'] or 'none'}")
    add(f"  ever committed: {e['ever_committed'] or 'none'} | backup copies: {e['backup_copies'] or 'none'}")
    add(f"SAME KEY IN SEVERAL APPS: {len(R['shared_keys_across_apps'])}")
    for x in R["shared_keys_across_apps"][:20]:
        add(f"  {', '.join(x['names'])} -> {len(x['projects'])} projects: {', '.join(x['projects'][:8])}")
    r = R["routes"]
    add(f"ROUTES: {r['total']} total, {r['no_auth_count']} with no login check seen on the same line or file "
        f"(check where each router is mounted: app.use('/x', auth, router) protects it); sensitive-looking ones:")
    for x in r["sensitive_open"][:40]:
        add(f"  {x['framework']} {x['method']} {x['path']}  ({x['file']}:{x['line']})")
    add(f"PATH TRAVERSAL TO REVIEW: {len(R['path_traversal_review'])}")
    for x in R["path_traversal_review"][:30]:
        add(f"  {x['file']}:{x['line']}  {x['why']}")
    add("WEBHOOKS (a missing check only matters if the app RECEIVES that provider's webhooks): " + (", ".join(
        f"{w['provider']}={'signature check found' if w['signature_check_found'] else 'NO SIGNATURE CHECK FOUND'}" for w in R["webhooks"]["providers"]) or "none"))
    for x in R["webhooks"]["webhook_routes"][:15]:
        add(f"  webhook route: {x['method']} {x['path']}  ({x['file']}:{x['line']})")
    d = R["api_docs"]
    add(f"API DOCS: FastAPI apps with docs on: {len(d['fastapi_docs_left_on'])}, swagger/redoc: {len(d['swagger_or_redoc'])}")
    for x in d["fastapi_docs_left_on"][:10] + d["swagger_or_redoc"][:10]:
        add(f"  {x['file']}:{x['line']}")
    add(f"DEBUG ON: {len(R['debug_on'])}")
    for x in R["debug_on"][:15]:
        add(f"  {x['file']}:{x['line']}  {x['text']}")
    add(f"CORS OPEN TO ALL: {len(R['cors_wide_open'])}")
    for x in R["cors_wide_open"][:15]:
        add(f"  {x['file']}:{x['line']}  {x['text']}")
    rl = R["rate_limits"]
    add(f"RATE LIMITS: limiter found={rl['limiter_library_found']}; endpoints that need one: {len(rl['endpoints_needing_limits'])}")
    for x in rl["endpoints_needing_limits"][:20]:
        add(f"  {x['method']} {x['path']}  ({x['file']}:{x['line']})")
    add(f"PROTECTIONS LEFT IN WATCH-ONLY: {len(R['protections_watch_only'])}")
    for x in R["protections_watch_only"][:20]:
        add(f"  {x['file']}  {x['setting']} = {x['value']}")
    add(f"PUBLIC ALERT CHANNELS (ntfy.sh topics anyone can read): {len(R['public_alert_channels'])}")
    for x in R["public_alert_channels"][:10]:
        add(f"  {x['file']}:{x['line']}")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("folder")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-history", action="store_true")
    ap.add_argument("--max-commits", type=int, default=3000)
    a = ap.parse_args()
    R = scan(a.folder, history=not a.no_history, max_commits=a.max_commits)
    print(json.dumps(R, indent=1) if a.json else summarize(R))


if __name__ == "__main__":
    main()
