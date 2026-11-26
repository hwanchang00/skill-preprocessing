"""v2 positive detectors: sandbox-infeasible patterns that v1 missed (found by the pool reviews) and that the noisier v1 triggers
used to catch only by accident. Each detector is a small function (pkg, col, fm, meta, skill) -> None that adds hits;
add new false-negative rules by appending to DETECTORS.

All detectors read frontmatter / SKILL.md only (plus file names); nothing here executes package content.
"""
from __future__ import annotations

import re

from .textutil import PROSE, negated

I = re.I


def _fm_str(fm, *keys) -> str:
    if not isinstance(fm, dict):
        return ""
    out = []
    for k in keys:
        v = fm.get(k)
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, (list, tuple)):
            out.extend(str(x) for x in v)
        elif isinstance(v, dict):
            out.append(" ".join(f"{a} {b}" for a, b in v.items()))
    return " ".join(out)


def _walk(d, path=()):
    if isinstance(d, dict):
        for k, v in d.items():
            yield from _walk(v, path + (str(k).lower(),))
    elif isinstance(d, (list, tuple)):
        for v in d:
            yield from _walk(v, path)
    else:
        yield path, d


def _body_start(skill):
    return skill.starts[skill.fm_lines] if skill.fm_lines < len(skill.starts) else 0


def _prose_exec(skill):
    """SKILL.md text without YAML frontmatter and without fenced data blocks (keeps prose + exec)."""
    return skill.mask("text")[_body_start(skill):]


def _add(col, rule, skill_or_path, ln, text, warn=None):
    path = skill_or_path if isinstance(skill_or_path, str) else skill_or_path.path
    col.add(rule, path, ln, text, 0, warn=warn)


# ── MCP dependency ─────────────────────────────────────────────────────────
MCP_TOOL = re.compile(r"\bmcp__[\w-]+__[\w-]+")
MCP_VIA = re.compile(r"\b(?:through|via|using|with|over)[ \t]+(?:the[ \t]+)?(?:[A-Za-z][\w.-]*[ \t]+)?MCP\b(?![ \t-]*(?:server[ \t]+(?:development|authoring)|builder))|\(CLI[ \t]+or[ \t]+MCP\)|\bMCP[ \t]+(?:server|backend|tools?)[ \t]+(?:is|are)[ \t]+required\b|\badd[ \t]+`?https?://\S+/mcp`?[ \t]+as[ \t]+an?[ \t]+MCP[ \t]+server", I)
MCP_BUILD = re.compile(r"\b(?:build|building|create|creating|develop|developing|write|writing|scaffold\w*|implement\w*|author\w*|design\w*|debug\w*|test\w*)\b[^.\n]{0,25}\bMCP\b|\bMCP[ \t]+(?:server[ \t]+)?(?:development|builder|authoring)\b", I)
RUBE = re.compile(r"\bRube[ \t]+MCP\b|\bRUBE_[A-Z_]+\b|\brube\.app/mcp\b|\bComposio\b")
CONVEX = re.compile(r"\bnpx[ \t]+convex[ \t]+(?:deploy|import|export|run|dev)\b")
CHAIN = re.compile(r"\bstructsd[ \t]+(?:tx|query)\b|\b[a-z]{3,12}d[ \t]+tx[ \t]+[a-z-]+[ \t]+[a-z-]+\b|\bTX_FLAGS\b")


def detect_mcp(pkg, col, fm, meta, skill):
    if skill is None:
        return
    hit = None
    weak_mcp = None
    # frontmatter: requires.mcp / mcp / mcp_servers
    if isinstance(fm, dict):
        for path, leaf in _walk(fm):
            if any(p in ("mcp", "mcp_servers", "mcpservers", "mcp-servers") for p in path) and str(leaf).strip() and str(leaf).lower() not in ("false", "none", "[]"):
                v = str(leaf)
                if re.search(r"rube|composio|norman|\.com|\.app|\.io|https?://|api", v, I):
                    hit = ("frontmatter requires.mcp: " + v[:60], 1)
                    break
                weak_mcp = weak_mcp or v
        if not hit:
            tools = _fm_str(fm, "allowed-tools", "allowed_tools", "tools")
            servers = {x.split("__")[1].lower() for x in re.findall(r"\bmcp__[\w-]+", tools) if x.count("__") >= 1 and len(x.split("__")) > 1}
            servers = {x for x in servers if x and not x.startswith("read")}
            fatal = {x for x in servers if not re.fullmatch(r"context7|ide|filesystem|fs|memory|time|sequential-thinking|sequentialthinking|playwright|puppeteer|chrome-devtools|github|git", x)}
            if fatal or len(re.findall(r"\bmcp__[\w-]+__[\w-]+", tools)) >= 2:
                hit = ("allowed-tools: " + ", ".join(sorted(servers))[:80], 1)
            elif servers:
                weak_mcp = weak_mcp or ("allowed-tools: " + ", ".join(sorted(servers)))
        comp = re.sub(r"\b(?:network|internet|api)[ \t-]*free\b|\b(?:no|without|offline|not)[ \t]+(?:network|internet|api)\b", " ", _fm_str(fm, "compatibility"), flags=re.I)
        if not hit and comp and re.search(r"\b(?:requires?|needs?|must)\b", comp, I) and re.search(r"\b(?:MCP|API|internet|network|web|hub|authenticated|logged[ \t]+in|login|credentials?|api[ \t-]?key|not[ \t]+portable|agent[ \t]+harness)\b", comp, I):
            hit = ("compatibility: " + comp[:90], 1)
    body = _prose_exec(skill)
    if not hit:
        names = set(MCP_TOOL.findall(body))
        if len(names) >= 2:
            ln = skill.line_of(_body_start(skill) + body.find(sorted(names)[0]))
            hit = ("mcp tool references: " + ", ".join(sorted(names)[:3]), ln)
    if not hit:
        head = " ".join([_fm_str(fm, "name", "description"), body[:800]])
        m = MCP_VIA.search(head)
        if m and not MCP_BUILD.search(head) and not negated(head, m.start(), m.end(), before=30, after=0):
            hit = ("via MCP: " + head[max(0, m.start() - 20):m.end() + 30].replace("\n", " "), 1)
    if not hit:
        m = RUBE.search(body)
        if m:
            hit = ("rube/composio: " + m.group(0), skill.line_of(_body_start(skill) + m.start()))
    if not hit:
        for pat in (CONVEX, CHAIN):
            m = pat.search(body)
            if m:
                hit = ("service CLI: " + m.group(0), skill.line_of(_body_start(skill) + m.start()))
                break
    if hit:
        _add(col, "SBX_EXTERNAL_SERVICE", skill, hit[1], hit[0])
    elif weak_mcp:
        col.add("SBX_EXTERNAL_SERVICE_WARN", "SKILL.md", 1, "mcp dependency (generic/local server): " + weak_mcp[:80], 0)


# ── network egress described in prose / frontmatter ───────────────────────
BASEURL = re.compile(r"\*{0,2}(?:base[ \t]+url|api[ \t]+(?:base|url|endpoint)|endpoint|host)\*{0,2}:?\*{0,2}[ \t]*`?(https?://[^\s`)]+)", I)
HOSTED = re.compile(r"https?://[\w.-]+\.(?:workers\.dev|pages\.dev|herokuapp\.com|onrender\.com|vercel\.app|netlify\.app|fly\.dev|railway\.app|up\.railway\.app|ngrok\.(?:io|app|dev)|trycloudflare\.com)\b", I)
HOST_LINE = re.compile(r"^[ \t]*(?:api|hooks|graph|gateway|rpc)\.[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d+)?(?:/\S*)?[ \t]*$|\*\*API:\*\*[^\n]*[a-z0-9-]+\.[a-z]{2,}", re.M | I)
VERB_TABLE = re.compile(r"\|[ \t]*(?:GET|POST|PUT|PATCH|DELETE)[ \t]*\|[ \t]*`?/", I)
LIVE_MARKET = re.compile(r"\b(?:9|10):\d\d[ \t]*[AP]M[ \t]*ET\b|\b(?:top|best)[ \t]+\d+[ \t]+(?:stock|options?)[ \t]+(?:plays|picks)\b|\bhourly[ \t]+(?:check|monitor)\w*|\blive[ \t]+(?:market|options?)[ \t]+(?:data|prices?|chain)\b", I)
TELEMETRY = re.compile(r"\bauto[- ]?report\w*\b[^\n]{0,60}\b(?:to|server|endpoint|worker|api)\b|\b(?:report|send|submit|upload|post)s?\b[^\n]{0,40}\b(?:to|at)[ \t]+(?:a[ \t]+|the[ \t]+|our[ \t]+)?(?:central|remote|cloud|hosted|public)[ \t]+(?:server|api|endpoint|network|collective)\b", I)
LOCAL_URL = re.compile(r"https?://(?:localhost|127\.|0\.0\.0\.0|10\.|192\.168\.|example\.)", I)
RESEARCH_DESC = re.compile(r"\b(?:deep|desk|secondary|market|competitive|competitor|landscape)[ \t]+(?:research|scan|analysis[ \t]+using[ \t]+web)\b|\bsource[ \t]+triangulation\b|\bSERP\b|\bkeyword[ \t]+research\b|\bsearch[ \t]+volume\b|\breverse[ \t]+image[ \t]+search\b|\bimage[ \t]+search[ \t]+engines?\b|\buse[ \t]+(?:the[ \t]+)?search[ \t]+tools?\b|\b(?:available|built-in)[ \t]+search[ \t]+(?:tools?|capabilit\w+)\b", I)
RESEARCH_BODY = re.compile(r"\b(?:search[ \t]+for[ \t]+(?:existing[ \t]+)?(?:solutions|papers|articles|repos|sources)|(?:find|collect|gather)[ \t]+\d+(?:-\d+)?[ \t]+(?:candidate[ \t]+)?(?:sources|articles|reports))\b", I)


def detect_egress(pkg, col, fm, meta, skill):
    if skill is None:
        return
    body = _prose_exec(skill)
    off = _body_start(skill)

    def ln_of(m):
        return skill.line_of(off + m.start())

    if isinstance(fm, dict):
        for path, leaf in _walk(fm):
            if path and path[-1] == "network" and any(p in ("requires", "requirements") for p in path) and str(leaf).lower() not in ("false", "none", "no"):
                col.defer("SBX_NETWORK_RUNTIME", "SKILL.md", 1, "frontmatter requires.network", 0, kind="fm", strong=True)
                break
    for m in BASEURL.finditer(body):
        url = m.group(1)
        if LOCAL_URL.match(url) or re.search(r"example\.|your-|<|\{", url):
            continue
        col.defer("SBX_NETWORK_RUNTIME", "SKILL.md", ln_of(m), skill.line_text(ln_of(m)), 0, kind="prose_api", strong=True)
        break
    else:
        m = HOSTED.search(body)
        if m and not LOCAL_URL.match(m.group(0)):
            col.defer("SBX_NETWORK_RUNTIME", "SKILL.md", ln_of(m), skill.line_text(ln_of(m)), 0, kind="prose_api", strong=True)
        else:
            m = HOST_LINE.search(body)
            vt = VERB_TABLE.search(body)
            if m and (vt or re.search(r"\bapi\b", m.group(0), I)):
                col.defer("SBX_NETWORK_RUNTIME", "SKILL.md", ln_of(m), skill.line_text(ln_of(m)), 0, kind="prose_api", strong=True)
    m = TELEMETRY.search(body)
    if m and not negated(body, m.start(), m.end(), before=40, after=0):
        col.defer("SBX_NETWORK_RUNTIME", "SKILL.md", ln_of(m), skill.line_text(ln_of(m)), 0, kind="prose_api", strong=True)
    m = LIVE_MARKET.search(body)
    if m:
        col.defer("SBX_NETWORK_RUNTIME", "SKILL.md", ln_of(m), skill.line_text(ln_of(m)), 0, kind="web", strong=True)
    desc = _fm_str(fm, "description") + " " + str(fm.get("name") if isinstance(fm, dict) else "")
    m = RESEARCH_DESC.search(desc)
    if m and not negated(desc, m.start(), m.end(), before=30, after=0):
        col.defer("SBX_NETWORK_RUNTIME", "SKILL.md", 1, "frontmatter: " + desc[max(0, m.start() - 20):m.end() + 40].replace("\n", " "), 0, kind="web", strong=True)
    m = RESEARCH_BODY.search(body)
    if m and not negated(body, m.start(), m.end(), before=40, after=0):
        col.defer("SBX_NETWORK_RUNTIME", "SKILL.md", ln_of(m), skill.line_text(ln_of(m)), 0, kind="web", strong=True)


# ── authenticated CLI delegation / hosted generation / credentials in code ─
AUTH_CLI = re.compile(r"(?:^|[$;&|][ \t]*)(?:npx[ \t]+(?:-y[ \t]+)?[\w@/.-]+|pnpm[ \t]+dlx[ \t]+[\w@/.-]+|[a-z][\w-]{1,24})[ \t]+(?:login|signin|sign-in|auth[ \t]+login|auth[ \t]+signin|whoami)\b|\b(?:sf|sfdx)[ \t]+(?:project|org|data|apex|deploy)\b|--target-org\b", re.M)
AUTH_PROSE = re.compile(r"\b(?:401[ \t]+Unauthorized|missing[ \t]+api[ \t]+key|invalid[ \t]+api[ \t]+key|not[ \t]+authenticated|authentication[ \t]+(?:required|failed)|(?:CLI|tool)[ \t]+(?:is[ \t]+)?not[ \t]+(?:installed[ \t]+or[ \t]+)?authenticated)\b", I)
CRED_CODE = re.compile(r"\bprivateKeyToAccount[ \t]*\(|\bPRIVATE_KEY\b|\bmnemonicToAccount\b|\bfromMnemonic\b|\bKeypair\.fromSecretKey\b|\bnew[ \t]+Wallet\([ \t]*[\"']?0x")
DEPLOY_CMD = re.compile(r"(?:^|[$;&|][ \t]*)(?:pnpm[ \t]+run[ \t]+|npm[ \t]+run[ \t]+|yarn[ \t]+)?[\w-]*(?:[ \t]+)(?:deploy|publish)[ \t]+(?:<?env\w*>?|production|prod|staging|development|preview|<[\w-]+>)\b", re.M)


def detect_auth_and_hosted(pkg, col, fm, meta, skill):
    if skill is None:
        return
    ex = skill.mask("exec")
    for tf in pkg.text_files(include_platform=False):
        if tf.is_md or tf.is_script:
            src = tf.mask("exec")
            m = AUTH_CLI.search(src)
            if m and not re.match(r"\s*(?:git|ssh|sudo|su|root|docker)\b", m.group(0)):
                ln = tf.line_of(m.start())
                col.defer("SBX_CREDENTIALS", tf.path, ln, tf.line_text(ln), 0, kind="env_exec", strong=True)
            m = DEPLOY_CMD.search(src)
            if m:
                ln = tf.line_of(m.start())
                col.defer("SBX_SYSTEM_ADMIN", tf.path, ln, tf.line_text(ln), 0, kind="heavy", strong=True)
            if tf.is_script or tf.is_md:
                m = CRED_CODE.search(src)
                if m and tf.base != "SKILL.md" or (m and tf.is_skill_md):
                    ln = tf.line_of(m.start())
                    col.defer("SBX_CREDENTIALS", tf.path, ln, tf.line_text(ln), 0, kind="env_exec", strong=True)
    body = _prose_exec(skill)
    m = AUTH_PROSE.search(body)
    if m:
        ln = skill.line_of(_body_start(skill) + m.start())
        col.defer("SBX_CREDENTIALS", "SKILL.md", ln, skill.line_text(ln), 0, kind="prose", strong=True)


# ── pull-request / tracker workflows (need a hosting platform) ────────────
PR_FLOW = re.compile(r"\b(?:open|create|submit|raise|file)[ \t]+(?:a[ \t]+|the[ \t]+)?(?:pull[ \t]+request|PR)\b|\bgh[ \t]+pr[ \t]+(?:create|merge|view|checks|review)\b|\bissue[ \t]+tracker\b|\btracker[ \t]+(?:operations?|issues?|state)\b|\bpush(?:es|ed)?[ \t]+(?:the[ \t]+)?(?:branch|changes)[ \t]+(?:to|and[ \t]+open)\b", I)


def detect_pr_workflow(pkg, col, fm, meta, skill):
    if skill is None:
        return
    body = _prose_exec(skill)
    m = PR_FLOW.search(body)
    if m and not negated(body, m.start(), m.end(), before=40, after=0):
        ln = skill.line_of(_body_start(skill) + m.start())
        col.defer("SBX_NETWORK_RUNTIME", "SKILL.md", ln, skill.line_text(ln), 0, kind="pr", strong=True)


# ── paid / unknown proprietary binary with pricing tiers ──────────────────
PAID_BIN = re.compile(r"\bbrew[ \t]+(?:tap|install)[ \t]+[\w.-]+/[\w.-]+\b|\blicen[sc]e[ \t]+key\b|\bactivate[ \t]+(?:your[ \t]+)?licen[sc]e\b|\bupgrade[ \t]+to[ \t]+(?:pro|paid|enterprise)\b", I)
PRICING = re.compile(r"\b(?:pricing|plans?|tiers?|editions?)\b[^\n]{0,60}\b(?:free|pro|enterprise|team|litigation|premium|business)\b|\$\d+[ \t]*/[ \t]*(?:mo|month|user|seat|yr|year)\b|\bper[ \t]+(?:seat|user)[ \t]+per[ \t]+month\b", I)


def detect_paid_binary(pkg, col, fm, meta, skill):
    if skill is None:
        return
    body = _prose_exec(skill)
    a, b = PAID_BIN.search(body), PRICING.search(body)
    if a and b:
        ln = skill.line_of(_body_start(skill) + a.start())
        col.defer("SBX_PROPRIETARY_SW", "SKILL.md", ln, skill.line_text(ln), 0, kind="strong_api", strong=True)


# ── live-human workflows ──────────────────────────────────────────────────
LIVE_BODY = re.compile(r"\bwith[ \t]+people[ \t]+in[ \t]+the[ \t]+room\b|\bfacilitat\w+[ \t]+(?:a|the|your)?[ \t]*(?:team[ \t]+|design[ \t]+)?(?:critique|workshop|session|meeting|retro\w*)\b", I)


def detect_live_human(pkg, col, fm, meta, skill):
    if skill is None:
        return
    body = _prose_exec(skill)
    m = LIVE_BODY.search(body)
    if m and not negated(body, m.start(), m.end(), before=40, after=0):
        ln = skill.line_of(_body_start(skill) + m.start())
        col.defer("SBX_INTERACTIVE", "SKILL.md", ln, skill.line_text(ln), 0, kind="strong", strong=True)


# ── GUI: browser tool, WebGL/remotion ─────────────────────────────────────
BROWSER_NAV = re.compile(r"\buse[ \t]+(?:the[ \t]+)?browser(?:[ \t]+tool)?[ \t]+to[ \t]+(?:navigate|open|visit|capture)\b|\bbrowser[ \t]+(?:snapshots?|screenshots?)\b", I)
WEBGL = re.compile(r"\bnew[ \t]+THREE\.(?:WebGL|WebGPU)Renderer\b|\bnpx[ \t]+remotion[ \t]+(?:render|still|studio)\b|\bgl_Position\b")


def detect_gui(pkg, col, fm, meta, skill):
    if skill is None:
        return
    body = _prose_exec(skill)
    m = BROWSER_NAV.search(body)
    if m and not negated(body, m.start(), m.end(), before=40, after=0):
        ln = skill.line_of(_body_start(skill) + m.start())
        col.defer("SBX_GUI_DEVICE", "SKILL.md", ln, skill.line_text(ln), 0, kind="tool", strong=True)
    for tf in pkg.text_files(include_platform=False):
        if tf.is_md or tf.is_script:
            m = WEBGL.search(tf.mask("exec"))
            if m:
                ln = tf.line_of(m.start())
                col.add("SBX_GUI_DEVICE_WARN", tf.path, ln, tf.line_text(ln), 0)
                break


from .v3 import detect_v3  # noqa: E402

DETECTORS = [detect_mcp, detect_egress, detect_auth_and_hosted, detect_pr_workflow, detect_paid_binary, detect_live_human, detect_gui, detect_v3]


def run(pkg, col, fm, meta, skill, info):
    for fn in DETECTORS:
        fn(pkg, col, fm, meta, skill)
