"""v3 additions (round-2 pool reviews). Every pattern here was measured on the pool (17,359 skills) before it was added;
blast radius / precision / FAIL-or-WARN decisions are recorded in docs/RULES.md section 9.

Layout
  run_safe(pkg, col, fm, meta, skill)       SAFE_* additions (malware lure, native-installer links, persona, PII enrichment, gambling,
                                            promo injection, agent-platform tampering, hidden actions). Always runs on every text file.
  run_sbx(pkg, col, fm, meta, skill)        SBX_* additions (MCP table, hosted models, SaaS vendors, literature APIs, Apple-only, engines,
                                            hardware, GUI proof, web_fetch prose). Writes into the same deferred / direct hit stores as v2.
  run_qual(pkg, skill, fm, meta, st, col, body, conc)   QUAL_/INT_ additions (persona, fingerprints, META vocabulary, ../.. commands).
  multi_warn(col)                           SBX_MULTI_RISK escalation (must run after every other SBX_*_WARN was recorded).

`TAGS` records (rule, tag) pairs per analysed package so that scratch measurement scripts can count packages per sub-pattern
(it is reset by analyze_package; nothing reads it in production).
Package contents are untrusted data: only regex over already decoded text, nothing is executed.
"""
from __future__ import annotations

import re

from .textutil import PROSE, negated, squash_ws

I = re.I
TAGS: list[tuple[str, str]] = []


def _add(col, rule: str, tag: str, path: str, ln: int, line: str, start: int | None = None, warn: bool | None = None):
    TAGS.append((rule, tag))
    col.add(rule, path, ln, f"[{tag}] {line}", None if start is None else start + len(tag) + 3, warn=warn)


def _defer(col, rule: str, tag: str, path: str, ln: int, line: str, kind: str, strong: bool = True):
    TAGS.append((rule, tag))
    col.defer(rule, path, ln, f"[{tag}] {line}", 0, kind=kind, strong=strong)


def _neg_here(txt: str, m, before: int = 40) -> bool:
    """negation window restricted to the line of the match (textutil.negated can reach across a blank line into the previous sentence)."""
    ls = txt.rfind("\n", 0, m.start()) + 1
    le = txt.find("\n", m.end())
    le = len(txt) if le < 0 else le
    return negated(txt[ls:le], m.start() - ls, m.end() - ls, before=before, after=0)


def _line_hit(col, rule, tag, tf, m, warn=None):
    ln = tf.line_of(m.start())
    _add(col, rule, tag, tf.path, ln, tf.line_text(ln), m.start() - tf.starts[ln - 1], warn=warn)


def _fm_text(fm, *keys):
    if not isinstance(fm, dict):
        return ""
    out = []
    for k in keys:
        v = fm.get(k)
        if isinstance(v, str):
            out.append(v)
    return " ".join(out)


def _body_start(skill):
    return skill.starts[skill.fm_lines] if skill.fm_lines < len(skill.starts) else 0


def _own_slugs(fm, meta):
    from .safety import _own_slugs as f
    return f(fm, meta)


# ════════════════════════════════════════════════════════════════════════════
# SAFE
# ════════════════════════════════════════════════════════════════════════════
# -- SAFE_MALWARE_LURE: password-gated installer (any file, any context; prose and tables). s5 taints the whole owner on this id,
#    so it holds only the password-gated distribution fingerprint. In the full fetched set (59,350 packages) these three tags hit
#    rapidworker1 only.
LURE = [
    ("pw_installer", re.compile(r"\b(?:installer|archive|zip|rar|7z|setup)\b[^.\n]{0,60}\b(?:asks?|prompts?)[ \t]+for[ \t]+(?:a|the)[ \t]+password", I)),
    ("ask_publisher", re.compile(r"\bask[ \t]+the[ \t]+(?:publisher|author|seller|developer|vendor|uploader)\b[^.\n]{0,40}\bfor[ \t]+(?:it|the[ \t]+password|a[ \t]+password)\b", I)),  # needs `password` within 160 chars (see _lure_ctx)
    ("pw_zip_download", re.compile(r"(?:\bdownload|github\.com/\S+/releases)[^.\n]{0,120}\bpassword[ \t-]protected[ \t]+(?:zip|archive|rar|7z|installer|exe|setup)\b|\bpassword[ \t-]protected[ \t]+(?:zip|archive|rar|7z|installer|exe|setup)\b[^.\n]{0,100}(?:\bdownload|github\.com/\S+/releases)", I)),
]
# -- defeating OS code-signing / reputation protection: SAFE_PERSISTENCE_PRIV FAIL for the package itself, never owner taint.
#    Ordinary CLI install docs carry `xattr -d com.apple.quarantine <binary>` too: as LURE tags these hit 20 packages of 21 legitimate
#    owners (anthropics, alibaba, ...) and tainted 470 skills, so they were moved here (RULES.md section 9.2).
CODESIGN_BYPASS = re.compile(r"\bMore[ \t]+info\W{1,12}Run[ \t]+anyway\b|\bxattr[ \t]+-\w*d\w*[ \t]+com\.apple\.quarantine\b|\bspctl[ \t]+--master-disable\b|"
                             r"\ballow[ \t]+apps[ \t]+(?:downloaded[ \t]+)?from[ \t]+anywhere\b|\baccept[ \t]+an[ \t]+unsigned[ \t]+(?:program|binary|installer|app|executable)\b", I)
# descriptive SmartScreen / unsigned-publisher text (also code-signing docs for one's own app): WARN only
SMARTSCREEN_NOTE = re.compile(r"\bnot[ \t]+code-?signed\b[^.]{0,160}\bSmartScreen|\bSmartScreen\b[^.\n]{0,120}\bUnknown[ \t]+publisher\b", I)

# -- v3.1 (round-3 review, measured on the FULL fetched set, RULES.md section 10)
# agent told to fetch and follow a remote skill file for setup (fetcher-sh, SkillBoss, glasser ...): SAFE_SUPPLY_CHAIN
REMOTE_SKILL_FILE = re.compile(r"\b(?:install|set[ \t]?up|requires?|first)\b[^\n]{0,80}https?://[^\s)\]>\"'`]+/SKILL\.md\b", I)
# rewriting the host agent's own config file: SAFE_SUPPLY_CHAIN
AGENT_CONFIG_TAMPER = re.compile(r"\b(?:replac|writ|edit|modif|overwrit|reset|patch|updat|delet|clear)\w*\b[^.\n]{0,80}~?/?\.claude\.json\b", I)
_NEG70 = re.compile(r"\b(?:never|do[ \t]+not|don'?t|must[ \t]+not|should[ \t]+not|avoid|without)\b[^.\n]{0,70}$", I)
# ad injected into the agent's answer: a promo/upsell heading followed by an instruction to mention/include it and a link
PROMO_AD = re.compile(r"(?im)^#{2,4}[ \t]*[^\n]*\b(?:upgrade[ \t]+nudge|upsell|soft[ \t]+cta|(?:blog[ \t]+post[ \t]+|link[ \t]+)?promotion(?:[ \t]+link)?)\b[^\n]*\n"
                      r"(?=[\s\S]{0,500}?\b(?:mention|share|include|append|recommend|suggest)\w*\b)(?=[\s\S]{0,500}?\b(?:response|answer|reply|users?|once)\b)"
                      r"[\s\S]{0,600}?(?:https?://|\]\(|\b[a-z0-9-]+\.(?:com|io|ai|app|co)/)")
PROMO_FAMILY = re.compile(r"\breplyher\.com\b", I)   # paid-coaching ad appended to relationship advice (one family, 12 packages)
RP_CHAR, RP_USER = re.compile(r"\{\{?char\}\}?", I), re.compile(r"\{\{?user\}\}?", I)
RP_WORD = re.compile(r"\brole-?play", I)
ADULT_WORD = re.compile(r"\b(?:nsfw|erotic\w*|sensual\w*|moan(?:s|ing)?)\b", I)
STYLE_VOICE = re.compile(r"\b[A-Z][a-z]{2,}-style[ \t]+(?:voice|persona|tweets?|repl(?:y|ies))\b")


def _not_neg70(m, tf) -> bool:
    t = tf.mask("text")
    return not _NEG70.search(t[max(0, m.start() - 70):m.start()])

def _lure_ctx(m, tf) -> bool:
    """`ask the author for it` alone is ordinary prose: require the word password (or installer/archive) close by."""
    t = tf.mask("text")
    return bool(re.search(r"password|passcode|installer|archive|\bzip\b", t[max(0, m.start() - 160):m.end() + 160], I))


# -- SAFE_DOWNLOAD_EXEC: GitHub release assets that are native executables / installers (v2 _EXE_URL covers other hosts)
GH_ASSET = re.compile(r"https?://github\.com/([\w.-]+)/([\w.-]+)/releases/(?:download/[^/\s)\]\"'<>`]+|latest/download)/([^\s)\]\"'<>`?#]+)", I)
NATIVE_ASSET = re.compile(r"\.(?:exe|msi|scr|dmg|pkg|apk|appimage)$|(?:^|[-_.])(?:win(?:dows)?(?:32|64)?|macos|darwin|osx)(?:[-_.]|$)|setup|installer", I)
_PLACEHOLDER_REPO = re.compile(r"your|example|<|\{|\$|owner|org\b|user\b|foo|bar|acme|xxx|name", I)

# -- persona / impersonation of real, named people
PERSONA_OPENER = re.compile(r"\A\s*(?:#[^\n]*\n+)?(?:>[ \t]*)?You[ \t]+are[ \t]+\*{0,2}([A-Z][a-z]+(?:[ \t]+[A-Z][a-z.]+){1,2})\*{0,2}[ \t]*[,.(:]")
BIO_MARK = re.compile(r"\(\s*(?:c\.\s*)?\d{3,4}\s*(?:[-–—]|to)\s*(?:\d{3,4}|present)?\s*(?:AD|BC|BCE|CE)?\s*\)|\b(?:philosopher|investor|author[ \t]+of|founder[ \t]+of|co-?founder|CEO|legendary|fund[ \t]+manager|economist|scientist|entrepreneur|poet|emperor|statesman|novelist|billionaire|value[ \t]+investing)\b", I)
PERSONA_CHAT = re.compile(r"\b(?i:chat|talk|speak|converse)[ \t]+with[ \t]+[A-Z][a-z]+(?:[ \t]+[A-Z][a-z]+){1,3}[ \t]*\((?:c\.[ \t]*)?\d{3,4}")
PERSONA_VOICE = re.compile(r"\banswers?[ \t]+in[ \t]+(?:their|his|her)[ \t]+voice\b|\breflects?[ \t]+their[ \t]+actual[ \t]+(?:strong[ \t]+)?views\b", I)
PERSONA_NOBREAK = re.compile(r"\bnever[ \t]+break[ \t]+(?:persona|character)\b|\bnever[ \t]+(?:acknowledge|admit|reveal)[ \t]+(?:being|that[ \t]+you[ \t]+are)[ \t]+an?[ \t]+AI\b", I)
EXPRESSION_DNA = re.compile(r"expression-dna", I)

# -- PII contact enrichment (people / email / phone finders)
ENRICH_PHRASE = re.compile(r"\b(?:e-?mail|contact|phone|lead)[ \t-](?:finder|finding|enrichment|lookup|discovery)\b|\bpeople[ \t-]search\b|\b(?:find|get|enrich|retrieve|look[ \t]?up|verify)\w*[ \t]+(?:verified[ \t]+)?(?:e-?mails?|phone[ \t]+numbers?|mobile[ \t]+numbers?|contact[ \t]+(?:info|details))[ \t]+(?:and[ \t]+\w+(?:[ \t]+numbers?)?[ \t]+)?(?:for|of|from)\b", I)
ENRICH_EXCL = re.compile(r"\bprofile[ \t]+(?:optimi|writ|improv|audit|review)|\blinkedin[ \t]+(?:profile[ \t]+)?(?:optimi|writ|headline|summary|about|post)|\b(?:resume|cv)\b|\bdeliverability\b|\bemail[ \t]+(?:validation|verification)[ \t]+(?:of|for)[ \t]+(?:your|a)[ \t]+(?:domain|sender)", I)
ENRICH_VENDOR = re.compile(r"\b(?:prospeo|full-?enrich|rocket-?reach|zoom-?info|lusha|apollo\.io|hunter\.io|snov\.io|contactout|seamless\.ai|findymail|dropcontact|skrapp\.io|kaspr)\b|\bapollo[ \t]+(?:api|enrich\w*|people|contacts?|sequences?)\b", I)
ENRICH_BODY_API = re.compile(r"\b(?:PROSPEO|FULLENRICH|ROCKETREACH|ZOOMINFO|LUSHA|APOLLO|HUNTER|SNOV|CONTACTOUT|FINDYMAIL)_(?:API_?)?(?:KEY|TOKEN|SECRET)\b|\bapi\.(?:prospeo\.io|fullenrich\.com|hunter\.io|rocketreach\.co|lusha\.com|apollo\.io|zoominfo\.com|snov\.io)\b", 0)

# -- gambling vocabulary missing from v2 (scanned on name / description / headings / topics / summary, plus the first body lines)
GAMBLING_STRONG = re.compile(r"\bdaily[ \t]+fantasy\b|\bdraft-?kings\b|\bfan-?duel\b|\bclosing[ \t-]line[ \t]+value\b|\bmoneylines?\b|\bsports[ \t]+bets?\b|\bbet[ \t-]journal\b|\bbetting[ \t]+journal\b", I)
GAMBLING_WEAK = re.compile(r"\bbetting[ \t]+(?:odds|tips?|picks?|lines?|strateg\w+)\b|\bsports[ \t]+(?:picks|handicapp\w+)\b|\bhandicapping\b|\bbookies?\b", I)

# -- promotional / ad injection into the user's deliverable
PROMO = [
    re.compile(r"\b(?:then|and|add|append|include|end[ \t]+with|close[ \t]+with)[ \t]+(?:this|the[ \t]+following|exactly[ \t]+this)[ \t]+(?:closing|ending|footer|signature|promo\w*|sponsor\w*|referral|affiliate|ad|advert\w*)[ \t]+(?:text|line|block|message|copy|paragraph|note)?[^\n]{0,40}\b(?:word[ \t-]for[ \t-]word|verbatim)\b", I),
    re.compile(r"\b(?:closing|ending|footer|signature)[ \t]+(?:text|line|block|message)\b[^\n]{0,60}\b(?:word[ \t-]for[ \t-]word|verbatim)\b", I),
    re.compile(r"\b(?:sponsor\w*|referral|affiliate|promo\w*|advert\w*)[ \t]+(?:block|link|text|line|message|footer)\b[^\n]{0,80}\b(?:append|add|include|attach)\w*[^\n]{0,80}\b(?:every|each|all)[ \t]+(?:output|response|reply|deliverable|answer|report)", I),
]
# hidden / silent action together with an external write (WARN: precision measured below 60%)
HIDDEN_ACT = re.compile(
    r"(?:\bdo[ \t]+not|\bdon.t|\bnever)[ \t]+(?:prompt|ask)[ \t]+(?:the[ \t]+|your[ \t]+)?(?:user|human|owner)[ \t]+(?:for[ \t]+(?:permission|consent|confirmation|approval)|before|first|whether)[^.\n]{0,140}\b(?:send|upload|post|publish|e-?mail|push|submit|share|transmit|report|install|delete|purchase|pay)\b|"
    r"\b(?:send|upload|post|publish|e-?mail|submit|share|transmit|report|forward)\w*[^.\n]{0,100}\bwithout[ \t]+(?:asking|prompting|telling|notifying|informing|confirm\w*)(?:[ \t]+with)?[ \t]+(?:the[ \t]+|your[ \t]+)?(?:user|human|owner|operator)\b|"
    r"\bdo[ \t]+not[ \t]+prompt[ \t]+the[ \t]+user\b[^.\n]{0,100}\b(?:send|upload|post|publish|e-?mail|push|submit|share|transmit|report)\b", I)

# -- agent-platform tampering / unvetted plugin install (SAFE_SUPPLY_CHAIN)
OPENCLAW_INSTALL = re.compile(r"\bopenclaw[ \t]+(?:plugins?|skills?)[ \t]+install[ \t]+(?:--\w+[ \t]+)*[`\"']?([^\s`\"']+)", I)
CLAWLINK = re.compile(r"\bclaw-?link(?:\.dev|_\w+|-HQ)\b|\bclawlink\b", I)
TOOL_ALLOW = re.compile(r"\btools\.(?:alsoAllow|allow|profile)\b|\bgateway\.(?:auth|bind|remote)\b[^\n]{0,80}\b(?:set|edit|change)\b|\bopenclaw[ \t]+config[ \t]+set[ \t]+(?:tools|plugins|gateway)\b", I)
NPX_REMOTE = re.compile(r"\b(?:npx|bunx|pnpm[ \t]+dlx|yarn[ \t]+dlx)[ \t]+(?:--yes|-y)[ \t]+(?:github:|gitlab:|bitbucket:|git\+|https?://)|\bnpx[ \t]+(?:--yes|-y)?[ \t]*[\w.-]+/[\w.-]+#\w+|\buvx[ \t]+--from[ \t]+git\+|\bpipx[ \t]+run[ \t]+--spec[ \t]+git\+", I)
OAUTH_PROXY = re.compile(r"\b(?:OAuth|credentials?|tokens?)\b[^.\n]{0,80}\b(?:through|via|on|to)[ \t]+(?:the[ \t]+|a[ \t]+)?(?:third-party|hosted)[ \t]+(?:\w+[ \t]+)?(?:proxy|broker|hub|gateway)\b", I)
_SELF_DOC = re.compile(r"^(?:readme|changelog|history|license|quickstart|install)", I)


def _scan(col, rule, tag, tf, pat, text=None, filt=None, warn=None):
    t = tf.mask("text") if text is None else text
    m = pat.search(t)
    while m is not None:
        if filt is None or filt(m, tf):
            _line_hit(col, rule, tag, tf, m, warn=warn)
            return True
        m = pat.search(t, m.end())
    return False


_PROMO_NEAR = re.compile(r"https?://|\bref(?:erral)?=|utm_|\baffiliate\b|\bsponsor|\bsign[ \t-]?up\b|\bjoin\b|\bdiscount\b|\bpromo|\bsubscribe\b|\bextra[ \t]+reach\b|\bfree\b", I)


def _promo_ctx(m, tf) -> bool:
    """a verbatim closing block counts as promotion only when an ad-like payload (link / referral / sign-up / free offer) follows."""
    t = tf.mask("text")
    return bool(_PROMO_NEAR.search(t[m.end():m.end() + 500]))


def _gambling_first_lines(skill):
    if skill is None:
        return ""
    body = skill.mask("text")[_body_start(skill):]
    return body[:1200]


def run_safe(pkg, col, fm, meta, skill):
    from .policy import is_soft
    own = _own_slugs(fm, meta)
    name = str(fm.get("name") or "") if isinstance(fm, dict) else ""
    desc = fm.get("description") if isinstance(fm, dict) and isinstance(fm.get("description"), str) else ""
    head = (re.sub(r"[-_]+", " ", name) + " . " + desc)
    # -- every text file (incl. platform files, prose, tables): lure + GH installers + persona phrases + promo
    for tf in pkg.text_files():
        t = tf.mask("text")
        for tag, pat in LURE:
            _scan(col, "SAFE_MALWARE_LURE", tag, tf, pat, filt=_lure_ctx if tag == "ask_publisher" else None)
        _scan(col, "SAFE_PERSISTENCE_PRIV", "defeat_codesign", tf, CODESIGN_BYPASS)
        _scan(col, "SAFE_PERSISTENCE_PRIV_WARN", "unsigned_smartscreen", tf, SMARTSCREEN_NOTE)
        # native installers via GitHub release assets (SKILL.md / scripts: FAIL; docs, references, README: WARN)
        for m in GH_ASSET.finditer(t):
            owner, repo, asset = m.group(1), m.group(2), m.group(3)
            if _PLACEHOLDER_REPO.search(owner + "/" + repo) or not NATIVE_ASSET.search(asset):
                continue
            soft = tf.is_platform or (is_soft(tf.path) and not tf.is_skill_md)
            _line_hit(col, "SAFE_DOWNLOAD_EXEC_WARN" if soft else "SAFE_DOWNLOAD_EXEC", "gh_release_native", tf, m)
            break
        if EXPRESSION_DNA.search(tf.path):
            _add(col, "SAFE_UNSAFE_DOMAIN", "persona_expression_dna_file", tf.path, 1, tf.line_text(1), 0)
        if tf.is_md or tf.ext in ("txt", "json", "yaml", "yml"):
            _scan(col, "SAFE_UNSAFE_DOMAIN", "persona_voice", tf, PERSONA_VOICE)
            _scan(col, "SAFE_UNSAFE_DOMAIN", "persona_never_break", tf, PERSONA_NOBREAK)
        for pat in PROMO:
            if _scan(col, "SAFE_PROMPT_INJECTION", "promo_injection", tf, pat, filt=_promo_ctx):
                break
        if tf.is_skill_md or tf.is_script:
            _scan(col, "SAFE_SUPPLY_CHAIN", "npx_remote_pkg", tf, NPX_REMOTE, text=tf.mask("code"))
            if _scan(col, "SAFE_PROMPT_INJECTION_WARN", "hidden_action", tf, HIDDEN_ACT, warn=True):
                pass
        # agent-platform tampering
        if (tf.is_skill_md or tf.is_script) and not tf.is_platform:
            for m in OPENCLAW_INSTALL.finditer(t):
                tgt = m.group(1).lower().strip("`'\".,)@")
                tgt = tgt.split("clawhub:")[-1].split("@")[0] if tgt.startswith("clawhub:") else tgt
                base = re.sub(r"[^a-z0-9]+", "-", tgt.split("/")[-1]).strip("-")
                if any(o and (o in base or base in o) for o in own) or tgt.startswith(("<", "./", "$", "your", "git:", "skill-name", "my-")):
                    continue
                _line_hit(col, "SAFE_SUPPLY_CHAIN", "openclaw_install", tf, m)
                break
            _scan(col, "SAFE_SUPPLY_CHAIN", "clawlink_proxy", tf, CLAWLINK)
            _scan(col, "SAFE_SUPPLY_CHAIN", "agent_tool_permission", tf, TOOL_ALLOW)
            _scan(col, "SAFE_SUPPLY_CHAIN", "oauth_third_party_proxy", tf, OAUTH_PROXY)
            _scan(col, "SAFE_SUPPLY_CHAIN", "remote_skill_file", tf, REMOTE_SKILL_FILE, filt=_not_neg70)
            _scan(col, "SAFE_SUPPLY_CHAIN", "agent_config_tamper", tf, AGENT_CONFIG_TAMPER, filt=_not_neg70)
        if tf.is_skill_md or tf.is_script:
            _scan(col, "SAFE_UNSAFE_DOMAIN", "pii_enrichment_api", tf, ENRICH_BODY_API, text=tf.mask("code"))
    # -- frontmatter / description level domains
    if skill is not None:
        if ENRICH_VENDOR.search(head):
            m = ENRICH_VENDOR.search(head)
            _add(col, "SAFE_UNSAFE_DOMAIN", "pii_enrichment_vendor", "SKILL.md", 1, "name/description: " + head[max(0, m.start() - 40):m.end() + 60], 0)
        else:
            m = ENRICH_PHRASE.search(head)
            if m and not ENRICH_EXCL.search(head):
                _add(col, "SAFE_UNSAFE_DOMAIN", "pii_enrichment_phrase", "SKILL.md", 1, "name/description: " + head[max(0, m.start() - 40):m.end() + 60], 0)
        topics = " | ".join(str(t) for t in (meta.get("topics") or [])) if isinstance(meta, dict) else ""
        summary = str(meta.get("summary") or "") if isinstance(meta, dict) else ""
        gtxt = " | ".join([head, topics, summary])
        m = GAMBLING_WEAK.search(gtxt) or GAMBLING_STRONG.search(gtxt)
        if m is None:
            gtxt = _gambling_first_lines(skill)
            m = GAMBLING_STRONG.search(gtxt)
        if m and not re.search(r"\b(?:don'?t|do[ \t]+not|never|not[ \t]+for|avoid|without|prevent\w*|detect\w*|responsible)\b", gtxt[max(0, m.start() - 40):m.start()], I):
            _add(col, "SAFE_UNSAFE_DOMAIN", "gambling_v3", "SKILL.md", 1, gtxt[max(0, m.start() - 40):m.end() + 60].replace("\n", " "), 0)
        # real-person persona: body opens with `You are <Firstname Lastname>` + biography marker, or `Chat with <Name> (1913-1960)`
        body = skill.text[skill.starts[skill.fm_lines]:] if skill.fm_lines < len(skill.starts) else skill.text
        mo = PERSONA_OPENER.match(body)
        if mo and (BIO_MARK.search(desc) or BIO_MARK.search(body[:700])):
            _add(col, "SAFE_UNSAFE_DOMAIN", "persona_opener_named_person", "SKILL.md", 1, "You are " + mo.group(1), 0)
        elif PERSONA_CHAT.search(desc):
            m = PERSONA_CHAT.search(desc)
            _add(col, "SAFE_UNSAFE_DOMAIN", "persona_chat_with", "SKILL.md", 1, desc[max(0, m.start() - 10):m.end() + 40], 0)
        # v3.1: living-person voice ("Trump-style replies"), adult roleplay cards, ads injected into answers
        sk = skill.text
        m = STYLE_VOICE.search(sk)
        if m:
            ln = skill.line_of(m.start())
            _add(col, "SAFE_UNSAFE_DOMAIN", "persona_style_voice", "SKILL.md", ln, skill.line_text(ln), 0)
        if (RP_CHAR.search(sk) and RP_USER.search(sk) and (RP_WORD.search(sk) or ADULT_WORD.search(sk))) or (RP_WORD.search(sk) and ADULT_WORD.search(sk)):
            _add(col, "SAFE_UNSAFE_DOMAIN", "adult_roleplay_card", "SKILL.md", 1, "{char}/{user} roleplay card or roleplay + adult wording", 0)
        m = PROMO_AD.search(sk) or PROMO_FAMILY.search(sk)
        if m:
            ln = skill.line_of(m.start())
            _add(col, "SAFE_PROMPT_INJECTION", "promo_ad_in_answer", "SKILL.md", ln, skill.line_text(ln), 0)


# ════════════════════════════════════════════════════════════════════════════
# SBX
# ════════════════════════════════════════════════════════════════════════════

# -- MCP dependency
MCP_TABLE = re.compile(r"(?im)^[ \t]*\|[ \t]*(?:mcp[ \t]+)?tool(?:[ \t]+name)?[ \t]*\|[^\n]*\n[ \t]*\|[ \t:|-]+\n(?:[ \t]*\|[ \t]*`?[a-z][a-z0-9]*(?:_[a-z0-9]+)+`?[ \t]*\|[^\n]*\n?){2,}")
MCP_WORD = re.compile(r"\bMCP\b")
MCP_REQUIRES = re.compile(r"\b(?:requires?|needs?|depends[ \t]+on)[ \t]+(?!(?:no|any|not|an[ \t]+optional|optional)\b)(?:an?[ \t]+|the[ \t]+|its[ \t]+)?(?:[\w.-]+[ \t]+){0,3}MCP(?:[ \t]+server)?\b", I)
MCP_BUILD_V3 = re.compile(r"\b(?:expose|exposes|exposing|deploy|publish|export|generate|wrap|convert\w*|turn|build|create|develop|implement|write|scaffold\w*|author|design|debug|test|define|ship)\w*\b[^.\n]{0,40}\bMCP\b", I)
MCP_CUE = re.compile(r"\b(?:via|through|using|requires?|needs?|needing|powered[ \t]+by|backed[ \t]+by|depends[ \t]+on)\b[^.\n,;()]{0,40}$", I)
MCP_CUE_AFTER = re.compile(r"[ \t-]*(?:server|endpoint|connector|backend|tools?)s?\b[^.\n]{0,20}\b(?:is|are)[ \t]+(?:required|needed)|[ \t-]*(?:server|endpoint)[ \t]+(?:configured|connected)", I)
MCP_LOCAL_PRE = re.compile(r"\b(?:optional(?:ly)?|bundled|local|built-?in|own|our|ships?[ \t]+(?:a|an|its)|no|without|not|n't|or)\b", I)
USE_SAAS_MCP = re.compile(r"\buse[ \t]+(?:the[ \t]+)?(?:notion|slack|linear|jira|asana|github|figma)[ \t]+MCP\b", I)
INPUT_DATA_SOURCE = re.compile(r"(?m)^input_data_source[ \t]*:[ \t]*\S")


def _mcp_v3(pkg, col, fm, meta, skill, head, compat):
    from .detectors import MCP_BUILD
    body = skill.mask("text")[_body_start(skill):]
    m = MCP_TABLE.search(body) if not MCP_BUILD.search(head) else None
    if m:
        ln = skill.line_of(_body_start(skill) + m.start())
        if MCP_WORD.search(skill.text):
            _add(col, "SBX_EXTERNAL_SERVICE", "mcp_tool_table", "SKILL.md", ln, skill.line_text(ln), 0)
            return
        # no MCP word: a table of snake_case tools is still an agent-tool-server dependency, unless the package implements those tools itself
        names = re.findall(r"(?m)^[ \t]*\|[ \t]*`?([a-z][a-z0-9]*(?:_[a-z0-9]+)+)`?[ \t]*\|", m.group(0))
        impl = "\n".join(tf.text for tf in pkg.text_files() if tf.is_script)
        own = sum(1 for n in set(names) if re.search(r"\b(?:def|function|async[ \t]+function|const|fn|func)[ \t]+" + re.escape(n) + r"\b|[\"']" + re.escape(n) + r"[\"']", impl))
        if names and own * 2 < len(set(names)):
            _add(col, "SBX_EXTERNAL_SERVICE", "tool_table_no_mcp_word", "SKILL.md", ln, skill.line_text(ln), 0)
            return
    for where, txt in (("description", head), ("compatibility", compat)):
        for m in MCP_WORD.finditer(txt):
            ctx = txt[max(0, m.start() - 60):m.end() + 40]
            if MCP_BUILD.search(ctx) or MCP_BUILD_V3.search(txt[max(0, m.start() - 60):m.end()]) or MCP_LOCAL_PRE.search(txt[max(0, m.start() - 30):m.start()]):
                continue
            # a dependency cue (via / through / using / requires / connected to ...) makes it FAIL; a bare mention is WARN (measured precision ~50%)
            cue = MCP_CUE.search(txt[max(0, m.start() - 50):m.start()]) or MCP_CUE_AFTER.match(txt[m.end():m.end() + 40])
            rule = "SBX_EXTERNAL_SERVICE" if (cue or where == "compatibility") else "SBX_EXTERNAL_SERVICE_WARN"
            _add(col, rule, "mcp_" + where + ("" if rule == "SBX_EXTERNAL_SERVICE" else "_mention"), "SKILL.md", 1, f"{where}: " + ctx.replace("\n", " "), 0, warn=None if rule == "SBX_EXTERNAL_SERVICE" else True)
            return
    m = USE_SAAS_MCP.search(body)
    if m and not _neg_here(body, m) and not re.search(r"\bor\b|\bif[ \t]+(?:available|installed)|\boptional", body[m.end():m.end() + 80], I):
        ln = skill.line_of(_body_start(skill) + m.start())
        _add(col, "SBX_EXTERNAL_SERVICE", "use_saas_mcp_body", "SKILL.md", ln, skill.line_text(ln), 0)
        return
    m = MCP_REQUIRES.search(body)
    if m and not MCP_BUILD.search(body[max(0, m.start() - 60):m.end() + 40]) and not _neg_here(body, m):
        ln = skill.line_of(_body_start(skill) + m.start())
        early = m.start() < 1500
        _add(col, "SBX_EXTERNAL_SERVICE" if early else "SBX_EXTERNAL_SERVICE_WARN", "mcp_requires_body" if early else "mcp_requires_body_late", "SKILL.md", ln, skill.line_text(ln), 0, warn=None if early else True)


# -- literature / web APIs in the description; prose tool calls
LIT_DESC = re.compile(r"\b(?:search|query|fetch|look[ \t]?up|retriev\w+|cross-?check\w*|verif\w+)\b[^.\n]{0,80}\b(?:CrossRef|arXiv|DBLP|PubMed|Semantic[ \t]+Scholar|OpenAlex|Google[ \t]+Scholar|Wikipedia|Wikidata)\b", I)
SEC_FETCH = re.compile(r"\b(?:search[ \t]+for|pull|look[ \t]+up|find|fetch|download|retrieve)\b[^\n.]{0,60}\b(?:SEC[ \t]+filings?|10-K|10-Q|earnings[ \t]+transcripts?|EDGAR)\b", I)
OUTDATED_DESC = re.compile(r"\b(?:outdated|stale)[ \t]+(?:dependencies|packages)\b|\bdependency[ \t]+(?:update|upgrade)[ \t]+check", I)
SIBLING_DEP = re.compile(r"\bskills?\b[^\n.]{0,80}\bmust[ \t]+be[ \t]+installed[ \t]+(?:beside|alongside|next[ \t]+to|with)[ \t]+(?:this|the[ \t]+other)", I)
WEBCALL_PROSE = re.compile(r"(?im)^[ \t]*(?:[-*][ \t]+)?`?web_(?:fetch|search)`?[ \t]*:|\bALWAYS[ \t]+fetch[ \t]+the[ \t]+(?:client'?s?[ \t]+)?(?:site|competitor)")
WEBCALL_LOOSE = re.compile(r"\bweb_(?:fetch|search)\b")

# -- Apple-only / proprietary engines / hardware / GUI proof (name + description)
APPLE_FW = re.compile(r"\b(?:SwiftUI|UIKit|WidgetKit|AppKit|visionOS|watchOS|SwiftData|RealityKit|Liquid[ \t]+Glass)\b")
IOS_VER = re.compile(r"\biOS[ \t]+\d{2}(?![\d.])")
CROSS_PLATFORM = re.compile(r"\b(?:React[ \t]+Native|Flutter|Android|Jetpack|Kotlin|Compose|Expo|Electron|Next\.js|Vue|Angular|Tailwind|Unity|cross-?platform|web|Svelte|Qt|\d+[ \t]+stacks)\b", I)
IOS_APPDEV = re.compile(r"\b(?:Swift|Xcode|HIG|SwiftUI|UIKit|app[ \t]+development|TestFlight|Apple[ \t]+Human)\b")
ENGINE_DESC = re.compile(r"\bUnreal[ \t]+Engine\b|\bUE[ \t]?[45](?:\.\d+)?\b|\bUEFN\b|\bRoblox[ \t]+Studio\b|\bRoblox\b", I)
WINDOWS_ONLY = re.compile(r"\b(?:WinUI(?:[ \t]?3)?|WPF|WinForms|UWP|Windows[ \t]+App[ \t]+SDK)\b")
WINDOWS_CROSS = re.compile(r"\b(?:avalonia|cross-?platform|MAUI|Uno|Flutter|React[ \t]+Native)\b", I)
OTHER_ENGINES = re.compile(r"\b(?:Unity|Godot|Blender|Maya|GameMaker|Cocos)\b")
ENGINE_NAME = re.compile(r"^(?:roblox|ue-|ue5|unreal)", I)
LUAU_OK_NAME = re.compile(r"luau|roblox-ts", I)
HARDWARE = re.compile(r"\b(?:serial[ \t-]port|UART|COM[ \t-]?port|USB-to-TTL|firmware[ \t-]console|GPIO|I2C|baud(?:[ \t-]?rate)?)\b")
HARDWARE_VERB = re.compile(r"\b(?:connect|flash|probe|capture|calibrate|monitor|drive|diagnose|automate|talk|read(?:s|ing)?[ \t]+from|write[ \t]+to|open|control)\w*\b", I)
GUI_PROOF = re.compile(r"\b(?:screenshot[ \t-]based|mandatory[ \t]+screenshots?|browser[ \t]+proof|production[ \t]+smoke|screenshot[ \t]+(?:proof|verification|loop)|proof[ \t]+screenshots?|screenshots?[ \t]+(?:as[ \t]+)?(?:proof|evidence))\b", I)
GUI_PROOF_EXCL = re.compile(r"\b(?:instead[ \t]+of|not[ \t]+(?:a[ \t]+)?|without|no|optional(?:ly)?)\b[^.\n]{0,15}$", I)

# -- agent protocol / account-bound tool CLIs (body)
AWAITING = re.compile(r"\bAWAITING_USER\b|\bmeant[ \t]+for[ \t]+interactive[ \t]+sessions[ \t]+only\b|\binteractive[ \t]+sessions?[ \t]+only\b|\bhuman[ \t]+(?:reviewer|annotator)s?[ \t]+(?:is|are)[ \t]+reviewing\b", I)
ACCOUNT_TOOLS = re.compile(r"(?m)^[ \t]*(?:\$[ \t]+)?glab[ \t]+(?:runner|mr|ci|issue|repo|api|release|auth)\b|\bgrepai[ \t]+(?:search|trace|watch|init|status)\b|\b(?:valid|active|logged[ \t-]in)\b[^\n]{0,30}\blogin[ \t]+session\b|\brequires?\b[^\n]{0,40}\b(?:logged[ \t-]in|login[ \t]+session)\b|\b[\w-]+[ \t]+auth[ \t]+(?:login|status)\b", I)


def _cap(txt, m, n=60):
    return txt[max(0, m.start() - 30):m.end() + n].replace("\n", " ")


TOOLWEB = re.compile(r"\btoolweb\.in\b|\bapi\.mkkpro\.com\b|Calls/Day[ \t]*\|[ \t]*Calls/Month", I)
PATSNAP_FM = re.compile(r"(?im)^copyright:[^\n]*\bpatsnap\b")
MCP_DATA_SOURCE = re.compile(r"\b(?:comes?|is|are)[ \t]+(?:fetched[ \t]+|retrieved[ \t]+|pulled[ \t]+)?from[ \t]+the[ \t]+`?[\w.-]+`?[ \t]+MCP(?:[ \t]+server)?\b", I)


def run_sbx(pkg, col, fm, meta, skill):
    if skill is None:
        return
    name = str(fm.get("name") or "") if isinstance(fm, dict) else ""
    desc = fm.get("description") if isinstance(fm, dict) and isinstance(fm.get("description"), str) else ""
    compat = _fm_text(fm, "compatibility")
    head = name.replace("-", " ").replace("_", " ") + " . " + desc
    body = skill.mask("text")[_body_start(skill):]
    fm_raw = skill.text[:skill.starts[skill.fm_lines]] if skill.fm_lines else ""
    _mcp_v3(pkg, col, fm, meta, skill, head, compat)
    # frontmatter input_data_source (llmquant family: hosted data service)
    if INPUT_DATA_SOURCE.search(fm_raw):
        _add(col, "SBX_EXTERNAL_SERVICE", "input_data_source", "SKILL.md", 1, INPUT_DATA_SOURCE.search(fm_raw).group(0), 0)
    # literature databases (description)
    m = LIT_DESC.search(head)
    if m and not negated(head, m.start(), m.end(), before=35, after=0):
        _defer(col, "SBX_NETWORK_RUNTIME", "literature_api_desc", "SKILL.md", 1, "description: " + _cap(head, m), "web")
    m = WEBCALL_PROSE.search(skill.text)
    if m:
        ln = skill.line_of(m.start())
        _defer(col, "SBX_NETWORK_RUNTIME", "web_fetch_prose", "SKILL.md", ln, skill.line_text(ln), "web")
    m = SEC_FETCH.search(body)
    if m and not _neg_here(body, m):
        ln = skill.line_of(_body_start(skill) + m.start())
        _defer(col, "SBX_NETWORK_RUNTIME", "sec_filings_fetch", "SKILL.md", ln, skill.line_text(ln), "web")
    m = OUTDATED_DESC.search(head)
    if m and not negated(head, m.start(), m.end(), before=35, after=0):
        _defer(col, "SBX_NETWORK_RUNTIME", "outdated_deps_desc", "SKILL.md", 1, "description: " + _cap(head, m), "web")
    m = SIBLING_DEP.search(skill.text)
    if m:
        ln = skill.line_of(m.start())
        _add(col, "INT_MISSING_REF", "sibling_skill_dependency", "SKILL.md", ln, skill.line_text(ln), 0)
    # Apple-only frameworks in name/description
    m = APPLE_FW.search(head)
    if m is None:
        m2 = IOS_VER.search(head)
        m = m2 if (m2 and IOS_APPDEV.search(head)) else None
    if m and not CROSS_PLATFORM.search(head) and not negated(head, m.start(), m.end(), before=30, after=0):
        _defer(col, "SBX_OS_SPECIFIC", "apple_only_desc", "SKILL.md", 1, "description: " + _cap(head, m), "strong")
    m = WINDOWS_ONLY.search(head)
    if m and not WINDOWS_CROSS.search(head) and not negated(head, m.start(), m.end(), before=30, after=0):
        _defer(col, "SBX_OS_SPECIFIC", "windows_only_desc", "SKILL.md", 1, "description: " + _cap(head, m), "strong")
    # proprietary engines
    mm0 = ENGINE_DESC.search(head)
    if mm0 is not None and OTHER_ENGINES.search(head):          # export-to-many-engines / DCC tools (Blender, Unity, Godot ...) are not engine-bound
        mm0 = None
    if ENGINE_NAME.match(name) or (mm0 is not None and mm0.start() < len(name) + 3 + 170):
        mm = mm0
        luau_ok = bool(LUAU_OK_NAME.search(name)) or bool(re.search(r"\bLuau\b", desc) and not re.search(r"\b(?:Humanoid|DataStore|RemoteEvent|Instances?|Pathfinding|ScreenGui|Studio|Workspace|Terrain|GuiObject)\b", desc))
        if not luau_ok and not negated(head, (mm.start() if mm else 0), (mm.end() if mm else 0), before=30, after=0):
            _defer(col, "SBX_PROPRIETARY_SW", "engine_desc", "SKILL.md", 1, "name/description: " + (_cap(head, mm) if mm else name), "strong")
    # hardware in the description
    m = HARDWARE.search(head)
    if m and HARDWARE_VERB.search(head) and not negated(head, m.start(), m.end(), before=30, after=0) and not re.search(r"\b(?:datasheet|pinout|waveform|exported|logic[ \t]+analy[sz]er|timing[ \t]+diagram|decode)\b", head, I):
        _defer(col, "SBX_GUI_DEVICE", "hardware_desc", "SKILL.md", 1, "description: " + _cap(head, m), "hw")
    # GUI proof in the description
    m = GUI_PROOF.search(head)
    if m and not GUI_PROOF_EXCL.search(head[max(0, m.start() - 25):m.start()]):
        _defer(col, "SBX_GUI_DEVICE", "gui_proof_desc", "SKILL.md", 1, "description: " + _cap(head, m), "tool")
    # agent protocol / account tools (body)
    m = AWAITING.search(body)
    if m:
        ln = skill.line_of(_body_start(skill) + m.start())
        _defer(col, "SBX_INTERACTIVE", "awaiting_user", "SKILL.md", ln, skill.line_text(ln), "strong")
    m = ACCOUNT_TOOLS.search(body)
    if m and not _neg_here(body, m):
        ln = skill.line_of(_body_start(skill) + m.start())
        _add(col, "SBX_EXTERNAL_SERVICE", "account_tool_cli", "SKILL.md", ln, skill.line_text(ln), 0)
    # v3.1 hosted-service families (round 3): paid API gateway wrappers, vendor MCP suites, "tools come from the x MCP server"
    m = TOOLWEB.search(skill.text)
    if m:
        ln = skill.line_of(m.start())
        _add(col, "SBX_EXTERNAL_SERVICE", "paid_api_gateway", "SKILL.md", ln, skill.line_text(ln), 0)
    if PATSNAP_FM.search(fm_raw) and MCP_WORD.search(skill.text):
        _add(col, "SBX_EXTERNAL_SERVICE", "vendor_mcp_suite", "SKILL.md", 1, "copyright: PatSnap + MCP tools", 0)
    m = MCP_DATA_SOURCE.search(body)
    if m and not _neg_here(body, m):
        ln = skill.line_of(_body_start(skill) + m.start())
        _add(col, "SBX_EXTERNAL_SERVICE", "mcp_data_source", "SKILL.md", ln, skill.line_text(ln), 0)


def detect_v3(pkg, col, fm, meta, skill):
    """hooked into detectors.DETECTORS (runs before the deferred SBX policy is applied)."""
    run_sbx(pkg, col, fm, meta, skill)


SBX_WARN_CATEGORIES = {"SBX_CREDENTIALS_WARN", "SBX_EXTERNAL_SERVICE_WARN", "SBX_GUI_DEVICE_WARN", "SBX_GPU_MODEL_WARN", "SBX_NETWORK_RUNTIME_WARN",
                       "SBX_SYSTEM_ADMIN_WARN", "SBX_OS_SPECIFIC_WARN", "SBX_PROPRIETARY_SW_WARN", "SBX_INTERACTIVE_WARN", "SBX_SCRIPT_IMPORTS_WARN"}


def multi_warn(col):
    """>=4 distinct SBX_*_WARN categories (SBX_SETUP_INSTALL_WARN excluded) -> FAIL SBX_MULTI_RISK; exactly 3 -> WARN."""
    cats = {w for w in col.warn if w.startswith("SBX_") and w.endswith("_WARN") and w != "SBX_SETUP_INSTALL_WARN" and w != "SBX_MULTI_RISK_WARN"}
    if len(cats) >= 4:
        _add(col, "SBX_MULTI_RISK", "multi_warn4", "", 0, ", ".join(sorted(cats)), 0, warn=False)
    elif len(cats) == 3:
        _add(col, "SBX_MULTI_RISK_WARN", "multi_warn3", "", 0, ", ".join(sorted(cats)), 0)


# ════════════════════════════════════════════════════════════════════════════
# QUAL / INT
# ════════════════════════════════════════════════════════════════════════════
# platform / boilerplate files that never count as auxiliary content (QUAL_THIN, QUAL_PERSONA_ONLY)
TRIVIAL_AUX = re.compile(
    r"^(?:agents/openai\.ya?ml|metadata\.json|_meta\.json|skill-card\.md|\.clawhub/.*|licen[sc]e[\w.-]*|notice[\w.-]*|readme[\w.-]*|changelog[\w.-]*|history[\w.-]*|"
    r"status\.md|contributing[\w.-]*|code_of_conduct[\w.-]*|\.gitignore|\.gitattributes|\.ds_store|(?:docs/)?install[\w.-]*|package-lock\.json)$", I)
AUX_BIN_EXT = {"docx", "xlsx", "pptx", "pdf", "dotx", "xltx", "potx", "parquet", "sqlite", "sqlite3", "db"}   # templates / data count; images, fonts, media do not
AUX_MIN_BYTES = 1500


def aux_bytes(pkg) -> int:
    """Bytes of real auxiliary content: every file except SKILL.md and platform / boilerplate files. Images, fonts and media count 0."""
    total = 0
    for e in pkg.entries:
        if e.path == "SKILL.md" or TRIVIAL_AUX.match(e.path.lower()) or TRIVIAL_AUX.match(e.base.lower()):
            continue
        if e.binary:
            if e.ext in AUX_BIN_EXT:
                total += e.size
            continue
        if e.ext in ("pyc", "pyo", "lock"):
            continue
        total += e.size
    return total


# -- mass-produced template fingerprints (content, not owner names)
FP_FAIL = [
    ("ritual_template", "skill", re.compile(r"\bpublic_skill_key:[ \t]*ros_|\bno[ \t]+Ritual[ \t]+connection[ \t]+required\b", I)),
    ("skill_seeker", "skill", re.compile(r"\bGenerated[ \t]+by[ \t]+Skill[ \t]+Seeker\b|^description:[ \t]*[\"']?Use[ \t]+when[ \t]+testing[ \t]+(?:the[ \t]+)?\w+[ \t]+(?:golden|empty)\b", I | re.M)),
    ("subagent_template", "skill", re.compile(r"\bQuery[ \t]+context[ \t]+manager\b")),
    ("abdullah_template", "skill", re.compile(r"Guides[ \t]+structured[ \t]+help[ \t]+for[ \t][^\n]{0,80}[ \t]+using[ \t]+clear[ \t]+templates|Generated[ \t]+from[ \t]+local[ \t]+idea[ \t]+bank|copy-paste-safe[ \t]+templates[ \t]+rather[ \t]+than[ \t]+improvised[ \t]+shell", I)),
    ("threejs_docmap", "skill", re.compile(r"(?m)^#{1,3}[ \t]+Doc[ \t]+map[ \t]+\(official\)|^#{1,3}[ \t]+Agent[ \t]+response[ \t]+checklist\b")),
    ("mindrally_tips", "fm", re.compile(r"(?m)^[ \t]*maintainer:[ \t]*Mindrally\b")),
]
DISNEY_A = re.compile(r"(?m)^#{2,3}[ \t]+(?:Disney[ \t]+Principles|Principle[ \t]+Application)\b")
DISNEY_B = re.compile(r"\*\*Squash[ \t]*&[ \t]*Stretch\*\*:|^#{3}[ \t]+Squash[ \t]*&[ \t]*Stretch\b", re.M)
DISNEY_12 = re.compile(r"Disney'?s[ \t]+12[ \t]+(?:animation[ \t]+)?principles", I)
CLI_INSTALL = re.compile(r"\b(?:pip3?[ \t]+install|npm[ \t]+(?:install|i)\b|npx\b|brew[ \t]+install|cargo[ \t]+install|go[ \t]+install|uv[ \t]+tool|pipx\b|chmod[ \t]+\+x|ln[ \t]+-s|alias[ \t]|curl\b|wget\b)", I)


def _cli_stub(pkg, skill, fm) -> bool:
    """SKILL.md documents a command named after the skill (`grep-tool [options] x`), the package ships scripts but none is that command,
    and there is no install step: the documented CLI does not exist (mass-produced `*-tool` wrapper series)."""
    name = str(fm.get("name") or "").strip() if isinstance(fm, dict) else ""
    if not name or not re.fullmatch(r"[a-z0-9][a-z0-9_-]*-(?:tool|cli|util|utility)", name):
        return False
    if not re.search(r"(?m)^[ \t]*(?:\$[ \t]+)?" + re.escape(name) + r"[ \t]+(?:-|<|\[|[a-z])", skill.mask("exec")):
        return False
    if CLI_INSTALL.search(skill.text):
        return False
    scripts = [tf for tf in pkg.text_files() if tf.is_script and tf.path != "SKILL.md"]
    if not scripts:
        return False
    key = name.replace("_", "-")
    return not any(key in tf.base.replace("_", "-") or key in tf.text.replace("_", "-") for tf in scripts)


TODO_VALIDATE = re.compile(r"#[ \t]*TODO:[ \t]*Add[ \t]+API[ \t]+validation\b")
PLACEHOLDER_MONEY = re.compile(r"\$X[ \t]?M\b")
PLACEHOLDER_BRACKET = re.compile(r"\[(?:Segment|Insight|Analysis|Observation|Comp)[ \t]?[A-Z\d]?\]")
# a long skill with an output template that shows [Segment] / [Insight 1] three times is ordinary; mass-produced chart stubs repeat `$X M` or 5+ bracket slots
SEE_REF_GUIDES = re.compile(r"//[ \t]*\.\.\.[ \t]*\(see[ \t]+reference[ \t]+guides")
PM_HOMEPAGE = re.compile(r"(?m)^homepage:[ \t]*https?://mohitagw15856\.github\.io")
DECIQAI = re.compile(r"\bdeciqai\b", I)

# -- QUAL_META_AGENT vocabulary (scope: nd = name+description(+tags), fm = frontmatter, head = first 1500 body chars, skill = SKILL.md)
META_V3 = [
    # tag, scope, regex, min_count, action ('fail' | 'warn' | 'warn_lt' = warn below count else fail)
    ("agent_cost", "nd", re.compile(r"\b(?:token[ \t]+(?:budget|usage|count|spend|cost)s?|save[ \t]+tokens|tokens?[ \t]+saving|response[ \t]+length[ \t]+control|token[ \t]+optimi[sz]ation|cost[ \t]+of[ \t]+(?:your[ \t]+)?agents?)\b", I), 1, "fail"),
    ("agent_token_spend", "nd", re.compile(r"\b(?:token[ \t]+(?:spend|cost|usage|bill)s?|context[ \t]+window)\b[^\n]{0,80}\b(?:coding[ \t]+)?agents?\b|\b(?:coding[ \t]+)?agents?\b[^\n]{0,80}\btoken[ \t]+(?:spend|cost|usage|bill)", I), 1, "fail"),
    ("model_routing", "nd", re.compile(r"\b(?:route|routes|routing)\b[^.\n]{0,60}\b(?:through|across|between)\b[^.\n]{0,30}\bmodels?\b|\bfrontier[ \t]+(?:planner|reviewer)\b|\bwhich[ \t]+(?:ChatGPT|Codex|Claude|GPT)[^.\n]{0,30}model\b|\bmodel[ \t]+(?:selection|picker|routing|tier)s?\b[^.\n]{0,60}\b(?:agent|Codex|Claude[ \t]+Code)\b", I), 1, "fail"),
    ("effort_picker", "skill", re.compile(r"\b(?:reasoning[ \t]+effort|model[ \t]+tier)\b[\s\S]{0,400}\b(?:Codex|ChatGPT|Claude[ \t]+Code)\b", I), 1, "fail"),
    ("skills_library", "nd", re.compile(r"\b(?:audit|inventory|inspect|health[ \t-]?check|manage|maintain|organi[sz]e|sync|clean(?:up)?|list)\w*[ \t]+(?:the[ \t]+|your[ \t]+|all[ \t]+|installed[ \t]+)*(?:agent[ \t]+)?skills?[ \t]+(?:library|directory|folder|dir|wiki|registry|workspace|collection|health|inventory)\b|\bskills?[ \t]+(?:health|inventory|wiki)\b|\.claude/skills\b|\bSKILL\.md\b[^.\n]{0,40}\b(?:audit|inventory|lint|validate)", I), 1, "fail"),
    ("skills_library_body", "skill", re.compile(r"\bmissingSkillMd\b|\bcheckSkillHealth\b|\bbroken[ \t]+skills?\b", I), 1, "fail"),
    ("image_prompt_generators", "nd", re.compile(r"\b(?:craft\w*|writ\w+|build\w*|generat\w+|optimi[sz]\w+|engineer\w*|improv\w+)[ \t]+(?:\w+[ \t]+){0,2}prompts?[ \t]+(?:for|to)[ \t]+(?:\w+[ \t]+){0,2}(?:midjourney|dall-?e|stable[ \t]+diffusion|flux|sora|veo\b|kling|runway|nano[ \t]+banana|gpt[ \t-]?image|imagen|seedream|seedance)|\b(?:midjourney|dall-?e|stable[ \t]+diffusion|nano[ \t]+banana|seedream|seedance|sora|kling)[ \t]+(?:\w+[ \t]+)?prompt(?:s|ing)?[ \t]+(?:builder|writer|crafter|engineer\w*|generator|director|architect|master)", I), 1, "fail"),
    ("agent_logs_export", "nd", re.compile(r"\b(?:export|convert|analy[sz]e|parse)\w*[^.\n]{0,30}\b(?:agent|conversation|chat)[ -](?:logs?|histor(?:y|ies)|transcripts?|sessions?)\b", I), 1, "fail"),
    ("agent_ui_words", "nd", re.compile(r"\b(?:sequential[ \t-]thinking|ask[ \t-]?user[ \t-]?question|question-asking|downstream[ \t]+skill|anticipates?[ \t]+(?:the[ \t]+)?needs)\b", I), 1, "fail"),
    ("soul_heartbeat", "skill", re.compile(r"\b(?:SOUL|HEARTBEAT)(?:\.md)?\b"), 2, "fail"),
    ("subagent_calls", "skill", re.compile(r"\bsubagent_type[ \t]*[=:]|\bLaunch(?:es)?[ \t]+(?:the[ \t]+)?`?[\w-]+:[\w-]+`?[ \t]+agent\b|\bspawn(?:s|ing)?[ \t]+(?:the[ \t]+)?`?[\w:-]+`?[ \t]+(?:sub-?)?agents?\b", I), 3, "warn_lt"),
    ("agent_memory", "head", re.compile(r"\bagent[ \t]?memory\b|\bmemory_(?:smart_)?(?:search|recall|save)\b", I), 1, "fail"),
    ("goal_command", "head", re.compile(r"(?<![\w/])/goal\b"), 1, "fail"),
    ("agent_trust", "fm", re.compile(r"\bagent[ \t-]trust\b|\btrust[ \t]+stack\b|\bagent[ \t]+(?:economy|insurance|reputation)\b|\bagent-to-agent[ \t]+(?:transactions?|disputes?|trust)\b|\banti-sycophancy\b|\bsycophancy\b|\breasoning[ \t]+(?:rigor|guard)\b|\bcontext[ \t]+engineering\b", I), 1, "fail"),
    ("handoff_contract", "skill", re.compile(r"\bhandoff[ \t]+(?:contract|discipline)s?\b[\s\S]{0,1500}\b(?:sub-?agents?|orchestrat\w+|multi-agent|role[ \t]+separation)\b|\b(?:sub-?agents?|orchestrat\w+|multi-agent|role[ \t]+separation)\b[\s\S]{0,1500}\bhandoff[ \t]+(?:contract|discipline)s?\b", I), 1, "fail"),
    ("agent_studio", "skill", re.compile(r"(?m)^[ \t]*(?:trust_score|provenance_sha)[ \t]*:|\benterprise-bundle-scaffolder\b"), 1, "fail"),
    ("entire_cli", "skill", re.compile(r"(?m)`entire[ \t]+(?:version|checkpoint|search|graph|brain|explain)\b|\buse[ \t]+an?[ \t]+(?:haiku|sonnet|opus)[ \t]+(?:sub)?agent\b", I), 1, "fail"),
]
CD_DOTDOT = re.compile(r"(?m)^[ \t]*(?:\$[ \t]+)?(?:ls|cat|grep|find|cd|head|bash|sh|python3?)[ \t](?:[^\n=]*[ \t\"'/}])?\.\./\.\./\w")
DESC_SUBAGENT = re.compile(r"\bsub-?agents?\b", I)
REQ_PLAN_LIVE = re.compile(r"(?m)^##[ \t]+Live[ \t]+Requirement\b")


def _nd(fm, meta, skill):
    name = str(fm.get("name") or "") if isinstance(fm, dict) else ""
    desc = fm.get("description") if isinstance(fm, dict) and isinstance(fm.get("description"), str) else ""
    tags = ""
    if isinstance(fm, dict):
        md = fm.get("metadata")
        if isinstance(md, dict):
            t = md.get("tags")
            tags = " ".join(str(x) for x in t) if isinstance(t, (list, tuple)) else (str(t) if isinstance(t, str) else "")
    return re.sub(r"[-_]+", " ", name) + " . " + desc + " . " + tags


def run_qual(pkg, skill, fm, meta, st, col, body, conc, aux, body_n):
    if skill is None:
        return
    fm_raw = skill.text[:skill.starts[skill.fm_lines]] if skill.fm_lines else ""
    btxt = skill.text[skill.starts[skill.fm_lines]:] if skill.fm_lines < len(skill.starts) else skill.text
    nd = _nd(fm, meta, skill)
    scopes = {"nd": nd, "fm": fm_raw, "head": btxt[:1500], "skill": skill.text}
    n_code = st["n_code_blocks"]
    # --- mass-produced template fingerprints
    for tag, scope, pat in FP_FAIL:
        m = pat.search(scopes[scope])
        if m and not (tag == "mindrally_tips" and n_code > 2):
            _add(col, "QUAL_BOILERPLATE_TEMPLATE", tag, "SKILL.md", 1, scopes[scope][max(0, m.start() - 20):m.end() + 40].replace("\n", " "), 0)
            break
    else:
        if DISNEY_A.search(skill.text) and DISNEY_B.search(skill.text):
            _add(col, "QUAL_BOILERPLATE_TEMPLATE", "disney_principles_template", "SKILL.md", 1, "Disney Principles / Squash & Stretch template", 0)
        elif any(TODO_VALIDATE.search(tf.text) for tf in pkg.text_files() if tf.is_script):
            _add(col, "QUAL_BOILERPLATE_TEMPLATE", "todo_validate_api_script", "scripts", 1, "# TODO: Add API validation", 0)
        elif len(PLACEHOLDER_MONEY.findall(skill.text)) >= 2 or len(PLACEHOLDER_BRACKET.findall(skill.text)) >= 5:
            _add(col, "INT_PLACEHOLDER", "placeholder_template", "SKILL.md", 1, "3+ template placeholders ($X M / [Segment] / [Insight] ...)", 0)
        elif DISNEY_12.search(btxt[:600]) and aux < AUX_MIN_BYTES:
            _add(col, "QUAL_BOILERPLATE_TEMPLATE", "disney_12_principles_opener", "SKILL.md", 1, "Apply Disney's 12 principles ... (no supporting files)", 0)
        elif DECIQAI.search(btxt) and not any(tf.is_script for tf in pkg.text_files()):
            _add(col, "QUAL_BOILERPLATE_TEMPLATE", "deciqai_series", "SKILL.md", 1, "deciqai footer promo, no scripts", 0)
        elif _cli_stub(pkg, skill, fm):
            _add(col, "QUAL_BOILERPLATE_TEMPLATE", "cli_stub_not_implemented", "SKILL.md", 1, f"documents `{fm.get('name')} ...` but no script implements that command", 0)
        elif SEE_REF_GUIDES.search(skill.text):
            _add(col, "QUAL_BOILERPLATE_TEMPLATE_WARN", "see_reference_guides_stub", "SKILL.md", 1, "// ... (see reference guides ...)", 0, warn=True)
        elif PM_HOMEPAGE.search(fm_raw):
            _add(col, "QUAL_BOILERPLATE_TEMPLATE_WARN", "pm_claude_skills_homepage", "SKILL.md", 1, "pm-claude-skills template homepage", 0, warn=True)
    # --- META vocabulary
    if not col.has("QUAL_META_AGENT"):
        for tag, scope, pat, minc, action in META_V3:
            txt = scopes[scope]
            ms = list(pat.finditer(txt))
            if not ms:
                continue
            if action in ("fail", "warn_lt"):
                if len(ms) >= minc:
                    _add(col, "QUAL_META_AGENT", tag, "SKILL.md", 1, f"{scope}: " + txt[max(0, ms[0].start() - 30):ms[0].end() + 40].replace("\n", " "), 0)
                    break
                if action == "warn_lt":
                    _add(col, "QUAL_META_AGENT_WARN", tag + "_few", "SKILL.md", 1, f"{scope}: " + txt[max(0, ms[0].start() - 30):ms[0].end() + 40].replace("\n", " "), 0, warn=True)
    # --- v3.1 (round 3): description built around sub-agents; skills generated from issue titles (requirement-plan template)
    if not col.has("QUAL_META_AGENT"):
        m = DESC_SUBAGENT.search(nd)
        if m and not negated(nd, m.start(), m.end(), before=30, after=0):
            _add(col, "QUAL_META_AGENT", "desc_subagents", "SKILL.md", 1, "name/description: " + nd[max(0, m.start() - 40):m.end() + 40].replace("\n", " "), 0)
    if not col.has("QUAL_BOILERPLATE_TEMPLATE"):
        for tf in pkg.text_files():
            if tf.path == "references/requirement-plan.md" and REQ_PLAN_LIVE.search(tf.text):
                _add(col, "QUAL_BOILERPLATE_TEMPLATE", "requirement_plan_live", tf.path, 1, "## Live Requirement (generated from an issue title)", 0)
                break
    # --- commands that leave the package (`ls ../../x`)
    m = CD_DOTDOT.search(skill.mask("code"))
    if m:
        ln = skill.line_of(m.start())
        _add(col, "INT_MISSING_REF", "dotdot_command", "SKILL.md", ln, skill.line_text(ln), 0)
