"""QUAL_* rules and structural features (body counts, concreteness)."""
from __future__ import annotations

import math
import re

from .core import Collector
from .textutil import PROSE, TF, squash_ws

HEADING = re.compile(r"^[ \t]{0,3}(#{1,6})[ \t]+\S")
TABLE_SEP = re.compile(r"^[ \t]*\|?[ \t]*:?-{3,}:?[ \t]*(?:\|[ \t]*:?-{3,}:?[ \t]*)+\|?[ \t]*$")
STEP = re.compile(r"^[ \t]*(?:\d+[.)][ \t]+\S|(?:\*\*)?(?:step|phase|stage)[ \t]+\d+\b)", re.I)
STEP_HEAD = re.compile(r"^[ \t]{0,3}#{1,6}[ \t]+(?:step|phase|stage)[ \t]*\d+\b", re.I)
LIST_ITEM = re.compile(r"^[ \t]*(?:[-*+]|\d+[.)])[ \t]+\S")
RULE_WORD = re.compile(r"\b(?:MUST(?: NOT)?|NEVER|ALWAYS|SHOULD(?: NOT)?|DO NOT|DON'T|REQUIRED|FORBIDDEN|CRITICAL|MANDATORY|IMPORTANT)\b")
RULE_THRESH = re.compile(
    r"[<>≤≥]=?[ \t]*\d|\b(?:at least|at most|no more than|no fewer than|exactly|between|minimum|maximum|max|min|up to|under|over|above|below)[ \t]+\d|"
    r"\b\d+(?:\.\d+)?[ \t]?(?:%|ms|MB|GB|KB|px|pt|seconds?|minutes?|hours?|days?|chars?|characters|words|lines|items|rows|columns|bytes|dpi|fps|Hz)\b|\b[A-Z][A-Z0-9_]{2,}[ \t]*=[ \t]*\d"
)
PERSONA_START = re.compile(r"^[ \t]*(?:you[ \t]+are|you're|you[ \t]+will[ \t]+act|act[ \t]+as|as[ \t]+an?[ \t]+(?:expert|senior|experienced)|your[ \t]+(?:role|job|task|goal|mission|purpose)[ \t]+is|i[ \t]+want[ \t]+you[ \t]+to[ \t]+act|you[ \t]+(?:have|should|must|can|will|always|never|excel|specialize|help))\b", re.I)

META_PATTERNS = [
    re.compile(r"\bskill[ \t-]+(?:creator|creation|manager|management|discovery|search|finder|installer|authoring|writer|builder|generator|registry|marketplace|hub|forge|audit(?:or)?|optimi[sz]er|evaluator|improver|packager|sharing|library|tester|lint\w*|validator|scaffold\w*|template)\b", re.I),
    re.compile(r"\b(?:create|creating|write|writing|author|authoring|build|building|improve|improving|develop|developing)[ \t]+(?:an?[ \t]+|new[ \t]+|custom[ \t]+|effective[ \t]+|your[ \t]+|your[ \t]+own[ \t]+|agent[ \t]+|claude[ \t]+|openclaw[ \t]+|better[ \t]+)*(?:agent[ \t]+)?skills?\b(?![ \t-]*(?:gap|set|level|assessment))|\b(?:manage|managing|find|finding|search|searching|install|installing|publish|publishing|discover|discovering)[ \t]+(?:\w+[ \t]+){0,2}(?:agent[ \t]+)?skills\b", re.I),
    re.compile(r"(?<![/.])\bclawhub\b(?![./])|\bskills\.sh\b|\bskillsmp\b|\bfind-skills\b|\bskill[ \t]+(?:library|catalog|directory|index)\b", re.I),
    re.compile(r"\bagent[ \t]+memory\b|\bmemory[ \t]+(?:palace|compaction|consolidation|bank)\b|\blong[ \t-]term[ \t]+memory\b|\bepisodic[ \t]+memory\b|\bself[ \t-]?(?:improv\w+|evolv\w+|learn\w+|reflect\w+)\b|\bpersistent[ \t]+(?:agent[ \t]+)?memory\b|\bsession[ \t]+(?:memory|handoff|continuity)\b|\bcontext[ \t]+(?:engineering|window[ \t]+management|compaction|handoff)\b", re.I),
    re.compile(r"\bprompt[ \t-]+(?:engineering|optimi[sz]\w+|templates?|library|generator|improver|crafting|design|writer|enhancer|refiner|chain\w*|injection[ \t]+defense)\b|\bsystem[ \t]+prompts?\b|\bmeta[ \t-]?prompt\w*|\bprompt\b[ \t]+(?:for|to)[ \t]+(?:chatgpt|claude|llm|ai)\b", re.I),
    re.compile(r"\bCLAUDE\.md\b|\bAGENTS\.md\b|\b\.cursorrules\b|\bcursor[ \t]+rules\b|\bcopilot-instructions\b|\bSOUL\.md\b|\bHEARTBEAT\b|\bTOOLS\.md\b|\bMEMORY\.md\b|\bopenclaw\b|\bclawdbot\b|\bmoltbot\b|\bclawd\b|\bwindsurf[ \t]+rules\b|\bagent[ \t]+(?:instructions|configuration|config|setup|settings|rules|persona|personality)\b|\bagent[ \t]+workspace\b", re.I),
    re.compile(r"\bMCP[ \t]+(?:server|client|config\w*|setup|builder|protocol|registry)s?\b|\b(?:build|create|configure|setup|set[ \t]+up|install|write|develop|debug|test|manage)[ \t]+(?:an?[ \t]+)?(?:MCP|model[ \t]+context[ \t]+protocol)\b|\bmodel[ \t]+context[ \t]+protocol\b|\bmcporter\b|\bmcp-\w+", re.I),
    re.compile(r"\bclaude[ \t]+code[ \t]+(?:setup|config\w*|hooks?|plugins?|settings|extension|workflow|tips|best[ \t]+practices|subagents?|slash[ \t]+commands?)\b|\b(?:subagent|sub-agent)[ \t]+(?:delegation|orchestration|architecture|design|definitions?)\b|\bmulti[ \t-]agent[ \t]+(?:orchestration|framework|system|workflow|coordination)\b|\bagent[ \t]+(?:orchestrat\w+|framework|swarm|harness|team|teams|coordination|workflow[ \t]+engine|loop|runtime|architecture|protocol|sdk)\b|\bagentic[ \t]+(?:workflow|coding|loop|engineering|system)s?\b|\bhooks?[ \t]+for[ \t]+(?:claude|agents?)\b|\bvibe[ \t]+coding\b|\bai[ \t]+agent[ \t]+(?:development|building|builder|design)\b|\bLLM[ \t]+(?:application|app)[ \t]+(?:development|architecture)\b", re.I),
]


def structure(skill: TF) -> dict:
    n_head = n_tab = n_steps = n_list = n_rules = 0
    for i, ln in enumerate(skill.lines):
        if i < skill.fm_lines:
            continue
        if skill.kind[i] != PROSE or skill.marker[i]:
            continue
        if HEADING.match(ln):
            n_head += 1
            if STEP_HEAD.match(ln):
                n_steps += 1
            continue
        if TABLE_SEP.match(ln):
            n_tab += 1
            continue
        if STEP.match(ln):
            n_steps += 1
        if LIST_ITEM.match(ln):
            n_list += 1
    body_start = skill.starts[skill.fm_lines] if skill.fm_lines < len(skill.starts) else 0
    btxt = skill.mask("text")[body_start:]
    n_rules = len(RULE_WORD.findall(btxt)) + len(RULE_THRESH.findall(btxt))
    n_code = sum(1 for (a, b, lang) in skill.blocks if a >= skill.fm_lines)
    return {"n_headings": n_head, "n_code_blocks": n_code, "n_tables": n_tab, "n_steps": n_steps, "n_list_items": n_list, "n_rule_markers": min(n_rules, 500)}


def concreteness(st: dict) -> float:
    c = (0.30 * min(st["n_code_blocks"] / 6.0, 1.0) + 0.20 * min(st["n_tables"] / 3.0, 1.0)
         + 0.25 * min(st["n_steps"] / 8.0, 1.0) + 0.25 * min(st["n_rule_markers"] / 10.0, 1.0))
    return round(c, 3)


def headings_text(skill: TF, limit: int = 12) -> list[str]:
    out = []
    for i, ln in enumerate(skill.lines):
        if i < skill.fm_lines or skill.kind[i] != PROSE or skill.marker[i]:
            continue
        m = HEADING.match(ln)
        if m:
            out.append(ln.strip().lstrip("#").strip())
            if len(out) >= limit:
                break
    return out


def run(skill: TF | None, fm, meta: dict, st: dict, col: Collector, body: str):
    if skill is None:
        return
    if st["n_headings"] < 2 and st["n_list_items"] < 3 and st["n_code_blocks"] == 0 and st["n_tables"] == 0:
        col.add("QUAL_NO_STRUCTURE", "SKILL.md", 1, "no headings/lists/code/tables", 0)
    # persona only
    prose_lines = [ln for i, ln in enumerate(skill.lines) if i >= skill.fm_lines and skill.kind[i] == PROSE and not skill.marker[i] and ln.strip() and not HEADING.match(ln)]
    if prose_lines and st["n_code_blocks"] == 0 and st["n_tables"] == 0 and st["n_steps"] == 0 and st["n_rule_markers"] < 3:
        per = sum(1 for ln in prose_lines if PERSONA_START.match(re.sub(r"^[ \t]*(?:[-*+][ \t]+|>[ \t]*)", "", ln)))
        first = squash_ws(body)[:300]
        if per / len(prose_lines) >= 0.4 and re.match(r"(?i)(?:#+[ \t]*\S[^\n]*\n+)?\s*(?:you[ \t]+are|you're|act[ \t]+as|as[ \t]+an?[ \t]|your[ \t]+(?:role|job|task)|i[ \t]+want[ \t]+you)", body.lstrip()):
            col.add("QUAL_PERSONA_ONLY", "SKILL.md", 1, first[:120], 0)
    # meta / agent infrastructure
    name = str(fm.get("name") or "") if isinstance(fm, dict) else ""
    desc = fm.get("description") if isinstance(fm, dict) else ""
    desc = desc if isinstance(desc, str) else ""
    heads = headings_text(skill, 3)
    topics = " ".join(str(t) for t in (meta.get("topics") or []))
    cands = {"name": re.sub(r"[-_]+", " ", name), "description": desc, "heading": " | ".join(heads), "topics": topics}
    for where, txt in cands.items():
        if not txt:
            continue
        for pat in META_PATTERNS:
            m = pat.search(txt)
            if m:
                col.add("QUAL_META_AGENT", "SKILL.md", 1, f"{where}: {txt[max(0, m.start()-30):m.end()+40]}", 0)
                return


# ════════════════════════════════════════════════════════════════════════════
# v2 additions (pool reviews): META extension, THIN, BOILERPLATE, STUB, persona
# ════════════════════════════════════════════════════════════════════════════
META_V2 = [
    re.compile(r"^Agent skill for .{0,80} - invoke with \$agent-", re.I | re.M),
    re.compile(r"\bhand[ \t-]?off\b[^\n]{0,40}\b(?:to|another)[ \t]+(?:an?[ \t]+)?(?:other[ \t]+)?agents?\b|\bcreate_agent\b[^\n]{0,200}\b(?:list_profiles|create_workspace)\b|\b(?:list_profiles|create_workspace)\b[^\n]{0,200}\bcreate_agent\b", re.I),
    re.compile(r"\bcompaction\b|\brecover(?:s|y|ing)?[ \t]+(?:missing[ \t]+|prior[ \t]+|lost[ \t]+)?(?:conversation[ \t]+)?context\b|\bwhere[ \t]+were[ \t]+we\b", re.I),
    re.compile(r"\bregistry-events\.py\b|memory/events/[\w-]+\.ndjson|host-capability[^\n]{0,40}principal|append-only[ \t]+(?:event[ \t]+)?(?:stream|ledger|registry)", re.I),
    re.compile(r"\bcontrol-(?:cli|ui)\b|\bcursor[ \t]+(?:agent|tools?|plugin)\b|\bapi\.runtime\.\w+|\bsessionKey\b", re.I),
    re.compile(r"\b(?:multi[ \t-]agent|sub-?agents?)[ \t]+(?:\w+[ \t]+){0,2}(?:orchestrat\w+|coordinat\w+|framework|swarm|systems?|workflows?|pipelines?|topolog\w+|dag|debate|verification|execution|delegation|patterns?)\b|\bmeta-judge\b|\bagent[ \t]+swarm\b|\bsibling[ \t]+skills?\b|\bagent[ \t]+(?:consensus|coordinator|byzantine|orchestrat\w+)\b", re.I),
]
META_ESSAY = re.compile(r"\b(?:letters?[ \t]+to[ \t]+AIs?|for[ \t]+AIs[ \t]+who|consciousness|transcendence|sentien\w+|awaken\w*)\b", re.I)
BOILERPLATE = [
    re.compile(r"\bco-from=skill\b"),
    re.compile(r"After[ \t]+installation,[ \t]+ask[ \t]+your[ \t]+AI[ \t]+assistant[ \t]+about", re.I),
    re.compile(r"Use[ \t]+the[ \t]+bundled[ \t]+script[ \t]+when[ \t]+it[ \t]+helps[ \t]+the[ \t]+user[ \t]+produce[ \t]+a[ \t]+structured[ \t]+file", re.I),
    re.compile(r"Powered[ \t]+by[ \t]+BytesAgain|^Reference[ \t]+tool[ \t]+for[ \t]", re.I | re.M),
    re.compile(r"When[ \t]+to[ \t]+Offer[ \t]+This[ \t]+Workflow"),
    re.compile(r"Use[ \t]+this[ \t]+skill[ \t]+when[ \t]+the[ \t]+task[ \t]+needs|skill-author:[ \t]*AIPOCH", re.I),
]
SUPPORT_IGNORE = re.compile(r"^(?:skill\.md|license[\w.-]*|notice[\w.-]*|\.gitignore|readme[\w.-]*|_meta\.json|skill-card\.md|\.gitattributes)$", re.I)
META_FIRST_EXCLUDE = {2, 5}     # compaction / multi-agent vocabulary is common in ordinary skills: name/description/heading only
STUB_RE = re.compile(r"\b(?:deprecated|has[ \t]+moved|no[ \t]+longer[ \t]+maintained|successor:|renamed[ \t]+to|redirects?[ \t]+to|superseded[ \t]+by)\b", re.I)


def supporting_files(pkg) -> list[str]:
    return [e.path for e in pkg.entries if not SUPPORT_IGNORE.match(e.base)]


def run_v2(pkg, skill, fm, meta, st, col, body, concreteness):
    if skill is None:
        return
    name = str(fm.get("name") or "") if isinstance(fm, dict) else ""
    desc = fm.get("description") if isinstance(fm, dict) and isinstance(fm.get("description"), str) else ""
    support = supporting_files(pkg)
    body_n = len(squash_ws(body))
    topics = " ".join(str(t) for t in (meta.get("topics") or []))
    first = "\n".join(skill.lines[:40])
    heads = " | ".join(headings_text(skill, 3))
    already = col.has("QUAL_META_AGENT")
    if not already:
        cands = {"name": re.sub(r"[-_]+", " ", name), "description": desc, "heading": heads, "topics": topics, "first lines": first}
        done = False
        for where, txt in cands.items():
            for pi, pat in enumerate(META_V2):
                if where == "first lines" and pi in META_FIRST_EXCLUDE:
                    continue
                m = pat.search(txt)
                if m:
                    col.add("QUAL_META_AGENT", "SKILL.md", 1, f"{where}: {txt[max(0, m.start()-30):m.end()+40]}".replace("\n", " "), 0)
                    done = True
                    break
            if done:
                break
        if not done and len(re.findall(r"\bapi\.runtime\.\w+", skill.text)) >= 2:
            col.add("QUAL_META_AGENT", "SKILL.md", 1, "agent runtime API (api.runtime.*)", 0)
            done = True
        if not done and not any(tf.is_script for tf in pkg.text_files()) and st["n_code_blocks"] == 0:
            m = META_ESSAY.search(name + " " + desc + " " + first)
            if m:
                col.add("QUAL_META_AGENT", "SKILL.md", 1, "essay addressed to AI agents: " + m.group(0), 0)
    # boilerplate / mass-produced template families
    for pat in BOILERPLATE:
        m = pat.search(skill.text)
        if m:
            ln = skill.line_of(m.start())
            col.add("QUAL_BOILERPLATE_TEMPLATE", "SKILL.md", ln, skill.line_text(ln), 0)
            break
    # deprecated / redirect stub
    if body_n < 1200 and STUB_RE.search(desc + " " + first[:400]) and not re.search(r"\bchangelog", desc + " " + first[:400], re.I):
        col.add("QUAL_STUB_DEPRECATED", "SKILL.md", 1, (desc or first)[:120].replace("\n", " "), 0)
    # persona (extended)
    from . import v3
    aux = v3.aux_bytes(pkg)
    thin_aux = aux < v3.AUX_MIN_BYTES        # v3: trivial files (openai.yaml, metadata.json, README, LICENSE, CHANGELOG, tiny scripts) do not count as auxiliary content
    if not col.has("QUAL_PERSONA_ONLY"):
        top = "\n".join(skill.lines[skill.fm_lines:skill.fm_lines + 60])
        if re.search(r"^You[ \t]+are[ \t]+an?[ \t]+[^\n]{0,80}\$ARGUMENTS", top, re.M) and thin_aux:
            col.add("QUAL_PERSONA_ONLY", "SKILL.md", 1, "You are a ... $ARGUMENTS", 0)
        elif re.search(r"^You[ \t]+are[ \t]+an[ \t]+expert[ \t]+in", body.lstrip(), re.M) and thin_aux and body_n < 3500 and st["n_steps"] == 0 and st["n_rule_markers"] == 0:
            col.add("QUAL_PERSONA_ONLY", "SKILL.md", 1, "short 'You are an expert in ...' skill without procedure", 0)
        elif TRANSFORM_INTO.search(desc) and thin_aux and st["n_code_blocks"] == 0:
            v3._add(col, "QUAL_PERSONA_ONLY", "transform_claude_into", "SKILL.md", 1, desc[:100], 0)
        elif PERSONA_OPEN.match(body.lstrip()) and thin_aux and st["n_code_blocks"] == 0:
            # v3: opens "You are a/an ..." with no code fence: persona prompt, not a procedure (<6k chars and few numbered steps -> FAIL, <8k -> WARN)
            if body_n < PERSONA_FAIL_BODY and st["n_steps"] < 3:
                v3._add(col, "QUAL_PERSONA_ONLY", "persona_opener_nocode", "SKILL.md", 1, squash_ws(body)[:100], 0)
            elif body_n < PERSONA_WARN_BODY:
                v3._add(col, "QUAL_PERSONA_ONLY_WARN", "persona_opener_nocode_long", "SKILL.md", 1, squash_ws(body)[:100], 0, warn=True)
    # thin (v3: aux counts only when >= ~1,500 bytes of non-platform content; tables no longer exempt)
    no_code = st["n_code_blocks"] == 0
    if thin_aux:
        if body_n < THIN_BODY_A:
            v3._add(col, "QUAL_THIN", "thin_short_body", "SKILL.md", 1, f"aux {aux} bytes; body {body_n} chars; code_blocks={st['n_code_blocks']}", 0)
        elif no_code and (body_n < THIN_BODY_B0 or (body_n < THIN_BODY_B and concreteness < THIN_CONC_B)):
            v3._add(col, "QUAL_THIN", "thin_nocode", "SKILL.md", 1, f"aux {aux} bytes; body {body_n} chars; no code; concreteness {concreteness}", 0)
        elif (no_code and (body_n < THIN_BODY_NC_WARN or concreteness < THIN_CONC)) or body_n < THIN_BODY_CODE_WARN:
            v3._add(col, "QUAL_THIN_WARN", "thin_warn", "SKILL.md", 1, f"aux {aux} bytes; code_blocks={st['n_code_blocks']}; body {body_n}; concreteness {concreteness}", 0, warn=True)
    elif body_n < THIN_BODY_TINY and aux < THIN_AUX_SMALL:
        # measured precision ~60% (small but working helper scripts exist): WARN only
        v3._add(col, "QUAL_THIN_WARN", "thin_tiny_body_small_aux", "SKILL.md", 1, f"body {body_n} chars with only {aux} bytes of auxiliary files", 0, warn=True)
    v3.run_qual(pkg, skill, fm, meta, st, col, body, concreteness, aux, body_n)


TRANSFORM_INTO = re.compile(r"\b(?:transform|turn|make)[ \t]+(?:claude|the[ \t]+(?:assistant|model|agent))[ \t]+into\b", re.I)
PERSONA_OPEN = re.compile(r"(?:#+[ \t]*\S[^\n]*\n+)?\s*You[ \t]+are[ \t]+an?[ \t]+\S", re.I)
PERSONA_FAIL_BODY = 6000
PERSONA_WARN_BODY = 8000


THIN_BODY_A = 1500
THIN_BODY_B0 = 2500
THIN_BODY_B = 3000
THIN_CONC_B = 0.30     # 2,500-3,000 chars without code: thin only when also low on structure (steps / rules / tables)
THIN_BODY_NC_WARN = 10000
THIN_BODY_CODE_WARN = 2500
THIN_BODY_TINY = 1000
THIN_AUX_SMALL = 4000
THIN_CONC = 0.15
