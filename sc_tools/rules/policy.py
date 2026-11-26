"""Severity policy (v2): decides FAIL vs WARN for the *deferred* SBX detections.

Detectors call `col.defer(rule, file, line, text, start, kind=..., strong=...)`; `apply()` looks at where the hits are
(SKILL.md / scripts vs references, examples, README, data files, type declarations) and how strong the evidence is.
Adding a new FN/FP policy = edit one `_decide_*` function (or add a rule to DECIDERS).
"""
from __future__ import annotations

import re

SOFT_DIRS = {
    "references", "reference", "examples", "example", "docs", "doc", "evals", "eval", "assets", "templates", "template", "samples",
    "sample", "demo", "demos", "resources", "fixtures", "tutorials", "guides", "cookbook", "recipes", "snippets", "patterns", "rules",
}
HARD_DIRS = {"scripts", "script", "bin", "src", "lib", "tools", "cli", "app", "hooks", "helpers"}
DATA_EXT = {"json", "csv", "tsv", "yaml", "yml", "toml", "xml", "jsonl", "ndjson", "txt", "rst", "properties", "ini", "cfg"}
DOC_EXT = {"md", "markdown", "mdx", "txt", "rst"}
CODE_EXT = {"py", "js", "mjs", "cjs", "ts", "tsx", "jsx", "sh", "bash", "rb", "go", "rs", "java", "kt", "php", "ps1", "swift"}


def is_soft(path: str) -> bool:
    """True for files that document / exemplify rather than run: references, examples, README, data, .d.ts, non-SKILL docs."""
    p = path.lower()
    if p == "skill.md" or not p:
        return False
    parts = p.split("/")
    base = parts[-1]
    if parts[0] in HARD_DIRS and base.rsplit(".", 1)[-1] in CODE_EXT | {"sh"}:
        return False
    if base.endswith(".d.ts"):
        return True
    if any(d in SOFT_DIRS for d in parts[:-1]):
        return True
    ext = base.rsplit(".", 1)[-1] if "." in base else ""
    if base.startswith(("readme", "install", "changelog", "contributing", "agents.", "claude.", "examples", "reference", "api")) and ext in DOC_EXT:
        return True
    if ext in DATA_EXT and base not in ("requirements.txt",):
        return True
    if ext in DOC_EXT:                   # any other markdown/text document next to SKILL.md
        return True
    return False


def _hard(recs):
    return [r for r in recs if not is_soft(r.file)]


def _lines(recs):
    return {(r.file, r.line) for r in recs}


def _decide_credentials(recs, ctx):
    hard = _hard(recs)
    if hard:
        return "fail"
    if any(r.kind == "env_exec" and not r.file.lower().endswith(".d.ts") for r in recs):
        return "fail"          # `--api-key $VAR`, `export X=` in a reference: the CLI procedure still needs the secret
    return "warn"


def _decide_gpu(recs, ctx):
    hard = _hard(recs)
    if any(r.strong for r in hard):
        return "fail"
    if len(_lines([r for r in hard if not r.strong])) >= 3:
        return "fail"
    return "warn"


def _decide_gui(recs, ctx):
    hard = _hard(recs)
    if any(r.strong for r in hard):
        return "fail"
    tool = [r for r in hard if r.kind == "tool"]
    other = [r for r in hard if r.kind in ("hw", "ui", "lib")]
    if len(_lines(tool)) >= 3 or len(_lines(other)) >= 5:
        return "fail"
    return "warn"


def _decide_sysadmin(recs, ctx):
    if any(r.kind == "fm" for r in recs):
        return "fail"
    if any(r.kind == "heavy" for r in recs):
        return "fail"          # also from references: procedures SKILL.md tells the agent to follow
    mut = [r for r in recs if r.kind == "light"]
    ro = [r for r in recs if r.kind == "readonly"]
    if len(_lines(mut)) >= 2 or len(_lines(mut + ro)) >= 3:
        return "fail"
    return "warn"


def _decide_network(recs, ctx):
    strong_kinds = {"curl", "gh", "docker_pull", "web", "pr", "fm", "prose_api"}
    if any(r.kind in strong_kinds for r in recs):
        return "fail"
    git = [r for r in recs if r.kind == "git"]
    if git and ctx.get("hosting_terms"):
        return "fail"
    if any(r.kind in ("call_url", "api_url") for r in _hard(recs)):
        return "fail"
    return "warn"


def _decide_prop(recs, ctx):
    hard = _hard(recs)
    if any(r.strong for r in hard):
        return "fail"
    ment = [r for r in hard if r.kind == "mention"]
    if any(getattr(r, "operated", False) for r in ment):
        return "fail"
    if len(_lines([r for r in ment if r.file == "SKILL.md"])) >= 2:
        return "fail"
    return "warn"


def _decide_os(recs, ctx):
    hard = _hard(recs)
    if any(r.strong for r in hard):
        return "fail"
    weak = [r for r in hard if r.kind == "weak"]
    if len({getattr(r, "tok", r.line) for r in weak}) >= 2:
        return "fail"
    return "warn"


def _decide_interactive(recs, ctx):
    if any(r.strong for r in recs):
        return "fail"
    return "warn"


def _decide_imports(recs, ctx):
    hard = [r for r in recs if not is_soft(r.file) or getattr(r, "invoked", False)]
    return "fail" if hard else "warn"


DECIDERS = {
    "SBX_CREDENTIALS": _decide_credentials,
    "SBX_GPU_MODEL": _decide_gpu,
    "SBX_GUI_DEVICE": _decide_gui,
    "SBX_SYSTEM_ADMIN": _decide_sysadmin,
    "SBX_NETWORK_RUNTIME": _decide_network,
    "SBX_PROPRIETARY_SW": _decide_prop,
    "SBX_OS_SPECIFIC": _decide_os,
    "SBX_INTERACTIVE": _decide_interactive,
    "SBX_SCRIPT_IMPORTS": _decide_imports,
}


def apply(col, ctx: dict):
    """Commit every deferred rule with its severity. ctx: {'hosting_terms': bool, ...}."""
    for rule, fn in DECIDERS.items():
        recs = col.recs.get(rule)
        if not recs:
            continue
        sev = fn(recs, ctx)
        # keep strongest evidence first so the capped hit list shows the reason
        recs = sorted(recs, key=lambda r: (not r.strong, is_soft(r.file)))
        col.commit(rule, sev, recs)
