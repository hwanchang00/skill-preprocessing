"""Rule engine for Stage 3. Entry point: analyze_package(pkg_dir, meta) -> SPEC section 4 record body."""
from __future__ import annotations

import sys
from pathlib import Path

RULES_VERSION = "v3.1"

from .core import Collector  # noqa: E402
from .package import Pkg  # noqa: E402
from . import integrity, lang, quality, safety, sandbox, domains, v3  # noqa: E402
from .textutil import squash_ws  # noqa: E402


def _parse_fm(text: str):
    TOOLS = str(Path(__file__).resolve().parents[1])
    if TOOLS not in sys.path:
        sys.path.insert(0, TOOLS)
    from common import parse_frontmatter  # noqa: E402
    return parse_frontmatter(text)


def analyze_package(pkg_dir, meta: dict | None = None) -> dict:
    meta = meta or {}
    v3.TAGS.clear()
    pkg = Pkg(Path(pkg_dir))
    col = Collector()
    skill = pkg.skill
    fm, body, fm_err = (None, "", None)
    if skill is not None:
        fm, body, fm_err = _parse_fm(skill.text)
    # lenient frontmatter for scanning even when YAML failed: rules still see the raw text
    integrity.run(pkg, col, fm, fm_err, body)
    safety.run(pkg, col, fm)
    info: dict = {}
    sandbox.run(pkg, col, fm, meta, info)
    desc = fm.get("description") if isinstance(fm, dict) and isinstance(fm.get("description"), str) else ""
    langs = lang.run(skill, desc, col)
    st = quality.structure(skill) if skill is not None else {"n_headings": 0, "n_code_blocks": 0, "n_tables": 0, "n_steps": 0, "n_list_items": 0, "n_rule_markers": 0}
    heads = quality.headings_text(skill) if skill is not None else []
    safety.unsafe_domain(skill, fm, meta, col, heads)
    quality.run(skill, fm, meta, st, col, body)
    safety.run_v2(pkg, col, fm, meta)
    v3.run_safe(pkg, col, fm, meta, skill)
    name = str(fm.get("name") or "") if isinstance(fm, dict) else ""
    body_norm = squash_ws(body)
    conc = quality.concreteness(st)
    quality.run_v2(pkg, skill, fm, meta, st, col, body, conc)
    dom = domains.classify(name, desc, " | ".join(heads), body_norm[:2000]) if skill is not None else "other"
    features = {
        "body_chars": len(body_norm),
        "n_headings": st["n_headings"],
        "n_code_blocks": st["n_code_blocks"],
        "n_tables": st["n_tables"],
        "n_steps": st["n_steps"],
        "n_rule_markers": st["n_rule_markers"],
        "concreteness": quality.concreteness(st),
        "langs": langs,
        "script_langs": info.get("script_langs", []),
        "imports": info.get("imports", []),
        "setup_install": bool(info.get("setup_install")),
        "domain_rule": dom,
    }
    v3.multi_warn(col)
    fail = sorted(col.fail)
    warn = sorted(col.warn)
    return {
        "pass": not fail,
        "fail": fail,
        "warn": warn,
        "hits": col.hits,
        "features": features,
        "rules_version": RULES_VERSION,
    }
