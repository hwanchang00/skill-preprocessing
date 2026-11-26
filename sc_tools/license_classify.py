"""License classification (pure functions, no I/O).

classify(text_or_spdx) -> (cls, spdx)
  cls  in {"permissive", "copyleft", "restricted", "unknown"}
  spdx is an SPDX id (or expression) string, or None when nothing recognizable was found.

Input may be an SPDX id / expression ("MIT", "Apache-2.0 OR MIT"), a free-form frontmatter value
("Proprietary. LICENSE.txt has complete terms"), or full license text.
Conservative bias: anything that looks restricted wins over a permissive-looking grant.
"""
from __future__ import annotations

import re

PERMISSIVE, COPYLEFT, RESTRICTED, UNKNOWN = "permissive", "copyleft", "restricted", "unknown"

# ── SPDX id table ────────────────────────────────────────────────────────────
_PERMISSIVE_IDS = {
    "mit": "MIT", "mit-0": "MIT-0", "mit-cmu": "MIT-CMU", "mit-advertising": "MIT-advertising",
    "apache-2.0": "Apache-2.0", "apache-1.1": "Apache-1.1", "apache 2.0": "Apache-2.0",
    "apache2": "Apache-2.0", "apache-2": "Apache-2.0", "apache": "Apache-2.0", "apache license 2.0": "Apache-2.0",
    "bsd-2-clause": "BSD-2-Clause", "bsd-3-clause": "BSD-3-Clause", "bsd-3-clause-clear": "BSD-3-Clause-Clear",
    "bsd-2-clause-patent": "BSD-2-Clause-Patent", "bsd": "BSD-3-Clause", "bsd-4-clause": "BSD-4-Clause",
    "isc": "ISC", "0bsd": "0BSD", "unlicense": "Unlicense", "the unlicense": "Unlicense",
    "cc0-1.0": "CC0-1.0", "cc0": "CC0-1.0", "cc-by-4.0": "CC-BY-4.0", "cc-by-3.0": "CC-BY-3.0",
    "zlib": "Zlib", "bsl-1.0": "BSL-1.0", "boost": "BSL-1.0",
    "python-2.0": "Python-2.0", "psf-2.0": "PSF-2.0", "psf": "PSF-2.0",
    "wtfpl": "WTFPL", "blueoak-1.0.0": "BlueOak-1.0.0", "postgresql": "PostgreSQL",
    "ncsa": "NCSA", "upl-1.0": "UPL-1.0", "artistic-2.0": "Artistic-2.0", "curl": "curl",
    "public domain": "Unlicense", "public-domain": "Unlicense", "cc-by": "CC-BY-4.0",
    "x11": "X11", "afl-3.0": "AFL-3.0", "ofl-1.1": "OFL-1.1", "libpng-2.0": "libpng-2.0",
}
_COPYLEFT_RE = re.compile(
    r"^(a?gpl|lgpl|gpl|mpl|epl|eupl|cddl|osl|cecill|ms-rl|sleepycat|cc-by-sa|cpl|ofl-?copyleft)", re.I)
_RESTRICTED_IDS_RE = re.compile(
    r"(^|[^a-z])(cc-by-nc|cc-by-nd|cc-nc|busl|bsl-1\.1|sspl|elastic|commons-?clause|polyform-(noncommercial|"
    r"small-business|strict|perimeter|shield|internal-use|free-trial)|proprietary|commercial|"
    r"all rights reserved|source-available|see license|custom-nc|fair-?code|confluent|"
    r"rpl-1\.5|cal-1\.0|prosperity|fsl-1)", re.I)

_SPDX_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+\-]*$")


def _norm_spdx_token(tok: str) -> tuple[str, str | None] | None:
    """Map a single SPDX-ish token to (cls, canonical_spdx), or None if unrecognized."""
    t = tok.strip().strip("()").strip()
    if not t:
        return None
    t = re.sub(r"^LicenseRef-", "", t)
    plus = t.endswith("+")
    base = t[:-1] if plus else t
    key = base.lower()
    if key in _PERMISSIVE_IDS:
        return PERMISSIVE, _PERMISSIVE_IDS[key] + ("+" if plus else "")
    if _RESTRICTED_IDS_RE.search(key):
        return RESTRICTED, base
    low = key
    if low.startswith(("gpl", "agpl", "lgpl")):
        # GPL-3.0, GPL-3.0-only, GPL-2.0-or-later, GPL3, GPLv3 ...
        m = re.match(r"^(a?l?gpl)[-_ ]?v?(\d(?:\.\d)?)?(?:[-_ ](only|or-later))?\+?$", low)
        if m:
            fam = {"gpl": "GPL", "agpl": "AGPL", "lgpl": "LGPL"}[m.group(1)]
            ver = m.group(2) or "3.0"
            if "." not in ver:
                ver += ".0"
            suffix = {"only": "-only", "or-later": "-or-later"}.get(m.group(3) or "", "")
            return COPYLEFT, f"{fam}-{ver}{suffix}"
        return COPYLEFT, base
    if _COPYLEFT_RE.match(low):
        return COPYLEFT, base
    return None


_CLASS_RANK = {PERMISSIVE: 0, COPYLEFT: 1, RESTRICTED: 2, UNKNOWN: 3}


def _classify_spdx_expr(s: str) -> tuple[str, str] | None:
    """Classify a (possibly compound) SPDX expression. None if not fully recognized."""
    s = s.strip()
    if not s or len(s) > 120:
        return None
    if s.lower() in _PERMISSIVE_IDS:
        return PERMISSIVE, _PERMISSIVE_IDS[s.lower()]
    s_clean = re.sub(r"[()]", " ", s)
    # OR: licensee chooses -> best (lowest rank); AND: all apply -> worst. "/" and "," treated like OR for dual-licensing.
    if re.search(r"\s(OR|or)\s|\s/\s|,|\|", s_clean) and not re.search(r"\s(AND|and)\s", s_clean):
        parts = [p for p in re.split(r"\s+(?:OR|or)\s+|\s*/\s*|\s*,\s*|\s*\|\s*", s_clean) if p.strip()]
        mode = "or"
    elif re.search(r"\s(AND|and)\s", s_clean):
        parts = [p for p in re.split(r"\s+(?:AND|and)\s+", s_clean) if p.strip()]
        mode = "and"
    else:
        parts = [s_clean]
        mode = "one"
    res = []
    for p in parts:
        p = p.strip()
        if re.search(r"\s(WITH|with)\s", p):
            p = re.split(r"\s+(?:WITH|with)\s+", p)[0]
        r = _norm_spdx_token(p) if _SPDX_TOKEN.match(p) else None
        if r is None:
            return None
        res.append(r)
    if not res:
        return None
    if mode == "and":
        cls = max((r[0] for r in res), key=_CLASS_RANK.get)
    else:
        cls = min((r[0] for r in res), key=_CLASS_RANK.get)
    if len(res) == 1:
        spdx = res[0][1]
    else:
        spdx = f" {mode.upper()} ".join(r[1] for r in res)
    return cls, spdx


# ── text patterns ────────────────────────────────────────────────────────────
def _squash(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


_RX = lambda p: re.compile(p, re.I)  # noqa: E731

# Restricted (highest priority).
_R_CC_ND_NC = _RX(r"creative commons[^.]{0,80}(non-?commercial|no-?derivatives?)|"
                  r"\bcc[ -]by[ -](nc|nd)|attribution[- ]non-?commercial|attribution[- ]no-?derivs?")
_R_BUSL = _RX(r"business source license|\bBUSL\b")
_R_SSPL = _RX(r"server side public license|\bSSPL\b")
_R_ELASTIC = _RX(r"elastic license|\bELv2\b")
_R_FSL = _RX(r"functional source license|\bFSL-1\.[01]")
_R_COMMONS = _RX(r"commons clause")
_R_POLYFORM = _RX(r"polyform[ -](noncommercial|small business|strict|perimeter|shield|internal use|free trial)")
_R_NC_GENERIC = _RX(r"non-?commercial|not for commercial|no commercial use|"
                    r"(may|can|shall|must) not be used (for|in) (any )?commercial|"
                    r"commercial use (is )?(prohibited|not permitted|forbidden|restricted)|"
                    r"for (personal|educational|research|evaluation)( and [a-z]+)?( use)? only|"
                    r"source[- ]available")
# Copyleft
_C_AGPL = _RX(r"GNU AFFERO GENERAL PUBLIC LICENSE")
_C_LGPL = _RX(r"GNU (LESSER|LIBRARY) GENERAL PUBLIC LICENSE")
_C_GPL = _RX(r"GNU GENERAL PUBLIC LICENSE")
_C_GPL_SHORT = _RX(r"(licensed|released|distributed) under (the )?(terms of )?(the )?\(?(A|L)?GPL")
_C_MPL = _RX(r"Mozilla Public License")
_C_EPL = _RX(r"Eclipse Public License")
_C_EUPL = _RX(r"European Union Public Licen[cs]e")
_C_CDDL = _RX(r"Common Development and Distribution License")
_C_CC_SA = _RX(r"attribution[- ]share-?alike|\bCC[ -]BY[ -]SA")
_C_OSL = _RX(r"Open Software License")
# Permissive
_P_MIT_GRANT = _RX(r"permission is hereby granted, free of charge")
_P_MIT_NOTICE = _RX(r"the above copyright notice and this permission notice shall be included")
_P_APACHE = _RX(r"apache license|apache[- ]2")
_P_APACHE_V2 = _RX(r"version 2\.0|apache-2\.0|apache license,? v?2")
_P_BSD_REDIST = _RX(r"redistribution and use in source and binary forms")
_P_BSD_NEITHER = _RX(r"neither the name of|names? of (its|the) contributors may not|may be used to endorse or promote")
_P_BSD_ADV = _RX(r"all advertising materials mentioning features")
_P_ISC = _RX(r"permission to use, copy, modify, and/or distribute this software for any purpose with or without fee|"
             r"permission to use, copy, modify, and distribute this software for any purpose with or without fee")
_P_ISC_PROVIDED = _RX(r"provided that the above copyright notice")
_P_UNLICENSE = _RX(r"this is free and unencumbered software released into the public domain|unlicense\.org")
_P_CC0 = _RX(r"CC0 1\.0 Universal|creative commons zero|CC0-1\.0|cc0 1\.0")
_P_CCBY4 = _RX(r"attribution 4\.0 international|\bCC[ -]BY[ -]4\.0")
_P_CCBY3 = _RX(r"attribution 3\.0 (unported|international)|\bCC[ -]BY[ -]3\.0")
_P_ZLIB = _RX(r"altered source versions must be plainly marked")
_P_BSL = _RX(r"boost software license")
_P_PSF = _RX(r"python software foundation license|PSF license|python license|PYTHON SOFTWARE FOUNDATION")
_P_WTFPL = _RX(r"do what the fuck you want to|WTFPL")
_P_MIT_TITLE = _RX(r"^\W*(the )?MIT( license)?\b|\bMIT license\b|licen[sc]ed under (the )?MIT|\(MIT\)")
_P_ZEROBSD = _RX(r"zero[- ]clause bsd|\b0BSD\b")
_P_BLUEOAK = _RX(r"blue oak model license")
_P_PUBLIC_DOMAIN = _RX(r"dedicated to the public domain|released into the public domain|is in the public domain")
_P_OFL = _RX(r"SIL open font license")
# Generic restrictive
_R_PROPRIETARY = _RX(r"\bproprietary\b")
_R_ARR = _RX(r"all rights reserved")
_R_NO_COPY = _RX(r"(may not|shall not|must not|no right to|not (be )?(permitted|allowed|authorized) to) "
                 r"(copy|reproduce|distribute|modify|redistribute|sublicense|extract|reverse)|"
                 r"unauthorized (use|copying|distribution)|without (the )?(prior )?(express )?(written )?"
                 r"(permission|consent) (of|from)|strictly prohibited|"
                 r"retain(s)? all (right|intellectual)|exclusive property of")


def _first_pos(rx: re.Pattern, text: str) -> int:
    m = rx.search(text)
    return m.start() if m else 10**9


def _classify_text(text: str) -> tuple[str, str | None]:
    t = _squash(text)
    if not t:
        return UNKNOWN, None
    head = t[:600]

    # 1. Restricted licenses (specific ones first)
    if _R_CC_ND_NC.search(t):
        nc = re.search(r"non-?commercial|\bnc\b", t, re.I)
        nd = re.search(r"no-?derivatives?|no-?derivs?|\bnd\b", t, re.I)
        sa = re.search(r"share-?alike|\bsa\b", t, re.I)
        parts = ["CC-BY"] + (["NC"] if nc else []) + (["ND"] if nd else []) + (["SA"] if sa and not nd else [])
        return RESTRICTED, "-".join(parts) + "-4.0" if len(parts) > 1 else "CC-BY-NC-4.0"
    if _R_BUSL.search(t):
        return RESTRICTED, "BUSL-1.1"
    if _R_SSPL.search(t):
        return RESTRICTED, "SSPL-1.0"
    if _R_ELASTIC.search(t):
        return RESTRICTED, "Elastic-2.0"
    if _R_FSL.search(t):
        return RESTRICTED, "FSL-1.1"
    if _R_COMMONS.search(t):
        return RESTRICTED, "LicenseRef-Commons-Clause"
    m = _R_POLYFORM.search(t)
    if m:
        return RESTRICTED, "PolyForm-" + m.group(1).title().replace(" ", "-")

    # 2. Copyleft (earliest title wins: the GPL text mentions the LGPL, etc.)
    cl = []
    for rx, name in ((_C_AGPL, "AGPL"), (_C_LGPL, "LGPL"), (_C_GPL, "GPL")):
        pos = _first_pos(rx, t)
        if pos < 10**9:
            cl.append((pos, name))
    if cl:
        name = min(cl)[1]
        ver = None
        mv = re.search(r"version (\d(?:\.\d)?)", t[min(cl)[0]: min(cl)[0] + 400], re.I)
        if mv:
            ver = mv.group(1)
        if ver and "." not in ver:
            ver += ".0"
        return COPYLEFT, f"{name}-{ver or '3.0'}-or-later" if "or (at your option) any later" in t.lower() and ver else \
            f"{name}-{ver or '3.0'}"
    m = _C_GPL_SHORT.search(t)
    if m:
        return COPYLEFT, "GPL-3.0"
    if _C_MPL.search(t):
        return COPYLEFT, "MPL-2.0"
    if _C_EPL.search(t):
        return COPYLEFT, "EPL-2.0"
    if _C_EUPL.search(t):
        return COPYLEFT, "EUPL-1.2"
    if _C_CDDL.search(t):
        return COPYLEFT, "CDDL-1.0"
    if _C_OSL.search(t):
        return COPYLEFT, "OSL-3.0"
    if _C_CC_SA.search(t):
        return COPYLEFT, "CC-BY-SA-4.0"

    # 3. Generic non-commercial / source-available wording beats a bare permissive-looking grant.
    if _R_NC_GENERIC.search(t):
        return RESTRICTED, None

    # 4. Permissive
    if _P_APACHE.search(t) and _P_APACHE_V2.search(t):
        return PERMISSIVE, "Apache-2.0"
    if _P_BSL.search(t):
        return PERMISSIVE, "BSL-1.0"
    if _P_UNLICENSE.search(t):
        return PERMISSIVE, "Unlicense"
    if _P_CC0.search(t):
        return PERMISSIVE, "CC0-1.0"
    if _P_CCBY4.search(t):
        return PERMISSIVE, "CC-BY-4.0"
    if _P_CCBY3.search(t):
        return PERMISSIVE, "CC-BY-3.0"
    if _P_WTFPL.search(t):
        return PERMISSIVE, "WTFPL"
    if _P_BLUEOAK.search(t):
        return PERMISSIVE, "BlueOak-1.0.0"
    if _P_PSF.search(t) and re.search(r"python|PSF", t[:400], re.I):
        return PERMISSIVE, "Python-2.0"
    if _P_OFL.search(t):
        return PERMISSIVE, "OFL-1.1"
    if _P_MIT_GRANT.search(t):
        return PERMISSIVE, ("MIT" if _P_MIT_NOTICE.search(t) else "MIT-0")
    if _P_ZLIB.search(t):
        return PERMISSIVE, "Zlib"
    if _P_BSD_REDIST.search(t):
        if _P_BSD_ADV.search(t):
            return PERMISSIVE, "BSD-4-Clause"
        return PERMISSIVE, ("BSD-3-Clause" if _P_BSD_NEITHER.search(t) else "BSD-2-Clause")
    if _P_ISC.search(t):
        return PERMISSIVE, ("ISC" if _P_ISC_PROVIDED.search(t) else "0BSD")
    if _P_ZEROBSD.search(t):
        return PERMISSIVE, "0BSD"
    # Short title-only mentions ("MIT License", "Licensed under the MIT license")
    if _P_MIT_TITLE.search(head if len(t) > 400 else t):
        return PERMISSIVE, "MIT"
    if _P_PUBLIC_DOMAIN.search(t):
        return PERMISSIVE, "Unlicense"

    # 5. Restrictive without any permissive grant
    if _R_PROPRIETARY.search(t) or _R_NO_COPY.search(t):
        return RESTRICTED, None
    if _R_ARR.search(t):
        return RESTRICTED, None
    return UNKNOWN, None


def classify(text_or_spdx: str | None) -> tuple[str, str | None]:
    """Classify an SPDX id/expression, free-form license field, or full license text.

    Returns (class, spdx). class is one of permissive|copyleft|restricted|unknown.
    """
    if text_or_spdx is None:
        return UNKNOWN, None
    s = str(text_or_spdx).strip().lstrip("﻿")
    if not s:
        return UNKNOWN, None
    # Short single-line values are tried as SPDX ids/expressions first.
    if len(s) <= 120 and "\n" not in s:
        r = _classify_spdx_expr(s)
        if r is not None:
            return r
        low = s.lower()
        if low in ("none", "null", "n/a", "unlicensed", "unknown", "see license", "see license file"):
            # "UNLICENSED" in package.json means proprietary/no grant.
            return (RESTRICTED, None) if low == "unlicensed" else (UNKNOWN, None)
    return _classify_text(s)
