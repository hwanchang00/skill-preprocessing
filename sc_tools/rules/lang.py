"""LANG_NOT_ENGLISH + language features."""
from __future__ import annotations

import re

from .core import Collector
from .textutil import PROSE, TF

_URL = re.compile(r"https?://\S+|www\.\S+")
_INLINE = re.compile(r"`[^`\n]*`")
_LINKT = re.compile(r"\]\([^)\n]*\)")
_HTMLTAG = re.compile(r"<[^>\n]{1,200}>")
FOREIGN = frozenset("de la el que los las para por una un con del su es en y o al lo como pero m\u00e1s este esta sus le les des est pour dans une qui sur pas ce cette sont nous vous avec ou et der das und nicht ist mit ein eine dem zu von auf f\u00fcr sich auch wird werden sind oder wenn e il di che non \u00e8 sono della delle degli del nel nella gli uma n\u00e3o s\u00e3o mais para como foi tem voc\u00ea na no ao pela pelo".split())
STOP = frozenset("the a an and or of to in is are for with on that this it as be by at from you your if when use using not can will should must or but are was were has have do does into then than also each any all more most such".split())


def lang_text(skill: TF, desc: str = "") -> str:
    parts = []
    if desc:
        parts.append(desc)
    for i, ln in enumerate(skill.lines):
        if i < skill.fm_lines:
            continue
        if skill.kind[i] != PROSE or skill.marker[i]:
            continue
        parts.append(ln)
    s = "\n".join(parts)
    s = _INLINE.sub(" ", s)
    s = _URL.sub(" ", s)
    s = _LINKT.sub("]", s)
    s = _HTMLTAG.sub(" ", s)
    return s


def _is_cjk(o: int) -> bool:
    return (0x4E00 <= o <= 0x9FFF or 0x3400 <= o <= 0x4DBF or 0xF900 <= o <= 0xFAFF or 0x3040 <= o <= 0x30FF or 0x31F0 <= o <= 0x31FF
            or 0xAC00 <= o <= 0xD7AF or 0x1100 <= o <= 0x11FF or 0x3130 <= o <= 0x318F or 0x20000 <= o <= 0x2FA1F or 0xFF66 <= o <= 0xFF9F)


def _is_latin(o: int) -> bool:
    return o < 0x250 or 0x1E00 <= o <= 0x1EFF or 0x2C60 <= o <= 0x2C7F or 0xA720 <= o <= 0xA7FF or 0xFB00 <= o <= 0xFB06


def stats(s: str) -> dict:
    letters = cjk = nonlatin = ascii_n = nonspace = 0
    for c in s:
        if c.isspace():
            continue
        nonspace += 1
        o = ord(c)
        if o < 128:
            ascii_n += 1
        if c.isalpha():
            letters += 1
            if _is_cjk(o):
                cjk += 1
                nonlatin += 1
            elif not _is_latin(o):
                nonlatin += 1
    words = re.findall(r"[a-z']+", s.lower())
    stop = sum(1 for w in words if w in STOP)
    fstop = sum(1 for w in re.findall(r"[^\W\d_]+", s.lower()) if w in FOREIGN and w not in STOP)
    return {
        "foreign_ratio": (fstop / len(words)) if words else 0.0,
        "letters": letters, "cjk": cjk, "nonlatin": nonlatin,
        "cjk_ratio": (cjk / letters) if letters else 0.0,
        "nonlatin_ratio": (nonlatin / letters) if letters else 0.0,
        "ascii_ratio": (ascii_n / nonspace) if nonspace else 1.0,
        "n_words": len(words), "stop_ratio": (stop / len(words)) if words else 1.0,
    }


def run(skill: TF | None, desc: str, col: Collector) -> dict:
    if skill is None:
        return {"ascii_ratio": 1.0, "cjk_ratio": 0.0}
    st = stats(lang_text(skill, desc))
    why = None
    if st["letters"] >= 30:
        if st["cjk_ratio"] >= 0.02:
            why = f"CJK/kana/hangul ratio {st['cjk_ratio']:.3f}"
        elif st["nonlatin_ratio"] >= 0.10:
            why = f"non-Latin letter ratio {st['nonlatin_ratio']:.3f}"
        elif st["n_words"] >= 120 and st["foreign_ratio"] >= 0.08 and st["foreign_ratio"] > st["stop_ratio"] * 0.6:
            why = f"foreign (es/fr/de/it/pt) function-word ratio {st['foreign_ratio']:.3f} vs English {st['stop_ratio']:.3f}"
        elif st["n_words"] >= 200 and st["stop_ratio"] < 0.035:
            why = f"English function-word ratio {st['stop_ratio']:.3f} (Latin-script non-English?)"
    if why:
        col.add("LANG_NOT_ENGLISH", "SKILL.md", 1, why, 0)
    return {"ascii_ratio": round(st["ascii_ratio"], 4), "cjk_ratio": round(st["cjk_ratio"], 4)}
