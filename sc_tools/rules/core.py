"""Hit collector and scan helpers shared by rule modules."""
from __future__ import annotations

from collections import defaultdict
from types import SimpleNamespace

from .textutil import TF, excerpt, negated

MAX_PER_RULE_FILE = 4
MAX_PER_RULE = 12


class Collector:
    def __init__(self):
        self.hits: list[dict] = []
        self.rules: dict[str, int] = defaultdict(int)       # rule -> total matches
        self._pf: dict[tuple[str, str], int] = defaultdict(int)
        self._pr: dict[str, int] = defaultdict(int)
        self.fail: set[str] = set()
        self.warn: set[str] = set()
        self.recs: dict[str, list] = defaultdict(list)      # deferred detections (severity decided by policy.apply)

    def add(self, rule: str, file: str, line: int, text: str = "", start: int | None = None, warn: bool | None = None):
        self.rules[rule] += 1
        (self.warn if (warn if warn is not None else rule.endswith("_WARN")) else self.fail).add(rule)
        if self._pf[(rule, file)] >= MAX_PER_RULE_FILE or self._pr[rule] >= MAX_PER_RULE:
            return
        self._pf[(rule, file)] += 1
        self._pr[rule] += 1
        self.hits.append({"rule": rule, "file": file, "line": line, "excerpt": excerpt(text, start)})

    def defer(self, rule: str, file: str, line: int, text: str = "", start: int | None = None, kind: str = "", strong: bool = False, **extra):
        """Record a detection without deciding FAIL/WARN yet (see policy.py)."""
        lst = self.recs[rule]
        if len(lst) < 600:
            lst.append(SimpleNamespace(rule=rule, file=file, line=line, text=text, start=start, kind=kind, strong=strong, **extra))

    def commit(self, rule: str, severity: str | None, recs=None):
        """severity: 'fail' | 'warn' | None (drop). Emits hits and sets fail/warn."""
        recs = self.recs.get(rule, []) if recs is None else recs
        if not recs or severity is None:
            return
        rid = rule if severity == "fail" or rule.endswith("_WARN") else rule + "_WARN"
        for r in recs:
            self.add(rid, r.file, r.line, r.text, r.start, warn=(severity == "warn"))

    def has(self, rule: str) -> bool:
        return rule in self.fail or rule in self.warn


def scan(col: Collector, rule: str, tf: TF, pat, mask: str = "text", neg: bool = False, filt=None, warn=None) -> int:
    """Run `pat` over a mask of tf; record a hit per match (line-deduplicated). Returns number of hits."""
    s = tf.mask(mask)
    n = 0
    last = -1
    for m in pat.finditer(s):
        ln = tf.line_of(m.start())
        if ln == last:
            continue
        line = tf.line_text(ln)
        if neg:
            ls = tf.starts[ln - 1]
            if negated(line, m.start() - ls, m.end() - ls):
                continue
        if filt is not None and not filt(m, line):
            continue
        last = ln
        n += 1
        col.add(rule, tf.path, ln, line, m.start() - tf.starts[ln - 1], warn=warn)
    return n
