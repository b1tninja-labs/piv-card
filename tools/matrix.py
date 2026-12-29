#!/usr/bin/env python3
"""Generate docs/matrix.md, a reference matrix of the standards clauses cited in this repository.

    python tools/matrix.py           write docs/matrix.md
    python tools/matrix.py --check   exit 1 if docs/matrix.md is not what this would write

Standard library only. The matrix is built from what is tracked: the module list (crates/piv-card/src), the
comments of the source and the test files, the prose of README.md and docs/, and the rows of ROADMAP.md. A
comment block or paragraph that cites a clause is a row; nothing else is claimed about it. The Status of a
clause comes from ROADMAP.md only ([ok], [unread], [open]); this script does not run the tests and cannot
tell whether a row's status is deserved. It does check that every test a ROADMAP row names exists, and exits 1
when one does not. ROADMAP.md is read only when git tracks it.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "matrix.md"
CRATE = ROOT / "crates" / "piv-card"
MODULE = "piv-card"
DEFAULT_DOC = None

# ---------------------------------------------------------------------------------------------------------
# Anchor parsing
# ---------------------------------------------------------------------------------------------------------

# Document names, derived from the Anchor column of the existing rows.
DOC_PATTERNS = [
    (r"X\.(?:690|680|660)", lambda m: m.group(0)),
    (r"RFC\s*(\d+)", lambda m: f"RFC {m.group(1)}"),
    (r"ISO/IEC\s+(\d+)(?:-(\d+))?(?::(\d{4}))?", lambda m: iso_name(m.group(1), m.group(2), m.group(3))),
    (r"ISO\s+(\d+)", lambda m: f"ISO {m.group(1)}"),
    (r"(?<![\w/-])7816-(\d):(\d{4})", lambda m: f"ISO/IEC 7816-{m.group(1)}:{m.group(2)}"),
    (r"SP\s+800-73-5\s+Part\s+(\d)", lambda m: f"SP 800-73-5 Part {m.group(1)}"),
    (r"SP\s+800-73pt(\d)-5", lambda m: f"SP 800-73-5 Part {m.group(1)}"),
    (r"SP\s+800-78-5", lambda m: "SP 800-78-5"),
    (r"FIPS\s+[\d-]+", lambda m: re.sub(r"\s+", " ", m.group(0))),
    (r"CCID\s+1\.1", lambda m: "CCID 1.1"),
    (r"ICCD\s+1\.0", lambda m: "ICCD 1.0"),
    (r"USB\s+([23]\.\d)", lambda m: f"USB {m.group(1)}"),
    (r"HID\s+1\.11", lambda m: "HID 1.11"),
    (r"IAD\s+ECN", lambda m: "IAD ECN"),
    (r"PC/SC", lambda m: "PC/SC"),
]
# Abbreviations used inside one module only (piv-model writes P1 and P2 for SP 800-73-5 Parts 1 and 2).
MODULE_ALIASES: dict[str, list[tuple[str, str]]] = {
    # piv-card writes "Part 1" and "Part 2" for SP 800-73-5 Parts 1 and 2.
    "piv-card": [(r"\bPart\s+([12])\b", "SP 800-73-5 Part {0}")],
}

# References to the repository's own notes, not to a standard. A clause number after one is not placed.
INTERNAL = (
    r"\bdesign\b|\bnotes\b|\bROADMAP\b|\bPORTFOLIO\b|\bcrate (?:rule|choice)\b|\btask rule\b|"
    r"[\w/.\-]+\.(?:md|json)\b|\bcorpus/"
)


def iso_name(num: str, part: str | None, year: str | None) -> str:
    return "ISO/IEC " + num + (f"-{part}" if part else "") + (f":{year}" if year else "")


NUM = r"\d+(?:\.[\dx]+)*"
TABLE_NUMS = r"\d+(?:\.\d+)*(?:-\d+)?(?:(?:,\s*|\s+to\s+|\s+and\s+)\d+(?:\.\d+)*(?:-\d+)?)*"


def build_token_re(aliases: list[tuple[str, str]]) -> re.Pattern[str]:
    parts = []
    for i, (pat, _) in enumerate(DOC_PATTERNS):
        parts.append(f"(?P<doc{i}>{pat})")
    for i, (pat, _) in enumerate(aliases):
        parts.append(f"(?P<alias{i}>{pat})")
    parts.append(f"(?P<internal>{INTERNAL})")
    parts.append(rf"(?P<cl>§\s*(?P<n>{NUM})(?:[-–](?P<r>\d+(?:\.\d+)*))?)")
    parts.append(r"(?P<app>(?:Appendix|App\.|Annex)\s+(?P<a>[A-Z](?:\.\d+)*))")
    parts.append(r"(?P<bare>(?<![\w.])[A-F]\.\d+(?:\.\d+)*)")
    parts.append(rf"(?P<tab>(?P<tk>Tables?|Figures?)\s+(?P<t>{TABLE_NUMS}))")
    parts.append(r"(?P<q>¶\s*\d+(?:\s*[-–]\s*¶?\s*\d+)?|NOTE\s*\d*|Erratum\s+\d+|(?<=[\s\d])[a-z]\))")
    return re.compile("|".join(parts))


def sort_key(label: str) -> tuple:
    if label.startswith("§"):
        kind = 0
    elif label.startswith(("App.", "Annex")):
        kind = 1
    else:
        kind = 2
    nums = tuple(999 if p == "x" else int(p) for p in re.findall(r"\d+|x", label.replace("App. ", "").replace("Annex ", "")))
    return (kind, nums, label)


class Anchor:
    """The result of reading one Anchor cell."""

    def __init__(self) -> None:
        self.refs: dict[tuple[str, str], dict] = {}  # (doc, base) -> {"quals": [...], "inferred": bool}
        self.docs_seen: list[str] = []
        self.orphans: list[str] = []  # clauses that follow a sentence end with no document named
        self.internal = False


NOTES_PAREN = re.compile(r"\([^()]*\bnotes\b[^()]*\)")
SENTENCE_END = re.compile(r"[.!?]\s+[A-Z]")


def parse_anchor(text: str, module: str, default_doc: str | None) -> Anchor:
    aliases = MODULE_ALIASES.get(module, [])
    tok = build_token_re(aliases)
    # Line ranges such as "(lines 2790-2792)" or "(3065-3131)" are not clauses.
    text = re.sub(r"\((?:lines?\s+)?[\d,\s\-–]+\)", " ", text)
    text = re.sub(r"\([^()]*\bfrom line \d+[^()]*\)", " ", text)
    text = re.sub(r'"[^"]*"', " ", text)  # quoted words are not citations
    text = NOTES_PAREN.sub(" ", text)  # "(§6 item 4 of the notes)" cites the notes
    # A backtick span is a path (kept as an internal marker) or code (dropped).
    text = re.sub(r"`([^`]*)`", lambda m: " design.md " if re.fullmatch(INTERNAL, m.group(1).strip()) else " ", text)
    res = Anchor()
    cur: str | None = None  # the document named most recently; None before one is named
    last: tuple[str, str] | None = None  # the clause a qualifier may attach to
    last_end = 0

    def put(doc: str, base: str, inferred: bool) -> None:
        slot = res.refs.setdefault((doc, base), {"quals": [], "inferred": inferred})
        slot["inferred"] = slot["inferred"] and inferred

    prev_ok = False  # the previous token was a document or a clause, so a bare table may follow it
    for m in tok.finditer(text):
        outer = m.lastgroup  # the outermost named group closes last
        assert outer is not None
        gap = text[last_end : m.start()]
        adjacent = gap.strip() == ""
        if SENTENCE_END.search(gap):
            # a new sentence: the document named before it no longer carries over
            cur, last, prev_ok = (None if cur != "@internal" else cur), None, False
        # A table with no clause before it is placed only when it directly follows a document or a list item
        # ("P1 Table 3", "Tables 2, 3", "§5.1 and Table 5"); a "Table 7" met in running prose is not trusted.
        tab_ok = prev_ok and re.fullmatch(r"[\s(,;]*(?:(?:and|or|to)\s+)?", gap) is not None
        prev_ok = outer != "internal"
        last_end = m.end()
        if outer.startswith("doc") or outer.startswith("alias"):
            if outer.startswith("doc"):
                i = int(outer[3:])
                cur = DOC_PATTERNS[i][1](re.fullmatch(DOC_PATTERNS[i][0], m.group(0)))
            else:
                i = int(outer[5:])
                cur = aliases[i][1].format(*re.search(aliases[i][0], m.group(0)).groups())
            res.docs_seen.append(cur)
            last = None
            continue
        if outer == "internal":
            res.internal = True
            cur, last = "@internal", None
            continue
        if outer == "q":
            if last is not None and adjacent:
                res.refs[last]["quals"].append(re.sub(r"\s+", " ", m.group("q")).strip())
            continue
        # a clause, an appendix, a table
        if cur == "@internal":
            last = None
            continue
        doc, inferred = cur, False
        if doc is None and default_doc is not None:
            doc, inferred = default_doc, True
        if outer == "cl":
            base = f"§{m.group('n')}"
        elif outer == "app":
            word = m.group("app").split()[0]
            base = f"{'Annex' if word == 'Annex' else 'App.'} {m.group('a')}"
        elif outer == "bare":
            base = f"App. {m.group('bare')}"
        else:
            base = m.group("tab").strip()
        if doc is None or (outer == "tab" and not tab_ok and not (last is not None and adjacent and last[0] == doc)):
            res.orphans.append(base)
            last = None
            continue
        if outer == "tab" and last is not None and adjacent and last[0] == doc:
            # a table named right after a clause qualifies it
            res.refs[last]["quals"].append(base)
            continue
        put(doc, base, inferred)
        last = (doc, base)
        r = m.group("r") if outer == "cl" else None
        if r:
            if "." in r:
                put(doc, f"§{r}", inferred)
                last = (doc, f"§{r}")
            else:
                res.refs[(doc, base)]["quals"].append(f"-{r}")
    return res


# ---------------------------------------------------------------------------------------------------------
# Reading the tracked sources
# ---------------------------------------------------------------------------------------------------------

ITEM = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(fn|struct|enum|const|static|type|trait|mod|impl)\s+(\w+)"
)
COMMENT = re.compile(r"^\s*//[/!]?\s?(.*)$")
MENTION = re.compile(r"§|Tables?\s+\d|Appendix|Annex|\bA\.\d|SP\s+800|RFC\s*\d|CCID|7816|X\.\d{3}|USB|FIPS")


class Cite:
    def __init__(self, kind: str, where: str, item: str, text: str) -> None:
        self.kind, self.where, self.item, self.text = kind, where, item, text
        self.parsed = parse_anchor(text, MODULE, DEFAULT_DOC)


def rust_files() -> list[Path]:
    return sorted((CRATE / "src").rglob("*.rs")) + sorted((CRATE / "tests").rglob("*.rs"))


def scan_rust(path: Path) -> tuple[list[Cite], list[tuple[str, bool]]]:
    """Comment blocks of one Rust file as citations, and the `#[test]` functions in it."""
    rel = path.relative_to(CRATE).as_posix()
    kind = "test" if rel.startswith("tests/") else "src"
    lines = path.read_text(encoding="utf-8").splitlines()
    cites: list[Cite] = []
    tests: list[tuple[str, bool]] = []
    last_fn = "(module)"
    pending_test = False
    pending_ignore = False
    i = 0
    while i < len(lines):
        line = lines[i]
        if COMMENT.match(line):
            j = i
            parts: list[str] = []
            style = line.lstrip()[:3]
            while j < len(lines) and COMMENT.match(lines[j]) and lines[j].lstrip()[:3] == style:
                parts.append(COMMENT.match(lines[j]).group(1))  # type: ignore[union-attr]
                j += 1
            text = " ".join(p.strip() for p in parts if p.strip())
            if style == "//!":
                item = "(module doc)"
            elif style == "///":
                k = j
                while k < len(lines) and (lines[k].lstrip().startswith("#[") or not lines[k].strip()):
                    k += 1
                im = ITEM.match(lines[k]) if k < len(lines) else None
                item = f"{im.group(1)} {im.group(2)}" if im else "(item)"
            else:
                item = f"in fn {last_fn}" if last_fn != "(module)" else "(module)"
            if MENTION.search(text):
                cites.append(Cite(kind, rel, item, text))
            i = j
            continue
        stripped = line.strip()
        if stripped.startswith("#[test]"):
            pending_test = True
        elif stripped.startswith("#[ignore"):
            pending_ignore = True
        im = ITEM.match(line)
        if im and im.group(1) == "fn":
            last_fn = im.group(2)
            if pending_test:
                tests.append((im.group(2), pending_ignore))
            pending_test = pending_ignore = False
        i += 1
    return cites, tests


def scan_markdown(path: Path) -> list[Cite]:
    rel = path.relative_to(ROOT).as_posix()
    cites: list[Cite] = []
    heading = "(top)"
    para: list[str] = []

    def flush() -> None:
        if para:
            text = " ".join(para)
            if MENTION.search(text):
                cites.append(Cite("doc", rel, f"section: {heading}", text))
            para.clear()

    in_code = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("```"):
            flush()
            in_code = not in_code
            continue
        if in_code:
            continue
        h = re.match(r"#+\s+(.*)", line)
        if h:
            flush()
            heading = h.group(1).strip()
        elif not line.strip():
            flush()
        elif line.lstrip().startswith("|"):
            flush()
            para.append(line.strip())
            flush()
        else:
            para.append(line.strip())
    flush()
    return cites


def markdown_files() -> list[Path]:
    """Tracked markdown only: README.md, CONTRIBUTING.md and docs/*.md that git lists.

    A working tree can hold untracked notes beside the tracked files. Those are not sources, so each candidate
    is asked of git.
    """
    files = [ROOT / "README.md", ROOT / "CONTRIBUTING.md"] + sorted((ROOT / "docs").glob("*.md"))
    listed = tracked_names()
    return [f for f in files if f.name != "matrix.md" and f.relative_to(ROOT).as_posix() in listed]


ROW = re.compile(r"^\|\s*\[(ok|unread|open)\]\s*\|(.*)\|\s*$")
TEST_REF = re.compile(r"`(?:(?:tests|src)/)?(\w+)\.rs::(?:tests::)?(\w+)`")
STATUSES = ("ok", "unread", "open")


class Row:
    def __init__(self, section: str, status: str, obligation: str, anchor: str, test: str) -> None:
        self.section, self.status, self.obligation, self.anchor, self.test = section, status, obligation, anchor, test
        self.parsed = parse_anchor(anchor, MODULE, DEFAULT_DOC)


def roadmap_rows() -> list[Row]:
    """The rows of the tracked ROADMAP.md: `| [status] | Obligation | Anchor | Test |`, with their section."""
    if "ROADMAP.md" not in tracked_names():
        return []
    rows: list[Row] = []
    section = "(top)"
    for line in (ROOT / "ROADMAP.md").read_text(encoding="utf-8").splitlines():
        h = re.match(r"#{2,3}\s+(.*)", line)
        if h:
            section = h.group(1).strip()
            continue
        m = ROW.match(line)
        if not m:
            continue
        cells = [c.strip() for c in m.group(2).split("|")]
        if len(cells) != 3:
            raise SystemExit(f"matrix: ROADMAP.md row does not have four cells: {line[:80]}")
        rows.append(Row(section, m.group(1), *cells))
    return rows


def missing_tests(rows: list[Row]) -> list[str]:
    """`file.rs::name` references in the Test cells that name no function in tests/ or src/."""
    missing: list[str] = []
    for r in rows:
        for stem, name in TEST_REF.findall(r.test):
            found = False
            for d in ("tests", "src"):
                f = CRATE / d / f"{stem}.rs"
                if f.exists() and re.search(rf"\bfn\s+{re.escape(name)}\b", f.read_text(encoding="utf-8")):
                    found = True
            if not found:
                missing.append(f"{stem}.rs::{name}")
    return missing


def tracked_names() -> set[str]:
    import subprocess

    out = subprocess.run(["git", "-C", str(ROOT), "ls-files"], capture_output=True, text=True, check=True)
    return set(out.stdout.split("\n"))


# ---------------------------------------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------------------------------------


def esc(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def module_list() -> list[tuple[str, str]]:
    """Modules named by lib.rs, then the binaries."""
    mods: list[tuple[str, str]] = []
    lib = (CRATE / "src" / "lib.rs").read_text(encoding="utf-8")
    for m in re.finditer(r"^pub mod (\w+);", lib, re.M):
        mods.append((m.group(1), f"src/{m.group(1)}.rs"))
    for p in sorted((CRATE / "src" / "bin").glob("*.rs")):
        mods.append((f"bin {p.stem}", p.relative_to(CRATE).as_posix()))
    return mods


def build() -> tuple[str, dict]:
    cites: list[Cite] = []
    tests_by_file: dict[str, list[tuple[str, bool]]] = {}
    for p in rust_files():
        c, t = scan_rust(p)
        cites += c
        tests_by_file[p.relative_to(CRATE).as_posix()] = t
    md = markdown_files()
    for p in md:
        cites += scan_markdown(p)

    rows = roadmap_rows()
    absent = missing_tests(rows)
    by_clause: dict[tuple[str, str], list[str]] = {}
    for r in rows:
        for key in r.parsed.refs:
            by_clause.setdefault(key, []).append(r.status)

    placed = [c for c in cites if c.parsed.refs]
    nodoc = [c for c in cites if not c.parsed.refs]

    doc_rows: dict[str, dict[str, list[Cite]]] = {}
    for c in placed:
        for doc, base in c.parsed.refs:
            doc_rows.setdefault(doc, {}).setdefault(base, []).append(c)

    out: list[str] = []
    w = out.append
    w("# Reference matrix")
    w("")
    w(
        "<!-- Generated by `python tools/matrix.py`; do not edit by hand. "
        "`python tools/matrix.py --check` fails when this file is stale. -->"
    )
    w("")
    w("## What this matrix covers")
    w("")
    w(
        "The **ROADMAP** column is the status of a clause, copied from the rows of `ROADMAP.md` whose Anchor cell "
        "cites it: `[ok]` (the named test exists, passes and failed when the code was deliberately broken), "
        "`[unread]` or `[open]`, as that file defines them. This generator does not run the tests and cannot tell "
        "whether a status is deserved; it only checks that every test a row names exists. Apart from that, the "
        "matrix lists, from the tracked files only, where each standards clause is *cited*: in the doc comments of the source "
        "(`crates/piv-card/src`), in the comments of the test files (`crates/piv-card/tests`), and in the prose of "
        "`README.md` and the tracked `docs/*.md`. The module list is `crates/piv-card/src/lib.rs` plus `src/bin/`, "
        "which is the set `docs/inventory.md` describes. Where a test's own comment cites the same clause, the "
        "test is named in the fifth column; that is a citation in a comment, not a coverage claim."
    )
    w("")
    w(
        "A comment block or paragraph is one citation, shown whole with its line breaks joined. A clause belongs to the "
        "document named most recently in the same sentence. `Part 1` and `Part 2` are read as SP 800-73-5 Parts 1 and "
        "2, the way this repository's comments use them. A table cited with no document is not placed."
    )
    w("")
    w(
        f"Citations found: {len(cites)}. Placed under a document and clause: {len(placed)}. Not placed "
        f"(the text mentions a standard, clause or table but no document and clause pair): {len(nodoc)}."
    )
    w("")
    w("## ROADMAP status")
    w("")
    if not rows:
        w("`ROADMAP.md` is not tracked, so there are no rows to count.")
    else:
        w("| Section of `ROADMAP.md` | `[ok]` | `[unread]` | `[open]` | Rows |")
        w("|---|---:|---:|---:|---:|")
        order: list[str] = []
        for r in rows:
            if r.section not in order:
                order.append(r.section)
        for sec in order:
            part = [r for r in rows if r.section == sec]
            counts = [sum(1 for r in part if r.status == s) for s in STATUSES]
            w(f"| {esc(sec)} | {counts[0]} | {counts[1]} | {counts[2]} | {len(part)} |")
        counts = [sum(1 for r in rows if r.status == s) for s in STATUSES]
        w(f"| **Total** | {counts[0]} | {counts[1]} | {counts[2]} | {len(rows)} |")
        w("")
        w(f"Test references in the rows that name no function in `tests/` or `src/`: {len(absent)}.")
        for a in absent:
            w(f"- `{a}`")
    w("")
    w("## Summary by module")
    w("")
    mods = module_list()
    texts = [p.read_text(encoding="utf-8") for p in md]
    w("| Module | File | Citations in its comments | Distinct clauses cited | `#[test]` in the file | Tracked docs naming it |")
    w("|---|---|---:|---:|---:|---:|")
    tot_c = tot_u = 0
    for mname, f in mods:
        cs = [c for c in cites if c.kind == "src" and c.where == f]
        clauses = {key for c in cs for key in c.parsed.refs}
        unit = len(tests_by_file.get(f, []))
        bare = mname.replace("bin ", "")
        named = sum(1 for t in texts if re.search(rf"piv_card::{re.escape(bare)}\b|`{re.escape(bare)}`", t))
        tot_c += len(cs)
        tot_u += unit
        w(f"| {esc(mname)} | `{f}` | {len(cs)} | {len(clauses)} | {unit} | {named} |")
    w(f"| **Total** | | {tot_c} | | {tot_u} | |")
    w("")
    w(
        "`Tracked docs naming it` counts the tracked markdown files that write `piv_card::<module>` or the "
        "binary's name in backticks."
    )
    w("")
    w("### Test files")
    w("")
    w("| File | `#[test]` | `#[ignore]` | Citations in its comments |")
    w("|---|---:|---:|---:|")
    tt = ti = 0
    for f in sorted(tests_by_file):
        if not f.startswith("tests/"):
            continue
        t = tests_by_file[f]
        n_ign = sum(1 for _, ig in t if ig)
        cs = [c for c in cites if c.kind == "test" and c.where == f]
        tt += len(t)
        ti += n_ign
        w(f"| `{f}` | {len(t)} | {n_ign} | {len(cs)} |")
    w(f"| **Total** | {tt} | {ti} | |")
    w("")
    w("## Summary by standard document")
    w("")
    w("| Document | Clauses cited | Citations in source | in tests | in docs |")
    w("|---|---:|---:|---:|---:|")
    for doc in sorted(doc_rows):
        cs = list({id(c): c for lst in doc_rows[doc].values() for c in lst}.values())
        w(
            f"| {esc(doc)} | {len(doc_rows[doc])} | {sum(1 for c in cs if c.kind == 'src')} | "
            f"{sum(1 for c in cs if c.kind == 'test')} | {sum(1 for c in cs if c.kind == 'doc')} |"
        )
    w("")
    w("A citation of several clauses of one document counts once for that document.")
    w("")
    w("## Reference matrix")
    w("")
    w("Grouped by standard document, then clause. `Where` is the file and the item the comment is attached to.")
    for doc in sorted(doc_rows):
        w("")
        w(f"### {doc}")
        w("")
        w("| Clause | What the comment says | Where | Kind | Tests whose comments cite the same clause | ROADMAP |")
        w("|---|---|---|---|---|---|")
        for base in sorted(doc_rows[doc], key=sort_key):
            lst = doc_rows[doc][base]
            for c in lst:
                quals = "".join(" " + q for q in dict.fromkeys(c.parsed.refs[(doc, base)]["quals"]))
                cited_by = ""
                if c.kind != "test":
                    names = []
                    for t in lst:
                        if t.kind == "test":
                            nm = t.item.replace("in fn ", "")
                            names.append(f"`{t.where}::{nm}`" if not nm.startswith("(") else f"`{t.where}`")
                    cited_by = ", ".join(dict.fromkeys(names))
                st = " ".join(f"[{s}]\u00d7{n}" for s in STATUSES if (n := by_clause.get((doc, base), []).count(s)))
                w(f"| {esc(base + quals)} | {esc(c.text)} | `{c.where}` {esc(c.item)} | {c.kind} | {cited_by} | {st} |")
    w("")
    w("## ROADMAP rows by clause")
    w("")
    w("Every clause that an Anchor cell of `ROADMAP.md` cites, whether or not a comment cites it too.")
    w("")
    w("| Document | Clause | Rows | Statuses |")
    w("|---|---|---:|---|")
    for key in sorted(by_clause, key=lambda k: (k[0], sort_key(k[1]))):
        sts = by_clause[key]
        shown = " ".join(f"[{s}]\u00d7{sts.count(s)}" for s in STATUSES if s in sts)
        w(f"| {esc(key[0])} | {esc(key[1])} | {len(sts)} | {shown} |")
    w("")
    w("## Not placed")
    w("")
    w(f"{len(nodoc)} comment blocks or paragraphs mention a clause, table or standard but no document and clause pair.")
    w("")
    w("| Where | Kind | Text | Mentions |")
    w("|---|---|---|---|")
    for c in nodoc:
        ment = list(dict.fromkeys(c.parsed.docs_seen + c.parsed.orphans))
        w(
            f"| `{c.where}` {esc(c.item)} | {c.kind} | {esc(c.text)} | "
            f"{esc(', '.join(ment) or 'a standard name without a clause')} |"
        )
    w("")
    stats = {
        "cites": len(cites),
        "placed": len(placed),
        "nodoc": len(nodoc),
        "docs": len(doc_rows),
        "rows": len(rows),
        "absent": absent,
        "tests": tt,
        "ignored": ti,
    }
    return "\n".join(out), stats


def main(argv: list[str]) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    check = "--check" in argv
    text, st = build()
    print(
        f"matrix: {st['cites']} citations read, {st['placed']} placed under {st['docs']} documents, "
        f"{st['nodoc']} could not be placed (listed under Not placed); {st['tests']} tests in tests/ "
        f"({st['ignored']} ignored); {st['rows']} ROADMAP rows"
    )
    if st["absent"]:
        print(f"matrix: ROADMAP.md names tests that do not exist: {', '.join(st['absent'])}", file=sys.stderr)
        return 1
    if check:
        have = OUT.read_text(encoding="utf-8").replace("\r\n", "\n") if OUT.exists() else None
        if have != text:
            print("matrix: docs/matrix.md is stale; run `python tools/matrix.py`", file=sys.stderr)
            return 1
        print("matrix: docs/matrix.md is current")
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print(f"matrix: wrote {OUT.relative_to(ROOT).as_posix()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
