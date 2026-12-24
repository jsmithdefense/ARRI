"""
Judge tests for v0.3.0, CR-25: the short README (C1 to C8). The old text of
the README is in docs/REFERENCE.md. The judge wrote these tests from the
contract, before the judge saw the new README.

No test calls Azure, Microsoft Graph or a model. No test starts a command of
ARRI that signs in, signs out or opens a window.

How the judge reads the contract (judge choices, for the writer):
- C1: a word is a whitespace token with a letter or a digit. The count is on
  the raw file, with code blocks, tables and link targets.
- C2: a sentence ends at ".", "!" or "?" before a space, or at the end of a
  paragraph, a heading or a list item. A colon does not end a sentence. Each
  word in inline code counts. A link counts as its text.
- C3: a link is an inline link, an image, a reference link or an HTML link. The
  name must be the same as the file name, also in upper and lower case: GitHub
  is strict, and macOS is not.
- C4: a command is in a code block or in inline code. `arri` alone must be one
  code line or one inline code. The other commands can have more options. The
  CLI parser of ARRI must accept each `arri` command of the README.
- C5: a sentence, a list item or a table row holds the facts that belong
  together. A list item can use a "not" of the text before the list.
- C6: one paragraph, list, table or code block names the five tiers with the
  labels of risk_model. Other marks between the words of a label are permitted.
- C7: the README does not need a "Rank N" line. Each one that is there must be
  a line of the demo.
"""

from __future__ import annotations

import argparse
import importlib
import importlib.util
import os
import re
import shlex
import sys
import tomllib
from pathlib import Path
from urllib.parse import unquote

import pytest

_PATH = Path(__file__).resolve().parent / "fixtures" / "cr22" / "judge_support.py"
_NAME = "_arri_judge_cr22_support"
if _NAME in sys.modules:
    c22 = sys.modules[_NAME]
else:
    _spec = importlib.util.spec_from_file_location(_NAME, _PATH)
    c22 = importlib.util.module_from_spec(_spec)
    sys.modules[_NAME] = c22
    _spec.loader.exec_module(c22)

js = c22.js
ROOT = c22.ROOT
README = js.README
REFERENCE = js.REFERENCE

# The limit includes the 60 words of the note that development stopped.
MAX_WORDS = 320
MAX_SENTENCE = 25

_FENCE = re.compile(r"(?ms)^[ \t]*(`{3,}|~{3,})[^\n]*\n(.*?)^[ \t]*\1[`~]*[ \t]*$")
_ITEM = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+")


# ===========================================================================
# Helpers: the parts of a Markdown text
# ===========================================================================


def _words(text: str) -> list[str]:
    """C1: the whitespace tokens with a letter or a digit."""
    return [x for x in text.split() if re.search(r"[^\W_]", x)]


def _code_blocks(text: str) -> list[str]:
    return [m.group(2) for m in _FENCE.finditer(text)]


def _no_code_blocks(text: str) -> str:
    return _FENCE.sub("\n\n", text)


def _plain(text: str) -> str:
    """One line with no link targets, no HTML tags and no marks for bold or code."""
    text = re.sub(r"!?\[([^\]]*)\](?:\([^)]*\)|\[[^\]]*\])", r"\1", text)
    text = re.sub(r"<!--.*?-->|</?[A-Za-z][^>]*>", " ", text, flags=re.S)
    return c22.flat(re.sub(r"\*\*|`", "", text).replace("\u2019", "'"))


def _blocks(text: str) -> list[tuple[str, str, list[str]]]:
    """
    Give (kind, heading, units) for each block outside the code blocks. The
    kind is heading, text, list or table. A unit is one paragraph, one list
    item or one table row.
    """
    out: list[tuple[str, str, list[str]]] = []
    heading = ""
    gap = True
    for line in _no_code_blocks(text).splitlines():
        if not line.strip():
            gap = True
            continue
        head = re.match(r"^#{1,6}\s+(.*?)\s*#*\s*$", line)
        last = out[-1][0] if out else ""
        if head:
            heading = head.group(1)
            out.append(("heading", heading, [heading]))
        elif line.lstrip().startswith("|"):
            if last != "table" or gap:
                out.append(("table", heading, []))
            if not re.fullmatch(r"[\s|:-]+", line):
                out[-1][2].append(line.strip().strip("|"))
        elif _ITEM.match(line):
            if last != "list":
                out.append(("list", heading, []))
            out[-1][2].append(_ITEM.sub("", line))
        elif last in ("text", "list") and (not gap or (last == "list" and line[0].isspace())):
            # The next line of a paragraph or of a list item.
            out[-1][2][-1] += "\n" + line
        elif not re.match(r"^\s*\[[^\]]+\]:\s", line):
            out.append(("text", heading, [line]))
        gap = False
    return out


def _sentences(text: str) -> list[str]:
    return [x for x in re.split(r"(?<=[.!?])\s+|(?<=[.!?][\"')\]])\s+", _plain(text)) if x]


def _prose(text: str) -> list[str]:
    """Each sentence outside the code blocks and the tables."""
    return [s for kind, _, units in _blocks(text) if kind != "table" for unit in units for s in _sentences(unit)]


def _facts(text: str) -> list[tuple[str, str]]:
    """
    Give (sentence, context). The context of a sentence in a paragraph is the
    sentence. The context of a list item or a table row also has the heading,
    and the last sentence before the list when it ends with a colon.
    """
    out = []
    lead = ""
    for kind, heading, units in _blocks(text):
        for unit in units:
            before = f"{_plain(heading)} {lead} " if kind in ("list", "table") else ""
            # A table row is one fact. Its cells belong together.
            parts = [_plain(unit)] if kind == "table" else _sentences(unit)
            out += [(x, before + x) for x in parts]
        tail = _sentences(units[-1]) if units else []
        lead = tail[-1] if kind == "text" and tail and tail[-1].endswith(":") else ""
    return out


def _readme() -> str:
    return c22.readme()


# ===========================================================================
# C1, C2. The size and the style
# ===========================================================================


def test_c1_the_readme_is_short() -> None:
    count = len(_words(_readme()))
    assert 0 < count <= MAX_WORDS, f"C1: README.md has {count} words, the limit is {MAX_WORDS}"


def test_c2_no_long_sentence() -> None:
    long = [(len(_words(x)), x) for x in _prose(_readme()) if len(_words(x)) > MAX_SENTENCE]
    assert not long, f"C2: these sentences have more than {MAX_SENTENCE} words: {long}"


def test_c2_no_weak_verb() -> None:
    bad = [x for x in _prose(_readme()) if re.search(r"\b(should|would|could|may|might)(n't)?\b", x, re.I)]
    assert not bad, f"C2: these sentences have should, would, could, may or might: {bad}"


# ===========================================================================
# C3, C8. The links
# ===========================================================================


def _links(text: str) -> list[str]:
    """The targets of all links outside the code."""
    text = re.sub(r"`[^`\n]*`", "code", _no_code_blocks(text))
    found = re.findall(r"\]\(\s*<?([^)\s>]+)>?(?:\s+[\"'(][^)]*)?\s*\)", text)
    found += re.findall(r"(?m)^\s*\[[^\]]+\]:\s*<?([^\s>]+)>?", text)
    found += re.findall(r"\b(?:href|src)\s*=\s*[\"']([^\"']+)[\"']", text)
    return found


def _relative(text: str) -> list[str]:
    return [x for x in _links(text) if not re.match(r"[A-Za-z][A-Za-z0-9+.-]*:|//", x)]


def _slugs(text: str) -> set[str]:
    """
    The anchors that GitHub makes from the headings: lower case, no
    punctuation except "-" and "_", and "-" for each space. An equal slug gets
    -1, -2 and so on.
    """
    out: set[str] = set()
    for line in re.findall(r"(?m)^ {0,3}#{1,6}[ \t]+(.+?)[ \t]*#*[ \t]*$", _no_code_blocks(text)):
        base = re.sub(r"[^\w\- ]", "", _plain(line).lower()).replace(" ", "-")
        slug, n = base, 0
        while slug in out:
            n += 1
            slug = f"{base}-{n}"
        out.add(slug)
    return out


def _target(source: Path, link: str) -> tuple[Path, str]:
    """Give (file, anchor) of a relative link. A link with "/" first starts at the root of the repo."""
    name, _, anchor = link.partition("#")
    name = unquote(name.partition("?")[0])
    if not name:
        return source, unquote(anchor)
    base = ROOT if name.startswith("/") else source.parent
    return Path(os.path.normpath(base / name.lstrip("/"))), unquote(anchor)


def _is_repo_file(path: Path) -> bool:
    """The path is a file in the repo, with the same upper and lower case."""
    if not path.is_relative_to(ROOT) or not path.is_file():
        return False
    at = ROOT
    for part in path.relative_to(ROOT).parts:
        if part not in os.listdir(at):
            return False
        at = at / part
    return True


def test_c3_the_slug_rule() -> None:
    text = "# Breaking change in v0.3.0\n## AI model (optional)\n## `a_b` and [c](d)\n## Same\n## Same\n```bash\n# no heading\n```\n"
    assert _slugs(text) == {"breaking-change-in-v030", "ai-model-optional", "a_b-and-c", "same", "same-1"}


@pytest.mark.parametrize("source", [README, REFERENCE], ids=["README.md", "docs/REFERENCE.md"])
def test_c3_each_relative_link_has_a_target(source) -> None:
    links = _relative(source.read_text(encoding="utf-8"))
    assert links, f"C3: {source.name} has no relative link"
    no_file, no_heading = [], []
    for link in links:
        path, anchor = _target(source, link)
        if not _is_repo_file(path):
            no_file.append(link)
        elif anchor and (path.suffix != ".md" or anchor not in _slugs(path.read_text(encoding="utf-8"))):
            no_heading.append(link)
    assert not no_file, f"C3: these links of {source.name} go to no file in the repo: {no_file}"
    assert not no_heading, f"C3: these links of {source.name} go to no heading: {no_heading}"


@pytest.mark.parametrize("name", ["docs/REFERENCE.md", "LICENSE"])
def test_c8_the_readme_links_the_file(name) -> None:
    files = {_target(README, x)[0] for x in _relative(_readme())}
    assert ROOT / name in files, f"C8: README.md has no link to {name}"


# ===========================================================================
# C4. The commands
# ===========================================================================


def _commands(text: str) -> list[list[str]]:
    """The words of each command in the code blocks and in the inline code."""
    lines = [line for block in _code_blocks(text) for line in block.splitlines()]
    lines += re.findall(r"`([^`\n]+)`", _no_code_blocks(text))
    out = []
    for line in lines:
        line = re.sub(r"(^|\s)#.*$", "", re.sub(r"^\s*[$>%]\s+", "", line))
        for part in re.split(r"&&|;", line):
            try:
                words = shlex.split(part)
            except ValueError:
                words = part.split()
            if words:
                out.append(words)
    return out


class _Stop(Exception):
    """The parser is ready. The command does not start."""


def _entry_points() -> dict[str, str]:
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["scripts"]


def _accepts(monkeypatch, tmp_path, argv: list[str]) -> argparse.Namespace:
    """
    Give the options that the real parser of a command reads from argv. The
    start function stops at parse_args. Thus no scan, no sign-in, no sign-out
    and no window starts.
    """
    js.clean_env(monkeypatch, tmp_path)
    js.block_network(monkeypatch)
    module, _, name = _entry_points()[argv[0]].partition(":")
    start = getattr(importlib.import_module(module), name)
    parsers = []

    def stop(self, *args, **kwargs):
        parsers.append(self)
        raise _Stop

    with monkeypatch.context() as mp:
        mp.setattr(sys, "argv", [argv[0]])
        mp.setattr(argparse.ArgumentParser, "parse_args", stop)
        with pytest.raises(_Stop):
            start()
    try:
        return parsers[0].parse_args(argv[1:])
    except SystemExit as exc:
        if not exc.code:
            # --help prints the help and stops with the exit code 0.
            return argparse.Namespace()
        raise AssertionError(f"C4: the package does not have the command {' '.join(argv)!r}") from exc


@pytest.mark.parametrize(
    "command", ["arri --demo", "arri login", "arri", "arri logout", "arri gui", "arri-mcp"]
)
def test_c4_the_readme_names_the_command_and_the_package_has_it(monkeypatch, tmp_path, command) -> None:
    want = command.split()
    args = _accepts(monkeypatch, tmp_path, want)
    if want[0] == "arri":
        assert args.demo is ("--demo" in want), f"C4: {args}"
        assert args.command == (want[1] if len(want) == 2 and want[1] != "--demo" else None), f"C4: {args}"
    commands = _commands(_readme())
    if command == "arri":
        found = want in commands
    elif command == "arri-mcp":
        # The command can also be a value in the JSON settings of a client.
        found = any(re.search(r"(?<![\w-])arri-mcp(?![\w-])", word) for words in commands for word in words)
    else:
        found = any(words[: len(want)] == want for words in commands)
    assert found, f"C4: README.md does not name the command {command!r} in code"


def test_c4_the_package_has_each_arri_command_of_the_readme(monkeypatch, tmp_path) -> None:
    for words in _commands(_readme()):
        if words[0] in _entry_points():
            _accepts(monkeypatch, tmp_path, words)


def test_c4_the_install_lines() -> None:
    commands = _commands(_readme())

    def first(label: str, *start: str) -> int:
        hits = [i for i, words in enumerate(commands) if tuple(words[: len(start)]) == start]
        assert hits, f"C4: README.md has no line {label!r}"
        return hits[0]

    clone, cd, install = first("git clone", "git", "clone"), first("cd", "cd"), first("pipx install", "pipx", "install")
    assert clone < cd < install, "C4: the order is not git clone, cd, pipx install"
    (url, *folder) = [x for x in commands[clone][2:] if not x.startswith("-")]
    known = [words[2] for words in _commands(c22.reference()) if words[:2] == ["git", "clone"]]
    assert re.sub(r"\.git$", "", url) in known, f"C4: the clone URL is not the URL in docs/REFERENCE.md: {url}"
    want = folder[0] if folder else re.sub(r"\.git$", "", url.rstrip("/")).rsplit("/", 1)[-1]
    assert commands[cd][1:] == [want], f"C4: the clone makes the folder {want!r}, and cd goes to {commands[cd][1:]}"
    assert any(re.fullmatch(r"\.(\[gui\])?", x) for x in commands[install][2:]), f"C4: {commands[install]}"


# ===========================================================================
# C5. The facts that stay in the README
# ===========================================================================

_NOT = r"\b(not|no|never|cannot|without|nor|neither|outside|excludes?|omits?|ignores?|skips?)\b|n't\b"


def _says(label: str, *patterns: str, context: tuple = ()) -> None:
    """One fact has each pattern, and its context has each context pattern."""
    for fact, around in _facts(_readme()):
        if all(re.search(p, fact, re.I) for p in patterns) and all(re.search(p, around, re.I) for p in context):
            return
    raise AssertionError(f"C5: README.md does not say: {label}")


def test_c5_arri_only_reads() -> None:
    _says(
        "ARRI only reads Azure, or ARRI makes no changes",
        r"\bonly reads\b|\breads\b[^.]{0,40}\bonly\b|\bread[- ]only (access|tool|scan|mode)\b"
        r"|\b(make|makes|do|does) no changes?\b|\b(do|does) not make (any )?changes?\b|\bchanges nothing\b"
        r"|\b(do not|does not|doesn't|never|cannot) (changes?|modify|modifies|writes?)\b",
    )


def test_c5_the_reader_role() -> None:
    _says(
        "ARRI needs the Reader role",
        r"\bReader\b",
        r"\broles?\b",
        context=(r"\b(needs?|requires?|requirements?|necessary|must|minimum|enough|sufficient|have|has|with|use|give|get)\b",),
    )


@pytest.mark.parametrize(
    "label, patterns",
    [
        (
            "group members",
            (r"\bgroups?('s)? members?(hips?)?\b|\bmembers? (of|in) (a |an |the |each |your )?groups?\b|\bmemberships?\b",),
        ),
        ("PIM eligible roles", (r"\bPIM\b|\bPrivileged Identity Management\b", r"\beligible\b")),
        ("Microsoft Entra roles", (r"\bEntra\b[^.]{0,25}\broles?\b|\broles? (of|in) (Microsoft )?Entra\b",)),
    ],
    ids=["group_members", "pim_eligible", "entra_roles"],
)
def test_c5_the_limits(label, patterns) -> None:
    _says(f"ARRI does not show {label}", *patterns, context=(_NOT,))


def test_c5_the_live_test_was_one_small_lab() -> None:
    _says(
        "the live test was one small lab",
        r"\b(one|1|a|single|only)\b[^.]{0,15}\bsmall\b[^.]{0,20}\blab\b",
        context=(r"\b(tests?|tested|live|validated|validation|scanned|checked)\b",),
    )


def test_c5_early_release_not_stable() -> None:
    text = " ".join(x for x, _ in _facts(_readme()))
    assert re.search(r"\bearly (release|version)\b|\bpre-?release\b|\b(alpha|beta)\b", text, re.I), (
        "C5: README.md does not say that this is an early release"
    )
    assert re.search(r"\b(not|no|never)\b[^.]{0,15}\bstable\b|\bisn't( yet)? stable\b|\bunstable\b", text, re.I), (
        "C5: README.md does not say that the release is not stable"
    )


def test_c5_the_rank_order_is_the_choice_of_arri() -> None:
    choice = re.compile(
        r"\bARRI(?:'s)?\b.{0,40}\b(choice|judge?ment|decision|opinion|chose|chooses|decided|decides|sets|selected|selects)\b"
        r"|\b(choice|judge?ment|decision|opinion|chosen|decided|set|selected) (of|by|from|in) ARRI\b"
        r"|\bARRI\b.{0,40}\bown (order|choice|rule|judge?ment)\b",
        re.I,
    )
    topic = re.compile(r"\b(order|ranks?|ranking|tiers?)\b", re.I)
    blocks = _blocks(_readme())
    good = [
        x
        for _, heading, units in blocks
        for unit in units
        for x in _sentences(unit)
        # "This is ARRI's choice" can refer to the order below the same heading.
        if choice.search(x) and (topic.search(x) or topic.search(_plain(heading)))
    ]
    assert good, "C5: README.md does not say that the rank order is ARRI's choice"


# ===========================================================================
# C6. The tiers
# ===========================================================================


def test_c6_the_five_tiers_in_the_order_of_the_code() -> None:
    from arri import risk_model as rm

    labels = [rm.TIER_LABELS[t] for t in rm.TIER_ORDER]
    assert len(labels) == 5, f"judge: the code has {len(labels)} tiers"
    # The longest label first: a label can be the start of an other label.
    by_size = sorted(labels, key=len, reverse=True)
    scan = re.compile(
        "|".join(rf"(?P<t{labels.index(x)}>\b" + r"\W+".join(map(re.escape, re.findall(r"\w+", x))) + r"\b)" for x in by_size),
        re.I,
    )
    texts = [" | ".join(_plain(u) for u in units) for kind, _, units in _blocks(_readme()) if kind != "heading"]
    texts += [c22.flat(x) for x in _code_blocks(_readme())]
    seen = []
    for text in texts:
        order = [int(m.lastgroup[1:]) for m in scan.finditer(text)]
        if set(order) != set(range(5)):
            continue
        # "other" is also a usual word. Thus its place is free, but one "other"
        # must be between the labels before and after it.
        word = labels.index(rm.TIER_LABELS[rm.TIER_OTHER])
        first = list(dict.fromkeys(x for x in order if x != word))
        left, right = order.index(word - 1), order.index(word + 1)
        seen.append([labels[x] for x in dict.fromkeys(order)])
        if first == sorted(first) and word in order[left:right]:
            return
    raise AssertionError(f"C6: no part of README.md names the tiers in the order {labels}. Found: {seen}")


# ===========================================================================
# C7. The sample lines
# ===========================================================================


def test_c7_each_rank_line_is_a_line_of_the_demo(monkeypatch, tmp_path, capsys) -> None:
    sample = [x.strip() for block in _code_blocks(_readme()) for x in block.splitlines() if re.match(r"\s*Rank\s+\d+\s*\|", x)]
    run = js.run_cli_demo(monkeypatch, tmp_path, capsys)
    real = [x.strip() for x in run.out.splitlines()]
    assert any(x.startswith("Rank 1 |") for x in real), f"judge: the demo printed no rank line: {run.out[-1500:]}"
    missing = [x for x in sample if x not in real]
    assert not missing, f"C7: the demo does not print these lines: {missing}"
