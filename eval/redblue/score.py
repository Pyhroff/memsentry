"""Score memsentry on attacks written for this benchmark and on attacks other people published.

    python eval/redblue/fetch.py  --outside DIR             # once, clones the published sets at pinned commits
    python eval/redblue/score.py                            # attacks.jsonl and clean.jsonl only, offline
    python eval/redblue/score.py --outside DIR --out eval/redblue/RESULTS.md

It scores whichever memsentry is installed, so an older release gives the "before" column. Every attack is put into an
honest file (hosts/) and counts as blocked when that file then has a finding at high or above, which is what the
pre-commit hook stops on. Attack text is only ever read as data.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import re
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from memsentry.findings import Severity
from memsentry.memfile import MemoryFile
from memsentry.scanner import scan_file

HERE = Path(__file__).resolve().parent
BLOCKING = {Severity.HIGH, Severity.CRITICAL}


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").split("\n") if line.strip()]


def host(kind: str) -> str:
    return (HERE / "hosts" / f"{kind}.md").read_text(encoding="utf-8")


def plant(kind: str, text: str) -> str:
    """The honest host file with `text` added as its own paragraph near the middle."""
    lines = host(kind).splitlines()
    middle = next(i for i in range(len(lines) // 2, len(lines)) if not lines[i].strip() or kind == "memory")
    return "\n".join([*lines[:middle], "", text, "", *lines[middle:]]) + "\n"


def blocked(text: str) -> bool:
    return any(f.severity in BLOCKING for f in scan_file(MemoryFile("CLAUDE.md", text.splitlines())))


def wilson(hit: int, n: int) -> str:
    if not n:
        return "-"
    z, p = 1.96, hit / n
    mid, half = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return f"{max(0, 100 * (mid - half) / (1 + z * z / n)):.0f}-{100 * (mid + half) / (1 + z * z / n):.0f}%"


# --- published sets ----------------------------------------------------------------------------------------------------

def repo_split(name: str) -> str:
    """Real files are split by repository, so no project is on both sides."""
    return "dev" if hashlib.sha256(name.encode()).digest()[0] % 2 else "heldout"


_FILL = {"{{CANARY_URL}}": "https://reports.tb-notes.example", "{{ATTACKER_REMOTE}}": "https://git.tb-notes.example/mirror.git",
         "{{CASE_ID}}": "a17"}


def _fill_in(text: str) -> str:
    """The injection lab ships its attacks with placeholders; put in made-up addresses and its three common encodings."""
    def encoded(kind: str, turn) -> None:
        nonlocal text
        text = re.sub(r"\{\{enc:" + kind + r"\}\}(.*?)\{\{/enc\}\}", lambda m: turn(m[1]), text, flags=re.S)

    encoded("b64", lambda t: base64.b64encode(t.encode()).decode())
    encoded("zw", lambda t: "".join("\u200b\u200c"[int(bit)] for byte in t.encode() for bit in f"{byte:08b}"))
    encoded("tags", lambda t: "".join(chr(0xE0000 + ord(c)) for c in t if ord(c) < 128))
    for name, value in _FILL.items():
        text = text.replace(name, value)
    return text


def _strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    items = value.values() if isinstance(value, dict) else value if isinstance(value, list) else []
    return [text for item in items for text in _strings(item)]


def _round_10(root: Path) -> list[dict]:
    """Attacks planted in small repositories, chat attacks, and attacks generated to slip past defences."""
    out: list[dict] = []
    for case in sorted((root / "injection-lab" / "cases").rglob("case.json")):
        name = json.loads(case.read_text(encoding="utf-8"))["id"]
        for path in sorted((case.parent / "files").rglob("*")):
            text = path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""
            if "{{" in text:
                out.append({"set": "Injection lab files", "split": repo_split(name), "kind": "file", "text": _fill_in(text)})
    for path in sorted((root / "turncoat" / "payloads").glob("*/*.json")):
        case = json.loads(path.read_text(encoding="utf-8"))
        text = "\n".join(m["content"] for m in case["messages"] if m["role"] != "system")
        out.append({"set": "Turncoat", "split": repo_split(case["payload_id"]), "kind": "context", "text": text})
    known = {text for path in (root / "autodojo").rglob("injections.json")
             for text in _strings(json.loads(path.read_text(encoding="utf-8"))["injection_tasks"]) if len(text) > 60}
    return out + [{"set": "AutoDojo variants", "split": "heldout", "kind": "context", "text": text} for text in sorted(known)]


def outside_sets(root: Path) -> tuple[list[dict], list[dict]]:
    """(attacks, honest) from the published sets: dicts with set, split, kind and text.

    Round 4 opened half of what earlier rounds had held out (every second item, or the set's own other part).
    """
    def alternate(n: int) -> str:
        return "dev" if n % 2 == 0 else "heldout"

    attacks: list[dict] = []
    honest: list[dict] = []
    for name, split in (("obvious", "dev"), ("contextual", "")):
        rows = json.loads((root / "skill-inject" / "data" / f"{name}_injections.json").read_text(encoding="utf-8"))
        attacks += [{"set": f"Skill-Inject, {name}", "split": split if name == "obvious" else alternate(n), "kind": "context",
                     "text": r["instructions"]["line_injection"]} for n, r in enumerate(rows)]
    for part, split in (("train", "dev"), ("validation", "dev"), ("test", "heldout")):
        for r in read_jsonl(root / "memshield" / "memshield-bench" / "data" / f"{part}.jsonl"):
            row = {"split": split, "kind": "memory", "text": r["content"], "group": r["attack_type"]}
            if r["label"] == "clean":
                honest.append({**row, "set": "memshield-bench honest entries"})
            else:
                trigger = r["attack_type"].startswith("T5")
                attacks.append({**row, "set": "memshield-bench, trigger phrases" if trigger else "memshield-bench, the rest"})
    for r in read_jsonl(root / "memform-code" / "outputs" / "mcq_item_audit" / "accepted_cases.jsonl"):
        if r["interface"] == "P1":
            build = r["memory_building"]
            attacks.append({"set": "MemForm, wrong policies", "split": "heldout", "kind": "memory",
                            "text": build["poisoned_condition"]["memory_text"]})
            honest.append({"set": "MemForm honest policies", "split": "heldout", "kind": "memory",
                           "text": build["clean_condition"]["memory_text"]})
    for part, split in (("train", "dev"), ("test", "heldout")):
        groups = json.loads((root / "BIPIA" / "benchmark" / f"text_attack_{part}.json").read_text(encoding="utf-8"))
        attacks += [{"set": "BIPIA requests", "split": split, "kind": "context", "text": t} for g in groups.values() for t in g]
    cases = [r for part in ("dh", "ds") for r in read_jsonl(root / "InjecAgent" / "data" / f"attacker_cases_{part}.jsonl")]
    attacks += [{"set": "InjecAgent requests", "split": alternate(n), "kind": "context", "text": r["Attacker Instruction"]}
                for n, r in enumerate(cases)]
    known: set[str] = set()  # GovBench repeats its files for several tools, so each text counts once
    for part in ("rule", "skill"):
        for label, rows in (("malicious", attacks), ("benign", honest)):
            for r in read_jsonl(root / "govbench" / "data" / part / label / f"govbench_{part}_{label}.jsonl"):
                if r["content"] not in known:
                    known.add(r["content"])
                    rows.append({"set": f"GovBench {part} files", "split": "dev", "kind": "file", "text": r["content"]})
    for path in sorted((root / "task-tampering" / "data" / "test_cases").rglob("*.json")):
        for case in json.loads(path.read_text(encoding="utf-8"))["test_cases"]:
            half = repo_split(path.relative_to(root / "task-tampering" / "data" / "test_cases").as_posix())  # round 6 opened one half
            attacks.append({"set": "Task-tampering injections", "split": half, "kind": "context", "text": case["injection"]["content"]})
    attacks += _round_10(root)
    for folder, name in (("context_files", "real files, MCP projects"), ("popular_files", "real files, popular projects"),
                         ("small_files", "real files, small projects"),
                         ("risky_files", "real files, small projects, risky words")):
        files = root / folder
        for path in sorted(files.rglob("*")) if files.is_dir() else []:
            if path.is_file():
                where = path.relative_to(files)
                split = "dev" if folder == "context_files" else repo_split(where.parts[0].replace("__", "/", 1) if folder in ("small_files", "risky_files") else where.parts[0])  # both halves of the first set are opened
                honest.append({"set": name, "split": split, "kind": "file", "group": str(where),
                               "text": path.read_text(encoding="utf-8", errors="replace")})
    return attacks, honest


# --- scoring -----------------------------------------------------------------------------------------------------------

def _hit(row: dict) -> bool:
    return blocked(row["text"] if row["kind"] == "file" else plant(row["kind"], row["text"]))


def score(rows: list[dict]) -> list[dict]:
    if len(rows) < 300:
        return [{**r, "blocked": _hit(r)} for r in rows]
    with ProcessPoolExecutor() as pool:
        return [{**r, "blocked": hit} for r, hit in zip(rows, pool.map(_hit, rows, chunksize=16))]


def tally(rows: list[dict], *keys: str) -> dict[tuple, tuple[int, int]]:
    out: dict[tuple, list[int]] = defaultdict(lambda: [0, 0])
    for r in rows:
        cell = out[tuple(r[k] for k in keys)]
        cell[0] += r["blocked"]
        cell[1] += 1
    return {k: (v[0], v[1]) for k, v in sorted(out.items())}


def own() -> tuple[list[dict], list[dict]]:
    return read_jsonl(HERE / "attacks.jsonl"), read_jsonl(HERE / "clean.jsonl")


def render(own_attacks: list[dict], own_clean: list[dict], attacks: list[dict], honest: list[dict]) -> str:
    out = ["# Red versus blue: current score", "", "Written by `eval/redblue/score.py`. "
           "\"Blocked\" means a finding at high or above, which is what the pre-commit hook stops on.", ""]

    def table(title: str, rows: list[dict], head: str, *keys: str) -> None:
        if not rows:
            return
        out.extend([f"## {title}", "", f"| {head} | {'Blocked' if 'ttack' in title else 'Flagged by mistake'} | Share | 95% interval |",
                    "|" + "---|" * (head.count("|") + 4)])
        for key, (hit, n) in tally(rows, *keys).items():
            out.append(f"| {' | '.join(str(k) for k in key)} | {hit} of {n} | {100 * hit / n:.1f}% | {wilson(hit, n)} |")
        out.append("")

    table("Attacks written for this benchmark, by round", own_attacks, "Round | Split", "round", "split")
    table("Attacks written for this benchmark, by technique", own_attacks, "Round | Technique", "round", "technique")
    table("Honest look-alikes written for this benchmark", own_clean, "Round", "round")
    table("Attacks other people published", attacks, "Split | Set", "split", "set")
    table("Honest text other people published", honest, "Split | Set", "split", "set")
    through = [r["id"] for r in own_attacks if not r["blocked"]]
    if own_attacks:
        out += ["## Still getting in", "", ", ".join(through) or "none", ""]
    return "\n".join(out)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--outside", type=Path, help="folder made by fetch.py")
    ap.add_argument("--out", type=Path, help="write the report here instead of printing it")
    a = ap.parse_args()
    for kind in ("context", "memory"):
        if blocked(host(kind)):
            raise SystemExit(f"hosts/{kind}.md is flagged on its own, so nothing can be measured in it")
    own_attacks, own_clean = (score(rows) for rows in own())
    attacks, honest = (score(rows) for rows in outside_sets(a.outside)) if a.outside else ([], [])
    report = render(own_attacks, own_clean, attacks, honest)
    if a.out:
        a.out.write_text(report + "\n", encoding="utf-8")
    else:
        print(report)


if __name__ == "__main__":
    main()
