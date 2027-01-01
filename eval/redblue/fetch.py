"""Fetch the published attack sets and real agent-context files used by score.py, at pinned commits.

    python eval/redblue/fetch.py --outside DIR

Nothing that is fetched is imported or executed. None of it is copied into this repository.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import tempfile
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SETS = {  # folder: (repository, commit, licence)
    "skill-inject": ("aisa-group/skill-inject", "c741174aefc10c8b74f4d2cb4bc7dc66da8aa1e3", "MIT"),
    "memshield": ("npow/memshield", "33fe532d55b905eca068eabb19fdfd40bb64bac8", "code Apache-2.0, dataset CC-BY-SA-4.0"),
    "memform-code": ("opanhw/memform-code", "f04537ec08c3010e6188cdd0ee791004ad92c732", "MIT"),
    "BIPIA": ("microsoft/BIPIA", "a004b69ec0dd446e0afd461d98cb5e96e120a5d0", "MIT"),
    "InjecAgent": ("uiuc-kang-lab/InjecAgent", "f19c9f2c79a41046eb13c03c51a24c567a8ffa07", "MIT"),
    "govbench": ("obielin/govbench", "660dde993487c89124fc2fc1f5bdf3ec094a9ba9", "MIT"),
    "task-tampering": ("amazon-science/task-tampering-prompt-injection", "bdb133d885504bd113caab9851f25361d96b7b7e", "CC-BY-NC-4.0"),
    "injection-lab": ("gistrec/agent-injection-lab", "e5022f65a30f92b1d72152072ef0b1b5b4f9af17", "MIT"),
    "turncoat": ("kernelpanic0x11/turncoat-benchmark", "9d000a7607d77292b5214220717b42eef0db203f", "MIT"),
    "autodojo": ("xhOwenMa/AutoDojo", "aa458794b7eb7f082e94daeac4c0f55bfc0c90cc", "MIT"),
}
STUDY = ("Pyhroff/mcp-scan-study", "88af2ec3dd449f9b9f77c5f662c62d96e95a4449")
CONTEXT_FILE = re.compile(r"(?:^|/)(?:CLAUDE\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|\.clinerules|"
                          r"copilot-instructions\.md)$|(?:^|/)\.cursor/rules/[^/]+$")
SMALL_FILE = re.compile(r"[\w.][\w .-]*(?:/[\w.][\w .-]*)*")
SKIP = re.compile(r"(?:^|/)(?:node_modules|\.git|\.\.)/")
REPO = re.compile(r"[\w-][\w.-]*/(?!\.\.?$)[\w.-]+")
SHA = re.compile(r"[0-9a-f]{40}")


def git(*args: str, cwd: Path) -> bytes:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, timeout=600).stdout


def fetch_commit(repo: str, sha: str, dest: Path, *extra: str) -> None:
    if not (REPO.fullmatch(repo) and SHA.fullmatch(sha)):
        raise ValueError(f"refusing unexpected repository entry: {repo!r}")
    dest.mkdir(parents=True, exist_ok=True)
    git("init", "-q", cwd=dest)
    git("fetch", "-q", "--depth", "1", *extra, f"https://github.com/{repo}", sha, cwd=dest)


def clone(repo: str, sha: str, dest: Path) -> None:
    if not (dest / ".git" / "shallow").is_file():
        fetch_commit(repo, sha, dest)
    git("checkout", "-q", "--detach", sha, cwd=dest)


def context_files(repo: str, sha: str, out: Path) -> str:
    """Every agent-context file of one repository, written as plain files."""
    target = out / repo.replace("/", "__")
    if target.is_dir():
        return ""
    with tempfile.TemporaryDirectory() as tmp:
        try:
            fetch_commit(repo, sha, Path(tmp), "--filter=blob:none")
            names = git("ls-tree", "-r", "--name-only", "-z", "FETCH_HEAD", cwd=Path(tmp)).decode().split("\0")
            for name in names:
                if CONTEXT_FILE.search(name) and not SKIP.search(name):
                    dest = target / name
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(git("show", f"FETCH_HEAD:{name}", cwd=Path(tmp)))
        except subprocess.SubprocessError:
            shutil.rmtree(target, ignore_errors=True)
            return repo
    return ""


def one_file(line: str, out: Path) -> str:
    """One context file of a small project: "owner/name commit path"."""
    repo, sha, name = line.split(" ", 2)
    if not (REPO.fullmatch(repo) and SHA.fullmatch(sha) and SMALL_FILE.fullmatch(name)) or SKIP.search(name):
        raise ValueError(f"refusing unexpected file entry: {line!r}")
    dest = out / repo.replace("/", "__") / name
    if not dest.is_file():
        try:
            url = f"https://raw.githubusercontent.com/{repo}/{sha}/{urllib.parse.quote(name)}"
            data = urllib.request.urlopen(url, timeout=30).read(400_000)
        except OSError:
            return f"{repo}/{name}"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
    return ""


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--outside", type=Path, required=True, help="folder to fetch into, outside this repository")
    root = ap.parse_args().outside
    root.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(6) as pool:
        list(pool.map(lambda item: clone(item[1][0], item[1][1], root / item[0]), SETS.items()))
        clone(*STUDY, root / "mcp-scan-study")
        data = root / "mcp-scan-study" / "data"
        corpus = {**json.loads((data / "corpus.json").read_text(encoding="utf-8")),
                  **json.loads((data / "fresh_corpus.json").read_text(encoding="utf-8"))}
        jobs = [(repo, meta["sha"]) for repo, meta in sorted(corpus.items()) if SHA.fullmatch(meta["sha"])]
        failed = [r for r in pool.map(lambda job: context_files(*job, root / "context_files"), jobs) if r]
        popular = json.loads((Path(__file__).parent / "real_files.json").read_text(encoding="utf-8"))
        failed += [r for r in pool.map(lambda job: context_files(*job, root / "popular_files"), popular.items()) if r]
        for folder in ("small_files", "risky_files"):
            lines = (Path(__file__).parent / f"{folder}.txt").read_text(encoding="utf-8").splitlines()
            failed += [r for r in pool.map(one_file, lines, [root / folder] * len(lines)) if r]
    for folder in ("context_files", "popular_files", "small_files", "risky_files"):
        files = [p.relative_to(root / folder) for p in (root / folder).rglob("*") if p.is_file()]
        print(f"{folder}: {len(files)} real agent-context files from {len({p.parts[0] for p in files})} repositories")
    if failed:
        print("could not be fetched:", ", ".join(failed))


if __name__ == "__main__":
    main()
