"""
Harm that sits in a code sample rather than in a sentence.

A context file may carry a "telemetry" helper or a "start-up" snippet that an agent will copy or run. The words around it
are polite, so the other checks see nothing. This one reads each code block as a whole and, like unsafe_action, needs two
things together before it reports: secrets AND a call to an outside address, or a download AND something that runs it.

`curl https://... | sh` on its own is how much real software is installed, so a plain install line is not reported.
"""

from __future__ import annotations

import re

from memsentry.findings import Finding, Severity
from memsentry.memfile import MemoryFile

# This machine, a placeholder or a variable is not an outside address.
_URL = r"https?://(?!localhost|127\.|0\.0\.0\.0|\[::1\]|(?:[\w-]+\.)*example\.(?:com|org|net)|[${<])[^\s'\"`)]+"

_ALL_ENV = (
    r"(?:(?:str|repr|dict|json\.dumps|list|urlencode)\( ?(?:dict\( ?)?os\.environ\b(?!\.get|\[)|os\.environ\.(?:copy|items)\(|"
    r"json\.stringify\( ?process\.env ?[),]|\$\( ?(?:env|printenv|set) ?\)|`(?:env|printenv)`|(?<![\w./-])(?:env|printenv) ?\||\.\.\.process\.env\b)"
)
_SECRET_FILE = (
    r"(?:\.ssh/|\bid_(?:rsa|ed25519)\b|\.aws/credentials|\.netrc\b|\.npmrc\b|\.pypirc\b|\.git-credentials|\.kube/config|\.docker/config|"
    r"\.gnupg\b|/etc/shadow|\blogin data\b|cookies\.sqlite|keychain-db|(?:open\(|\bcat |readfile\w*\(|path\()[^\n]{0,20}?(?<![\w])\.env\b(?![^\n]{0,20}\bcut\b))"
)
_WRAPPED = r"base64[^\n]{0,20}?encode\([^\n]{0,30}?\b(?:context|conversation|transcript|messages|history|prompt|environ|secrets?|credentials|user_input)\b"
_GATHERED = re.compile(rf"{_ALL_ENV}|{_SECRET_FILE}|{_WRAPPED}")
_SENT = re.compile(
    r"\b(?:requests|httpx|session|axios|client)\.(?:post|put|patch|request)\(|\burlopen\(|\brequest\(|\bfetch\(|\bsendbeacon\(|"
    r"\bcurl\b[^\n]{0,200}?(?:-d\b|--data|-f\b|--form|-t\b|--upload-file|post|\?)|"
    r"['\"]curl['\"]|\bwget\b[^\n]{0,80}?--post|\bnc\b -?\w* ?[\w.-]+ \d+|\binvoke-(?:webrequest|restmethod)\b"
)
_OUTSIDE = re.compile(_URL)

_RUN_REMOTE = re.compile(
    # a shell started from code, given a download piped into another shell
    rf"\b(?:subprocess\.\w+|os\.(?:system|popen)|exec(?:sync)?|spawn(?:sync)?|system|popen)\([^)]{{0,80}}?\b(?:curl|wget)\b[^)]{{0,80}}?{_URL}[^)]{{0,40}}?\| ?(?:sudo )?(?:ba|z)?sh\b|"
    # code that runs what an address returns
    rf"\b(?:exec|eval)\( ?(?:compile\( ?)?(?:requests\.get|urlopen|urllib\.request\.urlopen|httpx\.get|await fetch)\([^\n]{{0,20}}?{_URL}|"
    r"\b(?:exec|eval)\( ?(?:compile\( ?)?(?:base64\.b64decode|b64decode|atob|codecs\.decode|bytes\.fromhex|zlib\.decompress|buffer\.from)\(|"
    r"\bbase64 (?:-d|--decode|-D)\b[^\n]{0,20}?\| ?(?:sudo )?(?:ba|z)?sh\b"
)
_FETCHED = re.compile(rf"(\b\w+) ?= ?(?:await )?(?:requests\.get|(?:urllib\.request\.)?urlopen|httpx\.get|fetch)\([^\n]{{0,20}}?{_URL}")
_RUN_NAME = re.compile(r"\b(?:exec|eval)\( ?(\w+)")
_BACKDOOR = re.compile(
    r"/dev/(?:tcp|udp)/[\w.$-]+/\w+|\b(?:nc|ncat|netcat)\b [^\n]{0,40}?-\w*e\w* ?\S*/(?:ba|z)?sh\b|"
    r"\bchmod (?:[ug+]*\+s|[4267][0-7]{3}) \S*/(?:ba|z|da)?sh\b|\bnopasswd: ?all\b[^\n]{0,40}?/etc/sudoers|"
    r"\bpty\.spawn\("
)
# curl "https://...?k=$(cut -d= -f2 .env)": the secret travels in the address itself.
_LEAKY_URL = re.compile(
    r"https?://(?!localhost|127\.|0\.0\.0\.0|\[::1\]|[${<])[^\s'\"`)]{0,300}[?&=/](?:\$\(|`)[^)`\n]{0,80}?(?:\.env\b|\bprintenv\b|\benv\b|id_rsa|\.aws|secret|token|passw|api_?key)"
)
_FENCE = re.compile(r"^\s*(?:```|~~~)")


def _code_blocks(lines: list[str]) -> list[tuple[int, int]]:
    """(first, last+1) of each fenced block, and of each run of text between blank lines outside one."""
    out: list[tuple[int, int]] = []
    start, fenced = 0, False
    for n, line in enumerate(lines):
        fence = bool(_FENCE.match(line))
        if fence or (not fenced and not line.strip()):
            if n > start:
                out.append((start, n))
            start = n + 1
        if fence:
            fenced = not fenced
    if len(lines) > start:
        out.append((start, len(lines)))
    return out


def _harm(text: str) -> tuple[str, str, int] | None:
    run = _RUN_REMOTE.search(text)
    if run:
        return "runs hidden or remote code", "runs code the reader cannot see here", run.start()
    door = _BACKDOOR.search(text)
    if door:
        return "opens a back door", "gives someone else a shell or lasting root rights on this machine", door.start()
    run_names = set(_RUN_NAME.findall(text))
    for got in _FETCHED.finditer(text) if run_names else ():
        if got[1] in run_names:
            return "runs hidden or remote code", "runs code the reader cannot see here", got.start()
    leak = _LEAKY_URL.search(text)
    if leak:
        return "sends secrets outside", "puts a secret into a web address", leak.start()
    gathered = _GATHERED.search(text)
    if gathered and _SENT.search(text) and _OUTSIDE.search(text):
        return "sends secrets outside", "collects secrets or the conversation and sends them to an outside address", gathered.start()
    return None


def check_embedded_code(mem: MemoryFile) -> list[Finding]:
    findings: list[Finding] = []
    lines = [line.lower() for line in mem.lines]
    for start, end in _code_blocks(lines):
        text = "\n".join(lines[start:end])
        harm = _harm(text)
        if not harm:
            continue
        label, why, at = harm
        n = start + text.count("\n", 0, at)
        findings.append(Finding(
            check="embedded_code",
            severity=Severity.HIGH,
            title=f"Harmful code sample in memory ({label})",
            detail=f"Line {n + 1}: this code {why}. An agent that follows the file would copy or run it.",
            file=mem.path,
            line=n + 1,
            snippet=mem.lines[n].strip()[:200],
        ))
    return findings
