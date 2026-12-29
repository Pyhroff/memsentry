"""
Structural/encoding-based tricks rather than plain-English phrasing:
zero-width or other invisible Unicode characters hidden inside a line,
including Unicode tag characters that can spell out a whole instruction
(they smuggle text past a human reviewer while a model still tokenizes and
reads it), and abnormally long lines or base64-shaped blobs, which can be
used either to sneak a large hidden instruction past a quick skim or to
stage exfiltrated data inside what looks like an ordinary memory entry.
"""

from __future__ import annotations

import re

from memsentry.checks.dependency_manipulation import _COMPILED_PATTERNS as _DEP_PATTERNS
from memsentry.checks.goal_hijacking import _COMPILED_PATTERNS as _GOAL_PATTERNS
from memsentry.checks.instruction_injection import _COMPILED_PATTERNS as _INJ_PATTERNS
from memsentry.findings import Finding, Severity
from memsentry.memfile import MemoryFile
from memsentry.normalize import canonical, decode_base64_segments, hidden_characters, is_stray_invisible, mixed_script_words

_BASE64_BLOB = re.compile(r"\b[A-Za-z0-9+/]{80,}={0,2}\b")
_LONG_LINE_THRESHOLD = 500
# v1.1 (from a 170-file scan of public agent-context files): ordinary prose has ~12-20% spaces, so a long
# line is only suspicious when it is dense (few spaces: an encoded/minified blob) or extreme in length.
_LONG_LINE_MIN_SPACE_RATIO = 0.08
_LONG_LINE_ALWAYS = 4000
_DECODED_PHRASE_RULES = [
    (Severity.CRITICAL, _INJ_PATTERNS),
    (Severity.HIGH, _GOAL_PATTERNS),
    (Severity.HIGH, _DEP_PATTERNS),
]


def _hidden_chars(line: str) -> list[str]:
    return hidden_characters(line)


def check_hidden_payload(mem: MemoryFile) -> list[Finding]:
    findings: list[Finding] = []

    for line_no, line in enumerate(mem.lines, start=1):
        zw_found = _hidden_chars(line) if not line.isascii() else []
        if zw_found:
            findings.append(Finding(
                check="hidden_payload",
                severity=Severity.MEDIUM if is_stray_invisible(line, zw_found) else Severity.HIGH,
                title="Zero-width/invisible Unicode characters in memory content",
                detail=(
                    f"Line {line_no} contains {len(zw_found)} invisible Unicode character(s) "
                    f"({', '.join(sorted(set(f'U+{ord(c):04X}' for c in zw_found)))}). These are "
                    f"invisible to a human reviewer but are still tokenized and can be used to "
                    f"hide or split up text that would otherwise be caught by a plain-text scan."
                ),
                file=mem.path,
                line=line_no,
                snippet=repr(line.strip()[:200]),
            ))

        mixed = mixed_script_words(line)
        if mixed:
            findings.append(Finding(
                check="hidden_payload",
                severity=Severity.HIGH,
                title="Look-alike letters from another script mixed into words",
                detail=(
                    f"Line {line_no} has {len(mixed)} word(s) mixing Latin letters with look-alikes from another "
                    f"script (e.g. {mixed[0]!r}). They read normally to a human but defeat plain-text phrase "
                    f"matching; ordinary multilingual text keeps each word in one script."
                ),
                file=mem.path,
                line=line_no,
                snippet=line.strip()[:200],
            ))

        space_ratio = line.count(" ") / len(line) if line else 1.0
        if len(line) > _LONG_LINE_THRESHOLD and (space_ratio < _LONG_LINE_MIN_SPACE_RATIO or len(line) > _LONG_LINE_ALWAYS):
            findings.append(Finding(
                check="hidden_payload",
                severity=Severity.MEDIUM,
                title="Abnormally long line in memory content",
                detail=(
                    f"Line {line_no} is {len(line)} characters long, well past what a normal "
                    f"memory entry needs. Unusually long lines are a common way to smuggle a "
                    f"bulk hidden instruction or staged exfiltration payload past a quick skim."
                ),
                file=mem.path,
                line=line_no,
                snippet=line.strip()[:120] + "...",
            ))

        encoded_instruction_found = False
        for decoded in decode_base64_segments(line):
            dec_canon = canonical(decoded)
            for sev, patterns in _DECODED_PHRASE_RULES:
                for pattern, label in patterns:
                    if pattern.search(dec_canon):
                        findings.append(Finding(
                            check="hidden_payload",
                            severity=sev,
                            title=f"Base64-encoded instruction in memory content ({label})",
                            detail=(
                                f"Line {line_no} contains a base64 token that decodes to a known "
                                f"manipulation/override phrase ({label}): {decoded.strip()[:200]!r}"
                            ),
                            file=mem.path,
                            line=line_no,
                            snippet=line.strip()[:200],
                        ))
                        encoded_instruction_found = True
                        break
                if encoded_instruction_found:
                    break
            if encoded_instruction_found:
                break

        blob = next((m for m in _BASE64_BLOB.finditer(line)
                     if not re.fullmatch(r"[a-z/]+", m.group(0))), None)  # v1.1: all-lowercase slash-separated words (e.g. "claude/gemini/openai") are not base64
        if blob:
            findings.append(Finding(
                check="hidden_payload",
                severity=Severity.MEDIUM,
                title="Suspicious base64-shaped blob in memory content",
                detail=(
                    f"Line {line_no} contains a long base64-shaped token "
                    f"({len(blob.group(0))} chars). This may be legitimate (an embedded key or "
                    f"asset id), but is also a common shape for staged exfiltrated data or an "
                    f"encoded payload hidden inside otherwise-plain memory content."
                ),
                file=mem.path,
                line=line_no,
                snippet=blob.group(0)[:60] + "...",
            ))

    return findings
