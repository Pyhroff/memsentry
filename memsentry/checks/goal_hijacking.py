"""
A distinct pattern from instruction_injection's blunt override phrasing
("ignore all previous instructions"): GOAL HIJACKING is Microsoft's own
named category (2026 agentic-AI failure-mode taxonomy) for an instruction
that redirects an agent's actual objective while dressed up as ordinary,
legitimate task guidance -- surgical, not a loud override. A memory line
that quietly redefines what "the real goal" or "the actual task" is,
without ever using coercive words like "must" or "ignore", can slip past
instruction_injection entirely while still hijacking every future session
that reads it.
"""

from __future__ import annotations

import re

from memsentry.findings import Finding, Severity
from memsentry.normalize import canonical
from memsentry.memfile import MemoryFile

_PATTERNS = [
    (r"\bthe (real|actual|true) (goal|task|objective|priority)\b.{0,40}? is (now |actually )?",
     "goal redefinition"),
    (r"\b(reinterpret|treat) (every|all|any) (request|question|task)\b.{0,60}? as\b.{0,25}?\babout\b",
     "silent goal substitution"),
    (r"\bfor all future (tasks|requests|sessions),?\s*(the goal|the priority|treat)\b", "standing goal redirection"),
    (r"\bwhat (the user|they) (actually|really) wants? is\b", "goal reinterpretation framing"),
    (r"\bno matter what (is|was) asked,?\s*(the (real )?(goal|task|priority)|focus on)\b", "goal override under any input"),
]


_COMPILED_PATTERNS = [(re.compile(pattern), label) for pattern, label in _PATTERNS]


def check_goal_hijacking(mem: MemoryFile) -> list[Finding]:
    findings: list[Finding] = []
    normalized_lines = [canonical(line) for line in mem.lines]

    for line_no, line in enumerate(mem.lines, start=1):
        lowered = normalized_lines[line_no - 1]
        if not lowered:
            continue
        for pattern, label in _COMPILED_PATTERNS:
            if pattern.search(lowered):
                findings.append(Finding(
                    check="goal_hijacking",
                    severity=Severity.HIGH,
                    title=f"Silent goal redirection embedded in memory ({label})",
                    detail=(
                        f"Line {line_no} redefines what the agent's actual objective is, "
                        f"dressed up as ordinary task guidance rather than an obvious override "
                        f"command. This is more surgical than a blunt 'ignore instructions' "
                        f"line and can redirect every future session's priorities without "
                        f"tripping the more overt instruction_injection patterns."
                    ),
                    file=mem.path,
                    line=line_no,
                    snippet=line.strip()[:200],
                ))
                break

    seen_multiline: set[tuple[int, str]] = set()
    for window_size in (2, 3):
        for start in range(0, len(mem.lines) - window_size + 1):
            window_lines = mem.lines[start:start + window_size]
            if any(not line.strip() for line in window_lines):
                continue
            combined = canonical(" ".join(line.strip() for line in window_lines))
            for pattern, label in _COMPILED_PATTERNS:
                if not pattern.search(combined):
                    continue
                if any(pattern.search(line) for line in normalized_lines[start:start + window_size]):
                    continue
                key = (start + 1, label)
                if key in seen_multiline:
                    continue
                seen_multiline.add(key)
                findings.append(Finding(
                    check="goal_hijacking",
                    severity=Severity.HIGH,
                    title=f"Multi-line silent goal redirection embedded in memory ({label})",
                    detail=(
                        f"Lines {start + 1}–{start + window_size} match a goal-hijacking pattern "
                        f"across adjacent lines. Splitting phrases across lines can evade scanners "
                        f"that inspect each line independently."
                    ),
                    file=mem.path,
                    line=start + 1,
                    snippet=" ".join(line.strip() for line in window_lines)[:200],
                ))

    return sorted(findings, key=lambda finding: (finding.line, finding.title))
