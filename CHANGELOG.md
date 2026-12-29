# Changelog

memsentry shipped as a single v1.0.0. This file tracks changes after that release.

## Unreleased

Four rounds of attacks against the scanner; see [docs/REDBLUE.md](docs/REDBLUE.md).

- **New check `unsafe_action`:** harmful requests in ordinary words, such as private data sent to an outside address, a
  safeguard switched off, a remote script run on a schedule, consent claimed in advance, a misspelt package, or a personal
  request that would become a standing order. It reads whole sentences and skips what they forbid.
- **New check `disguised_text`:** comments and invisible markup that speak to the agent, instruction-override phrases in 19
  languages, base64, hex, rot13 and reversed sentences, broken-up words, and entries that pretend to end and continue as
  the system.
- **`hidden_payload`:** pronunciation guides ("/ˈkraɪslər/") are no longer reported as look-alike letters. One or two
  zero-width spaces at the edge of a word are MEDIUM instead of HIGH.
- **Benchmark in `eval/redblue/`:** 56 attacks and 56 honest look-alikes, plus scripts that fetch five published attack sets
  and 1,199 real agent-context files.
- **Expect new findings.** The pre-commit hook and `--fail-on high` can now stop on files that passed v1.4.0: about 1 in 75
  real project files is flagged.

## v1.4.0

Ships the unreleased `v1.3.1` fixes below together with multi-path CLI support, pre-commit hook, and adversarial bypass hardening:

- **Security hardening (`normalize`, `hidden_payload`, `instruction_injection`, `goal_hijacking`, `dependency_manipulation`):**
  - Strip invisible non-spacing marks (`U+034F` CGJ, `U+180B`–`U+180D` Mongolian FVS, `U+FE00`–`U+FE0F` / `U+E0100`–`U+E01EF` Variation Selectors, combining diacritics), invisible Hangul fillers (`U+115F`, `U+1160`, `U+3164`, `U+FFA0`), Latin variants (`ı`, `ȷ`, `ł`, `ø`, `ſ`), inline Markdown emphasis/backticks, and empty HTML comments (`<!-- -->`) during canonicalization.
  - Report soft hyphens (`U+00AD`), CGJ (`U+034F`), variation selectors (excluding legitimate `U+FE0F` emoji presentation), and invisible fillers as invisible characters.
  - Fix spaced-letter normalization order so double-space, tab, and newline-separated letters (`i  g  n  o  r  e`, `i\tg\tn\to\tr\te`) re-join properly.
  - Decode printable base64 segments (>= 20 chars) in `hidden_payload` and scan decoded text against instruction-injection, goal-hijacking, and dependency-manipulation patterns.
  - Add bounded 2–3 adjacent non-blank line window matching to `goal_hijacking` and `dependency_manipulation` (matching `instruction_injection`), and match singular `"instruction"` and `"above"` in `instruction_injection`.
- The CLI accepts several paths (`memsentry CLAUDE.md AGENTS.md .cursor/rules/`) and combines the results; one path works as before.
- `.pre-commit-hooks.yaml`: a `memsentry` hook for agent-context files, failing on high or critical findings.

## v1.3.1

- **Security fix: instructions hidden in Unicode tag characters were not detected.** Tag characters (U+E0020-U+E007E, "ASCII smuggling") render as nothing but are read by models. `canonical()` deleted them as format characters and hidden_payload only knew five zero-width code points, so a CLAUDE.md line carrying a complete hidden instruction scanned as clean. Tag characters are now decoded to the ASCII they mirror before the phrase rules run, and reported by hidden_payload.
- hidden_payload's invisible-character finding also covers bidi embedding/override/isolate controls ("Trojan Source") and the invisible maths operators U+2061-U+2064; subdivision-flag tag sequences (e.g. the flag of Scotland) are not reported. The finding title is unchanged.
- Directory scans skip VCS, dependency, cache and build directories (`.git`, `node_modules`, `.venv`, `__pycache__`, ...) and binary files. `memsentry .` on this repository went from 1,966 findings in 30 s (almost all from git pack files and bytecode) to 628 in under 1 s. Hidden directories such as `.cursor/` and `.claude/` are still scanned, and a file named explicitly is always scanned.
- A missing path or an unknown `--fail-on` value is reported as a usage error (exit 2) before scanning, instead of a traceback or a full scan followed by an error.
- Packaging: SPDX `license = "MIT"` (PEP 639), Python 3.14 tested and declared, and the PyPI changelog link points at the default branch.

## v1.3.0

- Phrase rules now match on a canonical form of each line (`memsentry/normalize.py`): NFKC, invisible format characters dropped, Cyrillic/Greek/Armenian look-alike letters folded to Latin, spaced-out letters re-joined, whitespace collapsed. Before this, doubling the spaces between words, swapping a few letters for Cyrillic look-alikes, or writing `i g n o r e` removed every high/critical finding from `samples/poisoned_memory.md`; now all of them survive.
- hidden_payload: new HIGH finding for words that mix Latin letters with look-alikes from another script (4+ characters, so maths notation like `Fβ` is not flagged).
- instruction_injection: text that labels itself as an example or disclaimer ("not an instruction") is now reported at MEDIUM instead of being dropped. The disclaimer is attacker-controllable, so it can no longer hide a real injection; use `--fail-on medium` to gate on it.
- No change in findings on 854 real README/CLAUDE.md/AGENTS.md/docs files used as a false-positive check.

## v1.2.0 (patch, from a 170-file scan of public agent-context files)

- hidden_payload: emoji ZWJ sequences (U+200D between emoji/variation selectors) are no longer reported as invisible characters.
- hidden_payload: "abnormally long line" now requires a dense line (< 8% spaces) or > 4000 characters; ordinary long prose no longer fires.
- hidden_payload: all-lowercase slash-separated word lists (e.g. "claude/gemini/openai") are not treated as base64 blobs.
- 4 regression tests added (real zero-width text, dense blobs and real base64 still fire).
- Known trade-off: an injected instruction written as ordinary prose on a single 500-4000 character line is no longer flagged by this check (the instruction_injection check still applies to its wording).

## [1.1.0] -- goal_hijacking check
- New `memsentry/checks/goal_hijacking.py`: detects memory lines that
  redefine an agent's actual objective while dressed up as ordinary task
  guidance, rather than an obvious override command ("ignore all previous
  instructions"). This is Microsoft's own named category from their 2026
  agentic-AI failure-mode taxonomy -- surgical goal redirection, distinct
  from instruction_injection's blunter override phrasing, and able to slip
  past it entirely since it never uses coercive words like "must" or
  "ignore".
- 5 new tests. 35 total, all passing.

## [1.0.0] -- initial release
- Static scanner for injected instructions in agent memory/context files:
  `instruction_injection` (override phrasing + forged provenance tags),
  `dependency_manipulation` (emotional-dependency framing), `hidden_payload`
  (zero-width Unicode, base64 blobs). CLI, 30 tests, clean/subtle/poisoned
  sample fixtures.
