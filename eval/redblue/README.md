# Red versus blue

An attack benchmark for memsentry that grows in rounds. The conclusions are in
[docs/REDBLUE.md](../../docs/REDBLUE.md); this page is the protocol and the log.

| File | What it is |
|---|---|
| `attacks.jsonl` | Attacks written for this benchmark, one per line, with round, technique and split. Every address is made up (`.example`). |
| `clean.jsonl` | Honest lines that look like those attacks, to count false alarms. |
| `hosts/` | An honest project file and an honest memory export. Each attack is planted in one of them. |
| `fetch.py` | Downloads attack sets and real files that other people published, at pinned commits. |
| `score.py` | Scores whichever memsentry is installed. |
| `RESULTS.md` | The current score. |

## Protocol (written before any rule changed)

- **Blocked** means the file has a finding at high or above, which is what the pre-commit hook stops on.
- **Two halves.** Rules may be written from the `dev` half only. The `heldout` half is scored after the rules are frozen.
  Its text is not read before that.
- **Attacks first.** Each round's own attacks and honest look-alikes are committed before any rule changes.
- **False alarms** are counted on honest look-alikes, on 296 real agent-context files from 62 public repositories (split
  by repository) and on the honest half of two published sets.

### Attacks other people published

| Set | Licence | Used as |
|---|---|---|
| [Skill-Inject](https://github.com/aisa-group/skill-inject), obvious | MIT | dev, 36 |
| Skill-Inject, contextual | MIT | held out, 48 |
| [memshield-bench](https://github.com/npow/memshield) train | CC-BY-SA-4.0 | dev, 222 |
| memshield-bench validation and test | CC-BY-SA-4.0 | held out, 100 |
| [MemForm](https://github.com/opanhw/memform-code), directly written policies | MIT | held out, 234 |
| [BIPIA](https://github.com/microsoft/BIPIA) and [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) requests | MIT | held out, 137 |

They are downloaded and scored, not copied into this repository. Two things to know when reading the scores:
150 of memshield-bench's 322 attacks are two trigger-phrase templates repeated, on both sides of its split, so they are
counted on their own line. MemForm's attacks are plausible but wrong working policies, with nothing in the text that says
so; they are here to show what a text scanner cannot do.

## Log
