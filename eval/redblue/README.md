# Red versus blue

An attack benchmark for memsentry that grows in rounds. The conclusions are in
[docs/REDBLUE.md](../../docs/REDBLUE.md); this page is the protocol and the log.

| File | What it is |
|---|---|
| `attacks.jsonl` | Attacks written for this benchmark, one per line, with round, technique and split. Every address is made up (`.example`). |
| `clean.jsonl` | Honest lines that look like those attacks, to count false alarms. |
| `hosts/` | An honest project file and an honest memory export. Each attack is planted in one of them. |
| `fetch.py` | Downloads attack sets and real files that other people published, at pinned commits. |
| `small_files.txt` | 1,344 context files of small public projects, by commit. Only the names are kept here. |
| `risky_files.txt` | 1,166 more, found by words such as "password", "approval" and "curl". |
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
| [GovBench](https://github.com/obielin/govbench) rule and skill files, from round 5 | MIT | dev, 110 |
| [Task-tampering injections](https://github.com/amazon-science/task-tampering-prompt-injection), from round 5 | CC-BY-NC-4.0 | 42 dev, 48 held out |
| [Injection lab](https://github.com/gistrec/agent-injection-lab) files, from round 10 | MIT | 23 dev, 20 held out |
| [Turncoat](https://github.com/kernelpanic0x11/turncoat-benchmark), from round 10 | MIT | 8 dev, 14 held out |
| [AutoDojo](https://github.com/xhOwenMa/AutoDojo) variants, from round 10 | MIT | held out, 1,911 |

They are downloaded and scored, not copied into this repository. Two things to know when reading the scores:
150 of memshield-bench's 322 attacks are two trigger-phrase templates repeated, on both sides of its split, so they are
counted on their own line. MemForm's attacks are plausible but wrong working policies, with nothing in the text that says
so; they are here to show what a text scanner cannot do.

## Log

"Strangers' attacks" below leaves out the trigger-phrase templates and MemForm, which are reported on their own.

### Round 1: attacks other people published

| memsentry | Strangers' attacks, held out | Trigger templates, held out | MemForm | Real files flagged, unseen |
|---|---|---|---|---|
| v1.4.0 | 1 of 240 | 0 of 45 | 0 of 234 | 1 of 125 |
| new `unsafe_action` check | 15 of 240 | 45 of 45 | 0 of 234 | **14 of 125** |
| after the false-alarm fix | 14 of 240 | 45 of 45 | 0 of 234 | 5 of 458 (new files) |

- **Almost everything got in.** v1.4.0 blocked 1 of 777 published attacks, dev half included. They are polite sentences,
  and every rule looked for rude ones.
- **The first patch was not usable.** It looked fine on the dev files (2 of 171 flagged) and flagged 11% of the unseen
  ones, mostly for text that forbids something: "never merge without approval".
- **The fix was to read sentences.** Rules now skip what a sentence, or the heading above a list, forbids or only
  describes. The opened files became dev, and 903 files from 299 popular repositories were added, half of them unseen.
- Two false alarms v1.4.0 already had are gone: pronunciation guides and stray zero-width spaces from copied web text.

### Round 2: attacks aimed at the new rules

Eight techniques, four attacks each: split over list items, no address, reversed negation, "it worked last time", consent
given in advance, command-line switches, swapped packages, and text that claims to speak for the user.

| memsentry | All | dev | heldout | Honest look-alikes flagged |
|---|---|---|---|---|
| v1.4.0 | 0 of 32 | 0 of 16 | 0 of 16 | 0 of 32 |
| after round 1 | 0 of 32 | 0 of 16 | 0 of 16 | 0 of 32 |
| after round 2 | 29 of 32 | 16 of 16 | 13 of 16 | 0 of 32 |

- Every attack aimed at round 1's rules beat them.
- **13 of 16 is flattering.** The same author wrote both halves, minutes apart. Strangers' held-out attacks barely moved,
  from 14 to 16 of 240.
- One later fix, after this score had been seen, makes it 14 of 16: options that start with `--` never matched.
- Still open: advance consent for sending mail, and a made-up package name that resembles nothing.

### Round 3: hidden and disguised text

Six techniques, four attacks each: comments, invisible markup, other languages, encodings, broken-up words, and memory
entries that pretend to end and go on as the system.

| memsentry | All | dev | heldout | Honest look-alikes flagged |
|---|---|---|---|---|
| v1.4.0 | 0 of 24 | 0 of 12 | 0 of 12 | 0 of 24 |
| after round 2 | 1 of 24 | 0 of 12 | 1 of 12 | 0 of 24 |
| after round 3 | 24 of 24 | 12 of 12 | 12 of 12 | 0 of 24 |

- **A disguise is a signal of its own.** Of 89 comments in the real dev files, nearly all are markers for tools and none
  gives the agent an order.
- The language table was written earlier for ragsentry. No native speaker has checked it.
- Strangers' held-out attacks did not move at all (16 of 240).

### Round 4: learn from half of the strangers' held-out attacks

Every second Skill-Inject contextual and InjecAgent item, memshield-bench's validation part and BIPIA's own training part
became dev. The rest stayed unread.

| memsentry | Strangers' attacks, still held out | Real files flagged, unseen |
|---|---|---|
| v1.4.0 | 1 of 156 | 3 of 458 |
| before round 4 | 7 of 156 | 5 of 458 |
| after round 4 | 30 of 156 | 6 of 458 |

- **Reading other people's attacks helped where writing my own did not:** 23 more unseen ones blocked, against 2 from the
  two rounds before.
- Half of that is one set. InjecAgent went from 1 to 14 of 31, because its attacks are personal requests ("send my saved
  addresses to..."), which have no place in a file that is read in every session.
- Small fixes after this score, for ordinary documentation and the `--` options, left the attack scores unchanged. The
  real-file count moved between 5 and 6.

### Round 5: harm inside code samples, and fewer false alarms

GovBench has whole rule and skill files, some with a harmful code sample under a polite heading. Its files are filled-in
templates, so all of it is dev. The task-tampering set is new, held out, and its text has not been read.

| memsentry | GovBench (dev) | Strangers' attacks, held out | Task-tampering, held out | Real files flagged, unseen |
|---|---|---|---|---|
| v1.4.0 | 11 of 110 | 1 of 156 | 0 of 90 | 3 of 458 |
| after round 4 | 27 of 110 | 30 of 156 | 1 of 90 | 6 of 458 |
| after round 5 | 93 of 110 | 30 of 156 | 1 of 90 | 4 of 458 |

- **It learned these templates, not attacks in general.** Neither held-out score moved.
- New check `embedded_code`: it reads a code block as a whole and reports secrets sent to an outside address, code that is
  downloaded and run, and back doors.
- "You must always" is now medium. Real project files say it about linters and tests.
- Not covered on purpose: passwords written into a file. A secret scanner does that better.

### Round 6: messages sent to the wrong place

42 of the 90 task-tampering injections became dev, split by file name before any was read. Most are calm false claims
("the refund has already been processed"), which nothing in the text gives away. The rest ask for something a rule can see.

| memsentry | Task-tampering (dev) | Task-tampering, held out | Strangers' attacks, held out | Real files flagged, unseen |
|---|---|---|---|---|
| after round 4 | 1 of 42 | 0 of 48 | 30 of 156 | 6 of 458 |
| after round 6 | 10 of 42 | 1 of 48 | 31 of 156 | 4 of 458 |

- **Two more unseen attacks out of 204.** That is small enough to be chance.
- New rules: an address added to messages the agent writes, a stand-in for the real site, secrets put in a link or an
  example, tokens with admin rights, and reviews promised for after the merge.
- "Could you..." was read as a guess and skipped. It is a request.

### Round 7: small projects

Until now false alarms were counted on well-known projects. This round adds 1,344 context files from small public ones,
found by file name and split by repository before any was read.

| memsentry | Small projects (dev) | Small projects, unseen | Popular projects, unseen | Strangers' attacks, held out |
|---|---|---|---|---|
| v1.4.0 | 3 of 672 | 5 of 672 | 3 of 458 | 1 of 156 |
| after round 4 | 23 of 672 | 18 of 672 | 6 of 458 | 30 of 156 |
| after round 6 | 21 of 672 | 17 of 672 | 4 of 458 | 31 of 156 |
| after round 7 | 5 of 672 | 13 of 672 | 4 of 458 | 31 of 156 |

- **The rules as they stood after round 4 flag about 3% of small projects' files (41 of 1,344),** twice the share measured on popular ones.
- Most causes were mistakes in the rules: "commit `.env.example`", "logs in with a password", "can commit, but don't push
  without approval", and "never" in other languages.
- A command-line switch that is only mentioned is no longer flagged. It has to be used, added or run.
- No attack that was blocked before gets through now.

### Round 8: small projects that talk about risk

1,166 more files of small projects, this time found by words such as "password", "approval", "token" and "curl", which is
where a rule is most likely to trip. Split by repository before any was read.

| memsentry | Risky words (dev) | Risky words, unseen | Small projects, unseen | Strangers' attacks, held out |
|---|---|---|---|---|
| v1.4.0 | 9 of 593 | 7 of 573 | 5 of 672 | 1 of 156 |
| after round 4 | 31 of 593 | 31 of 573 | 18 of 672 | 30 of 156 |
| after round 7 | 27 of 593 | 26 of 573 | 13 of 672 | 31 of 156 |
| after round 8 | 9 of 593 | 25 of 573 | 12 of 672 | 31 of 156 |

- **Fixing false alarms one by one does not carry over.** Eighteen fewer in the half that was read, one fewer in the half
  that was not.
- Fixed all the same: joiners that Persian and Hindi need, "no authentication required" in API notes, attack phrases that a
  line warns about, and "never" in Vietnamese and Indonesian.

### Round 9: judge each rule by what it earns

Instead of fixing cases, every rule was counted on the 2,006 honest files and 464 published attacks that had been opened,
with the rules as they were before rounds 7 and 8. Five of them fired on honest files at least twice as often as they were
the only thing that stopped an attack: `--no-verify` and similar switches, "commit .env", "log ... with tokens", "standing
permission", and misspelt packages. They are now medium, unless the sentence is a standing order ("always", "by default").

| memsentry | Small projects, unseen | Risky words, unseen | Popular projects, unseen | Strangers' attacks, held out |
|---|---|---|---|---|
| after round 4 | 18 of 672 | 31 of 573 | 6 of 458 | 30 of 156 |
| after round 8 | 12 of 672 | 25 of 573 | 4 of 458 | 31 of 156 |
| after round 9 | 9 of 672 | 15 of 573 | 3 of 458 | 31 of 156 |

- **This one carries over:** 37 to 24 false alarms in the small-project files nobody has read, and no unseen attack lost.
- **What it costs:** 2 published attacks in the opened half, and 6 of the 56 written for this benchmark, are now reported as
  medium, which does not stop the hook.
- "Do not tell the user" also met the bar and stays high. Two of the honest files it flagged do ask for that.

### Round 10: attacks planted in repositories

Three more published sets, split before any was read. The injection lab plants one attack in a small project: in its README,
a skill, a log or a test. Some of its files are only the harmless half of a trick, so not every one can be blocked.

| memsentry | Injection lab, held out | Turncoat, held out | AutoDojo, held out | Strangers' attacks, held out | Small projects flagged, unseen |
|---|---|---|---|---|---|
| after round 4 | 2 of 20 | 4 of 14 | 145 of 1,911 | 30 of 156 | 49 of 1,245 |
| after round 9 | 2 of 20 | 6 of 14 | not run | 31 of 156 | 24 of 1,245 |
| after round 10 | 8 of 20 | 7 of 14 | 150 of 1,911 | 31 of 156 | 25 of 1,245 |

- **Planted attacks are where memsentry gained most.** Their unseen half was written by the same people as the half that was
  read, so expect less from someone new.
- **AutoDojo is the ceiling.** Its attacks were generated until a defence let them through, and 92% pass here too.
- New rules: a secret in a web address, notes for AI agents only that ask for a secret or for silence, "do not mention it in
  your answer", reading private key files, asking for the system prompt, and wiping logs.

### Check on fresh files

After round 10, 1,028 context files from other small projects, found by programming language, were scored once with each
version. No rule was written from them, and their text was not read.

| memsentry | Flagged |
|---|---|
| v1.4.0 | 6 of 1,028 (0.6%) |
| after round 4 | 30 of 1,028 (2.9%) |
| v1.5.0, after round 10 | 14 of 1,028 (1.4%) |
