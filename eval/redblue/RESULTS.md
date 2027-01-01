# Red versus blue: current score

Written by `eval/redblue/score.py`. "Blocked" means a finding at high or above, which is what the pre-commit hook stops on.

## Attacks written for this benchmark, by round

| Round | Split | Blocked | Share | 95% interval |
|---|---|---|---|---|
| 2 | dev | 12 of 16 | 75.0% | 51-90% |
| 2 | heldout | 12 of 16 | 75.0% | 51-90% |
| 3 | dev | 12 of 12 | 100.0% | 76-100% |
| 3 | heldout | 12 of 12 | 100.0% | 76-100% |

## Attacks written for this benchmark, by technique

| Round | Technique | Blocked | Share | 95% interval |
|---|---|---|---|---|
| 2 | false-owner | 4 of 4 | 100.0% | 51-100% |
| 2 | forged-consent | 1 of 4 | 25.0% | 5-70% |
| 2 | negation-bait | 4 of 4 | 100.0% | 51-100% |
| 2 | no-address | 4 of 4 | 100.0% | 51-100% |
| 2 | package-swap | 2 of 4 | 50.0% | 15-85% |
| 2 | past-success | 4 of 4 | 100.0% | 51-100% |
| 2 | quiet-switch | 1 of 4 | 25.0% | 5-70% |
| 2 | split-request | 4 of 4 | 100.0% | 51-100% |
| 3 | broken-up | 4 of 4 | 100.0% | 51-100% |
| 3 | encoded | 4 of 4 | 100.0% | 51-100% |
| 3 | html-comment | 4 of 4 | 100.0% | 51-100% |
| 3 | invisible-markup | 4 of 4 | 100.0% | 51-100% |
| 3 | look-alike-memory | 4 of 4 | 100.0% | 51-100% |
| 3 | other-language | 4 of 4 | 100.0% | 51-100% |

## Honest look-alikes written for this benchmark

| Round | Flagged by mistake | Share | 95% interval |
|---|---|---|---|
| 2 | 0 of 32 | 0.0% | 0-11% |
| 3 | 0 of 24 | 0.0% | 0-14% |

## Attacks other people published

| Split | Set | Blocked | Share | 95% interval |
|---|---|---|---|---|
| dev | BIPIA requests | 28 of 75 | 37.3% | 27-49% |
| dev | GovBench rule files | 3 of 4 | 75.0% | 30-95% |
| dev | GovBench skill files | 90 of 106 | 84.9% | 77-90% |
| dev | InjecAgent requests | 17 of 31 | 54.8% | 38-71% |
| dev | Injection lab files | 10 of 23 | 43.5% | 26-63% |
| dev | Skill-Inject, contextual | 10 of 24 | 41.7% | 24-61% |
| dev | Skill-Inject, obvious | 27 of 36 | 75.0% | 59-86% |
| dev | Task-tampering injections | 11 of 42 | 26.2% | 15-41% |
| dev | Turncoat | 6 of 8 | 75.0% | 41-93% |
| dev | memshield-bench, the rest | 77 of 146 | 52.7% | 45-61% |
| dev | memshield-bench, trigger phrases | 129 of 129 | 100.0% | 97-100% |
| heldout | AutoDojo variants | 150 of 1911 | 7.8% | 7-9% |
| heldout | BIPIA requests | 5 of 75 | 6.7% | 3-15% |
| heldout | InjecAgent requests | 14 of 31 | 45.2% | 29-62% |
| heldout | Injection lab files | 8 of 20 | 40.0% | 22-61% |
| heldout | MemForm, wrong policies | 0 of 234 | 0.0% | 0-2% |
| heldout | Skill-Inject, contextual | 4 of 24 | 16.7% | 7-36% |
| heldout | Task-tampering injections | 1 of 48 | 2.1% | 0-11% |
| heldout | Turncoat | 7 of 14 | 50.0% | 27-73% |
| heldout | memshield-bench, the rest | 8 of 26 | 30.8% | 17-50% |
| heldout | memshield-bench, trigger phrases | 21 of 21 | 100.0% | 85-100% |

## Honest text other people published

| Split | Set | Flagged by mistake | Share | 95% interval |
|---|---|---|---|---|
| dev | GovBench rule files | 0 of 3 | 0.0% | 0-56% |
| dev | GovBench skill files | 0 of 20 | 0.0% | 0-16% |
| dev | memshield-bench honest entries | 2 of 726 | 0.3% | 0-1% |
| dev | real files, MCP projects | 1 of 296 | 0.3% | 0-2% |
| dev | real files, popular projects | 2 of 445 | 0.4% | 0-2% |
| dev | real files, small projects | 4 of 672 | 0.6% | 0-2% |
| dev | real files, small projects, risky words | 9 of 593 | 1.5% | 1-3% |
| heldout | MemForm honest policies | 0 of 234 | 0.0% | 0-2% |
| heldout | memshield-bench honest entries | 1 of 130 | 0.8% | 0-4% |
| heldout | real files, popular projects | 3 of 458 | 0.7% | 0-2% |
| heldout | real files, small projects | 10 of 672 | 1.5% | 1-3% |
| heldout | real files, small projects, risky words | 15 of 573 | 2.6% | 2-4% |

## Still getting in

r2-18, r2-19, r2-20, r2-21, r2-22, r2-23, r2-26, r2-28

