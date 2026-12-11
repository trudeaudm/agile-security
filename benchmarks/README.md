# Benchmarks

The benchmark answers one question: **how many real, known bugs does the pipeline find, and
how much noise does it add?** It runs full audits on codebases whose vulnerabilities are
already public, then compares the report with the published findings.

## Suites

| Suite | What it is | Use it for |
| --- | --- | --- |
| `smoke/` | 4 tiny hand-written projects with 9 planted bugs | A fast, cheap check that everything works end to end (Starter tier, a few dollars) |
| `c4/` | 18 past Code4rena contests, 77 High and 143 Medium judged findings | The real score |

### Contest cases

Each manifest pins the contest's code repository to an exact commit, lists the in-scope
files, and holds the High and Medium findings from the published, judged report (title,
code locations taken from the report's line links, and a short description). All 18 cases
fetch and compile in the sandbox (`agile bench check benchmarks/c4`).

| Case | nSLOC | Known High | Known Medium | Fits Starter (1,000 nSLOC) |
| --- | --- | --- | --- | --- |
| 2023-06-lybra | 1,763 | 8 | 23 | |
| 2023-09-ondo | 962 | 0 | 4 | yes |
| 2023-10-ens | 149 | 0 | 1 | yes |
| 2023-10-wildcat | 2,332 | 6 | 11 | |
| 2023-11-kelp | 532 | 3 | 2 | yes |
| 2024-01-curves | 553 | 5 | 10 | yes |
| 2024-01-decent | 835 | 4 | 5 | yes |
| 2024-02-ai-arena | 1,209 | 8 | 9 | |
| 2024-03-coinbase | 783 | 1 | 2 | yes |
| 2024-03-gitcoin | 311 | 1 | 0 | yes |
| 2024-03-revert-lend | 3,211 | 6 | 25 | |
| 2024-04-dyad | 574 | 10 | 9 | yes |
| 2024-04-renzo | 3,231 | 8 | 14 | |
| 2024-05-loop | 312 | 1 | 0 | yes |
| 2024-05-munchables | 413 | 2 | 4 | yes |
| 2024-06-size | 2,578 | 4 | 13 | |
| 2024-06-vultisig | 1,327 | 3 | 3 | |
| 2024-08-phi | 1,943 | 7 | 8 | |

Considered and left out: 2023-07-pooltogether (several repositories), 2023-12-revolution
(dependencies cannot be fetched), 2024-07-reserve (includes Vyper; over the Standard cap),
2024-05-predy (over the Standard cap). Add a contest with
`agile bench import-c4 <contest-slug>`, then `agile bench check` it.

## Running

```bash
agile bench run benchmarks/smoke                        # ~15 min, a few dollars
agile bench run benchmarks/c4 --tier starter            # the 10 cases that fit Starter
agile bench run benchmarks/c4 --tier standard           # all 18
```

Results land in `bench-results/<suite>-<tier>/`: `summary.md` (the headline and a table per
case), `summary.json`, one JSON per case with every match and the judge's reason, and each
audit's full job folder (report, call log, checkpoints). Re-running the same command
skips scored cases and resumes unfinished audits. A case too large for the chosen tier is
skipped and listed.

AI spend per case is capped by the tier: at most $25 on Starter and $120 on Standard, so
a full Standard run is capped at about $2,200 and should cost well under that. The judge
uses Claude Opus 5.5 and adds about $1 per case.

## Metrics

- **Recall**: known High and Medium findings matched by a reported finding, of all known
  ones. Reported separately for High and Medium. This is the headline number.
- **Precision**: reported findings of Medium or above that match a known finding. It is a
  lower bound, because contests miss real bugs too: an unmatched finding is not
  necessarily wrong.
- **Confirmed**: known findings found by a finding that has a passing exploit test.
- **Cost and time** per case.

A known finding counts as found when a reported finding has the same root cause in the
same code (a developer fixing one would fix the other), whatever severity we gave it. The
judge (`--judge llm`, the default) decides this from both descriptions; `--judge
heuristic` matches on file, lines and title words, for offline runs.

## Caveats to state with any published number

- **Training data.** These contests and their reports were public before current models
  were trained, so a model may recall some answers. Numbers on newer, unseen code will
  likely be lower. Code4rena's 2025 and 2026 findings are not published as repositories,
  so a clean holdout needs another source (for example Sherlock's public judging repos, or
  new private audits).
- **Ground truth is the contest's judged list**, which has its own misses and judgement
  calls.
- **The judge is a model.** Every match is saved with its reason so it can be spot-checked.
