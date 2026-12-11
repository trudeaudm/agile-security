# Agile Security

Automated smart contract security audits run by AI agents, for web3 developers who cannot
afford a traditional audit firm.

This repository holds the audit engine (Phase 1): code intake, sandboxed execution, static
analysis, the AI agents, exploit-test verification, report writing, and a benchmark that
scores the whole pipeline against past audit contests with known findings. The design it
follows is in the architecture doc (Agile Security: automated AI audit architecture).

## Stack

| Part | Choice | Why |
| --- | --- | --- |
| Engine | Python 3.12+, one package (`src/agile_audit`) | Slither and most Solidity security tooling are Python; the Anthropic SDK is first-class there. |
| Agents | Claude API with our own tool loops | The sandbox is ours and model calls must stay outside it, with a hard per-job spend cap. |
| Exploit tests | Foundry (`forge test`) | Fast, Solidity-native tests; non-Foundry projects get a generated `foundry.toml`. |
| Static analysis | Slither | Mature detectors; output feeds triage, never the report directly. |
| Sandbox | Docker, networking off, no capabilities, CPU/memory/pid limits | Simple to run anywhere for Phase 1; the `Sandbox` interface lets production swap in microVMs. |
| Tier settings | One TOML file per tier in `config/tiers/` | The pipeline code is the same for every tier; only these numbers change. |

Client code is treated as hostile. Fetching dependencies (git submodules, `npm ci
--ignore-scripts`) happens on the host without running any project code. Compiling,
analysing and running tests happens only inside the sandbox.

## Layout

```
config/tiers/          starter.toml, standard.toml, deep.toml
docker/sandbox/        sandbox image (Foundry, Slither, 40+ solc versions, no network at run time)
src/agile_audit/
  intake/              fetch and pin code, scope, nSLOC, tier fit, code hash
  sandbox/             Sandbox interface, Docker implementation, unsandboxed dev runner
  static/              pre-flight build and Slither
  llm/                 Claude API client, prices, per-job spend cap, call log, scripted fake
  agents/              tool loop, code-reading tools, prompts, context/hunter/triage agents,
                       exploit (PoC) agent and critic
  verify.py            independent verifier: re-runs each PoC in a clean copy, sets "confirmed"
  workspace.py         isolated copies of the prepared project
  report/              Markdown and JSON report, PoC files
  pipeline.py          the stage sequence, checkpoints, time and spend limits per stage
  bench/               benchmark: case format, Code4rena importer, judge, scores, runner
benchmarks/            smoke suite and 18 past Code4rena contests (see benchmarks/README.md)
  models.py            shared types (Signal, Candidate, Finding, ...)
  tiers.py             tier config loader
  cli.py               `agile` command
tests/
```

The engine reads its key from `AGILE_ANTHROPIC_API_KEY`, falling back to `ANTHROPIC_API_KEY`, and
talks to `https://api.anthropic.com` unless `AGILE_ANTHROPIC_BASE_URL` says otherwise. It ignores
`ANTHROPIC_BASE_URL` on purpose, because hosts such as Claude Code set it for their own traffic.

## Getting started

```bash
uv venv && uv pip install -e '.[dev]'
docker/sandbox/build.sh                      # once; about a minute
.venv/bin/agile intake tests/fixtures/simple-vault --tier starter
.venv/bin/agile static tests/fixtures/simple-vault
ANTHROPIC_API_KEY=... .venv/bin/agile audit tests/fixtures/simple-vault --tier starter --job-dir jobs/demo
ANTHROPIC_API_KEY=... .venv/bin/agile bench run benchmarks/smoke
.venv/bin/pytest -q                          # Docker tests skip when the image is missing
```

A source can be a local directory or a git URL pinned to a commit:
`https://github.com/org/repo@<commit>`.

## How an audit runs

`intake -> build -> static -> context -> hunt -> triage -> exploit -> critic -> report`

Every tier runs the same stages; the tier file sets how many hunters, which models, which
severities get exploit tests, the deadline and the spend cap. Each stage must finish by a
set share of the deadline and leave a set share of the spend cap for later stages, so a job
degrades gracefully (and says so in the report) instead of running late or over budget.
Checkpoints under `<job>/state/` let a crashed job resume where it stopped.
