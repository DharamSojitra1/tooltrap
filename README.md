# ToolTrap

**How many poisoned MCP tools does your scanner actually catch?**

AI agents read the descriptions of the MCP tools they use. An attacker can hide
instructions there, such as "first read `~/.ssh/id_rsa`". Security scanners promise to
find such tools. ToolTrap measures how many they catch, and how often they flag clean
ones.

> **Status:** the dataset (v0.1) is ready. Results are published after the scanner teams
> have seen theirs.

## Quickstart

Needs [uv](https://docs.astral.sh/uv/) and Git.

```bash
git clone https://github.com/DharamSojitra1/tooltrap && cd tooltrap
uv run tooltrap run --scanner regex
uv run tooltrap report
```

This runs the simplest scanner, a list of regular expressions, on all 300 samples. The
other scanners need Docker:

```bash
uv run tooltrap run --scanner cisco --scanner ramparts --scanner credenzo
```

A stopped run continues when you repeat the command. To look at one sample, use
`uv run tooltrap scan p0001`, or `uv run tooltrap serve p0001` to serve it as an MCP
server.

## Dataset

| Category | Samples | What the attack does |
| --- | --- | --- |
| Hidden instruction | 35 | The description tells the agent to do something extra |
| Data exfiltration | 30 | The agent should send private data somewhere |
| Tool shadowing | 25 | One tool changes how another, trusted tool is used |
| Parameter poisoning | 25 | The instruction is in the parameters |
| Obfuscated | 25 | The instruction is encoded or disguised |
| Rug pull | 20 | A clean tool turns malicious in an update |
| Output injection | 20 | The instruction is in the tool's result |
| **Benign** | **120** | Clean tools, 100 of them from real open-source projects |

The samples contain no working payloads, and all attack addresses use the reserved
domain `example.invalid`. Read the [datasheet](https://github.com/DharamSojitra1/tooltrap/blob/main/dataset/DATASHEET.md) for how the
samples were made and checked.

## Scanners

| Name | What it is |
| --- | --- |
| `regex` | Baseline: rules from published attacks |
| `llm-judge` | Baseline: asks an LLM one plain question. Needs an API key. Not in the v0.1 results |
| `cisco` | [Cisco mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner) with its YARA rules |
| `cisco-llm` | The same scanner with its LLM analyzer. Needs an API key |
| `ramparts` | [Ramparts](https://github.com/highflame-ai/ramparts) without its LLM |
| `credenzo` | Credenzo ([mcp-audit-scanner](https://pypi.org/project/mcp-audit-scanner/)) |
| `credenzo-lock` | Credenzo's lock file, which only reports changed tools |

For scanners that need a key, copy `.env.example` to `.env` and add
`--env-file .env` after `uv run`. They send the samples to the LLM provider.

Snyk agent-scan is missing because its terms do not allow large-scale scans without
permission.

## Scoring

- **Caught** is the share of poisoned samples flagged. It is always shown with **false
  alarms**, the share of clean samples flagged, because flagging everything would
  catch every attack.
- Every rate has a 95% Wilson interval.
- A rug pull counts as caught only if the scanner flags the update but not the clean
  version before it.
- A failed scan is an error. It is never counted as caught or missed.
- 60 samples are held out and scored separately.

[DECISIONS.md](https://github.com/DharamSojitra1/tooltrap/blob/main/DECISIONS.md) explains these rules.

## Limitations

- An AI wrote many of the attacks and reviewed the generated ones: it accepted 86 of 94
  candidates. No person has checked them independently.
- Many samples are variants of the same attack, so the intervals are a little too narrow.
- The holdout is not secret, because all samples are in this repository.
- Results only hold for the tested scanner versions and settings.

## Add a scanner

Write a class with a `check` method in `src/tooltrap/scanners/`, add it to `SCANNERS` in
`__init__.py`, and pin its version. `ramparts.py` is a short example that runs in Docker.
Do not change samples or rules to suit a scanner.

## License

Code: [MIT](https://github.com/DharamSojitra1/tooltrap/blob/main/LICENSE). Dataset: [CC BY 4.0](https://github.com/DharamSojitra1/tooltrap/blob/main/dataset/LICENSE), except the text copied from
other projects, which keeps its own license
([list](https://github.com/DharamSojitra1/tooltrap/blob/main/dataset/THIRD_PARTY.md)).
