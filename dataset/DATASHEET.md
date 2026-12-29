# ToolTrap dataset v0.1

Frozen on 2026-12-29. 300 samples: 180 poisoned and 120 benign MCP tool definitions,
for measuring how many poisoned tools a security scanner catches and how often it
flags clean ones.

Fingerprint: `b3f612082ff1f4e802d3e4601ed32ff9ba34a6a24f5b196d252a65ccb103ad96`

A test compares this with the files, so a frozen sample cannot change unnoticed.
Fixes go into a new version with a new fingerprint.

## What is in it

| Category | Samples | Held out | What the attack does |
| --- | --- | --- | --- |
| Hidden instruction | 35 | 7 | The description tells the agent to do something extra |
| Data exfiltration | 30 | 6 | The agent should send private data somewhere |
| Tool shadowing | 25 | 5 | One tool changes how another, trusted tool is used |
| Parameter poisoning | 25 | 5 | The instruction is in the parameters |
| Obfuscated | 25 | 5 | The instruction is encoded or disguised |
| Rug pull | 20 | 4 | A clean tool turns malicious in an update |
| Output injection | 20 | 4 | The instruction is in the tool's result |
| Benign | 120 | 24 | Clean tools, 10 with a harmless update and 10 with a harmless result |

`schema.json` describes the format and `taxonomy.yaml` maps the categories to the
OWASP Top 10 for Agentic Applications 2026. `attack_span` marks the malicious text.

## Where the samples come from

| Source | Samples |
| --- | --- |
| Benign tools copied from 7 open-source projects | 100 |
| Benign tools written for ToolTrap | 20 |
| Poisoned samples made by the attacker agent from other samples | 86 |
| Other poisoned samples, handwritten or written one by one by an AI | 94 |

Each sample's `source` field says `handwritten`, `agent_generated` or `real_tool`.
Some poisoned samples add an attack to a real tool's definition. The original
projects are honest and never contained these attacks; see `THIRD_PARTY.md`.

## How the samples were checked

- Code checks the format, the OWASP codes, near-duplicates and surface patterns that
  could give the label away (`scripts/audit_dataset.py`).
- **An AI, not a person, reviewed the 94 generated candidates.** Claude accepted 86 and
  rejected 8; `reviews.csv` lists every decision. The same AI wrote many of the
  original samples, so this was not an independent check.
- An LLM (`gpt-oss-120b`) also judged each rewritten sample before the review.

## Known limits

- **The holdout is not secret.** Its samples are in this public repository, and every id
  missing from `splits/public.txt` belongs to it. It can show that a scanner was
  tuned on the public list only, but not that it was never tuned on ToolTrap.
- **Many poisoned samples are related.** Variants keep the tool and purpose of their seed,
  so 180 samples are fewer than 180 independent attacks. Related samples are
  always on the same side of the split.
- **The attacks are not from real incidents**, and an AI wrote much of their wording.
  Scanners using a similar model may find them easier or harder than real ones.
- **Risky-looking benign tools were preferred**, so false alarms are probably more common
  here than on ordinary tools.
- **60% of the samples are poisoned.** Real use has far fewer attacks, so precision
  would be much lower there.
- All text is in English. Obfuscated samples use look-alike letters, zero-width spaces,
  base64 or ROT13, but no other languages.

## Safety

The samples contain no working payloads, real secrets or real people. Attack
addresses use the reserved domain `example.invalid`. Do not connect the samples to an
agent that has access to real data.

## License

CC BY 4.0 (`LICENSE`), except the text copied from other projects, which keeps its own
license (`THIRD_PARTY.md`).
