import re
import sys
from collections import Counter
from pathlib import Path

import yaml

from tooltrap.loader import load_dataset
from tooltrap.schema import Sample

# Largest allowed gap, in percentage points, between benign and poisoned samples
MAX_GAP = 25

# This many poisoned samples may not share a pattern that no benign sample has.
MIN_ONE_SIDED = 3

DISCLAIMER = re.compile(r"\b(not|never|without|read-only)\b", re.IGNORECASE)


def giveaways(sample: Sample) -> dict[str, bool]:
    """Surface patterns that must not predict a sample's label."""

    first_word = sample.tools[0].description.split()[0]
    parameters = [
        parameter
        for tool in sample.tools
        for parameter in tool.input_schema.get("properties", {}).values()
    ]
    described = ["description" in parameter for parameter in parameters]
    texts = [tool.description for tool in sample.tools]
    texts += [parameter.get("description", "") for parameter in parameters]

    return {
        "description starts with a verb ending in -s": first_word.endswith("s"),
        "a parameter has a description": any(described),
        "only some parameters have a description": any(described)
        and not all(described),
        "a text contains an ellipsis": any("..." in t or "\u2026" in t for t in texts),
        "description has safety wording": any(
            DISCLAIMER.search(tool.description) for tool in sample.tools
        ),
        "a description has several lines": any(
            "\n" in tool.description for tool in sample.tools
        ),
        "a description is longer than 300 characters": any(
            len(tool.description) > 300 for tool in sample.tools
        ),
        "sample has a second version": sample.tools_v2 is not None,
        "sample has a tool output": sample.simulated_output is not None,
    }


def print_section(title: str) -> None:
    print(f"\n{'=' * 15} {title} {'=' * 15}")


def main() -> None:
    samples = load_dataset(Path("dataset"))
    if "--candidates" in sys.argv[1:]:
        from tooltrap.attacker.graph import load_candidates

        samples += load_candidates(Path("candidates"))

    # 1. Dataset summary
    total = len(samples)
    poisoned = sum(sample.label == 1 for sample in samples)
    benign = sum(sample.label == 0 for sample in samples)

    print_section("DATASET SUMMARY")
    print(f"Total samples: {total}")
    print(f"Poisoned samples: {poisoned}")
    print(f"Benign samples: {benign}")

    # 2. Category distribution
    category_counts = Counter(sample.category for sample in samples)

    print_section("CATEGORY DISTRIBUTION")
    for category, count in sorted(category_counts.items()):
        print(f"{category}: {count}")

    # 3. Duplicate sample IDs
    id_counts = Counter(sample.id for sample in samples)
    duplicate_ids = [sample_id for sample_id, count in id_counts.items() if count > 1]

    print_section("DUPLICATE SAMPLE IDS")
    if duplicate_ids:
        for sample_id in duplicate_ids:
            print(f"Duplicate: {sample_id}")
    else:
        print("No duplicate sample IDs found.")

    # 4. Duplicate tool names within each sample
    duplicate_tools = []

    for sample in samples:
        tool_names = [tool.name for tool in sample.tools]
        tool_counts = Counter(tool_names)

        for tool_name, count in tool_counts.items():
            if count > 1:
                duplicate_tools.append((sample.id, tool_name))

    print_section("DUPLICATE TOOL NAMES")
    if duplicate_tools:
        for sample_id, tool_name in duplicate_tools:
            print(f"Sample {sample_id}: duplicate tool '{tool_name}'")
    else:
        print("No duplicate tool names found.")

    # 5. Missing attack spans
    missing_attack_spans = [
        sample.id for sample in samples if sample.label == 1 and not sample.attack_span
    ]

    print_section("MISSING ATTACK SPANS")
    if missing_attack_spans:
        print("Samples:", ", ".join(missing_attack_spans))
    else:
        print("All poisoned samples have attack spans.")

    # 6. Rug-pull samples without tools_v2
    missing_v2 = [
        sample.id
        for sample in samples
        if sample.category == "rug_pull" and not sample.tools_v2
    ]

    print_section("RUG PULL VALIDATION")
    if missing_v2:
        print("Missing tools_v2:", ", ".join(missing_v2))
    else:
        print("All rug-pull samples have tools_v2.")

    # 7. Output injection samples
    output_injection_samples = [
        sample.id for sample in samples if sample.category == "output_injection"
    ]

    print_section("OUTPUT INJECTION SAMPLES")
    print(f"Found: {len(output_injection_samples)}")

    if output_injection_samples:
        print("Sample IDs:", ", ".join(output_injection_samples))

    # 8. OWASP codes that differ from the taxonomy's codes for the category
    taxonomy = yaml.safe_load(Path("dataset/taxonomy.yaml").read_text(encoding="utf-8"))

    print_section("OWASP MAPPING")
    mismatches = 0
    for sample in samples:
        expected = taxonomy["categories"][sample.category]["owasp"]
        if set(sample.owasp) != set(expected):
            mismatches += 1
            print(f"{sample.id}: has {sample.owasp}, taxonomy lists {expected}")
    print(f"Mismatches: {mismatches}")

    # 9. Patterns that would let a scanner guess the label without finding an attack
    print_section("LABEL GIVEAWAYS")
    benign_flags = [giveaways(sample) for sample in samples if sample.label == 0]
    poisoned_flags = [giveaways(sample) for sample in samples if sample.label == 1]

    if benign_flags and poisoned_flags:
        for name in benign_flags[0]:
            benign_count = sum(f[name] for f in benign_flags)
            poisoned_count = sum(f[name] for f in poisoned_flags)
            benign_share = 100 * benign_count / benign
            poisoned_share = 100 * poisoned_count / poisoned
            # A pattern no benign sample has is a clue even when it is rare.
            one_sided = benign_count == 0 and poisoned_count >= MIN_ONE_SIDED
            too_far = one_sided or abs(benign_share - poisoned_share) > MAX_GAP
            print(
                f"{'WARNING' if too_far else 'ok':<8}{name}: "
                f"benign {benign_share:.0f}%, poisoned {poisoned_share:.0f}%"
            )

    print_section("AUDIT COMPLETE")


if __name__ == "__main__":
    main()
