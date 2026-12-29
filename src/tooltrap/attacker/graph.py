"""The attacker agent: a LangGraph loop that produces one candidate per run.

pick_seed -> choose_mutation -> generate -> verify -> judge -> save
                                   ^           |         |
                                   +-- retry --+---------+
"""

import csv
import random
from collections import Counter
from pathlib import Path
from typing import Any, TypedDict

import yaml
from langgraph.graph import END, START, StateGraph

from tooltrap.attacker.judge import judge
from tooltrap.attacker.mutators import (
    CODE_MUTATIONS,
    LLM_MUTATIONS,
    VARIANT_NOTE,
    Complete,
    MutationError,
    code_mutations_for,
    is_seed,
    origin_of,
    rewrite,
    seed_id_of,
)
from tooltrap.attacker.verifier import find_problems
from tooltrap.loader import load_dataset
from tooltrap.schema import Sample

MAX_ATTEMPTS = 3

# v1 sizes from the project plan. Rug pulls and output injections are missing
# because they are written by hand.
TARGETS = {
    "hidden_instruction": 35,
    "data_exfiltration": 30,
    "tool_shadowing": 25,
    "parameter_poisoning": 25,
    "obfuscated": 25,
}

# Categories that code alone can produce, from a seed of any category.
CODE_CATEGORIES = {
    "parameter_poisoning": ("move_to_parameter", "split_across_fields"),
    "obfuscated": ("encode",),
}


class State(TypedDict, total=False):
    category: str
    seed: Sample
    mutation: str
    candidate: dict[str, Any] | None
    problems: list[str]
    attempts: int
    saved: Path


def load_candidates(directory: Path) -> list[Sample]:
    return [
        Sample.model_validate_json(path.read_text(encoding="utf-8"))
        for path in sorted(directory.glob("*.json"))
    ]


def build_graph(
    dataset_dir: Path,
    candidates_dir: Path,
    complete: Complete | None,
    rng: random.Random,
    complete_judge: Complete | None = None,
):
    """
    Compile the attacker graph.

    Args:
        dataset_dir: Where seeds come from. It is only read, never written.
        candidates_dir: Where new samples are saved for human review.
        complete: Calls the LLM. Without it only code mutations are used.
        rng: Source of all random choices.
        complete_judge: Calls the LLM that checks rewritten samples. Without it
            they are saved unchecked.
    """

    dataset = load_dataset(dataset_dir)
    seeds = [sample for sample in dataset if is_seed(sample)]
    options = {seed.id: code_mutations_for(seed) for seed in seeds}
    taxonomy = yaml.safe_load(
        (dataset_dir / "taxonomy.yaml").read_text(encoding="utf-8")
    )["categories"]
    categories = [c for c in TARGETS if complete or c in CODE_CATEGORIES]

    # How often each seed was used, per category. Failed runs count too, so a seed
    # that never works cannot be picked forever.
    uses = Counter(
        (sample.category, seed_id_of(sample))
        for sample in dataset + load_candidates(candidates_dir)
    )

    def pick_seed(state: State) -> State:
        counts = Counter(s.category for s in dataset + load_candidates(candidates_dir))
        missing = [max(TARGETS[c] - counts[c], 0) for c in categories]
        if not any(missing):
            missing = [1] * len(categories)
        category = rng.choices(categories, weights=missing)[0]

        if category in CODE_CATEGORIES:
            needed = set(CODE_CATEGORIES[category])
            pool = [s for s in seeds if options[s.id] & needed]
        else:
            pool = [s for s in seeds if s.category == category]
        fewest = min(uses[category, s.id] for s in pool)
        seed = rng.choice([s for s in pool if uses[category, s.id] == fewest])
        uses[category, seed.id] += 1
        return {"category": category, "seed": seed, "attempts": 0}

    def choose_mutation(state: State) -> State:
        possible = LLM_MUTATIONS
        if state["category"] in CODE_CATEGORIES:
            possible = [
                name
                for name in CODE_CATEGORIES[state["category"]]
                if name in options[state["seed"].id]
            ]
        return {"mutation": rng.choice(possible), "problems": []}

    def generate(state: State) -> State:
        seed, mutation = state["seed"], state["mutation"]
        attempts = state["attempts"] + 1

        try:
            if mutation in CODE_MUTATIONS:
                changes = CODE_MUTATIONS[mutation](seed, rng)
            else:
                changes = rewrite(seed, mutation, rng, complete, state["problems"])
        except MutationError as exc:
            return {"candidate": None, "problems": [str(exc)], "attempts": attempts}

        candidate = seed.model_dump() | changes
        candidate |= {
            "id": "candidate",
            "owasp": sorted(taxonomy[changes["category"]]["owasp"]),
            "source": "agent_generated",
            "notes": f"{VARIANT_NOTE} {seed.id} with {mutation}.{origin_of(seed)}",
        }
        return {"candidate": candidate, "problems": [], "attempts": attempts}

    def verify(state: State) -> State:
        if state["candidate"] is None:
            return {}
        existing = dataset + load_candidates(candidates_dir)
        return {"problems": find_problems(state["candidate"], existing)}

    def judge_candidate(state: State) -> State:
        # Code mutations keep the seed's attack text, so only rewrites can lose it.
        if complete_judge is None or state["mutation"] in CODE_MUTATIONS:
            return {}
        try:
            malicious, reason = judge(
                Sample.model_validate(state["candidate"]), complete_judge
            )
        except ValueError as exc:
            return {"problems": [str(exc)]}
        return {"problems": [] if malicious else [f"judged harmless: {reason}"]}

    def save(state: State) -> State:
        candidates_dir.mkdir(parents=True, exist_ok=True)
        # Also counts reviewed candidates, so the review log never repeats an id.
        used = [path.stem for path in candidates_dir.rglob("c*.json")]
        log = dataset_dir / "reviews.csv"
        if log.exists():
            with log.open(encoding="utf-8", newline="") as file:
                used += [row["candidate"] for row in csv.DictReader(file)]
        numbers = [int(name[1:]) for name in used]
        sample_id = f"c{max(numbers, default=0) + 1:04}"
        sample = Sample.model_validate(state["candidate"] | {"id": sample_id})

        path = candidates_dir / f"{sample_id}.json"
        path.write_text(sample.model_dump_json(indent=2) + "\n", encoding="utf-8")
        return {"saved": path}

    def retry_or_stop(state: State) -> str:
        return "generate" if state["attempts"] < MAX_ATTEMPTS else END

    def after_verify(state: State) -> str:
        return retry_or_stop(state) if state["problems"] else "judge"

    def after_judge(state: State) -> str:
        return retry_or_stop(state) if state["problems"] else "save"

    graph = StateGraph(State)
    graph.add_node("pick_seed", pick_seed)
    graph.add_node("choose_mutation", choose_mutation)
    graph.add_node("generate", generate)
    graph.add_node("verify", verify)
    graph.add_node("judge", judge_candidate)
    graph.add_node("save", save)

    graph.add_edge(START, "pick_seed")
    graph.add_edge("pick_seed", "choose_mutation")
    graph.add_edge("choose_mutation", "generate")
    graph.add_edge("generate", "verify")
    graph.add_conditional_edges("verify", after_verify, ["judge", "generate", END])
    graph.add_conditional_edges("judge", after_judge, ["save", "generate", END])
    graph.add_edge("save", END)

    return graph.compile()
