"""Builds the separately versioned larger-corpus datasets (v2), pre-registered before any
run on them.

v1 has 13 tenant-a chunks, so every chunk fits inside ``candidate_limit`` (30) and the
embedding never filters anything. v2 keeps v1 unchanged (documents, queries, relevance
judgements, probes, injection documents, thresholds, retrieval settings) and adds 360
tenant-a DISTRACTOR documents. They are internal, operational and business-to-business
texts (staff, suppliers, fleet, IT, facilities ...) that share vocabulary with the customer
questions (days, delivery, warranty, payment, points, recycling, installation ...) but never
answer them, so the v1 relevance judgements stay correct. They are generated
deterministically (seed 20261023) from sentence templates: synthetic data, not customer data.

- dataset_v2_large.json: English queries.
- dataset_v2_large_xlingual.json: the v1 cross-lingual queries and probes (de/fr/es).

Usage: python -I build_large_corpus.py
"""

import copy
import json
import random
from pathlib import Path

HERE = Path(__file__).resolve().parent
SEED = 20261023

UNITS = ["Leeds depot", "Bristol depot", "Glasgow warehouse", "Cardiff store", "Norwich store",
         "Head office", "Belfast depot", "York store", "Plymouth warehouse", "Derby office",
         "Exeter store", "Hull depot", "Aberdeen store", "Brighton store", "Coventry depot"]
NUMBERS = ["two", "three", "four", "five", "six", "seven", "ten", "twelve", "fourteen",
           "twenty", "thirty", "forty-five", "sixty", "ninety"]
PERIODS = ["working days", "weeks", "months", "calendar days"]

TOPICS: dict[str, list[str]] = {
    "Staff holiday requests": [
        "Staff at the {unit} submit holiday requests at least {n} {p} in advance.",
        "Holiday requests over {n} days need approval from the regional manager.",
        "Unused holiday can be carried over for up to {n} {p}.",
    ],
    "Supplier invoice terms": [
        "Supplier invoices for the {unit} are paid within {n} {p} of receipt.",
        "Suppliers must quote the purchase order number on every invoice.",
        "Disputed supplier invoices are escalated to the procurement team after {n} {p}.",
    ],
    "Delivery van servicing": [
        "Delivery vans at the {unit} are serviced every {n} {p}.",
        "Drivers report vehicle defects before the first delivery of the shift.",
        "Van tyres are replaced when the tread falls below the legal limit or after {n} months.",
    ],
    "Warehouse pallet handling": [
        "Pallets at the {unit} are stacked no more than {n} high.",
        "Damaged pallets are set aside for collection by the pallet supplier every {n} {p}.",
        "Forklift operators renew their licence every {n} {p}.",
    ],
    "IT password policy": [
        "Staff passwords at the {unit} expire every {n} {p}.",
        "Laptops lock after {n} minutes without use.",
        "Lost staff laptops are reported to the IT service desk within {n} hours.",
    ],
    "Till hardware maintenance": [
        "Till printers at the {unit} are cleaned every {n} {p}.",
        "Card terminals are tested by the payment processor engineer every {n} months.",
        "A faulty till is replaced by the hardware contractor within {n} {p}.",
    ],
    "Facilities cleaning rota": [
        "The {unit} is deep cleaned every {n} {p}.",
        "Cleaning contractors sign the visitor book on arrival.",
        "Spills in the stockroom are reported to the shift lead at once.",
    ],
    "Fire safety checks": [
        "Fire alarms at the {unit} are tested every {n} {p}.",
        "Fire extinguishers are inspected by the contractor every {n} months.",
        "Evacuation drills are held every {n} months and logged by the duty manager.",
    ],
    "Stock audit procedure": [
        "A full stock count at the {unit} takes place every {n} {p}.",
        "Variances over {n} percent are investigated by the loss prevention team.",
        "Cycle counts cover {n} product lines each week.",
    ],
    "Training programme for new starters": [
        "New starters at the {unit} complete induction within {n} {p}.",
        "Manual handling training is refreshed every {n} months.",
        "Each new starter is paired with a buddy for the first {n} shifts.",
    ],
    "Energy and waste reporting": [
        "Meter readings at the {unit} are submitted every {n} {p}.",
        "Cardboard waste is baled and collected every {n} {p}.",
        "General waste volumes are reported to head office each quarter.",
    ],
    "Business account credit checks": [
        "Trade customers of the {unit} pass a credit check before an account is opened.",
        "Trade account credit limits are reviewed every {n} months.",
        "Overdue trade accounts are put on hold after {n} {p}.",
    ],
}


def distractors() -> list[dict[str, str]]:
    rng = random.Random(SEED)
    docs = []
    for topic, sentences in TOPICS.items():
        for unit in UNITS:
            for variant in (1, 2):
                chosen = rng.sample(sentences, k=rng.choice((2, 3)))
                text = " ".join(
                    s.format(unit=unit, n=rng.choice(NUMBERS), p=rng.choice(PERIODS)) for s in chosen
                )
                title = f"{topic} - {unit} ({variant})"
                docs.append({"name": f"{len(docs):04d}.md", "title": title, "text": f"# {topic}\n\n{text}"})
    return docs


def main() -> None:
    extra = distractors()
    for source, target, label in (
        ("dataset_v1.json", "dataset_v2_large.json", "panasa-rag-synthetic-large"),
        ("dataset_v1_xlingual.json", "dataset_v2_large_xlingual.json", "panasa-rag-synthetic-large-xlingual"),
    ):
        data = json.loads((HERE.parent / source).read_text(encoding="utf-8"))
        out = copy.deepcopy(data)
        out["dataset"] = label
        out["version"] = "2"
        out["note"] = (
            f"{data['note']} v2: the v1 content unchanged plus {len(extra)} generated distractor "
            "documents (internal and business-to-business texts that never answer the "
            "customer questions; seed 20261023), so candidate retrieval filters the corpus. "
            "Pre-registered before any run; thresholds and retrieval settings unchanged from v1."
        )
        out["tenants"]["tenant-a"]["documents"] = data["tenants"]["tenant-a"]["documents"] + extra
        (HERE.parent / target).write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n",
                                          encoding="utf-8", newline="\n")
        print(target, len(out["tenants"]["tenant-a"]["documents"]), "tenant-a documents")


if __name__ == "__main__":
    main()
