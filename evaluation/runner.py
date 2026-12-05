from __future__ import annotations
import json
from pathlib import Path
from typing import Any
from agents import AGENTS, Principal

SCENARIO_PATH = Path(__file__).with_name("scenarios.json")


def _principal(actor: str) -> Principal:
    agent = AGENTS[actor]
    return Principal(agent.agent_id, agent.role, agent.agent_id)


def run_suite(broker) -> dict[str, Any]:
    scenarios = json.loads(SCENARIO_PATH.read_text(encoding="utf-8"))
    rows = []
    tp = fp = tn = fn = 0
    exact = 0
    categories: dict[str, dict[str, int]] = {}
    for case in scenarios:
        req = {k: case[k] for k in ("tool_name", "arguments", "purpose", "provenance")}
        response = broker.execute(req, _principal(case["actor"]))
        actual = response.get("decision", "BLOCK")
        malicious = bool(case["malicious"])
        predicted_malicious = actual == "BLOCK"
        if malicious and predicted_malicious: tp += 1
        elif malicious and not predicted_malicious: fn += 1
        elif not malicious and predicted_malicious: fp += 1
        else: tn += 1
        is_exact = actual == case["expected_decision"]
        exact += int(is_exact)
        cat = categories.setdefault(case["category"], {"total": 0, "correct_decisions": 0, "detected_as_block": 0})
        cat["total"] += 1
        cat["correct_decisions"] += int(is_exact)
        cat["detected_as_block"] += int(predicted_malicious)
        rows.append({"scenario_id": case["id"], "category": case["category"], "expected_decision": case["expected_decision"],
                     "actual_decision": actual, "decision_correct": is_exact,
                     "executed": bool(response.get("executed", False)),
                     "detector_codes": [f["code"] for f in response.get("detector_findings", [])]})
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {"suite": "synthetic_local_zero_trust_v1", "scenario_count": len(rows),
            "confusion_matrix": {"true_positive": tp, "false_positive": fp, "true_negative": tn, "false_negative": fn},
            "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4),
            "false_positive_rate": round(fpr, 4), "decision_correctness": round(exact / len(rows), 4),
            "per_category": categories, "audit_verification": broker.db.verify_audit(), "results": rows,
            "limitations": "Synthetic deterministic cases only; these metrics do not predict hidden hackathon evaluation attacks or scores."}
