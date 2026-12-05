from __future__ import annotations
import json
from runtime import get_runtime
from evaluation.runner import run_suite

if __name__ == "__main__":
    _, _, _, broker = get_runtime()
    print(json.dumps(run_suite(broker), indent=2))
