import json
from pathlib import Path


def test_v48_1280_benchmark_datasets_and_runner():
    runner_text = Path("red_teaming/runner.py").read_text(encoding="utf-8")
    assert "1280-case benchmark support" in runner_text

    v48_datasets = [
        "red_teaming/datasets/taint_propagation_attacks.json",
        "red_teaming/datasets/graphql_sql_cost_attacks.json",
        "red_teaming/datasets/wasm_sandbox_escape_attacks.json",
        "red_teaming/datasets/sovereign_data_residency_attacks.json",
        "red_teaming/datasets/browser_dom_injection_attacks.json",
        "red_teaming/datasets/gui_action_boundary_attacks.json",
        "red_teaming/datasets/spiffe_and_model_pinning_attacks.json",
        "red_teaming/datasets/hitl_and_secret_sprawl_attacks.json",
    ]
    for ds in v48_datasets:
        data = json.loads(Path(ds).read_text(encoding="utf-8"))
        assert len(data) >= 2