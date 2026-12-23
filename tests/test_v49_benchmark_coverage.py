import json
from pathlib import Path


def test_v49_1408_benchmark_datasets_and_runner():
    runner_text = Path("red_teaming/runner.py").read_text(encoding="utf-8")
    assert "1408-case benchmark support" in runner_text

    v49_datasets = [
        "red_teaming/datasets/memory_compaction_sleeper_attacks.json",
        "red_teaming/datasets/mcp_sampling_hijack_attacks.json",
        "red_teaming/datasets/code_interpreter_isolation_attacks.json",
        "red_teaming/datasets/vector_db_acl_attacks.json",
        "red_teaming/datasets/calendar_email_phishing_attacks.json",
        "red_teaming/datasets/finetune_poison_lineage_attacks.json",
        "red_teaming/datasets/voice_realtime_dtmf_attacks.json",
        "red_teaming/datasets/cicd_pr_and_secrets_broker_attacks.json",
    ]
    for ds in v49_datasets:
        data = json.loads(Path(ds).read_text(encoding="utf-8"))
        assert len(data) >= 2