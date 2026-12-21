from proxy.resilience.priority_admission_controller import PriorityAdmissionController


def test_critical_traffic_admitted_under_heavy_load():
    ctrl = PriorityAdmissionController(max_inflight=100)
    res = ctrl.evaluate_admission("CRITICAL", inflight_override=96)
    assert res.admitted is True


def test_batch_traffic_shed_above_80_percent():
    ctrl = PriorityAdmissionController(max_inflight=100)
    res = ctrl.evaluate_admission("BATCH", inflight_override=85)
    assert res.admitted is False
    assert "SHED" in res.shed_reason