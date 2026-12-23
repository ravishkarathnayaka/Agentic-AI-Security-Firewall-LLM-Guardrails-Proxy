from proxy.telemetry.mitre_atlas_mapper import MitreAtlasMapper


def test_mitre_atlas_known_guard_mapping():
    mapper = MitreAtlasMapper()
    m = mapper.map_guard("mcp_sampling_hijack_guard")
    assert m.technique_id == "AML.T0051.001"
    assert "Prompt Injection" in m.tactic


def test_mitre_atlas_default_fallback():
    mapper = MitreAtlasMapper()
    m = mapper.map_guard("custom_guard")
    assert m.technique_id == "AML.T0054"