import copy
import json
from collections import Counter

import pytest

from attack_lab.generate_core_scenario import ROOT, SOURCE, build_events, build_topology, generate
from threat_agent.data_foundation.adapters.activity_store import SQLiteActivityStore
from threat_agent.data_foundation.adapters.unified_investigation_data import SQLiteUnifiedInvestigationDataAdapter
from threat_agent.data_foundation.ports.investigation_data import EntityTimelineQuery


def spec():
    return json.loads((ROOT / "demo_data/core_network_scenario.json").read_text(encoding="utf-8"))


def test_configuration_generates_consistent_reproducible_topology():
    config = spec()
    graph = build_topology(config)
    assert graph == build_topology(config)
    types = Counter(node["type"] for node in graph["entities"])
    assert types["host"] == 4 and types["network_function"] == 9
    assert {"workload", "subnet", "network_interface", "ip_address", "security_control"} <= types.keys()
    refs = {node["ref"] for node in graph["entities"]}
    assert all(edge["source"] in refs and edge["target"] in refs for edge in graph["relations"])
    assert all(node["attributes"]["synthetic"] for node in graph["entities"])
    events = build_events(config, "test", graph)
    assert len(events) > 5 and all(event["record_kind"] == "simulated_event" for event in events)
    assert any(e["event"]["kind"] == "file_access" for e in events)
    bad = copy.deepcopy(config)
    bad["functions"][0]["ip"] = bad["functions"][1]["ip"]
    with pytest.raises(ValueError, match="duplicate address"):
        build_topology(bad)
    bad = copy.deepcopy(config)
    bad["functions"][0]["depends_on"] = ["missing"]
    with pytest.raises(ValueError, match="invalid dependency"):
        build_topology(bad)


def test_generated_config_is_queryable_and_reingest_is_idempotent(tmp_path):
    config = ROOT / "demo_data/core_network_scenario.json"
    store_path, out = tmp_path / "data.sqlite", tmp_path / "topology.json"
    report = generate(config, out, store_path)
    assert report["entities"] > 80 and report["relations"] > 100
    assert generate(config, out, store_path)["duplicates"] == report["simulated_events"] + 1
    store = SQLiteActivityStore(store_path)
    try:
        data = SQLiteUnifiedInvestigationDataAdapter(store)
        host = data.search_entities({"text": "ctrl-01", "entity_type": "host"}).entities[0]
        assert host.source_system == SOURCE and host.attributes["synthetic"]
        relations = data.find_relations("", host.entity_ref)
        assert any(r.relation_type == "hosts_workload" for r in relations)
        assert all(r.resolution_status == "candidate" and r.supporting_activity_refs for r in relations)
        raw = data.get_raw_record("", relations[0].supporting_activity_refs[0])
        assert raw.payload["provenance"]["kind"] == "synthetic_configuration"
        assert raw.payload["configuration"]["hosts"]
        event_rows = store.connection.execute("SELECT payload_json FROM normalized_activities WHERE activity_type='extension'").fetchall()
        event_payloads = [json.loads(row["payload_json"]) for row in event_rows]
        synthetic_events = [item for item in event_payloads if item.get("extension_schema") == "core-scenario/simulated-event-v1"]
        assert len(synthetic_events) == report["simulated_events"]
        assert all(item["extension"]["synthetic"] is True and item["outcome"] == "unknown" for item in synthetic_events)
        amf = data.search_entities({"text": "open5gs-amfd", "entity_type": "process"}).entities[0]
        timeline = data.list_entity_timeline(EntityTimelineQuery(
            tenant_id="unrelated", entity_refs={amf.entity_ref}, host_refs=set(), start_time=None, end_time=None, cursor=None, limit=50))
        assert any(item.extension.get("event", {}).get("kind") == "file_access" and item.extension.get("synthetic")
                   for item in timeline.activities)
    finally:
        store.close()
