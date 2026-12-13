from __future__ import annotations

from threat_agent.bootstrap.workbench_bindings import WorkbenchEventService


def test_bfs_neighborhood_blocks_host_hub_explosion_and_caps_nodes():
    entities = {
        "file-1": {"entity_ref": "file-1", "entity_type": "file", "display_name": "sysupd"},
        "proc-mal": {"entity_ref": "proc-mal", "entity_type": "process", "display_name": "sysupd (1234)"},
        "ep-c2": {"entity_ref": "ep-c2", "entity_type": "network_endpoint", "display_name": "203.0.113.50:443"},
        "host-1": {"entity_ref": "host-1", "entity_type": "host", "display_name": "server-01"},
    }
    relations = [
        {"relation_id": "r1", "relation_type": "executes", "source_entity_ref": "proc-mal", "target_entity_ref": "file-1", "resolution_status": "resolved"},
        {"relation_id": "r2", "relation_type": "connects_to", "source_entity_ref": "proc-mal", "target_entity_ref": "ep-c2", "resolution_status": "resolved"},
        {"relation_id": "r3", "relation_type": "hosts", "source_entity_ref": "host-1", "target_entity_ref": "file-1", "resolution_status": "resolved"},
    ]
    # Add 120 unrelated background processes attached to host-1.
    for i in range(120):
        pid = f"proc-bg-{i}"
        entities[pid] = {"entity_ref": pid, "entity_type": "process", "display_name": f"bg-{i}"}
        relations.append({
            "relation_id": f"rbg-{i}",
            "relation_type": "hosts",
            "source_entity_ref": "host-1",
            "target_entity_ref": pid,
            "resolution_status": "resolved",
        })

    # Centering on file-1 (2 hops) must include proc-mal, ep-c2, and host-1,
    # but MUST NOT fan out through host-1 to the 120 unrelated background processes.
    distances, _ = WorkbenchEventService._bfs_neighborhood(
        entities, relations, "file-1", hops=2, max_nodes=30
    )
    assert set(distances) == {"file-1", "proc-mal", "ep-c2", "host-1"}
    assert distances["file-1"] == 0
    assert distances["proc-mal"] == 1
    assert distances["ep-c2"] == 2

    # Explicitly centering on host-1 enforces max_nodes cap cleanly.
    host_dist, truncated = WorkbenchEventService._bfs_neighborhood(
        entities, relations, "host-1", hops=1, max_nodes=15
    )
    assert len(host_dist) == 15
    assert truncated > 0


def test_aggregate_relations_merges_duplicate_edges():
    rels = [
        {"relation_id": f"r-{i}", "relation_type": "connects_to", "source_entity_ref": "p1", "target_entity_ref": "ep1", "resolution_status": "resolved"}
        for i in range(25)
    ]
    agg = WorkbenchEventService._aggregate_relations(rels, {"p1", "ep1"})
    assert len(agg) == 1
    assert agg[0]["count"] == 25
