from __future__ import annotations

import hashlib
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

from threat_agent.bootstrap import demo
from threat_agent.bootstrap.settings import AppSettings
from threat_agent.bootstrap.workbench_bindings import WorkbenchEventService
from threat_agent.case_management import SingleHostBoundaryPolicy
from threat_agent.contracts import DatasetManifest, InvestigationToolLedger, Scope, SearchEntitiesInput, ToolRuntimeContext
from threat_agent.data_foundation import BatchIngestionService, ReferenceEventParser, SQLiteActivityStore
from threat_agent.data_foundation.adapters.alert_store import SQLiteAlertStore
from threat_agent.data_foundation.adapters.reference_store import SQLiteReferenceDataStore
from threat_agent.data_foundation.adapters.unified_investigation_data import SQLiteUnifiedInvestigationDataAdapter
from threat_agent.judgment import InvestigationToolGateway
from threat_agent.presentation import InMemoryCaseReadStore
from threat_agent.presentation.api.routes import create_app
from threat_agent.response_advisory.adapters import EntityResponseContextAdapter


ROOT = Path(__file__).resolve().parents[1]


def _settings(tmp_path):
    return AppSettings.load(env_file=tmp_path / "missing.env", environ={
        "DEMO_DATA_STORE_PATH": str(tmp_path / "reference.sqlite"),
        "DEMO_RUNTIME_STORE_PATH": str(tmp_path / "runtime.sqlite"),
        "WORKBENCH_ALERT_ACTIVITY_STORE_PATH": str(tmp_path / "entities.sqlite"),
        "THREAT_AGENT_API_KEY": "test-key", "MODEL_NAME": "test-model",
    })


def test_workbench_seeds_one_shared_layer_without_case_or_tenant_filter(tmp_path):
    settings = _settings(tmp_path)
    service = WorkbenchEventService(settings, project_root=ROOT)
    overview = service.data_sources()
    assert overview
    path = settings.workbench.alert_activity_store_path
    store = SQLiteActivityStore(path)
    try:
        partitions = {row["tenant_id"] for row in store.connection.execute(
            "SELECT DISTINCT tenant_id FROM normalized_activities"
        ).fetchall()}
        assert any("c2-malicious-reference" in value for value in partitions)
        assert any("c2-benign-reference" in value for value in partitions)
        actual = {row["activity_type"]: row["count"] for row in store.connection.execute(
            "SELECT activity_type, COUNT(*) count FROM normalized_activities GROUP BY activity_type"
        ).fetchall()}
        assert {item["activity_type"]: item["count"] for item in overview} == actual
        first_count = sum(actual.values())
    finally:
        store.close()
    assert service.data_sources("ref:c2-benign-reference") == overview
    assert service.data_sources("alert:any") == overview
    assert sum(item["count"] for item in service.data_sources()) == first_count
    alerts = SQLiteAlertStore(path)
    try:
        assert len(alerts.search_alerts().records) == 2
    finally:
        alerts.close()


def test_graph_pages_expose_only_recorded_entity_relationships(tmp_path):
    settings = _settings(tmp_path)
    service = WorkbenchEventService(settings, project_root=ROOT)
    client = TestClient(create_app(InMemoryCaseReadStore(), event_service=service))
    cursor = None
    nodes = {}
    relations = {}
    while True:
        params = {"limit": 10}
        if cursor:
            params["cursor"] = cursor
        response = client.get("/api/data/graph", params=params)
        assert response.status_code == 200
        page = response.json()
        nodes.update({item["entity_ref"]: item for item in page["entities"]})
        relations.update({item["relation_id"]: item for item in page["relations"]})
        cursor = page["next_cursor"]
        if not cursor:
            break
    assert len(nodes) > 20 and relations
    assert {item["entity_type"] for item in nodes.values()} >= {"host", "process", "file"}
    assert all(item["supporting_activity_refs"] for item in relations.values())
    assert any(item["source_entity_ref"] in nodes and item["target_entity_ref"] in nodes
               for item in relations.values())
    assert {item["resolution_status"] for item in relations.values()} <= {"resolved", "candidate"}


def test_graph_component_is_served_locally_with_its_pinned_distribution():
    client = TestClient(create_app(InMemoryCaseReadStore(), event_service=SimpleNamespace()))
    page = client.get("/workbench/data")
    asset_url = "/assets/vendor/vis-network-10.1.5.min.js"
    assert page.status_code == 200
    assert f'<script src="{asset_url}"></script>' in page.text
    asset = client.get(asset_url)
    assert asset.status_code == 200
    assert asset.headers["content-type"].startswith("application/javascript")
    assert hashlib.sha256(asset.content).hexdigest() == (
        "b427322ad953d70ab75d1b798ebb8349863502f244e02de3e12a4ab7dfeddf2c"
    )


def test_entity_search_tool_and_workbench_read_same_graph(tmp_path):
    settings = _settings(tmp_path)
    service = WorkbenchEventService(settings, project_root=ROOT)
    result = service.search_entities(text="server-01", entity_type="host")
    other = service.search_entities(text="server-02", entity_type="host")
    assert result["entities"] and other["entities"]
    entity_ref = result["entities"][0]["entity_ref"]

    store = SQLiteActivityStore(settings.workbench.alert_activity_store_path)
    try:
        data = SQLiteUnifiedInvestigationDataAdapter(store)
        context = ToolRuntimeContext(tenant_id="unrelated-run", case_id="case", run_id="run",
                                     scope=Scope(host_ids=["server-02"]))
        gateway = InvestigationToolGateway(
            data, SingleHostBoundaryPolicy(tenant_id="unrelated-run", case_id="case", run_id="run"),
        )
        ledger = InvestigationToolLedger()
        found = gateway.invoke("search_entities", {"text": "server-01", "entity_type": "host"}, context, ledger)
        assert entity_ref in {item.entity_ref for item in found.entities}
        explored = gateway.invoke("explore_entity", {"entity_ref": entity_ref}, context, ledger)
        assert explored.observations and explored.timeline
        assert explored.related_alerts and all(item.host_ref == "server-01" for item in explored.related_alerts)
        assert explored.observations[0].activity_ref in ledger.authorized_activity_refs
        raw = gateway.invoke("get_raw_records", {"activity_refs": [explored.observations[0].activity_ref]}, context, ledger)
        assert raw.records[0].payload
    finally:
        store.close()

    client = TestClient(create_app(InMemoryCaseReadStore(), event_service=service))
    listed = client.get("/api/data/entities", params={"text": "server-01", "entity_type": "host"})
    assert listed.status_code == 200
    assert entity_ref in {item["entity_ref"] for item in listed.json()["entities"]}
    detail = client.get("/api/data/entity", params={"entity_ref": entity_ref})
    assert detail.status_code == 200
    assert detail.json()["observations"] and detail.json()["activities"]
    assert detail.json()["related_alerts"][0]["host_ref"] == "server-01"


def test_reference_workbench_run_uses_shared_layer_without_profile_filter(tmp_path, monkeypatch):
    settings = _settings(tmp_path)
    service = WorkbenchEventService(settings, project_root=ROOT)
    service.data_sources()
    captured = {}

    def assemble(activity_store, **kwargs):
        captured["path"] = activity_store.path
        captured["visible_sources"] = kwargs["visible_sources"]
        captured["partitions"] = {row["tenant_id"] for row in activity_store.connection.execute(
            "SELECT DISTINCT tenant_id FROM normalized_activities"
        ).fetchall()}
        activity_store.close()
        return SimpleNamespace()

    monkeypatch.setattr(demo, "assemble_investigation_run", assemble)
    reference = SQLiteReferenceDataStore(settings.demo.data_store_path)
    try:
        row = reference.connection.execute(
            "SELECT case_id FROM cases WHERE dataset_id=?", ("c2-benign-reference",),
        ).fetchone()
        demo.assemble_reference_run(
            reference, dataset_id="c2-benign-reference", case_id=row["case_id"],
            profile_id="l0-alert-only", settings=settings, run_id="run",
            activity_store_path=settings.workbench.alert_activity_store_path,
        )
    finally:
        reference.close()
    assert captured["path"] == settings.workbench.alert_activity_store_path.resolve()
    assert captured["visible_sources"] is None
    assert len(captured["partitions"]) >= 2


def test_entity_observations_keep_conflicts_sources_and_support_raw_lookup(tmp_path):
    store = SQLiteActivityStore(tmp_path / "entities.sqlite")
    parser = ReferenceEventParser()

    def ingest(source, record_id, path):
        manifest = DatasetManifest(
            tenant_id="same-partition", dataset_id="test", dataset_version="1", batch_id=source + record_id,
            source_system=source, connector_version="1", parser_name=parser.name, parser_version=parser.version,
        )
        payload = {
            "event_id": record_id, "event_type": "file_event", "source_system": source,
            "observed_at": "2026-04-23T03:20:44Z", "host_id": "host-1",
            "subject_refs": ["file:shared"],
            "data": {"file_ref": "file:shared", "path": path, "operation": "write"},
        }
        report = BatchIngestionService(store, parser).ingest_payloads(manifest, [payload])
        assert report.imported_records == 1, report.failures

    try:
        ingest("source-a", "same", "/tmp/first")
        ingest("source-a", "other", "/tmp/second")
        # The second source deliberately uses the same record/activity ID.
        ingest("source-b", "same", "/tmp/third")
        data = SQLiteUnifiedInvestigationDataAdapter(store)
        first = data.search_entities(SearchEntitiesInput(text="file:shared", entity_type="file", limit=1))
        second = data.search_entities(SearchEntitiesInput(
            text="file:shared", entity_type="file", limit=1, cursor=first.next_cursor,
        ))
        hits = first.entities + second.entities
        assert {item.source_system for item in hits} == {"source-a", "source-b"}
        source_a = next(item for item in hits if item.source_system == "source-a")
        assert "path" not in source_a.attributes
        assert data.search_entities(SearchEntitiesInput(text="/tmp/first")).entities[0].entity_ref == source_a.entity_ref
        assert "path" not in data.resolve_entity("any-run", source_a.entity_ref).attributes
        page_a = data.list_entity_observations(source_a.entity_ref, limit=1)
        page_b = data.list_entity_observations(source_a.entity_ref, limit=1, cursor=page_a.next_cursor)
        assert {item.attributes["path"] for item in page_a.observations + page_b.observations} == {
            "/tmp/first", "/tmp/second",
        }
        candidates, _ = data.find_alias_candidates("any-run", source_a.entity_ref)
        assert [item.source_system for item in candidates] == ["source-b"]

        context = ToolRuntimeContext(tenant_id="run", case_id="case", run_id="run", scope=Scope(host_ids=[]))
        ledger = InvestigationToolLedger()
        gateway = InvestigationToolGateway(
            data, SingleHostBoundaryPolicy(tenant_id="run", case_id="case", run_id="run"),
        )
        explored = gateway.invoke("explore_entity", {
            "entity_ref": source_a.entity_ref, "limit": 1, "observation_limit": 2,
        }, context, ledger)
        assert len(explored.timeline) == 1 and len(explored.observations) == 2
        outside_timeline = next(item.activity_ref for item in explored.observations
                                if item.activity_ref != explored.timeline[0].activity_id)
        raw = gateway.invoke("get_raw_records", {"activity_refs": [outside_timeline]}, context, ledger)
        assert raw.records[0].payload["data"]["path"] in {"/tmp/first", "/tmp/second"}
        source_b = next(item for item in hits if item.source_system == "source-b")
        raw_b = data.get_raw_record("any-run", data.list_entity_observations(source_b.entity_ref).observations[0].activity_ref)
        assert raw_b.payload["data"]["path"] == "/tmp/third"

        with store.connection:
            store.connection.execute("DELETE FROM entity_observations")
            store.connection.execute("DELETE FROM entity_projection_meta WHERE key='entity_projection_v2'")
    finally:
        store.close()

    restored = SQLiteActivityStore(tmp_path / "entities.sqlite")
    try:
        data = SQLiteUnifiedInvestigationDataAdapter(restored)
        assert len(data.list_entity_observations(source_a.entity_ref).observations) == 2
        assert len(data.list_entity_observations(source_b.entity_ref).observations) == 1
    finally:
        restored.close()


def test_injected_data_is_used_by_reference_run_and_entity_page(tmp_path, monkeypatch):
    settings = _settings(tmp_path)
    local = WorkbenchEventService(settings, project_root=ROOT)
    local.data_sources()
    store = SQLiteActivityStore(settings.workbench.alert_activity_store_path)
    try:
        data = SQLiteUnifiedInvestigationDataAdapter(store)
        injected = WorkbenchEventService(settings, project_root=ROOT, investigation_data=data)
        assert injected.search_entities(text="server-01", entity_type="host")["entities"]
        ref = injected.search_entities(text="server-01", entity_type="host")["entities"][0]["entity_ref"]
        assert injected.entity_detail(ref)["observations"]
        captured = {}

        def assemble(activity_store, **kwargs):
            captured.update(activity_store=activity_store, data=kwargs["investigation_data"],
                            visible_sources=kwargs["visible_sources"])
            return SimpleNamespace()

        monkeypatch.setattr(demo, "assemble_investigation_run", assemble)
        reference = SQLiteReferenceDataStore(settings.demo.data_store_path)
        try:
            row = reference.connection.execute(
                "SELECT case_id FROM cases WHERE dataset_id=?", ("c2-benign-reference",),
            ).fetchone()
            demo.assemble_reference_run(
                reference, dataset_id="c2-benign-reference", case_id=row["case_id"],
                profile_id="l0-alert-only", settings=settings, run_id="run", investigation_data=data,
            )
        finally:
            reference.close()
        assert captured == {"activity_store": None, "data": data, "visible_sources": None}
    finally:
        store.close()


def test_asset_catalog_is_visible_to_tools_ui_and_response_context(tmp_path):
    from threat_agent.contracts import CandidateVerdict, JudgmentResult

    settings = _settings(tmp_path)
    service = WorkbenchEventService(settings, project_root=ROOT)
    assets = service.search_entities(text="server-02", entity_type="business_asset")["entities"]
    catalog = next(item for item in assets if item["source_system"] == "reference-asset-catalog")
    assert catalog["attributes"]["asset_name"] == "monitoring-test-02"
    assert catalog["snapshot_count"] == 1 and catalog["observation_count"] == 0
    detail = service.entity_detail(catalog["entity_ref"])
    assert detail["snapshots"][0]["attributes"]["environment"] == "test"
    assert "observed_at" not in detail["snapshots"][0]
    client = TestClient(create_app(InMemoryCaseReadStore(), event_service=service))
    assert client.get("/api/data/entity", params={"entity_ref": catalog["entity_ref"]}).json()["snapshots"]

    store = SQLiteActivityStore(settings.workbench.alert_activity_store_path)
    try:
        data = SQLiteUnifiedInvestigationDataAdapter(store)
        context = ToolRuntimeContext(tenant_id="run", case_id="case", run_id="run", scope=Scope(host_ids=[]))
        gateway = InvestigationToolGateway(
            data, SingleHostBoundaryPolicy(tenant_id="run", case_id="case", run_id="run"),
        )
        ledger = InvestigationToolLedger()
        result = gateway.invoke("explore_entity", {"entity_ref": catalog["entity_ref"]}, context, ledger)
        assert result.snapshots[0].attributes["asset_name"] == "monitoring-test-02"
        hosts = data.search_entities(SearchEntitiesInput(text="server-02", entity_type="host")).entities
        host = next(item for item in hosts if item.source_system == "edr-process")
        judgment = JudgmentResult(
            tenant_id="run", case_id="case", source_identity="test",
            verdict=CandidateVerdict(level="likely_benign", threat_type="other", summary="test"),
            asserted_host_refs=[host.entity_ref],
        )
        response = EntityResponseContextAdapter(data).load(judgment)
        asset = response.asset_context["candidate_assets"][0]
        assert asset["attributes"]["asset_name"] == "monitoring-test-02"
        assert "待核实" in asset["association"]
        assert response.missing_context
    finally:
        store.close()


def test_authentication_projects_user_to_host_relationship(tmp_path):
    store = SQLiteActivityStore(tmp_path / "authentication.sqlite")
    parser = ReferenceEventParser()
    try:
        manifest = DatasetManifest(
            tenant_id="source-partition", dataset_id="test", dataset_version="1", batch_id="login",
            source_system="audit", connector_version="1", parser_name=parser.name, parser_version=parser.version,
        )
        payload = {
            "event_id": "login", "event_type": "login_event", "source_system": "audit",
            "observed_at": "2026-04-23T03:20:44Z", "host_id": "server-01",
            "data": {"user": "alice", "service": "sshd", "result": "failure"},
        }
        assert BatchIngestionService(store, parser).ingest_payloads(manifest, [payload]).imported_records == 1
        data = SQLiteUnifiedInvestigationDataAdapter(store)
        user = data.search_entities(SearchEntitiesInput(text="alice", entity_type="user")).entities[0]
        relation = data.find_relations("any", user.entity_ref)[0]
        assert relation.relation_type == "authentication_observed_on"
        activity = data.get_activities("any", relation.supporting_activity_refs)[0]
        assert activity.result == "failure"
    finally:
        store.close()


def test_response_context_does_not_report_failed_asset_lookup_as_empty():
    from threat_agent.contracts import CandidateVerdict, JudgmentResult
    from threat_agent.data_foundation.ports import DataQueryFailed

    class FailedData:
        def resolve_entity(self, tenant_id, ref):
            return None

        def search_entities(self, query):
            raise DataQueryFailed("query unavailable")

        def list_entity_snapshots(self, entity_ref, *, limit=20, cursor=None):
            raise AssertionError("snapshot read must not run after failed search")

    judgment = JudgmentResult(
        tenant_id="run", case_id="case", source_identity="test",
        verdict=CandidateVerdict(level="insufficient_evidence", threat_type="unknown", summary="test"),
        asserted_host_refs=["server-01"],
    )
    context = EntityResponseContextAdapter(FailedData()).load(judgment)
    assert any("查询未完成" in item for item in context.missing_context)
    assert not any("未找到" in item for item in context.missing_context)


def test_response_context_does_not_guess_ambiguous_host_identity():
    from types import SimpleNamespace
    from threat_agent.contracts import CandidateVerdict, JudgmentResult
    from threat_agent.shared.errors import AmbiguousEntityReference

    class AmbiguousData:
        def resolve_entity(self, tenant_id, ref):
            raise AmbiguousEntityReference("multiple matching host records")

        def search_entities(self, query):
            return SimpleNamespace(entities=[], next_cursor=None)

        def list_entity_snapshots(self, entity_ref, *, limit=20, cursor=None):
            raise AssertionError("an ambiguous host must not be selected")

    judgment = JudgmentResult(
        tenant_id="run", case_id="case", source_identity="test",
        verdict=CandidateVerdict(level="insufficient_evidence", threat_type="unknown", summary="test"),
        asserted_host_refs=["server-01"],
    )
    context = EntityResponseContextAdapter(AmbiguousData()).load(judgment)
    assert context.asset_context["hosts"] == []
    assert any("主机身份解析未完成" in item for item in context.missing_context)
    assert not any("未找到" in item for item in context.missing_context)


def test_workbench_manual_alert_creates_entity_clues_in_shared_layer(tmp_path):
    from threat_agent.bootstrap.workbench_bindings import build_alert_intake
    from threat_agent.contracts.situational_awareness import AlertQuery

    class Runs:
        def start_alert(self, raw):
            return "run-manual"

    settings = _settings(tmp_path)
    service = WorkbenchEventService(settings, project_root=ROOT)
    client = TestClient(create_app(InMemoryCaseReadStore(), demo_run_service=Runs(), event_service=service))
    alert = {"File_hash": "c" * 64, "File_path": "/tmp/demo-agent", "Sub_asset": "demo-host"}
    assert client.post("/api/intake", json={"alert": alert}).status_code == 202
    assert client.post("/api/intake", json={"alert": alert}).status_code == 202
    hosts = service.search_entities(text="demo-host", entity_type="host")["entities"]
    files = service.search_entities(text="/tmp/demo-agent", entity_type="file")["entities"]
    assert len(hosts) == len(files) == 1
    detail = service.entity_detail(hosts[0]["entity_ref"])
    assert len(detail["related_alerts"]) == 1
    assert detail["related_alerts"][0]["file_path"] == "/tmp/demo-agent"
    assert detail["snapshots"][0]["attributes"]["record_kind"] == "手工告警线索"
    alerts = SQLiteAlertStore(settings.workbench.alert_activity_store_path)
    try:
        assert len(alerts.search_alerts(host_refs=["demo-host"]).records) == 1
    finally:
        alerts.close()
    settings = settings.model_copy(update={"intake": settings.intake.model_copy(update={
        "enabled": True, "state_path": tmp_path / "intake.sqlite",
    })})
    connector = build_alert_intake(settings, SimpleNamespace(runtime_store=None), None)
    try:
        page = connector.source.query_alerts(AlertQuery(tenant_id="any", scope=Scope(host_ids=["demo-host"])))
        assert page.records == []
    finally:
        connector.close()
