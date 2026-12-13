from concurrent.futures import ThreadPoolExecutor
import sqlite3
import threading

from middleware_harness import TENANT, seed_store
from threat_agent.case_management import SingleHostBoundaryPolicy
from threat_agent.contracts import InvestigationToolLedger, Scope, ToolRuntimeContext
from threat_agent.data_foundation import SQLiteInvestigationDataAdapter
from threat_agent.data_foundation.adapters.activity_store import _LockedConnection
from threat_agent.judgment import InvestigationToolGateway


def test_shared_connection_keeps_concurrent_cursor_results_separate():
    connection = _LockedConnection(sqlite3.connect(":memory:", check_same_thread=False))
    barrier = threading.Barrier(8, timeout=10)

    def read(worker):
        barrier.wait()
        for sequence in range(150):
            row = connection.execute("SELECT ? AS worker, ? AS sequence", (worker, sequence)).fetchone()
            assert row == (worker, sequence)

    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(read, range(8)))
    finally:
        connection.close()


def test_parallel_identical_queries_keep_distinct_ids_and_complete_ledger(tmp_path):
    store = seed_store(tmp_path)
    barrier = threading.Barrier(6, timeout=10)

    class SynchronizedAdapter(SQLiteInvestigationDataAdapter):
        def query_process(self, query):
            barrier.wait()
            return super().query_process(query)

    context = ToolRuntimeContext(
        tenant_id=TENANT, case_id="case", run_id="run", scope=Scope(host_ids=[]),
    )
    policy = SingleHostBoundaryPolicy(tenant_id=TENANT, case_id="case", run_id="run")
    ledger = InvestigationToolLedger()
    gateway = InvestigationToolGateway(SynchronizedAdapter(store), policy)
    try:
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(
                lambda _: gateway.invoke("query_process_activities", {}, context, ledger), range(6),
            ))
        assert len({result.query_id for result in results}) == 6
        assert len(ledger.query_results) == len(ledger.traces) == 6
        assert sorted(trace.sequence for trace in ledger.traces) == list(range(1, 7))
        assert set(ledger.authorized_activity_refs) == {"activity-p1", "activity-p2"}
        assert {result.query_id for result in results} == {result.query_id for result in ledger.query_results}

        # Rebuilding a gateway for an existing ledger must not reuse an ID.
        resumed = InvestigationToolGateway(SQLiteInvestigationDataAdapter(store), policy)
        new_result = resumed.invoke("query_process_activities", {}, context, ledger)
        assert new_result.query_id not in {result.query_id for result in results}
    finally:
        store.close()
