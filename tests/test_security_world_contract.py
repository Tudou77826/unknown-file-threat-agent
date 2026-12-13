from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from threat_agent.contracts.security_world import DataCoverage, EvidenceSource, SecurityState


def test_state_preserves_expected_and_actual_as_distinct_source_backed_records():
    source = EvidenceSource(source_system="inventory", source_ref="raw:42")
    values = dict(subject_ref="host:1", state_type="firewall", observed_at=datetime.now(timezone.utc),
                  attributes={"rules": []}, source=source)
    actual = SecurityState(state_id="actual", basis="actual", **values)
    expected = SecurityState(state_id="expected", basis="expected", **values)
    assert actual.basis != expected.basis
    assert actual.source.source_ref == "raw:42"


def test_coverage_distinguishes_empty_and_not_collected_and_rejects_invalid_window():
    stamp = datetime(2026, 1, 1, tzinfo=timezone.utc)
    values = dict(subject_ref="host:1", domain="network", start_time=stamp, end_time=stamp,
                  source=EvidenceSource(source_system="sensor", source_ref="raw:coverage"))
    assert DataCoverage(coverage_id="a", status="empty", **values).status != (
        DataCoverage(coverage_id="b", status="not_collected", **values).status
    )
    with pytest.raises(ValidationError):
        DataCoverage(coverage_id="c", status="covered", **{**values, "end_time": stamp.replace(year=2025)})
