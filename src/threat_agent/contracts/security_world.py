"""Source-backed state, coverage and assessment for the security data layer."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import Field, model_validator

from ..shared import StrictModel


class EvidenceSource(StrictModel):
    source_system: str = Field(min_length=1)
    source_ref: str = Field(min_length=1)
    collected_at: datetime | None = None
    available_at: datetime | None = None


class SecurityState(StrictModel):
    """An actual or expected state observed at a particular time."""

    state_id: str = Field(min_length=1)
    subject_ref: str = Field(min_length=1)
    state_type: Literal[
        "host_config", "business", "workload", "network_interface", "firewall",
        "account", "service", "software", "security_control",
    ]
    basis: Literal["actual", "expected"]
    observed_at: datetime
    valid_until: datetime | None = None
    attributes: dict[str, Any] = Field(default_factory=dict)
    source: EvidenceSource

    @model_validator(mode="after")
    def validate_times(self) -> "SecurityState":
        if self.observed_at.utcoffset() is None or (self.valid_until and self.valid_until.utcoffset() is None):
            raise ValueError("state times must include a timezone")
        if self.valid_until and self.valid_until < self.observed_at:
            raise ValueError("valid_until cannot precede observed_at")
        return self


class DataCoverage(StrictModel):
    """Distinguish a known empty result from absent or stale collection."""

    coverage_id: str = Field(min_length=1)
    subject_ref: str = Field(min_length=1)
    domain: str = Field(min_length=1)
    start_time: datetime
    end_time: datetime
    status: Literal["covered", "empty", "not_collected", "not_applicable", "stale", "unknown"]
    reason: str | None = None
    source: EvidenceSource

    @model_validator(mode="after")
    def validate_window(self) -> "DataCoverage":
        if self.start_time.utcoffset() is None or self.end_time.utcoffset() is None:
            raise ValueError("coverage times must include a timezone")
        if self.end_time < self.start_time:
            raise ValueError("coverage end cannot precede start")
        return self


class SecurityAssessment(StrictModel):
    """A sourced judgment, distinct from an observed activity."""

    assessment_id: str = Field(min_length=1)
    subject_refs: list[str] = Field(min_length=1)
    assessment_type: Literal["alert", "reputation", "vulnerability", "judgment"]
    conclusion: str = Field(min_length=1)
    observed_at: datetime
    supporting_refs: list[str] = Field(default_factory=list)
    source: EvidenceSource
