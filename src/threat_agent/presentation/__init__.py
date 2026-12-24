"""Stable case projections and read-only presentation adapters."""

from .projection.case_projector import case_read_payload
from .read_model.store import InMemoryCaseReadStore

__all__ = ["InMemoryCaseReadStore", "case_read_payload"]
