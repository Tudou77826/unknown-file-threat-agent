from __future__ import annotations

from ...shared.errors import AmbiguousEntityReference, DataAccessError

__all__ = ["AmbiguousEntityReference", "DataAccessError", "DataQueryFailed", "UnsupportedDataQuery"]


class UnsupportedDataQuery(DataAccessError):
    """The configured source does not provide this read capability."""


class DataQueryFailed(DataAccessError):
    """A supported source query failed; this is not a successful empty result."""
