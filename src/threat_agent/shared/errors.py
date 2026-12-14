"""Errors shared across data providers and their consumers."""


class DataAccessError(ValueError):
    """A query violates its explicit data-access context."""


class AmbiguousEntityReference(DataAccessError):
    """More than one entity matches a reference; no identity was selected."""


class SourceUnavailable(RuntimeError):
    """An external workbench read could not be completed safely."""
