"""Exceptions raised by the EXOsocket client."""

from __future__ import annotations


class ExosocketError(RuntimeError):
    """Base class for EXOsocket communication or protocol errors."""


class ExosocketReadOnly(ExosocketError):
    """Attempt to emit a method not allowed on a read-only client."""


class ExosocketWriteForbidden(ExosocketError):
    """Attempt to write on a client that was not armed (``allow_write=False``)."""


class ExosocketUnknownName(ExosocketError):
    """A variable name is absent from the supplied name→index mapping.

    Raised *before* any emission, so the client never silently falls back to another index space.
    """
