"""Exceptions raised by the EXOline-TCP client and codec."""

from __future__ import annotations


class ExolineError(Exception):
    """Base class for every EXOline error."""


class ExolineConnectionError(ExolineError):
    """A connection could not be opened, or a send/receive failed."""


class ExolineFrameError(ExolineError):
    """A frame is malformed, truncated, or has an invalid checksum."""


class ExolineNak(ExolineError):
    """The controller returned a negative acknowledgement (object absent, access refused, …).

    ``code`` is the single error byte observed on the wire. It is *not* restricted to a fixed
    table: controllers have been seen to return codes (0x15, 0x29, 0x01, …) that no published
    list contained, so a NAK is recognised by frame *shape* (a one-byte body that is not the
    empty-string value 0x00), never by a code allowlist.
    """

    def __init__(self, code: int) -> None:
        self.code = code
        super().__init__(f"EXOline NAK 0x{code:02X}")


class ExolineUnestablishedFrame(ExolineError):
    """A frame whose wire encoding has not been established for the requested type/form.

    Raised *instead of guessing*. The library refuses rather than risk emitting a wrong byte
    sequence (which, on a write, could set the wrong value).
    """
