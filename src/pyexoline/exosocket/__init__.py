"""EXOsocket: the Regin WebSocket channel (sub-protocol ``EXOsocket``, port 80).

Optional subpackage. Requires the ``[exosocket]`` extra (``websockets`` and ``cryptography``). This is an
independent reimplementation of the vendor handshake, challenge-response login and AES-PCBC session cipher,
for interoperability; it is not affiliated with or endorsed by Regin or Systemair. Firmware/backup/restore
functions are intentionally **not** implemented.
"""

from __future__ import annotations

from .client import (
    Authentication,
    Capabilities,
    ExosocketClient,
    ReadPoint,
    WritePoint,
)
from .crypto import PCBC, challenge_response, derive_auth_key
from .errors import (
    ExosocketError,
    ExosocketReadOnly,
    ExosocketUnknownName,
    ExosocketWriteForbidden,
)
from .names import load_name_index, merge_name_index
from .transport import AsyncWSTransport, Transport

__all__ = [
    "ExosocketClient", "Capabilities", "Authentication", "ReadPoint", "WritePoint",
    "PCBC", "challenge_response", "derive_auth_key",
    "load_name_index", "merge_name_index",
    "AsyncWSTransport", "Transport",
    "ExosocketError", "ExosocketReadOnly", "ExosocketWriteForbidden", "ExosocketUnknownName",
]
