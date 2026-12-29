"""EXOline-TCP: the Regin binary protocol on TCP port 26486.

Public API for reading and writing single variables on a Regin/Systemair Access controller over the
legacy EXOline-TCP link. Validated against a Systemair Access 4.7 controller; see the project README for
the (narrow) scope of what has been confirmed on real hardware.
"""

from __future__ import annotations

from .addressing import (
    AddressTable,
    extended_address,
    load_address_table,
    long_address,
    split_type,
)
from .client import ExolineClient
from .codec import WRITABLE_TYPES, decode_value, encode_value
from .errors import (
    ExolineConnectionError,
    ExolineError,
    ExolineFrameError,
    ExolineNak,
    ExolineUnestablishedFrame,
)
from .frame import (
    EOM,
    ESC,
    SOA,
    SOM,
    build_request,
    escape,
    parse_read_response,
    parse_write_ack,
    unescape,
    xor,
)
from .messages import build_read_request, build_write_request
from .transport import PORT_DEFAULT, AsyncTCPTransport, Transport

__all__ = [
    "AddressTable", "load_address_table", "long_address", "extended_address", "split_type",
    "ExolineClient", "AsyncTCPTransport", "Transport", "PORT_DEFAULT",
    "decode_value", "encode_value", "WRITABLE_TYPES",
    "build_request", "build_read_request", "build_write_request",
    "parse_read_response", "parse_write_ack", "escape", "unescape", "xor",
    "SOM", "SOA", "EOM", "ESC",
    "ExolineError", "ExolineConnectionError", "ExolineFrameError", "ExolineNak", "ExolineUnestablishedFrame",
]
