"""pyexoline — an independent Python implementation of Regin's EXOline family of protocols.

Two channels are provided:

* :mod:`pyexoline.exoline` — EXOline-TCP (port 26486), the legacy binary protocol. No third-party
  dependency. This is the core of the package and is imported by default.
* :mod:`pyexoline.exosocket` — EXOsocket (WebSocket, port 80), the encrypted channel used by the
  vendor's PC tool and the controller's embedded web page. Optional; requires the ``[exosocket]`` extra
  (``websockets`` and ``cryptography``). Import it explicitly: ``from pyexoline import exosocket``.

This project is **not affiliated with, endorsed by, or supported by** Regin or Systemair. It is an
independent interoperability implementation; see the README for scope and provenance.
"""

from __future__ import annotations

from . import exoline

__version__ = "0.1.0"
__all__ = ["exoline", "__version__"]
