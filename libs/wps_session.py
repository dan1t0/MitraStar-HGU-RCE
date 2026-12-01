#!/usr/bin/env python3
"""wps_session.py — WPS session constants and ASSOC body builder.

The ASSOC request uses the open-system WPS enrollee form (no RSNE), which the
target AP accepts with status=0. The SSID and channel are target-specific, so
they are parameterized in `assoc_body()`.
"""

# Open-system auth: alg=open, seq=1, status=0.
AUTH_BODY = bytes.fromhex("0000" "0100" "0000")

# Exact WFA WPS enrollee identity from the reference capture (spec value, 29 B).
IDENT = b"WFA-SimpleConfig-Enrollee-1-0"

# Fixed capability + listen interval (from the reference capture).
_CAPAB_LISTEN = bytes.fromhex("11140a00")

# Supported rates / extended rates IEs (standard 802.11, not target-specific).
_RATES = bytes.fromhex("010882848b962430486c")
_XRATES = bytes.fromhex("32040c121860")


def assoc_body(ssid: str, channel: int) -> bytes:
    """Build the ASSOC request body: capability + listen interval + IEs.

    The IE order is SSID (id 0), supported rates (id 1), extended rates (id 50)
    and DS parameter (id 3). The DS parameter must match the radio channel.
    """
    b = bytearray(_CAPAB_LISTEN)
    s = ssid.encode()
    b += b"\x00" + bytes([len(s)]) + s            # SSID IE
    b += _RATES
    b += _XRATES
    b += b"\x03\x01" + bytes([channel & 0xFF])    # DS parameter IE
    return bytes(b)
