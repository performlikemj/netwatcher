"""Identify the network the host is currently attached to.

The network is fingerprinted with a *hybrid* of two signals from the default
gateway (the router):

- **Gateway IP** -- always readable from the routing table while online.
- **Gateway MAC** -- read from the ARP cache. Stronger (an IP can be reused by a
  different router on a foreign network), but not always readable: on some
  runtime contexts the ARP cache appears empty to a spawned subprocess even at
  home, and some gateways (e.g. Cisco HSRP virtual IPs) filter the ICMP/UDP
  probes used to warm the cache.

The guard therefore treats the MAC as a signal that *strengthens* the verdict
when available but never *gates* it: if the MAC can be read on both the current
network and the saved home network, it decides; otherwise the gateway IP does.

This is a data-pollution guard, not a security boundary. The deliberate
trade-off: a false "home" on a foreign network that happens to share the same
gateway IP is acceptable (rare, low-harm), whereas a false "away"/"offline" at
home would pause monitoring on the user's own network and defeat the product. So
when a signal is missing we prefer to keep monitoring rather than pause.

Every function here swallows its own failures and returns ``None`` -- callers
treat ``None`` as "unknown", never as an error to handle.
"""
from __future__ import annotations

import logging
import re
import socket
import subprocess

logger = logging.getLogger(__name__)

_SUBPROCESS_TIMEOUT = 5.0

# Port used to nudge the kernel into ARP-resolving the gateway. 33434 is the
# base traceroute port -- an unused high UDP port; nothing needs to listen.
_ARP_WARM_UDP_PORT = 33434


def _run(cmd: list[str]) -> str | None:
    """Run a command and return stdout, or None on any failure."""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=_SUBPROCESS_TIMEOUT,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout


def get_gateway_ip() -> str | None:
    """Return the default gateway IP, or None when offline / on failure.

    Parses ``route -n get default`` (macOS/BSD). Returns None when there is no
    default route (e.g. the machine is offline) or the command cannot be run.
    """
    out = _run(["route", "-n", "get", "default"])
    if out is None:
        return None
    for line in out.splitlines():
        stripped = line.strip()
        if stripped.startswith("gateway:"):
            _, _, value = stripped.partition(":")
            value = value.strip()
            if value:
                return value
    return None


def _normalize_mac(raw: str) -> str | None:
    """Normalize a MAC to lowercase, zero-padded ``aa:bb:cc:dd:ee:ff``.

    macOS ``arp`` prints octets without leading zeros (e.g. ``0:1c:b3:...``),
    so each hex octet is padded to two digits. Returns None if the value is not
    six colon-separated hex octets (e.g. an "(incomplete)" ARP entry).
    """
    parts = raw.split(":")
    if len(parts) != 6:
        return None
    octets = []
    for part in parts:
        if not re.fullmatch(r"[0-9a-fA-F]{1,2}", part):
            return None
        octets.append(part.lower().zfill(2))
    return ":".join(octets)


def _arp_mac(gw_ip: str) -> str | None:
    """Read and normalize the gateway MAC from the ARP cache, or None.

    ``arp -n <ip>`` exits non-zero with "no entry" when the address is not
    currently cached, in which case _run returns None.
    """
    out = _run(["arp", "-n", gw_ip])
    if out is None:
        return None
    # Typical line: "? (10.0.0.1) at 0:1c:b3:aa:bb:cc on en0 ifscope [ethernet]"
    match = re.search(r"\bat\s+([0-9a-fA-F:]+)\b", out)
    if not match:
        return None
    return _normalize_mac(match.group(1))


def _warm_arp_cache_udp(gw_ip: str) -> None:
    """Nudge ARP resolution by sending one UDP datagram to the gateway.

    Sending to an on-link address forces the kernel to resolve its MAC, so this
    populates the ARP cache without needing ICMP -- which matters for gateways
    that filter ping. Nothing needs to receive the datagram; failures are
    ignored.
    """
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.5)
        sock.sendto(b"", (gw_ip, _ARP_WARM_UDP_PORT))
    except OSError:
        pass
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _warm_arp_cache_ping(gw_ip: str) -> None:
    """Provoke ARP resolution for the gateway by sending a single ping.

    The exit code is irrelevant -- the ping exists only to populate the ARP
    cache. ``-c 1`` sends one packet; ``-t 1`` caps the overall wait at 1 second
    on macOS. Ineffective against gateways that filter ICMP (hence the UDP
    attempt runs first).
    """
    try:
        subprocess.run(
            ["ping", "-c", "1", "-t", "1", gw_ip],
            capture_output=True,
            text=True,
            timeout=_SUBPROCESS_TIMEOUT,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def _resolve_gateway_mac(gw_ip: str) -> str | None:
    """Read the gateway MAC, warming a cold ARP cache if needed.

    Tries the ARP cache directly; on a miss, warms it with a UDP datagram (no
    ICMP required) and retries; on a further miss, warms with a ping and retries
    once more. Returns None if the MAC still can't be read. Worst case is ~2s.
    """
    mac = _arp_mac(gw_ip)
    if mac is not None:
        return mac

    _warm_arp_cache_udp(gw_ip)
    mac = _arp_mac(gw_ip)
    if mac is not None:
        return mac

    _warm_arp_cache_ping(gw_ip)
    return _arp_mac(gw_ip)


def get_gateway_mac() -> str | None:
    """Return the default gateway's MAC, normalized, or None.

    None when there is no default route (offline) or the MAC can't be read from
    this runtime context even after warming the cache.
    """
    gw_ip = get_gateway_ip()
    if not gw_ip:
        return None
    return _resolve_gateway_mac(gw_ip)


def get_network_identity() -> dict:
    """Return the current network fingerprint: gateway IP and (best-effort) MAC.

    ``{"gateway_ip": str|None, "gateway_mac": str|None}``. The IP is present
    whenever online; the MAC is filled in when readable (see module docstring
    for why it may be None even at home).
    """
    gw_ip = get_gateway_ip()
    mac = _resolve_gateway_mac(gw_ip) if gw_ip else None
    return {"gateway_ip": gw_ip, "gateway_mac": mac}
