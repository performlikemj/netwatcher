"""IP enrichment module for looking up external IP information."""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import socket
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class IPEnrichment:
    """Enrichment data for an IP address."""
    ip: str
    is_private: bool = False
    is_multicast: bool = False
    is_loopback: bool = False

    # Reverse DNS
    hostname: Optional[str] = None

    # WHOIS/ASN data
    asn: Optional[str] = None
    asn_org: Optional[str] = None
    asn_country: Optional[str] = None

    # Abuse contact
    abuse_contact: Optional[str] = None

    # Network info
    network: Optional[str] = None
    network_name: Optional[str] = None

    # Additional context
    tags: list[str] = field(default_factory=list)
    notes: Optional[str] = None


def is_private_ip(ip: str) -> bool:
    """Check if an IP address is private/internal."""
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast
    except ValueError:
        return False


def get_ip_type(ip: str) -> dict:
    """Get basic IP type information."""
    try:
        addr = ipaddress.ip_address(ip)
        return {
            "is_private": addr.is_private,
            "is_loopback": addr.is_loopback,
            "is_multicast": addr.is_multicast,
            "is_link_local": addr.is_link_local,
            "is_reserved": addr.is_reserved,
            "version": addr.version,
        }
    except ValueError:
        return {"error": "Invalid IP address"}


async def reverse_dns(ip: str) -> Optional[str]:
    """Perform reverse DNS lookup."""
    try:
        loop = asyncio.get_event_loop()
        result = await loop.run_in_executor(
            None,
            lambda: socket.gethostbyaddr(ip)
        )
        return result[0] if result else None
    except (socket.herror, socket.gaierror, OSError):
        return None


async def whois_lookup(ip: str) -> dict:
    """
    Perform WHOIS lookup using RDAP (Registration Data Access Protocol).
    Falls back to basic info if RDAP is unavailable.
    """
    import urllib.request
    import urllib.error

    result = {
        "asn": None,
        "asn_org": None,
        "asn_country": None,
        "network": None,
        "network_name": None,
        "abuse_contact": None,
    }

    # Try RDAP lookup (modern WHOIS replacement)
    rdap_urls = [
        f"https://rdap.arin.net/registry/ip/{ip}",
        f"https://rdap.db.ripe.net/ip/{ip}",
        f"https://rdap.apnic.net/ip/{ip}",
    ]

    for url in rdap_urls:
        try:
            loop = asyncio.get_event_loop()

            def fetch():
                req = urllib.request.Request(url, headers={"Accept": "application/json"})
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return json.loads(resp.read().decode())

            data = await loop.run_in_executor(None, fetch)

            # Parse RDAP response
            if "handle" in data:
                result["network"] = data.get("handle")

            if "name" in data:
                result["network_name"] = data.get("name")

            # Get country from events or entities
            if "country" in data:
                result["asn_country"] = data.get("country")

            # Parse entities for org info
            for entity in data.get("entities", []):
                roles = entity.get("roles", [])
                if "registrant" in roles or "administrative" in roles:
                    vcard = entity.get("vcardArray", [])
                    if len(vcard) > 1:
                        for item in vcard[1]:
                            if item[0] == "fn":
                                result["asn_org"] = item[3]
                            elif item[0] == "email" and "abuse" in roles:
                                result["abuse_contact"] = item[3]

                if "abuse" in roles:
                    vcard = entity.get("vcardArray", [])
                    if len(vcard) > 1:
                        for item in vcard[1]:
                            if item[0] == "email":
                                result["abuse_contact"] = item[3]

            # Get CIDR
            if "cidr0_cidrs" in data:
                cidrs = data["cidr0_cidrs"]
                if cidrs:
                    c = cidrs[0]
                    result["network"] = f"{c.get('v4prefix', c.get('v6prefix', ''))}/{c.get('length', '')}"

            break  # Success, don't try other RDAPs

        except (urllib.error.URLError, urllib.error.HTTPError, json.JSONDecodeError, TimeoutError):
            continue
        except Exception as e:
            logger.debug(f"RDAP lookup failed for {ip}: {e}")
            continue

    return result


# Well-known IP ranges for quick classification
KNOWN_RANGES = {
    "8.8.8.0/24": {"name": "Google Public DNS", "tags": ["dns", "google"]},
    "8.8.4.0/24": {"name": "Google Public DNS", "tags": ["dns", "google"]},
    "1.1.1.0/24": {"name": "Cloudflare DNS", "tags": ["dns", "cloudflare"]},
    "1.0.0.0/24": {"name": "Cloudflare DNS", "tags": ["dns", "cloudflare"]},
    "208.67.222.0/24": {"name": "OpenDNS", "tags": ["dns", "cisco"]},
    "208.67.220.0/24": {"name": "OpenDNS", "tags": ["dns", "cisco"]},
    "9.9.9.0/24": {"name": "Quad9 DNS", "tags": ["dns", "quad9"]},
    "13.0.0.0/8": {"name": "Amazon AWS", "tags": ["cloud", "aws"]},
    "52.0.0.0/8": {"name": "Amazon AWS", "tags": ["cloud", "aws"]},
    "54.0.0.0/8": {"name": "Amazon AWS", "tags": ["cloud", "aws"]},
    "34.0.0.0/8": {"name": "Google Cloud", "tags": ["cloud", "gcp"]},
    "35.0.0.0/8": {"name": "Google Cloud", "tags": ["cloud", "gcp"]},
    "20.0.0.0/8": {"name": "Microsoft Azure", "tags": ["cloud", "azure"]},
    "40.0.0.0/8": {"name": "Microsoft Azure", "tags": ["cloud", "azure"]},
    "104.16.0.0/12": {"name": "Cloudflare CDN", "tags": ["cdn", "cloudflare"]},
    "172.217.0.0/16": {"name": "Google Services", "tags": ["google"]},
    "142.250.0.0/16": {"name": "Google Services", "tags": ["google"]},
    "151.101.0.0/16": {"name": "Fastly CDN", "tags": ["cdn", "fastly"]},
    "199.232.0.0/16": {"name": "Fastly CDN", "tags": ["cdn", "fastly"]},
}


def check_known_ranges(ip: str) -> Optional[dict]:
    """Check if IP belongs to a known range."""
    try:
        addr = ipaddress.ip_address(ip)
        for cidr, info in KNOWN_RANGES.items():
            network = ipaddress.ip_network(cidr, strict=False)
            if addr in network:
                return info
    except ValueError:
        pass
    return None


async def enrich_ip(ip: str, skip_whois: bool = False) -> IPEnrichment:
    """
    Perform full IP enrichment.

    Args:
        ip: The IP address to enrich
        skip_whois: Skip WHOIS lookup (faster but less info)

    Returns:
        IPEnrichment object with all available data
    """
    enrichment = IPEnrichment(ip=ip)

    # Basic IP type info
    ip_type = get_ip_type(ip)
    enrichment.is_private = ip_type.get("is_private", False)
    enrichment.is_multicast = ip_type.get("is_multicast", False)
    enrichment.is_loopback = ip_type.get("is_loopback", False)

    # Check known ranges first
    known = check_known_ranges(ip)
    if known:
        enrichment.network_name = known.get("name")
        enrichment.tags = known.get("tags", [])

    # For private IPs, skip external lookups
    if enrichment.is_private or enrichment.is_loopback:
        enrichment.tags.append("internal")
        return enrichment

    # Perform lookups in parallel
    tasks = [reverse_dns(ip)]
    if not skip_whois:
        tasks.append(whois_lookup(ip))

    results = await asyncio.gather(*tasks, return_exceptions=True)

    # Reverse DNS
    if not isinstance(results[0], Exception):
        enrichment.hostname = results[0]

    # WHOIS
    if len(results) > 1 and not isinstance(results[1], Exception):
        whois_data = results[1]
        enrichment.asn = whois_data.get("asn")
        enrichment.asn_org = whois_data.get("asn_org")
        enrichment.asn_country = whois_data.get("asn_country")
        enrichment.network = whois_data.get("network")
        enrichment.abuse_contact = whois_data.get("abuse_contact")
        if whois_data.get("network_name") and not enrichment.network_name:
            enrichment.network_name = whois_data.get("network_name")

    return enrichment


def enrichment_to_dict(e: IPEnrichment) -> dict:
    """Convert IPEnrichment to a dictionary for JSON serialization."""
    return {
        "ip": e.ip,
        "is_private": e.is_private,
        "is_multicast": e.is_multicast,
        "is_loopback": e.is_loopback,
        "hostname": e.hostname,
        "asn": e.asn,
        "asn_org": e.asn_org,
        "asn_country": e.asn_country,
        "abuse_contact": e.abuse_contact,
        "network": e.network,
        "network_name": e.network_name,
        "tags": e.tags,
        "notes": e.notes,
    }
