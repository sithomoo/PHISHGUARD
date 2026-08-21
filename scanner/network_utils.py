"""Bounded, cached network lookup helpers used by scanners."""

from functools import lru_cache

import dns.resolver
import whois

DNS_TIMEOUT_SECONDS = 5.0
WHOIS_TIMEOUT_SECONDS = 5


@lru_cache(maxsize=256)
def resolve_host(hostname: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Resolve a hostname with bounded DNS lifetime and process-local caching."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = DNS_TIMEOUT_SECONDS
    resolver.lifetime = DNS_TIMEOUT_SECONDS
    ipv4 = tuple(sorted({answer.to_text() for answer in resolver.resolve(hostname, "A")}))
    ipv6 = tuple(sorted({answer.to_text() for answer in resolver.resolve(hostname, "AAAA")}))
    return ipv4, ipv6


@lru_cache(maxsize=256)
def resolve_first_ipv4(hostname: str) -> str | None:
    """Return one cached IPv4 address or None when resolution is unavailable."""
    ipv4, _ = resolve_host(hostname)
    return ipv4[0] if ipv4 else None


@lru_cache(maxsize=128)
def cached_whois(hostname: str):
    """Perform one bounded WHOIS query per hostname per process."""
    return whois.whois(hostname, timeout=WHOIS_TIMEOUT_SECONDS)
