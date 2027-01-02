"""Sets of IP addresses, and how much of the internet they cover."""

from __future__ import annotations

import ipaddress
from functools import lru_cache
from typing import NamedTuple

_BITS = {4: 32, 6: 128}


class Addresses(NamedTuple):
    """Addresses of one IP version, as sorted ranges that do not touch. Both ends are included."""

    version: int
    ranges: tuple[tuple[int, int], ...] = ()

    def union(self, other: Addresses) -> Addresses:
        merged: list[tuple[int, int]] = []
        for low, high in sorted(self.ranges + other.ranges):
            if merged and low <= merged[-1][1] + 1:
                merged[-1] = (merged[-1][0], max(high, merged[-1][1]))
            else:
                merged.append((low, high))
        return Addresses(self.version, tuple(merged))

    def only(self, other: Addresses) -> Addresses:
        """What is in both."""
        found = (
            (max(low, start), min(high, end)) for low, high in self.ranges for start, end in other.ranges
        )
        return Addresses(self.version, tuple((low, high) for low, high in found if low <= high))

    def without(self, other: Addresses) -> Addresses:
        gaps, start = [], 0
        for low, high in other.ranges:
            if start < low:
                gaps.append((start, low - 1))
            start = high + 1
        if start < 2 ** _BITS[self.version]:
            gaps.append((start, 2 ** _BITS[self.version] - 1))
        return self.only(Addresses(self.version, tuple(gaps)))

    def public_size(self) -> int:
        return sum(high - low + 1 for low, high in self.only(_INTERNET[self.version]).ranges)

    def cidrs(self) -> list[str]:
        kind = ipaddress.IPv4Address if self.version == 4 else ipaddress.IPv6Address
        return [
            str(n)
            for low, high in self.ranges
            for n in ipaddress.summarize_address_range(kind(low), kind(high))
        ]


@lru_cache(maxsize=4096)
def parse(source: str) -> Addresses | None:
    """The addresses in a range, or None for a source that is not one, such as a security group."""
    try:
        network = ipaddress.ip_network(source, strict=False)
    except ValueError:
        return None
    return Addresses(network.version, ((int(network.network_address), int(network.broadcast_address)),))


def _all_but(whole: str, *reserved: str) -> Addresses:
    left = parse(whole)
    for source in reserved:
        left = left.without(parse(source))
    return left


_INTERNET = {
    4: _all_but(
        "0.0.0.0/0",
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "224.0.0.0/3",
    ),
    6: _all_but("2000::/3", "2001:db8::/32"),
}
# The smallest ranges that count as huge (wider than an IPv4 /8) and as wide (an IPv4 /16).
_HUGE = {4: 2**25, 6: 2**112}
_WIDE = {4: 2**16, 6: 2**96}


def is_everyone(addresses: Addresses) -> bool:
    """True for nearly every public address. A few blocked ranges do not make a service private."""
    return addresses.public_size() >= 0.9 * _INTERNET[addresses.version].public_size()


def is_huge(addresses: Addresses) -> bool:
    """True for a large part of the internet, or all of it."""
    return addresses.public_size() >= _HUGE[addresses.version]


def is_wide(addresses: Addresses) -> bool:
    """True for more public addresses than one office or partner would have."""
    return addresses.public_size() >= _WIDE[addresses.version]


def cover_everyone(sources) -> bool:
    """True when address ranges together are nearly every public IPv4 or every public IPv6 address.

    A rule can say "everyone" with one range or with several, such as 0.0.0.0/1 and 128.0.0.0/1.
    """
    totals = {4: Addresses(4), 6: Addresses(6)}
    for addresses in filter(None, sources):
        totals[addresses.version] = totals[addresses.version].union(addresses)
    return any(map(is_everyone, totals.values()))
