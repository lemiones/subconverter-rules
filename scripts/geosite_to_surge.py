#!/usr/bin/env python3
"""Generate a Surge module that maintains [General] always-real-ip.

The script parses a V2Ray geosite.dat file (for example, the one published
by Loyalsoldier/v2ray-rules-dat), extracts the selected categories, expands
their domain entries into Surge Host List patterns, merges a curated core
list, and writes a Surge .sgmodule using %APPEND%.

Only the Python standard library is required.
"""

from __future__ import annotations

import argparse
import fnmatch
import re
import sys
from pathlib import Path

# --- protobuf wire types -----------------------------------------------------
_WIRE_VARINT = 0
_WIRE_64BIT = 1
_WIRE_LEN = 2
_WIRE_32BIT = 5

# --- V2Ray geosite Domain.Type ----------------------------------------------
_PLAIN = 0   # keyword/substring match; not expressible as a Surge Host List
_REGEX = 1   # regular expression; not expressible as a Surge Host List
_DOMAIN = 2  # matches the domain and all subdomains
_FULL = 3    # matches the exact domain only

# Strict DNS name for geosite-derived entries: no wildcards, and labels may
# not start or end with a hyphen.
_DNS_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_DNS_NAME_RE = re.compile(rf"^{_DNS_LABEL}(?:\.{_DNS_LABEL})*$", re.IGNORECASE)

# Curated core patterns may contain Surge Host List wildcards. A leading '-'
# is Surge exclusion syntax and is rejected. The token must contain at least
# one alphanumeric character, so bare '*', '?' and '*.*' are rejected.
_CORE_LABEL = r"[a-z0-9_*?](?:[a-z0-9_*?-]{0,61}[a-z0-9_*?])?"
_CORE_PATTERN_RE = re.compile(rf"^{_CORE_LABEL}(?:\.{_CORE_LABEL})*$", re.IGNORECASE)
_ALNUM_RE = re.compile(r"[a-z0-9]", re.IGNORECASE)

_SIMPLE_HOSTNAME = "<simple-hostname>"
_MAX_HOST_LEN = 255
_REVERSE_DNS_SUFFIXES = (".in-addr.arpa", ".ip6.arpa")


# --- Minimal protobuf wire decoder ------------------------------------------
def read_varint(buf: bytes, offset: int) -> tuple[int, int]:
    """Read a base-128 varint, returning (value, new_offset)."""
    value = 0
    shift = 0
    while True:
        if offset >= len(buf):
            raise ValueError("truncated varint")
        byte = buf[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, offset
        shift += 7
        if shift > 63:
            raise ValueError("varint is too long")


def iter_fields(buf: bytes):
    """Yield (field_number, wire_type, value) for a protobuf message."""
    offset = 0
    size = len(buf)
    while offset < size:
        key, offset = read_varint(buf, offset)
        field, wire = key >> 3, key & 0x07
        if field == 0:
            raise ValueError("invalid field number 0")
        if wire == _WIRE_VARINT:
            value, offset = read_varint(buf, offset)
        elif wire == _WIRE_64BIT:
            if offset + 8 > size:
                raise ValueError("truncated 64-bit field")
            value = buf[offset:offset + 8]
            offset += 8
        elif wire == _WIRE_LEN:
            length, offset = read_varint(buf, offset)
            if offset + length > size:
                raise ValueError("truncated length-delimited field")
            value = buf[offset:offset + length]
            offset += length
        elif wire == _WIRE_32BIT:
            if offset + 4 > size:
                raise ValueError("truncated 32-bit field")
            value = buf[offset:offset + 4]
            offset += 4
        else:
            raise ValueError(f"unsupported protobuf wire type {wire}")
        yield field, wire, value


def parse_domain(payload: bytes) -> tuple[int, str] | None:
    """Parse one GeoSite.Domain message."""
    domain_type = _PLAIN
    value: str | None = None
    for field, wire, raw in iter_fields(payload):
        if field == 1 and wire == _WIRE_VARINT:
            domain_type = raw
        elif field == 2 and wire == _WIRE_LEN:
            value = raw.decode("utf-8", "replace").strip()
        # field 3 contains attributes (for example @cn). The always-real-ip
        # list is not attribute-aware, so all attributes are intentionally
        # ignored and every entry in the category is included.
    if not value:
        return None
    return domain_type, value


def parse_geosite(path: Path, wanted: set[str]) -> dict[str, list[tuple[int, str]]]:
    """Parse geosite.dat and return only the wanted categories."""
    data = path.read_bytes()
    sites: dict[str, list[tuple[int, str]]] = {}

    for field, wire, payload in iter_fields(data):
        if field != 1 or wire != _WIRE_LEN:
            continue  # GeoSiteList.entry

        country_code: str | None = None
        pending: list[bytes] = []
        for inner_field, inner_wire, raw in iter_fields(payload):
            if inner_field == 1 and inner_wire == _WIRE_LEN:
                country_code = raw.decode("utf-8", "replace").strip().upper()
            elif inner_field == 2 and inner_wire == _WIRE_LEN:
                if country_code is None:
                    pending.append(raw)
                elif country_code in wanted:
                    parsed = parse_domain(raw)
                    if parsed:
                        sites.setdefault(country_code, []).append(parsed)

        # Defensive fallback for a serializer that emits domain entries before
        # the country_code field (the official Go serializer does not).
        if country_code in wanted and pending:
            for raw in pending:
                parsed = parse_domain(raw)
                if parsed:
                    sites.setdefault(country_code, []).append(parsed)

    return sites


# --- Host List helpers -------------------------------------------------------
def is_reverse_dns(value: str) -> bool:
    return value.endswith(_REVERSE_DNS_SUFFIXES)


def valid_dns_name(token: str) -> bool:
    """Validate a literal DNS name coming from geosite data."""
    return len(token) <= 253 and bool(_DNS_NAME_RE.fullmatch(token))


def valid_core_pattern(token: str) -> bool:
    """Validate a curated core pattern, allowing Surge * and ? wildcards."""
    if token.lower() == _SIMPLE_HOSTNAME:
        return True
    return (
        len(token) <= _MAX_HOST_LEN
        and bool(_ALNUM_RE.search(token))
        and bool(_CORE_PATTERN_RE.fullmatch(token))
    )


def valid_generated_pattern(token: str) -> bool:
    """Validate an expanded geosite token (literal name or *.suffix)."""
    if token.startswith("*."):
        token = token[2:]
    return valid_dns_name(token)


def expand_entry(domain_type: int, value: str, skip_reverse_dns: bool):
    """Expand one geosite entry into Surge Host List patterns.

    Returns (tokens, skip_reason). A suffix entry such as example.com yields
    both example.com and *.example.com because Surge's wildcard does not
    include the base domain.
    """
    value = value.strip().lower().rstrip(".")
    if domain_type == _REGEX:
        return [], "regex"
    if domain_type == _PLAIN:
        return [], "plain"
    if not value:
        return [], "invalid"
    if domain_type not in (_FULL, _DOMAIN):
        return [], f"unknown-type-{domain_type}"
    # Validate the raw geosite value before expanding it. This rejects
    # wildcards, leading '-' and other Host List syntax in upstream data.
    if not valid_dns_name(value):
        return [], "invalid"
    if skip_reverse_dns and is_reverse_dns(value):
        return [], "reverse-dns"
    if domain_type == _FULL:
        return [value], None
    return [value, f"*.{value}"], None


def load_host_list(path: Path) -> list[str]:
    """Read a simple host list file (one pattern per line, commas allowed)."""
    tokens: list[str] = []
    for raw_line in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", "//", ";")):
            continue
        line = line.split("#", 1)[0]
        line = line.split("//", 1)[0]
        for part in line.split(","):
            token = part.strip()
            if token:
                tokens.append(token)
    return tokens


def build_host_list(
    core_tokens: list[str],
    sites: dict[str, list[tuple[int, str]]],
    categories: list[str],
    excludes: set[str],
    skip_reverse_dns: bool,
) -> tuple[list[str], dict]:
    tokens: list[str] = []
    seen: set[str] = set()
    stats = {
        "added": 0,
        "invalid": 0,
        "excluded": 0,
        "duplicates": 0,
        "subsumed": 0,
        "categories": {},
    }

    def is_excluded(key: str) -> bool:
        base = key[2:] if key.startswith("*.") else key
        for pattern in excludes:
            if fnmatch.fnmatchcase(key, pattern) or fnmatch.fnmatchcase(base, pattern):
                return True
        return False

    def add(token: str, validator) -> str:
        if not validator(token):
            return "invalid"
        key = token.lower()
        if is_excluded(key):
            return "excluded"
        if key in seen:
            return "duplicates"
        seen.add(key)
        tokens.append(token)
        return "added"

    for token in core_tokens:
        stats[add(token, valid_core_pattern)] += 1

    for category in categories:
        entries = sites.get(category, [])
        cat_stats = {
            "entries": len(entries),
            "added": 0,
            "regex": 0,
            "plain": 0,
            "reverse_dns": 0,
            "invalid": 0,
            "excluded": 0,
            "duplicates": 0,
        }
        expanded: list[str] = []
        for domain_type, value in entries:
            parts, reason = expand_entry(domain_type, value, skip_reverse_dns)
            if reason == "regex":
                cat_stats["regex"] += 1
            elif reason == "plain":
                cat_stats["plain"] += 1
            elif reason == "reverse-dns":
                cat_stats["reverse_dns"] += 1
            elif reason == "invalid":
                cat_stats["invalid"] += 1
                stats["invalid"] += 1
            elif parts:
                expanded.extend(parts)
            else:
                # Unknown future Domain.Type; count it as invalid rather than
                # silently producing a wrong match.
                cat_stats["invalid"] += 1
                stats["invalid"] += 1
        for token in sorted(set(expanded), key=str.lower):
            outcome = add(token, valid_generated_pattern)
            stats[outcome] += 1
            cat_stats[outcome] += 1
        stats["categories"][category] = cat_stats

    # Drop entries already covered by a wildcard pattern (or by the
    # <simple-hostname> token). For example stun.* covers every literal
    # stun.example.com entry, and ntp*.mfeed.ad.jp covers the individual
    # mfeed hosts. This only removes redundant tokens; it never broadens
    # the list beyond the patterns already present.
    pattern_tokens = [
        token
        for token in tokens
        if "*" in token or "?" in token or token.lower() == _SIMPLE_HOSTNAME.lower()
    ]
    has_simple_hostname = any(
        token.lower() == _SIMPLE_HOSTNAME.lower() for token in pattern_tokens
    )

    def subsumed_by(token: str) -> str | None:
        lowered = token.lower()
        if lowered == _SIMPLE_HOSTNAME.lower():
            return None
        if has_simple_hostname and "." not in lowered:
            return _SIMPLE_HOSTNAME
        for pattern in pattern_tokens:
            lowered_pattern = pattern.lower()
            if lowered_pattern == lowered or lowered_pattern == _SIMPLE_HOSTNAME.lower():
                continue
            if not fnmatch.fnmatchcase(lowered, lowered_pattern):
                continue
            # Avoid dropping both sides of a mutual wildcard match.
            if ("*" in lowered or "?" in lowered) and fnmatch.fnmatchcase(
                lowered_pattern, lowered
            ):
                continue
            return pattern
        return None

    compacted: list[str] = []
    for token in tokens:
        if subsumed_by(token) is not None:
            stats["subsumed"] += 1
        else:
            compacted.append(token)
    tokens = compacted

    return tokens, stats


def generate_module(
    tokens: list[str],
    source: str,
    categories: list[str],
    mode: str,
) -> str:
    if not tokens:
        raise ValueError("refusing to generate an empty always-real-ip list")

    prefix = "%APPEND% " if mode == "append" else ""
    value = prefix + ", ".join(tokens)
    verb = "Append" if mode == "append" else "Replace"
    description = (
        f"{verb} curated plus geosite-derived hostnames (LAN, NTP, STUN/TURN, "
        "captive portal, game consoles) in always-real-ip. Do not edit it "
        "manually, edit the source files below and let the workflow regenerate it."
    )
    header = "\n".join(
        [
            "#!name=Always Real IP List",
            f"#!desc={description}",
            "#!author=lemione",
            "#!homepage=https://github.com/lemiones/subconverter-rules",
            "#!category=DNS",
            "",
            f"# Source: {source}",
            f"# Categories: {', '.join(categories)}",
            "# Regenerate with scripts/geosite_to_surge.py; edit the files in data/ instead.",
            "",
            "[General]",
            f"always-real-ip = {value}",
            "",
        ]
    )
    return header


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate a Surge always-real-ip module from geosite.dat."
    )
    parser.add_argument("--geosite", required=True, type=Path,
                        help="path to geosite.dat")
    parser.add_argument("--categories", nargs="+", required=True,
                        help="geosite category names, for example PRIVATE CATEGORY-NTP")
    parser.add_argument("--core", required=True, type=Path,
                        help="curated host list merged into the output")
    parser.add_argument("--exclude", type=Path,
                        help="optional host patterns to omit from the output")
    parser.add_argument("--module", required=True, type=Path,
                        help="output .sgmodule path")
    parser.add_argument("--source", default="unknown",
                        help="source description recorded in the module header")
    parser.add_argument("--mode", choices=("append", "override"), default="append",
                        help="append to or replace the profile's always-real-ip value")
    parser.add_argument("--skip-reverse-dns", action=argparse.BooleanOptionalAction,
                        default=True,
                        help="drop in-addr.arpa/ip6.arpa zones (default: skip)")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)

    categories: list[str] = []
    for category in args.categories:
        normalized = category.strip().upper()
        if normalized and normalized not in categories:
            categories.append(normalized)

    if not args.geosite.is_file():
        print(f"error: geosite file not found: {args.geosite}", file=sys.stderr)
        return 2
    if not args.core.is_file():
        print(f"error: core list not found: {args.core}", file=sys.stderr)
        return 2

    try:
        sites = parse_geosite(args.geosite, set(categories))
    except (OSError, ValueError) as exc:
        print(f"error: cannot parse geosite file: {exc}", file=sys.stderr)
        return 2

    missing = [category for category in categories if category not in sites]
    if missing:
        print(
            "error: category not found in geosite.dat: " + ", ".join(missing),
            file=sys.stderr,
        )
        return 2

    try:
        excludes: set[str] = set()
        if args.exclude:
            if not args.exclude.is_file():
                print(f"error: exclude list not found: {args.exclude}", file=sys.stderr)
                return 2
            excludes = {token.lower() for token in load_host_list(args.exclude)}

        core_tokens = load_host_list(args.core)
        tokens, stats = build_host_list(
            core_tokens, sites, categories, excludes, args.skip_reverse_dns
        )
        if not tokens:
            print("error: generated host list is empty", file=sys.stderr)
            return 2

        module = generate_module(tokens, args.source, categories, args.mode)
        args.module.parent.mkdir(parents=True, exist_ok=True)
        args.module.write_text(module, encoding="utf-8", newline="\n")
    except (OSError, UnicodeError, ValueError) as exc:
        print(f"error: cannot read input or write output: {exc}", file=sys.stderr)
        return 2

    value_length = len(module.splitlines()[-1])
    print(f"Source: {args.source}")
    print(f"Mode: {args.mode}")
    for category in categories:
        cat = stats["categories"][category]
        print(
            f"- {category}: {cat['entries']} entries, {cat['added']} host patterns added "
            f"(skipped regex={cat['regex']}, plain={cat['plain']}, "
            f"reverse-dns={cat['reverse_dns']}; removed excluded={cat['excluded']}, "
            f"duplicates={cat['duplicates']}, invalid={cat['invalid']})"
        )
    print(
        f"Removed: excluded={stats['excluded']}, duplicates={stats['duplicates']}, "
        f"invalid={stats['invalid']}, subsumed-by-wildcard={stats['subsumed']}"
    )
    print(f"Total host patterns: {len(tokens)}")
    print(f"Module: {args.module} (always-real-ip line: {value_length} chars)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
