#!/usr/bin/env python3
"""uuidtool - Generate, parse, and inspect UUIDs.

Usage:
    uuidtool                        # generate v4
    uuidtool -v 1                   # generate v1 (time-based)
    uuidtool -v 7                   # generate v7 (Unix epoch time)
    uuidtool -n 5                   # generate 5 UUIDs
    uuidtool info <uuid>            # parse and inspect
    uuidtool validate <uuid>        # check if valid
    uuidtool batch -n 100 -v 4      # bulk generate
"""
import argparse
import os
import sys
import time
import uuid as _uuid
from datetime import datetime, timezone


def uuid_v7() -> _uuid.UUID:
    """Generate a UUIDv7 (RFC 9562 — Unix epoch millisecond timestamp)."""
    ms = int(time.time() * 1000)
    rand = int.from_bytes(os.urandom(10), "big")
    # 48-bit timestamp | 4-bit version(7) | 12-bit rand_a | 2-bit variant(10) | 62-bit rand_b
    hi = (ms & 0xFFFFFFFFFFFF) << 16
    hi |= 0x7000  # version 7
    hi |= (rand >> 62) & 0x0FFF
    lo = 0x8000000000000000  # variant 10
    lo |= rand & 0x3FFFFFFFFFFFFFFF
    val = (hi << 64) | lo
    return _uuid.UUID(int=val)


def extract_timestamp(u: _uuid.UUID) -> datetime | None:
    """Extract timestamp from v1, v6, or v7 UUIDs."""
    ver = u.version
    if ver == 1:
        # v1: 60-bit Gregorian timestamp (100ns intervals since 1582-10-15)
        ts = u.time  # 100-nanosecond intervals since UUID epoch
        epoch_diff = 0x01b21dd213814000  # diff between UUID and Unix epoch
        unix_ns = (ts - epoch_diff) * 100
        return datetime.fromtimestamp(unix_ns / 1e9, tz=timezone.utc)
    elif ver == 7:
        # v7: 48-bit Unix epoch milliseconds
        ms = u.int >> 80
        return datetime.fromtimestamp(ms / 1000, tz=timezone.utc)
    return None


def cmd_generate(args):
    """Generate UUIDs."""
    for _ in range(args.n):
        if args.v == 1:
            print(_uuid.uuid1())
        elif args.v == 3:
            ns = _uuid.NAMESPACE_DNS if not args.namespace else _uuid.UUID(args.namespace)
            print(_uuid.uuid3(ns, args.name or "example.com"))
        elif args.v == 4:
            print(_uuid.uuid4())
        elif args.v == 5:
            ns = _uuid.NAMESPACE_DNS if not args.namespace else _uuid.UUID(args.namespace)
            print(_uuid.uuid5(ns, args.name or "example.com"))
        elif args.v == 7:
            print(uuid_v7())
        else:
            print(f"Unsupported version: {args.v}", file=sys.stderr)
            sys.exit(1)


def cmd_info(args):
    """Parse and inspect a UUID."""
    try:
        u = _uuid.UUID(args.uuid)
    except ValueError as e:
        print(f"Error: Invalid UUID — {e}", file=sys.stderr)
        sys.exit(1)

    print(f"  UUID:      {u}")
    print(f"  Version:   {u.version} ({_version_name(u.version)})")
    print(f"  Variant:   {_variant_name(u.variant)}")
    print(f"  Hex:       {u.hex}")
    print(f"  Int:       {u.int}")
    print(f"  URN:       {u.urn}")
    print(f"  Bytes:     {u.bytes.hex(':')}")

    ts = extract_timestamp(u)
    if ts:
        print(f"  Timestamp: {ts.strftime('%Y-%m-%d %H:%M:%S.%f UTC')}")

    if u.version == 1:
        print(f"  Clock seq: {u.clock_seq}")
        node = f"{u.node:012x}"
        mac = ":".join(node[i:i+2] for i in range(0, 12, 2))
        print(f"  Node/MAC:  {mac}")

    # Nil/Max check
    if u.int == 0:
        print(f"  ⚠️  Nil UUID (all zeros)")
    elif u.int == (1 << 128) - 1:
        print(f"  ⚠️  Max UUID (all ones)")


def _version_name(v):
    return {1: "time-based", 2: "DCE security", 3: "MD5 name-based",
            4: "random", 5: "SHA-1 name-based", 6: "reordered time",
            7: "Unix epoch time", 8: "custom"}.get(v, "unknown")


def _variant_name(v):
    return {_uuid.RESERVED_NCS: "NCS (reserved)",
            _uuid.RFC_4122: "RFC 4122/9562",
            _uuid.RESERVED_MICROSOFT: "Microsoft (reserved)",
            _uuid.RESERVED_FUTURE: "Future (reserved)"}.get(v, "unknown")


def cmd_validate(args):
    """Validate a UUID string."""
    try:
        u = _uuid.UUID(args.uuid)
        print(f"  ✅ Valid UUID (version {u.version})")
    except ValueError:
        print(f"  ❌ Invalid UUID")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="UUID generator and inspector")
    sub = parser.add_subparsers(dest="command")

    # Default: generate
    parser.add_argument("-v", type=int, default=4, help="UUID version (1,3,4,5,7)")
    parser.add_argument("-n", type=int, default=1, help="Number to generate")
    parser.add_argument("--name", help="Name for v3/v5")
    parser.add_argument("--namespace", help="Namespace UUID for v3/v5")

    p = sub.add_parser("info", help="Inspect a UUID")
    p.add_argument("uuid")

    p = sub.add_parser("validate", help="Validate a UUID")
    p.add_argument("uuid")

    args = parser.parse_args()

    if args.command == "info":
        cmd_info(args)
    elif args.command == "validate":
        cmd_validate(args)
    else:
        cmd_generate(args)


if __name__ == "__main__":
    main()
