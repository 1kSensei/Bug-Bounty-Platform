"""Base mixins for models — UUIDMixin (v7 primary keys) and TimestampMixin.

The original spec uses SQLAlchemy's declarative mixins; without an ORM
here, models are plain dataclasses and these mixins are just shared
field-generation helpers every model's `create()` classmethod calls.

UUID v7 (RFC 9562) is time-ordered — the first 48 bits are a Unix
millisecond timestamp — so primary keys sort chronologically and stay
index-friendly (unlike v4's fully random layout, which causes B-tree
page splits all over the index under high insert volume). Python's
stdlib got `uuid.uuid7()` in 3.14; this targets earlier versions too,
so it's implemented by hand from the RFC.
"""
from __future__ import annotations

import os
import time
import uuid
from dataclasses import dataclass, field


def uuid7() -> uuid.UUID:
    """Generate a UUIDv7: 48-bit ms timestamp + 74 bits of randomness."""
    unix_ms = int(time.time() * 1000)
    ts_bytes = unix_ms.to_bytes(6, byteorder="big")

    rand = bytearray(os.urandom(10))
    # Version 7 in the high nibble of byte 6 (of the 16-byte UUID)
    rand[0] = (rand[0] & 0x0F) | 0x70
    # Variant 0b10xxxxxx in the high bits of byte 8
    rand[2] = (rand[2] & 0x3F) | 0x80

    return uuid.UUID(bytes=bytes(ts_bytes) + bytes(rand))


def new_id() -> str:
    return str(uuid7())


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


@dataclass
class UUIDMixin:
    id: str = field(default_factory=new_id)


@dataclass
class TimestampMixin:
    created_at: str = field(default_factory=now_iso)
    updated_at: str = field(default_factory=now_iso)
