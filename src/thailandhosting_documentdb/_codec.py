"""The values of the thdoc/1 protocol.

A value is a tag byte and its payload. Objects and arrays carry their size, the
number of entries and a table of offsets; an object's entries are in ascending
order of the UTF-8 bytes of their keys, so a document has one byte form.
"""

from __future__ import annotations

import os
import struct
import time
from datetime import datetime, timedelta, timezone

from .errors import InvalidError, ServerError

_NULL, _FALSE, _TRUE, _INT, _FLOAT, _TIME, _ID, _STRING, _BYTES, _OBJECT, _ARRAY = range(11)

MAX_SIZE = 16 << 20
MAX_DEPTH = 64
MAX_KEY = 1024

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_MICROSECOND = timedelta(microseconds=1)
_INT_MIN, _INT_MAX = -(1 << 63), (1 << 63) - 1
# The years 0 to 9999, in microseconds since 1970.
_TIME_MIN, _TIME_MAX = -62_167_219_200_000_000, 253_402_300_799_999_999

_i64 = struct.Struct("<q")
_f64 = struct.Struct("<d")
_u32 = struct.Struct("<I")
_two_u32 = struct.Struct("<II")


class ID:
    """A 16-byte identifier that sorts by the time it was made. The database
    makes one for a document inserted without an _id."""

    __slots__ = ("binary",)

    def __init__(self, binary: bytes) -> None:
        if len(binary) != 16:
            raise InvalidError("an id is 16 bytes")
        self.binary = bytes(binary)

    @classmethod
    def new(cls) -> ID:
        return cls((time.time_ns() // 1_000_000).to_bytes(6, "big") + os.urandom(10))

    @classmethod
    def parse(cls, text: str) -> ID:
        """Reads the 32 hex characters str() writes."""
        if len(text) != 32 or not all(c in "0123456789abcdefABCDEF" for c in text):
            raise InvalidError("an id is 32 hex characters")
        return cls(bytes.fromhex(text))

    def __str__(self) -> str:
        return self.binary.hex()

    def __repr__(self) -> str:
        return f"ID('{self}')"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, ID) and other.binary == self.binary

    def __lt__(self, other: ID) -> bool:
        return self.binary < other.binary

    def __hash__(self) -> int:
        return hash(self.binary)


def _text(value: str) -> bytes:
    try:
        return value.encode("utf-8")
    except UnicodeEncodeError:
        raise InvalidError("a string is not valid Unicode") from None


def _length(out: bytearray, n: int) -> None:
    while n >= 0x80:
        out.append(n & 0x7F | 0x80)
        n >>= 7
    out.append(n)


def _key(key: object) -> bytes:
    if not isinstance(key, str):
        raise InvalidError(f"a field name is a string, not {type(key).__name__}")
    raw = _text(key)
    if not raw:
        raise InvalidError("a field name is empty")
    if len(raw) > MAX_KEY:
        raise InvalidError(f"a field name is longer than {MAX_KEY} bytes")
    if raw.startswith(b"@"):
        raise InvalidError(f"field name {key!r} starts with @")
    if b"." in raw:
        raise InvalidError(f"field name {key!r} contains a dot")
    return raw


def _write(out: bytearray, v: object, depth: int) -> None:
    if v is None:
        out.append(_NULL)
    elif v is True:  # before int: a bool is one
        out.append(_TRUE)
    elif v is False:
        out.append(_FALSE)
    elif isinstance(v, int):
        if not _INT_MIN <= v <= _INT_MAX:
            raise InvalidError(f"{v} does not fit a signed 64-bit integer")
        out.append(_INT)
        out += _i64.pack(v)
    elif isinstance(v, float):
        if v != v or v in (float("inf"), float("-inf")):
            raise InvalidError("NaN and infinity are not values")
        out.append(_FLOAT)
        out += _f64.pack(v)
    elif isinstance(v, str):
        raw = _text(v)
        out.append(_STRING)
        _length(out, len(raw))
        out += raw
    elif isinstance(v, (bytes, bytearray, memoryview)):
        raw = bytes(v)
        out.append(_BYTES)
        _length(out, len(raw))
        out += raw
    elif isinstance(v, datetime):
        if v.utcoffset() is None:
            raise InvalidError("a datetime has no time zone: use datetime.now(timezone.utc) or .astimezone()")
        us = (v - _EPOCH) // _MICROSECOND
        if not _TIME_MIN <= us <= _TIME_MAX:
            raise InvalidError("a time is outside the years 0 to 9999")
        out.append(_TIME)
        out += _i64.pack(us)
    elif isinstance(v, ID):
        out.append(_ID)
        out += v.binary
    elif isinstance(v, dict):
        entries = sorted((_key(k), item) for k, item in v.items()) if v else []
        _container(out, _OBJECT, entries, depth)
    elif isinstance(v, (list, tuple)):
        _container(out, _ARRAY, v, depth)
    else:
        raise InvalidError(f"cannot store a {type(v).__name__}")


def _container(out: bytearray, kind: int, entries, depth: int) -> None:
    if depth >= MAX_DEPTH:
        raise InvalidError(f"nested deeper than {MAX_DEPTH}")
    start, n = len(out), len(entries)
    if n > MAX_SIZE // 4:
        raise InvalidError("too many entries")
    out.append(kind)
    out += bytes(8 + 4 * n)
    first = len(out)
    for i, entry in enumerate(entries):
        _u32.pack_into(out, start + 9 + 4 * i, len(out) - first)
        if kind == _OBJECT:
            _length(out, len(entry[0]))
            out += entry[0]
            _write(out, entry[1], depth + 1)
        else:
            _write(out, entry, depth + 1)
        if len(out) - start > MAX_SIZE:
            raise InvalidError(f"larger than {MAX_SIZE} bytes")
    _two_u32.pack_into(out, start + 1, len(out) - start - 5, n)


def encode(value: object) -> bytes:
    out = bytearray()
    _write(out, value, 0)
    if len(out) > MAX_SIZE:
        raise InvalidError(f"larger than {MAX_SIZE} bytes")
    return bytes(out)


def _sized(b: bytes, at: int) -> tuple[int, int]:
    """Where the data after a length starts and ends."""
    n = shift = 0
    while True:
        byte = b[at]
        at += 1
        n |= (byte & 0x7F) << shift
        if byte < 0x80:
            break
        shift += 7
        if shift > 35:
            raise ValueError("bad length")
    if at + n > len(b):
        raise ValueError("truncated")
    return at, at + n


def _read(b: bytes, at: int, depth: int) -> tuple[object, int]:
    kind = b[at]
    at += 1
    if kind == _STRING:
        start, end = _sized(b, at)
        return b[start:end].decode("utf-8"), end
    if kind == _INT:
        return _i64.unpack_from(b, at)[0], at + 8
    if kind == _OBJECT or kind == _ARRAY:
        if depth >= MAX_DEPTH:
            raise ValueError("nested too deeply")
        size, n = _two_u32.unpack_from(b, at)
        end = at + 4 + size
        if end > len(b) or 4 + 4 * n > size:
            raise ValueError("bad size")
        at += 8 + 4 * n
        if kind == _ARRAY:
            items = []
            for _ in range(n):
                item, at = _read(b, at, depth + 1)
                items.append(item)
            value: object = items
        else:
            fields = {}
            for _ in range(n):
                start, key_end = _sized(b, at)
                fields[b[start:key_end].decode("utf-8")], at = _read(b, key_end, depth + 1)
            value = fields
        if at != end:
            raise ValueError("bad size")
        return value, end
    if kind == _NULL:
        return None, at
    if kind == _FALSE:
        return False, at
    if kind == _TRUE:
        return True, at
    if kind == _FLOAT:
        return _f64.unpack_from(b, at)[0], at + 8
    if kind == _TIME:
        us = _i64.unpack_from(b, at)[0]
        # OverflowError for the year 0, which datetime cannot hold.
        return _EPOCH + timedelta(microseconds=us), at + 8
    if kind == _ID:
        if at + 16 > len(b):
            raise ValueError("truncated")
        return ID(b[at : at + 16]), at + 16
    if kind == _BYTES:
        start, end = _sized(b, at)
        return b[start:end], end
    raise ValueError(f"unknown type {kind:#x}")


def decode(data: bytes) -> object:
    try:
        value, end = _read(data, 0, 0)
        if end != len(data):
            raise ValueError("bytes after the value")
    except OverflowError:
        raise ServerError("a time is outside the years datetime can hold (1 to 9999)") from None
    except (ValueError, IndexError, struct.error) as e:
        raise ServerError(f"the server sent an unreadable value: {e}") from None
    return value
