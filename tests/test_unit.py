"""Tests that need no server."""

import asyncio
import json
import math
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import thailandhosting_documentdb as docdb
from thailandhosting_documentdb import _codec, _protocol

UTC = timezone.utc


def sample(joined: datetime) -> dict:
    return {
        "name": "สมชาย", "age": 31, "score": 9.0, "vip": True, "none": None,
        "joined": joined,
        "ref": docdb.ID(bytes([1, 2, 3]) + bytes(13)),
        "blob": b"\x00\xff",
        "tags": ["a", "b", -(2**63)],
        "address": {"province": "เชียงใหม่", "zip": "50000", "geo": [18.79, 98.98]},
        "empty": {},
        "list": [],
    }


VALUES = {
    "null": None, "false": False, "true": True,
    "int": -42, "minint": -(2**63), "maxint": 2**63 - 1,
    "float": 3.5, "time": datetime(2026, 12, 23, 1, 2, 3, 456789, UTC),
    "id": docdb.ID(bytes(range(1, 17))),
    "string": "สวัสดี", "bytes": bytes([0, 1, 254, 255]),
    "document": sample(datetime(2026, 12, 22, 10, 0, 0, 123456, UTC)),
    "plain": sample(datetime(2026, 12, 22, 10, 0, 0, 123000, UTC)),
    "keys": {"\U0001f600": 2, "\ue000": 1, "z": 3},
    "big": {"a": 2**53 + 1, "b": -(2**53) - 1, "c": 2**53 - 1, "d": -(2**53)},
    "oldtime": datetime(1969, 12, 31, 23, 59, 59, 999999, UTC),
    "nested": {"a": {"b": [1.5, -0.25, 0]}},
}


class Values(unittest.TestCase):
    def test_vectors_written_by_the_server(self):
        vectors = json.loads((Path(__file__).parent / "vectors.json").read_text("utf-8"))
        self.assertEqual(set(vectors), set(VALUES))
        for name, value in VALUES.items():
            data = bytes.fromhex(vectors[name])
            with self.subTest(name):
                self.assertEqual(_codec.decode(data), value)
                self.assertEqual(_codec.encode(value), data)

    def test_refused(self):
        deep: object = "x"
        for _ in range(65):
            deep = [deep]
        for name, value in {
            "dot": {"a.b": 1}, "at": {"@a": 1}, "empty": {"": 1}, "key": {1: 1},
            "nan": math.nan, "inf": math.inf, "big": 2**63, "surrogate": "\ud800",
            "deep": deep, "type": object(), "set": {1}, "naive": datetime(2026, 1, 1),
            "toobig": "x" * _codec.MAX_SIZE,
        }.items():
            with self.subTest(name), self.assertRaises(docdb.InvalidError):
                _codec.encode(value)

    def test_unreadable(self):
        good = _codec.encode({"a": 1, "b": "two"})
        for name, data in {"nothing": b"", "trailing": good + b"\x00", "short": good[:-1], "unknown": b"\x7f"}.items():
            with self.subTest(name), self.assertRaises(docdb.ServerError):
                _codec.decode(data)

    def test_time_zones_are_converted(self):
        bangkok = datetime(2026, 12, 23, 8, 0, tzinfo=timezone(timedelta(hours=7)))
        self.assertEqual(_codec.decode(_codec.encode(bangkok)), datetime(2026, 12, 23, 1, 0, tzinfo=UTC))

    def test_ids(self):
        id = docdb.ID.new()
        self.assertEqual(docdb.ID.parse(str(id)), id)
        with self.assertRaises(docdb.InvalidError):
            docdb.ID.parse("nothex")


class ConnectionString(unittest.TestCase):
    def test_read(self):
        c = _protocol.parse_url("thdoc://app:p%40ss%3Aw@orders.internal:7340?fingerprint=AB12")
        self.assertEqual((c.host, c.port, c.user, c.password, c.fingerprint), ("orders.internal", 7340, "app", "p@ss:w", "ab12"))
        self.assertNotIn("p@ss", repr(c))
        self.assertEqual(_protocol.parse_url("thdoc://u@h").port, 7340)
        self.assertEqual(_protocol.parse_url("thdoc://u@[::1]:9").host, "::1")
        self.assertEqual(_protocol.parse_url("thdoc://u:ignored@h", password="a@b%").password, "a@b%")

    def test_refused_without_showing_the_password(self):
        for bad in ["postgres://u@h", "thdoc://u@", "thdoc://u:p@h/db", "thdoc://u@h?tls=false", "thdoc://h",
                    "thdoc://:p@h", "thdoc://u@a,b", "thdoc://u@h:x", "thdoc://u:secret%zz@h", "thdoc://u:secret%ff@h"]:
            with self.subTest(bad), self.assertRaises(docdb.InvalidError) as caught:
                _protocol.parse_url(bad)
            self.assertNotIn("secret", str(caught.exception))

    def test_nothing_listening(self):
        with self.assertRaises(docdb.UnavailableError):
            docdb.connect("thdoc://u:p@127.0.0.1:1", timeout=5)

        async def run():
            from thailandhosting_documentdb import aio

            with self.assertRaises(docdb.UnavailableError):
                await aio.connect("thdoc://u:p@127.0.0.1:1", timeout=5)

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
