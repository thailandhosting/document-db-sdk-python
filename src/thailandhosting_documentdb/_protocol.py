"""thdoc/1 without any I/O: the connection string, TLS settings, signing in,
frames and what each call sends and reads. The sync and asyncio clients share it.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import ssl
import struct
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import unquote

from . import errors
from ._codec import decode, encode

ALPN = "thdoc/1"
MAX_FRAME = 24 << 20
MAX_HELLO = 4 << 10
MIN_ITERATIONS, MAX_ITERATIONS = 4096, 2_000_000
DEFAULT_PORT = 7340
# Longer than the 30 seconds after which the server stops a statement.
DEFAULT_TIMEOUT = 35.0

OP_HELLO, OP_PING, OP_INSERT, OP_GET, OP_REPLACE, OP_PUT, OP_UPDATE, OP_DELETE = 1, 2, 3, 4, 5, 6, 7, 8
OP_INSERT_MANY, OP_SCAN, OP_COLLECTIONS, OP_DROP, OP_QUERY, OP_PROOF = 9, 10, 11, 12, 13, 16

OK, NOT_FOUND, EXISTS, INVALID, UNAUTHORIZED, INTERNAL, NOT_LEADER, UNAVAILABLE, FORBIDDEN, TOO_MANY = range(10)

_header = struct.Struct(">IIB")
HEADER_SIZE = _header.size


@dataclass(frozen=True)
class Config:
    host: str
    port: int
    user: str
    password: str = field(repr=False)
    fingerprint: str = ""


def _unescape(text: str, what: str) -> str:
    for i, c in enumerate(text):
        if c == "%" and not (len(text) >= i + 3 and all(h in "0123456789abcdefABCDEF" for h in text[i + 1 : i + 3])):
            # The message does not carry the text: it may be a password.
            raise errors.InvalidError(f"the {what} is not URL encoded")
    try:
        return unquote(text, errors="strict")
    except UnicodeDecodeError:
        raise errors.InvalidError(f"the {what} is not URL encoded") from None


def parse_url(url: str, password: str | None = None) -> Config:
    """Reads thdoc://user:password@host:port?fingerprint=... The user is
    required and the port is 7340 when left out."""
    scheme, sep, rest = url.strip().partition("thdoc://")
    if scheme or not sep:
        raise errors.InvalidError("a connection string starts with thdoc://")
    rest, _, query = rest.partition("?")
    rest = rest.removesuffix("/")
    credentials, at, host = rest.rpartition("@")
    user, _, secret = credentials.partition(":")
    user = _unescape(user, "user name")
    if not at or not user:
        raise errors.InvalidError("the connection string names no user")
    secret = _unescape(secret, "password") if password is None else password
    fingerprint = ""
    for part in filter(None, query.split("&")):
        name, _, value = part.partition("=")
        if name != "fingerprint":
            raise errors.InvalidError(f"unknown option {name!r}")
        fingerprint = _unescape(value, "fingerprint").lower()
    if not host or any(c in host for c in "/, "):
        raise errors.InvalidError("the host is missing or unreadable")
    port = DEFAULT_PORT
    if host.startswith("["):
        host, _, tail = host[1:].partition("]")
        if tail:
            if not (tail.startswith(":") and tail[1:].isdigit()):
                raise errors.InvalidError("the host is unreadable")
            port = int(tail[1:])
    elif host.count(":") == 1:
        host, _, number = host.partition(":")
        if not number.isdigit():
            raise errors.InvalidError("the port is not a number")
        port = int(number)
    if not host or not 0 < port < 65536:
        raise errors.InvalidError("the host is missing or unreadable")
    return Config(host, port, user, secret, fingerprint)


def tls_context(config: Config, context: ssl.SSLContext | None) -> ssl.SSLContext:
    if context is None:
        context = ssl.create_default_context()
    if config.fingerprint:
        # The pin replaces the chain check, not the proof of the key.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols([ALPN])
    return context


def _der(data: bytes, at: int) -> tuple[int, int, int]:
    """The tag of the DER element at `at`, and where its content starts and ends."""
    tag, length = data[at], data[at + 1]
    at += 2
    if length & 0x80:
        width = length & 0x7F
        length = int.from_bytes(data[at : at + width], "big")
        at += width
    return tag, at, at + length


def public_key_sha256(certificate: bytes) -> str:
    """SHA-256 of a DER certificate's SubjectPublicKeyInfo, which the standard
    library has no accessor for."""
    _, at, _ = _der(certificate, 0)  # Certificate
    _, at, _ = _der(certificate, at)  # TBSCertificate
    tag, _, end = _der(certificate, at)
    if tag == 0xA0:  # version
        at = end
    for _ in range(5):  # serial, signature, issuer, validity, subject
        at = _der(certificate, at)[2]
    return hashlib.sha256(certificate[at : _der(certificate, at)[2]]).hexdigest()


def check_certificate(config: Config, certificate: bytes | None) -> None:
    """Call before anything is sent."""
    if not config.fingerprint:
        return
    try:
        actual = public_key_sha256(certificate or b"")
    except IndexError:
        actual = ""
    if actual != config.fingerprint:
        raise errors.CertificateError("the server's certificate is not the pinned one")


# ---- frames ------------------------------------------------------------------


def frame(stream: int, op: int, *parts: bytes) -> bytes:
    size = 5 + sum(map(len, parts))
    return b"".join((_header.pack(size, stream, op), *parts))


def read_header(header: bytes, limit: int) -> tuple[int, int, int]:
    """(stream, status, payload length), or ConnectionError."""
    size, stream, status = _header.unpack(header)
    if not 5 <= size <= limit:
        raise ConnectionError("bad frame")
    return stream, status, size - 5


class NotLeader(Exception):
    """The server cannot take requests yet."""


def result(status: int, payload: bytes) -> bytes:
    if status == OK:
        return payload
    if status == NOT_FOUND:
        raise errors.NotFoundError()
    if status == UNAVAILABLE:
        raise errors.UnknownResultError()
    if status == NOT_LEADER:
        raise NotLeader()
    kind = {
        EXISTS: errors.ExistsError,
        INVALID: errors.InvalidError,
        UNAUTHORIZED: errors.UnauthorizedError,
        FORBIDDEN: errors.ForbiddenError,
        TOO_MANY: errors.TooManyError,
    }.get(status, errors.ServerError)
    said = payload.decode("utf-8", "replace").removeprefix(f"{kind.default}: ")
    raise kind("" if said == kind.default else f"{kind.default}: {said}" if said else "")


# ---- signing in (SCRAM-SHA-256, RFC 7677) ------------------------------------


def _mac(key: bytes, message: str | bytes) -> bytes:
    return hmac.digest(key, message.encode() if isinstance(message, str) else message, "sha256")


def derive(password: str, salt: bytes, iterations: int) -> tuple[bytes, bytes, bytes]:
    """The client, stored and server keys. Slow on purpose."""
    salted = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    client = _mac(salted, "Client Key")
    return client, hashlib.sha256(client).digest(), _mac(salted, "Server Key")


class SignIn:
    """The two exchanges that start a connection."""

    def __init__(self, user: str) -> None:
        self.user = user
        self.nonce = base64.b64encode(os.urandom(18)).decode().rstrip("=")

    def hello(self) -> bytes:
        return frame(0, OP_HELLO, encode({"user": self.user, "nonce": self.nonce}))

    def challenge(self, payload: bytes) -> tuple[bytes, int]:
        """The salt and iterations the keys are to be derived with."""
        answer = decode(payload)
        nonce, salt, iterations = answer.get("nonce", ""), answer.get("salt", b""), answer.get("iterations", 0)
        if not nonce.startswith(self.nonce) or len(nonce) == len(self.nonce):
            raise errors.ServerError("the server's answer to signing in is not to this sign-in")
        if not salt or not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
            raise errors.ServerError("the server asked for keys that are not acceptable")
        self._message = (
            f"n={self.user},r={self.nonce},r={nonce},s={base64.b64encode(salt).decode()},"
            f"i={iterations},c=biws,r={nonce}"
        )
        return salt, iterations

    def proof(self, keys: tuple[bytes, bytes, bytes]) -> bytes:
        client, stored, self._server = keys
        proof = bytes(a ^ b for a, b in zip(client, _mac(stored, self._message)))
        return frame(0, OP_PROOF, encode({"proof": proof}))

    def confirm(self, payload: bytes) -> None:
        """Whoever answered must also know the user."""
        signature = decode(payload).get("signature", b"")
        if not hmac.compare_digest(signature, _mac(self._server, self._message)):
            raise errors.ServerError("the server could not prove it knows this user")


# ---- calls -------------------------------------------------------------------


@dataclass(frozen=True)
class Call:
    op: int
    payload: tuple[bytes, ...]
    read_only: bool
    parse: Callable[[bytes], Any]

    def check(self) -> None:
        if sum(map(len, self.payload)) > MAX_FRAME - 16:
            raise errors.InvalidError(f"the request is larger than {MAX_FRAME} bytes")


@dataclass
class Result:
    """One page of a statement's answer. A cursor means there is more."""

    docs: list[dict[str, Any]]
    count: int
    cursor: bytes | None


def _nothing(_: bytes) -> None:
    return None


def _length(n: int) -> bytes:
    out = bytearray()
    while n >= 0x80:
        out.append(n & 0x7F | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def name_prefix(name: str) -> bytes:
    if not isinstance(name, str):
        raise errors.InvalidError("a collection's name is a string")
    raw = name.encode("utf-8")
    return _length(len(raw)) + raw


def ping() -> Call:
    return Call(OP_PING, (), True, _nothing)


def collections() -> Call:
    return Call(OP_COLLECTIONS, (), True, lambda b: decode(b) or [])


def write(op: int, name: bytes, document: dict) -> Call:
    if not isinstance(document, dict):
        raise errors.InvalidError("a document is a dict")
    return Call(op, (name, encode(document)), False, decode)


def insert_many(name: bytes, documents: list) -> Call:
    documents = list(documents)
    if not all(isinstance(d, dict) for d in documents):
        raise errors.InvalidError("a document is a dict")
    empty = not documents
    return Call(OP_INSERT_MANY, (name, encode(documents)), False, lambda b: [] if empty else decode(b))


def get(name: bytes, id: Any) -> Call:
    return Call(OP_GET, (name, encode(id)), True, decode)


def delete(name: bytes, id: Any) -> Call:
    return Call(OP_DELETE, (name, encode(id)), False, _nothing)


def update(name: bytes, id: Any, set: dict | None, inc: dict | None, unset: list | None) -> Call:
    changes: dict[str, list] = {}
    if set:
        changes["set"] = [[path, value] for path, value in set.items()]
    if inc:
        changes["inc"] = [[path, by] for path, by in inc.items()]
    if unset:
        if isinstance(unset, str):
            raise errors.InvalidError("unset takes a list of field names")
        changes["unset"] = list(unset)
    return Call(OP_UPDATE, (name, encode([id, changes])), False, _nothing)


def scan(name: bytes, after: Any, limit: int) -> Call:
    options: dict[str, Any] = {"limit": limit}
    if after is not None:
        options["after"] = after
    return Call(OP_SCAN, (name, encode(options)), True, lambda b: decode(b) or [])


def drop(name: bytes) -> Call:
    return Call(OP_DROP, (name,), False, _nothing)


def _page(payload: bytes) -> Result:
    m = decode(payload)
    return Result(m.get("docs") or [], m.get("count", 0), m.get("cursor"))


def query(statement: str, params: dict | None, cursor: bytes | None = None) -> Call:
    request: dict[str, Any] = {"q": statement}
    if params is not None:
        request["params"] = params
    if cursor is not None:
        request["cursor"] = cursor
    words = statement.split(maxsplit=1)
    read_only = bool(words) and words[0].upper() in ("FIND", "COUNT", "SHOW", "EXPLAIN")
    return Call(OP_QUERY, (encode(request),), read_only, _page)


def statement(verb: str, collection: str, rest: str) -> str:
    if "`" in collection:
        raise errors.InvalidError(f"{collection!r} is not a collection name")
    return f"{verb} `{collection}` {rest}"
