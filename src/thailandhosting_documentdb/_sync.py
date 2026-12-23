"""The blocking client: a pool of connections, one request on each at a time."""

from __future__ import annotations

import os
import socket
import ssl
import threading
import time
from typing import Any, Iterator

from . import _protocol as p
from . import errors

_DIAL_TIMEOUT = 10.0


def _certificate_or_unavailable(e: OSError) -> errors.DocDBError:
    if isinstance(e, ssl.SSLCertVerificationError):
        return errors.CertificateError(f"the server's certificate is not trusted: {e.verify_message}")
    if isinstance(e, ssl.SSLError) and "ALERT" in (e.reason or ""):
        return errors.DocDBError(f"the server refused the connection: {e.reason}")
    return errors.UnavailableError(f"no server available: {e}")


class _Connection:
    def __init__(self, config: p.Config, context: ssl.SSLContext, keys: dict, deadline: float) -> None:
        raw = socket.create_connection((config.host, config.port), timeout=min(_DIAL_TIMEOUT, _left(deadline)))
        try:
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.sock = context.wrap_socket(raw, server_hostname=config.host)
        except BaseException:
            raw.close()
            raise
        self.stream = 0
        try:
            p.check_certificate(config, self.sock.getpeercert(binary_form=True))
            self._sign_in(config, keys, deadline)
        except BaseException:
            self.close()
            raise

    def _sign_in(self, config: p.Config, keys: dict, deadline: float) -> None:
        exchange = p.SignIn(config.user)
        salt, iterations = exchange.challenge(self._exchange(exchange.hello(), deadline, p.MAX_HELLO)[1])
        derived = keys.get((salt, iterations))
        if derived is None:
            if len(keys) >= 16:
                keys.clear()
            derived = keys[salt, iterations] = p.derive(config.password, salt, iterations)
        exchange.confirm(self._exchange(exchange.proof(derived), deadline, p.MAX_HELLO)[1])

    def _exchange(self, frame: bytes, deadline: float, limit: int) -> tuple[int, bytes]:
        self.sock.settimeout(_left(deadline))
        self.sock.sendall(frame)
        _, status, payload = self.read(deadline, limit)
        return status, p.result(status, payload)

    def read(self, deadline: float, limit: int) -> tuple[int, int, bytes]:
        stream, status, size = p.read_header(self._exactly(p.HEADER_SIZE, deadline), limit)
        return stream, status, self._exactly(size, deadline)

    def _exactly(self, n: int, deadline: float) -> bytes:
        data = bytearray(n)
        view, got = memoryview(data), 0
        while got < n:
            self.sock.settimeout(_left(deadline))
            read = self.sock.recv_into(view[got:])
            if not read:
                raise ConnectionError("the server closed the connection")
            got += read
        return bytes(data)

    def alive(self) -> bool:
        """An idle connection has nothing to read unless it is finished."""
        try:
            self.sock.setblocking(False)
            self.sock.recv(1)
        except ssl.SSLWantReadError:
            return True
        except (OSError, ValueError):
            return False
        return False

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def _left(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("timed out")
    return left


class _Pool:
    def __init__(self, config: p.Config, context: ssl.SSLContext, size: int) -> None:
        self.config, self.context, self.size = config, context, size
        self.keys: dict = {}
        self.closed = False
        self._reset()

    def _reset(self) -> None:
        self.pid = os.getpid()
        self.changed = threading.Condition()
        self.idle: list[_Connection] = []
        self.open = 0

    def acquire(self, deadline: float) -> _Connection:
        if self.pid != os.getpid():  # a fork: the sockets are the parent's
            for connection in self.idle:
                connection.close()  # this process's copy only
            self._reset()
        with self.changed:
            while True:
                if self.closed:
                    raise errors.DocDBError("the client is closed")
                while self.idle:
                    connection = self.idle.pop()
                    if connection.alive():
                        return connection
                    connection.close()
                    self.open -= 1
                if self.open < self.size:
                    self.open += 1
                    break
                if not self.changed.wait(max(0.0, deadline - time.monotonic())):
                    raise errors.UnavailableError("no connection became free in time")
        try:
            return _Connection(self.config, self.context, self.keys, deadline)
        except BaseException:
            self._gone()
            raise

    def release(self, connection: _Connection) -> None:
        with self.changed:
            if not self.closed:
                self.idle.append(connection)
                self.changed.notify()
                return
        self.discard(connection)

    def discard(self, connection: _Connection) -> None:
        connection.close()
        self._gone()

    def _gone(self) -> None:
        with self.changed:
            self.open -= 1
            self.changed.notify()

    def close(self) -> None:
        with self.changed:
            self.closed = True
            idle, self.idle = self.idle, []
            self.open -= len(idle)
            self.changed.notify_all()
        for connection in idle:
            connection.close()


class Client:
    """A database. Safe to use from many threads: make one and keep it. After a
    fork the connections are made anew."""

    def __init__(self, config: p.Config, context: ssl.SSLContext, timeout: float, max_connections: int) -> None:
        self._pool = _Pool(config, context, max(1, max_connections))
        self._timeout = timeout

    def __repr__(self) -> str:
        c = self._pool.config
        return f"<Client {c.user}@{c.host}:{c.port}>"

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        self._pool.close()

    def _connect(self) -> None:
        deadline = time.monotonic() + self._timeout
        try:
            self._pool.release(self._pool.acquire(deadline))
        except p.NotLeader:
            raise errors.UnavailableError() from None
        except OSError as e:
            raise _certificate_or_unavailable(e) from e

    def _run(self, call: p.Call) -> Any:
        """Sends a call. A write that may have arrived is never sent again."""
        call.check()
        deadline = time.monotonic() + self._timeout
        pause, signed_again = 0.02, 0
        while True:
            connection, sent, done = None, False, False
            try:
                connection = self._pool.acquire(deadline)
                connection.stream += 1
                connection.sock.settimeout(_left(deadline))
                frame = p.frame(connection.stream, call.op, *call.payload)
                sent = True
                connection.sock.sendall(frame)
                stream, status, payload = connection.read(deadline, p.MAX_FRAME)
                if stream != connection.stream:
                    raise ConnectionError("an answer to another request")
                done = True
            except p.NotLeader:
                status = p.NOT_LEADER
            except OSError as e:
                if sent and not call.read_only:
                    raise errors.UnknownResultError(f"the write may or may not have happened: {e}") from e
                raise _certificate_or_unavailable(e) from e
            finally:
                if connection is not None and not done:
                    self._pool.discard(connection)

            if done:
                if status == p.UNAUTHORIZED and signed_again <= self._pool.size:
                    # The sign-in is out of date: nothing was done. A new one
                    # says whether the user still may.
                    self._pool.discard(connection)
                    signed_again += 1
                    continue
                if status == p.UNAUTHORIZED:
                    self._pool.discard(connection)
                else:
                    self._pool.release(connection)
            if status != p.NOT_LEADER:
                return call.parse(p.result(status, payload))
            # Nothing was done: the server is not ready yet.
            if time.monotonic() + pause >= deadline:
                raise errors.UnavailableError()
            time.sleep(pause)
            pause = min(2 * pause, 0.5)

    def ping(self) -> None:
        self._run(p.ping())

    def collections(self) -> list[str]:
        return self._run(p.collections())

    def collection(self, name: str) -> Collection:
        """Names a collection. It is made by the first insert."""
        return Collection(self, name)

    __getitem__ = collection

    def query(self, statement: str, params: dict | None = None, cursor: bytes | None = None) -> p.Result:
        """One page of a statement. Put values in params (@name)."""
        return self._run(p.query(statement, params, cursor))

    def each(self, statement: str, params: dict | None = None) -> Iterator[dict]:
        """Every document a FIND matches, a page at a time."""
        cursor = None
        while True:
            page = self.query(statement, params, cursor)
            yield from page.docs
            cursor = page.cursor
            if cursor is None:
                return

    def execute(self, statement: str, params: dict | None = None) -> int:
        """Runs an UPDATE or DELETE to the end and says how many documents it
        changed. It is not atomic."""
        changed, cursor = 0, None
        while True:
            page = self.query(statement, params, cursor)
            changed += page.count
            cursor = page.cursor
            if cursor is None:
                return changed


class Collection:
    def __init__(self, client: Client, name: str) -> None:
        self._client, self.name, self._prefix = client, name, p.name_prefix(name)

    def insert(self, document: dict) -> Any:
        """Adds a document and returns its _id: its own, or a new ID."""
        return self._client._run(p.write(p.OP_INSERT, self._prefix, document))

    def insert_many(self, documents: list) -> list:
        """Adds all the documents or none."""
        return self._client._run(p.insert_many(self._prefix, documents))

    def get(self, id: Any) -> dict:
        return self._client._run(p.get(self._prefix, id))

    def replace(self, document: dict) -> None:
        """Overwrites the document with this _id, which must be there."""
        self._client._run(p.write(p.OP_REPLACE, self._prefix, document))

    def put(self, document: dict) -> Any:
        """Inserts or replaces."""
        return self._client._run(p.write(p.OP_PUT, self._prefix, document))

    def update(
        self,
        id: Any,
        *,
        set: dict | None = None,
        inc: dict | None = None,
        unset: list | None = None,
    ) -> None:
        """Changes fields in one step. A name such as "address.province"
        reaches inside objects."""
        self._client._run(p.update(self._prefix, id, set, inc, unset))

    def delete(self, id: Any) -> None:
        self._client._run(p.delete(self._prefix, id))

    def scan(self, after: Any = None, limit: int = 100) -> list[dict]:
        """A page of documents in _id order after the _id `after`."""
        return self._client._run(p.scan(self._prefix, after, limit))

    def find(self, rest: str = "", params: dict | None = None) -> list[dict]:
        """Every match of what follows "FIND name"."""
        return list(self._client.each(p.statement("FIND", self.name, rest), params))

    def count(self, rest: str = "", params: dict | None = None) -> int:
        return self._client.query(p.statement("COUNT", self.name, rest), params).count

    def drop(self) -> None:
        """Removes the collection and everything in it."""
        self._client._run(p.drop(self._prefix))


def connect(
    url: str,
    *,
    password: str | None = None,
    timeout: float = p.DEFAULT_TIMEOUT,
    max_connections: int = 10,
    ssl_context: ssl.SSLContext | None = None,
) -> Client:
    """Connects with thdoc://user:password@host:port and signs in."""
    config = p.parse_url(url, password)
    client = Client(config, p.tls_context(config, ssl_context), timeout, max_connections)
    try:
        client._connect()
    except BaseException:
        client.close()
        raise
    return client
