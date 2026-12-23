"""The asyncio client. Many requests share a few connections.

    async with await aio.connect(url) as db:
        await db.collection("users").insert({"name": "สมชาย"})
"""

from __future__ import annotations

import asyncio
import socket
import ssl
from typing import Any, AsyncIterator

from . import _protocol as p
from . import errors
from ._sync import _certificate_or_unavailable

__all__ = ["AsyncClient", "AsyncCollection", "connect"]


class _Connection:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader, self.writer = reader, writer
        self.stream = 0
        self.waiting: dict[int, asyncio.Future] = {}
        self.dead = False
        self.retired = False  # closed once nothing waits
        self.task: asyncio.Task | None = None

    async def read_frame(self, limit: int) -> tuple[int, int, bytes]:
        stream, status, size = p.read_header(await self.reader.readexactly(p.HEADER_SIZE), limit)
        return stream, status, await self.reader.readexactly(size)

    async def run(self) -> None:
        cause: BaseException = ConnectionError("the server closed the connection")
        try:
            while True:
                stream, status, payload = await self.read_frame(p.MAX_FRAME)
                waiter = self.waiting.pop(stream, None)
                if waiter is not None and not waiter.done():
                    waiter.set_result((status, payload))
                if self.retired and not self.waiting:
                    break
        except (OSError, EOFError) as e:
            cause = e
        finally:
            self.close(cause)

    def close(self, cause: BaseException) -> None:
        if self.dead:
            return
        self.dead = True
        for waiter in self.waiting.values():
            if not waiter.done():
                waiter.set_exception(ConnectionError(f"connection lost: {cause}"))
        self.waiting.clear()
        self.writer.close()

    def retire(self) -> None:
        self.retired = True
        if not self.waiting:
            self.close(ConnectionError("closed"))


class AsyncClient:
    """A database, for one event loop. Make one and keep it."""

    def __init__(self, config: p.Config, context: ssl.SSLContext, timeout: float, connections: int) -> None:
        self._config, self._context, self._timeout = config, context, timeout
        self._slots: list[_Connection | None] = [None] * max(1, connections)
        self._locks = [asyncio.Lock() for _ in self._slots]
        self._next = 0
        self._keys: dict = {}
        self._closed = False

    def __repr__(self) -> str:
        c = self._config
        return f"<AsyncClient {c.user}@{c.host}:{c.port}>"

    async def __aenter__(self) -> AsyncClient:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def close(self) -> None:
        """Ends the connections; calls in flight fail."""
        self._closed = True
        for connection in self._slots:
            if connection is not None:
                connection.close(ConnectionError("the client is closed"))
                if connection.task is not None:
                    connection.task.cancel()
                    await asyncio.gather(connection.task, return_exceptions=True)

    async def _dial(self) -> _Connection:
        config = self._config
        reader, writer = await asyncio.open_connection(
            config.host, config.port, ssl=self._context, server_hostname=config.host
        )
        connection = _Connection(reader, writer)
        try:
            sock = writer.get_extra_info("socket")
            if sock is not None:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            p.check_certificate(config, writer.get_extra_info("ssl_object").getpeercert(True))
            await self._sign_in(connection)
        except BaseException:
            writer.close()
            raise
        connection.task = asyncio.ensure_future(connection.run())
        return connection

    async def _sign_in(self, connection: _Connection) -> None:
        async def exchange(frame: bytes) -> bytes:
            connection.writer.write(frame)
            _, status, payload = await connection.read_frame(p.MAX_HELLO)
            return p.result(status, payload)

        sign_in = p.SignIn(self._config.user)
        salt, iterations = sign_in.challenge(await exchange(sign_in.hello()))
        derived = self._keys.get((salt, iterations))
        if derived is None:
            if len(self._keys) >= 16:
                self._keys.clear()
            derived = await asyncio.to_thread(p.derive, self._config.password, salt, iterations)
            self._keys[salt, iterations] = derived
        sign_in.confirm(await exchange(sign_in.proof(derived)))

    async def _live(self) -> _Connection:
        if self._closed:
            raise errors.DocDBError("the client is closed")
        self._next = (self._next + 1) % len(self._slots)
        slot = self._next
        async with self._locks[slot]:
            connection = self._slots[slot]
            if connection is None or connection.dead or connection.retired:
                connection = self._slots[slot] = await self._dial()
                if self._closed:  # close() ran while this one was being made
                    connection.close(ConnectionError("the client is closed"))
                    raise errors.DocDBError("the client is closed")
            return connection

    async def _connect(self) -> None:
        try:
            async with asyncio.timeout(self._timeout):
                await self._live()
        except p.NotLeader:
            raise errors.UnavailableError() from None
        except TimeoutError as e:
            raise errors.UnavailableError("no server answered in time") from e
        except (OSError, EOFError) as e:
            raise _certificate_or_unavailable(e) from e

    async def _run(self, call: p.Call) -> Any:
        """Sends a call. A write that may have arrived is never sent again."""
        call.check()
        sent: list = []
        try:
            async with asyncio.timeout(self._timeout):
                return await self._send(call, sent)
        except TimeoutError as e:
            if sent:
                sent[0].retire()  # perhaps the network is gone
                if not call.read_only:
                    raise errors.UnknownResultError("the write may or may not have happened: timed out") from e
            raise errors.UnavailableError("timed out") from e

    async def _send(self, call: p.Call, sent: list) -> Any:
        pause, signed_again = 0.02, 0
        while True:
            sent.clear()
            connection, stream, waiter = None, 0, None
            try:
                connection = await self._live()
                connection.stream = stream = (connection.stream + 1) & 0xFFFFFFFF
                waiter = asyncio.get_running_loop().create_future()
                connection.waiting[stream] = waiter
                connection.writer.write(p.frame(stream, call.op, *call.payload))
                sent.append(connection)
                await connection.writer.drain()
                status, payload = await waiter
            except p.NotLeader:
                status, payload = p.NOT_LEADER, b""
            except (OSError, EOFError) as e:
                if sent and not call.read_only:
                    raise errors.UnknownResultError(f"the write may or may not have happened: {e}") from e
                raise _certificate_or_unavailable(e) from e
            finally:
                if waiter is not None and waiter.done() and not waiter.cancelled():
                    waiter.exception()  # seen, so that asyncio does not report it
                if connection is not None and connection.waiting.pop(stream, None) is not None:
                    if connection.retired and not connection.waiting:
                        connection.close(ConnectionError("closed"))

            if status == p.UNAUTHORIZED and connection is not None:
                connection.retire()
                if signed_again <= len(self._slots):
                    # Nothing was done: sign in again.
                    signed_again += 1
                    continue
            if status != p.NOT_LEADER:
                return call.parse(p.result(status, payload))
            await asyncio.sleep(pause)  # the timeout of the call ends this
            pause = min(2 * pause, 0.5)
            sent.clear()

    async def ping(self) -> None:
        await self._run(p.ping())

    async def collections(self) -> list[str]:
        return await self._run(p.collections())

    def collection(self, name: str) -> AsyncCollection:
        """Names a collection. It is made by the first insert."""
        return AsyncCollection(self, name)

    __getitem__ = collection

    async def query(self, statement: str, params: dict | None = None, cursor: bytes | None = None) -> p.Result:
        """One page of a statement. Put values in params (@name)."""
        return await self._run(p.query(statement, params, cursor))

    async def each(self, statement: str, params: dict | None = None) -> AsyncIterator[dict]:
        """Every document a FIND matches, a page at a time."""
        cursor = None
        while True:
            page = await self.query(statement, params, cursor)
            for document in page.docs:
                yield document
            cursor = page.cursor
            if cursor is None:
                return

    async def execute(self, statement: str, params: dict | None = None) -> int:
        """Runs an UPDATE or DELETE to the end and says how many documents it
        changed. It is not atomic."""
        changed, cursor = 0, None
        while True:
            page = await self.query(statement, params, cursor)
            changed += page.count
            cursor = page.cursor
            if cursor is None:
                return changed


class AsyncCollection:
    def __init__(self, client: AsyncClient, name: str) -> None:
        self._client, self.name, self._prefix = client, name, p.name_prefix(name)

    async def insert(self, document: dict) -> Any:
        """Adds a document and returns its _id: its own, or a new ID."""
        return await self._client._run(p.write(p.OP_INSERT, self._prefix, document))

    async def insert_many(self, documents: list) -> list:
        """Adds all the documents or none."""
        return await self._client._run(p.insert_many(self._prefix, documents))

    async def get(self, id: Any) -> dict:
        return await self._client._run(p.get(self._prefix, id))

    async def replace(self, document: dict) -> None:
        """Overwrites the document with this _id, which must be there."""
        await self._client._run(p.write(p.OP_REPLACE, self._prefix, document))

    async def put(self, document: dict) -> Any:
        """Inserts or replaces."""
        return await self._client._run(p.write(p.OP_PUT, self._prefix, document))

    async def update(
        self,
        id: Any,
        *,
        set: dict | None = None,
        inc: dict | None = None,
        unset: list | None = None,
    ) -> None:
        """Changes fields in one step. A name such as "address.province"
        reaches inside objects."""
        await self._client._run(p.update(self._prefix, id, set, inc, unset))

    async def delete(self, id: Any) -> None:
        await self._client._run(p.delete(self._prefix, id))

    async def scan(self, after: Any = None, limit: int = 100) -> list[dict]:
        """A page of documents in _id order after the _id `after`."""
        return await self._client._run(p.scan(self._prefix, after, limit))

    async def find(self, rest: str = "", params: dict | None = None) -> list[dict]:
        """Every match of what follows "FIND name"."""
        return [d async for d in self._client.each(p.statement("FIND", self.name, rest), params)]

    async def count(self, rest: str = "", params: dict | None = None) -> int:
        return (await self._client.query(p.statement("COUNT", self.name, rest), params)).count

    async def drop(self) -> None:
        """Removes the collection and everything in it."""
        await self._client._run(p.drop(self._prefix))


async def connect(
    url: str,
    *,
    password: str | None = None,
    timeout: float = p.DEFAULT_TIMEOUT,
    connections: int = 4,
    ssl_context: ssl.SSLContext | None = None,
) -> AsyncClient:
    """Connects with thdoc://user:password@host:port and signs in."""
    config = p.parse_url(url, password)
    client = AsyncClient(config, p.tls_context(config, ssl_context), timeout, connections)
    try:
        await client._connect()
    except BaseException:
        await client.close()
        raise
    return client
