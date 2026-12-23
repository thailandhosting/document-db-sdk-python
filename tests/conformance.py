"""Both clients against a real server. Run by the server's own tests, which set
DOCDB_ADDR, DOCDB_FINGERPRINT, DOCDB_PASSWORD (of the users "app", write, and
"viewer", read) and DOCDB_CONTROL."""

import asyncio
import os
import select
import socket
import threading
import time
import unittest
import urllib.request
from datetime import datetime, timezone

import thailandhosting_documentdb as docdb
from thailandhosting_documentdb import aio

ADDR = os.environ.get("DOCDB_ADDR", "")
FINGERPRINT = os.environ.get("DOCDB_FINGERPRINT", "")
PASSWORD = os.environ.get("DOCDB_PASSWORD", "")
CONTROL = os.environ.get("DOCDB_CONTROL", "")


def url(user="app", addr=ADDR, password=PASSWORD, fingerprint=FINGERPRINT):
    return f"thdoc://{user}:{password.replace(' ', '%20')}@{addr}" + (f"?fingerprint={fingerprint}" if fingerprint else "")


def set_role(user, role):
    urllib.request.urlopen(f"{CONTROL}/role?user={user}&role={role}", data=b"").read()


class Proxy:
    """Stands between a client and the server, to take the server away."""

    def __init__(self):
        self.lock = threading.Lock()
        self.pairs = []
        self.holding = False
        self.drop_sign_in = False  # end a connection on what follows its handshake
        self.held = []  # the server's answers, while held
        self.sent = threading.Event()  # the client sent something while held
        self.port = 0
        self.up()

    def up(self):
        listener = socket.socket()
        if os.name != "nt":
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", self.port))
        listener.listen(64)
        self.port = listener.getsockname()[1]
        self.listener = listener
        threading.Thread(target=self._accept, args=(listener,), daemon=True).start()

    @property
    def addr(self):
        return f"127.0.0.1:{self.port}"

    def _accept(self, listener):
        host, port = ADDR.rsplit(":", 1)
        while True:
            try:
                if not select.select([listener], [], [], 0.05)[0]:
                    continue
                client, _ = listener.accept()
            except (OSError, ValueError):
                return
            server = socket.create_connection((host, int(port)))
            with self.lock:
                self.pairs.append((client, server))
            for source, target, from_client in ((client, server, True), (server, client, False)):
                threading.Thread(target=self._copy, args=(source, target, from_client), daemon=True).start()

    def _copy(self, source, target, from_client):
        chunks = 0
        try:
            while data := source.recv(65536):
                chunks += 1
                if self.drop_sign_in and from_client and chunks == 2:
                    break
                with self.lock:
                    if self.holding and not from_client:
                        self.held.append((target, data))
                        continue
                    target.sendall(data)
                    if self.holding:
                        self.sent.set()
        except OSError:
            pass
        for s in (source, target):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def hold(self):
        self.sent.clear()
        self.holding = True

    def release(self):
        """Delivers what was held. A TLS stream must not lose any of it."""
        with self.lock:
            self.holding = False
            held, self.held = self.held, []
            for target, data in held:
                target.sendall(data)

    def cut(self):
        """Ends every connection; what was held is lost with them."""
        with self.lock:
            pairs, self.pairs = self.pairs, []
            self.held = []
        for pair in pairs:
            for s in pair:
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                s.close()
        self.holding = False

    def down(self):
        self.listener.close()
        time.sleep(0.1)
        self.cut()


def every_type():
    return {
        "name": "สมชาย", "age": 31, "score": 9.5, "vip": True, "none": None,
        "joined": datetime(2026, 12, 23, 1, 2, 3, 456789, timezone.utc),
        "ref": docdb.ID.new(), "blob": b"\x00\xff", "tags": ["a"],
        "address": {"province": "เชียงใหม่"}, "big": 2**60,
    }


@unittest.skipUnless(ADDR, "needs a server: run by the server's tests")
class Blocking(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = docdb.connect(url())

    @classmethod
    def tearDownClass(cls):
        cls.db.close()

    def test_documents(self):
        users = self.db.collection("py_users")
        stored = every_type()
        id = users.insert(stored)
        self.assertEqual(users.get(id), stored | {"_id": id})
        self.assertEqual(users.get(docdb.ID.parse(str(id)))["name"], "สมชาย")
        users.update(id, set={"address.zip": "50000"}, inc={"age": 1}, unset=["vip"])
        got = users.get(id)
        self.assertEqual((got["age"], got["address"]["zip"], "vip" in got), (32, "50000", False))
        with self.assertRaises(docdb.ExistsError):
            users.insert({"_id": id})
        users.replace({"_id": id, "name": "replaced"})
        self.assertEqual(users.put({"_id": "seven", "name": "put"}), "seven")
        self.assertEqual(len(users.insert_many([{"name": "a"}, {"name": "b"}])), 2)
        self.assertEqual(users.insert_many([]), [])
        page = users.scan(limit=3)
        self.assertEqual((len(page), len(users.scan(after=page[-1]["_id"], limit=10))), (3, 1))
        users.delete("seven")
        for call in (users.get, users.delete):
            with self.assertRaises(docdb.NotFoundError):
                call("seven")
        self.assertIn("py_users", self.db.collections())
        users.drop()
        self.assertNotIn("py_users", self.db.collections())

    def test_queries(self):
        orders = self.db["py_orders"]
        orders.insert_many([{"_id": i, "n": i} for i in range(2500)])
        first = self.db.query("FIND py_orders")
        self.assertIsNotNone(first.cursor)
        self.assertEqual(len(orders.find()), 2500)
        self.db.query("CREATE INDEX ON py_orders (n)")
        self.assertEqual(orders.count("WHERE n >= @min", {"min": 10}), 2490)
        self.assertEqual(self.db.execute("UPDATE py_orders SET seen = true WHERE n >= @min", {"min": 10}), 2490)
        self.assertEqual(self.db.execute("DELETE py_orders WHERE n < 10"), 10)
        with self.assertRaises(docdb.InvalidError):
            self.db.query("NONSENSE")
        orders.drop()

    def test_refusals(self):
        with self.assertRaises(docdb.UnauthorizedError):
            docdb.connect(url(password="wrong wrong wrong"))
        for fingerprint in ("0" * 64, ""):
            with self.subTest(fingerprint), self.assertRaises(docdb.CertificateError):
                docdb.connect(url(fingerprint=fingerprint))
        self.db["py_refused"].put({"_id": 1})
        with docdb.connect(url("viewer")) as viewer:
            self.assertEqual(viewer["py_refused"].get(1), {"_id": 1})
            with self.assertRaises(docdb.ForbiddenError):
                viewer["py_refused"].insert({})

    def test_signs_in_again_when_the_role_changes(self):
        self.db["py_role"].put({"_id": 1})
        with docdb.connect(url("viewer"), max_connections=1) as viewer:
            viewer["py_role"].get(1)
            set_role("viewer", "write")
            try:
                viewer["py_role"].put({"_id": 2})
            finally:
                set_role("viewer", "read")
            with self.assertRaises(docdb.ForbiddenError):
                viewer["py_role"].put({"_id": 3})

    def test_server_gone_and_back(self):
        proxy = Proxy()
        with docdb.connect(url(addr=proxy.addr), timeout=10) as db:
            c = db["py_gone"]
            c.put({"_id": 1})
            proxy.down()
            for call in (lambda: c.get(1), lambda: c.insert({}), lambda: docdb.connect(url(addr=proxy.addr))):
                with self.assertRaises(docdb.UnavailableError):
                    call()
            proxy.up()
            c.put({"_id": 2})
            # The server restarts while the connection is idle: the next write
            # is not reported as unknown.
            proxy.cut()
            time.sleep(0.2)
            c.put({"_id": 3})
            self.assertEqual(c.count(), 3)
        proxy.down()

    def test_lost_while_signing_in(self):
        # A pinned certificate is not checked against any authority: losing the
        # connection here must not be reported as an untrusted certificate.
        proxy = Proxy()
        proxy.drop_sign_in = True
        with self.assertRaises(docdb.UnavailableError):
            docdb.connect(url(addr=proxy.addr), timeout=5)

        async def run():
            with self.assertRaises(docdb.UnavailableError):
                await aio.connect(url(addr=proxy.addr), timeout=5)

        asyncio.run(run())
        proxy.down()

    def test_lost_answers(self):
        proxy = Proxy()
        with docdb.connect(url(addr=proxy.addr), timeout=1.5) as db:
            c = db["py_lost"]
            c.put({"_id": 0})
            for cut, id in ((True, 1), (False, 2)):
                c.get(0)  # connected, so that it is the answer that gets lost
                proxy.hold()
                if cut:
                    threading.Thread(target=lambda: proxy.sent.wait(5) and (time.sleep(0.1), proxy.cut())).start()
                with self.assertRaises(docdb.UnknownResultError):
                    c.insert({"_id": id})
                proxy.cut()
                self.assertEqual(self.db["py_lost"].get(id), {"_id": id})  # it did arrive
            c.get(0)
            proxy.hold()
            with self.assertRaises(docdb.UnavailableError):
                c.get(0)
            proxy.cut()
            self.assertEqual(c.get(0), {"_id": 0})
        proxy.down()

    def test_many_threads(self):
        c, failed = self.db["py_many"], []

        def work(w):
            try:
                for i in range(20):
                    id = f"{w}-{i}"
                    c.insert({"_id": id, "n": i})
                    assert c.get(id)["_id"] == id
            except Exception as e:  # noqa: BLE001
                failed.append(e)

        threads = [threading.Thread(target=work, args=(w,)) for w in range(32)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(failed, [])
        self.assertEqual(c.count(), 640)


@unittest.skipUnless(ADDR, "needs a server: run by the server's tests")
class Asynchronous(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.db = await aio.connect(url())

    async def asyncTearDown(self):
        await self.db.close()

    async def test_documents_and_queries(self):
        users = self.db.collection("aio_users")
        stored = every_type()
        id = await users.insert(stored)
        self.assertEqual(await users.get(id), stored | {"_id": id})
        await users.update(id, inc={"age": 1})
        self.assertEqual((await users.get(id))["age"], 32)
        with self.assertRaises(docdb.ExistsError):
            await users.insert({"_id": id})
        await users.replace({"_id": id, "name": "replaced"})
        await users.put({"_id": "seven"})
        self.assertEqual(len(await users.insert_many([{"_id": i} for i in range(2500)])), 2500)
        self.assertEqual(len(await users.find()), 2502)
        self.assertEqual(await users.count("WHERE _id >= 0"), 2500)
        self.assertEqual(await self.db.execute("DELETE aio_users WHERE _id >= 0"), 2500)
        self.assertEqual(len(await users.scan(limit=10)), 2)
        await users.delete("seven")
        with self.assertRaises(docdb.NotFoundError):
            await users.get("seven")
        self.assertIn("aio_users", await self.db.collections())
        await users.drop()

    async def test_refusals(self):
        with self.assertRaises(docdb.UnauthorizedError):
            await aio.connect(url(password="wrong wrong wrong"))
        for fingerprint in ("0" * 64, ""):
            with self.subTest(fingerprint), self.assertRaises(docdb.CertificateError):
                await aio.connect(url(fingerprint=fingerprint))
        await self.db["aio_refused"].put({"_id": 1})
        async with await aio.connect(url("viewer"), connections=1) as viewer:
            self.assertEqual(await viewer["aio_refused"].get(1), {"_id": 1})
            with self.assertRaises(docdb.ForbiddenError):
                await viewer["aio_refused"].insert({})
            set_role("viewer", "write")
            try:
                await viewer["aio_refused"].put({"_id": 2})
            finally:
                set_role("viewer", "read")

    async def test_gone_lost_and_cancelled(self):
        proxy = Proxy()
        async with await aio.connect(url(addr=proxy.addr), timeout=1.5, connections=1) as db:
            c = db["aio_gone"]
            await c.put({"_id": 1})
            proxy.down()
            await asyncio.sleep(0.2)
            with self.assertRaises(docdb.UnavailableError):
                await c.get(1)
            with self.assertRaises(docdb.UnavailableError):
                await c.insert({})
            proxy.up()
            await c.put({"_id": 2})
            proxy.cut()
            await asyncio.sleep(0.2)
            await c.put({"_id": 3})

            proxy.hold()
            with self.assertRaises(docdb.UnknownResultError):
                await c.insert({"_id": 4})
            proxy.cut()
            await asyncio.sleep(0.2)
            await c.get(1)
            proxy.hold()
            with self.assertRaises(docdb.UnavailableError):
                await c.get(1)
            proxy.cut()

            # A call that is cancelled leaves the connection usable.
            await asyncio.sleep(0.2)
            await c.get(1)
            proxy.hold()
            task = asyncio.create_task(c.get(1))
            await asyncio.sleep(0.3)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            proxy.release()  # the answer nobody waits for any more
            self.assertEqual(await c.get(1), {"_id": 1})
            self.assertEqual(await c.count(), 4)
        proxy.down()

    async def test_many_at_once(self):
        c = self.db["aio_many"]
        await asyncio.gather(*(c.insert({"_id": i}) for i in range(1000)))
        got = await asyncio.gather(*(c.get(i) for i in range(1000)))
        self.assertEqual([d["_id"] for d in got], list(range(1000)))


@unittest.skipUnless(ADDR, "needs a server: run by the server's tests")
class Interop(unittest.TestCase):
    def test_copy_what_another_language_wrote(self):
        with docdb.connect(url()) as db:
            c = db["interop"]
            c.insert(c.get("go") | {"_id": "python"})


if __name__ == "__main__":
    unittest.main()
