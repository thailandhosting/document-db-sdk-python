# ThailandHosting Document DB — Python SDK

The Python SDK of ThailandHosting Document DB. Document DB is in **Preview**:
the service and this SDK may still change.

Python 3.11 or later. No dependencies outside the standard library.

```sh
pip install git+https://github.com/thailandhosting/document-db-sdk-python
```

## Connect

Copy the connection string from the Console, on the database's overview page,
and put the user's password in place of `PASSWORD`.

```python
import os
import thailandhosting_documentdb as docdb

# DOCDB_URL, from inside your VPC (fingerprint pins the database's certificate):
#   thdoc://app:PASSWORD@orders.internal:7340?fingerprint=FINGERPRINT
# From outside, when the public endpoint is turned on:
#   thdoc://app:PASSWORD@HOSTNAME:6340
db = docdb.connect(os.environ["DOCDB_URL"])
```

A password with characters such as `@ : / ? #` or `%` must be URL encoded, or
passed on its own: `docdb.connect(url, password=...)`. Keep it out of your
source code.

A `Client` is safe to use from many threads, and after a fork. Make one, keep
it, and close it when your program ends (or use `with`).

| Option | Default | |
|---|---|---|
| `timeout` | 35 | seconds for each call |
| `max_connections` | 10 | calls in flight at once; more of them wait |
| `ssl_context` | | your own `ssl.SSLContext` |

## Documents

```python
users = db.collection("users")  # or db["users"]; made by the first insert

id = users.insert({"name": "สมชาย", "visits": 0})
user = users.get(id)

users.update(id, set={"address.province": "เชียงใหม่"}, inc={"visits": 1}, unset=["trial"])

users.delete(id)
```

Also `insert_many` (all or none), `replace`, `put` (insert or replace), `scan`
and `drop`.

A document is a `dict`.

| You write | You read back |
|---|---|
| `None`, `bool`, `str`, `float`, `list`, `dict` | the same |
| `int` (signed 64-bit) | `int` |
| `bytes`, `bytearray`, `memoryview` | `bytes` |
| `tuple` | `list` |
| `datetime` **with a time zone** | `datetime` in UTC, to the microsecond |
| `docdb.ID` | `docdb.ID` |

A `datetime` without a time zone is refused: use
`datetime.now(timezone.utc)`. A document without an `_id` gets a `docdb.ID`.
To keep it as text use `str(id)`, and `docdb.ID.parse` to turn it back.

## Queries

```python
adults = users.find("WHERE age >= @min ORDER BY age DESC LIMIT 20", {"min": 18})
n = users.count("WHERE address.province = @p", {"p": "เชียงใหม่"})

db.query("CREATE UNIQUE INDEX ON users (email)")
changed = db.execute('UPDATE users SET plan = "pro" WHERE visits > @v', {"v": 10})

# A page at a time behind the scenes, for large results.
for user in db.each("FIND users"):
    ...
```

Put values in parameters (`@name`), never into the text of a statement.

```
INSERT INTO users {"name": "สมชาย", "age": 31, "tags": ["vip"]}
FIND users WHERE age >= 18 AND "vip" IN tags ORDER BY age DESC LIMIT 20 PICK name, age
COUNT users WHERE address.province = "เชียงใหม่"
UPDATE users SET plan = "pro", visits += 1 UNSET trial WHERE _id = 7
DELETE users WHERE seenAt < time("2026-01-01T00:00:00Z")
CREATE UNIQUE INDEX ON users (email)
CREATE INDEX byPlace ON users (address.province, age DESC)
DROP INDEX byPlace ON users
SHOW INDEXES ON users
SHOW COLLECTIONS
EXPLAIN FIND users WHERE email = "a@example.com"
```

- Conditions: `= != < <= > >=`, `IN`, `NOT IN`, `STARTS WITH`, `EXISTS`,
  `value IN field` (an array holds it), `AND`, `OR`, `NOT`, parentheses.
- A missing field is null. `<` and `>` compare only values of one type.
- `UPDATE` and `DELETE` need a `WHERE` (`WHERE true` for all).
- A statement is not one transaction: each document changes whole, on its own.
- A statement stops after 30 seconds.

## asyncio

The same calls, awaited. Requests made together share a few connections
(`connections`, default 4).

```python
from thailandhosting_documentdb import aio

async with await aio.connect(url) as db:
    users = db.collection("users")
    ids = await asyncio.gather(*(users.insert({"n": i}) for i in range(100)))
    async for user in db.each("FIND users WHERE n < @max", {"max": 10}):
        ...
```

## Indexes

- Up to 32 a collection, of up to 8 fields, each ascending or `DESC`. `_id` is
  always indexed.
- An array field gets an entry per element, one array field per index.
- `OR`, `!=` and `NOT` do not use an index. `EXPLAIN` shows the choice.
- Sorting without a matching index works up to 100,000 documents or 64 MiB;
  past that it needs an index or a `LIMIT`.

## Errors

All are a `docdb.DocDBError`.

| Error | Meaning |
|---|---|
| `NotFoundError` | no such document |
| `ExistsError` | the `_id`, or a unique value, is already there |
| `InvalidError` | the request or a value is not acceptable |
| `UnauthorizedError` | wrong user or password |
| `ForbiddenError` | the user is read only |
| `TooManyError` | too many failed sign-ins: wait a little |
| `UnknownResultError` | a write **may or may not** have happened: read before writing again |
| `UnavailableError` | the server could not be reached or take the request: nothing was changed |
| `CertificateError` | the server's certificate is not trusted: retrying will not help |
| `ServerError` | the server could not do it |

A call fails right away when the server cannot be reached, for instance while
it restarts: try `UnavailableError` again after a pause.

## Limits

A document is at most 16 MiB and nests at most 64 deep. A field name has no
dot and does not start with `@`.

## Tests

```sh
PYTHONPATH=src python -m unittest tests.test_unit
```

`tests/conformance.py` runs against a real server, from the server's own tests.

## License

MIT, for this SDK. The Document DB service itself is not covered by it.
