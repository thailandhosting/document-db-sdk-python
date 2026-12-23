"""The Python SDK of ThailandHosting Document DB.

    import thailandhosting_documentdb as docdb

    with docdb.connect("thdoc://app:PASSWORD@host:6340") as db:
        users = db.collection("users")
        id = users.insert({"name": "สมชาย", "visits": 0})
        users.update(id, inc={"visits": 1})
        found = users.find("WHERE visits > @min", {"min": 0})

For asyncio use thailandhosting_documentdb.aio.
"""

from ._codec import ID
from ._protocol import Result
from ._sync import Client, Collection, connect
from .errors import (
    CertificateError,
    DocDBError,
    ExistsError,
    ForbiddenError,
    InvalidError,
    NotFoundError,
    ServerError,
    TooManyError,
    UnauthorizedError,
    UnavailableError,
    UnknownResultError,
)

__version__ = "0.1.0"
__all__ = [
    "ID",
    "CertificateError",
    "Client",
    "Collection",
    "DocDBError",
    "ExistsError",
    "ForbiddenError",
    "InvalidError",
    "NotFoundError",
    "Result",
    "ServerError",
    "TooManyError",
    "UnauthorizedError",
    "UnavailableError",
    "UnknownResultError",
    "connect",
]
