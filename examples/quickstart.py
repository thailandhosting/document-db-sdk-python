"""Connects with DOCDB_URL, writes a document and reads it back.

    DOCDB_URL='thdoc://app:PASSWORD@orders.internal:7340?fingerprint=…' python examples/quickstart.py
"""

import os

import thailandhosting_documentdb as docdb


def main() -> None:
    with docdb.connect(os.environ["DOCDB_URL"]) as db:
        users = db.collection("quickstart_users")
        id = users.insert({"name": "สมชาย", "visits": 0})
        users.update(id, inc={"visits": 1})
        for user in users.find("WHERE visits >= @min", {"min": 1}):
            print(user["name"], user["visits"])
        users.delete(id)


if __name__ == "__main__":
    main()
