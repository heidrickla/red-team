"""Stands in for sqlitedict in the node's ScoutSuite environment.

ScoutSuite imports SqliteDict at start but uses it only for its SQLite report format and the report server; red-team
runs ask for JSON. sqlitedict unpickles whatever its file holds, and no release fixes that (PYSEC-2026-1939).
"""


class SqliteDict:
    def __init__(self, *args: object, **kwargs: object) -> None:
        raise RuntimeError("This ScoutSuite install writes JSON reports only; sqlitedict is not installed.")
