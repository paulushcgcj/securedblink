"""SQL query classifier. Determines if a statement is safe, mutation, or destructive."""

import re
from typing import Literal

import sqlparse

SAFE = {"SELECT", "EXPLAIN", "SHOW", "DESCRIBE", "DESC", "PRAGMA", "WITH"}
MUTATION = {"INSERT", "UPDATE", "DELETE", "UPSERT", "MERGE", "REPLACE"}
DESTRUCTIVE = {
    "DROP",
    "TRUNCATE",
    "ALTER",
    "CREATE",
    "GRANT",
    "REVOKE",
    "RENAME",
    "COMMENT",
}

QueryKind = Literal["safe", "mutation", "destructive", "unknown"]

_SEVERITY: dict[QueryKind, int] = {
    "safe": 0,
    "mutation": 1,
    "unknown": 2,
    "destructive": 3,
}


def _strip_comments(sql: str) -> str:
    sql = re.sub(r"--[^\n]*", "", sql)
    sql = re.sub(r"/\*.*?\*/", "", sql, flags=re.DOTALL)
    return sql.strip()


def _first_keyword(sql: str) -> str:
    match = re.match(r"\s*(\w+)", _strip_comments(sql))
    return match.group(1).upper() if match else ""


def classify(sql: str) -> QueryKind:
    """Classify a SQL statement as safe, mutation, destructive, or unknown."""
    kw = _first_keyword(sql)

    if kw in SAFE:
        # WITH can contain data-modifying CTEs (e.g. Postgres: WITH del AS (DELETE...) SELECT...)
        if kw == "WITH":
            upper = _strip_comments(sql).upper()
            for dangerous in MUTATION | DESTRUCTIVE:
                if re.search(rf"\b{dangerous}\b", upper):
                    return "mutation"
        return "safe"

    if kw in DESTRUCTIVE:
        return "destructive"

    if kw in MUTATION:
        return "mutation"

    return "unknown"


def split_statements(sql: str) -> list[str]:
    """Split a SQL script into individual statements.

    Semicolons inside string literals, comments, and dollar-quoted bodies
    (Postgres ``$$ ... $$``) are respected. Fragments that are empty or
    comment-only after stripping are dropped.
    """
    parts = sqlparse.split(sql, strip_semicolon=True)
    return [p.strip() for p in parts if _strip_comments(p)]


def classify_script(sql: str) -> tuple[QueryKind, list[str]]:
    """Classify a whole script, returning (kind, statements).

    The strictest per-statement kind wins (safe < mutation < unknown <
    destructive). Single-statement classification is unchanged; the existing
    intra-statement ``WITH`` rule still yields ``mutation``, never
    ``destructive``.

    For multi-statement scripts an additional whole-script scan runs on
    comment-stripped text: if any mutation or destructive keyword appears
    anywhere (including inside string literals), the result is escalated to at
    least ``mutation``. This guards against a mis-split script slipping a write
    into the read lane; false positives are deliberately fail-safe (gated lane).

    Raises:
        ValueError: if the script contains no executable statements.
    """
    statements = split_statements(sql)
    if not statements:
        raise ValueError("SQL contains no statements (empty or comment-only).")

    kind: QueryKind = "safe"
    for stmt in statements:
        stmt_kind = classify(stmt)
        if _SEVERITY[stmt_kind] > _SEVERITY[kind]:
            kind = stmt_kind

    if len(statements) > 1 and _SEVERITY[kind] < _SEVERITY["mutation"]:
        upper = _strip_comments(sql).upper()
        for dangerous in MUTATION | DESTRUCTIVE:
            if re.search(rf"\b{dangerous}\b", upper):
                kind = "mutation"
                break

    return kind, statements
