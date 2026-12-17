"""Integration tests for sql_file input and output_file export (issues #37, #38)."""

import time
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine, text

import securedblink.server as srv
from securedblink.connections import ConnectionManager


def _setup_db(monkeypatch, engine):
    monkeypatch.setenv("DB_TEST", "sqlite:///:memory:")
    monkeypatch.setenv("DB_MAX_ROWS", "500")
    srv._db = ConnectionManager()
    srv._MAX_ROWS = 500
    return patch.object(srv._db, "engine", return_value=engine)


def _fresh_engine(with_users=True):
    engine = create_engine("sqlite:///:memory:")
    if with_users:
        with engine.begin() as conn:
            conn.execute(text("CREATE TABLE t (id INTEGER PRIMARY KEY, note TEXT)"))
    return engine


def _mk_token(sql, source_file="", ttl=300):
    import secrets

    token = secrets.token_urlsafe(16)
    srv._tokens[token] = srv._PendingToken(
        connection="test",
        sql=sql.strip(),
        expires_at=time.time() + ttl,
        source_file=source_file,
    )
    return token


class TestExactlyOneSource:
    def test_both_params_rejected(self, tmp_path):
        f = tmp_path / "q.sql"
        f.write_text("SELECT 1", encoding="utf-8")
        result = srv.query("test", sql="SELECT 1", sql_file=str(f))
        assert "exactly one" in result.lower()
        assert "`sql`" in result and "`sql_file`" in result

    def test_neither_param_rejected(self):
        result = srv.query("test")
        assert "exactly one" in result.lower()

    def test_preview_and_execute_validate_too(self, clean_tokens):
        assert "exactly one" in srv.preview_mutation("test").lower()
        # execute checks the token first; with a live token the source check fires
        token = _mk_token("INSERT INTO t VALUES (1, 'a')")
        assert "exactly one" in srv.execute_mutation("test", "", token).lower()


class TestFileErrors:
    def test_missing_file(self, tmp_path):
        result = srv.query("test", sql_file=str(tmp_path / "nope.sql"))
        assert "not found" in result.lower()

    def test_directory_not_file(self, tmp_path):
        result = srv.query("test", sql_file=str(tmp_path))
        assert "not found" in result.lower()

    def test_non_utf8_readable_error(self, tmp_path):
        f = tmp_path / "bin.sql"
        f.write_bytes(b"\xff\xfe\x00invalid")
        result = srv.query("test", sql_file=str(f))
        assert "could not read" in result.lower()

    def test_comment_only(self, tmp_path):
        f = tmp_path / "c.sql"
        f.write_text("-- nothing here", encoding="utf-8")
        result = srv.query("test", sql_file=str(f))
        assert "no statements" in result.lower()


class TestQueryWithFile:
    def test_safe_file_returns_rows(self, monkeypatch, sqlite_engine, tmp_path):
        f = tmp_path / "q.sql"
        f.write_text("SELECT id, name FROM users", encoding="utf-8")
        with _setup_db(monkeypatch, sqlite_engine):
            result = srv.query("test", sql_file=str(f))
        assert "| id | name |" in result
        assert "row(s) returned" in result

    def test_file_with_drop_blocked(self, monkeypatch, tmp_path):
        engine = _fresh_engine()
        f = tmp_path / "bad.sql"
        f.write_text("SELECT 1; DROP TABLE t;", encoding="utf-8")
        with _setup_db(monkeypatch, engine):
            result = srv.query("test", sql_file=str(f))
        assert "blocked" in result.lower()
        assert "destructive" in result.lower()
        with engine.connect() as conn:
            assert conn.execute(text("SELECT count(*) FROM t")).scalar() == 0

    def test_multi_safe_statements_last_set(self, monkeypatch, tmp_path):
        engine = _fresh_engine()
        with engine.begin() as conn:
            conn.execute(text("INSERT INTO t VALUES (1, 'a'), (2, 'b')"))
        f = tmp_path / "r.sql"
        f.write_text("SELECT 1 AS one; SELECT id FROM t ORDER BY id", encoding="utf-8")
        with _setup_db(monkeypatch, engine):
            result = srv.query("test", sql_file=str(f))
        assert "| id |" in result
        assert "earlier statement(s) also returned rows" in result


class TestPreviewWithFile:
    def test_small_echo_not_truncated(self, monkeypatch, clean_tokens, tmp_path):
        sql = "INSERT INTO t VALUES (1, '" + "z" * 100 + "');"
        f = tmp_path / "small.sql"
        f.write_text(sql, encoding="utf-8")
        with _setup_db(monkeypatch, _fresh_engine()):
            result = srv.preview_mutation("test", sql_file=str(f))
        assert "truncated" not in result
        assert sql in result  # full echo below the 4 000-char boundary

    def test_inline_large_echo_truncates_without_path(self, monkeypatch, clean_tokens):
        payload = (
            "INSERT INTO t VALUES (1, '"
            + "a" * 4000
            + "INLINE-CENTER-SENTINEL"
            + "b" * 4000
            + "');"
        )
        with _setup_db(monkeypatch, _fresh_engine()):
            result = srv.preview_mutation("test", sql=payload)
        assert "truncated" in result
        assert "INLINE-CENTER-SENTINEL" not in result
        assert "Full text: open the file" not in result  # no path for inline source

    def test_preview_shows_statement_count(self, monkeypatch, clean_tokens, tmp_path):
        f = tmp_path / "m.sql"
        f.write_text(
            "INSERT INTO t VALUES (1,'a'); UPDATE t SET note='b';", encoding="utf-8"
        )
        with _setup_db(monkeypatch, _fresh_engine()):
            result = srv.preview_mutation("test", sql_file=str(f))
        assert "DATA MODIFICATION" in result
        assert "Statements:** 2" in result
        assert "one transaction" in result

    def test_large_echo_truncated_token_binds_full(
        self, monkeypatch, clean_tokens, tmp_path
    ):
        payload = (
            "INSERT INTO t VALUES (1, '"
            + "a" * 4000
            + "SECRET-CENTER-SENTINEL"
            + "b" * 4000
            + "');"
        )
        f = tmp_path / "big.sql"
        f.write_text(payload, encoding="utf-8")
        with _setup_db(monkeypatch, _fresh_engine()):
            result = srv.preview_mutation("test", sql_file=str(f))
        assert "truncated" in result
        assert payload[:50] in result  # head echoed
        assert "SECRET-CENTER-SENTINEL" not in result  # middle withheld
        assert str(f) in result  # path shown for full inspection
        # The bound token carries the COMPLETE text:
        tok = next(iter(srv._tokens.values()))
        assert tok.sql == payload.strip()
        assert tok.source_file == str(f)


class TestExecuteScript:
    def test_three_statement_migration_applies(
        self, monkeypatch, clean_tokens, tmp_path
    ):
        engine = _fresh_engine()
        script = (
            "INSERT INTO t VALUES (1, 'a');\n"
            "INSERT INTO t VALUES (2, 'b');\n"
            "UPDATE t SET note = 'c' WHERE id = 1;\n"
        )
        f = tmp_path / "m.sql"
        f.write_text(script, encoding="utf-8")
        with _setup_db(monkeypatch, engine):
            preview = srv.preview_mutation("test", sql_file=str(f))
            token = preview.split("**Confirmation token:** `")[1].split("`")[0]
            result = srv.execute_mutation("test", "", token, sql_file=str(f))
        assert "Executed successfully" in result
        assert "3 statement(s) run" in result
        with engine.connect() as conn:
            rows = conn.execute(text("SELECT id, note FROM t ORDER BY id")).fetchall()
        assert [tuple(r) for r in rows] == [(1, "c"), (2, "b")]

    def test_drift_rejected_token_survives(self, monkeypatch, clean_tokens, tmp_path):
        engine = _fresh_engine()
        f = tmp_path / "m.sql"
        f.write_text("INSERT INTO t VALUES (1, 'a');", encoding="utf-8")
        with _setup_db(monkeypatch, engine):
            preview = srv.preview_mutation("test", sql_file=str(f))
            token = preview.split("**Confirmation token:** `")[1].split("`")[0]
            f.write_text("INSERT INTO t VALUES (9, 'evil');", encoding="utf-8")
            result = srv.execute_mutation("test", "", token, sql_file=str(f))
        assert "changed since it was previewed" in result
        assert token in srv._tokens  # not consumed by a failed drift check
        with engine.connect() as conn:
            assert conn.execute(text("SELECT count(*) FROM t")).scalar() == 0

    def test_failure_mid_script_rolls_back(self, monkeypatch, clean_tokens, tmp_path):
        engine = _fresh_engine()
        script = (
            "INSERT INTO t VALUES (1, 'a');\n"
            "INSERT INTO no_such_table VALUES (2);\n"
            "INSERT INTO t VALUES (3, 'c');\n"
        )
        f = tmp_path / "m.sql"
        f.write_text(script, encoding="utf-8")
        with _setup_db(monkeypatch, engine):
            preview = srv.preview_mutation("test", sql_file=str(f))
            token = preview.split("**Confirmation token:** `")[1].split("`")[0]
            result = srv.execute_mutation("test", "", token, sql_file=str(f))
        assert "statement 2 of 3" in result
        assert "rolled back" in result
        with engine.connect() as conn:
            assert conn.execute(text("SELECT count(*) FROM t")).scalar() == 0

    def test_inline_single_statement_unchanged(self, monkeypatch, clean_tokens):
        engine = _fresh_engine()
        sql = "INSERT INTO t VALUES (1, 'a')"
        with _setup_db(monkeypatch, engine):
            token = _mk_token(sql)
            result = srv.execute_mutation("test", sql, token)
        assert "Executed successfully" in result


class TestExport:
    def _users_engine(self, n):
        engine = create_engine("sqlite:///:memory:")
        with engine.begin() as conn:
            conn.execute(text("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)"))
            conn.execute(
                text("INSERT INTO users VALUES (:i, :n)"),
                [{"i": i, "n": f"user {i}"} for i in range(n)],
            )
        return engine

    def test_full_uncapped_export(self, monkeypatch, tmp_path):
        engine = self._users_engine(600)
        out = tmp_path / "dump" / "users.sql"
        with _setup_db(monkeypatch, engine):
            result = srv.query(
                "test",
                sql="SELECT id, name FROM users ORDER BY id",
                output_file=str(out),
            )
        body = out.read_text(encoding="utf-8")
        assert body.count("INSERT INTO users") == 600
        assert "Full 600 row(s) exported" in result
        assert "Console preview" in result

    def test_stream_results_requested(self, monkeypatch, tmp_path):
        engine = self._users_engine(3)
        seen: list[dict] = []

        import sqlalchemy.engine

        real = sqlalchemy.engine.Connection.execution_options

        def spy(self, **opts):
            seen.append(opts)
            return real(self, **opts)

        monkeypatch.setattr("sqlalchemy.engine.Connection.execution_options", spy)
        out = tmp_path / "s.sql"
        with _setup_db(monkeypatch, engine):
            srv.query("test", sql="SELECT id FROM users", output_file=str(out))
            seen_clear = list(seen)
            seen.clear()
            srv.query("test", sql="SELECT id FROM users")
        assert {"stream_results": True} in seen_clear
        assert seen == []  # plain console query keeps the default path

    def test_export_replays_with_escapes(self, monkeypatch, tmp_path):
        engine = create_engine("sqlite:///:memory:")
        with engine.begin() as conn:
            conn.execute(text("CREATE TABLE src (id INTEGER, note TEXT, when_x TEXT)"))
            conn.execute(
                text("INSERT INTO src VALUES (1, 'it''s ✓; multi\nline', '2026-01-02')")
            )
            conn.execute(text("INSERT INTO src VALUES (2, NULL, NULL)"))
        out = tmp_path / "replay.sql"
        with _setup_db(monkeypatch, engine):
            srv.query(
                "test",
                sql="SELECT id, note, when_x FROM src ORDER BY id",
                output_file=str(out),
            )
        fresh = create_engine("sqlite:///:memory:")
        with fresh.begin() as conn:
            conn.execute(text("CREATE TABLE src (id INTEGER, note TEXT, when_x TEXT)"))
            for stmt in srv.split_statements(out.read_text(encoding="utf-8")):
                conn.execute(text(stmt))
        with fresh.connect() as conn:
            rows = conn.execute(
                text("SELECT id, note, when_x FROM src ORDER BY id")
            ).fetchall()
        assert rows[0][1] == "it's ✓; multi\nline"
        assert rows[1][1] is None and rows[1][2] is None

    def test_non_derivable_requires_insert_table(self, monkeypatch, tmp_path):
        engine = _fresh_engine()
        out = tmp_path / "x.sql"
        with _setup_db(monkeypatch, engine):
            result = srv.query("test", sql="SELECT 1 AS one", output_file=str(out))
        assert "insert_table" in result
        assert not out.exists()
        with _setup_db(monkeypatch, engine):
            result = srv.query(
                "test",
                sql="SELECT 1 AS one",
                output_file=str(out),
                insert_table="one_row",
            )
        assert "INSERT INTO one_row" in out.read_text(encoding="utf-8")
        assert "://" not in out.read_text(encoding="utf-8")

    def test_overwrite_and_parent_dirs(self, monkeypatch, tmp_path):
        engine = self._users_engine(2)
        out = tmp_path / "deep" / "nested" / "o.sql"
        with _setup_db(monkeypatch, engine):
            srv.query("test", sql="SELECT id FROM users", output_file=str(out))
            first = out.read_text(encoding="utf-8")
            srv.query("test", sql="SELECT id FROM users", output_file=str(out))
            second = out.read_text(encoding="utf-8")
        assert first == second  # silent overwrite, deterministic content

    def test_export_10k_rows(self, monkeypatch, tmp_path):
        engine = self._users_engine(10_000)
        out = tmp_path / "users10k.sql"
        with _setup_db(monkeypatch, engine):
            result = srv.query(
                "test",
                sql="SELECT id, name FROM users ORDER BY id",
                output_file=str(out),
            )
        assert out.read_text(encoding="utf-8").count("INSERT INTO users") == 10_000
        assert "Full 10,000 row(s) exported" in result
        assert "first 500 of 10,000" in result

    def test_export_failure_removes_partial_file(self, monkeypatch, tmp_path):
        engine = self._users_engine(1_500)  # two stream batches
        real_add = srv.SqlFileWriter.add_rows
        calls = {"n": 0}

        def boom(self, table, cols, rows):
            calls["n"] += 1
            if calls["n"] == 2:
                raise RuntimeError("simulated disk failure")
            real_add(self, table, cols, rows)

        monkeypatch.setattr(srv.SqlFileWriter, "add_rows", boom)
        out = tmp_path / "partial.sql"
        with _setup_db(monkeypatch, engine):
            with pytest.raises(RuntimeError, match="simulated disk failure"):
                srv.query(
                    "test", sql="SELECT id, name FROM users", output_file=str(out)
                )
        assert not out.exists()  # never leave a silently corrupt export
