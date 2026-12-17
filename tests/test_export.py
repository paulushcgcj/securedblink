"""Tests for securedblink.export — literal rendering and file writer (issue #38)."""

import os

import pytest

from securedblink.export import (
    SqlFileWriter,
    derive_insert_table,
    insert_statement,
    sql_literal,
)


class TestSqlLiteral:
    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            (None, "NULL"),
            (True, "1"),
            (False, "0"),
            (7, "7"),
            (-3, "-3"),
            (2.5, "2.5"),
            (b"\x00\xff", "X'00ff'"),
            ("plain", "'plain'"),
            ("o'brien", "'o''brien'"),
            ("uniçode ✓", "'uniçode ✓'"),
        ],
    )
    def test_scalars(self, value, expected):
        assert sql_literal(value) == expected

    def test_dates_iso(self):
        from datetime import date, datetime

        assert sql_literal(date(2026, 12, 17)) == "'2026-12-17'"
        assert sql_literal(datetime(2026, 12, 17, 8, 30, 5)) == "'2026-12-17T08:30:05'"


class TestInsertStatement:
    def test_format(self):
        line = insert_statement("users", ["id", "name"], (1, "Ann"))
        assert line == "INSERT INTO users (id, name) VALUES (1, 'Ann');"


class TestDeriveInsertTable:
    def test_simple_from(self):
        assert derive_insert_table("SELECT * FROM users") == "users"

    def test_alias(self):
        assert derive_insert_table("SELECT a.id FROM users a") == "users"

    def test_schema_qualified(self):
        assert derive_insert_table("SELECT * FROM app.users") == "app.users"

    def test_join_uses_first(self):
        assert (
            derive_insert_table("SELECT * FROM orders o JOIN users u ON o.uid = u.id")
            == "orders"
        )

    def test_no_from(self):
        assert derive_insert_table("SELECT 1") == ""

    def test_subquery_not_derivable(self):
        assert derive_insert_table("SELECT * FROM (SELECT 1) x") == ""

    def test_comment_before_from(self):
        assert derive_insert_table("-- from fake\nSELECT * FROM real_t") == "real_t"


class TestSqlFileWriter:
    def test_header_and_rows(self, tmp_path):
        path = tmp_path / "out.sql"
        w = SqlFileWriter(str(path))
        w.open("myconn", "SELECT id FROM users")
        w.add_rows("users", ["id"], [(1,), (2,)])
        w.close()
        assert w.rows == 2
        text = path.read_text(encoding="utf-8")
        assert "-- Connection: myconn" in text
        assert "INSERT INTO users (id) VALUES (1);" in text
        assert "://" not in text  # no URL material ever lands in the export

    def test_creates_parent_dirs(self, tmp_path):
        path = tmp_path / "a" / "b" / "out.sql"
        w = SqlFileWriter(str(path))
        w.open("c", "SELECT 1")
        w.close()
        assert path.exists()

    def test_overwrites_existing(self, tmp_path):
        path = tmp_path / "out.sql"
        path.write_text("PRE-EXISTING JUNK", encoding="utf-8")
        w = SqlFileWriter(str(path))
        w.open("c", "SELECT 1")
        w.add_rows("t", ["x"], [(1,)])
        w.close()
        body = path.read_text(encoding="utf-8")
        assert "PRE-EXISTING" not in body
        assert "INSERT INTO t" in body

    def test_abort_removes_partial(self, tmp_path):
        path = tmp_path / "out.sql"
        w = SqlFileWriter(str(path))
        w.open("c", "SELECT 1")
        w.add_rows("t", ["x"], [(1,)])
        w.abort()
        assert not path.exists()

    def test_expanduser(self, monkeypatch, tmp_path):
        monkeypatch.setenv("HOME", str(tmp_path))
        w = SqlFileWriter("~/exported.sql")
        assert w.path == os.path.join(str(tmp_path), "exported.sql")
