"""Tests for script splitting and strictest-wins classification (issue #36)."""

import pytest

from securedblink.classifier import (
    classify,
    classify_script,
    split_statements,
)


class TestSplitStatements:
    def test_plain_two(self):
        assert split_statements("SELECT 1; SELECT 2;") == ["SELECT 1", "SELECT 2"]

    def test_dollar_quoted_body_not_over_split(self):
        sql = (
            "CREATE OR REPLACE FUNCTION f() RETURNS void AS $$ "
            "BEGIN PERFORM 1; END; $$ LANGUAGE plpgsql; SELECT 1;"
        )
        parts = split_statements(sql)
        assert len(parts) == 2
        assert parts[0].upper().startswith("CREATE")
        assert parts[1] == "SELECT 1"

    def test_tagged_dollar_quote_with_semicolon_inside(self):
        sql = (
            "CREATE FUNCTION g() AS $body$ SELECT ';x'; $body$ LANGUAGE sql; SELECT 2;"
        )
        parts = split_statements(sql)
        assert len(parts) == 2

    def test_quoted_semicolon(self):
        parts = split_statements("INSERT INTO t VALUES ('a;b'); SELECT 1;")
        assert parts == ["INSERT INTO t VALUES ('a;b')", "SELECT 1"]

    def test_comment_semicolon(self):
        parts = split_statements("SELECT 1; -- trailing; note\nSELECT 2;")
        assert len(parts) == 2

    def test_comment_only_yields_no_statements(self):
        assert split_statements("-- nothing\n/* nope */") == []


class TestClassifyScript:
    def test_select_then_drop_is_destructive(self):
        kind, stmts = classify_script("SELECT 1; DROP TABLE t")
        assert kind == "destructive"
        assert len(stmts) == 2

    def test_inline_first_keyword_hole_closed(self):
        # classify() alone calls this safe; classify_script must not.
        assert classify("SELECT 1; DROP TABLE t") == "safe"
        assert classify_script("SELECT 1; DROP TABLE t")[0] == "destructive"

    def test_all_safe_script_stays_safe(self):
        kind, _ = classify_script("SELECT 1; SELECT 2;")
        assert kind == "safe"

    def test_single_statement_with_rule_pinned(self):
        # Existing intra-statement WITH behavior must not escalate to
        # destructive; the server suite pins this too.
        kind, _ = classify_script("WITH gone AS (DROP TABLE tmp) SELECT 1")
        assert kind == "mutation"

    def test_multi_stmt_literal_keyword_escalates_to_mutation(self):
        sql = "SELECT 'DROP things' AS note FROM t; SELECT 1"
        kind, _ = classify_script(sql)
        assert kind == "mutation"

    def test_unknown_outranks_mutation(self):
        kind, _ = classify_script("INSERT INTO t VALUES (1); BANANA 1")
        assert kind == "unknown"

    def test_empty_script_raises(self):
        with pytest.raises(ValueError, match="no statements"):
            classify_script("-- just a comment")
