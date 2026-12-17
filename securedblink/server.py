"""securedblink: MCP server for multi-database access with LLM permission gating.

Tools:
  list_connections         list configured DB connections
  list_tables              list tables/views in a connection
  describe_table           describe columns, PKs, FKs, indexes
  query                    execute read-only SQL (inline or sql_file; optional
                           full-result .sql export via output_file)
  preview_mutation         preview a write/destructive query (inline or
                           sql_file), get confirmation token
  execute_mutation         execute after user confirms (requires token; runs
                           the whole script in one transaction)
  vault_register_connection register a connection with credentials in the vault
  vault_register_from_path register a connection from a config file in the vault
  vault_update_connection   update specific fields of an existing vault connection
  vault_list               list all registered vault aliases
  vault_revoke             remove a connection from the vault
"""

import os
import secrets
import time
from typing import Any, NamedTuple

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.server import Settings as _FastMCPServerSettings
from sqlalchemy import inspect as sa_inspect
from sqlalchemy import text

from securedblink.classifier import classify, classify_script, split_statements
from securedblink.connections import ConnectionManager
from securedblink.export import SqlFileWriter, derive_insert_table
from securedblink.log import get_logger
from securedblink.vault import (
    get_resolver,
    get_vault_store,
    parse_config_file,
    redact_exception,
    validate_and_get_absolute_path,
    verify_and_store_connection,
    verify_and_update_connection,
)
from securedblink.vault.store import (
    InsecureKeyringError,
    VaultStoreError,
    verify_secure_backend,
)

# ---------------------------------------------------------------------------
# Server
# ---------------------------------------------------------------------------

# mcp's Settings.lifespan annotates with a FastMCP forward reference that is
# only defined later in the same module. pydantic-settings >= 2.15 emits
# IncompleteFieldDefinitionWarning when settings sources resolve that field,
# so rebuild the model now that the module is fully imported.
_FastMCPServerSettings.model_rebuild()

mcp = FastMCP(
    "securedblink",
    instructions="""
You have access to one or more databases via securedblink.

## Rules you MUST follow

1. **Read queries** (`SELECT`, `EXPLAIN`, `SHOW`, `DESCRIBE`): use `query` directly.

2. **Write/destructive queries** (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `TRUNCATE`, etc.):
   - Call `preview_mutation` first.
   - **Show the full preview to the user.**
   - **Explicitly ask**: "Do you confirm running this [type] query on `<connection>`?"
   - Only call `execute_mutation` after the user says **yes**.
   - Never pass `confirmed=true` or call `execute_mutation` without explicit user approval.

3. **Large SQL payloads**: pass them as `sql_file` (a path to a .sql file) instead of
   inline `sql` — exactly one of the two per call. File contents go through the same
   classification and confirmation gates as inline SQL. Multi-statement scripts run in
   one transaction on execute; any failure rolls back everything.

4. **Bulk extraction**: `query` with `output_file=<absolute path>` writes the full
   uncapped result set as INSERT statements; existing files are overwritten. The
   console response still shows the capped preview plus the row count and written
   path. Pass `insert_table` when the target table cannot be derived from the query.

5. Use `list_connections` when the user doesn't specify a connection.
6. Use `list_tables` + `describe_table` to explore schema before writing queries.
""",
)

log = get_logger("securedblink.server")

_db = ConnectionManager()
_MAX_ROWS = int(os.getenv("DB_MAX_ROWS", "500"))
_vault = get_vault_store()
_resolver = get_resolver()

# Verify secure keyring backend on startup (only when vault is used)
try:
    verify_secure_backend()
except InsecureKeyringError as exc:
    # Don't fail startup - vault tools will fail when called
    log.warning(
        "vault_unavailable",
        reason="no secure keyring backend detected",
        detail=str(exc),
    )


class _PendingToken(NamedTuple):
    connection: str
    sql: str
    expires_at: float
    source_file: str = ""


_TOKEN_TTL = 300  # seconds
_PREVIEW_ECHO_LIMIT = 4_000  # chars; beyond this the echoed SQL is truncated
_EXPORT_BATCH = 1000  # rows per fetchmany batch when streaming exports
_tokens: dict[str, _PendingToken] = {}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _fmt_table(cols: list[str], rows: list[tuple[Any, ...]]) -> str:
    """Format rows as a Markdown table."""

    def cell(v: Any) -> str:
        return "NULL" if v is None else str(v).replace("|", "\\|").replace("\n", " ")

    header = "| " + " | ".join(cols) + " |"
    sep = "| " + " | ".join("---" for _ in cols) + " |"
    body = ["| " + " | ".join(cell(v) for v in row) + " |" for row in rows]
    return "\n".join([header, sep] + body)


def _purge_tokens() -> None:
    now = time.time()
    expired = [k for k, v in _tokens.items() if v.expires_at < now]
    for k in expired:
        del _tokens[k]


class _ResolvedSql(NamedTuple):
    text: str
    kind: str
    statements: list[str]
    source_file: str


_ONE_SOURCE_ERROR = (
    "Provide exactly one of `sql` (inline text) or `sql_file` (path to a "
    ".sql file) — not both, and not neither."
)


def _resolve_sql(sql: str, sql_file: str) -> tuple[_ResolvedSql | None, str | None]:
    """Load SQL from inline text or a file, then classify the whole script.

    Returns (resolved, None) on success or (None, error_message) on failure.
    Loaded file content is treated exactly like inline SQL: every
    classification gate applies identically.
    """
    if bool(sql.strip()) == bool(sql_file.strip()):
        return None, _ONE_SOURCE_ERROR

    text = sql
    origin = ""
    if sql_file.strip():
        path = os.path.abspath(os.path.expanduser(os.path.expandvars(sql_file)))
        if not os.path.isfile(path):
            return None, f"SQL file not found: {path}"
        try:
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
        except (OSError, UnicodeDecodeError) as exc:
            return None, f"Could not read SQL file {path}: {exc}"
        origin = path

    try:
        kind, statements = classify_script(text)
    except ValueError as exc:
        return None, str(exc)
    return (
        _ResolvedSql(text=text, kind=kind, statements=statements, source_file=origin),
        None,
    )


def _echo_sql(text: str, source_file: str) -> str:
    """Markdown SQL block for previews; truncated for very large scripts."""
    stripped = text.strip()
    if len(stripped) <= _PREVIEW_ECHO_LIMIT:
        return f"```sql\n{stripped}\n```"
    stmts = split_statements(stripped)
    kinds = ", ".join(classify(s).upper() for s in stmts)
    origin = f"\n> Full text: open the file `{source_file}`" if source_file else ""
    return (
        f"```sql\n{stripped[:1000]}\n\n"
        f"-- … truncated {len(stripped) - 2_000:,} characters …\n"
        f"{stripped[-1000:]}\n```\n\n"
        f"**Statements:** {len(stmts)} ({kinds}){origin}\n"
        "_The confirmation token binds the complete SQL text, not this excerpt._"
    )


# ---------------------------------------------------------------------------
# Vault Tools
# ---------------------------------------------------------------------------


@mcp.tool()
def vault_register_connection(
    alias: str,
    jdbc_url: str,
    username: str | None = None,
    password: str | None = None,
    driver: str | None = None,
    overwrite: bool = False,
    skip_check: bool = False,
    force_save: bool = False,
) -> dict[str, Any]:
    """Register a database connection in the credential vault.

    Stores the JDBC URL and credentials securely using the system's
    credential manager. Before storing, verifies that the connection
    is reachable by opening a connection and executing a trivial probe
    statement. The alias can then be used with other tools instead of
    passing the connection URL directly.

    Args:
        alias: Unique name for this connection (e.g., 'prod', 'local')
        jdbc_url: JDBC connection URL (e.g., 'postgresql://user:pass@host:5432/db')
        username: Database username (optional if embedded in URL)
        password: Database password (optional if embedded in URL)
        driver: JDBC driver class (optional)
        overwrite: If True, replace existing alias (default: False)
        skip_check: If True, skip the reachability check (default: False)
        force_save: If True, save even if the check fails (default: False)

    Returns:
        On success: {"alias": alias, "status": "registered", "check_result": {...}}
        On check failure (not saved): {"alias": alias, "status": "check_failed", "check_result": {...}, "can_force_save": true}
        On check failure (force saved): {"alias": alias, "status": "registered_unverified", "check_result": {...}}
        On other errors: {"error": str, "alias": alias, "status": "failed"}

    Note:
        Credentials are NEVER returned in responses, logs, or error messages.
        Use vault_list to see registered aliases.
        The check uses the same URL normalization as runtime queries,
        including Oracle service-name promotion.
    """
    try:
        stored, check_result = verify_and_store_connection(
            vault_store=_vault,
            alias=alias,
            jdbc_url=jdbc_url,
            username=username,
            password=password,
            driver=driver,
            source="direct",
            overwrite=overwrite,
            skip_check=skip_check,
            force_save=force_save,
        )

        if stored:
            # The vault now holds different credentials than any engine already
            # built for this alias. Dispose the cached pool so the change takes
            # effect at once instead of on next lookup.
            disposed = _db.invalidate(alias)
            if check_result is None:
                # Check was skipped
                return {
                    "alias": alias,
                    "status": "registered",
                    "check_skipped": True,
                    "engines_disposed": disposed,
                }
            elif check_result.unverified:
                # Force saved after failed check
                return {
                    "alias": alias,
                    "status": "registered_unverified",
                    "check_result": check_result.to_dict(),
                    "engines_disposed": disposed,
                }
            else:
                # Check passed and stored
                return {
                    "alias": alias,
                    "status": "registered",
                    "check_result": check_result.to_dict(),
                    "engines_disposed": disposed,
                }
        else:
            # Check failed and not stored
            return {
                "alias": alias,
                "status": "check_failed",
                "check_result": check_result.to_dict() if check_result else {},
                "can_force_save": True,
            }

    except (VaultStoreError, InsecureKeyringError, ValueError, OSError) as e:
        # Log only the error class + alias — never str(e), which may embed
        # credentials from the JDBC URL.
        log.warning("vault_register_failed", alias=alias, error=type(e).__name__)
        return {
            "error": str(e),
            "alias": alias,
            "status": "failed",
        }


@mcp.tool()
def vault_register_from_path(
    alias: str,
    file_path: str,
    overwrite: bool = False,
    skip_check: bool = False,
    force_save: bool = False,
) -> dict[str, Any]:
    """Register a database connection from a configuration file.

    Reads and parses a configuration file (.env, .properties, .yml, .yaml)
    to extract connection details, then verifies reachability and stores them
    securely in the vault.

    Args:
        alias: Unique name for this connection
        file_path: Path to configuration file
        overwrite: If True, replace existing alias (default: False)
        skip_check: If True, skip the reachability check (default: False)
        force_save: If True, save even if the check fails (default: False)

    Returns:
        On success: {"alias": alias, "status": "registered", "check_result": {...}}
        On check failure (not saved): {"alias": alias, "status": "check_failed", "check_result": {...}, "can_force_save": true}
        On check failure (force saved): {"alias": alias, "status": "registered_unverified", "check_result": {...}}
        On other errors: {"error": str, "alias": alias, "status": "failed"}

    Raises:
        ValueError: If the file path is outside the allow-listed roots
                   (configure with SECUREDBLINK_ALLOWED_ROOTS environment variable)

    Supported formats:
        - .env: DB_URL=jdbc:... , DB_USERNAME=..., DB_PASSWORD=...
        - .properties: jdbc.url=jdbc:..., jdbc.username=..., jdbc.password=...
        - .yml/.yaml: spring.datasource.url: jdbc:..., spring.datasource.username: ...

    Note:
        The file must be within a directory listed in SECUREDBLINK_ALLOWED_ROOTS.
        Set SECUREDBLINK_ALLOWED_ROOTS=/path1:/path2 to configure allowed roots.
        Credentials are NEVER returned in responses, logs, or error messages.
        The check uses the same URL normalization as runtime queries.
    """
    try:
        # Validate path is within allow-listed roots
        absolute_path = validate_and_get_absolute_path(file_path)

        # Parse the config file
        config = parse_config_file(absolute_path)

        if not config.is_valid():
            return {
                "error": f"Could not extract valid connection URL from {file_path}",
                "alias": alias,
                "status": "failed",
            }

        # Verify and store with reachability check
        stored, check_result = verify_and_store_connection(
            vault_store=_vault,
            alias=alias,
            jdbc_url=config.jdbc_url or "",
            username=config.username,
            password=config.password,
            driver=config.driver,
            source="path",
            overwrite=overwrite,
            skip_check=skip_check,
            force_save=force_save,
        )

        if stored:
            # See vault_register_connection: an overwrite can leave a cached
            # engine holding credentials that are no longer in the vault.
            disposed = _db.invalidate(alias)
            if check_result is None:
                # Check was skipped
                return {
                    "alias": alias,
                    "status": "registered",
                    "check_skipped": True,
                    "engines_disposed": disposed,
                }
            elif check_result.unverified:
                # Force saved after failed check
                return {
                    "alias": alias,
                    "status": "registered_unverified",
                    "check_result": check_result.to_dict(),
                    "engines_disposed": disposed,
                }
            else:
                # Check passed and stored
                return {
                    "alias": alias,
                    "status": "registered",
                    "check_result": check_result.to_dict(),
                    "engines_disposed": disposed,
                }
        else:
            # Check failed and not stored
            return {
                "alias": alias,
                "status": "check_failed",
                "check_result": check_result.to_dict() if check_result else {},
                "can_force_save": True,
            }

    except ValueError as e:
        # Path validation errors are expected and should be returned
        log.warning("vault_register_from_path_failed", alias=alias, error="path")
        return {
            "error": str(e),
            "alias": alias,
            "status": "failed",
        }
    except (VaultStoreError, InsecureKeyringError, OSError) as e:
        # For other errors, redact any potential credentials
        safe_error = redact_exception(e) if isinstance(e, Exception) else str(e)
        log.warning(
            "vault_register_from_path_failed",
            alias=alias,
            error=type(e).__name__,
        )
        return {
            "error": safe_error,
            "alias": alias,
            "status": "failed",
        }


@mcp.tool()
def vault_list() -> dict[str, Any]:
    """List all registered credential vault aliases.

    Returns metadata for all connections stored in the vault.
    This includes alias names, creation timestamps, and source type.

    Returns:
        {"aliases": [{"name": alias, "created_at": timestamp, "source": source}, ...]}

    Note:
        This only lists metadata. Credentials are NEVER returned.
        Use vault_revoke to remove a connection from the vault.
    """
    metadata = _vault.list_all_metadata()
    aliases = []
    for alias, meta in sorted(metadata.items()):
        aliases.append(
            {
                "name": alias,
                "created_at": meta.get("created_at", "unknown"),
                "source": meta.get("source", "unknown"),
            }
        )
    return {"aliases": aliases}


@mcp.tool()
def vault_revoke(alias: str) -> dict[str, Any]:
    """Remove a connection from the credential vault.

    Deletes the stored credentials and removes the alias from the index.
    This is idempotent - it succeeds even if the alias doesn't exist.

    Args:
        alias: The alias to remove

    Returns:
        {"alias": alias, "status": "revoked", "existed": bool,
         "engines_disposed": int}

        When the secret could not be removed from the credential manager,
        status is "revoke_incomplete" and an "error" explains what survived.
    """
    existed = _vault.exists(alias)
    try:
        _vault.delete(alias)
    except VaultStoreError as e:
        # The index entry is gone but the secret survived in the credential
        # manager. Dispose the engine on this path too: the alias must stop
        # resolving even though the revocation is only partially complete.
        disposed = _db.invalidate(alias)
        log.warning("vault_revoke_incomplete", alias=alias, engines_disposed=disposed)
        return {
            "alias": alias,
            "status": "revoke_incomplete",
            "existed": existed,
            "engines_disposed": disposed,
            "error": redact_exception(e),
        }

    disposed = _db.invalidate(alias)
    return {
        "alias": alias,
        "status": "revoked",
        "existed": existed,
        "engines_disposed": disposed,
    }


@mcp.tool()
def vault_update_connection(
    alias: str,
    jdbc_url: str | None = None,
    username: str | None = None,
    password: str | None = None,
    driver: str | None = None,
    skip_check: bool = False,
    force_save: bool = False,
) -> dict[str, Any]:
    """Update specific fields of an existing vault connection.

    Allows partial updates to an existing connection configuration. Only the
    provided fields will be updated; all other fields remain unchanged.
    To clear a field (e.g., remove a stored password), pass an empty string.

    Before writing, verifies that the merged configuration (stored values plus
    the supplied overrides) is reachable, using the same check as registration.
    A new password paired with a stored username is validated as a whole, so a
    bad rotation fails here instead of at the next query.

    Args:
        alias: The alias of the existing connection to update
        jdbc_url: New JDBC URL (optional)
        username: New username (optional)
        password: New password (optional)
        driver: New driver (optional)
        skip_check: If True, skip the reachability check (default: False)
        force_save: If True, update even if the check fails (default: False)

    Returns:
        On success: {"alias": alias, "status": "updated", "fields_updated": [...],
                     "check_result": {...}, "engines_disposed": int}
        On check failure (not written): {"alias": alias, "status": "check_failed",
                     "check_result": {...}, "can_force_save": true}
        On check failure (force saved): {"alias": alias, "status": "updated_unverified", ...}
        On other errors: {"alias": alias, "status": "failed", "error": str}

    Note:
        Credentials are NEVER returned in responses, logs, or error messages.
        Use vault_list to see registered aliases.
    """
    try:
        # Track which fields are being updated
        fields_updated: list[str] = []

        # Get current config to determine what's being changed and to build
        # the merged values the reachability check runs against
        current_config = _vault.get(alias)
        if current_config is None:
            return {
                "alias": alias,
                "status": "failed",
                "error": f"Alias '{alias}' does not exist.",
            }

        # Determine which fields are being updated
        if jdbc_url is not None:
            fields_updated.append("jdbc_url")
        if username is not None:
            fields_updated.append("username")
        if password is not None:
            fields_updated.append("password")
        if driver is not None:
            fields_updated.append("driver")

        # Verify the merged config, then update
        updated, check_result = verify_and_update_connection(
            vault_store=_vault,
            alias=alias,
            current_config=current_config,
            jdbc_url=jdbc_url,
            username=username,
            password=password,
            driver=driver,
            skip_check=skip_check,
            force_save=force_save,
        )

        if not updated:
            # Check failed and not forced: the vault was left untouched
            return {
                "alias": alias,
                "status": "check_failed",
                "check_result": check_result.to_dict() if check_result else {},
                "can_force_save": True,
            }

        # The vault now holds different credentials than any cached engine was
        # built with. Dispose the pool so the change takes effect at once.
        disposed = _db.invalidate(alias)

        if check_result is None:
            return {
                "alias": alias,
                "status": "updated",
                "fields_updated": fields_updated,
                "check_skipped": True,
                "engines_disposed": disposed,
            }
        if check_result.unverified:
            return {
                "alias": alias,
                "status": "updated_unverified",
                "fields_updated": fields_updated,
                "check_result": check_result.to_dict(),
                "engines_disposed": disposed,
            }
        return {
            "alias": alias,
            "status": "updated",
            "fields_updated": fields_updated,
            "check_result": check_result.to_dict(),
            "engines_disposed": disposed,
        }

    except VaultStoreError as e:
        # Log only the error class + alias — never str(e), which may embed
        # credentials from the JDBC URL.
        log.warning(
            "vault_update_connection_failed", alias=alias, error_type=type(e).__name__
        )
        return {
            "alias": alias,
            "status": "failed",
            "error": f"Failed to update connection: {type(e).__name__}",
        }
    except (InsecureKeyringError, ValueError, OSError) as e:
        log.warning(
            "vault_update_connection_failed", alias=alias, error_type=type(e).__name__
        )
        return {
            "alias": alias,
            "status": "failed",
            "error": f"Failed to update connection: {type(e).__name__}",
        }


# ---------------------------------------------------------------------------
# Connection Tools
# ---------------------------------------------------------------------------


@mcp.tool()
def list_connections() -> str:
    """List all database connections (env vars + vault aliases)."""
    env_names = _db.names()
    vault_names = _db.vault_names()

    if not env_names and not vault_names:
        return (
            "No connections configured.\n\n"
            "Option 1: Set DB_<NAME>=<connection_url> environment variables:\n"
            "  DB_PROD=postgresql://user:pass@host:5432/mydb\n"
            "  DB_LOCAL=sqlite:///./app.db\n\n"
            "Option 2: Register via vault:\n"
            "  Use vault_register_connection to store credentials securely\n"
            "  Use vault_register_from_path to load from a config file"
        )

    lines = []

    if env_names:
        lines.append("Environment variable connections:")
        lines += [f"  - {n} (env)" for n in env_names]

    if vault_names:
        if lines:
            lines.append("")
        lines.append("Vault connections:")
        lines += [f"  - {n} (vault)" for n in vault_names]

    return "\n".join(lines)


@mcp.tool()
def list_tables(connection_name: str) -> str:
    """List all tables and views in the specified database connection."""
    engine = _db.engine(connection_name)
    insp = sa_inspect(engine)
    tables = sorted(insp.get_table_names())
    views = sorted(insp.get_view_names())

    lines: list[str] = [f"**{connection_name}**\n"]
    if tables:
        lines += ["**Tables:**"] + [f"  - {t}" for t in tables]
    if views:
        lines += ["\n**Views:**"] + [f"  - {v}" for v in views]
    if not tables and not views:
        lines.append("No tables or views found.")
    return "\n".join(lines)


@mcp.tool()
def describe_table(connection_name: str, table_name: str) -> str:
    """Describe columns, primary key, foreign keys, and indexes for a table."""
    engine = _db.engine(connection_name)
    insp = sa_inspect(engine)

    cols = insp.get_columns(table_name)
    pk = insp.get_pk_constraint(table_name)
    fks = insp.get_foreign_keys(table_name)
    idxs = insp.get_indexes(table_name)

    lines = [f"### `{connection_name}`.`{table_name}`\n", "**Columns:**"]
    for c in cols:
        nullable = "NULL" if c.get("nullable", True) else "NOT NULL"
        default = f" DEFAULT {c['default']}" if c.get("default") else ""
        lines.append(f"  - `{c['name']}` {c['type']} {nullable}{default}")

    if pk and pk.get("constrained_columns"):
        lines.append(f"\n**Primary Key:** {', '.join(pk['constrained_columns'])}")

    if fks:
        lines.append("\n**Foreign Keys:**")
        for fk in fks:
            lines.append(
                f"  - `{', '.join(fk['constrained_columns'])}` -> "
                f"`{fk['referred_table']}({', '.join(fk['referred_columns'])})`"
            )

    if idxs:
        lines.append("\n**Indexes:**")
        for idx in idxs:
            unique = " UNIQUE" if idx.get("unique") else ""
            lines.append(f"  - `{idx['name']}`{unique}: {idx['column_names']}")

    return "\n".join(lines)


@mcp.tool()
def query(
    connection_name: str,
    sql: str = "",
    sql_file: str = "",
    output_file: str = "",
    insert_table: str = "",
) -> str:
    """Execute a read-only SQL query on the specified connection.

    Args:
        connection_name: Registered connection name.
        sql: Inline SQL text. Provide exactly one of ``sql`` / ``sql_file``.
        sql_file: Path to a UTF-8 .sql file; contents are gated exactly like
            inline SQL (every statement must classify read-only).
        output_file: Optional path. Writes the FULL uncapped result set of the
            final statement as INSERT statements (overwrites silently, creates
            parent dirs). Console still shows the capped preview.
        insert_table: Target table for exported INSERTs when it cannot be
            derived from the query's FROM clause.
    """
    src, err = _resolve_sql(sql, sql_file)
    if err or src is None:
        return err or _ONE_SOURCE_ERROR
    if src.kind != "safe":
        return (
            f"Query classified as **{src.kind}** -- blocked in `query`"
            f" ({len(src.statements)} statement(s) scanned).\n\n"
            "Write operations require user confirmation:\n"
            "1. Call `preview_mutation` to get a preview + token\n"
            "2. Show preview to user, ask for confirmation\n"
            "3. Call `execute_mutation` only after user says yes"
        )

    engine = _db.engine(connection_name)
    exporting = bool(output_file.strip())
    writer = SqlFileWriter(output_file) if exporting else None
    truncated = False
    skipped_sets = 0

    try:
        with engine.connect() as raw_conn:
            conn = (
                raw_conn.execution_options(stream_results=True)
                if exporting
                else raw_conn
            )
            cols: list[str] = []
            rows: list[tuple[Any, ...]] = []
            total = 0
            last_index = len(src.statements) - 1
            for i, stmt in enumerate(src.statements):
                result = conn.execute(text(stmt))
                stmt_cols = list(result.keys())
                if i != last_index:
                    if stmt_cols:
                        skipped_sets += 1
                        cols, rows = stmt_cols, [tuple(r) for r in result.fetchall()]
                        total = len(rows)
                    continue
                # The final statement drives the console and (optionally) export.
                if exporting:
                    if not stmt_cols:
                        return (
                            "Final statement returned no result set to export; "
                            "no file was written."
                        )
                    table = insert_table.strip() or derive_insert_table(stmt)
                    if not table:
                        return (
                            "Could not derive the INSERT target table from the "
                            "final statement. Pass `insert_table` explicitly."
                        )
                    assert writer is not None  # noqa: S101 - exporting implies writer
                    writer.open(connection_name, stmt)
                    cols = stmt_cols
                    while True:
                        batch = [tuple(r) for r in result.fetchmany(_EXPORT_BATCH)]
                        if not batch:
                            break
                        writer.add_rows(table, cols, batch)
                        if len(rows) < _MAX_ROWS:
                            rows.extend(batch[: _MAX_ROWS - len(rows)])
                        total += len(batch)
                elif stmt_cols:
                    cols = stmt_cols
                    fetched = [tuple(r) for r in result.fetchmany(_MAX_ROWS + 1)]
                    truncated = len(fetched) > _MAX_ROWS
                    rows = fetched[:_MAX_ROWS]
                    total = _MAX_ROWS + 1 if truncated else len(rows)
    except Exception:
        if writer is not None:
            writer.abort()
        raise
    finally:
        if writer is not None:
            writer.close()

    if exporting and writer is not None:
        if total == 0:
            return f"Query returned 0 rows. Empty export file written to {writer.path}."
        out = _fmt_table(cols, rows)
        out += f"\n\nConsole preview: first {len(rows):,} of {total:,} row(s)."
        out += f"\nFull {total:,} row(s) exported to {writer.path}"
        return out

    if not rows:
        return "Query returned 0 rows."

    out = _fmt_table(cols, rows)
    if truncated:
        out += f"\n\nResults capped at {_MAX_ROWS} rows. Add `LIMIT` to your query."
    else:
        out += f"\n\n{total} row(s) returned."
    if skipped_sets:
        out += (
            f"\n({skipped_sets} earlier statement(s) also returned rows; "
            "showing the final statement's result.)"
        )
    return out


@mcp.tool()
def preview_mutation(connection_name: str, sql: str = "", sql_file: str = "") -> str:
    """Preview a write or destructive SQL script and get a one-time confirmation token.

    Provide exactly one of `sql` (inline) / `sql_file` (path to a .sql file).
    File contents go through the same classification and token binding as
    inline SQL. Very large scripts are truncated in the preview echo — open
    the file itself before asking the user to confirm.
    """
    src, err = _resolve_sql(sql, sql_file)
    if err or src is None:
        return err or _ONE_SOURCE_ERROR
    if src.kind == "safe":
        return "This query is safe (read-only). Use `query` instead."

    _purge_tokens()
    token = secrets.token_urlsafe(16)
    _tokens[token] = _PendingToken(
        connection=connection_name.lower(),
        sql=src.text.strip(),
        expires_at=time.time() + _TOKEN_TTL,
        source_file=src.source_file,
    )

    badge = {
        "mutation": "DATA MODIFICATION",
        "destructive": "DESTRUCTIVE -- POTENTIAL DATA LOSS",
        "unknown": "UNCLASSIFIED QUERY (treated as mutation)",
    }.get(src.kind, "UNKNOWN")

    script_note = (
        f"**Statements:** {len(src.statements)} (executed in one transaction)\n"
        if len(src.statements) > 1
        else ""
    )
    return f"""**{badge}**

**Connection:** `{connection_name}`
**Query type:** {src.kind.upper()}
{script_note}
{_echo_sql(src.text, src.source_file)}

**Confirmation token:** `{token}`
*(expires in 5 minutes, single-use)*

---
**YOU MUST show the above to the user and ask:**
> "Do you confirm running this {src.kind} query on `{connection_name}`?"

Only call `execute_mutation` after the user explicitly answers **yes**."""


@mcp.tool()
def execute_mutation(
    connection_name: str,
    sql: str = "",
    confirmation_token: str = "",
    sql_file: str = "",
) -> str:
    """Execute a confirmed write or destructive SQL statement or script.

    Pass the same source used in `preview_mutation` — the inline `sql` text or
    the `sql_file` path (re-read and must still match the previewed text).
    All statements run sequentially in ONE transaction; any failure rolls
    back the whole script.
    """
    _purge_tokens()

    if confirmation_token not in _tokens:
        return (
            "Invalid or expired confirmation token.\n"
            "Call `preview_mutation` again and ask the user for confirmation."
        )

    pending = _tokens[confirmation_token]

    if time.time() > pending.expires_at:
        del _tokens[confirmation_token]
        return "Token expired. Call `preview_mutation` again."

    if pending.connection != connection_name.lower():
        return (
            f"Token was issued for connection `{pending.connection}`, "
            f"not `{connection_name}`. Call `preview_mutation` again."
        )

    if sql_file.strip():
        path = os.path.abspath(os.path.expanduser(os.path.expandvars(sql_file)))
        try:
            with open(path, encoding="utf-8") as fh:
                current = fh.read()
        except (OSError, UnicodeDecodeError) as exc:
            return f"Could not read SQL file {path}: {exc}"
        if current.strip() != pending.sql:
            return (
                "SQL file has changed since it was previewed.\n"
                "Call `preview_mutation` again with the file and ask the user "
                "to re-confirm."
            )
    elif sql.strip():
        if pending.sql != sql.strip():
            return (
                "SQL does not match what was previewed.\n"
                "Call `preview_mutation` again with the exact SQL you intend "
                "to run."
            )
    else:
        return _ONE_SOURCE_ERROR

    del _tokens[confirmation_token]

    statements = split_statements(pending.sql)
    engine = _db.engine(connection_name)
    total_affected = 0
    last_rowcount = -1
    failed_at = 0
    try:
        with engine.begin() as conn:
            for index, stmt in enumerate(statements, start=1):
                failed_at = index
                result = conn.execute(text(stmt))
                last_rowcount = result.rowcount
                if result.rowcount > 0:
                    total_affected += result.rowcount
    except Exception as exc:
        detail = redact_exception(exc)
        if failed_at == 0:
            return f"Could not start transaction; nothing was executed.\n\n{detail}"
        return (
            f"Failed at statement {failed_at} of {len(statements)}; "
            f"the whole transaction was rolled back.\n\n{detail}"
        )

    if len(statements) == 1:
        if last_rowcount >= 0:
            return f"Executed successfully. {last_rowcount} row(s) affected."
        return "Executed successfully."
    return (
        f"Executed successfully. {len(statements)} statement(s) run, "
        f"{total_affected} row(s) affected."
    )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def main() -> None:
    mcp.run()


def _notify_update() -> None:
    """Print a non-blocking update notice when a newer release is available."""
    from securedblink.update import check_for_update

    status = check_for_update()
    if status.update_available and status.latest_version:
        log.info(
            f"Update available: {status.installed_version} → {status.latest_version}. "
            "Run `securedblink update` to upgrade."
        )


def cli_main(argv: list[str] | None = None) -> int:
    """Run the vault-management command-line interface.

    Returns the process exit code. With no subcommand, starts the MCP
    server (blocking); the CLI subcommands ``register``,
    ``register-from-path`` and ``list`` manage the credential vault.

    All output goes to **stderr** via structlog; stdout is reserved for
    the MCP stdio protocol.
    """
    import argparse

    from securedblink.update import installed_version

    parser = argparse.ArgumentParser(
        prog="securedblink",
        description="MCP server for multi-database access\n\n"
        f"Version: {installed_version()}",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {installed_version()}",
    )
    subparsers = parser.add_subparsers(dest="command")

    # Register subcommand
    register_parser = subparsers.add_parser(
        "register", help="Register a connection in the vault"
    )
    register_parser.add_argument("--alias", required=True, help="Unique alias name")
    register_parser.add_argument(
        "--jdbc-url", required=True, help="JDBC connection URL"
    )
    register_parser.add_argument(
        "--username", required=False, default=None, help="Database username"
    )
    register_parser.add_argument(
        "--password", required=False, default=None, help="Database password"
    )
    register_parser.add_argument(
        "--driver", required=False, default=None, help="JDBC driver class"
    )
    register_parser.add_argument(
        "--overwrite", action="store_true", help="Replace existing alias"
    )
    register_parser.add_argument(
        "--skip-check",
        action="store_true",
        help="Skip the reachability check (for headless/offline registration)",
    )
    register_parser.add_argument(
        "--force-save",
        action="store_true",
        help="Save the connection even if the reachability check fails",
    )

    # Register from path subcommand
    register_path_parser = subparsers.add_parser(
        "register-from-path", help="Register a connection from a config file"
    )
    register_path_parser.add_argument(
        "--alias", required=True, help="Unique alias name"
    )
    register_path_parser.add_argument(
        "--file-path",
        required=True,
        help="Path to configuration file (.env, .properties, .yml, .yaml)",
    )
    register_path_parser.add_argument(
        "--overwrite", action="store_true", help="Replace existing alias"
    )
    register_path_parser.add_argument(
        "--skip-check",
        action="store_true",
        help="Skip the reachability check (for headless/offline registration)",
    )
    register_path_parser.add_argument(
        "--force-save",
        action="store_true",
        help="Save the connection even if the reachability check fails",
    )

    # List subcommand
    subparsers.add_parser("list", help="List all registered vault aliases")

    # Update subcommand
    update_parser = subparsers.add_parser(
        "update", help="Check for updates and optionally upgrade"
    )
    update_parser.add_argument(
        "--apply",
        action="store_true",
        help="Apply the update with uv after checking",
    )

    args = parser.parse_args(argv)

    if args.command is None:
        # No subcommand: start the server
        main()
        return 0

    # Notify about updates for normal commands (but not for help, version, or update)
    if args.command not in ("update",) and "--help" not in (argv or []):
        _notify_update()

    from securedblink.update import (
        apply_uv_upgrade,
        check_for_update,
        installation_guidance,
    )
    from securedblink.vault.check import verify_and_store_connection
    from securedblink.vault.store import VaultStoreError, get_vault_store

    try:
        if args.command == "register":
            vault = get_vault_store()
            stored, check_result = verify_and_store_connection(
                vault_store=vault,
                alias=args.alias,
                jdbc_url=args.jdbc_url,
                username=args.username,
                password=args.password,
                driver=args.driver,
                source="direct",
                overwrite=args.overwrite,
                skip_check=args.skip_check,
                force_save=args.force_save,
            )

            if stored:
                if check_result is None:
                    log.info(
                        f"Alias {args.alias!r} registered in vault (check skipped)."
                    )
                elif check_result.unverified:
                    log.info(
                        f"Alias {args.alias!r} registered in vault "
                        f"(unverified - check failed but force-save used)."
                    )
                else:
                    log.info(
                        f"Alias {args.alias!r} registered in vault "
                        f"(check passed in {check_result.check_duration:.2f}s)."
                    )
            else:
                log.error(
                    f"Alias {args.alias!r} NOT registered - connection check failed. "
                    f"Use --force-save to save anyway or --skip-check to skip verification."
                )
                return 1

        elif args.command == "register-from-path":
            from securedblink.vault.parsers import parse_config_file
            from securedblink.vault.pathguard import validate_and_get_absolute_path

            absolute_path = validate_and_get_absolute_path(args.file_path)
            config = parse_config_file(absolute_path)

            if not config.is_valid():
                log.error(
                    f"Error: could not extract a valid connection URL "
                    f"from {args.file_path}"
                )
                return 1

            vault = get_vault_store()
            stored, check_result = verify_and_store_connection(
                vault_store=vault,
                alias=args.alias,
                jdbc_url=config.jdbc_url or "",
                username=config.username,
                password=config.password,
                driver=config.driver,
                source="path",
                overwrite=args.overwrite,
                skip_check=args.skip_check,
                force_save=args.force_save,
            )

            if stored:
                if check_result is None:
                    log.info(
                        f"Alias {args.alias!r} registered in vault from {args.file_path} "
                        f"(check skipped)."
                    )
                elif check_result.unverified:
                    log.info(
                        f"Alias {args.alias!r} registered in vault from {args.file_path} "
                        f"(unverified - check failed but force-save used)."
                    )
                else:
                    log.info(
                        f"Alias {args.alias!r} registered in vault from {args.file_path} "
                        f"(check passed in {check_result.check_duration:.2f}s)."
                    )
            else:
                log.error(
                    f"Alias {args.alias!r} NOT registered from {args.file_path} - "
                    f"connection check failed. "
                    f"Use --force-save to save anyway or --skip-check to skip verification."
                )
                return 1
        elif args.command == "list":
            vault = get_vault_store()
            aliases = vault.list_aliases()
            if not aliases:
                log.info("No vault aliases registered.")
            else:
                for a in sorted(aliases):
                    meta = vault.get_metadata(a) or {}
                    log.info(
                        f"- {a} (source: {meta.get('source', 'unknown')}, "
                        f"created: {meta.get('created_at', 'unknown')})"
                    )
    except (VaultStoreError, ValueError, FileNotFoundError) as exc:
        log.error(f"Error: {exc}")
        return 1

    # Handle update command separately
    if args.command == "update":
        status = check_for_update()
        if status.error:
            log.error(f"Update check skipped: {status.error}")
            return 1
        elif status.skipped:
            log.info("Update checks are disabled by SECUREDBLINK_NO_UPDATE_CHECK=1.")
            return 0
        elif not status.update_available:
            log.info(f"securedblink is up to date ({status.installed_version}).")
            return 0
        elif args.apply:
            try:
                result = apply_uv_upgrade()
                message = (
                    result.stdout.strip()
                    or f"Updated securedblink from {status.installed_version} to {status.latest_version}."
                )
                log.info(message)
            except RuntimeError as exc:
                log.error(f"Error: {exc}")
                return 1
        else:
            log.info(
                f"Update available: {status.installed_version} → {status.latest_version}.\n"
                f"Run `securedblink update --apply` to update explicitly.\n"
                f"{installation_guidance()}"
            )
            return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(cli_main())
