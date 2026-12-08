import datetime
import decimal
import json
import re
import uuid
from typing import Any

import psycopg2

from app.config import settings
from app.services.llm_service import generate
from app.services.query_cache_service import query_cache

ALLOWED_SQL_TABLES = frozenset(
    {
        "clusters",
        "nodes",
        "deployments",
        "pods",
        "incidents",
        "alerts",
        "oncall_logs",
    }
)
ALLOWED_SQL_FUNCTIONS = frozenset(
    {
        "avg",
        "coalesce",
        "count",
        "date_part",
        "date_trunc",
        "extract",
        "lower",
        "max",
        "min",
        "round",
        "sum",
        "to_char",
        "upper",
    }
)


def _serialize_value(value: Any) -> Any:
    if isinstance(value, datetime.datetime):
        return value.isoformat()
    if isinstance(value, datetime.date):
        return value.isoformat()
    if isinstance(value, datetime.time):
        return value.isoformat()
    if isinstance(value, datetime.timedelta):
        return str(value)
    if isinstance(value, decimal.Decimal):
        return float(value)
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _serialize_row(row: dict[str, Any]) -> dict[str, Any]:
    """Serialize all values in a row dict for JSON compatibility."""
    return {k: _serialize_value(v) for k, v in row.items()}


def is_select_only(sql: str) -> bool:
    """Return True for one allowlisted, read-only SELECT statement."""
    cleaned = sql.strip()
    if cleaned.endswith(";"):
        cleaned = cleaned[:-1].strip()
    lowered = cleaned.lower()

    if not lowered.startswith("select") or ";" in cleaned:
        return False
    if "--" in cleaned or "/*" in cleaned or "*/" in cleaned:
        return False
    if '"' in cleaned or "`" in cleaned:
        return False

    forbidden = [
        "insert",
        "update",
        "delete",
        "drop",
        "alter",
        "create",
        "truncate",
        "grant",
        "revoke",
        "copy",
        "call",
        "execute",
        "set",
        "vacuum",
        "analyze",
    ]
    for kw in forbidden:
        if re.search(rf"\b{kw}\b", lowered):
            return False

    if re.search(r"\b(?:information_schema|pg_catalog|pg_)\w*\b", lowered):
        return False

    function_calls = set(re.findall(r"\b([a-z_][a-z0-9_]*)\s*\(", lowered))
    if not function_calls.issubset(ALLOWED_SQL_FUNCTIONS):
        return False

    relation_keywords = re.findall(r"\b(?:from|join)\b", lowered)
    matches = list(
        re.finditer(
            r"\b(from|join)\s+(?:public\.)?([a-z_][a-z0-9_]*)\b",
            lowered,
        )
    )
    if len(relation_keywords) != len(matches):
        return False

    for clause in re.findall(
        r"\bfrom\b(.*?)(?=\bwhere\b|\bgroup\b|\border\b|\bhaving\b|"
        r"\blimit\b|\bjoin\b|$)",
        lowered,
        flags=re.DOTALL,
    ):
        if "," in clause:
            return False

    references = {match.group(2).lower() for match in matches}
    return bool(references) and references.issubset(ALLOWED_SQL_TABLES)


class SQLService:
    def __init__(self):
        self._schema_context: str | None = None

    def _build_schema_context(self) -> str:
        if self._schema_context is not None:
            return self._schema_context

        conn = psycopg2.connect(settings.database_url)
        cur = conn.cursor()
        cur.execute(
            """
            SELECT table_name, column_name, data_type
            FROM information_schema.columns
            WHERE table_schema = 'public'
              AND table_name = ANY(%s)
            ORDER BY table_name, ordinal_position;
        """,
            (sorted(ALLOWED_SQL_TABLES),),
        )
        rows = cur.fetchall()
        cur.close()
        conn.close()

        tables: dict[str, list[str]] = {}
        for table, col, dtype in rows:
            tables.setdefault(table, []).append(f"{col} ({dtype})")

        lines = ["Database schema:"]
        for table, cols in tables.items():
            lines.append(f"  {table}: {', '.join(cols)}")

        self._schema_context = "\n".join(lines)
        return self._schema_context

    def generate_sql(self, question: str) -> dict:
        cached = query_cache.get_sql_generation(question)
        if cached is not None:
            if not is_select_only(cached):
                raise ValueError("Cached SQL no longer matches the approved table allowlist")
            return {"sql": cached, "explanation": "Loaded from SQL generation cache."}

        schema = self._build_schema_context()
        system = (
            "You are a SQL expert. Given a database schema and a question, "
            "generate a valid PostgreSQL SELECT query. Return JSON with keys: sql, explanation."
        )
        user = f"{schema}\n\nQuestion: {question}\n\nReturn only the JSON."
        result = generate(
            system, user, model=settings.vanna_model, temperature=settings.vanna_temperature
        )
        text = result["text"]

        text = text.strip()
        if text.startswith("```"):
            text = "\n".join(text.splitlines()[1:-1]).strip()
        data = json.loads(text)
        payload = {
            "sql": data.get("sql", ""),
            "explanation": data.get("explanation", ""),
        }
        if not is_select_only(payload["sql"]):
            raise ValueError("Generated SQL is outside the approved read-only scope")

        query_cache.set_sql_generation(question, payload["sql"])
        return payload

    @property
    def execution_enabled(self) -> bool:
        return bool(settings.sql_database_url.strip())

    def execute_sql(self, sql: str) -> list[dict]:
        if not is_select_only(sql):
            raise ValueError("SQL must be a single SELECT over an approved operational table")
        if not self.execution_enabled:
            raise RuntimeError("SQL execution requires a dedicated read-only database URL")

        cached = query_cache.get_sql_result(sql)
        if cached is not None:
            return cached

        conn = psycopg2.connect(settings.sql_database_url)
        cur = conn.cursor()
        try:
            cur.execute("SET TRANSACTION READ ONLY")
            cur.execute(
                "SET LOCAL statement_timeout = %s",
                (settings.sql_statement_timeout_ms,),
            )
            cur.execute(sql)
            columns = [desc[0] for desc in cur.description] if cur.description else []
            rows = cur.fetchmany(settings.sql_max_rows + 1)
            if len(rows) > settings.sql_max_rows:
                raise ValueError(f"SQL result exceeds {settings.sql_max_rows} rows")
        finally:
            cur.close()
            conn.close()

        result = [_serialize_row(dict(zip(columns, row, strict=True))) for row in rows]
        query_cache.set_sql_result(sql, result)
        return result
