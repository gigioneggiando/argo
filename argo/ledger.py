"""SQLite ledger: per-call cost log + cross-run findings ledger.

Two tables:
  * ``llm_calls``      — every model invocation (prompt hash, model, tokens, cost) for cost
    control on a Max plan and for per-run budget enforcement.
  * ``findings_ledger`` — every surviving finding (program, dedup_key, verdict, date) so we
    can detect cross-program/cross-run resubmission and track hit rate over time.
"""

from __future__ import annotations

import sqlite3
import json
import threading
from datetime import datetime, timezone
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS llm_calls (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    ts             TEXT NOT NULL,
    run_id         TEXT NOT NULL,
    stage          TEXT NOT NULL,
    model          TEXT NOT NULL,
    prompt_sha256  TEXT NOT NULL,
    input_tokens   INTEGER NOT NULL DEFAULT 0,
    output_tokens  INTEGER NOT NULL DEFAULT 0,
    cost_usd       REAL NOT NULL DEFAULT 0.0,
    num_turns      INTEGER NOT NULL DEFAULT 0,
    session_id     TEXT,
    stop_reason    TEXT,
    requested_model TEXT,
    served_model   TEXT,
    served_models  TEXT,
    cost_source    TEXT,
    model_mismatch INTEGER NOT NULL DEFAULT 0,
    effort         TEXT
);
CREATE INDEX IF NOT EXISTS idx_llm_calls_run ON llm_calls(run_id);

CREATE TABLE IF NOT EXISTS findings_ledger (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    ts                 TEXT NOT NULL,
    program_name       TEXT NOT NULL,
    run_id             TEXT NOT NULL,
    dedup_key          TEXT NOT NULL,
    title              TEXT,
    verdict            TEXT,
    validated_severity TEXT,
    triager_accepted   INTEGER,           -- real-world feedback: 1 accepted, 0 rejected, NULL pending
    triager_feedback   TEXT,
    triager_ts         TEXT,
    UNIQUE(program_name, dedup_key, run_id)
);
CREATE INDEX IF NOT EXISTS idx_findings_prog_key ON findings_ledger(program_name, dedup_key);
"""

# Columns added after the original schema shipped — applied to pre-existing DBs at open.
_MIGRATIONS = {
    "findings_ledger": [("triager_accepted", "INTEGER"), ("triager_feedback", "TEXT"),
                        ("triager_ts", "TEXT")],
    # duration_ms: per-call wall-clock latency (see AgentRunner._run_attempt), for the cross-backend
    # efficiency benchmark. failure_kind: the same classification a RunnerError already carries
    # (see runner._classify_failure_text) -- e.g. "moderation_flagged" -- persisted per call so a
    # refusal rate is queryable after the fact, not just visible inside a raised exception's message.
    # label: mirrors the per-run llm_log.jsonl record's own "label" field (a same-session neutral-
    # register retry is logged as f"{label}-neutral-retry") -- needed to PAIR a flagged first attempt
    # with its retry outcome when computing refusal_flag_rate vs refusal_recovery_rate.
    "llm_calls": [("duration_ms", "INTEGER NOT NULL DEFAULT 0"), ("failure_kind", "TEXT"),
                  ("label", "TEXT"), ("requested_model", "TEXT"), ("served_model", "TEXT"),
                  ("served_models", "TEXT"), ("cost_source", "TEXT"),
                  ("model_mismatch", "INTEGER NOT NULL DEFAULT 0"), ("effort", "TEXT"),
                  # metadata_json: the runner's allowlisted, validated LLMResult.metadata (the same
                  # object written to llm_log.jsonl). accounting_id: stable random id of one
                  # invocation's aggregate, unique when present, so a crash-recovery replay of a
                  # journal cannot record the same aggregate twice (exactly-once AGGREGATE, not
                  # exactly-once billing). unknown_reserved_usd: operational reserve kept for
                  # requests whose usage is unknown; counted by the budget gate, never by run_cost.
                  ("metadata_json", "TEXT"), ("accounting_id", "TEXT"),
                  ("unknown_reserved_usd", "REAL NOT NULL DEFAULT 0")],
}

# Created after the columns exist (old DBs gain them in _migrate first). Partial: legacy and
# non-journaled rows carry NULL and are never deduplicated.
_POST_MIGRATION_INDEXES = (
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_llm_calls_accounting ON llm_calls(accounting_id) "
    "WHERE accounting_id IS NOT NULL",
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Ledger:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # check_same_thread=False + a write lock: the runner logs from parallel audit/validate
        # worker threads, all serialized through this single connection.
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        # WAL + a busy timeout: the API opens a second (read) connection for live cost while the
        # run thread writes call costs — WAL lets readers and the writer coexist without locking.
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._lock = threading.Lock()
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._migrate()
            self._conn.commit()

    def _migrate(self) -> None:
        """Add any columns introduced after a DB was first created (SQLite has no
        ADD COLUMN IF NOT EXISTS, so check PRAGMA table_info first)."""
        for table, cols in _MIGRATIONS.items():
            have = {r["name"] for r in self._conn.execute(f"PRAGMA table_info({table})")}
            for name, decl in cols:
                if name not in have:
                    try:
                        self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")
                    except sqlite3.OperationalError as exc:
                        # Two Argo processes opening a fresh shared ledger at the same moment
                        # both see the column missing; the slower ALTER then fails. The column
                        # exists either way, so that race is benign (observed: parallel runs
                        # started in the same second on 2026-11-05).
                        if "duplicate column name" not in str(exc).lower():
                            raise
        for stmt in _POST_MIGRATION_INDEXES:
            self._conn.execute(stmt)

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "Ledger":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ------------------------------------------------------------------ llm calls
    def log_call(
        self,
        *,
        run_id: str,
        stage: str,
        model: str | None,
        prompt_sha256: str,
        input_tokens: int = 0,
        output_tokens: int = 0,
        cost_usd: float = 0.0,
        num_turns: int = 0,
        session_id: str | None = None,
        stop_reason: str | None = None,
        duration_ms: int = 0,
        failure_kind: str | None = None,
        label: str | None = None,
        requested_model: str | None = None,
        served_model: str | None = None,
        served_models: tuple[str, ...] | list[str] = (),
        cost_source: str | None = None,
        model_mismatch: bool = False,
        effort: str | None = None,
        metadata: dict | None = None,
        accounting_id: str | None = None,
        unknown_reserved_usd: float = 0.0,
    ) -> bool:
        """Record one invocation aggregate. Returns False only when a row with the same
        ``accounting_id`` already exists (an idempotent replay); rows without an id always insert.
        ``metadata`` must already be sanitized by the caller (runner.sanitize_metadata)."""
        with self._lock:
            cur = self._conn.execute(
                """INSERT OR IGNORE INTO llm_calls
                   (ts, run_id, stage, model, prompt_sha256, input_tokens, output_tokens,
                    cost_usd, num_turns, session_id, stop_reason, duration_ms, failure_kind, label,
                    requested_model, served_model, served_models, cost_source, model_mismatch, effort,
                    metadata_json, accounting_id, unknown_reserved_usd)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (_now(), run_id, stage, model or "(CLI default)", prompt_sha256,
                 input_tokens, output_tokens,
                 cost_usd, num_turns, session_id, stop_reason, duration_ms, failure_kind, label,
                 requested_model or model, served_model,
                 json.dumps(list(served_models), separators=(",", ":")), cost_source,
                 1 if model_mismatch else 0, effort,
                 json.dumps(metadata, sort_keys=True, separators=(",", ":")) if metadata else None,
                 accounting_id, float(unknown_reserved_usd or 0.0)),
            )
            self._conn.commit()
            return cur.rowcount == 1

    def has_accounting_id(self, accounting_id: str) -> bool:
        with self._lock:
            row = self._conn.execute("SELECT 1 FROM llm_calls WHERE accounting_id = ? LIMIT 1",
                                     (accounting_id,)).fetchone()
        return row is not None

    @staticmethod
    def _run_id_and_children(run_id: str) -> tuple[str, str]:
        """A second-opinion blind pass runs under its own child run_id
        (``f"{run_id}-so{pass_index}"``, see stages/second_opinion.py) so its artifacts land in an
        isolated run_dir -- but it is still spend incurred BY this run, not a separate one, so every
        cost/count query must combine the two rather than silently undercounting whichever passes
        happen to have a different run_id. ``%``/`_` are escaped since they are SQL LIKE wildcards;
        real run_ids (``new_run_id()``: a timestamp + 6 hex chars) never contain either, but nothing
        stops a caller from passing an arbitrary string here."""
        escaped = run_id.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        return run_id, escaped + "-so%"

    def run_cost(self, run_id: str) -> float:
        exact, children_pattern = self._run_id_and_children(run_id)
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(SUM(cost_usd), 0.0) AS c FROM llm_calls "
                "WHERE run_id = ? OR run_id LIKE ? ESCAPE '\\'",
                (exact, children_pattern),
            ).fetchone()
        return float(row["c"])

    def run_budget_spent(self, run_id: str) -> float:
        """What the budget gate charges against a run: known estimated cost PLUS operational
        reserves of requests whose usage is unknown. run_cost() stays the known minimum."""
        exact, children_pattern = self._run_id_and_children(run_id)
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(SUM(cost_usd + unknown_reserved_usd), 0.0) AS c FROM llm_calls "
                "WHERE run_id = ? OR run_id LIKE ? ESCAPE '\\'",
                (exact, children_pattern),
            ).fetchone()
        return float(row["c"])

    def run_call_count(self, run_id: str) -> int:
        exact, children_pattern = self._run_id_and_children(run_id)
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS n FROM llm_calls WHERE run_id = ? OR run_id LIKE ? ESCAPE '\\'",
                (exact, children_pattern),
            ).fetchone()
        return int(row["n"])

    def call_durations(self, run_id: str) -> list[int]:
        """Per-call latency (milliseconds) for a run, for the cross-backend efficiency benchmark."""
        exact, children_pattern = self._run_id_and_children(run_id)
        with self._lock:
            rows = self._conn.execute(
                "SELECT duration_ms FROM llm_calls WHERE run_id = ? OR run_id LIKE ? ESCAPE '\\'",
                (exact, children_pattern),
            ).fetchall()
        return [int(r["duration_ms"]) for r in rows]

    def run_calls(self, run_id: str) -> list[dict]:
        """Every logged call for a run (stage/label/failure_kind/duration_ms/...), for the
        refusal-probe's flag/retry pairing -- unlike the other rollups above this returns rows, not
        an aggregate, since pairing needs per-call label/failure_kind, not a sum."""
        exact, children_pattern = self._run_id_and_children(run_id)
        with self._lock:
            rows = self._conn.execute(
                "SELECT stage, label, failure_kind, duration_ms, cost_usd FROM llm_calls "
                "WHERE run_id = ? OR run_id LIKE ? ESCAPE '\\' ORDER BY id",
                (exact, children_pattern),
            ).fetchall()
        return [dict(r) for r in rows]

    def run_model_mismatches(self, run_id: str) -> list[dict]:
        """Return provenance mismatches without changing the legacy ``run_calls`` shape."""
        exact, children_pattern = self._run_id_and_children(run_id)
        with self._lock:
            rows = self._conn.execute(
                "SELECT stage, requested_model, served_model, model_mismatch, effort "
                "FROM llm_calls WHERE (run_id = ? OR run_id LIKE ? ESCAPE '\\') "
                "AND model_mismatch = 1 ORDER BY id", (exact, children_pattern)).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------- cost analytics
    def totals(self) -> dict:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) n, COALESCE(SUM(cost_usd),0) c, COUNT(DISTINCT run_id) r "
                "FROM llm_calls"
            ).fetchone()
        return {"calls": int(row["n"]), "cost_usd": float(row["c"]), "runs": int(row["r"])}

    def accounting_summary(self, run_id: str | None = None) -> dict:
        where, args = '', ()
        if run_id is not None:
            exact, children = self._run_id_and_children(run_id)
            where, args = " WHERE run_id = ? OR run_id LIKE ? ESCAPE '\\'", (exact, children)
        with self._lock:
            rows = self._conn.execute('SELECT unknown_reserved_usd, metadata_json FROM llm_calls'
                                      + where, args).fetchall()
        incomplete = 0
        for row in rows:
            md = json.loads(row['metadata_json']) if row['metadata_json'] else {}
            incomplete += bool(row['unknown_reserved_usd'] or md.get('usage_complete') is False
                               or md.get('accounting_complete') is False)
        return {'unknown_reserved_usd': sum(row['unknown_reserved_usd'] for row in rows),
                'incomplete_calls': incomplete}

    def cost_by_model(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT model, COUNT(*) calls, COALESCE(SUM(cost_usd),0) cost, "
                "COALESCE(SUM(input_tokens),0) input_tokens, "
                "COALESCE(SUM(output_tokens),0) output_tokens "
                "FROM llm_calls GROUP BY model ORDER BY cost DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def cost_by_stage(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT stage, COUNT(*) calls, COALESCE(SUM(cost_usd),0) cost "
                "FROM llm_calls GROUP BY stage ORDER BY cost DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def recent_run_costs(self, limit: int = 20) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT run_id, COUNT(*) calls, COALESCE(SUM(cost_usd),0) cost, MAX(ts) ts "
                "FROM llm_calls GROUP BY run_id ORDER BY ts DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    # -------------------------------------------------------------- findings ledger
    def record_finding(
        self,
        *,
        program_name: str,
        run_id: str,
        dedup_key: str,
        title: str | None,
        verdict: str | None,
        validated_severity: str | None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT OR IGNORE INTO findings_ledger
                   (ts, program_name, run_id, dedup_key, title, verdict, validated_severity)
                   VALUES (?,?,?,?,?,?,?)""",
                (_now(), program_name, run_id, dedup_key, title, verdict, validated_severity),
            )
            self._conn.commit()

    def prior_sightings(self, program_name: str, dedup_key: str, exclude_run_id: str) -> list[dict]:
        """Earlier ledger entries for the same (program, dedup_key) from other runs —
        used to flag likely resubmissions in the report."""
        with self._lock:
            rows = self._conn.execute(
                """SELECT run_id, verdict, validated_severity, ts FROM findings_ledger
                   WHERE program_name = ? AND dedup_key = ? AND run_id != ?
                   ORDER BY ts""",
                (program_name, dedup_key, exclude_run_id),
            ).fetchall()
        return [dict(r) for r in rows]

    def finding_feedback(self, program_name: str, dedup_key: str, *, run_id: str) -> dict | None:
        """Current-run disposition only; cross-run dedup is not exact claim identity."""
        if not dedup_key:
            return None
        with self._lock:
            row = self._conn.execute(
                """SELECT triager_accepted AS accepted, triager_ts AS ts
                   FROM findings_ledger
                   WHERE program_name = ? AND dedup_key = ? AND run_id = ?
                     AND triager_accepted IS NOT NULL
                   ORDER BY triager_ts DESC, ts DESC LIMIT 1""",
                (program_name, dedup_key, run_id),
            ).fetchone()
        return dict(row) if row is not None else None

    # -------------------------------------------------- triager feedback (A2: accept-rate)
    def record_triager_feedback(self, *, program_name: str, dedup_key: str, accepted: bool,
                                run_id: str | None = None, feedback: str | None = None) -> int:
        """Record a real-world triager outcome (accepted/rejected) for a previously-reported
        finding. The source of truth for this is the **Fleece** registry; Argo only ingests it to
        pair human precision with benchmark recall. Matches on (program, dedup_key), optionally
        scoped to one ``run_id``. Returns the number of ledger rows updated."""
        sql = ("UPDATE findings_ledger SET triager_accepted = ?, triager_feedback = ?, "
               "triager_ts = ? WHERE program_name = ? AND dedup_key = ?")
        args: list = [1 if accepted else 0, feedback, _now(), program_name, dedup_key]
        if run_id is not None:
            sql += " AND run_id = ?"
            args.append(run_id)
        with self._lock:
            cur = self._conn.execute(sql, tuple(args))
            self._conn.commit()
        return cur.rowcount

    def accept_rate(self, program_name: str | None = None) -> dict:
        """Triager accept-rate over recorded findings (the real-world precision proxy). Counts only
        findings that have feedback; ``pending`` are recorded-but-unjudged. Sliced by severity."""
        where, args = "", []
        if program_name:
            where = " WHERE program_name = ?"
            args = [program_name]
        with self._lock:
            rows = self._conn.execute(
                f"SELECT validated_severity AS sev, triager_accepted AS acc, COUNT(*) AS n "
                f"FROM findings_ledger{where} GROUP BY validated_severity, triager_accepted", args
            ).fetchall()
        accepted = rejected = pending = 0
        by_sev: dict[str, list[int]] = {}
        for r in rows:
            sev = r["sev"] or "Unknown"
            slot = by_sev.setdefault(sev, [0, 0, 0])   # [accepted, rejected, pending]
            if r["acc"] == 1:
                accepted += r["n"]
                slot[0] += r["n"]
            elif r["acc"] == 0:
                rejected += r["n"]
                slot[1] += r["n"]
            else:
                pending += r["n"]
                slot[2] += r["n"]
        judged = accepted + rejected
        return {
            "program_name": program_name,
            "accepted": accepted, "rejected": rejected, "pending": pending, "judged": judged,
            "accept_rate": round(accepted / judged, 4) if judged else None,
            "by_severity": {k: {"accepted": v[0], "rejected": v[1], "pending": v[2]}
                            for k, v in sorted(by_sev.items())},
        }
