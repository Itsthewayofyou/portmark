from __future__ import annotations

import threading
from collections import Counter
from typing import Any


_HISTOGRAM_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)
_REFUSAL_REASONS = frozenset({
    "invalid_request",
    "parse_error",
    "invalid_params",
    "method_not_found",
    "unauthorized",
    "rate_limited",
    "server_busy",
    "security",
    "internal",
    "not_ready",
    # Section 12: a body not received within the deadline (#2); a request refused while draining (#1).
    "request_timeout",
    "shutting_down",
    # EV-013: a save refused because the remote witness could not be reached (HTTP 503).
    "witness_unavailable",
    # Roadmap #14: the host refused a well-formed provider decision after admission (a rejected task, HTTP 200).
    "decision_refused",
})
# Fixed-name runtime gauges (boundary audit). A name outside this set is a programming error, not a
# new unbounded series.
_GAUGES = {
    "audit_witness_active": "1 when the audit floor (rollback detection) is active, else 0 (boundary audit DB-01).",
    "tool_threads_overdue": "Thread-path tool runs past their deadline and still running (boundary audit RC-02).",
    "checkpoint_encryption_active": "1 when stored checkpoints are sealed with the checkpoint keyring, else 0 (EV-006).",
    "remote_witness_active": "1 when every save is witnessed by the remote witness, else 0 (EV-013).",
}


class RuntimeMetrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: Counter[str] = Counter()
        self._refusals: Counter[str] = Counter()
        self._histogram_counts: dict[str, int] = {}
        self._histogram_sums: dict[str, float] = {}
        self._histogram_buckets: dict[str, Counter[float]] = {}
        # Section 12 #4: store capacity gauges from the last capacity report (fixed names only).
        self._store_gauges: dict[str, float] = {}
        self._store_rows: dict[str, int] = {}
        self._gauges: dict[str, float] = {}

    def increment(self, name: str, value: int = 1) -> None:
        if value < 0:
            raise ValueError("metric increments must be non-negative")
        with self._lock:
            self._counters[name] += value

    def increment_refusal(self, reason: str, value: int = 1) -> None:
        if value < 0:
            raise ValueError("metric increments must be non-negative")
        reason_code = reason if reason in _REFUSAL_REASONS else "internal"
        with self._lock:
            self._refusals[reason_code] += value

    def set_store_capacity(self, report: dict[str, Any], now: int) -> None:
        """Record a store capacity report as gauges. Table names come from the store's fixed list."""
        gauges: dict[str, float] = {}
        for key in ("database_bytes", "free_bytes", "time_floor"):
            if report.get(key) is not None:
                gauges[key] = float(report[key])
        oldest = report.get("oldest_pending_migration_at")
        gauges["oldest_pending_migration_age_seconds"] = 0.0 if oldest is None else float(max(0, now - int(oldest)))
        rows = {str(table): int(count) for table, count in (report.get("rows") or {}).items()}
        with self._lock:
            self._store_gauges = gauges
            self._store_rows = rows

    def set_gauge(self, name: str, value: float) -> None:
        if name not in _GAUGES:
            raise ValueError(f"unknown gauge {name!r}")
        with self._lock:
            self._gauges[name] = float(value)

    def note_clock_forward_jump(self, drift_seconds: float) -> None:
        # Section 12 #6: registered on the trusted clock (held weakly); one count per jump.
        self.increment("clock.forward_jumps")

    def observe_duration(self, name: str, seconds: float) -> None:
        if seconds < 0:
            raise ValueError("metric observations must be non-negative")
        with self._lock:
            self._histogram_counts[name] = self._histogram_counts.get(name, 0) + 1
            self._histogram_sums[name] = self._histogram_sums.get(name, 0.0) + seconds
            buckets = self._histogram_buckets.setdefault(name, Counter())
            for bucket in _HISTOGRAM_BUCKETS:
                if seconds <= bucket:
                    buckets[bucket] += 1

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {"counters": dict(sorted(self._counters.items()))}

    def prometheus_text(self) -> str:
        with self._lock:
            counters = dict(sorted(self._counters.items()))
            refusals = dict(sorted(self._refusals.items()))
            histogram_names = sorted(self._histogram_counts)
            histogram_counts = dict(self._histogram_counts)
            histogram_sums = dict(self._histogram_sums)
            histogram_buckets = {name: Counter(buckets) for name, buckets in self._histogram_buckets.items()}
            store_gauges = dict(sorted(self._store_gauges.items()))
            store_rows = dict(sorted(self._store_rows.items()))
            gauges = dict(sorted(self._gauges.items()))

        lines = [
            "# HELP portmark_runtime_counter_total Runtime event counters.",
            "# TYPE portmark_runtime_counter_total counter",
        ]
        for name, value in counters.items():
            lines.append(f'portmark_runtime_counter_total{{name="{_label_value(name)}"}} {value}')

        lines.extend([
            "# HELP portmark_refusals_total Refused requests or runtime actions by bounded reason code.",
            "# TYPE portmark_refusals_total counter",
        ])
        for reason, value in refusals.items():
            lines.append(f'portmark_refusals_total{{reason="{reason}"}} {value}')

        for name in histogram_names:
            metric = _metric_name(name)
            lines.append(f"# HELP {metric} Duration in seconds.")
            lines.append(f"# TYPE {metric} histogram")
            buckets = histogram_buckets.get(name, Counter())
            for bucket in _HISTOGRAM_BUCKETS:
                lines.append(f'{metric}_bucket{{le="{_bucket_label(bucket)}"}} {buckets[bucket]}')
            count = histogram_counts[name]
            lines.append(f'{metric}_bucket{{le="+Inf"}} {count}')
            lines.append(f"{metric}_count {count}")
            lines.append(f"{metric}_sum {_float_value(histogram_sums[name])}")

        if store_rows:
            lines.append("# HELP portmark_store_rows Rows per store table (Section 12 capacity).")
            lines.append("# TYPE portmark_store_rows gauge")
            for table, count in store_rows.items():
                lines.append(f'portmark_store_rows{{table="{_label_value(table)}"}} {count}')
        for name, value in store_gauges.items():
            metric = f"portmark_store_{name}"
            lines.append(f"# HELP {metric} Store capacity gauge (Section 12).")
            lines.append(f"# TYPE {metric} gauge")
            lines.append(f"{metric} {_float_value(value)}")
        for name, value in gauges.items():
            metric = f"portmark_{name}"
            lines.append(f"# HELP {metric} {_GAUGES[name]}")
            lines.append(f"# TYPE {metric} gauge")
            lines.append(f"{metric} {_float_value(value)}")
        return "\n".join(lines) + "\n"


def _metric_name(name: str) -> str:
    allowed = []
    for character in name:
        allowed.append(character if character.isalnum() else "_")
    normalized = "".join(allowed).strip("_")
    if not normalized:
        normalized = "metric"
    if not normalized.startswith("portmark_"):
        normalized = "portmark_" + normalized
    return normalized


def _label_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _bucket_label(value: float) -> str:
    return f"{value:g}"


def _float_value(value: float) -> str:
    return f"{value:.17g}"
