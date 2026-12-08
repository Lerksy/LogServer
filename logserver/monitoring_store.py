from __future__ import annotations

import ipaddress
import json
import sqlite3
import string
from contextlib import closing
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from .models import utc_now
from .notification import format_alert_time, insert_delivery
from .ping import PingResult


DEFAULT_TEMPLATE = "{icon} {name} is {status}\nIP: {address}\nTime: {time}"
TEMPLATE_FIELDS = {"icon", "name", "address", "status", "previous_status", "time", "latency_ms"}
CONFIG_FIELDS = (
    "name", "address", "enabled", "interval_seconds", "timeout_seconds",
    "failure_threshold", "success_threshold", "notify_online", "notify_offline",
    "additional_chat_ids", "template",
)
BOOLEAN_FIELDS = {"enabled", "notify_online", "notify_offline"}


class MonitorValidationError(ValueError):
    pass


def validate_monitor(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise MonitorValidationError("device must be a JSON object")
    values: dict[str, Any] = {}
    name = payload.get("name", "")
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 100:
        raise MonitorValidationError("name must be between 1 and 100 characters")
    values["name"] = name.strip()
    address = payload.get("address", "")
    try:
        if not isinstance(address, str):
            raise ValueError
        ip = ipaddress.ip_address(address.strip())
        if ip.is_multicast or ip.is_unspecified:
            raise ValueError
    except ValueError as exc:
        raise MonitorValidationError("address must be a unicast IPv4 or IPv6 address") from exc
    values["address"] = str(ip)
    for field in BOOLEAN_FIELDS:
        value = payload.get(field, True)
        if not isinstance(value, bool):
            raise MonitorValidationError(f"{field} must be a boolean")
        values[field] = value
    for field, default, minimum, maximum in (
        ("interval_seconds", 30, 5, 86400), ("timeout_seconds", 2, 1, 10),
        ("failure_threshold", 3, 1, 20), ("success_threshold", 2, 1, 20),
    ):
        value = payload.get(field, default)
        if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
            raise MonitorValidationError(f"{field} must be an integer between {minimum} and {maximum}")
        values[field] = value
    if values["timeout_seconds"] > values["interval_seconds"]:
        raise MonitorValidationError("timeout_seconds cannot exceed interval_seconds")
    chat_ids = payload.get("additional_chat_ids", [])
    if not isinstance(chat_ids, list) or len(chat_ids) > 20:
        raise MonitorValidationError("additional_chat_ids must be a list of at most 20 chat IDs")
    if any(not isinstance(chat, str) or not 1 <= len(chat.strip()) <= 255 for chat in chat_ids):
        raise MonitorValidationError("each additional chat ID must be a non-empty string of at most 255 characters")
    values["additional_chat_ids"] = list(dict.fromkeys(chat.strip() for chat in chat_ids))
    template = payload.get("template", DEFAULT_TEMPLATE)
    if not isinstance(template, str) or not template.strip() or len(template) > 2000:
        raise MonitorValidationError("template must be between 1 and 2000 characters")
    try:
        for _, field, spec, conversion in string.Formatter().parse(template):
            if field is not None and (field not in TEMPLATE_FIELDS or spec or conversion):
                raise ValueError(f"unsupported placeholder: {field}")
    except ValueError as exc:
        raise MonitorValidationError(f"invalid template: {exc}") from exc
    longest = {field: "x" * 100 for field in TEMPLATE_FIELDS}
    if len(template.format_map(longest)) > 4096:
        raise MonitorValidationError("template may exceed Telegram's 4096 character limit when rendered")
    values["template"] = template
    return values


class MonitorRepository:
    def __init__(self, path: Path | str):
        self.path = Path(path)

    @staticmethod
    def initialize_schema(connection: sqlite3.Connection) -> None:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS device_monitors (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                address TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                interval_seconds INTEGER NOT NULL DEFAULT 30,
                timeout_seconds INTEGER NOT NULL DEFAULT 2,
                failure_threshold INTEGER NOT NULL DEFAULT 3,
                success_threshold INTEGER NOT NULL DEFAULT 2,
                notify_online INTEGER NOT NULL DEFAULT 1,
                notify_offline INTEGER NOT NULL DEFAULT 1,
                additional_chat_ids TEXT NOT NULL DEFAULT '[]',
                template TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'unknown',
                success_streak INTEGER NOT NULL DEFAULT 0,
                failure_streak INTEGER NOT NULL DEFAULT 0,
                last_checked_at TEXT,
                status_since TEXT,
                latency_ms REAL,
                last_probe_error TEXT,
                last_sent_at TEXT,
                last_error TEXT,
                sent_count INTEGER NOT NULL DEFAULT 0,
                revision INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        columns = {row[1] for row in connection.execute("PRAGMA table_info(alert_delivery_outbox)")}
        if "monitor_id" not in columns:
            connection.execute("ALTER TABLE alert_delivery_outbox ADD COLUMN monitor_id INTEGER")
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_alert_delivery_outbox_monitor ON alert_delivery_outbox(monitor_id)"
        )

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    @staticmethod
    def _device(row: sqlite3.Row) -> dict[str, Any]:
        device = dict(row)
        for field in BOOLEAN_FIELDS:
            device[field] = bool(device[field])
        device["additional_chat_ids"] = json.loads(device["additional_chat_ids"])
        return device

    def list_devices(self) -> list[dict[str, Any]]:
        with closing(self._connect()) as connection:
            return [self._device(row) for row in connection.execute("SELECT * FROM device_monitors ORDER BY id")]

    def get(self, device_id: int) -> dict[str, Any] | None:
        with closing(self._connect()) as connection:
            row = connection.execute("SELECT * FROM device_monitors WHERE id = ?", (device_id,)).fetchone()
        return self._device(row) if row else None

    @staticmethod
    def _params(values: dict[str, Any]) -> list[Any]:
        return [json.dumps(values[field]) if field == "additional_chat_ids" else values[field]
                for field in CONFIG_FIELDS]

    def create(self, values: dict[str, Any]) -> dict[str, Any]:
        now = utc_now()
        with closing(self._connect()) as connection, connection:
            cursor = connection.execute(
                f"INSERT INTO device_monitors ({', '.join(CONFIG_FIELDS)}, created_at, updated_at) "
                f"VALUES ({', '.join('?' for _ in CONFIG_FIELDS)}, ?, ?)",
                (*self._params(values), now, now),
            )
            device_id = int(cursor.lastrowid)
        device = self.get(device_id)
        assert device is not None
        return device

    def update(self, device_id: int, values: dict[str, Any]) -> dict[str, Any] | None:
        with closing(self._connect()) as connection, connection:
            # Reset the baseline when changing the address or pausing/resuming.
            cursor = connection.execute(
                "UPDATE device_monitors SET "
                "status = CASE WHEN address != ? OR enabled != ? THEN 'unknown' ELSE status END, "
                "status_since = CASE WHEN address != ? OR enabled != ? THEN NULL ELSE status_since END, "
                "last_checked_at = CASE WHEN address != ? OR enabled != ? THEN NULL ELSE last_checked_at END, "
                "latency_ms = NULL, last_probe_error = NULL, success_streak = 0, failure_streak = 0, "
                + ", ".join(f"{field} = ?" for field in CONFIG_FIELDS)
                + ", revision = revision + 1, updated_at = ? WHERE id = ?",
                (values["address"], values["enabled"], values["address"], values["enabled"],
                 values["address"], values["enabled"], *self._params(values), utc_now(), device_id),
            )
        return self.get(device_id) if cursor.rowcount else None

    def delete(self, device_id: int) -> bool:
        with closing(self._connect()) as connection, connection:
            # Already queued notifications remain deliverable after removing a target.
            cursor = connection.execute("DELETE FROM device_monitors WHERE id = ?", (device_id,))
        return bool(cursor.rowcount)

    def record_check(
        self, device: dict[str, Any], result: PingResult, timezone: ZoneInfo,
    ) -> tuple[dict[str, Any] | None, tuple[str, ...]]:
        """Commit state and its notification together; ignore stale in-flight probes."""
        now = utc_now()
        destinations: tuple[str, ...] = ()
        transition = None
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute("SELECT * FROM device_monitors WHERE id = ?", (device["id"],)).fetchone()
            if row is None or not row["enabled"] or row["revision"] != device["revision"]:
                return None, ()
            old_status = status = row["status"]
            successes = failures = 0
            if result.reachable is not None:
                successes = row["success_streak"] + 1 if result.reachable else 0
                failures = row["failure_streak"] + 1 if not result.reachable else 0
                if successes >= row["success_threshold"]:
                    status = "online"
                elif failures >= row["failure_threshold"]:
                    status = "offline"
            since = now if status != old_status else row["status_since"]
            connection.execute("""
                UPDATE device_monitors SET status = ?, status_since = ?, success_streak = ?,
                    failure_streak = ?, last_checked_at = ?, latency_ms = ?, last_probe_error = ?
                WHERE id = ?
            """, (status, since, successes, failures, now, result.latency_ms, result.error, row["id"]))
            if status != old_status:
                transition = {"id": row["id"], "name": row["name"], "address": row["address"],
                              "status": status, "previous_status": old_status, "time": now}
            if transition and old_status != "unknown" and row[f"notify_{status}"]:
                settings = connection.execute("SELECT * FROM telegram_settings WHERE id = 1").fetchone()
                destinations = tuple(dict.fromkeys(chat for chat in
                    (settings["chat_id"], *json.loads(row["additional_chat_ids"])) if chat))
                if not destinations:
                    connection.execute("UPDATE device_monitors SET last_error = ? WHERE id = ?",
                                       ("No Telegram chat ID is configured", row["id"]))
                else:
                    context = {**transition, "icon": "🟢" if status == "online" else "🔴",
                               "time": format_alert_time(now, timezone),
                               "latency_ms": f"{result.latency_ms:.2f}" if result.latency_ms is not None else "N/A"}
                    text = row["template"].format_map(context)
                    # rule_id=0 denotes a non-rule delivery; real rule IDs start at 1.
                    insert_delivery(connection, 0, text, "", destinations, monitor_id=row["id"])
        return transition, destinations
