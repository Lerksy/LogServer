"""Shared notification persistence and display formatting for event producers."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from .models import utc_now


MONTH_NAMES = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def insert_delivery(
    connection: sqlite3.Connection,
    rule_id: int,
    text: str,
    parse_mode: str,
    chat_ids: tuple[str, ...],
    *,
    monitor_id: int | None = None,
) -> int:
    """Persist an event's delivery inside the producer's transaction."""
    now = utc_now()
    cursor = connection.execute(
        """
        INSERT INTO alert_delivery_outbox (
            rule_id, text, parse_mode, pending_chat_ids,
            attempts, next_attempt_at, created_at, monitor_id
        ) VALUES (?, ?, ?, ?, 0, ?, ?, ?)
        """,
        (rule_id, text, parse_mode, json.dumps(chat_ids), now, now, monitor_id),
    )
    delivery_id = int(cursor.lastrowid)
    connection.executemany(
        """
        INSERT INTO alert_delivery_recipients (delivery_id, chat_id, attempts, next_attempt_at)
        VALUES (?, ?, 0, ?)
        """,
        ((delivery_id, chat_id, now) for chat_id in chat_ids),
    )
    return delivery_id


def format_alert_time(value: str, target_timezone: ZoneInfo) -> str:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return value
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    parsed = parsed.astimezone(target_timezone)
    return (
        f"{parsed.day:02d} {MONTH_NAMES[parsed.month - 1]} {parsed.year}"
        f" · {parsed.hour:02d}:{parsed.minute:02d}:{parsed.second:02d}"
    )
