from __future__ import annotations

import html
import json
import queue
import re
import sqlite3
import string
import threading
import time
import urllib.error
import urllib.request
from contextlib import closing
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .database import LogDatabase
from .ipintel import IPEnricher, IPInfo, IP_PROVIDERS, IP_TEMPLATE_FIELDS, TWOIP_LANGUAGES
from .message_template import (
    ConditionalTemplateError,
    compile_conditional_template,
    strip_conditional_directives,
)
from .models import LogRecord, utc_now
from .notification import format_alert_time as _format_alert_time, insert_delivery
from .search import SearchSyntaxError, compile_search


BUILTIN_TEMPLATE_FIELDS = {
    "id", "time", "received_at", "event_at", "source", "facility", "severity",
    "topics", "message", "raw", "transport", "count",
}
PARSE_MODES = {"", "HTML", "MarkdownV2"}
REGEX_TARGETS = {"message", "raw"}
COUNTRY_FILTER_MODES = {"include", "exclude"}
BATCH_BODY_MARKER = "[[body]]"
BATCH_BODY_END_MARKER = "[[/body]]"
BATCH_COUNT_TOKEN = "\ue000LOGSERVER_BATCH_COUNT\ue001"
DELIVERY_RETRY_DELAYS = (5, 15, 60, 300, 900, 3600, 21_600, 86_400)


class AlertValidationError(ValueError):
    pass


class TelegramError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class TelegramSettings:
    bot_token: str
    chat_id: str
    updated_at: str

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "bot_token_configured": bool(self.bot_token),
            "chat_id": self.chat_id,
            "updated_at": self.updated_at or None,
        }


@dataclass(frozen=True, slots=True)
class IPServiceSettings:
    twoip_token: str
    updated_at: str

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "twoip_token_configured": bool(self.twoip_token),
            "updated_at": self.updated_at or None,
        }


@dataclass(frozen=True, slots=True)
class AlertRule:
    id: int
    name: str
    enabled: bool
    query: str
    regex: str
    regex_target: str
    ip_lookup_field: str
    ip_provider: str
    ip_locale: str
    country_filter: str
    country_filter_mode: str
    additional_chat_ids: tuple[str, ...]
    template: str
    parse_mode: str
    cooldown_seconds: int
    batch_window_seconds: int
    created_at: str
    updated_at: str
    last_sent_at: str | None = None
    last_error: str | None = None
    sent_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class AlertDeliveryRecipient:
    recipient_id: int
    delivery_id: int
    rule_id: int
    text: str
    parse_mode: str
    chat_id: str
    attempts: int
    next_attempt_at: str
    created_at: str
    last_error: str | None = None
    monitor_id: int | None = None


class AlertRepository:
    def __init__(self, database_path: Path | str):
        self.path = Path(database_path)

    def get_telegram_settings(self) -> TelegramSettings:
        with closing(self._connect()) as connection:
            row = connection.execute("SELECT * FROM telegram_settings WHERE id = 1").fetchone()
        assert row is not None
        return TelegramSettings(row["bot_token"], row["chat_id"], row["updated_at"])

    def update_telegram_settings(
        self,
        *,
        chat_id: str,
        bot_token: str | None = None,
        clear_token: bool = False,
    ) -> TelegramSettings:
        now = utc_now()
        with closing(self._connect()) as connection, connection:
            if clear_token:
                connection.execute(
                    "UPDATE telegram_settings SET bot_token = '', chat_id = ?, updated_at = ? WHERE id = 1",
                    (chat_id, now),
                )
            elif bot_token:
                connection.execute(
                    "UPDATE telegram_settings SET bot_token = ?, chat_id = ?, updated_at = ? WHERE id = 1",
                    (bot_token, chat_id, now),
                )
            else:
                connection.execute(
                    "UPDATE telegram_settings SET chat_id = ?, updated_at = ? WHERE id = 1",
                    (chat_id, now),
                )
        return self.get_telegram_settings()

    def get_ip_service_settings(self) -> IPServiceSettings:
        with closing(self._connect()) as connection:
            row = connection.execute("SELECT * FROM ip_service_settings WHERE id = 1").fetchone()
        assert row is not None
        return IPServiceSettings(row["twoip_token"], row["updated_at"])

    def update_ip_service_settings(
        self,
        *,
        twoip_token: str | None = None,
        clear_twoip_token: bool = False,
    ) -> IPServiceSettings:
        now = utc_now()
        with closing(self._connect()) as connection, connection:
            changed = False
            if clear_twoip_token:
                connection.execute(
                    "UPDATE ip_service_settings SET twoip_token = '', updated_at = ? WHERE id = 1",
                    (now,),
                )
                changed = True
            elif twoip_token:
                connection.execute(
                    "UPDATE ip_service_settings SET twoip_token = ?, updated_at = ? WHERE id = 1",
                    (twoip_token, now),
                )
                changed = True
            if changed:
                connection.execute("DELETE FROM ip_intel_cache WHERE provider LIKE '2ip%'")
        return self.get_ip_service_settings()

    def list_rules(self, *, enabled_only: bool = False) -> list[AlertRule]:
        sql = "SELECT * FROM alert_rules"
        if enabled_only:
            sql += " WHERE enabled = 1"
        sql += " ORDER BY id"
        with closing(self._connect()) as connection:
            rows = connection.execute(sql).fetchall()
        return [self._rule(row) for row in rows]

    def get_rule(self, rule_id: int) -> AlertRule | None:
        with closing(self._connect()) as connection:
            row = connection.execute("SELECT * FROM alert_rules WHERE id = ?", (rule_id,)).fetchone()
        return self._rule(row) if row else None

    def create_rule(self, values: dict[str, Any]) -> AlertRule:
        now = utc_now()
        with closing(self._connect()) as connection, connection:
            cursor = connection.execute(
                """
                INSERT INTO alert_rules (
                    name, enabled, query, regex, regex_target, ip_lookup_field,
                    ip_provider, ip_locale, country_filter, country_filter_mode,
                    additional_chat_ids, template,
                    parse_mode, cooldown_seconds, batch_window_seconds, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    values["name"], int(values["enabled"]), values["query"], values["regex"],
                    values["regex_target"], values["ip_lookup_field"], values["ip_provider"],
                    values["ip_locale"], values["country_filter"],
                    values["country_filter_mode"], json.dumps(values["additional_chat_ids"]),
                    values["template"], values["parse_mode"],
                    values["cooldown_seconds"], values["batch_window_seconds"], now, now,
                ),
            )
            rule_id = int(cursor.lastrowid)
        rule = self.get_rule(rule_id)
        assert rule is not None
        return rule

    def update_rule(self, rule_id: int, values: dict[str, Any]) -> AlertRule | None:
        with closing(self._connect()) as connection, connection:
            cursor = connection.execute(
                """
                UPDATE alert_rules SET
                    name = ?, enabled = ?, query = ?, regex = ?, regex_target = ?,
                    ip_lookup_field = ?, ip_provider = ?, ip_locale = ?,
                    country_filter = ?, country_filter_mode = ?,
                    additional_chat_ids = ?, template = ?, parse_mode = ?, cooldown_seconds = ?,
                    batch_window_seconds = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    values["name"], int(values["enabled"]), values["query"], values["regex"],
                    values["regex_target"], values["ip_lookup_field"], values["ip_provider"],
                    values["ip_locale"], values["country_filter"],
                    values["country_filter_mode"], json.dumps(values["additional_chat_ids"]),
                    values["template"], values["parse_mode"],
                    values["cooldown_seconds"], values["batch_window_seconds"], utc_now(), rule_id,
                ),
            )
        return self.get_rule(rule_id) if cursor.rowcount else None

    def delete_rule(self, rule_id: int) -> bool:
        with closing(self._connect()) as connection, connection:
            connection.execute(
                """
                DELETE FROM alert_delivery_recipients
                WHERE delivery_id IN (
                    SELECT id FROM alert_delivery_outbox WHERE rule_id = ?
                )
                """,
                (rule_id,),
            )
            connection.execute("DELETE FROM alert_delivery_outbox WHERE rule_id = ?", (rule_id,))
            cursor = connection.execute("DELETE FROM alert_rules WHERE id = ?", (rule_id,))
        return bool(cursor.rowcount)

    def create_delivery(
        self,
        rule_id: int,
        text: str,
        parse_mode: str,
        chat_ids: tuple[str, ...],
    ) -> int:
        with closing(self._connect()) as connection, connection:
            return insert_delivery(connection, rule_id, text, parse_mode, chat_ids)

    def list_delivery_queue_heads(self) -> list[AlertDeliveryRecipient]:
        with closing(self._connect()) as connection:
            rows = connection.execute(
                """
                SELECT
                    recipient.id AS recipient_id,
                    recipient.delivery_id,
                    delivery.rule_id,
                    delivery.monitor_id,
                    delivery.text,
                    delivery.parse_mode,
                    recipient.chat_id,
                    recipient.attempts,
                    recipient.next_attempt_at,
                    delivery.created_at,
                    recipient.last_error
                FROM alert_delivery_recipients AS recipient
                JOIN alert_delivery_outbox AS delivery
                  ON delivery.id = recipient.delivery_id
                WHERE NOT EXISTS (
                    SELECT 1
                    FROM alert_delivery_recipients AS earlier
                    WHERE earlier.chat_id = recipient.chat_id
                      AND earlier.delivery_id < recipient.delivery_id
                )
                ORDER BY recipient.delivery_id, recipient.id
                """,
            ).fetchall()
        return [self._delivery_recipient(row) for row in rows]

    def reschedule_recipient(
        self,
        recipient_id: int,
        delivery_id: int,
        rule_id: int,
        attempts: int,
        next_attempt_at: str,
        error: str,
    ) -> None:
        error = error[:1000]
        with closing(self._connect()) as connection, connection:
            connection.execute(
                """
                UPDATE alert_delivery_recipients
                SET attempts = ?, next_attempt_at = ?, last_error = ?
                WHERE id = ?
                """,
                (attempts, next_attempt_at, error, recipient_id),
            )
            self._sync_delivery(connection, delivery_id, rule_id)

    def complete_recipient(self, recipient_id: int, delivery_id: int, rule_id: int) -> None:
        with closing(self._connect()) as connection, connection:
            connection.execute(
                "DELETE FROM alert_delivery_recipients WHERE id = ?",
                (recipient_id,),
            )
            self._sync_delivery(connection, delivery_id, rule_id)

    @staticmethod
    def _sync_delivery(
        connection: sqlite3.Connection,
        delivery_id: int,
        rule_id: int,
    ) -> None:
        parent = connection.execute(
            "SELECT last_error, monitor_id FROM alert_delivery_outbox WHERE id = ?",
            (delivery_id,),
        ).fetchone()
        if parent is None:
            return
        recipients = connection.execute(
            """
            SELECT chat_id, attempts, next_attempt_at, last_error
            FROM alert_delivery_recipients
            WHERE delivery_id = ?
            ORDER BY id
            """,
            (delivery_id,),
        ).fetchall()
        if recipients:
            errors: list[str] = []
            for recipient in recipients:
                if recipient["last_error"] and recipient["last_error"] not in errors:
                    errors.append(recipient["last_error"])
            error = "; ".join(errors)[:1000] or None
            connection.execute(
                """
                UPDATE alert_delivery_outbox
                SET pending_chat_ids = ?, attempts = ?, next_attempt_at = ?, last_error = ?
                WHERE id = ?
                """,
                (
                    json.dumps([recipient["chat_id"] for recipient in recipients]),
                    max(recipient["attempts"] for recipient in recipients),
                    min(recipient["next_attempt_at"] for recipient in recipients),
                    error,
                    delivery_id,
                ),
            )
            pending_error = connection.execute(
                """
                SELECT last_error FROM alert_delivery_outbox
                WHERE rule_id = ? AND last_error IS NOT NULL
                ORDER BY id LIMIT 1
                """,
                (rule_id,),
            ).fetchone()
            connection.execute(
                "UPDATE alert_rules SET last_error = ? WHERE id = ?",
                (pending_error["last_error"] if pending_error else None, rule_id),
            )
            if parent["monitor_id"] is not None:
                connection.execute(
                    "UPDATE device_monitors SET last_error = ? WHERE id = ?",
                    (error, parent["monitor_id"]),
                )
            return

        connection.execute("DELETE FROM alert_delivery_outbox WHERE id = ?", (delivery_id,))
        pending = connection.execute(
            """
            SELECT last_error FROM alert_delivery_outbox
            WHERE rule_id = ? AND last_error IS NOT NULL
            ORDER BY id LIMIT 1
            """,
            (rule_id,),
        ).fetchone()
        connection.execute(
            """
            UPDATE alert_rules
            SET last_sent_at = ?, last_error = ?, sent_count = sent_count + 1
            WHERE id = ?
            """,
            (utc_now(), pending["last_error"] if pending else None, rule_id),
        )
        if parent["monitor_id"] is not None:
            monitor_error = connection.execute(
                "SELECT last_error FROM alert_delivery_outbox "
                "WHERE monitor_id = ? AND last_error IS NOT NULL ORDER BY id LIMIT 1",
                (parent["monitor_id"],),
            ).fetchone()
            connection.execute(
                "UPDATE device_monitors SET last_sent_at = ?, last_error = ?, "
                "sent_count = sent_count + 1 WHERE id = ?",
                (utc_now(), monitor_error["last_error"] if monitor_error else None, parent["monitor_id"]),
            )

    def pending_delivery_count(self, rule_id: int | None = None) -> int:
        sql = "SELECT COUNT(*) FROM alert_delivery_outbox"
        params: tuple[int, ...] = ()
        if rule_id is not None:
            sql += " WHERE rule_id = ?"
            params = (rule_id,)
        with closing(self._connect()) as connection:
            row = connection.execute(sql, params).fetchone()
        assert row is not None
        return int(row[0])

    def record_error(self, rule_id: int, error: str) -> None:
        with closing(self._connect()) as connection, connection:
            connection.execute(
                "UPDATE alert_rules SET last_error = ? WHERE id = ?",
                (error[:1000], rule_id),
            )

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    @staticmethod
    def _rule(row: sqlite3.Row) -> AlertRule:
        return AlertRule(
            id=row["id"], name=row["name"], enabled=bool(row["enabled"]), query=row["query"],
            regex=row["regex"], regex_target=row["regex_target"], ip_lookup_field=row["ip_lookup_field"],
            ip_provider=row["ip_provider"], ip_locale=row["ip_locale"],
            country_filter=row["country_filter"], country_filter_mode=row["country_filter_mode"],
            additional_chat_ids=tuple(json.loads(row["additional_chat_ids"])),
            template=row["template"],
            parse_mode=row["parse_mode"], cooldown_seconds=row["cooldown_seconds"],
            batch_window_seconds=row["batch_window_seconds"],
            created_at=row["created_at"], updated_at=row["updated_at"],
            last_sent_at=row["last_sent_at"], last_error=row["last_error"], sent_count=row["sent_count"],
        )

    @staticmethod
    def _delivery_recipient(row: sqlite3.Row) -> AlertDeliveryRecipient:
        return AlertDeliveryRecipient(
            recipient_id=row["recipient_id"],
            delivery_id=row["delivery_id"],
            rule_id=row["rule_id"],
            text=row["text"],
            parse_mode=row["parse_mode"],
            chat_id=row["chat_id"],
            attempts=row["attempts"],
            next_attempt_at=row["next_attempt_at"],
            created_at=row["created_at"],
            last_error=row["last_error"],
            monitor_id=row["monitor_id"],
        )


def validate_telegram_settings(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise AlertValidationError("settings must be a JSON object")
    chat_id = payload.get("chat_id", "")
    token = payload.get("bot_token")
    clear_token = payload.get("clear_token", False)
    if not isinstance(chat_id, str) or len(chat_id.strip()) > 255:
        raise AlertValidationError("chat_id must be a string of at most 255 characters")
    if token is not None and (not isinstance(token, str) or len(token.strip()) > 255):
        raise AlertValidationError("bot_token must be a string of at most 255 characters")
    if not isinstance(clear_token, bool):
        raise AlertValidationError("clear_token must be a boolean")
    return {"chat_id": chat_id.strip(), "bot_token": token.strip() if token else None, "clear_token": clear_token}


def validate_ip_service_settings(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise AlertValidationError("settings must be a JSON object")
    token = payload.get("twoip_token")
    clear_token = payload.get("clear_twoip_token", False)
    if token is not None and (not isinstance(token, str) or len(token.strip()) > 500):
        raise AlertValidationError("twoip_token must be a string of at most 500 characters")
    if not isinstance(clear_token, bool):
        raise AlertValidationError("clear_twoip_token must be a boolean")
    return {
        "twoip_token": token.strip() if token else None,
        "clear_twoip_token": clear_token,
    }


def validate_rule(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise AlertValidationError("rule must be a JSON object")
    name = payload.get("name", "")
    query = payload.get("query", "")
    pattern = payload.get("regex", "")
    target = payload.get("regex_target", "message")
    ip_lookup_field = payload.get("ip_lookup_field", "")
    ip_provider = payload.get("ip_provider", "ipapi")
    ip_locale = payload.get("ip_locale", "en")
    country_filter = payload.get("country_filter", "")
    country_filter_mode = payload.get("country_filter_mode", "include")
    additional_chat_ids = payload.get("additional_chat_ids", [])
    template = payload.get("template", "")
    parse_mode = payload.get("parse_mode", "")
    enabled = payload.get("enabled", True)
    cooldown = payload.get("cooldown_seconds", 0)
    batch_window = payload.get("batch_window_seconds", 2)

    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 100:
        raise AlertValidationError("name must be between 1 and 100 characters")
    if not isinstance(query, str) or len(query) > 2000:
        raise AlertValidationError("query must be a string of at most 2000 characters")
    try:
        compile_search(query)
    except SearchSyntaxError as exc:
        raise AlertValidationError(f"invalid query: {exc}") from exc
    if not isinstance(pattern, str) or len(pattern) > 4000:
        raise AlertValidationError("regex must be a string of at most 4000 characters")
    try:
        compiled = re.compile(pattern) if pattern else None
    except re.error as exc:
        raise AlertValidationError(f"invalid regex: {exc}") from exc
    if not isinstance(target, str) or target not in REGEX_TARGETS:
        raise AlertValidationError("regex_target must be 'message' or 'raw'")
    if not isinstance(ip_lookup_field, str) or len(ip_lookup_field.strip()) > 64:
        raise AlertValidationError("ip_lookup_field must be a string of at most 64 characters")
    ip_lookup_field = ip_lookup_field.strip()
    if ip_lookup_field:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", ip_lookup_field):
            raise AlertValidationError("ip_lookup_field must be a safe named regex capture")
        if compiled is None or ip_lookup_field not in compiled.groupindex:
            raise AlertValidationError(
                "ip_lookup_field must name a capture from the rule's regular expression"
            )
    if not isinstance(ip_provider, str) or ip_provider not in IP_PROVIDERS:
        raise AlertValidationError("ip_provider must be 'ipapi' or '2ip'")
    if not isinstance(ip_locale, str) or ip_locale not in TWOIP_LANGUAGES:
        raise AlertValidationError("ip_locale must be 'en', 'ua', 'de', or 'ru'")
    if not isinstance(country_filter, str) or len(country_filter.strip()) > 500:
        raise AlertValidationError("country_filter must be a string of at most 500 characters")
    country_filter = country_filter.strip()
    if not isinstance(country_filter_mode, str) or country_filter_mode not in COUNTRY_FILTER_MODES:
        raise AlertValidationError("country_filter_mode must be 'include' or 'exclude'")
    if country_filter and not ip_lookup_field:
        raise AlertValidationError("country_filter requires IP enrichment")
    if country_filter:
        try:
            re.compile(country_filter, re.IGNORECASE)
        except re.error as exc:
            raise AlertValidationError(f"invalid country filter regex: {exc}") from exc
    if not isinstance(additional_chat_ids, list) or len(additional_chat_ids) > 20:
        raise AlertValidationError("additional_chat_ids must be a list of at most 20 chat IDs")
    normalized_chat_ids: list[str] = []
    for chat_id in additional_chat_ids:
        if not isinstance(chat_id, str) or not chat_id.strip() or len(chat_id.strip()) > 255:
            raise AlertValidationError(
                "each additional chat ID must be a non-empty string of at most 255 characters"
            )
        chat_id = chat_id.strip()
        if chat_id not in normalized_chat_ids:
            normalized_chat_ids.append(chat_id)
    if not isinstance(template, str) or not template.strip() or len(template) > 4096:
        raise AlertValidationError("template must be between 1 and 4096 characters")
    if not isinstance(parse_mode, str) or parse_mode not in PARSE_MODES:
        raise AlertValidationError("parse_mode must be empty, HTML, or MarkdownV2")
    if not isinstance(enabled, bool):
        raise AlertValidationError("enabled must be a boolean")
    if isinstance(cooldown, bool) or not isinstance(cooldown, int) or cooldown < 0 or cooldown > 86400:
        raise AlertValidationError("cooldown_seconds must be an integer between 0 and 86400")
    if (
        isinstance(batch_window, bool)
        or not isinstance(batch_window, int)
        or batch_window < 0
        or batch_window > 60
    ):
        raise AlertValidationError("batch_window_seconds must be an integer between 0 and 60")
    _validate_template(template, compiled, bool(ip_lookup_field))
    return {
        "name": name.strip(), "enabled": enabled, "query": query.strip(), "regex": pattern,
        "regex_target": target, "ip_lookup_field": ip_lookup_field,
        "ip_provider": ip_provider, "ip_locale": ip_locale,
        "country_filter": country_filter, "country_filter_mode": country_filter_mode,
        "additional_chat_ids": normalized_chat_ids,
        "template": template, "parse_mode": parse_mode,
        "cooldown_seconds": cooldown, "batch_window_seconds": batch_window,
    }


def _validate_template(
    template: str,
    pattern: re.Pattern[str] | None,
    ip_lookup_enabled: bool = False,
) -> None:
    marker_count = template.count(BATCH_BODY_MARKER)
    end_marker_count = template.count(BATCH_BODY_END_MARKER)
    if marker_count > 1:
        raise AlertValidationError(f"template may contain {BATCH_BODY_MARKER} only once")
    if end_marker_count > 1:
        raise AlertValidationError(f"template may contain {BATCH_BODY_END_MARKER} only once")
    if end_marker_count and not marker_count:
        raise AlertValidationError(f"{BATCH_BODY_END_MARKER} requires {BATCH_BODY_MARKER}")
    if marker_count and end_marker_count and template.index(BATCH_BODY_END_MARKER) < template.index(BATCH_BODY_MARKER):
        raise AlertValidationError(f"{BATCH_BODY_END_MARKER} must come after {BATCH_BODY_MARKER}")
    if marker_count:
        header, remainder = template.split(BATCH_BODY_MARKER, 1)
        body = remainder.split(BATCH_BODY_END_MARKER, 1)[0]
        if not header.strip() or not body.strip():
            raise AlertValidationError(
                f"template must have a non-empty header and body around {BATCH_BODY_MARKER}"
            )
    allowed = set(BUILTIN_TEMPLATE_FIELDS)
    if ip_lookup_enabled:
        allowed.update(IP_TEMPLATE_FIELDS)
    if pattern:
        allowed.update(pattern.groupindex)
        allowed.update(f"group{index}" for index in range(1, pattern.groups + 1))
    sections = [template]
    if marker_count:
        header, remainder = template.split(BATCH_BODY_MARKER, 1)
        if end_marker_count:
            body, footer = remainder.split(BATCH_BODY_END_MARKER, 1)
            sections = [header, body, footer]
        else:
            sections = [header, remainder]
    try:
        for section in sections:
            conditional = compile_conditional_template(section)
            for field in conditional.fields:
                if field == "count":
                    raise AlertValidationError("{count} cannot be used as a conditional field")
                if field not in allowed:
                    raise AlertValidationError(f"unknown conditional field '{field}'")
    except ConditionalTemplateError as exc:
        raise AlertValidationError(f"invalid template conditional: {exc}") from exc
    try:
        parts = string.Formatter().parse(strip_conditional_directives(template))
        for _literal, field, format_spec, conversion in parts:
            if field is None:
                continue
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", field) or field not in allowed:
                raise AlertValidationError(f"unknown or unsafe template field '{{{field}}}'")
            if format_spec or conversion:
                raise AlertValidationError("template conversions and format specifications are not supported")
    except ValueError as exc:
        raise AlertValidationError(f"invalid template: {exc}") from exc


class TelegramClient:
    def send(self, settings: TelegramSettings, text: str, parse_mode: str = "") -> None:
        if not settings.bot_token or not settings.chat_id:
            raise TelegramError("Telegram bot token and chat ID are not configured")
        payload: dict[str, Any] = {
            "chat_id": settings.chat_id,
            "text": text[:4096],
            "link_preview_options": {"is_disabled": True},
        }
        if parse_mode:
            payload["parse_mode"] = parse_mode
        request = urllib.request.Request(
            f"https://api.telegram.org/bot{settings.bot_token}/sendMessage",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json", "User-Agent": "MikroTik-LogServer/0.1"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                result = json.load(response)
        except urllib.error.HTTPError as exc:
            try:
                detail = json.loads(exc.read()).get("description", str(exc))
            except (json.JSONDecodeError, AttributeError):
                detail = str(exc)
            raise TelegramError(f"Telegram API error: {detail}") from exc
        except (OSError, TimeoutError) as exc:
            raise TelegramError(f"Could not reach Telegram: {exc}") from exc
        if not result.get("ok"):
            raise TelegramError(f"Telegram API error: {result.get('description', 'unknown error')}")


@dataclass(slots=True)
class _PendingBatch:
    rule: AlertRule
    header: str
    bodies: list[str]
    footer: str
    separator: str
    deadline: float

    def text(self, extra_body: str | None = None) -> str:
        bodies = self.bodies if extra_body is None else [*self.bodies, extra_body]
        body = self.separator.join(bodies)
        text = "\n".join(part for part in (self.header, body, self.footer) if part)
        return text.replace(BATCH_COUNT_TOKEN, str(len(bodies)))


@dataclass(frozen=True, slots=True)
class _RenderedAlert:
    header: str
    body: str
    footer: str
    separator: str

    def text(self) -> str:
        text = "\n".join(part for part in (self.header, self.body, self.footer) if part)
        return text.replace(BATCH_COUNT_TOKEN, "1")


@dataclass(frozen=True, slots=True)
class _DeliveryWake:
    chat_ids: tuple[str, ...]


class AlertDispatcher:
    def __init__(
        self,
        database: LogDatabase,
        repository: AlertRepository,
        sender: Callable[[TelegramSettings, str, str], None] | None = None,
        enricher: Callable[[str, str, str], IPInfo] | None = None,
        retry_delays: tuple[float, ...] = DELIVERY_RETRY_DELAYS,
        timezone_name: str = "UTC",
    ):
        self.database = database
        self.repository = repository
        client = TelegramClient()
        self.sender = sender or client.send
        self.enricher = enricher or IPEnricher(
            repository.path,
            twoip_token_getter=lambda: repository.get_ip_service_settings().twoip_token,
        ).lookup
        self._queue: queue.Queue[LogRecord | _DeliveryWake | None] = queue.Queue(maxsize=2000)
        self._thread: threading.Thread | None = None
        self._pending: dict[int, _PendingBatch] = {}
        self._retry_delays = retry_delays
        if not retry_delays or any(delay < 0 for delay in retry_delays):
            raise ValueError("retry_delays must contain at least one non-negative delay")
        try:
            self._timezone = ZoneInfo(timezone_name)
        except ZoneInfoNotFoundError as exc:
            raise ValueError(f"Unknown LOGSERVER_TIMEZONE: {timezone_name}") from exc

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._run, name="telegram-alerts", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._thread is None:
            return
        try:
            self._queue.put(None, timeout=1)
        except queue.Full:
            print("Telegram alert queue did not drain during shutdown")
        self._thread.join(timeout=3)
        self._thread = None

    def enqueue(self, record: LogRecord) -> None:
        try:
            self._queue.put_nowait(record)
        except queue.Full:
            print("Telegram alert queue is full; dropping alert evaluation")

    def send_test(self) -> None:
        self.sender(self.repository.get_telegram_settings(), "✅ LogServer Telegram test", "")

    def wake_deliveries(self, chat_ids: tuple[str, ...]) -> None:
        """Wake the sole delivery worker after another producer queues a message."""
        try:
            self._queue.put_nowait(_DeliveryWake(chat_ids))
        except queue.Full:
            pass  # The persisted message is still picked up by normal retry polling.

    def process(self, record: LogRecord) -> None:
        active_rules = {rule.id: rule for rule in self.repository.list_rules(enabled_only=True)}
        for rule_id in tuple(self._pending):
            if rule_id not in active_rules:
                self._flush(rule_id)
        for rule in active_rules.values():
            try:
                if self._cooling_down(rule) or not self.database.matches(record.id, rule.query):
                    self._flush(rule.id)
                    continue
                context = self._context(record, rule)
                if context is None:
                    self._flush(rule.id)
                    continue
                if rule.ip_lookup_field:
                    ip_value = str(context.get(rule.ip_lookup_field, ""))
                    context.update(self.enricher(ip_value, rule.ip_provider, rule.ip_locale).to_context())
                if not self._country_allowed(rule, context):
                    continue
                rendered_context = {
                    key: _escape_template_value(str(value), rule.parse_mode) for key, value in context.items()
                }
                rendered_context["count"] = BATCH_COUNT_TOKEN
                rendered = self._render(rule.template, context, rendered_context)
                self._append(rule, rendered)
            except Exception as exc:
                self.repository.record_error(rule.id, str(exc))

    def _run(self) -> None:
        self._retry_due()
        while True:
            try:
                record = self._queue.get(timeout=0.25)
            except queue.Empty:
                self._flush_due()
                self._retry_due()
                continue
            if record is None:
                self.flush_all()
                return
            if isinstance(record, _DeliveryWake):
                self._drain_outbox(force_chat_ids=record.chat_ids)
                continue
            self.process(record)
            self._flush_due()
            self._retry_due()

    def flush_all(self) -> None:
        for rule_id in tuple(self._pending):
            self._flush(rule_id)

    def _append(self, rule: AlertRule, rendered: _RenderedAlert) -> None:
        if rule.batch_window_seconds == 0:
            self._send(rule, rendered.text())
            return
        batch = self._pending.get(rule.id)
        if batch and batch.rule.updated_at != rule.updated_at:
            self._flush(rule.id)
            batch = None
        if batch and len(batch.text(rendered.body)) > 4096:
            self._flush(rule.id)
            batch = None
        if batch is None:
            batch = _PendingBatch(
                rule,
                rendered.header,
                [],
                rendered.footer,
                rendered.separator,
                time.monotonic() + rule.batch_window_seconds,
            )
            self._pending[rule.id] = batch
        batch.bodies.append(rendered.body)
        batch.deadline = time.monotonic() + rule.batch_window_seconds

    def _flush_due(self) -> None:
        now = time.monotonic()
        for rule_id, batch in tuple(self._pending.items()):
            if batch.deadline <= now:
                self._flush(rule_id)

    def _flush(self, rule_id: int) -> None:
        batch = self._pending.pop(rule_id, None)
        if batch:
            self._send(batch.rule, batch.text())

    def _send(self, rule: AlertRule, text: str) -> None:
        settings = self.repository.get_telegram_settings()
        destinations = tuple(dict.fromkeys(
            chat_id for chat_id in (settings.chat_id, *rule.additional_chat_ids) if chat_id
        ))
        if not destinations:
            self.repository.record_error(rule.id, "No Telegram chat ID is configured")
            return
        self.repository.create_delivery(rule.id, text, rule.parse_mode, destinations)
        self._drain_outbox(force_chat_ids=destinations)

    def _retry_due(self) -> None:
        self._drain_outbox()

    def _drain_outbox(self, *, force_chat_ids: tuple[str, ...] = ()) -> None:
        forced = set(force_chat_ids)
        blocked: set[str] = set()
        while True:
            now = utc_now()
            queue_heads = [
                delivery
                for delivery in self.repository.list_delivery_queue_heads()
                if delivery.chat_id not in blocked
                and (delivery.chat_id in forced or delivery.next_attempt_at <= now)
            ]
            if not queue_heads:
                return
            advanced = False
            for delivery in queue_heads:
                if self._deliver_recipient(delivery):
                    advanced = True
                else:
                    blocked.add(delivery.chat_id)
            if not advanced:
                return

    def _deliver_recipient(self, delivery: AlertDeliveryRecipient) -> bool:
        settings = self.repository.get_telegram_settings()
        recipient = TelegramSettings(settings.bot_token, delivery.chat_id, settings.updated_at)
        try:
            self.sender(recipient, delivery.text, delivery.parse_mode)
        except Exception as exc:
            detail = f"{delivery.chat_id}: {exc}"
        else:
            self.repository.complete_recipient(
                delivery.recipient_id,
                delivery.delivery_id,
                delivery.rule_id,
            )
            return True

        attempts = delivery.attempts + 1
        retry_delay = self._retry_delays[min(attempts - 1, len(self._retry_delays) - 1)]
        next_attempt = datetime.now(timezone.utc) + timedelta(seconds=retry_delay)
        next_attempt_at = next_attempt.isoformat(timespec="milliseconds").replace("+00:00", "Z")
        self.repository.reschedule_recipient(
            delivery.recipient_id,
            delivery.delivery_id,
            delivery.rule_id,
            attempts,
            next_attempt_at,
            f"Delivery failed; retry {attempts} scheduled for "
            f"{next_attempt_at}: {detail}",
        )
        return False

    @staticmethod
    def _country_allowed(rule: AlertRule, context: dict[str, Any]) -> bool:
        if not rule.country_filter:
            return True
        matches = re.search(
            rule.country_filter,
            str(context.get("ip_country", "Unknown")),
            re.IGNORECASE,
        ) is not None
        return matches if rule.country_filter_mode == "include" else not matches

    @staticmethod
    def _render(
        template: str,
        condition_context: dict[str, Any],
        rendered_context: dict[str, str],
    ) -> _RenderedAlert:
        def render_section(section: str) -> str:
            selected = compile_conditional_template(section).render(condition_context)
            return selected.strip().format_map(rendered_context)

        if BATCH_BODY_MARKER in template:
            header_template, remainder = template.split(BATCH_BODY_MARKER, 1)
            if BATCH_BODY_END_MARKER in remainder:
                body_template, footer_template = remainder.split(BATCH_BODY_END_MARKER, 1)
            else:
                body_template, footer_template = remainder, ""
            header = render_section(header_template)
            body = render_section(body_template)
            footer = render_section(footer_template)
            if not header or not body:
                raise TelegramError("Rendered batch header and body must not be empty")
            return _RenderedAlert(header, body, footer, "\n")
        text = render_section(template)
        if not text:
            raise TelegramError("Rendered message is empty")
        return _RenderedAlert("", text, "", "\n\n")

    @staticmethod
    def _cooling_down(rule: AlertRule) -> bool:
        if not rule.last_sent_at or not rule.cooldown_seconds:
            return False
        try:
            last_sent = datetime.fromisoformat(rule.last_sent_at.replace("Z", "+00:00"))
        except ValueError:
            return False
        return datetime.now(timezone.utc) < last_sent + timedelta(seconds=rule.cooldown_seconds)

    def _context(self, record: LogRecord, rule: AlertRule) -> dict[str, Any] | None:
        context: dict[str, Any] = {
            "id": record.id,
            "time": _format_alert_time(record.event_at or record.received_at, self._timezone),
            "received_at": record.received_at, "event_at": record.event_at or "",
            "source": record.source, "facility": record.facility or "", "severity": record.severity,
            "topics": ",".join(record.topics), "message": record.message, "raw": record.raw or "",
            "transport": record.transport,
        }
        if rule.regex:
            value = record.message if rule.regex_target == "message" else (record.raw or "")
            match = re.search(rule.regex, value)
            if not match:
                return None
            context.update({key: value or "" for key, value in match.groupdict().items()})
            context.update({f"group{index}": value or "" for index, value in enumerate(match.groups(), 1)})
        return context


def _escape_template_value(value: str, parse_mode: str) -> str:
    if parse_mode == "HTML":
        return html.escape(value)
    if parse_mode == "MarkdownV2":
        return re.sub(r"([_\*\[\]()~`>#+\-=|{}.!\\])", r"\\\1", value)
    return value
