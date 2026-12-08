from __future__ import annotations

import hmac
import ipaddress
import json
import mimetypes
import queue
import re
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .alerts import (
    AlertRepository,
    AlertValidationError,
    TelegramError,
    validate_ip_service_settings,
    validate_rule,
    validate_telegram_settings,
)
from .config import Settings
from .ipcache import ABUSE_FILTERS, IPCacheRepository
from .ipintel import IPEnricher, IP_PROVIDERS, TWOIP_LANGUAGES
from .models import SEVERITIES_BY_URGENCY
from .monitoring_store import MonitorRepository, MonitorValidationError, validate_monitor
from .search import SearchSyntaxError
from .service import LogService
from .validation import ValidationError, log_input_from_json


STATIC_DIR = Path(__file__).with_name("static")
STATIC_FILES = {
    "/": "index.html",
    "/index.html": "index.html",
    "/manage": "manage.html",
    "/manage.html": "manage.html",
    "/app.js": "app.js",
    "/manage.js": "manage.js",
    "/styles.css": "styles.css",
    "/manage.css": "manage.css",
    "/ip-intel": "ip-intel.html",
    "/ip-intel.html": "ip-intel.html",
    "/ip-intel.js": "ip-intel.js",
    "/ip-intel.css": "ip-intel.css",
    "/devices": "devices.html",
    "/devices.html": "devices.html",
    "/devices.js": "devices.js",
    "/devices.css": "devices.css",
}
_INVALID_JSON = object()
_RULE_PATH = re.compile(r"^/api/admin/rules/(\d+)$")
_DEVICE_PATH = re.compile(r"^/api/admin/devices/(\d+)$")


class LogHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], service: LogService, settings: Settings):
        super().__init__(address, LogRequestHandler)
        self.log_service = service
        self.settings = settings
        self.alert_repository = AlertRepository(service.database.path)
        self.monitor_repository = MonitorRepository(service.database.path)
        self.ip_cache_repository = IPCacheRepository(service.database.path)
        self.ip_enricher = IPEnricher(
            service.database.path,
            twoip_token_getter=lambda: self.alert_repository.get_ip_service_settings().twoip_token,
        )
        self._stream_lock = threading.Lock()
        self._stream_counts: dict[str, int] = {}

    def acquire_stream(self, client: str) -> bool:
        with self._stream_lock:
            count = self._stream_counts.get(client, 0)
            if count >= self.settings.max_streams_per_client:
                return False
            self._stream_counts[client] = count + 1
            return True

    def release_stream(self, client: str) -> None:
        with self._stream_lock:
            count = self._stream_counts.get(client, 0)
            if count <= 1:
                self._stream_counts.pop(client, None)
            else:
                self._stream_counts[client] = count - 1


class LogRequestHandler(BaseHTTPRequestHandler):
    server: LogHTTPServer
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        if parsed.path == "/api/health":
            self._json(HTTPStatus.OK, {"status": "ok", "logs": self.server.log_service.database.count()})
        elif parsed.path == "/api/logs":
            self._list_logs(parse_qs(parsed.query))
        elif parsed.path == "/api/stream":
            self._stream_logs()
        elif parsed.path == "/api/admin/telegram":
            self._json(HTTPStatus.OK, self.server.alert_repository.get_telegram_settings().to_public_dict())
        elif parsed.path == "/api/admin/ip-services":
            self._json(HTTPStatus.OK, self.server.alert_repository.get_ip_service_settings().to_public_dict())
        elif parsed.path == "/api/admin/rules":
            rules = [rule.to_dict() for rule in self.server.alert_repository.list_rules()]
            self._json(HTTPStatus.OK, {"items": rules})
        elif parsed.path == "/api/admin/ip-intel":
            self._list_ip_intel(parse_qs(parsed.query))
        elif parsed.path == "/api/admin/devices":
            self._json(HTTPStatus.OK, {"items": self.server.monitor_repository.list_devices()})
        elif parsed.path in STATIC_FILES:
            self._static(STATIC_FILES[parsed.path])
        else:
            self._error(HTTPStatus.NOT_FOUND, "not_found", "Resource not found")

    def do_POST(self) -> None:
        parsed = urlsplit(self.path)
        if parsed.path == "/api/logs":
            self._ingest_logs()
        elif parsed.path == "/api/admin/telegram/test":
            self._test_telegram()
        elif parsed.path == "/api/admin/rules":
            payload = self._read_json()
            if payload is _INVALID_JSON:
                return
            try:
                rule = self.server.alert_repository.create_rule(validate_rule(payload))
            except AlertValidationError as exc:
                self._error(HTTPStatus.UNPROCESSABLE_ENTITY, "validation", str(exc))
                return
            self._json(HTTPStatus.CREATED, rule.to_dict())
        elif parsed.path == "/api/admin/ip-intel/lookup":
            self._lookup_ip_intel()
        elif parsed.path == "/api/admin/devices":
            self._save_device()
        else:
            self._error(HTTPStatus.NOT_FOUND, "not_found", "Resource not found")

    def do_PUT(self) -> None:
        parsed = urlsplit(self.path)
        device_match = _DEVICE_PATH.fullmatch(parsed.path)
        if device_match:
            self._save_device(int(device_match.group(1)))
            return
        payload = self._read_json()
        if payload is _INVALID_JSON:
            return
        if parsed.path == "/api/admin/telegram":
            try:
                values = validate_telegram_settings(payload)
                settings = self.server.alert_repository.update_telegram_settings(**values)
            except AlertValidationError as exc:
                self._error(HTTPStatus.UNPROCESSABLE_ENTITY, "validation", str(exc))
                return
            self._json(HTTPStatus.OK, settings.to_public_dict())
            return
        if parsed.path == "/api/admin/ip-services":
            try:
                values = validate_ip_service_settings(payload)
                settings = self.server.alert_repository.update_ip_service_settings(**values)
            except AlertValidationError as exc:
                self._error(HTTPStatus.UNPROCESSABLE_ENTITY, "validation", str(exc))
                return
            self._json(HTTPStatus.OK, settings.to_public_dict())
            return
        match = _RULE_PATH.match(parsed.path)
        if match:
            try:
                rule = self.server.alert_repository.update_rule(int(match.group(1)), validate_rule(payload))
            except AlertValidationError as exc:
                self._error(HTTPStatus.UNPROCESSABLE_ENTITY, "validation", str(exc))
                return
            if rule is None:
                self._error(HTTPStatus.NOT_FOUND, "not_found", "Alert rule not found")
            else:
                self._json(HTTPStatus.OK, rule.to_dict())
            return
        self._error(HTTPStatus.NOT_FOUND, "not_found", "Resource not found")

    def do_DELETE(self) -> None:
        parsed = urlsplit(self.path)
        device_match = _DEVICE_PATH.fullmatch(parsed.path)
        if device_match:
            if self.server.monitor_repository.delete(int(device_match.group(1))):
                self._json(HTTPStatus.OK, {"deleted": True})
            else:
                self._error(HTTPStatus.NOT_FOUND, "not_found", "Device not found")
            return
        match = _RULE_PATH.match(parsed.path)
        if not match:
            self._error(HTTPStatus.NOT_FOUND, "not_found", "Resource not found")
            return
        if not self.server.alert_repository.delete_rule(int(match.group(1))):
            self._error(HTTPStatus.NOT_FOUND, "not_found", "Alert rule not found")
            return
        self._json(HTTPStatus.OK, {"deleted": True})

    def _save_device(self, device_id: int | None = None) -> None:
        payload = self._read_json()
        if payload is _INVALID_JSON:
            return
        try:
            values = validate_monitor(payload)
            repository = self.server.monitor_repository
            device = repository.create(values) if device_id is None else repository.update(device_id, values)
        except MonitorValidationError as exc:
            self._error(HTTPStatus.UNPROCESSABLE_ENTITY, "validation", str(exc))
            return
        if device is None:
            self._error(HTTPStatus.NOT_FOUND, "not_found", "Device not found")
        else:
            self._json(HTTPStatus.CREATED if device_id is None else HTTPStatus.OK, device)

    def _ingest_logs(self) -> None:
        if not self._authorized():
            self._error(HTTPStatus.UNAUTHORIZED, "unauthorized", "A valid ingest token is required")
            return
        payload = self._read_json()
        if payload is _INVALID_JSON:
            return
        try:
            values = payload if isinstance(payload, list) else [payload]
            if not values or len(values) > 1000:
                raise ValidationError("a batch must contain between 1 and 1000 logs")
            inputs = [log_input_from_json(value, self.client_address[0]) for value in values]
        except ValidationError as exc:
            self._error(HTTPStatus.UNPROCESSABLE_ENTITY, "validation", str(exc))
            return

        records = [record.to_dict() for record in self.server.log_service.ingest_many(inputs)]
        self._json(HTTPStatus.CREATED, {"items": records, "count": len(records)})

    def _test_telegram(self) -> None:
        dispatcher = self.server.log_service.alerts
        if dispatcher is None:
            self._error(HTTPStatus.SERVICE_UNAVAILABLE, "alerts_unavailable", "Alert dispatcher is unavailable")
            return
        try:
            dispatcher.send_test()
        except TelegramError as exc:
            self._error(HTTPStatus.BAD_GATEWAY, "telegram", str(exc))
            return
        self._json(HTTPStatus.OK, {"sent": True})

    def _read_json(self) -> object:
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            self._error(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "content_type", "Content-Type must be application/json")
            return _INVALID_JSON
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._error(HTTPStatus.BAD_REQUEST, "content_length", "Invalid Content-Length")
            return _INVALID_JSON
        if content_length <= 0 or content_length > self.server.settings.max_body_bytes:
            self._error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "body_size", "Request body is empty or too large")
            return _INVALID_JSON
        try:
            return json.loads(self.rfile.read(content_length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._error(HTTPStatus.BAD_REQUEST, "invalid_json", "Request body is not valid JSON")
            return _INVALID_JSON

    def _list_logs(self, params: dict[str, list[str]]) -> None:
        minimum_severity = params.get("minimum_severity", ["debug"])[0].lower()
        if minimum_severity not in SEVERITIES_BY_URGENCY:
            self._error(
                HTTPStatus.BAD_REQUEST,
                "minimum_severity",
                f"minimum_severity must be one of: {', '.join(SEVERITIES_BY_URGENCY)}",
            )
            return
        try:
            limit = int(params.get("limit", ["100"])[0])
            if limit < 1 or limit > 500:
                raise ValueError
            before_value = params.get("before_id", [None])[0]
            before_id = int(before_value) if before_value is not None else None
            if before_id is not None and before_id < 1:
                raise ValueError
        except ValueError:
            self._error(HTTPStatus.BAD_REQUEST, "pagination", "limit must be 1-500 and before_id must be positive")
            return
        try:
            records, has_more = self.server.log_service.database.search(
                params.get("q", [None])[0],
                limit=limit,
                before_id=before_id,
                minimum_severity=minimum_severity,
            )
        except SearchSyntaxError as exc:
            self._error(HTTPStatus.BAD_REQUEST, "search_syntax", str(exc))
            return
        items = [record.to_dict() for record in records]
        self._json(
            HTTPStatus.OK,
            {
                "items": items,
                "has_more": has_more,
                "next_before_id": items[-1]["id"] if has_more and items else None,
            },
        )

    def _list_ip_intel(self, params: dict[str, list[str]]) -> None:
        query = params.get("q", [""])[0].strip()
        abuse = params.get("abuse", ["all"])[0]
        try:
            limit = int(params.get("limit", ["100"])[0])
            offset = int(params.get("offset", ["0"])[0])
            if limit < 1 or limit > 500 or offset < 0:
                raise ValueError
        except ValueError:
            self._error(
                HTTPStatus.BAD_REQUEST,
                "pagination",
                "limit must be 1-500 and offset must be zero or greater",
            )
            return
        if len(query) > 200:
            self._error(HTTPStatus.BAD_REQUEST, "query", "q must be at most 200 characters")
            return
        if abuse not in ABUSE_FILTERS:
            self._error(
                HTTPStatus.BAD_REQUEST,
                "abuse_filter",
                f"abuse must be one of: {', '.join(sorted(ABUSE_FILTERS))}",
            )
            return
        result = self.server.ip_cache_repository.list_addresses(
            query=query,
            abuse=abuse,
            limit=limit,
            offset=offset,
        )
        self._json(HTTPStatus.OK, result)

    def _lookup_ip_intel(self) -> None:
        payload = self._read_json()
        if payload is _INVALID_JSON:
            return
        if not isinstance(payload, dict):
            self._error(HTTPStatus.UNPROCESSABLE_ENTITY, "validation", "request must be a JSON object")
            return

        value = payload.get("ip", "")
        provider = payload.get("provider", "ipapi")
        language = payload.get("language", "en")
        if not isinstance(value, str) or not value.strip() or len(value.strip()) > 64:
            self._error(HTTPStatus.UNPROCESSABLE_ENTITY, "validation", "ip must be a valid IPv4 or IPv6 address")
            return
        try:
            ip = ipaddress.ip_address(value.strip()).compressed
        except ValueError:
            self._error(HTTPStatus.UNPROCESSABLE_ENTITY, "validation", "ip must be a valid IPv4 or IPv6 address")
            return
        if not isinstance(provider, str) or provider not in IP_PROVIDERS:
            self._error(HTTPStatus.UNPROCESSABLE_ENTITY, "validation", "provider must be 'ipapi' or '2ip'")
            return
        if not isinstance(language, str) or language not in TWOIP_LANGUAGES:
            self._error(
                HTTPStatus.UNPROCESSABLE_ENTITY,
                "validation",
                "language must be 'en', 'ua', 'de', or 'ru'",
            )
            return

        self.server.ip_enricher.lookup(ip, provider, language)
        item = self.server.ip_cache_repository.get_address(ip)
        if item is None:
            self._error(HTTPStatus.INTERNAL_SERVER_ERROR, "lookup", "IP lookup result was not cached")
            return
        self._json(HTTPStatus.OK, {"item": item})

    def _stream_logs(self) -> None:
        client = self.client_address[0]
        if not self.server.acquire_stream(client):
            self._error(
                HTTPStatus.TOO_MANY_REQUESTS,
                "stream_limit",
                "Too many live log streams are open from this client",
            )
            return
        try:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            self.wfile.write(b": connected\n\n")
            self.wfile.flush()
            with self.server.log_service.broker.subscribe() as subscriber:
                while True:
                    try:
                        record = subscriber.get(timeout=15)
                        data = json.dumps(record.to_dict(), ensure_ascii=False, separators=(",", ":"))
                        self.wfile.write(f"event: log\ndata: {data}\n\n".encode())
                    except queue.Empty:
                        self.wfile.write(b": heartbeat\n\n")
                    self.wfile.flush()
        except OSError:
            return
        finally:
            self.server.release_stream(client)

    def _authorized(self) -> bool:
        expected = self.server.settings.ingest_token
        if expected is None:
            return True
        authorization = self.headers.get("Authorization", "")
        supplied = authorization[7:] if authorization.startswith("Bearer ") else self.headers.get("X-API-Key", "")
        return hmac.compare_digest(supplied, expected)

    def _static(self, filename: str) -> None:
        path = STATIC_DIR / filename
        try:
            body = path.read_bytes()
        except OSError:
            self._error(HTTPStatus.NOT_FOUND, "not_found", "Resource not found")
            return
        content_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; connect-src 'self'; style-src 'self'; script-src 'self'")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: HTTPStatus, payload: object) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _error(self, status: HTTPStatus, code: str, message: str) -> None:
        self._json(status, {"error": {"code": code, "message": message}})

    def log_message(self, fmt: str, *args: object) -> None:
        print(f"http {self.address_string()} {fmt % args}")
