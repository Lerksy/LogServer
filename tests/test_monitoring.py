import sqlite3
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from zoneinfo import ZoneInfo

from logserver.alerts import AlertDispatcher, AlertRepository
from logserver.database import LogDatabase
from logserver.events import EventBroker
from logserver.monitoring import DeviceMonitor
from logserver.monitoring_store import MonitorRepository, MonitorValidationError, validate_monitor
from logserver.ping import PingResult, ping
from logserver.service import LogService


class MonitorValidationTests(unittest.TestCase):
    def test_defaults_and_normalization(self):
        values = validate_monitor({"name": " Printer ", "address": " 192.168.88.5 ",
                                   "additional_chat_ids": [" -1002 ", "-1002"]})
        self.assertEqual(values["name"], "Printer")
        self.assertEqual(values["address"], "192.168.88.5")
        self.assertEqual(values["additional_chat_ids"], ["-1002"])
        self.assertEqual(values["failure_threshold"], 3)
        self.assertEqual(values["success_threshold"], 2)
        self.assertEqual(validate_monitor({"name": "IPv6", "address": "fd00::1"})["address"], "fd00::1")

    def test_invalid_inputs(self):
        for overrides in (
            {"name": ""}, {"address": "router.local"}, {"address": "1.2.3.4; reboot"},
            {"address": "224.0.0.1"}, {"address": "0.0.0.0"}, {"address": []},
            {"enabled": 1}, {"interval_seconds": True}, {"timeout_seconds": 0},
            {"interval_seconds": 5, "timeout_seconds": 10}, {"failure_threshold": 0},
            {"success_threshold": 21}, {"notify_online": "false"},
            {"template": "{name.__class__}"}, {"template": "{address[0]}"},
            {"template": "{name!r}"}, {"template": "{name:>5000}"}, {"template": "{"},
            {"template": "{name}" * 100}, {"additional_chat_ids": "-1001"},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(MonitorValidationError):
                validate_monitor({"name": "Device", "address": "192.168.88.1", **overrides})
        with self.assertRaises(MonitorValidationError):
            validate_monitor([])


class PingTests(unittest.TestCase):
    @patch("logserver.ping.subprocess.run")
    def test_ping_uses_argument_array_and_parses_latency(self, run):
        run.return_value = SimpleNamespace(returncode=0, stdout="64 bytes: time=0.123 ms", stderr="")
        self.assertEqual(ping("192.168.88.1", 2), PingResult(True, 0.123))
        self.assertEqual(run.call_args.args[0], ["ping", "-4", "-n", "-c", "1", "-W", "2", "192.168.88.1"])
        self.assertEqual(run.call_args.kwargs["timeout"], 3)
        ping("fd00::1", 1)
        self.assertEqual(run.call_args.args[0][1], "-6")

    @patch("logserver.ping.subprocess.run")
    def test_unreachable_and_local_probe_errors_are_distinct(self, run):
        run.return_value = SimpleNamespace(returncode=1, stdout="0 received", stderr="")
        self.assertFalse(ping("192.168.88.1", 1).reachable)
        run.return_value = SimpleNamespace(returncode=2, stdout="", stderr="Operation not permitted")
        result = ping("192.168.88.1", 1)
        self.assertIsNone(result.reachable)
        self.assertIn("permitted", result.error)
        run.side_effect = FileNotFoundError("ping")
        self.assertIsNone(ping("192.168.88.1", 1).reachable)
        run.side_effect = subprocess.TimeoutExpired("ping", 2)
        self.assertFalse(ping("192.168.88.1", 1).reachable)


class MonitoringTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.database = LogDatabase(Path(self.tempdir.name) / "logs.db")
        self.database.initialize()
        self.repository = MonitorRepository(self.database.path)
        self.alerts = AlertRepository(self.database.path)
        self.alerts.update_telegram_settings(bot_token="secret", chat_id="-1001")
        self.timezone = ZoneInfo("Europe/Kyiv")

    def tearDown(self):
        self.tempdir.cleanup()

    def create(self, **overrides):
        return self.repository.create(validate_monitor({"name": "Printer", "address": "192.168.88.5", **overrides}))

    def check(self, device, reachable, **kwargs):
        return self.repository.record_check(device, PingResult(reachable, **kwargs), self.timezone)

    def test_thresholds_flapping_and_one_alert_per_transition(self):
        device = self.create()
        self.check(device, True)
        self.assertEqual(self.repository.get(device["id"])["status"], "unknown")
        self.check(device, True)
        self.assertEqual(self.repository.get(device["id"])["status"], "online")
        self.assertEqual(self.alerts.pending_delivery_count(), 0)  # Silent baseline.
        self.check(device, False)
        self.check(device, False)
        self.check(device, True)  # Isolated loss does not trigger an outage.
        self.assertEqual(self.alerts.pending_delivery_count(), 0)
        for _ in range(3):
            self.check(device, False)
        self.assertEqual(self.repository.get(device["id"])["status"], "offline")
        self.assertEqual(self.alerts.pending_delivery_count(), 1)
        for _ in range(4):
            self.check(device, False)
        self.assertEqual(self.alerts.pending_delivery_count(), 1)
        self.check(device, True)
        self.check(device, True, latency_ms=1.25)
        self.assertEqual(self.repository.get(device["id"])["status"], "online")
        self.assertEqual(self.alerts.pending_delivery_count(), 2)

    def test_local_probe_errors_do_not_create_false_outages(self):
        device = self.create(success_threshold=1, failure_threshold=1)
        self.check(device, True)
        self.check(device, None, error="ping missing")
        current = self.repository.get(device["id"])
        self.assertEqual(current["status"], "online")
        self.assertEqual(current["last_probe_error"], "ping missing")
        self.assertEqual(self.alerts.pending_delivery_count(), 0)
        self.check(device, True)
        self.assertIsNone(self.repository.get(device["id"])["last_probe_error"])

    def test_restart_keeps_baseline_and_pending_alerts(self):
        device = self.create(success_threshold=1, failure_threshold=1)
        self.check(device, True)
        self.database.initialize()  # Existing databases can be initialized repeatedly.
        restarted = MonitorRepository(self.database.path)
        self.assertEqual(restarted.get(device["id"])["status"], "online")
        restarted.record_check(device, PingResult(False), self.timezone)
        self.assertEqual(self.alerts.pending_delivery_count(), 1)
        self.database.initialize()
        sent = []
        dispatcher = AlertDispatcher(self.database, self.alerts, sender=lambda *args: sent.append(args))
        dispatcher._retry_due()
        self.assertEqual(len(sent), 1)
        self.assertIn("Printer is offline", sent[0][1])
        self.assertEqual(self.repository.get(device["id"])["sent_count"], 1)
        self.assertEqual(self.alerts.pending_delivery_count(), 0)

    def test_stale_disabled_and_deleted_probes_are_ignored(self):
        device = self.create()
        updated = self.repository.update(device["id"], validate_monitor({
            "name": "New target", "address": "192.168.88.6", "success_threshold": 1,
        }))
        self.assertEqual(self.check(device, True), (None, ()))
        self.assertEqual(self.repository.get(device["id"])["status"], "unknown")
        self.check(updated, True)
        paused = self.repository.update(device["id"], validate_monitor({
            "name": "New target", "address": "192.168.88.6", "enabled": False,
        }))
        self.assertEqual(paused["status"], "unknown")
        self.assertIsNone(paused["last_checked_at"])
        self.assertEqual(self.check(paused, False), (None, ()))
        self.assertTrue(self.repository.delete(device["id"]))
        self.assertEqual(self.check(updated, False), (None, ()))

    def test_notification_choices_and_unique_copies(self):
        device = self.create(success_threshold=1, failure_threshold=1, notify_offline=False,
                             additional_chat_ids=["-1001", "-1002"], template="{name} {status} ({latency_ms})")
        self.check(device, True)
        self.check(device, False)
        self.assertEqual(self.alerts.pending_delivery_count(), 0)
        _, destinations = self.check(device, True, latency_ms=1.5)
        self.assertEqual(destinations, ("-1001", "-1002"))
        heads = self.alerts.list_delivery_queue_heads()
        self.assertEqual(len(heads), 2)
        self.assertEqual(heads[0].text, "Printer online (1.50)")
        self.assertEqual(heads[0].parse_mode, "")

    def test_timestamp_is_local_and_state_and_notification_are_atomic(self):
        device = self.create(success_threshold=1, failure_threshold=1, template="{time} {status}")
        self.check(device, True)
        with patch("logserver.monitoring_store.insert_delivery", side_effect=sqlite3.OperationalError("busy")):
            with self.assertRaises(sqlite3.OperationalError):
                self.check(device, False)
        self.assertEqual(self.repository.get(device["id"])["status"], "online")
        with patch("logserver.monitoring_store.utc_now", return_value="2026-12-08T12:00:00.000Z"):
            self.check(device, False)
        self.assertEqual(self.alerts.list_delivery_queue_heads()[0].text, "08 Dec 2026 · 14:00:00 offline")

    def test_missing_destination_is_visible_and_copies_can_work_alone(self):
        self.alerts.update_telegram_settings(chat_id="")
        device = self.create(success_threshold=1, failure_threshold=1)
        self.check(device, True)
        self.check(device, False)
        self.assertIn("chat ID", self.repository.get(device["id"])["last_error"])
        self.assertEqual(self.alerts.pending_delivery_count(), 0)
        device = self.create(success_threshold=1, failure_threshold=1, additional_chat_ids=["-1002"])
        self.check(device, True)
        _, destinations = self.check(device, False)
        self.assertEqual(destinations, ("-1002",))

    def test_shared_queue_retries_old_message_before_monitor_messages(self):
        self.alerts.create_delivery(1, "older log alert", "", ("-1001",))
        failed = True
        delivered = []

        def sender(settings, text, mode):
            if failed:
                raise RuntimeError("network unavailable")
            delivered.append(text)

        dispatcher = AlertDispatcher(self.database, self.alerts, sender=sender, retry_delays=(3600,))
        dispatcher._retry_due()
        device = self.create(success_threshold=1, failure_threshold=1)
        self.check(device, True)
        self.check(device, False)
        dispatcher._drain_outbox(force_chat_ids=("-1001",))
        self.assertEqual(delivered, [])
        failed = False
        self.check(device, True)
        dispatcher._drain_outbox(force_chat_ids=("-1001",))
        self.assertEqual(delivered[0], "older log alert")
        self.assertIn("offline", delivered[1])
        self.assertIn("online", delivered[2])
        self.assertEqual(self.repository.get(device["id"])["sent_count"], 2)

    def test_monitor_retry_status_and_delete_preserves_queued_delivery(self):
        device = self.create(success_threshold=1, failure_threshold=1)
        self.check(device, True)
        self.check(device, False)
        def fail(*args):
            raise RuntimeError("offline")

        dispatcher = AlertDispatcher(self.database, self.alerts, sender=fail, retry_delays=(0,))
        dispatcher._retry_due()
        self.assertIn("retry 1 scheduled", self.repository.get(device["id"])["last_error"])
        self.repository.delete(device["id"])
        sent = []
        dispatcher.sender = lambda *args: sent.append(args)
        dispatcher._retry_due()
        self.assertEqual(len(sent), 1)
        self.assertEqual(self.alerts.pending_delivery_count(), 0)

    def test_background_scheduler_and_log_events(self):
        device = self.create(success_threshold=1)
        checked = threading.Event()
        service = LogService(self.database, EventBroker())

        def probe(address, timeout):
            checked.set()
            return PingResult(True, 0.5)

        monitor = DeviceMonitor(self.repository, service, probe=probe)
        monitor.start()
        try:
            self.assertTrue(checked.wait(3))
        finally:
            monitor.stop()
        self.assertEqual(self.repository.get(device["id"])["status"], "online")
        logs, _ = self.database.search(query="topic:device-monitor")
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0].transport, "ping")
        self.assertEqual(self.alerts.pending_delivery_count(), 0)

    def test_monitor_wakes_the_shared_delivery_worker(self):
        delivered = threading.Event()
        dispatcher = AlertDispatcher(self.database, self.alerts,
                                     sender=lambda *args: delivered.set())
        service = LogService(self.database, EventBroker(), dispatcher)
        results = iter((PingResult(True), PingResult(False)))
        monitor = DeviceMonitor(self.repository, service, probe=lambda *args: next(results))
        device = self.create(success_threshold=1, failure_threshold=1)
        dispatcher.start()
        try:
            monitor.check(device)
            monitor.check(device)
            self.assertTrue(delivered.wait(3))
        finally:
            dispatcher.stop()
        self.assertEqual(self.alerts.pending_delivery_count(), 0)
        self.assertEqual(self.repository.get(device["id"])["sent_count"], 1)

    def test_slow_devices_do_not_starve_later_targets(self):
        for index in range(1, 10):
            self.create(name=f"Device {index}", address=f"192.168.88.{index}", interval_seconds=5)
        first_round = threading.Event()
        release = threading.Event()
        ninth_checked = threading.Event()
        lock = threading.Lock()
        calls = []
        clock = [0]

        def probe(address, timeout):
            if address.endswith(".9"):
                ninth_checked.set()
            else:
                with lock:
                    calls.append(address)
                    if len(calls) == 8:
                        first_round.set()
                release.wait(3)
            return PingResult(True)

        monitor = DeviceMonitor(self.repository, LogService(self.database, EventBroker()), probe=probe)
        with patch("logserver.monitoring.time", SimpleNamespace(monotonic=lambda: clock[0])):
            monitor.start()
            try:
                self.assertTrue(first_round.wait(3))
                clock[0] = 100  # All eight slow targets are overdue when they finish.
                release.set()
                self.assertTrue(ninth_checked.wait(3))
            finally:
                release.set()
                monitor.stop()
