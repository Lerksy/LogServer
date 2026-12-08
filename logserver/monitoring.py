from __future__ import annotations

import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Callable
from zoneinfo import ZoneInfo

from .models import LogInput
from .monitoring_store import MonitorRepository
from .ping import PingResult, ping
from .service import LogService


class DeviceMonitor:
    """Schedule bounded concurrent probes independently of ingestion and delivery."""

    def __init__(
        self, repository: MonitorRepository, service: LogService, *,
        timezone_name: str = "UTC", probe: Callable[[str, int], PingResult] = ping,
    ):
        self.repository = repository
        self.service = service
        self.probe = probe
        self.timezone = ZoneInfo(timezone_name)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is None:
            self._stop.clear()
            self._thread = threading.Thread(target=self._run, name="device-monitor", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=12)
            self._thread = None

    def check(self, device: dict) -> None:
        result = self.probe(device["address"], device["timeout_seconds"])
        transition, destinations = self.repository.record_check(device, result, self.timezone)
        if destinations and self.service.alerts:
            self.service.alerts.wake_deliveries(destinations)
        if transition:
            self.service.ingest(LogInput(
                message=f"{transition['name']} ({transition['address']}) is {transition['status']}",
                source=transition["address"],
                severity="warning" if transition["status"] == "offline" else "info",
                topics=["device-monitor", transition["status"]], event_at=transition["time"],
                transport="ping", metadata=transition,
            ))

    def _run(self) -> None:
        scheduled: dict[int, tuple[int, float]] = {}
        running: dict[int, Future] = {}
        with ThreadPoolExecutor(max_workers=8, thread_name_prefix="ping") as executor:
            while not self._stop.is_set():
                try:
                    for device_id, future in tuple(running.items()):
                        if future.done():
                            del running[device_id]
                            try:
                                future.result()
                            except Exception as exc:
                                print(f"Device monitor {device_id} failed: {exc}")
                    devices = self.repository.list_devices()
                    current_ids = {device["id"] for device in devices}
                    scheduled = {key: value for key, value in scheduled.items() if key in current_ids}
                    due: list[tuple[float, int, dict]] = []
                    now = time.monotonic()
                    for device in devices:
                        if not device["enabled"] or device["id"] in running:
                            continue
                        revision, deadline = scheduled.get(device["id"], (0, 0))
                        if revision != device["revision"]:
                            deadline = 0
                        if now >= deadline:
                            due.append((deadline, device["id"], device))
                    # Oldest due target first, so slow/unreachable devices cannot
                    # monopolize all workers and starve targets further down the list.
                    for _, device_id, device in sorted(due)[:8 - len(running)]:
                        running[device_id] = executor.submit(self.check, device)
                        scheduled[device_id] = (device["revision"], now + device["interval_seconds"])
                except Exception as exc:
                    print(f"Device monitor scheduling failed: {exc}")
                self._stop.wait(0.5)
