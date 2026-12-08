from __future__ import annotations

import ipaddress
import os
import re
import subprocess
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class PingResult:
    # None means the probe itself failed, not that the device is offline.
    reachable: bool | None
    latency_ms: float | None = None
    error: str | None = None


def ping(address: str, timeout_seconds: int) -> PingResult:
    version = ipaddress.ip_address(address).version
    try:
        result = subprocess.run(
            ["ping", f"-{version}", "-n", "-c", "1", "-W", str(timeout_seconds), address],
            capture_output=True, text=True, timeout=timeout_seconds + 1,
            env={**os.environ, "LC_ALL": "C"},
        )
    except subprocess.TimeoutExpired:
        return PingResult(False)
    except OSError as exc:
        return PingResult(None, error=f"Cannot run ping: {exc}")
    if result.returncode not in (0, 1):
        detail = (result.stderr or result.stdout).strip()[:500]
        return PingResult(None, error=detail or f"ping exited with code {result.returncode}")
    match = re.search(r"time[=<]([\d.]+)\s*ms", result.stdout)
    latency = float(match.group(1)) if match else None
    return PingResult(result.returncode == 0, latency)
