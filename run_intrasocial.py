"""Single-command LAN launcher for IntraSocial (FastAPI REST API + Streamlit UI)."""

from __future__ import annotations

import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx

from app.config import get_settings


def detect_lan_ip() -> str:
    """Determine the host machine's active LAN IPv4 address without sending network traffic."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def wait_for_api(url: str, timeout_seconds: float = 20.0) -> bool:
    """Poll the FastAPI health endpoint until ready or timeout."""
    deadline = time.monotonic() + timeout_seconds
    with httpx.Client(timeout=1.5, trust_env=False) as client:
        while time.monotonic() < deadline:
            try:
                resp = client.get(f"{url}/api/health")
                if resp.status_code == 200:
                    return True
            except Exception:
                pass
            time.sleep(0.35)
    return False


def main() -> int:
    settings = get_settings()
    root_dir = Path(__file__).resolve().parent
    lan_ip = detect_lan_ip()

    env = os.environ.copy()
    env["INTRASOCIAL_API_URL"] = f"http://127.0.0.1:{settings.api_port}"

    api_cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        "app.api.main:app",
        "--host",
        settings.api_host,
        "--port",
        str(settings.api_port),
    ]
    ui_cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(root_dir / "app" / "ui" / "streamlit_app.py"),
        "--server.address",
        settings.ui_host,
        "--server.port",
        str(settings.ui_port),
        "--server.headless",
        "true",
    ]

    print("Starting IntraSocial REST API...")
    api_proc = subprocess.Popen(api_cmd, cwd=str(root_dir), env=env)

    if not wait_for_api(f"http://127.0.0.1:{settings.api_port}"):
        print("ERROR: FastAPI backend failed to start in time.")
        api_proc.terminate()
        return 1

    print("Starting IntraSocial Streamlit UI...")
    ui_proc = subprocess.Popen(
        ui_cmd,
        cwd=str(root_dir),
        env=env,
        stdin=subprocess.DEVNULL,
    )

    print("\n============================================================")
    print("IntraSocial LAN Platform is running")
    print(f"  Local UI:    http://127.0.0.1:{settings.ui_port}")
    print(f"  LAN UI:      http://{lan_ip}:{settings.ui_port}")
    print(f"  REST API:    http://{lan_ip}:{settings.api_port}/docs")
    print("Press Ctrl+C to shut down both services cleanly.")
    print("============================================================\n")

    def _shutdown(*_: object) -> None:
        for proc in (ui_proc, api_proc):
            if proc.poll() is None:
                proc.terminate()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    try:
        while True:
            if api_proc.poll() is not None or ui_proc.poll() is not None:
                break
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        _shutdown()
        for proc in (ui_proc, api_proc):
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
