"""Unified launcher for IntraSocial (FastAPI REST API + Streamlit LAN UI)."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import httpx

from app.config import get_lan_ip, settings


ROOT_DIR = Path(__file__).resolve().parent


def _wait_for_api(url: str, timeout_s: float = 15.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            resp = httpx.get(f"{url}/api/v1/integrations/health", timeout=1.5)
            if resp.status_code == 200:
                return True
        except httpx.HTTPError:
            pass
        time.sleep(0.3)
    return False


def main() -> int:
    lan_ip = get_lan_ip()
    api_local_url = f"http://127.0.0.1:{settings.api_port}"
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT_DIR)
    env["INTRASOCIAL_API_URL"] = api_local_url

    api_cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        "app.api:app",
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
        str(ROOT_DIR / "ui" / "streamlit_app.py"),
        "--server.address",
        settings.ui_host,
        "--server.port",
        str(settings.ui_port),
        "--server.headless",
        "true",
    ]

    print("Starting IntraSocial REST API...")
    api_proc = subprocess.Popen(api_cmd, cwd=str(ROOT_DIR), env=env)

    if not _wait_for_api(api_local_url):
        print("Error: FastAPI backend failed to start within timeout.", file=sys.stderr)
        api_proc.terminate()
        return 1

    print("Starting IntraSocial Streamlit Web Interface...")
    ui_proc = subprocess.Popen(ui_cmd, cwd=str(ROOT_DIR), env=env)

    print("\nIntraSocial is running:")
    print(f"  Web UI (Local) : http://localhost:{settings.ui_port}")
    print(f"  Web UI (LAN)   : http://{lan_ip}:{settings.ui_port}")
    print(f"  REST API Docs  : http://{lan_ip}:{settings.api_port}/docs")
    print("  Default Admin  : admin / Admin@1234 (rotate after first login)")
    print("\nPress Ctrl+C to stop both services.\n")

    def _shutdown(*_: object) -> None:
        for proc in (ui_proc, api_proc):
            if proc.poll() is None:
                proc.terminate()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    try:
        while True:
            if api_proc.poll() is not None:
                print("REST API process exited unexpectedly.", file=sys.stderr)
                _shutdown()
                return api_proc.returncode or 1
            if ui_proc.poll() is not None:
                _shutdown()
                return ui_proc.returncode or 0
            time.sleep(0.5)
    except KeyboardInterrupt:
        _shutdown()
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
