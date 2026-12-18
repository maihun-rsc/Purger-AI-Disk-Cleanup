"""
Single-instance desktop launcher for Purger using FastAPI on 127.0.0.1 + native pywebview
(Edge WebView2 on Windows, WKWebView on macOS, WebKitGTK on Linux).
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import socket
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import psutil
import structlog
import uvicorn
import webview

from src.api.app import create_app
from src.config import Settings

logger = structlog.get_logger(__name__)


def _bind_loopback_socket(host: str, requested_port: int) -> tuple[socket.socket, int]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    exclusive_opt = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
    if os.name == "nt" and exclusive_opt is not None and requested_port != 0:
        sock.setsockopt(socket.SOL_SOCKET, exclusive_opt, 1)
    else:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, requested_port))
    port = int(sock.getsockname()[1])
    return sock, port


def _wait_for_server(url: str, server: uvicorn.Server, timeout_seconds: float = 10.0) -> None:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + timeout_seconds
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        if server.started:
            try:
                with opener.open(url, timeout=1.0) as resp:
                    if resp.status == 200:
                        return
            except (urllib.error.URLError, OSError) as exc:
                last_err = exc
        time.sleep(0.1)
    raise RuntimeError(f"Purger local API server failed to become ready at {url}") from last_err


def _instance_lock_path(settings: Settings) -> Path:
    return settings.resolved_db_path.parent / "desktop.instance.json"


def _focus_windows_pid(target_pid: int) -> bool:
    """Restore & focus an existing Purger window on Windows when relaunched."""
    if os.name != "nt":
        return False
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return False
    import ctypes.wintypes as wt

    winfunctype = getattr(ctypes, "WINFUNCTYPE", None)
    if winfunctype is None:
        return False

    found = False

    def _enum_cb(hwnd: int, _lparam: int) -> bool:
        nonlocal found
        pid_out = wt.DWORD()
        windll.user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_out))
        if int(pid_out.value) == target_pid and windll.user32.IsWindowVisible(hwnd):
            windll.user32.ShowWindow(hwnd, 9)  # SW_RESTORE
            windll.user32.SetForegroundWindow(hwnd)
            found = True
            return False
        return True

    callback = winfunctype(ctypes.c_bool, wt.HWND, wt.LPARAM)(_enum_cb)
    windll.user32.EnumWindows(callback, 0)
    return found


def _check_existing_instance(lock_path: Path) -> str | None:
    """Return active instance URL if another Purger desktop process is already healthy."""
    if not lock_path.is_file():
        return None
    try:
        data = json.loads(lock_path.read_text(encoding="utf-8"))
        pid = int(data["pid"])
        url = str(data["url"])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        logger.warning("desktop_corrupt_lockfile_removed", path=str(lock_path), error=str(exc))
        lock_path.unlink(missing_ok=True)
        return None

    if pid == os.getpid() or not psutil.pid_exists(pid):
        return None

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"{url.rstrip('/')}/api/v1/health", timeout=1.5) as resp:
            if resp.status == 200:
                _focus_windows_pid(pid)
                return url
    except (urllib.error.URLError, OSError):
        return None
    return None


def main() -> None:
    parser = argparse.ArgumentParser(description="Launch Purger Desktop UI")
    parser.add_argument(
        "--browser-only", action="store_true", help="Serve API/UI without opening WebView"
    )
    parser.add_argument(
        "--allow-duplicate",
        action="store_true",
        help="Skip single-instance check (used for isolated automation runs)",
    )
    args = parser.parse_args()

    settings = Settings()
    lock_path = _instance_lock_path(settings)
    if not args.allow_duplicate and not args.browser_only:
        existing_url = _check_existing_instance(lock_path)
        if existing_url:
            print(
                f"Purger is already running at {existing_url} (brought existing window to front)."
            )
            return

    app = create_app(settings=settings)
    host = settings.PURGER_HOST
    sock, port = _bind_loopback_socket(host, settings.PURGER_PORT)
    url = f"http://{host}:{port}/"

    config = uvicorn.Config(app, host=host, port=port, log_level="warning")
    server = uvicorn.Server(config)

    if args.browser_only:
        print(f"Purger browser UI running at {url}")
        try:
            server.run(sockets=[sock])
        finally:
            sock.close()
        return

    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path.write_text(json.dumps({"pid": os.getpid(), "url": url}), encoding="utf-8")

    thread = threading.Thread(target=lambda: server.run(sockets=[sock]), daemon=True)
    thread.start()

    try:
        _wait_for_server(f"http://{host}:{port}/api/v1/health", server)
        window = webview.create_window(
            title="Purger — Disk Bloat & Safe Cleanup Console",
            url=url,
            width=1240,
            height=840,
            min_size=(920, 620),
            on_top=True,
        )

        if window is None:
            raise RuntimeError("pywebview failed to create application window")

        brought = threading.Event()
        brought_lock = threading.Lock()

        def _bring_to_front() -> None:
            with brought_lock:
                if brought.is_set():
                    return
                brought.set()
            try:
                window.show()
                windll = getattr(ctypes, "windll", None)
                if os.name == "nt" and windll is not None and window.native is not None:
                    try:
                        raw_handle = window.native.Handle
                        to_int64 = getattr(raw_handle, "ToInt64", None)
                        hwnd = int(to_int64()) if callable(to_int64) else int(raw_handle)
                        windll.user32.ShowWindow(hwnd, 9)  # SW_RESTORE
                        windll.user32.SetForegroundWindow(hwnd)
                    except (AttributeError, OSError, TypeError, ValueError) as exc:
                        logger.debug("desktop_bring_to_front_skipped", reason=str(exc))
            finally:
                window.on_top = False

        def _on_loaded() -> None:
            _bring_to_front()

        def _on_start() -> None:
            # Ensure focus fires even if page load event takes slightly longer or fires earlier
            try:
                window.events.loaded += _on_loaded
            except AttributeError as exc:
                logger.debug("desktop_loaded_event_unavailable", reason=str(exc))
            time.sleep(1.0)
            _bring_to_front()

        webview.start(_on_start)
    finally:
        try:
            if lock_path.is_file():
                cur = json.loads(lock_path.read_text(encoding="utf-8"))
                if int(cur.get("pid", -1)) == os.getpid():
                    lock_path.unlink(missing_ok=True)
        except (OSError, ValueError, TypeError) as exc:
            logger.warning("desktop_lock_cleanup_failed", path=str(lock_path), error=str(exc))
        server.should_exit = True
        thread.join(timeout=3.0)
        sock.close()


if __name__ == "__main__":
    main()
