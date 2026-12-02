from __future__ import annotations

import subprocess
import tempfile
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

from app.server import create_runtime, make_handler

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "docs" / "screenshots"
EDGE_PATH = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    agent, meta = create_runtime()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(agent, meta))
    port = srv.server_port
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    url = f"http://127.0.0.1:{port}/?demo=1"

    try:
        with tempfile.TemporaryDirectory() as tmp_profile:
            for filename, size in (
                ("deadbus-cover-1200x675.png", "1200,675"),
                ("deadbus-console-1440x900.png", "1440,900"),
            ):
                dest = OUT_DIR / filename
                subprocess.run(
                    [
                        str(EDGE_PATH),
                        "--headless=new",
                        f"--user-data-dir={tmp_profile}",
                        "--disable-gpu",
                        "--disable-extensions",
                        "--no-first-run",
                        "--no-default-browser-check",
                        f"--window-size={size}",
                        "--virtual-time-budget=2500",
                        f"--screenshot={dest}",
                        url,
                    ],
                    check=True,
                    timeout=15,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                print(f"Captured {dest} ({dest.stat().st_size} bytes)")
    finally:
        srv.shutdown()


if __name__ == "__main__":
    main()
