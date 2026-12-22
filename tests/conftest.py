import threading
import time
from pathlib import Path

import pytest
import uvicorn

from demo.api import create_app

DEMO = Path(__file__).parent.parent / "demo"
TOKENS = {"BOLAPROBE_TOKEN_A": "demo-token-alice", "BOLAPROBE_TOKEN_B": "demo-token-bob"}


@pytest.fixture
def serve():
    """Start demo APIs on free local ports and return their host:port."""
    running = []

    def start(mode: str) -> str:
        app = create_app(vulnerable=mode == "vulnerable")
        config = uvicorn.Config(app, host="127.0.0.1", port=0, log_level="error")
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        deadline = time.monotonic() + 10
        while not server.started:
            assert time.monotonic() < deadline, "demo API did not start"
            time.sleep(0.01)
        running.append((server, thread))
        return f"127.0.0.1:{server.servers[0].sockets[0].getsockname()[1]}"

    yield start
    for server, thread in running:
        server.should_exit = True
        thread.join(10)


@pytest.fixture
def demo_config(tmp_path):
    """Copy the shipped demo configuration, pointing it at another port."""

    def write(host: str) -> Path:
        text = (DEMO / "bolaprobe.yml").read_text(encoding="utf-8")
        file = tmp_path / "bolaprobe.yml"
        file.write_text(text.replace("127.0.0.1:8000", host), encoding="utf-8")
        spec = (DEMO / "openapi.json").read_text(encoding="utf-8")
        (tmp_path / "openapi.json").write_text(spec, encoding="utf-8")
        return file

    return write
