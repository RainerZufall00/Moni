import httpx
import pytest
from fastapi.testclient import TestClient

from app import notify
from app.config import Config
from app.main import create_app


@pytest.fixture
def cfg(tmp_path) -> Config:
    return Config(
        _env_file=None,
        database_url=f"sqlite:///{tmp_path}/moni.db",
        session_secret="test-secret",
        auth_disabled=True,
        ntfy_url="https://ntfy.example.org",
        ntfy_topic="homelab",
        scanner_url="",
    )


@pytest.fixture
def client(cfg):
    app = create_app(cfg, start_scheduler=False)
    with TestClient(app) as c:
        yield c


@pytest.fixture
def ntfy_calls():
    """Fängt alle Anfragen an ntfy ab."""
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={"id": "abc"})

    notify.transport = httpx.MockTransport(handler)
    yield calls
    notify.transport = None
