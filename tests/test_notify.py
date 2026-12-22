import json

import httpx

from app import notify


def test_test_push_posts_json_to_ntfy(client, ntfy_calls):
    r = client.post("/einstellungen/test-push")
    assert r.status_code == 200
    assert "Test-Push gesendet" in r.text
    assert len(ntfy_calls) == 1
    req = ntfy_calls[0]
    assert str(req.url) == "https://ntfy.example.org"
    payload = json.loads(req.content)
    assert payload["topic"] == "homelab"
    assert payload["title"] == "Moni: Test-Push"
    assert "authorization" not in req.headers  # kein Token gesetzt


def test_topic_from_ui_overrides_env(client, ntfy_calls):
    body = client.get("/api/v1/settings").json()
    body["ntfy"]["topic"] = "anderes-topic"
    client.put("/api/v1/settings", json=body)
    client.post("/api/v1/notifications/test")
    assert json.loads(ntfy_calls[0].content)["topic"] == "anderes-topic"


def test_failed_push_is_logged(client):
    notify.transport = httpx.MockTransport(lambda req: httpx.Response(403, text="forbidden"))
    try:
        r = client.post("/einstellungen/test-push")
    finally:
        notify.transport = None
    assert "HTTP 403" in r.text
    log = client.get("/api/v1/notifications").json()
    assert log[0]["ok"] is False
    assert "403" in log[0]["error"]
    assert "Fehler" in client.get("/pushes").text


def test_report_now_sends_even_if_empty(client, ntfy_calls, full_report):
    r = client.post("/einstellungen/bericht-senden")
    assert "Sammelbericht gesendet" in r.text
    payload = json.loads(ntfy_calls[0].content)
    assert payload["title"].startswith("Sammelbericht ")
    assert payload["priority"] == 3


def test_scheduled_empty_report_is_skipped(client, ntfy_calls, cfg):
    import asyncio

    from app.scheduler import run_daily_report

    assert asyncio.run(run_daily_report(cfg)) is None
    assert ntfy_calls == []


def test_invalid_server_address_is_a_failed_push(client):
    """Tippfehler im Port: Meldung statt HTTP 500, und spätere Auswertungen laufen weiter."""
    r = client.post("/einrichtung/ntfy", data={"ntfy.url": "https://ntfy.example.org:80a", "ntfy.topic": "t"})
    assert r.status_code == 200 and "ntfy nicht erreichbar" in r.text
    assert client.post("/einstellungen/test-push").status_code == 200
    assert client.get("/api/v1/notifications").json()[0]["ok"] is False
