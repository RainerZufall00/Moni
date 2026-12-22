import json

import pytest
from pydantic import ValidationError
from starlette.datastructures import FormData

from app.scheduler import REPORT_JOB, apply_schedule, create_scheduler
from app.settings import AppSettings, form_to_dict, merge_invalid, settings_from_form


def form(**pairs) -> FormData:
    items = []
    for key, value in pairs.items():
        key = key.replace("__", ".")
        if isinstance(value, list):
            items.extend((key, v) for v in value)
        else:
            items.append((key, value))
    return FormData(items)


def test_defaults_match_plan():
    s = AppSettings()
    assert s.report.time == "07:00"
    assert s.rules.kev.priority == 5
    assert s.rules.high_risk.cvss_min == 9.0
    assert s.rules.high_risk.epss_min_percent == 10.0
    assert s.rules.high_risk.stages == [1, 2]
    assert s.rules.host_stale.factor == 2.0
    assert s.schedule.poll_interval_hours == 6


def test_form_parsing_checkboxes_and_german_decimals():
    f = form(
        report__time="06:30", report__priority="2",
        rules__kev__enabled="on", rules__kev__priority="5",
        rules__high_risk__cvss_min="8,5", rules__high_risk__epss_min_percent="5",
        rules__high_risk__stages=["1", "3"], rules__high_risk__priority="4",
        schedule__feeds_time="02:15", schedule__poll_interval_hours="4", schedule__host_interval_hours="6",
    )
    s = settings_from_form(f)
    assert s.report.time == "06:30"
    assert s.report.enabled is False  # Checkbox fehlt -> aus
    assert s.rules.kev.enabled is True
    assert s.rules.high_risk.enabled is False
    assert s.rules.high_risk.cvss_min == 8.5
    assert s.rules.high_risk.stages == [1, 3]
    assert s.schedule.feeds_time == "02:15"


def test_invalid_time_rejected():
    with pytest.raises(ValidationError):
        settings_from_form(form(report__time="25:00"))


def test_merge_invalid_keeps_other_input():
    data = form_to_dict(form(report__time="99:99", report__priority="2", rules__kev__priority="3"))
    try:
        AppSettings.model_validate(data)
    except ValidationError as exc:
        locs = [tuple(e["loc"]) for e in exc.errors()]
    shown = merge_invalid(data, AppSettings(), locs)
    assert shown.report.time == "07:00"  # ungültig -> gespeicherter Wert
    assert shown.report.priority == 2  # gültig -> Eingabe bleibt
    assert shown.rules.kev.priority == 3


def test_save_settings_via_ui_reschedules_report(client, cfg):
    scheduler = create_scheduler(cfg)
    client.app.state.scheduler = scheduler
    r = client.post("/einstellungen", data={
        "report.enabled": "on", "report.time": "06:45", "report.priority": "3",
        "rules.kev.enabled": "on", "rules.kev.priority": "5",
        "rules.high_risk.cvss_min": "9", "rules.high_risk.epss_min_percent": "10",
        "rules.host_stale.factor": "2",
        "schedule.poll_interval_hours": "6", "schedule.host_interval_hours": "6", "schedule.feeds_time": "03:00",
    })
    assert r.status_code == 200
    assert "Gespeichert" in r.text
    job = scheduler.get_job(REPORT_JOB)
    assert str(job.trigger).find("hour='6'") >= 0 and str(job.trigger).find("minute='45'") >= 0

    api = client.get("/api/v1/settings").json()
    assert api["report"]["time"] == "06:45"
    assert api["rules"]["high_risk"]["enabled"] is False


def test_save_invalid_shows_errors(client):
    r = client.post("/einstellungen", data={"report.time": "7 Uhr", "schedule.feeds_time": "03:00"})
    assert r.status_code == 200
    assert "nichts wurde gespeichert" in r.text
    assert "HH:MM" in r.text
    assert client.get("/api/v1/settings").json()["report"]["time"] == "07:00"


def test_report_disabled_removes_job(cfg):
    scheduler = create_scheduler(cfg)
    apply_schedule(scheduler, cfg, AppSettings())
    assert scheduler.get_job(REPORT_JOB) is not None
    s = AppSettings()
    s.report.enabled = False
    apply_schedule(scheduler, cfg, s)
    assert scheduler.get_job(REPORT_JOB) is None


def test_api_put_settings(client):
    body = AppSettings().model_dump(mode="json")
    body["report"]["time"] = "08:10"
    r = client.put("/api/v1/settings", content=json.dumps(body), headers={"content-type": "application/json"})
    assert r.status_code == 200
    assert client.get("/api/v1/settings").json()["report"]["time"] == "08:10"


def test_api_drops_ntfy_token_when_server_changes(client, ntfy_calls):
    """Wie in der Oberfläche: Der Token gehört zum bisherigen Server und geht nie an einen anderen."""
    client.post("/einrichtung/ntfy", data={"ntfy.url": "https://ntfy.example.org", "ntfy.topic": "t",
                                           "general.ntfy_token": "tk_geheim"})
    data = client.get("/api/v1/settings").json()
    data["report"]["time"] = "06:15"  # andere Einstellung ändern: Token bleibt
    assert client.put("/api/v1/settings", json=data).status_code == 200
    client.post("/api/v1/notifications/test")
    assert ntfy_calls[-1].headers["authorization"] == "Bearer tk_geheim"

    data["ntfy"]["url"] = "https://other.example"
    assert client.put("/api/v1/settings", json=data).status_code == 200
    client.post("/api/v1/notifications/test")
    assert ntfy_calls[-1].url.host == "other.example" and "authorization" not in ntfy_calls[-1].headers
