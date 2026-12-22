"""GitHub-Repositories: Lockfiles holen, im Scanner prüfen, melden."""

import asyncio
import base64
import json

import httpx
import pytest

from app import connections, repos, rules, trivy
from app.db import session_factory
from app.models import Repo

RESOLVED = json.dumps({"pins": [{"identity": "swift-nio-http2", "kind": "remoteSourceControl",
                                 "location": "https://github.com/apple/swift-nio-http2.git",
                                 "state": {"revision": "x", "version": "1.19.0"}}], "version": 2})
TREE = [
    {"path": "App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved", "type": "blob", "sha": "b1", "size": 300},
    {"path": "Podfile.lock", "type": "blob", "sha": "b2", "size": 40},
    {"path": "Pods/Other/Podfile.lock", "type": "blob", "sha": "b3", "size": 40},  # vendored → ausgelassen
    {"path": "README.md", "type": "blob", "sha": "b4", "size": 10},
]
BLOBS = {"b1": RESOLVED, "b2": "PODS:\n  - AFNetworking (2.5.1)\n"}
REPORT = {"Results": [
    {"Target": "App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved", "Type": "swift",
     "Packages": [{"Name": "github.com/apple/swift-nio-http2"}],
     "Vulnerabilities": [{"VulnerabilityID": "CVE-2022-24666", "PkgName": "github.com/apple/swift-nio-http2",
                          "InstalledVersion": "1.19.0", "FixedVersion": "1.19.2", "Severity": "CRITICAL",
                          "Title": "HTTP/2 DoS", "CVSS": {"ghsa": {"V3Score": 9.1}}}]},
    {"Target": "Podfile.lock", "Type": "cocoapods", "Packages": [{"Name": "AFNetworking"}]},
]}


def github(request: httpx.Request) -> httpx.Response:
    if request.headers.get("authorization") != "Bearer github_pat_ok":
        return httpx.Response(401)
    p = request.url.path
    if p == "/user/repos":
        return httpx.Response(200, json=[{"full_name": "me/ios-app", "private": True, "default_branch": "main",
                                          "language": "Swift", "pushed_at": "2026-11-20T10:00:00Z"}])
    if p == "/repos/me/ios-app":
        return httpx.Response(200, json={"default_branch": "main", "private": True})
    if p == "/repos/me/ios-app/commits/main":
        return httpx.Response(200, json={"sha": "abc1234567"})
    if p == "/repos/me/ios-app/git/trees/abc1234567":
        return httpx.Response(200, json={"tree": TREE})
    if p.startswith("/repos/me/ios-app/git/blobs/"):
        return httpx.Response(200, json={"content": base64.b64encode(BLOBS[p.rsplit("/", 1)[1]].encode()).decode()})
    return httpx.Response(404)


@pytest.fixture
def gh(cfg, client, monkeypatch):
    repos.transport = httpx.MockTransport(github)
    sent = []
    monkeypatch.setattr(trivy, "run_trivy_files", lambda _cfg, files: sent.append(files) or REPORT)
    yield sent
    repos.transport = None


def test_setup_select_and_scan(gh, cfg, client, ntfy_calls):
    page = client.get("/einrichtung/github").text
    assert "Contents: Read-only" in page and "Erst den Token speichern" in page
    r = client.post("/einrichtung/github", data={"github.token": "github_pat_ok"})
    assert r.headers.get("hx-refresh") == "true"  # Seite neu laden → Auswahl erscheint
    page = client.get("/einrichtung/github").text
    assert 'value="me/ios-app"' in page and "privat" in page
    r = client.post("/einrichtung/github", data={"github.repos_sent": "1", "github.repos": "me/ios-app"})
    assert "1 Repositories lesbar" in r.text and "1 ausgewählt" in r.text
    with session_factory()() as s:
        conn = connections.load(s, cfg)
        assert conn.github.repos == ["me/ios-app"] and conn.github.token == "github_pat_ok"
        eff = connections.effective_config(s, cfg)
        assert repos.poll(s, eff, conn.github.repos) == []
        repo = s.query(Repo).one()
        assert repo.files == ["App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved", "Podfile.lock"]
        assert repo.ecosystems == {"swift": 1, "cocoapods": 1} and repo.commit_sha == "abc1234567"
        assert [(c.cve, c.fixed_version) for c in repo.cves] == [("CVE-2022-24666", "1.19.2")]
        assert "Pods/Other/Podfile.lock" not in gh[-1]
        f = [f for f in rules.all_findings(s) if f.kind == "repo"]
        assert f and f[0].fix == "github.com/apple/swift-nio-http2 → 1.19.2"
        asyncio.run(rules.evaluate(s, cfg))
        n = len(gh)
        repos.poll(s, eff, conn.github.repos)  # gleicher Commit, frisch → kein neuer Scan
        assert len(gh) == n
    pushes = [json.loads(c.content) for c in ntfy_calls if "Abhängigkeiten" in json.loads(c.content)["title"]]
    assert len(pushes) == 1 and pushes[0]["title"].startswith("me/ios-app: 1 Lücke")
    assert "neu bauen" in pushes[0]["message"]

    rid = repo.id
    listing = client.get("/repos").text
    assert "me/ios-app" in listing and "1 krit." in listing and "ohne Lücken-Daten" in listing
    detail = client.get(f"/repos/{rid}").text
    assert "CVE-2022-24666" in detail and "1.19.0 → 1.19.2" in detail and "keine Lücken-Datenbank" in detail


def test_bad_token_and_deselect(gh, cfg, client):
    r = client.post("/einrichtung/github", data={"github.token": "github_pat_falsch"})
    assert "noch nicht geklappt" in r.text and "Contents: Read-only" in r.text
    with session_factory()() as s:
        s.add(Repo(full_name="me/old"))
        s.commit()
        cfg.github_token = __import__("pydantic").SecretStr("github_pat_ok")
        repos.poll(s, cfg, ["me/ios-app"])
        assert [r.full_name for r in s.query(Repo)] == ["me/ios-app"]  # abgewähltes entfernt


def test_deselecting_all_repos_removes_them(client, cfg):
    from pydantic import SecretStr

    from app.models import NotificationState, RepoCVE

    with session_factory()() as s:
        repo = Repo(full_name="me/app")
        repo.cves = [RepoCVE(cve="CVE-2024-1111", pkg="x", fixed_version="2", severity="CRITICAL")]
        s.add(repo)
        s.flush()
        s.add(NotificationState(subject=f"repo:{repo.id}", item="CVE-2024-1111", level="repo"))
        s.commit()
        repos.poll(s, cfg, [])  # kein Token (z. B. Secret gerade nicht lesbar): nichts wegwerfen
        assert len(repos.repo_findings(s)) == 1
        repos.poll(s, cfg.model_copy(update={"github_token": SecretStr("t")}), [])
    with session_factory()() as s:
        assert repos.repo_findings(s) == [] and s.query(NotificationState).count() == 0
