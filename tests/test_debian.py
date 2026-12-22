import io
import json
from datetime import timedelta

import httpx
import pytest

from app import debian
from app.db import session_factory
from app.debian import fixed_cves, import_tracker, refresh_tracker, update_host_cves
from app.models import DebianFix, FeedStatus, Host, HostPackage, utcnow

# Aufbau wie https://security-tracker.debian.org/tracker/data/json
TRACKER = {
    "openssl": {
        "CVE-2026-0001": {  # behoben durch das ausstehende Update
            "description": "Pufferüberlauf", "scope": "remote",
            "releases": {
                "trixie": {"status": "resolved", "repositories": {"trixie": "3.5.1-1"},
                           "fixed_version": "3.5.1-1+deb13u1", "urgency": "high"},
                "sid": {"status": "resolved", "repositories": {"sid": "3.6.0-1"},
                        "fixed_version": "3.6.0-1", "urgency": "not yet assigned"},
            },
        },
        "CVE-2026-0002": {  # schon lange behoben
            "description": "alt", "scope": "local",
            "releases": {"trixie": {"status": "resolved", "fixed_version": "3.1.5-1", "urgency": "low"}},
        },
        "CVE-2026-0003": {  # Fix erst in einer späteren Version als dem Kandidaten
            "releases": {"trixie": {"status": "resolved", "fixed_version": "3.5.2-1", "urgency": "medium"}},
        },
        "CVE-2026-0004": {  # kein Fix
            "releases": {"trixie": {"status": "open", "urgency": "unimportant", "nodsa": "Minor issue"}},
        },
        "CVE-2026-0005": {  # nicht betroffen
            "releases": {"trixie": {"status": "resolved", "fixed_version": "0", "urgency": "unimportant"}},
        },
        "TEMP-0000000-ABCDEF": {
            "releases": {"trixie": {"status": "resolved", "fixed_version": "3.5.1-1+deb13u1", "urgency": "low"}},
        },
    },
    "glibc": {
        "CVE-2026-0100": {
            "description": "glibc", "scope": "local",
            "releases": {
                "bookworm": {"status": "resolved", "fixed_version": "2.36-9+deb12u10", "urgency": "medium"},
                "trixie": {"status": "resolved", "fixed_version": "2.41-12", "urgency": "medium"},
            },
        },
    },
}


def tracker_bytes() -> bytes:
    return json.dumps(TRACKER).encode()


@pytest.fixture
def db(client):
    with session_factory()() as session:
        yield session


def load(db):
    import_tracker(db, io.BytesIO(tracker_bytes()))
    st = debian.feed_status(db)
    st.entries = 1
    db.commit()


def make_host(db, codename="trixie", packages=()):
    host = Host(name="vps-1", token_hash="x" * 64, token_hint="mn_xxxx", os_codename=codename,
                last_seen_at=utcnow())
    host.packages = [HostPackage(name=n, source=s, installed=i, candidate=c, origin="stable-security")
                     for n, s, i, c in packages]
    db.add(host)
    db.commit()
    return host


def test_import_skips_sid_unfixed_and_not_affected(db):
    count = import_tracker(db, io.BytesIO(tracker_bytes()))
    db.commit()
    rows = {(r.source, r.release, r.cve) for r in db.query(DebianFix)}
    assert ("openssl", "trixie", "CVE-2026-0001") in rows
    assert ("openssl", "sid", "CVE-2026-0001") not in rows
    assert not any(cve in ("CVE-2026-0004", "CVE-2026-0005") for _, _, cve in rows)
    assert not any(cve.startswith("TEMP-") for _, _, cve in rows)
    assert count == len(rows) == 5


def test_fixed_by_update_only_between_installed_and_candidate(db):
    load(db)
    host = make_host(db, packages=[
        ("openssl", "openssl", "3.5.1-1", "3.5.1-1+deb13u1"),
        ("libssl3t64", "openssl", "3.5.1-1", "3.5.1-1+deb13u1"),
        ("libc6", "glibc", "2.41-11", "2.41-12"),
        ("tzdata", "tzdata", "2025b-4", "2025b-4+deb13u1"),
    ])
    found = fixed_cves(db, "trixie", host.packages)
    assert [(f.cve, f.source, f.urgency) for f in found] == [
        ("CVE-2026-0100", "glibc", "medium"),
        ("CVE-2026-0001", "openssl", "high"),
    ]


def test_release_matters(db):
    load(db)
    host = make_host(db, codename="bookworm", packages=[("libc6", "glibc", "2.36-9+deb12u9", "2.36-9+deb12u10")])
    assert [f.cve for f in fixed_cves(db, "bookworm", host.packages)] == ["CVE-2026-0100"]
    assert fixed_cves(db, "forky", host.packages) == []


def test_epoch_and_tilde_versions(db):
    db.add(DebianFix(source="openssh", release="trixie", cve="CVE-2026-0200",
                     fixed_version="1:10.0p1-7+deb13u1", urgency="high"))
    db.commit()
    pkgs = [HostPackage(name="openssh-server", source="openssh", installed="1:10.0p1-7",
                        candidate="1:10.0p1-7+deb13u1", origin="")]
    assert [f.cve for f in fixed_cves(db, "trixie", pkgs)] == ["CVE-2026-0200"]
    pkgs[0].candidate = "1:10.0p1-7~bpo1"  # ~ sortiert vor allem → kein Fix
    assert fixed_cves(db, "trixie", pkgs) == []


def test_host_cves_open_since_and_resolution(db):
    load(db)
    host = make_host(db, packages=[("openssl", "openssl", "3.5.1-1", "3.5.1-1+deb13u1")])
    t0 = utcnow() - timedelta(days=3)
    assert update_host_cves(db, host, t0) == 1
    db.commit()
    assert host.cves[0].first_seen == t0

    # nächster Push: noch offen, first_seen bleibt
    update_host_cves(db, host, utcnow())
    db.commit()
    assert host.cves[0].first_seen == t0 and host.cves[0].resolved_at is None

    # Update eingespielt: Paket verschwindet → CVE erledigt
    host.packages = []
    db.flush()
    assert update_host_cves(db, host) == 0
    db.commit()
    assert host.cves[0].resolved_at is not None


def test_refresh_downloads_and_handles_304(db):
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if request.headers.get("if-modified-since"):
            return httpx.Response(304)
        return httpx.Response(200, content=tracker_bytes(),
                              headers={"Last-Modified": "Sun, 22 Nov 2026 07:13:26 GMT"})

    debian.transport = httpx.MockTransport(handler)
    try:
        st = refresh_tracker(db)
        assert st.error is None and st.entries == 5
        assert st.last_modified.startswith("Sun, 22 Nov")
        st = refresh_tracker(db)
        assert calls[1].headers["if-modified-since"] == "Sun, 22 Nov 2026 07:13:26 GMT"
        assert st.entries == 5
    finally:
        debian.transport = None


def test_refresh_error_keeps_old_data(db):
    load(db)
    debian.transport = httpx.MockTransport(lambda r: httpx.Response(500))
    try:
        st = refresh_tracker(db, force=True)
    finally:
        debian.transport = None
    assert "500" in st.error
    assert db.query(DebianFix).count() == 5
    assert db.get(FeedStatus, debian.FEED_NAME).entries == 1


@pytest.mark.parametrize("source,expected", [
    ("linux-signed-amd64", "linux"), ("linux-signed-arm64", "linux"), ("linux-signed-6.1-amd64", "linux-6.1"),
    ("linux-signed", "linux"), ("linux-meta", "linux"), ("linux-meta-hwe-6.8", "linux-hwe-6.8"),
    ("linux-signed-aws", "linux-aws"), ("linux", "linux"), ("linux-hwe-6.8", "linux-hwe-6.8"),
    ("linux-firmware", "linux-firmware"), ("openssl", "openssl"),
])
def test_kernel_source(source, expected):
    assert debian.kernel_source(source) == expected


def test_kernel_update_reports_its_cves(client):
    """linux-image-amd64 kommt aus linux-signed-amd64, der Tracker führt Kernel-Lücken unter linux."""
    from app.db import session_factory
    from app.hosts import apply_report, build_report
    from app.models import DebianBinary, DebianFix, FeedStatus, Host

    with session_factory()() as s:
        host = Host(name="vm", stage=1, token_hash="x", token_hint="")
        s.add_all([host, FeedStatus(name=debian.FEED_NAME, entries=1),
                   DebianFix(source="linux", release="trixie", cve="CVE-2025-9", fixed_version="6.12.48-1"),
                   DebianFix(source="linux", release="trixie", cve="CVE-2025-1", fixed_version="6.12.41-1"),
                   DebianBinary(release="trixie", binary="linux-image-amd64", source="linux-signed-amd64")])
        s.commit()
        report = build_report(
            hostname="vm", kernel="", agent_version="4", os_release="VERSION_CODENAME=trixie", debian_version="13",
            reboot_required="0", reboot_pkgs="",
            upgradable="linux-image-amd64/stable-security 6.12.48-1 amd64 [upgradable from: 6.12.41-1]",
            dpkg="linux-image-amd64\tlinux-signed-amd64\t6.12.41-1")
        assert apply_report(s, host, report) == 1
        assert [(c.cve, c.source) for c in host.cves] == [("CVE-2025-9", "linux")]
        # Proxmox: Zuordnung über den Paketindex statt über den Agent
        assert debian.source_for(s, "trixie", ["linux-image-amd64"]) == {"linux-image-amd64": "linux"}
