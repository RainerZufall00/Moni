"""Ubuntu-Hosts: welche CVEs ein ausstehendes Update behebt – über OSV.dev (Daten von Canonical).

Der Debian Security Tracker kennt keine Ubuntu-Releases. Für Ubuntu fragt Moni deshalb OSV.dev,
das die Ubuntu-Sicherheitsdaten (ubuntu-security-notices) enthält: Für jedes Quellpaket in einer
Batch-Anfrage, welche Ubuntu-Lücken die installierte und welche die neue Version noch haben.

    behoben = offen in der installierten Version − offen in der neuen Version

Lücken ohne Fix stehen in beiden Listen und zählen damit nicht (wie bei Debian). Priorität
(critical … negligible) und genaue Fix-Version kommen aus dem Datensatz der Lücke; die
Abfrage läuft nur für neu gefundene CVEs und mit Zeitbudget, damit ein Push nicht hängt.
"""

import logging
import re
import time

import httpx

from app.models import Host, HostCVE
from app.i18n import _

log = logging.getLogger(__name__)

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{id}"
BATCH_SIZE = 500  # OSV erlaubt bis 1000 Anfragen je Batch
DETAIL_BUDGET = 20.0  # Sekunden für Detail-Abfragen je Host und Lauf
PRIORITIES = ("critical", "high", "medium", "low", "negligible")

_PRETTY = re.compile(r"^Ubuntu (\d{2}\.\d{2})(?:\.\d+)?(?: (LTS))?\b", re.I)

# In Tests ersetzbar
transport: httpx.BaseTransport | None = None


class OsvError(Exception):
    pass


def ecosystem(host: Host) -> str | None:
    """'Ubuntu 22.04.5 LTS' → 'Ubuntu:22.04:LTS', 'Ubuntu 25.10' → 'Ubuntu:25.10', sonst None."""
    m = _PRETTY.match(host.os_pretty or "")
    if not m:
        return None
    return f"Ubuntu:{m.group(1)}:LTS" if m.group(2) else f"Ubuntu:{m.group(1)}"


def is_ubuntu(host: Host) -> bool:
    return ecosystem(host) is not None


def _pro(eco: str) -> str:
    """Updates aus Ubuntu Pro (ESM, Version mit '+esm') stehen in eigenem Ökosystem."""
    return eco.replace("Ubuntu:", "Ubuntu:Pro:", 1)


_META_VERSION = re.compile(r"(\d+\.\d+\.\d+)\.(\d+)\.\d+(~.*)?")


def _kernel_version(version: str) -> str:
    """``linux-meta`` zählt bis Ubuntu 22.04 anders (5.15.0.217.182) als ``linux`` (5.15.0-217.227).

    Gleich ist nur die Nummer 217; der Rest wird so gewählt, dass dieser Stand als enthalten gilt.
    """
    m = _META_VERSION.fullmatch(version)
    return f"{m.group(1)}-{m.group(2)}.99999{m.group(3) or ''}" if m else version


def _client(timeout: float = 30) -> httpx.Client:
    return httpx.Client(transport=transport, timeout=timeout, headers={"User-Agent": "moni-homelab-dashboard"})


def _batch(c: httpx.Client, queries: list[dict]) -> list[set[str]]:
    """IDs der Lücken je Anfrage (mit Folgeseiten)."""
    out: list[set[str]] = [set() for _q in queries]
    pending = list(range(len(queries)))
    tokens: dict[int, str] = {}
    for _round in range(20):  # Schutz vor endlosen Folgeseiten
        if not pending:
            break
        nxt: list[int] = []
        for start in range(0, len(pending), BATCH_SIZE):
            idx = pending[start:start + BATCH_SIZE]
            body = {"queries": [{**queries[i], **({"page_token": tokens[i]} if i in tokens else {})} for i in idx]}
            try:
                resp = c.post(OSV_BATCH, json=body)
                resp.raise_for_status()
                results = resp.json().get("results") or []
            except (httpx.HTTPError, ValueError) as exc:
                raise OsvError(_("OSV.dev nicht erreichbar: {error}").format(error=exc)) from exc
            if len(results) != len(idx):
                raise OsvError(_("OSV.dev: unerwartete Antwort"))
            for i, res in zip(idx, results):
                out[i].update(v["id"] for v in res.get("vulns") or [] if v.get("id"))
                if res.get("next_page_token"):
                    tokens[i] = res["next_page_token"]
                    nxt.append(i)
        pending = nxt
    return out


def _details(c: httpx.Client, vuln_id: str, eco: str, source: str, installed: str,
             candidate: str) -> tuple[str, str] | None:
    """(Priorität, Fix-Version) aus dem OSV-Datensatz, unbekannt = leer; None bei Fehler."""
    from app.debian import vercmp

    try:
        resp = c.get(OSV_VULN.format(id=vuln_id))
        resp.raise_for_status()
        data = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        log.info("OSV-Details zu %s nicht abrufbar: %s", vuln_id, exc)
        return None
    priority = next((str(s.get("score", "")).lower() for s in data.get("severity") or []
                     if s.get("type") == "Ubuntu"), "")
    fixed = ""
    for aff in data.get("affected") or []:
        pkg = aff.get("package") or {}
        if pkg.get("ecosystem") != eco or pkg.get("name") != source:
            continue
        for rng in aff.get("ranges") or []:
            for event in rng.get("events") or []:
                f = event.get("fixed")
                try:
                    if f and vercmp(installed, f) < 0 and vercmp(f, candidate) <= 0:
                        fixed = f
                except ValueError:
                    continue
    return (priority if priority in PRIORITIES else ""), fixed


def fixed_cves(host: Host, existing: dict[tuple[str, str], HostCVE] | None = None) -> list:
    """Alle CVEs, die die ausstehenden Updates dieses Ubuntu-Hosts beheben."""
    from app.debian import FixedCVE

    eco = ecosystem(host)
    shown = {}  # Version für den Vergleich → Version laut Paket
    items = set()
    for p in host.packages:
        if p.tracked and p.installed and p.candidate:
            inst, cand = p.installed, p.candidate
            if p.source.split("-")[0] == "linux":
                inst, cand = _kernel_version(inst), _kernel_version(cand)
            shown[cand] = p.candidate
            items.add((p.source, inst, cand))
    items = sorted(items)
    if not eco or not items:
        return []
    ecos = [_pro(eco) if "+esm" in cand else eco for _s, _i, cand in items]
    queries: list[dict] = []
    for (src, inst, cand), e in zip(items, ecos):
        queries.append({"package": {"name": src, "ecosystem": e}, "version": inst})
        queries.append({"package": {"name": src, "ecosystem": e}, "version": cand})

    existing = existing or {}
    out: dict[tuple[str, str], FixedCVE] = {}
    with _client() as c:
        results = _batch(c, queries)
        deadline = time.monotonic() + DETAIL_BUDGET
        for n, ((src, inst, cand), e) in enumerate(zip(items, ecos)):
            for vid in sorted(results[2 * n] - results[2 * n + 1]):
                if not vid.startswith("UBUNTU-CVE-"):  # USN-… fasst mehrere CVEs zusammen (doppelt)
                    continue
                cve = vid.removeprefix("UBUNTU-")
                key = (cve, src)
                if key in out:
                    continue
                prev = existing.get(key)
                if prev is not None and prev.urgency:  # schon bekannt → keine neue Abfrage
                    out[key] = FixedCVE(cve, src, prev.fixed_version, prev.urgency)
                    continue
                info = _details(c, vid, e, src, inst, cand) if time.monotonic() < deadline else None
                urgency, fixed = info or ("", "")  # ohne Details: beim nächsten Lauf erneut
                out[key] = FixedCVE(cve, src, fixed or shown[cand], urgency)
    return sorted(out.values(), key=lambda f: (f.source, f.cve))

