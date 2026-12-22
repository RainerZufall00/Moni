"""Dockhand abfragen (nur GET) und Container-Updates mit Trivy bewerten.

Genutzte Endpunkte (Dockhand-API, Admin-Token eines eigenen Benutzers):

- ``GET /api/environments``                        – Umgebungen (lokal, Hawser-Agents)
- ``GET /api/containers?env=ID``                   – Container mit Image (Tag), Labels, ggf. Image-ID
- ``GET /api/containers/pending-updates?env=ID``   – Container mit neuem Image (``hasImageUpdate``)
- ``GET /api/images?env=ID``                       – Images mit RepoDigests/RepoTags (für das laufende Image)

Digest des laufenden Images, in dieser Reihenfolge: Pending-Update-Eintrag, Container-Eintrag,
Image-Liste (über Image-ID oder Tag), Digest im Image-Namen. Fehlt er, scannt Trivy das Image
über seinen Tag – ohne gemeldetes Update ist das genau das laufende Image – und merkt sich den
Digest für den späteren Vergleich (``digest_source = "tag"``).

Die Pangolin-Stufe eines Containers übernimmt Moni aus Pangolin-Docker-Labels
(``pangolin.public-resources.*`` / ``pangolin.private-resources.*``), solange sie nicht von Hand
gesetzt wurde.

Die Antworten werden bewusst tolerant gelesen (verschiedene Schreibweisen der Felder);
welche Felder deine Dockhand-Version liefert, zeigt die Diagnose auf der Container-Seite.
"""

import logging
from datetime import datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import trivy
from app.config import Config
from app.models import Container, ContainerCVE, FeedStatus, utcnow
from app.i18n import _

FEED_NAME = "dockhand"
MISSING_GRACE = timedelta(days=7)

log = logging.getLogger(__name__)

# In Tests ersetzbar
transport: httpx.BaseTransport | None = None


class DockhandError(Exception):
    pass


# ---------------------------------------------------------------------------
# Tolerantes Lesen
# ---------------------------------------------------------------------------


def pick(d: Any, *names: str, default: Any = "") -> Any:
    if not isinstance(d, dict):
        return default
    lower = {k.lower(): v for k, v in d.items()}
    for name in names:
        if name in d and d[name] not in (None, ""):
            return d[name]
        v = lower.get(name.lower())
        if v not in (None, ""):
            return v
    return default


def as_list(data: Any, *keys: str) -> list:
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in (*keys, "data", "items", "results"):
            if isinstance(data.get(key), list):
                return data[key]
        # {id: {...}} → Liste
        if data and all(isinstance(v, dict) for v in data.values()):
            return [{"id": k, **v} for k, v in data.items()]
    return []


def container_name(c: dict) -> str:
    name = pick(c, "name", "containerName", "Name")
    if not name:
        names = pick(c, "Names", "names", default=[])
        name = names[0] if isinstance(names, list) and names else ""
    return str(name).lstrip("/")


def digest_from(value: Any, repo: str = "") -> str:
    """Digest aus 'repo@sha256:…', 'sha256:…' oder einer Liste solcher Werte."""
    values = value if isinstance(value, list) else [value]
    best = ""
    for v in values:
        if not isinstance(v, str) or "sha256:" not in v:
            continue
        ref, _sep, digest = v.rpartition("@")
        digest = digest if digest.startswith("sha256:") else v[v.index("sha256:"):]
        if not repo or not ref or ref == repo or ref.endswith("/" + repo) or repo.endswith("/" + ref):
            return digest
        best = best or digest
    return best


def canonical_ref(ref: str) -> str:
    """Image-Referenz vereinheitlichen: nginx → docker.io/library/nginx:latest."""
    ref = ref.split("@", 1)[0].strip()
    if not ref or ref.startswith("sha256:"):
        return ""
    first, _sep, rest = ref.partition("/")
    if not rest or ("." not in first and ":" not in first and first != "localhost"):
        ref = f"docker.io/{ref}"
        first, _sep, rest = ref.partition("/")
    if first in ("index.docker.io", "registry-1.docker.io"):
        first, ref = "docker.io", f"docker.io/{rest}"
    if first == "docker.io" and "/" not in rest:
        ref = f"docker.io/library/{rest}"
    if ":" not in ref.rsplit("/", 1)[-1]:
        ref += ":latest"
    return ref


def _labels(raw: Any) -> dict[str, str]:
    if isinstance(raw, dict):
        return {str(k).lower(): str(v) for k, v in raw.items()}
    if isinstance(raw, list):  # ["key=value", …]
        return {str(i).split("=", 1)[0].lower(): (str(i).split("=", 1) + [""])[1] for i in raw}
    return {}


def stage_from_labels(raw: Any) -> int | None:
    """Pangolin-Stufe aus Docker-Labels (Pangolin-Blueprints): öffentliche Ressource → 1,
    mit Anmeldung (SSO, PIN, Passwort …) → 2, private Ressource → 3. Ohne Labels: None."""
    labels = _labels(raw)
    public = {k: v for k, v in labels.items()
              if k.startswith(("pangolin.public-resources.", "pangolin.proxy-resources."))}
    if public:
        auth = any(".auth." in k and v.strip().lower() not in ("", "false", "0", "no") for k, v in public.items())
        return 2 if auth else 1
    if any(k.startswith(("pangolin.private-resources.", "pangolin.client-resources.")) for k in labels):
        return 3
    return None


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------


def client(cfg: Config, timeout: float = 60) -> httpx.Client:
    token = cfg.dockhand_token.get_secret_value()
    return httpx.Client(
        base_url=cfg.dockhand_url.rstrip("/"),
        headers={cfg.dockhand_auth_header: f"{cfg.dockhand_auth_prefix}{token}", "Accept": "application/json"},
        verify=cfg.dockhand_verify_tls,
        timeout=timeout,
        transport=transport,
    )


def _get(c: httpx.Client, path: str, params: dict | None = None) -> Any:
    try:
        resp = c.get(path, params=params)
    except httpx.HTTPError as exc:
        raise DockhandError(_("Dockhand nicht erreichbar: {error}").format(error=exc)) from exc
    if resp.status_code in (401, 403):
        raise DockhandError(_("HTTP {code} bei {path}: Token ungültig oder ohne Rechte").format(code=resp.status_code, path=path))
    if not resp.is_success:
        raise DockhandError(_("HTTP {code} bei {path}: {text}").format(code=resp.status_code, path=path, text=resp.text[:200]))
    try:
        return resp.json()
    except ValueError as exc:
        raise DockhandError(_("Keine JSON-Antwort von {path} – stimmt MONI_DOCKHAND_URL?").format(path=path)) from exc


def fetch_env(c: httpx.Client, env_id: str) -> tuple[list[dict], list[dict], list[dict], str]:
    params = {"env": env_id}
    containers = as_list(_get(c, "/api/containers", params), "containers")
    pending = as_list(_get(c, "/api/containers/pending-updates", params), "updates", "pending", "containers")
    images_error = ""
    try:
        images = as_list(_get(c, "/api/images", params), "images")
    except DockhandError as exc:
        log.info("Dockhand: Images für %s nicht abrufbar (%s) – laufender Digest ggf. unbekannt", env_id, exc)
        images, images_error = [], str(exc)[:120]
    return containers, pending, images, images_error


# ---------------------------------------------------------------------------
# Abgleich
# ---------------------------------------------------------------------------


def _upsert(session: Session, env_id: str, env_name: str, containers: list[dict], pending: list[dict],
            images: list[dict], images_error: str = "") -> set[int]:
    now = utcnow()
    image_digests, tag_digests = {}, {}
    for img in images:
        digests = pick(img, "RepoDigests", "repoDigests", "digests", "digest", default=[])
        iid = str(pick(img, "Id", "id", "imageId"))
        if iid:
            image_digests[iid] = digests
        tags = pick(img, "RepoTags", "repoTags", "tags", "tag", default=[])
        for tag in ([tags] if isinstance(tags, str) else tags if isinstance(tags, list) else []):
            if isinstance(tag, str) and canonical_ref(tag):
                tag_digests[canonical_ref(tag)] = digests
    # Diagnose: welche Felder die Image-Liste liefert
    if images_error:
        image_diag = [f"images: Fehler – {images_error}"]
    elif images:
        image_diag = [f"images.{k}" for k in sorted(images[0].keys())] if isinstance(images[0], dict) else []
    else:
        image_diag = ["images: leer"]

    pend_by_id, pend_by_name = {}, {}
    for p in pending:
        flag = pick(p, "hasImageUpdate", "hasUpdate", "updateAvailable", default=True)
        if flag in (False, "false", 0):
            continue
        cid = str(pick(p, "containerId", "id", "Id"))
        if cid:
            pend_by_id[cid] = p
        name = container_name(p)
        if name:
            pend_by_name[name] = p

    existing = {c.name: c for c in session.scalars(select(Container).where(Container.env_id == env_id))}
    seen: set[int] = set()
    for raw in containers:
        name = container_name(raw)
        if not name:
            continue
        row = existing.get(name)
        if row is None:
            row = Container(env_id=env_id, name=name)
            session.add(row)
        cid = str(pick(raw, "id", "Id", "containerId"))
        p = pend_by_id.get(cid) or pend_by_name.get(name)
        prev_image, was_update, prev_digest = row.image, bool(row.has_update), row.current_digest
        row.env_name = env_name
        row.image = str(pick(raw, "image", "Image", "imageName", "imageRef") or (pick(p, "image", "imageName") if p else ""))
        if prev_image and row.image != prev_image:
            row.scanned_at = None  # anderes Image (z. B. jetzt aus einer Registry) → gleich neu scannen
        row.state = str(pick(raw, "state", "State", "status", "Status"))[:32]
        row.image_id = str(pick(raw, "imageId", "ImageID", "image_id"))
        row.last_seen_at = now
        row.missing_since = None
        if row.stage_source != "user":
            stage = stage_from_labels(pick(raw, "labels", "Labels", default={}))
            if stage:
                row.stage, row.stage_source = stage, "labels"
        repo = row.repo
        current = ""
        if p:
            current = digest_from(pick(p, "currentDigest", "currentImageDigest", "repoDigest", "currentRepoDigest",
                                       "localDigest", default=""), repo)
        current = current or digest_from(pick(raw, "RepoDigests", "repoDigests", "imageDigest", "digest", default=[]), repo)
        current = current or digest_from(image_digests.get(row.image_id, []), repo)
        current = current or digest_from(tag_digests.get(canonical_ref(row.image), []), repo)
        current = current or (digest_from(row.image) if "@sha256:" in row.image else "")
        if current:
            row.current_digest, row.digest_source = current, "api"
        elif row.digest_source == "tag" and row.image == prev_image and not (was_update and not p):
            current = row.current_digest  # per Tag-Scan gelernt, Image unverändert
        else:  # unbekannt – oder das Update wurde eingespielt: beim nächsten Scan neu lernen
            row.current_digest, row.digest_source = "", ""
        if (prev_digest and current and current != prev_digest) or (was_update and not p):
            # Anderes Image läuft (Update eingespielt, eigenes Image neu gebaut): sofort neu scannen,
            # statt die Lücken des alten Images bis zum nächsten regulären Scan stehen zu lassen
            row.scanned_at = None
        if p:
            new = digest_from(pick(p, "newDigest", "latestDigest", "newImageDigest", "remoteDigest", "newerVersion",
                                   "registryDigest", default=""), repo)
            has_update = not (new and current and new == current)
            if has_update and (not row.has_update or (new and new != row.new_digest)):
                row.update_seen_at = now  # neues Image entdeckt
                row.scanned_at = None  # gleich vergleichen, nicht erst im nächsten Scan-Fenster
            row.has_update = has_update
            row.new_digest = new
        else:
            row.has_update, row.new_digest, row.update_seen_at = False, "", None
        keys = sorted(set(raw.keys()) | ({f"pending.{k}" for k in p.keys()} if p else set()))
        row.raw_keys = (keys + image_diag)[:100]
        session.flush()
        seen.add(row.id)

    for row in existing.values():
        if row.id not in seen:
            _mark_missing(session, row, now)
    return seen


def _mark_missing(session: Session, row: Container, now: datetime) -> None:
    """Fehlt in dieser Abfrage – z. B. während eines Redeploys. Erst nach einer Woche löschen,
    damit Einstufung und „Eigenes Image“ einen Neustart überstehen."""
    if row.missing_since is None:
        row.missing_since = now
    elif now - row.missing_since > MISSING_GRACE:
        from app.rules import forget_subject

        forget_subject(session, f"ctr:{row.id}")
        session.delete(row)


def _store_cves(container: Container, fixed: list[dict], added: list[dict], remaining: list[dict]) -> None:
    previous = {(c.cve, c.pkg): c for c in container.cves}
    rows: list[ContainerCVE] = []
    for status, items in (("fixed", fixed), ("new", added), ("open", remaining)):
        for v in items:
            row = previous.get((v["cve"], v["pkg"]))
            if row is None:
                row = ContainerCVE(cve=v["cve"], pkg=v["pkg"], first_seen=utcnow())
            row.status = status
            row.severity = v["severity"]
            row.cvss = v["cvss"]
            row.installed = v["installed"]
            row.fixed_version = v["fixed"]
            row.title = v["title"]
            rows.append(row)
    container.cves = rows


# Unveränderte fremde Images: neue Lücken zählen erst, wenn ein neues Image sie behebt – wöchentlich
# reicht. Eigene Images (watch_all) bei jeder Abfrage, weil dort jede neue Lücke zählt; dank des
# Trivy-Caches (Schichten bereits analysiert) kostet das kaum mehr als ein Abgleich.
OTHER_RESCAN = timedelta(days=7)


def own_rescan(session: Session) -> timedelta:
    """Abstand für eigene Images: das Abfrage-Intervall (etwas kürzer, damit jede Abfrage scannt)."""
    from app.settings import load_settings

    return timedelta(hours=load_settings(session).schedule.poll_interval_hours) - timedelta(minutes=30)


def scan_container(session: Session, cfg: Config, container: Container, own_age: timedelta | None = None) -> bool:
    """Image(s) des Containers scannen bzw. aus dem Cache bewerten. False = nichts zu scannen."""
    own_age = own_age or own_rescan(session)
    repo = container.repo
    if container.has_update:
        new_ref = f"{repo}@{container.new_digest}" if container.new_digest else container.image
        new = trivy.scan(session, cfg, new_ref, timedelta(days=30) if container.new_digest else timedelta(hours=20))
        if not container.current_digest:
            container.scan_error = _("Digest des laufenden Images unbekannt – Vergleich nicht möglich. "
                                     "Angezeigt wird nur, was im neuen Image offen bleibt.")
            _store_cves(container, [], [], new.vulns if not new.error else [])
        else:
            old = trivy.scan(session, cfg, f"{repo}@{container.current_digest}", timedelta(days=30))
            if old.error or new.error:
                container.scan_error = old.error or new.error
            else:
                container.scan_error = None
                if new.digest and new.digest == container.current_digest:
                    container.has_update = False  # Registry hat nichts Neueres
                    _store_cves(container, [], [], old.vulns)
                else:
                    _store_cves(container, *trivy.compare(old.vulns, new.vulns))
                    container.new_digest = container.new_digest or new.digest
    elif container.current_digest and container.digest_source == "api":
        # Eigene Images bei jeder Abfrage (neue CVEs in unveränderten Abhängigkeiten), sonst wöchentlich
        cur = trivy.scan(session, cfg, f"{repo}@{container.current_digest}",
                         own_age if container.watch_all else OTHER_RESCAN)
        container.scan_error = cur.error
        if not cur.error:
            _store_cves(container, [], [], cur.vulns)
    elif canonical_ref(container.image):
        # Kein Update gemeldet → der Tag zeigt auf das laufende Image. Digest dabei merken,
        # damit beim nächsten Update alt gegen neu verglichen werden kann.
        cur = trivy.scan(session, cfg, container.image, own_age if container.watch_all else timedelta(days=3))
        container.scan_error = cur.error
        if not cur.error:
            if cur.digest:
                container.current_digest, container.digest_source = cur.digest, "tag"
            _store_cves(container, [], [], cur.vulns)
    else:
        container.scan_error = _("Weder Digest noch Tag des laufenden Images bekannt – kein Scan.")
        return False
    container.scanned_at = utcnow()
    session.commit()
    return True


def poll(session: Session, cfg: Config) -> list[str]:
    """Dockhand abfragen und fällige Images scannen. Gibt Fehlermeldungen zurück."""
    if not cfg.dockhand_configured:
        return [_("Dockhand ist nicht konfiguriert")]
    errors = _poll(session, cfg)
    status = session.get(FeedStatus, FEED_NAME) or FeedStatus(name=FEED_NAME)
    session.add(status)
    status.checked_at = utcnow()
    status.error = "; ".join(errors)[:500] or None
    if not errors:
        status.updated_at = status.checked_at
    status.entries = len(session.scalars(select(Container.id)).all())
    session.commit()
    for err in errors:
        log.warning("Dockhand: %s", err)
    return errors


def _poll(session: Session, cfg: Config) -> list[str]:
    errors: list[str] = []
    known: set[str] = set()
    try:
        with client(cfg) as c:
            envs = as_list(_get(c, "/api/environments"), "environments")
            for env in envs:
                env_id = str(pick(env, "id", "Id", "envId"))
                env_name = str(pick(env, "name", "Name", default=env_id))
                if not env_id:
                    continue
                known.add(env_id)
                try:
                    _upsert(session, env_id, env_name, *fetch_env(c, env_id))
                    session.commit()
                except DockhandError as exc:
                    session.rollback()
                    errors.append(f"{env_name}: {exc}")
    except DockhandError as exc:
        session.rollback()
        errors.append(str(exc))
        return errors

    if known:  # Umgebung in Dockhand gelöscht: ihre Container gelten als fehlend
        for row in session.scalars(select(Container).where(Container.env_id.not_in(known))):
            _mark_missing(session, row, utcnow())
        session.commit()

    # Scans: Container mit Update zuerst, dann eigene Images, dann die übrigen (öffentlichere Stufe zuerst).
    # Zuletzt fehlgeschlagene kommen ans Ende, sonst brauchen sie das Budget bei jedem Lauf auf.
    budget = cfg.scans_per_run
    own_age = own_rescan(session)
    todo = session.scalars(select(Container).where(Container.missing_since.is_(None))
                           .order_by(Container.scan_error.is_not(None), Container.has_update.desc(), Container.watch_all.desc(),
                                     Container.stage, Container.name)).all()
    for container in todo:
        if budget <= 0:
            break
        window = own_age if container.watch_all else timedelta(hours=20) if container.has_update else OTHER_RESCAN
        fresh = container.scanned_at and utcnow() - container.scanned_at < window
        # Fehler (z. B. fehlender Registry-Zugang) beim nächsten Lauf neu – außer bei nur lokal
        # gebauten Images: die bleiben unauffindbar, bis sich das Image ändert
        retry = container.scan_error and not container.scan_error.startswith(trivy.LOCAL_ONLY_MARKERS)
        if fresh and not retry:
            continue
        if scan_container(session, cfg, container, own_age):
            budget -= 2 if container.has_update else 1
    return errors
