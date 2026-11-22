"""Tägliches Aufräumen, damit die Datenbank im Dauerbetrieb klein bleibt.

Der Melde-Status (NotificationState) bleibt erhalten – sonst würden alte Funde erneut gemeldet.
"""

import logging
from datetime import timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.models import Container, HostCVE, ImageScan, NotificationLog, utcnow

log = logging.getLogger(__name__)

KEEP_LOG_DAYS = 180
KEEP_RESOLVED_DAYS = 365
KEEP_SCAN_DAYS = 45


def cleanup(session: Session) -> dict[str, int]:
    now = utcnow()
    result = {}
    result["pushes"] = session.execute(
        delete(NotificationLog).where(NotificationLog.created_at < now - timedelta(days=KEEP_LOG_DAYS))
    ).rowcount
    result["resolved_cves"] = session.execute(
        delete(HostCVE).where(HostCVE.resolved_at.is_not(None),
                              HostCVE.resolved_at < now - timedelta(days=KEEP_RESOLVED_DAYS))
    ).rowcount
    # Scans, die kein Container mehr braucht und die alt sind
    in_use = set()
    for c in session.scalars(select(Container)):
        for digest in (c.current_digest, c.new_digest):
            if digest:
                in_use.add(f"{c.repo}@{digest}")
        in_use.add(c.image)
    old = session.scalars(select(ImageScan).where(ImageScan.scanned_at < now - timedelta(days=KEEP_SCAN_DAYS))).all()
    stale = [s for s in old if s.ref not in in_use]
    for s in stale:
        session.delete(s)
    result["scans"] = len(stale)
    session.commit()
    if any(result.values()):
        log.info("Aufgeräumt: %s", result)
    return result
