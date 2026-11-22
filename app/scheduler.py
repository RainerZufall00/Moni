"""APScheduler-Jobs. Zeiten kommen aus den Einstellungen und werden beim
Speichern sofort neu eingeplant."""

import logging
from datetime import datetime, timedelta

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.date import DateTrigger
from apscheduler.triggers.interval import IntervalTrigger
from sqlalchemy import select

from app import debian, notify, proxmox
from app.config import Config
from app.db import session_factory
from app.models import FeedStatus, Host, utcnow
from app.report import build_daily_report
from app.settings import AppSettings, load_settings

log = logging.getLogger(__name__)

REPORT_JOB = "daily_report"
FEEDS_JOB = "feeds_refresh"
PROXMOX_JOB = "proxmox_poll"


def refresh_feeds() -> None:
    """Täglich: Debian-Tracker und (für Proxmox) die Paketindizes laden, dann die
    CVEs aller Hosts neu berechnen (später kommen KEV und EPSS dazu). Läuft im Thread-Pool."""
    with session_factory()() as session:
        status = debian.refresh_tracker(session)
        releases = {c for c in session.scalars(
            select(Host.os_codename).where(Host.kind == "proxmox", Host.os_codename != "")
        )}
        if releases:
            debian.refresh_binaries(session, releases)
        if not status.error:
            debian.recompute_all(session)


def poll_proxmox(cfg: Config) -> None:
    with session_factory()() as session:
        proxmox.poll(session, cfg)


def schedule_startup_jobs(scheduler: AsyncIOScheduler, cfg: Config) -> None:
    """Fehlen die Tracker-Daten oder sind sie älter als einen Tag, kurz nach dem Start laden."""
    with session_factory()() as session:
        status = session.get(FeedStatus, debian.FEED_NAME)
        fresh = status and status.entries and status.updated_at and utcnow() - status.updated_at < timedelta(days=1)
    soon = datetime.now(scheduler.timezone)
    if not fresh:
        scheduler.add_job(refresh_feeds, DateTrigger(run_date=soon + timedelta(seconds=15)),
                          id="feeds_startup", replace_existing=True)
    if cfg.proxmox_configured:
        scheduler.add_job(poll_proxmox, DateTrigger(run_date=soon + timedelta(seconds=45)),
                          id="proxmox_startup", args=[cfg], replace_existing=True)


def create_scheduler(cfg: Config) -> AsyncIOScheduler:
    return AsyncIOScheduler(timezone=cfg.timezone)


def apply_schedule(scheduler: AsyncIOScheduler, cfg: Config, settings: AppSettings) -> None:
    """Jobs an die aktuellen Einstellungen anpassen."""
    if settings.report.enabled:
        hour, minute = (int(x) for x in settings.report.time.split(":"))
        scheduler.add_job(
            run_daily_report,
            CronTrigger(hour=hour, minute=minute, timezone=cfg.timezone),
            id=REPORT_JOB,
            args=[cfg],
            replace_existing=True,
            misfire_grace_time=3600,
            coalesce=True,
        )
    elif scheduler.get_job(REPORT_JOB):
        scheduler.remove_job(REPORT_JOB)

    if cfg.proxmox_configured:
        scheduler.add_job(
            poll_proxmox,
            args=[cfg],
            trigger=IntervalTrigger(hours=settings.schedule.poll_interval_hours, timezone=cfg.timezone),
            id=PROXMOX_JOB,
            replace_existing=True,
            coalesce=True,
            misfire_grace_time=3600,
        )
    elif scheduler.get_job(PROXMOX_JOB):
        scheduler.remove_job(PROXMOX_JOB)

    hour, minute = (int(x) for x in settings.schedule.feeds_time.split(":"))
    scheduler.add_job(
        refresh_feeds,
        CronTrigger(hour=hour, minute=minute, timezone=cfg.timezone),
        id=FEEDS_JOB,
        replace_existing=True,
        misfire_grace_time=6 * 3600,
        coalesce=True,
    )


async def run_daily_report(cfg: Config, *, force: bool = False) -> notify.SendResult | None:
    with session_factory()() as session:
        settings = load_settings(session)
        report = build_daily_report(session, cfg)
        if report.empty and not settings.report.send_when_empty and not force:
            log.info("Sammelbericht leer – nicht gesendet")
            return None
        return await notify.send(
            session,
            notify.resolve_target(cfg, settings),
            kind="report",
            title=report.title,
            message=report.to_markdown(),
            priority=settings.report.priority,
            tags=["clipboard"],
            click=cfg.base_url or None,
        )
