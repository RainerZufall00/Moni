"""APScheduler-Jobs. Zeiten kommen aus den Einstellungen und werden beim
Speichern sofort neu eingeplant."""

import asyncio
import logging
from datetime import datetime, timedelta

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.date import DateTrigger
from apscheduler.triggers.interval import IntervalTrigger
from sqlalchemy import select

from app import debian, dockhand, enrich, homeassistant, notify, proxmox, rules, synology
from app.config import Config
from app.db import session_factory
from app.models import FeedStatus, Host, utcnow
from app.report import build_daily_report
from app.settings import AppSettings, load_settings

log = logging.getLogger(__name__)

REPORT_JOB = "daily_report"
FEEDS_JOB = "feeds_refresh"
PROXMOX_JOB = "proxmox_poll"
DOCKHAND_JOB = "dockhand_poll"
HA_JOB = "ha_poll"
SYNOLOGY_JOB = "synology_poll"
ENRICH_JOB = "enrich_new"
EVALUATE_JOB = "evaluate"
AFTER_CHANGE_JOB = "after_change"

_scheduler: AsyncIOScheduler | None = None


def refresh_feeds(cfg: Config | None = None, *, nvd: bool = True) -> None:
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
        if nvd:
            api_key = cfg.nvd_api_key.get_secret_value() if cfg else ""
            enrich.enrich_daily(session, api_key)
        else:  # manuell: schnelle Quellen sofort, CVSS danach im Hintergrund
            enrich.refresh_kev(session)
            cves = enrich.relevant_cves(session)
            if cves:
                enrich.refresh_epss(session, cves)


def enrich_new_cves(cfg: Config) -> None:
    with session_factory()() as session:
        enrich.enrich_new(session, cfg.nvd_api_key.get_secret_value())


async def evaluate_rules(cfg: Config) -> None:
    with session_factory()() as session:
        await rules.evaluate(session, cfg)


def housekeeping() -> None:
    from app.housekeeping import cleanup

    with session_factory()() as session:
        cleanup(session)


async def daily_feeds(cfg: Config) -> None:
    await asyncio.to_thread(refresh_feeds, cfg)
    await evaluate_rules(cfg)
    await asyncio.to_thread(housekeeping)


async def after_change(cfg: Config) -> None:
    """Nach einem Host-Push bzw. einer Abfrage: neue CVEs bewerten und ggf. sofort melden."""
    await asyncio.to_thread(enrich_new_cves, cfg)
    await evaluate_rules(cfg)


def trigger_after_change(cfg: Config, delay: int = 5) -> None:
    """Auswertung zeitnah anstoßen (mehrere Pushes kurz hintereinander → ein Lauf)."""
    if _scheduler is None or not _scheduler.running:
        return
    _scheduler.add_job(after_change, DateTrigger(run_date=datetime.now(_scheduler.timezone) + timedelta(seconds=delay)),
                       id=AFTER_CHANGE_JOB, args=[cfg], replace_existing=True)


def poll_ha(cfg: Config) -> None:
    with session_factory()() as session:
        homeassistant.poll(session, cfg)
    trigger_after_change(cfg)


def poll_synology(cfg: Config) -> None:
    with session_factory()() as session:
        synology.poll(session, cfg)
    trigger_after_change(cfg)


def poll_dockhand(cfg: Config) -> None:
    with session_factory()() as session:
        dockhand.poll(session, cfg)
    trigger_after_change(cfg)


def poll_proxmox(cfg: Config) -> None:
    with session_factory()() as session:
        proxmox.poll(session, cfg)
    trigger_after_change(cfg)


def schedule_startup_jobs(scheduler: AsyncIOScheduler, cfg: Config) -> None:
    """Fehlen die Tracker-Daten oder sind sie älter als einen Tag, kurz nach dem Start laden."""
    with session_factory()() as session:
        status = session.get(FeedStatus, debian.FEED_NAME)
        fresh = status and status.entries and status.updated_at and utcnow() - status.updated_at < timedelta(days=1)
    soon = datetime.now(scheduler.timezone)
    if not fresh:
        scheduler.add_job(daily_feeds, DateTrigger(run_date=soon + timedelta(seconds=15)),
                          id="feeds_startup", args=[cfg], replace_existing=True)
    if cfg.proxmox_configured:
        scheduler.add_job(poll_proxmox, DateTrigger(run_date=soon + timedelta(seconds=45)),
                          id="proxmox_startup", args=[cfg], replace_existing=True)
    if cfg.synology_configured:
        scheduler.add_job(poll_synology, DateTrigger(run_date=soon + timedelta(seconds=75)),
                          id="synology_startup", args=[cfg], replace_existing=True)
    if cfg.ha_configured:
        scheduler.add_job(poll_ha, DateTrigger(run_date=soon + timedelta(seconds=60)),
                          id="ha_startup", args=[cfg], replace_existing=True)
    if cfg.dockhand_configured:
        scheduler.add_job(poll_dockhand, DateTrigger(run_date=soon + timedelta(seconds=90)),
                          id="dockhand_startup", args=[cfg], replace_existing=True)


def create_scheduler(cfg: Config) -> AsyncIOScheduler:
    global _scheduler
    _scheduler = AsyncIOScheduler(timezone=cfg.timezone, job_defaults={"max_instances": 1})
    return _scheduler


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

    if cfg.synology_configured:
        # RSS alle 6 h prüfen, damit neue Hinweise zeitnah gemeldet werden
        scheduler.add_job(poll_synology, args=[cfg],
                          trigger=IntervalTrigger(hours=min(6, settings.schedule.poll_interval_hours), timezone=cfg.timezone),
                          id=SYNOLOGY_JOB, replace_existing=True, coalesce=True, misfire_grace_time=3600)
    elif scheduler.get_job(SYNOLOGY_JOB):
        scheduler.remove_job(SYNOLOGY_JOB)

    if cfg.ha_configured:
        scheduler.add_job(poll_ha, args=[cfg],
                          trigger=IntervalTrigger(hours=settings.schedule.poll_interval_hours, timezone=cfg.timezone),
                          id=HA_JOB, replace_existing=True, coalesce=True, misfire_grace_time=3600)
    elif scheduler.get_job(HA_JOB):
        scheduler.remove_job(HA_JOB)

    if cfg.dockhand_configured:
        scheduler.add_job(poll_dockhand, args=[cfg],
                          trigger=IntervalTrigger(hours=settings.schedule.poll_interval_hours, timezone=cfg.timezone),
                          id=DOCKHAND_JOB, replace_existing=True, coalesce=True, misfire_grace_time=3600)
    elif scheduler.get_job(DOCKHAND_JOB):
        scheduler.remove_job(DOCKHAND_JOB)

    scheduler.add_job(enrich_new_cves, IntervalTrigger(minutes=30, timezone=cfg.timezone), id=ENRICH_JOB,
                      args=[cfg], replace_existing=True, coalesce=True)
    scheduler.add_job(evaluate_rules, IntervalTrigger(minutes=5, timezone=cfg.timezone), id=EVALUATE_JOB,
                      args=[cfg], replace_existing=True, coalesce=True)

    hour, minute = (int(x) for x in settings.schedule.feeds_time.split(":"))
    scheduler.add_job(
        daily_feeds,
        CronTrigger(hour=hour, minute=minute, timezone=cfg.timezone),
        id=FEEDS_JOB,
        args=[cfg],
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
