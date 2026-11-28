"""APScheduler-Jobs. Zeiten kommen aus den Einstellungen und werden beim
Speichern sofort neu eingeplant."""

import asyncio
import functools
import logging
from datetime import datetime, timedelta

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.date import DateTrigger
from apscheduler.triggers.interval import IntervalTrigger
from sqlalchemy import select

from app import debian, dockhand, enrich, homeassistant, i18n, notify, proxmox, rules, synology
from app.config import Config
from app.db import session_factory
from app.models import FeedStatus, Host, utcnow
from app.report import build_report, remember, should_send
from app.settings import AppSettings, load_settings

log = logging.getLogger(__name__)

REPORT_JOB = "daily_report"
FEEDS_JOB = "feeds_refresh"
ENRICH_JOB = "enrich_new"
EVALUATE_JOB = "evaluate"
AFTER_CHANGE_JOB = "after_change"

_scheduler: AsyncIOScheduler | None = None


def _push_lang() -> str:
    from app.settings import push_language

    with session_factory()() as session:
        return push_language(session)


def in_push_language(fn):
    """Job in der Sprache für Pushes/Bericht ausführen (Texte, Fehlermeldungen in der DB)."""
    if asyncio.iscoroutinefunction(fn):
        @functools.wraps(fn)
        async def run_async(*args, **kwargs):
            with i18n.use(_push_lang()):
                return await fn(*args, **kwargs)
        return run_async

    @functools.wraps(fn)
    def run(*args, **kwargs):
        with i18n.use(_push_lang()):
            return fn(*args, **kwargs)
    return run


def eff(cfg: Config) -> Config:
    """Wirksame Konfiguration: Umgebung + Verbindungen aus der Oberfläche (zur Laufzeit gelesen)."""
    from app.connections import effective_config

    with session_factory()() as session:
        return effective_config(session, cfg)


@in_push_language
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
            api_key = eff(cfg).nvd_api_key.get_secret_value() if cfg else ""
            enrich.enrich_daily(session, api_key)
        else:  # manuell: schnelle Quellen sofort, CVSS danach im Hintergrund
            enrich.refresh_kev(session)
            cves = enrich.relevant_cves(session)
            if cves:
                enrich.refresh_epss(session, cves)


@in_push_language
def enrich_new_cves(cfg: Config) -> None:
    key = eff(cfg).nvd_api_key.get_secret_value()
    with session_factory()() as session:
        enrich.enrich_new(session, key)


@in_push_language
async def evaluate_rules(cfg: Config) -> None:
    cfg = eff(cfg)
    with session_factory()() as session:
        await rules.evaluate(session, cfg)


@in_push_language
def housekeeping() -> None:
    from app.housekeeping import cleanup

    with session_factory()() as session:
        cleanup(session)


@in_push_language
async def daily_feeds(cfg: Config) -> None:
    await asyncio.to_thread(refresh_feeds, cfg)
    await evaluate_rules(cfg)
    await asyncio.to_thread(housekeeping)


@in_push_language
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


@in_push_language
def poll_ha(cfg: Config) -> None:
    current = eff(cfg)
    if not _configured("homeassistant", current):
        return
    with session_factory()() as session:
        homeassistant.poll(session, current)
    trigger_after_change(cfg)


@in_push_language
def poll_synology(cfg: Config) -> None:
    current = eff(cfg)
    if not _configured("synology", current):
        return
    with session_factory()() as session:
        synology.poll(session, current)
    trigger_after_change(cfg)


@in_push_language
def poll_dockhand(cfg: Config) -> None:
    current = eff(cfg)
    if not _configured("dockhand", current):
        return
    with session_factory()() as session:
        dockhand.poll(session, current)
    trigger_after_change(cfg)


@in_push_language
def poll_github(cfg: Config) -> None:
    from app import connections, repos

    current = eff(cfg)
    if not _configured("github", current):
        return
    with session_factory()() as session:
        selected = connections.load(session, cfg).github.repos
        repos.poll(session, current, selected)
    trigger_after_change(cfg)


@in_push_language
def poll_proxmox(cfg: Config) -> None:
    current = eff(cfg)
    if not _configured("proxmox", current):
        return
    with session_factory()() as session:
        proxmox.poll(session, current)
    trigger_after_change(cfg)


def _configured(source: str, cfg: Config) -> bool:
    return {"proxmox": cfg.proxmox_configured, "homeassistant": cfg.ha_configured,
            "synology": True,  # Security-RSS wird auch ohne DSM-Zugang geladen
            "dockhand": cfg.dockhand_configured,
            "github": bool(cfg.github_token.get_secret_value())}[source]


POLLERS = {"proxmox": poll_proxmox, "homeassistant": poll_ha, "synology": poll_synology, "dockhand": poll_dockhand,
           "github": poll_github}


def trigger_poll(source: str, cfg: Config, delay: int = 1) -> bool:
    """Abfrage einer Quelle sofort im Hintergrund starten (z. B. nach dem Speichern der Verbindung)."""
    if _scheduler is None or not _scheduler.running:
        return False
    _scheduler.add_job(POLLERS[source], DateTrigger(run_date=datetime.now(_scheduler.timezone) + timedelta(seconds=delay)),
                       id=f"{source}_manual", args=[cfg], replace_existing=True)
    return True


def schedule_startup_jobs(scheduler: AsyncIOScheduler, cfg: Config) -> None:
    """Fehlen die Tracker-Daten oder sind sie älter als einen Tag, kurz nach dem Start laden."""
    with session_factory()() as session:
        status = session.get(FeedStatus, debian.FEED_NAME)
        fresh = status and status.entries and status.updated_at and utcnow() - status.updated_at < timedelta(days=1)
    soon = datetime.now(scheduler.timezone)
    if not fresh:
        scheduler.add_job(daily_feeds, DateTrigger(run_date=soon + timedelta(seconds=15)),
                          id="feeds_startup", args=[cfg], replace_existing=True)
    # Quellen kurz nach dem Start abfragen (ohne Verbindung tun die Jobs nichts)
    for i, (source, job) in enumerate(POLLERS.items()):
        scheduler.add_job(job, DateTrigger(run_date=soon + timedelta(seconds=45 + 15 * i)),
                          id=f"{source}_startup", args=[cfg], replace_existing=True)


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

    # Quellen im Abfrage-Intervall (Synology wegen des Security-RSS höchstens alle 6 h)
    for source, job in POLLERS.items():
        hours = settings.schedule.poll_interval_hours
        if source == "synology":
            hours = min(6, hours)
        scheduler.add_job(job, args=[cfg], trigger=IntervalTrigger(hours=hours, timezone=cfg.timezone),
                          id=f"{source}_poll", replace_existing=True, coalesce=True, misfire_grace_time=3600)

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


@in_push_language
async def run_daily_report(cfg: Config, *, force: bool = False) -> notify.SendResult | None:
    cfg = eff(cfg)
    with session_factory()() as session:
        settings = load_settings(session)
        compact = settings.report.detail != "full"
        report = build_report(session, cfg)
        if not force:
            if compact and not should_send(session, report, settings):
                log.info("Sammelbericht: nichts Neues Wichtiges – nicht gesendet")
                return None
            if not compact and report.empty and not settings.report.send_when_empty:
                log.info("Sammelbericht leer – nicht gesendet")
                return None
        result = await notify.send(
            session,
            notify.resolve_target(cfg, settings),
            kind="report",
            title=report.title,
            message=report.to_markdown(),
            priority=settings.report.priority,
            tags=["clipboard"],
            click=cfg.base_url or None,
        )
        if result.ok and compact:
            remember(session, report)
        return result
