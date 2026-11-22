"""APScheduler-Jobs. Zeiten kommen aus den Einstellungen und werden beim
Speichern sofort neu eingeplant."""

import logging

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger

from app import notify
from app.config import Config
from app.db import session_factory
from app.report import build_daily_report
from app.settings import AppSettings, load_settings

log = logging.getLogger(__name__)

REPORT_JOB = "daily_report"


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
