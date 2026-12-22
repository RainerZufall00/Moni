"""Versand an ntfy (JSON-Publish, damit Umlaute im Titel funktionieren)."""

import logging
from dataclasses import dataclass

import httpx
from sqlalchemy.orm import Session

from app.config import Config
from app.i18n import _
from app.models import NotificationLog
from app.settings import AppSettings

log = logging.getLogger(__name__)

# In Tests durch httpx.MockTransport ersetzbar.
transport: httpx.AsyncBaseTransport | None = None


@dataclass
class NtfyTarget:
    url: str
    topic: str
    token: str

    @property
    def configured(self) -> bool:
        return bool(self.url and self.topic)


def resolve_target(cfg: Config, settings: AppSettings) -> NtfyTarget:
    return NtfyTarget(
        url=(settings.ntfy.url or cfg.ntfy_url).rstrip("/"),
        topic=settings.ntfy.topic or cfg.ntfy_topic,
        token=cfg.ntfy_token.get_secret_value(),
    )


@dataclass
class SendResult:
    ok: bool
    error: str | None = None
    log_id: int | None = None
    ntfy_id: str = ""


async def send(
    session: Session,
    target: NtfyTarget,
    *,
    kind: str,
    title: str,
    message: str,
    priority: int = 3,
    tags: list[str] | None = None,
    click: str | None = None,
    subject: str = "",
) -> SendResult:
    """Nachricht senden und im Push-Protokoll vermerken (mit der Nachrichten-ID von ntfy)."""
    entry = NotificationLog(kind=kind, priority=priority, title=title, message=message, subject=subject[:64])
    session.add(entry)

    if not target.configured:
        result = SendResult(False, "ntfy ist nicht konfiguriert (Server und Topic fehlen)")
    else:
        payload: dict = {
            "topic": target.topic,
            "title": title,
            "message": message,
            "priority": priority,
            "markdown": True,
        }
        if tags:
            payload["tags"] = tags
        if click:
            payload["click"] = click
        headers = {"Authorization": f"Bearer {target.token}"} if target.token else {}
        try:
            async with httpx.AsyncClient(transport=transport, timeout=10) as client:
                resp = await client.post(target.url, json=payload, headers=headers)
            if resp.is_success:
                try:
                    ntfy_id = str(resp.json().get("id") or "")[:32]
                except ValueError:
                    ntfy_id = ""
                result = SendResult(True, ntfy_id=ntfy_id)
            else:
                result = SendResult(False, _("ntfy antwortet mit HTTP {code}: {text}").format(code=resp.status_code, text=resp.text[:200]))
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            result = SendResult(False, _("ntfy nicht erreichbar: {error}").format(error=exc))

    entry.ok = result.ok
    entry.error = result.error
    entry.ntfy_id = result.ntfy_id
    session.commit()
    result.log_id = entry.id
    if not result.ok:
        log.warning("Push fehlgeschlagen (%s): %s", kind, result.error)
    return result
