from datetime import datetime
from pathlib import Path

from fastapi.templating import Jinja2Templates

from .config import get_settings
from .macs import is_randomized
from .models import utcnow
from .scene import scene_svg
from .security import csrf_token

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
templates.env.globals.update(csrf_token=csrf_token, scene=scene_svg(), admin_scene=scene_svg("a", moon_x=930, moon_y=445))


def _ago(value: datetime | None) -> str:
    if not value:
        return "never"
    secs = int((utcnow() - value).total_seconds())
    if secs < 60:
        return "just now"
    if secs < 3600:
        return f"{secs // 60} min ago"
    if secs < 86400:
        return f"{secs // 3600} h ago"
    return f"{secs // 86400} d ago"


def _until(value: datetime | None) -> str:
    if not value:
        return ""
    secs = int((value - utcnow()).total_seconds())
    return "expired" if secs <= 0 else f"{secs // 60}:{secs % 60:02d}"


def _span(seconds: float) -> str:
    """A short duration, e.g. "40 s", "3 min", "2 h", "5 d"."""
    secs = max(0, int(seconds))
    if secs < 60:
        return f"{secs} s"
    if secs < 3600:
        return f"{secs // 60} min"
    if secs < 86400:
        return f"{secs // 3600} h"
    return f"{secs // 86400} d"


def _as_datetime(value: datetime | str) -> datetime:
    return datetime.fromisoformat(value) if isinstance(value, str) else value


def _left(value: datetime | str) -> str:
    """Time remaining until value, e.g. "3 h left"."""
    return _span((_as_datetime(value) - utcnow()).total_seconds()) + " left"


def _utc(value: datetime | str) -> str:
    """A point in time for the admin page, e.g. "Fri 11 Dec, 14:30 UTC"."""
    return _as_datetime(value).strftime("%a %d %b, %H:%M UTC")


def _device_hint(ua: str | None) -> str:
    ua = ua or ""
    for needle, label in (
        ("iPhone", "iPhone"),
        ("iPad", "iPad"),
        ("Android", "Android"),
        ("Macintosh", "Mac"),
        ("Windows", "Windows PC"),
        ("CrOS", "Chromebook"),
        ("Linux", "Linux"),
    ):
        if needle in ua:
            return label
    return "Unknown device"


templates.env.filters.update(
    ago=_ago, until=_until, span=_span, left=_left, utc=_utc, device_hint=_device_hint, is_private=is_randomized
)


def set_site_name(name: str) -> None:
    templates.env.globals["site_name"] = name


set_site_name(get_settings().site_name)
