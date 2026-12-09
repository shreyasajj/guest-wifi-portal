"""Guess what kind of device a guest is on, to preselect the device page and prefill its name.

Only a suggestion: the guest sees both and can change either. The User-Agent decides, with the
low-entropy client hints (Sec-CH-UA-Mobile, Sec-CH-UA-Platform) that Chromium browsers send on
their own filling the gaps of its reduced User-Agent. iPadOS reports itself as a Mac, which only
the browser can tell apart (a touch screen); guest.js corrects that guess on the page.
"""

from __future__ import annotations

from typing import NamedTuple

from .models import DeviceType


class Guess(NamedTuple):
    device_type: DeviceType
    label: str  # what the device is called in its suggested name, e.g. "iPhone"


PHONE = Guess(DeviceType.phone, "phone")  # nothing recognized: the most common guest device
OTHER_LABEL = "device"  # the name a guest gets on switching an unrecognized device to Other


def _hint(value: str | None) -> str:
    return (value or "").strip().strip('"').lower()


def guess(user_agent: str | None, ch_mobile: str | None = None, ch_platform: str | None = None) -> Guess:
    ua = user_agent or ""
    mobile = _hint(ch_mobile) == "?1"
    platform = _hint(ch_platform)
    if "iPhone" in ua or "iPod" in ua:
        return Guess(DeviceType.phone, "iPhone")
    if "iPad" in ua:
        return Guess(DeviceType.other, "iPad")
    if "Android" in ua or platform == "android":
        if mobile or "Mobile" in ua:
            return Guess(DeviceType.phone, "Android phone")
        return Guess(DeviceType.other, "Android tablet")
    if "CrOS" in ua or platform == "chrome os":
        return Guess(DeviceType.other, "Chromebook")
    if "Macintosh" in ua or platform == "macos":
        return Guess(DeviceType.other, "Mac")
    if "Windows" in ua or platform == "windows":
        return Guess(DeviceType.other, "Windows PC")
    if "Linux" in ua or "X11" in ua or platform == "linux":
        return Guess(DeviceType.other, "Linux computer")
    return PHONE


def labels(g: Guess) -> dict[str, str]:
    """The device's name for each choice on the page, so the name follows a changed choice."""
    if g.device_type == DeviceType.phone:
        return {DeviceType.phone.value: g.label, DeviceType.other.value: OTHER_LABEL}
    return {DeviceType.phone.value: PHONE.label, DeviceType.other.value: g.label}


def name(first_name: str, label: str) -> str:
    """The suggested name: first name and device, e.g. "Maya iPhone"."""
    return " ".join(part for part in (first_name.strip(), label) if part)
