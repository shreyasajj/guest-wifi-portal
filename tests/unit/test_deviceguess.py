"""The device page guesses the device type and prefills its name as "<first name> <device>"."""

import pytest
from sqlmodel import select

from app.deviceguess import PHONE, Guess, guess, labels, name
from app.models import Device, DeviceType

from ..conftest import csrf
from .test_flow import login

IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"
IPAD_OLD = "Mozilla/5.0 (iPad; CPU OS 12_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/12.1 Mobile/15E148 Safari/604.1"
MAC = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15"
ANDROID_PHONE = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
ANDROID_TABLET = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
WINDOWS = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
CHROMEBOOK = "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
LINUX = "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"


@pytest.mark.parametrize(
    ("ua", "expected"),
    [
        (IPHONE, Guess(DeviceType.phone, "iPhone")),
        (IPAD_OLD, Guess(DeviceType.other, "iPad")),
        (MAC, Guess(DeviceType.other, "Mac")),
        (ANDROID_PHONE, Guess(DeviceType.phone, "Android phone")),
        (ANDROID_TABLET, Guess(DeviceType.other, "Android tablet")),
        (WINDOWS, Guess(DeviceType.other, "Windows PC")),
        (CHROMEBOOK, Guess(DeviceType.other, "Chromebook")),
        (LINUX, Guess(DeviceType.other, "Linux computer")),
        ("curl/8.5.0", PHONE),
        (None, PHONE),
    ],
)
def test_guess_from_user_agent(ua, expected):
    assert guess(ua) == expected


@pytest.mark.parametrize(
    ("mobile", "platform", "expected"),
    [
        ("?1", '"Android"', Guess(DeviceType.phone, "Android phone")),
        ("?0", '"Android"', Guess(DeviceType.other, "Android tablet")),
        ("?0", '"Chrome OS"', Guess(DeviceType.other, "Chromebook")),
        ("?0", '"macOS"', Guess(DeviceType.other, "Mac")),
        ("?0", '"Windows"', Guess(DeviceType.other, "Windows PC")),
        ("?0", '"Linux"', Guess(DeviceType.other, "Linux computer")),
        ("?0", '"Unknown"', PHONE),
    ],
)
def test_client_hints_fill_in_an_unhelpful_user_agent(mobile, platform, expected):
    assert guess("Mozilla/5.0", mobile, platform) == expected


def test_client_hint_says_mobile_for_an_android_user_agent_without_mobile():
    assert guess(ANDROID_TABLET, "?1", '"Android"') == Guess(DeviceType.phone, "Android phone")


def test_labels_and_name():
    assert labels(Guess(DeviceType.phone, "iPhone")) == {"phone": "iPhone", "other": "device"}
    assert labels(Guess(DeviceType.other, "iPad")) == {"phone": "phone", "other": "iPad"}
    assert name("Maya", "iPhone") == "Maya iPhone"
    assert name("  ", "iPad") == "iPad"


def _device_page(guest, dav, ua, **headers):
    dav.add("u1", "Maya Chen", ["+14155550142"], "1991-04-12")
    login(guest)
    return guest.get("/device", headers={"User-Agent": ua, **headers}).text


def test_device_page_preselects_phone_and_names_an_iphone(guest, dav):
    page = _device_page(guest, dav, IPHONE)
    assert 'id="t-phone" value="phone" checked' in page and 'id="t-other" value="other" >' in page
    assert 'value="Maya iPhone"' in page
    assert 'data-first="Maya" data-label-phone="iPhone" data-label-other="device"' in page


def test_device_page_preselects_other_and_names_a_computer(guest, dav, session):
    page = _device_page(guest, dav, WINDOWS)
    assert 'id="t-other" value="other" checked' in page and 'value="Maya Windows PC"' in page
    assert 'data-label-phone="phone" data-label-other="Windows PC"' in page
    guest.post("/device", data={"device_type": "other", "nickname": "Maya Windows PC", "csrf_token": csrf(page)})
    d = session.exec(select(Device)).one()
    assert (d.type, d.nickname) == ("other", "Maya Windows PC")


def test_device_page_uses_client_hints(guest, dav):
    page = _device_page(guest, dav, "Mozilla/5.0", **{"Sec-CH-UA-Mobile": "?1", "Sec-CH-UA-Platform": '"Android"'})
    assert 'id="t-phone" value="phone" checked' in page and 'value="Maya Android phone"' in page


def test_guest_name_can_be_changed(guest, dav, session):
    page = _device_page(guest, dav, IPHONE)
    guest.post("/device", data={"device_type": "phone", "nickname": "Work phone", "csrf_token": csrf(page)})
    assert session.exec(select(Device)).one().nickname == "Work phone"
