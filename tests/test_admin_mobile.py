"""The admin tables turn into one card per row on a phone: every cell must carry its column's name."""

from __future__ import annotations

import re
from datetime import date

from app.models import DecidedBy, UnidentifiedDevice

from .test_blocking import MAYA, SAM, register

PAGES = (
    "/admin/partials/people",
    "/admin/partials/devices",
    "/admin/partials/unidentified",
    "/admin/partials/pending",
    "/admin/audit",
)


def _text(html: str) -> str:
    return re.sub(r"<[^>]+>", "", html).strip()


async def test_every_table_cell_is_labelled_with_its_column(admin_client, services, session):
    await register(services, session)
    session.add(UnidentifiedDevice(mac="de:ad:be:ef:00:01", ip="10.0.20.77", sources="zone"))
    session.commit()
    request, _ = services.approvals.request(
        session, contacts=[SAM], entered_birthday=date(1991, 4, 5), ip="10.0.20.61", mac="aa:bb:cc:00:00:09", user_agent="iPhone"
    )
    await services.approvals.resolve(
        session, request.id, "deny", by=DecidedBy.admin_ui, actor="admin"
    )  # fills "recently decided"

    seen = 0
    for path in PAGES:
        page = admin_client.get(path).text
        tables = re.findall(r"<table[^>]*>.*?</table>", page, flags=re.DOTALL)
        assert tables, path
        for table in tables:
            assert table.startswith('<table class="stack">'), path
            headers = [_text(h) for h in re.findall(r"<th>(.*?)</th>", table, flags=re.DOTALL)]
            rows = re.findall(r"<tr>(.*?)</tr>", table.split("<tbody>", 1)[1], flags=re.DOTALL)
            assert rows, path
            for row in rows:
                assert re.findall(r'<td data-label="([^"]*)"', row) == headers, path
                assert len(re.findall(r"<td[ >]", row)) == len(headers), path  # no cell without a label
                seen += 1
    assert seen >= 5
    assert MAYA.display_name in admin_client.get("/admin/partials/people").text


def test_stylesheet_has_the_phone_layout(admin_client):
    css = admin_client.get("/static/portal.css").text
    phone = css.split("@media (max-width:760px){", 1)[1]
    for rule in (
        "table.stack td::before{content:attr(data-label)",
        "table.stack thead{",
        ".chip{padding:11px 14px;min-height:44px",
        "font-size:16px",
    ):
        assert rule in phone
    assert 'name="viewport" content="width=device-width' in admin_client.get("/admin").text
