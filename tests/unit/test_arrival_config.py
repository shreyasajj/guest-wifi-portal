import pytest
from pydantic import ValidationError

from app.config import Settings


@pytest.mark.parametrize("seconds", [None, 0, 10, 86400])
def test_snapshot_advertises_portal_arrival_timing(ha, settings, seconds):
    settings.arrival_minimum_away_seconds = seconds
    response = ha.get("/api/snapshot")
    assert response.status_code == 200
    assert response.json()["arrival_minimum_away_seconds"] == seconds


@pytest.mark.parametrize("value", ["-1", "86401", "fast"])
def test_invalid_arrival_timing_from_env(monkeypatch, value):
    monkeypatch.setenv("ARRIVAL_MINIMUM_AWAY_SECONDS", value)
    with pytest.raises(ValidationError, match="arrival_minimum_away_seconds"):
        Settings(_env_file=None)
