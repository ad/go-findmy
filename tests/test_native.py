"""Run with the Home Assistant Python environment from the repository root."""

import asyncio
from types import SimpleNamespace

from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr

from custom_components.go_findmy import binary_sensor, device_tracker, update


def test_snapshot(tmp_path):
    asyncio.run(check_snapshot(tmp_path))


async def check_snapshot(tmp_path):
    hass = HomeAssistant(str(tmp_path))
    hass.data[dr.DATA_REGISTRY] = dr.DeviceRegistry(hass)
    data = {}
    items = []
    entry = SimpleNamespace(runtime_data=data)
    await device_tracker.async_setup_entry(hass, entry, items.extend)
    await binary_sensor.async_setup_entry(hass, entry, items.extend)
    tag = {"id": "abc", "name": "Test", "model": "AirTag"}
    report = {"latitude": 1.5, "longitude": 2.5, "accuracy": 4,
              "timestamp": "2026-01-02T10:00:00Z"}
    msg = update._ws_schema({"type": "go_findmy/update", "id": 1,
                             "tags": [dict(tag, report=report)], "login_required": False})
    await data["sync"](msg["tags"])
    data["login"](False)
    sensor, tracker = items
    assert tracker.unique_id == "findmy_abc"
    assert tracker.latitude == 1.5 and tracker.longitude == 2.5
    assert tracker.location_accuracy == 4
    tracker.apply(None)
    assert not tracker.available
    await data["sync"]([tag])
    assert tracker.available and tracker.latitude == 1.5
    assert not sensor.is_on
    await data["sync"]([])
    assert not data["trackers"]
