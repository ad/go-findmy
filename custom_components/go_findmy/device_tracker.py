"""GPS trackers reported by the Find My app."""

import asyncio
from dataclasses import replace

from homeassistant.components.device_tracker import TrackerEntity
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.restore_state import RestoreEntity
from homeassistant.util import dt as dt_util

from . import DOMAIN


async def async_setup_entry(hass, entry, async_add_entities):
    trackers = {}
    devices = dr.async_get(hass)

    async def sync(tags):
        incoming = {tag["id"]: tag for tag in tags}
        for key in trackers.keys() - incoming.keys():
            tracker = trackers.pop(key)
            device_id = tracker.registry_entry.device_id if tracker.registry_entry else None
            if tracker.hass:
                await tracker.async_remove(force_remove=True)
            if device_id:
                devices.async_update_device(device_id, remove_config_entry_id=entry.entry_id)
        for key, tag in incoming.items():
            if key not in trackers:
                trackers[key] = Tag(tag)
                async_add_entities([trackers[key]])
            else:
                trackers[key].apply(tag)

    entry.runtime_data.update(trackers=trackers, sync=sync, lock=asyncio.Lock())


class Tag(TrackerEntity, RestoreEntity):
    _attr_should_poll = False
    _attr_has_entity_name = True
    _attr_name = None
    _seen = None

    def __init__(self, tag):
        self._attr_unique_id = "findmy_" + tag["id"]
        self._attr_device_info = dr.DeviceInfo(
            identifiers={(DOMAIN, self.unique_id)},
            manufacturer="Apple",
            model=tag["model"],
            name=tag["name"],
        )
        self.apply(tag)

    async def async_added_to_hass(self):
        await super().async_added_to_hass()
        if previous := await self.async_get_last_state():
            attrs = previous.attributes
            if attrs.get("last_seen") and attrs.get("latitude") is not None:
                self._location(dt_util.parse_datetime(attrs["last_seen"]), attrs["latitude"],
                               attrs["longitude"], attrs.get("gps_accuracy", 0))

    def _location(self, seen, lat, lon, accuracy):
        if seen is None or (self._seen and seen < self._seen):
            return
        self._seen = seen
        self._attr_latitude = lat
        self._attr_longitude = lon
        self._attr_location_accuracy = accuracy
        self._attr_extra_state_attributes = {"last_seen": seen.isoformat().replace("+00:00", "Z")}

    def apply(self, tag):
        self._attr_available = tag is not None
        if tag:
            if report := tag.get("report"):
                self._location(report["timestamp"], report["latitude"],
                               report["longitude"], report["accuracy"])
            if self.hass and self.device_info.name != tag["name"]:
                self._attr_device_info = replace(self.device_info, name=tag["name"])
                registry = dr.async_get(self.hass)
                if self.registry_entry and self.registry_entry.device_id:
                    registry.async_update_device(self.registry_entry.device_id, name=tag["name"])
        if self.hass:
            self.async_write_ha_state()
