"""Apple account status."""

from homeassistant.components.binary_sensor import BinarySensorDeviceClass, BinarySensorEntity
from homeassistant.helpers.device_registry import DeviceInfo

from . import DOMAIN


async def async_setup_entry(hass, entry, async_add_entities):
    sensor = LoginRequired()
    entry.runtime_data["login"] = sensor.apply
    async_add_entities([sensor])


class LoginRequired(BinarySensorEntity):
    _attr_should_poll = False
    _attr_unique_id = "findmy_login_required"
    _attr_has_entity_name = True
    _attr_name = "Login required"
    _attr_device_class = BinarySensorDeviceClass.PROBLEM
    _attr_device_info = DeviceInfo(identifiers={(DOMAIN, "findmy_addon")}, name="Find My")
    _attr_available = False

    def apply(self, required):
        self._attr_available = required is not None
        self._attr_is_on = required
        if self.hass:
            self.async_write_ha_state()
