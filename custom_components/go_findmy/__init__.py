"""Receive Find My snapshots via the Supervisor websocket proxy."""

from datetime import timedelta

import voluptuous as vol

from homeassistant.components import websocket_api
from homeassistant.const import Platform
from homeassistant.core import callback
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.event import async_call_later

DOMAIN = "go_findmy"
PLATFORMS = [Platform.DEVICE_TRACKER, Platform.BINARY_SENSOR]
CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)

_TAG = {
    vol.Required("id"): vol.Match(r"^[A-Za-z0-9_-]+$"),
    vol.Required("name"): str,
    vol.Required("model"): str,
    vol.Optional("report"): vol.Schema(
        {
            vol.Required("latitude"): cv.latitude,
            vol.Required("longitude"): cv.longitude,
            vol.Required("accuracy"): cv.positive_int,
            vol.Required("timestamp"): cv.datetime,
        },
        extra=vol.REMOVE_EXTRA,
    ),
}


async def async_setup(hass, config):
    websocket_api.async_register_command(hass, update)
    return True


async def async_setup_entry(hass, entry):
    entry.runtime_data = {}
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    hass.data[DOMAIN] = entry.runtime_data
    return True


async def async_unload_entry(hass, entry):
    if not await hass.config_entries.async_unload_platforms(entry, PLATFORMS):
        return False
    data = hass.data.pop(DOMAIN)
    if cancel := data.get("cancel"):
        cancel()
    return True


@websocket_api.websocket_command({
    vol.Required("type"): "go_findmy/update",
    vol.Required("tags"): [_TAG],
    vol.Required("login_required"): bool,
})
@websocket_api.require_admin
@websocket_api.async_response
async def update(hass, connection, msg):
    """A missing heartbeat makes all entities unavailable."""
    if not (data := hass.data.get(DOMAIN)):
        connection.send_error(msg["id"], "not_ready", "Set up Find My first")
        return

    @callback
    def expired(_now):
        data["login"](None)
        for tracker in data["trackers"].values():
            tracker.apply(None)

    async with data["lock"]:
        await data["sync"](msg["tags"])
        data["login"](msg["login_required"])
        if cancel := data.get("cancel"):
            cancel()
        data["cancel"] = async_call_later(hass, timedelta(seconds=100), expired)
    connection.send_result(msg["id"])
