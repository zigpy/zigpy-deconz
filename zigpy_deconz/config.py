"""Default configuration values."""

import voluptuous as vol
from zigpy.config import (  # noqa: F401 pylint: disable=unused-import
    CONF_DEVICE,
    CONF_DEVICE_PATH,
    CONF_MAX_CONCURRENT_REQUESTS,
    CONF_NWK,
    CONF_NWK_CHANNEL,
    CONF_NWK_CHANNELS,
    CONF_NWK_EXTENDED_PAN_ID,
    CONF_NWK_KEY,
    CONF_NWK_PAN_ID,
    CONF_NWK_TC_ADDRESS,
    CONF_NWK_TC_LINK_KEY,
    CONF_NWK_UPDATE_ID,
    CONFIG_SCHEMA,
    SCHEMA_DEVICE,
    cv_boolean,
)

CONF_DECONZ_CONFIG = "deconz_config"
CONF_WATCHDOG_TIMEOUT = "watchdog_timeout"

CONF_MAX_CONCURRENT_REQUESTS_DEFAULT = 8
CONF_WATCHDOG_TIMEOUT_DEFAULT = 60

CONFIG_SCHEMA = CONFIG_SCHEMA.extend(
    {
        vol.Optional(
            CONF_MAX_CONCURRENT_REQUESTS, default=CONF_MAX_CONCURRENT_REQUESTS_DEFAULT
        ): CONFIG_SCHEMA.schema[CONF_MAX_CONCURRENT_REQUESTS],
        # Time in seconds before the adapter resets if the watchdog is not fed.
        # The watchdog is fed at half this interval, so it must be at least 2.
        # The upper bound is the largest value the firmware's 32-bit TTL accepts.
        vol.Optional(
            CONF_WATCHDOG_TIMEOUT, default=CONF_WATCHDOG_TIMEOUT_DEFAULT
        ): vol.All(int, vol.Range(min=2, max=2**32 - 1)),
    }
)
