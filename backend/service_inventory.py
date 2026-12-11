"""Validated service inventory used by monitoring probes."""

from __future__ import annotations

import os
import re
from typing import Literal
from urllib.parse import urlsplit

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    ValidationError,
    field_validator,
    model_validator,
)

from config import SERVICE_INVENTORY_FILE, TARGET_APP_URL

_PROTECTED_HOSTS = {"control-api", "postgres-control"}
_URL_VARIABLE = re.compile(r"\$\{([A-Z_][A-Z0-9_]*)\}")
RestartAction = Literal[
    "RESTART_TARGET_APP",
    "RESTART_TARGET_POSTGRES",
    "RESTART_HIGH_CPU_TARGET",
]


class ServiceConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]*$")
    environment: str = Field(min_length=1)
    health_url: HttpUrl
    readiness_url: HttpUrl
    metrics_url: HttpUrl
    tickets_url: HttpUrl
    timeout_seconds: float = Field(gt=0, le=120)
    restart_action: RestartAction

    @field_validator("health_url", "readiness_url", "metrics_url", "tickets_url")
    @classmethod
    def reject_control_plane_urls(cls, value: HttpUrl) -> HttpUrl:
        hostname = (urlsplit(str(value)).hostname or "").rstrip(".").lower()
        if any(
            hostname == protected or hostname.endswith(f".{protected}")
            for protected in _PROTECTED_HOSTS
        ):
            raise ValueError(
                f"service probe URL must not target control-plane host {hostname!r}"
            )
        return value


class ServiceInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    services: list[ServiceConfig] = Field(min_length=1)

    @model_validator(mode="after")
    def require_unique_service_ids(self) -> "ServiceInventory":
        ids = [service.id for service in self.services]
        if len(ids) != len(set(ids)):
            raise ValueError("service ids must be unique")
        return self


_loaded_inventory: ServiceInventory | None = None


def _expand_environment_variables(data: object) -> object:
    if isinstance(data, dict):
        return {
            key: _expand_environment_variables(value)
            for key, value in data.items()
        }
    if isinstance(data, list):
        return [_expand_environment_variables(value) for value in data]
    if isinstance(data, str):

        def replace(match: re.Match[str]) -> str:
            name = match.group(1)
            if name == "TARGET_APP_URL":
                return TARGET_APP_URL
            value = os.getenv(name)
            if value is None:
                raise ValueError(
                    f"services.yaml references unset environment variable {name}"
                )
            return value

        return _URL_VARIABLE.sub(replace, data)
    return data


def load_service_inventory(path: str | None = None) -> ServiceInventory:
    """Load and validate inventory YAML, raising a clear startup error on failure."""
    global _loaded_inventory

    inventory_path = path or SERVICE_INVENTORY_FILE
    try:
        with open(inventory_path, "r", encoding="utf-8") as handle:
            raw_data = yaml.safe_load(handle)
        expanded_data = _expand_environment_variables(raw_data)
        inventory = ServiceInventory.model_validate(expanded_data)
    except (OSError, UnicodeError, yaml.YAMLError, ValidationError, ValueError) as exc:
        raise RuntimeError(
            f"Invalid service inventory at {inventory_path!r}: {exc}"
        ) from exc

    _loaded_inventory = inventory
    return inventory


def get_service_inventory() -> ServiceInventory:
    """Return the startup-validated inventory, loading it on demand in tests/tools."""
    if _loaded_inventory is None:
        return load_service_inventory()
    return _loaded_inventory
