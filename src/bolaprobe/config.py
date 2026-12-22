"""Load and validate the YAML configuration.

Unknown keys are errors: a typo such as ``pubic: true`` must not silently change a result.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from bolaprobe.client import User
from bolaprobe.openapi import PATH_PARAMETER
from bolaprobe.verdict import SENSITIVITY

MARKER = "{{marker}}"


class ConfigError(Exception):
    """The configuration is missing something or contradicts itself."""


@dataclass(frozen=True)
class Create:
    path: str
    body: Any
    id_field: str = "id"


@dataclass(frozen=True)
class Existing:
    """An object that the tool cannot create, so it is only read."""

    id: str | int
    private_field: str
    attacker_id: str | int | None = None


@dataclass(frozen=True)
class Resource:
    path: str
    name: str
    create: Create | None = None
    existing: Existing | None = None
    update: dict[str, Any] = field(default_factory=dict)
    sensitivity: str = "normal"
    public: bool = False


@dataclass(frozen=True)
class Config:
    target: str
    openapi: str
    authorized_hosts: list[str]
    owner: User
    attacker: User
    resources: list[Resource]


def fill_marker(value: Any, marker: str) -> Any:
    """Replace the marker placeholder everywhere in a request body."""
    if isinstance(value, dict):
        return {key: fill_marker(child, marker) for key, child in value.items()}
    if isinstance(value, list):
        return [fill_marker(child, marker) for child in value]
    return value.replace(MARKER, marker) if isinstance(value, str) else value


def _mapping(value: Any, where: str, required: set[str], optional: set[str] = frozenset()) -> dict:
    if not isinstance(value, dict):
        raise ConfigError(f"{where} must be a mapping")
    if unknown := value.keys() - required - optional:
        raise ConfigError(f"{where} has unknown keys: {', '.join(sorted(map(str, unknown)))}")
    if missing := required - value.keys():
        raise ConfigError(f"{where} is missing: {', '.join(sorted(missing))}")
    return value


def _text(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value:
        raise ConfigError(f"{where} must be a non-empty string")
    return value


def _object_id(value: Any, where: str) -> str | int:
    if isinstance(value, bool) or not isinstance(value, (str, int)) or value == "":
        raise ConfigError(f"{where} must be a string or an integer")
    return value


def _marked_body(value: Any, where: str) -> Any:
    if fill_marker(value, "") == value:
        raise ConfigError(f"{where} must contain {MARKER} in a text field")
    return value


def _resource(raw: Any, where: str) -> Resource:
    optional = {"create", "existing", "update", "sensitivity", "public"}
    data = _mapping(raw, where, {"path", "name"}, optional)
    path = _text(data["path"], f"{where}.path")
    if not path.startswith("/") or len(PATH_PARAMETER.findall(path)) != 1:
        raise ConfigError(f"{where}.path must start with '/' and have exactly one {{id}}")
    if ("create" in data) == ("existing" in data):
        raise ConfigError(f"{where} needs either create or existing")
    sensitivity = data.get("sensitivity", "normal")
    if sensitivity not in SENSITIVITY:
        raise ConfigError(f"{where}.sensitivity must be one of: {', '.join(SENSITIVITY)}")
    public = data.get("public", False)
    if not isinstance(public, bool):
        raise ConfigError(f"{where}.public must be true or false")

    create = existing = None
    update = {}
    if "create" in data:
        inner = _mapping(data["create"], f"{where}.create", {"path", "body"}, {"id_field"})
        create = Create(
            path=_text(inner["path"], f"{where}.create.path"),
            body=_marked_body(inner["body"], f"{where}.create.body"),
            id_field=_text(inner.get("id_field", "id"), f"{where}.create.id_field"),
        )
        raw_update = _mapping(data.get("update", {}), f"{where}.update", set(), {"put", "patch"})
        update = {
            method.upper(): _marked_body(body, f"{where}.update.{method}")
            for method, body in raw_update.items()
        }
    else:
        if "update" in data:
            raise ConfigError(f"{where}.update needs create: existing objects are only read")
        # B's own object proves that B's token works. Public data has no owner to compare.
        required = {"id", "private_field"} | (set() if public else {"attacker_id"})
        inner = _mapping(data["existing"], f"{where}.existing", required, {"attacker_id"})
        existing = Existing(
            id=_object_id(inner["id"], f"{where}.existing.id"),
            private_field=_text(inner["private_field"], f"{where}.existing.private_field"),
            attacker_id=(
                _object_id(inner["attacker_id"], f"{where}.existing.attacker_id")
                if "attacker_id" in inner
                else None
            ),
        )
        if str(existing.id) == str(existing.attacker_id):
            raise ConfigError(f"{where}.existing: id and attacker_id must be different")
    name = _text(data["name"], f"{where}.name")
    return Resource(path, name, create, existing, update, sensitivity, public)


def load_config(file: Path, env: Mapping[str, str]) -> Config:
    try:
        raw = yaml.safe_load(file.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as error:
        raise ConfigError(f"Cannot read {file}") from error
    except yaml.YAMLError as error:
        raise ConfigError(f"{file} is not valid YAML: {error}") from error

    keys = {"target", "openapi", "authorized_hosts", "users", "resources"}
    data = _mapping(raw, "The configuration", keys)

    hosts = data["authorized_hosts"]
    if not isinstance(hosts, list) or not all(isinstance(host, str) for host in hosts):
        raise ConfigError("authorized_hosts must be a list of host:port strings")

    users = _mapping(data["users"], "users", set(), {"A", "B"})
    loaded = []
    for name in ("A", "B"):
        variable = _mapping(users.get(name), f"users.{name}", {"token_env"})["token_env"]
        token = env.get(_text(variable, f"users.{name}.token_env"))
        if not token:
            raise ConfigError(f"Environment variable {variable} is not set (token for user {name})")
        loaded.append(User(name, token))
    if loaded[0].token == loaded[1].token:
        raise ConfigError("Users A and B have the same token; two different accounts are needed")

    if not isinstance(data["resources"], list) or not data["resources"]:
        raise ConfigError("resources must be a non-empty list")
    resources = [_resource(raw, f"resources[{i}]") for i, raw in enumerate(data["resources"])]
    paths = [resource.path for resource in resources]
    if len(set(paths)) != len(paths):
        raise ConfigError("The same path is configured twice in resources")

    openapi = _text(data["openapi"], "openapi")
    if not openapi.startswith(("http://", "https://")):
        openapi = str(file.parent / openapi)
    return Config(_text(data["target"], "target"), openapi, hosts, *loaded, resources)
