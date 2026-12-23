"""List the operations of an OpenAPI 3.x document that take an object ID."""

import json
import re
from dataclasses import dataclass
from typing import Any

import yaml

METHODS = ("get", "post", "put", "patch", "delete")
PATH_PARAMETER = re.compile(r"\{[^{}/]+\}")


class SpecError(Exception):
    """The OpenAPI document cannot be used."""


@dataclass(frozen=True)
class Operation:
    method: str
    path: str


def load_spec(text: str) -> dict[str, Any]:
    """Read a JSON or YAML document."""
    try:
        try:
            spec = json.loads(text)
        except ValueError:
            spec = yaml.safe_load(text)
    except yaml.YAMLError as error:
        raise SpecError("The OpenAPI file is not valid JSON or YAML") from error
    except RecursionError as error:
        raise SpecError("The OpenAPI file is nested too deeply") from error
    if not isinstance(spec, dict) or not str(spec.get("openapi", "")).startswith("3."):
        raise SpecError("Only OpenAPI 3.x documents are supported")
    if not isinstance(spec.get("paths"), dict):
        raise SpecError("The OpenAPI document has no paths")
    return spec


def parse_operations(text: str) -> list[Operation]:
    """List the operations with an ID. The ``servers`` list is deliberately ignored."""
    return [
        Operation(method.upper(), path)
        for path, item in load_spec(text)["paths"].items()
        if PATH_PARAMETER.search(str(path)) and isinstance(item, dict)
        for method in METHODS
        if method in item
    ]
