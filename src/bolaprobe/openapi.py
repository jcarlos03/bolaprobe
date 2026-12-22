"""List the operations of an OpenAPI 3.x document that take an object ID."""

import json
import re
from dataclasses import dataclass

import yaml

METHODS = ("get", "post", "put", "patch", "delete")
PATH_PARAMETER = re.compile(r"\{[^{}/]+\}")


class SpecError(Exception):
    """The OpenAPI document cannot be used."""


@dataclass(frozen=True)
class Operation:
    method: str
    path: str


def parse_operations(text: str) -> list[Operation]:
    """Read a JSON or YAML document. The ``servers`` list is deliberately ignored."""
    try:
        try:
            spec = json.loads(text)
        except ValueError:
            spec = yaml.safe_load(text)
    except yaml.YAMLError as error:
        raise SpecError("The OpenAPI file is not valid JSON or YAML") from error
    if not isinstance(spec, dict) or not str(spec.get("openapi", "")).startswith("3."):
        raise SpecError("Only OpenAPI 3.x documents are supported")
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        raise SpecError("The OpenAPI document has no paths")
    return [
        Operation(method.upper(), path)
        for path, item in paths.items()
        if PATH_PARAMETER.search(str(path)) and isinstance(item, dict)
        for method in METHODS
        if method in item
    ]
