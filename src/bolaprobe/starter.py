"""Write a first configuration from an OpenAPI file, so nobody starts from a blank page.

It is only a draft. Whatever cannot be known from the file is left as CHANGE_ME, and the
scanner refuses to run until a person has filled it in.
"""

import re
from typing import Any

import yaml

from bolaprobe.config import MARKER, OBJECT_ID, UNFINISHED
from bolaprobe.openapi import PATH_PARAMETER, SpecError, load_spec

HEADER = f"""\
# Draft written by bolaprobe. Check every line and replace {UNFINISHED}.
# {MARKER} becomes a random text. It must be in a field that only the owner can see.
"""
SAMPLES = {
    "date": "2030-01-31",
    "date-time": "2030-01-31T10:00:00Z",
    "email": "test@example.test",
    "uuid": "00000000-0000-4000-8000-000000000000",
    "uri": "https://example.test/",
}
MARKER_LENGTH = 19
MAX_DEPTH = 6


def _resolve(spec: dict, schema: Any, depth: int = 0) -> dict:
    """Follow local references and merge allOf.

    Unknown shapes, and references that lead back to themselves, become an empty schema.
    """
    if depth > MAX_DEPTH:
        return {}
    for _ in range(MAX_DEPTH):
        reference = schema.get("$ref") if isinstance(schema, dict) else None
        if not isinstance(reference, str):
            break
        schema = spec if reference.startswith("#/") else {}
        for part in reference.removeprefix("#/").split("/") if schema else ():
            key = part.replace("~1", "/").replace("~0", "~")
            schema = schema.get(key, {}) if isinstance(schema, dict) else {}
    if not isinstance(schema, dict) or "$ref" in schema:
        return {}
    for key in ("anyOf", "oneOf"):
        options = [
            o for o in schema.get(key, []) if isinstance(o, dict) and o.get("type") != "null"
        ]
        if options:
            return _resolve(spec, options[0], depth + 1) if "$ref" in options[0] else options[0]
    merged = {**schema, "properties": dict(schema.get("properties", {}))}
    for part in schema.get("allOf", []):
        part = _resolve(spec, part, depth + 1) if "$ref" in part else part
        merged["properties"] |= part.get("properties", {})
        merged["required"] = [*merged.get("required", []), *part.get("required", [])]
    return merged


def _sample(spec: dict, schema: Any, depth: int = 0) -> Any:
    schema = _resolve(spec, schema)
    for key in ("example", "default", "const"):
        if key in schema:
            return schema[key]
    if schema.get("enum"):
        return schema["enum"][0]
    kinds = schema.get("type")
    kind = next((k for k in kinds if k != "null"), None) if isinstance(kinds, list) else kinds
    if kind in ("integer", "number"):
        return max(1, schema.get("minimum", 1))
    if kind == "boolean":
        return False
    if kind == "array":
        return [_sample(spec, schema.get("items"), depth + 1)] if depth < MAX_DEPTH else []
    if kind == "object" or schema.get("properties"):
        return _object(spec, schema, depth + 1) if depth < MAX_DEPTH else {}
    return SAMPLES.get(schema.get("format"), "test")


def _object(spec: dict, schema: dict, depth: int = 0) -> dict:
    properties = schema.get("properties", {})
    names = [n for n in properties if n in schema.get("required", properties)]
    writable = [n for n in names if not _resolve(spec, properties[n]).get("readOnly")]
    return {name: _sample(spec, properties[name], depth) for name in writable}


def _json_schema(spec: dict, holder: Any) -> dict:
    content = _resolve(spec, holder).get("content", {})
    return _resolve(spec, content.get("application/json", {}).get("schema", {}))


def _marked_body(spec: dict, operation: dict, id_name: str | None) -> dict:
    """A request body with the marker in the first plain text field that is not the ID."""
    schema = _json_schema(spec, operation.get("requestBody", {}))
    body = _object(spec, schema)
    if id_name in body:
        body[id_name] = OBJECT_ID

    def plain_text(name: str) -> bool:
        field = _resolve(spec, schema["properties"][name])
        kind = field.get("type")
        return (
            name != id_name
            and (kind == "string" or (isinstance(kind, list) and "string" in kind))
            and not field.keys() & {"enum", "const", "format", "pattern", "readOnly"}
            and field.get("maxLength", MARKER_LENGTH) >= MARKER_LENGTH
        )

    # The last field is the best guess: names and titles usually come before private details.
    for name in reversed(
        [n for n in body if plain_text(n)] or [*filter(plain_text, schema.get("properties", {}))]
    ):
        body[name] = MARKER
        break
    else:
        body[UNFINISHED] = f"{MARKER} must go in a text field"
    return body


def _name(path: str) -> str:
    words = [p for p in path.split("/") if p and "{" not in p and not re.fullmatch(r"v\d+", p)]
    word = words[-1] if words else "object"
    if word.endswith("ies"):
        return f"{word[:-3]}y"
    return word[:-1] if word.endswith("s") and not word.endswith("ss") else word


def _resource(spec: dict, path: str, item: dict) -> dict:
    resource: dict[str, Any] = {"path": path, "name": _name(path)}
    parameter = PATH_PARAMETER.findall(path)[0].strip("{}")
    parent = path.rsplit("/", 1)[0]
    create = spec["paths"].get(parent, {}).get("post") if path.endswith("}") else None
    if not create:
        resource["existing"] = {
            "id": UNFINISHED,
            "attacker_id": UNFINISHED,
            "private_field": UNFINISHED,
        }
        return resource

    requested = _json_schema(spec, create.get("requestBody", {})).get("properties", {})
    client_id = parameter if parameter in requested else None
    recipe = {"path": parent, "body": _marked_body(spec, create, client_id)}
    if not client_id:
        responses = create.get("responses", {})
        success = next((v for k, v in responses.items() if str(k).startswith("2")), {})
        returned = _json_schema(spec, success).get("properties", {})
        if returned and "id" not in returned:
            recipe["id_field"] = parameter if parameter in returned else UNFINISHED
    resource["create"] = recipe
    update = {m: _marked_body(spec, item[m], client_id) for m in ("put", "patch") if m in item}
    return resource | ({"update": update} if update else {})


def starter_config(text: str, location: str) -> str:
    """Draft a configuration for every path that has one ID and can be read."""
    spec = load_spec(text)
    resources = []
    for path, item in spec["paths"].items():
        if len(PATH_PARAMETER.findall(str(path))) != 1:
            continue
        if isinstance(item, dict) and "get" in item:
            try:
                resources.append(_resource(spec, path, item))
            except (AttributeError, KeyError, TypeError, ValueError) as error:
                raise SpecError(f"The description of {path} is not valid OpenAPI") from error
    config = {
        "target": f"http://{UNFINISHED}",
        "openapi": location,
        "authorized_hosts": [UNFINISHED],
        "users": {name: {"token_env": f"BOLAPROBE_TOKEN_{name}"} for name in ("A", "B")},
        "resources": resources,
    }
    return HEADER + yaml.safe_dump(config, sort_keys=False, allow_unicode=True, width=100)
