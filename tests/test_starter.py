import json

import pytest
import yaml

from bolaprobe.openapi import SpecError, load_spec
from bolaprobe.starter import starter_config


def draft(paths, schemas=None):
    spec = {"openapi": "3.1.0", "paths": paths, "components": {"schemas": schemas or {}}}
    return yaml.safe_load(starter_config(json.dumps(spec), "openapi.json"))["resources"]


def post(schema, returned=None):
    operation = {"requestBody": {"content": {"application/json": {"schema": schema}}}}
    if returned:
        content = {"application/json": {"schema": {"type": "object", "properties": returned}}}
        operation["responses"] = {"201": {"content": content}}
    return operation


TEXT = {"type": "string"}


def test_the_id_is_taken_from_the_request_when_the_client_chooses_it():
    schema = {"type": "object", "properties": {"title": TEXT, "secret": TEXT}}
    (book,) = draft({"/books/v1": {"post": post(schema)}, "/books/v1/{title}": {"get": {}}})
    assert book["name"] == "book"
    assert book["create"] == {
        "path": "/books/v1",
        "body": {"title": "{{id}}", "secret": "{{marker}}"},
    }


def test_references_and_typical_schemas():
    schemas = {
        "Base": {
            "type": "object",
            "required": ["day"],
            "properties": {"day": {"$ref": "#/components/schemas/Day"}},
        },
        "Day": {"type": "string", "format": "date"},
        "Trip": {
            "allOf": [
                {"$ref": "#/components/schemas/Base"},
                {
                    "required": ["kind", "seats"],
                    "properties": {
                        "kind": {"enum": ["bus", "train"]},
                        "seats": {"type": "integer", "minimum": 2},
                        "comment": {"type": ["string", "null"]},
                    },
                },
            ]
        },
    }
    paths = {
        "/trips": {"post": post({"$ref": "#/components/schemas/Trip"}, {"tripId": TEXT})},
        "/trips/{tripId}": {"get": {}},
    }
    (trip,) = draft(paths, schemas)
    assert trip["create"]["body"] == {
        "day": "2030-01-31",
        "kind": "bus",
        "seats": 2,
        "comment": "{{marker}}",
    }
    assert trip["create"]["id_field"] == "tripId"


def test_what_cannot_be_known_is_left_for_a_person():
    paths = {
        "/me/{id}": {"get": {}},
        "/flags": {"post": post({"type": "object", "properties": {"on": {"type": "boolean"}}})},
        "/flags/{id}": {"get": {}},
        "/hidden/{id}": {"delete": {}},
    }
    me, flag = draft(paths)
    assert me["existing"]["private_field"] == "CHANGE_ME"
    assert "CHANGE_ME" in flag["create"]["body"]


def test_circular_references_end():
    schemas = {
        "Loop": {"$ref": "#/components/schemas/Loop"},
        "Node": {
            "type": "object",
            "properties": {"text": TEXT, "next": {"$ref": "#/components/schemas/Node"}},
        },
    }
    for name in schemas:
        reference = {"$ref": f"#/components/schemas/{name}"}
        assert draft({"/n": {"post": post(reference)}, "/n/{id}": {"get": {}}}, schemas)


@pytest.mark.parametrize("key", ["anyOf", "oneOf", "allOf"])
def test_references_that_come_back_through_a_combination_end(key):
    reference = {"$ref": "#/components/schemas/Loop"}
    schemas = {"Loop": {key: [reference, {"type": "string"}]}}
    (item,) = draft({"/n": {"post": post(reference)}, "/n/{id}": {"get": {}}}, schemas)
    assert "CHANGE_ME" in item["create"]["body"]


@pytest.mark.parametrize(
    "schema", [{"properties": ["x"]}, {"type": "object", "properties": {"n": {"enum": 3}}}]
)
def test_a_malformed_schema_names_the_path(schema):
    with pytest.raises(SpecError, match="/n/{id}"):
        draft({"/n": {"post": post(schema)}, "/n/{id}": {"get": {}}})


def test_a_document_nested_too_deeply_is_refused():
    with pytest.raises(SpecError):
        load_spec("[" * 200_000 + "]" * 200_000)
