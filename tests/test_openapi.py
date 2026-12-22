import json

import pytest

from bolaprobe.openapi import Operation, SpecError, parse_operations


def test_lists_every_operation_with_an_id():
    spec = {
        "openapi": "3.1.0",
        "servers": [{"url": "https://production.example.test"}],
        "paths": {
            "/orders": {"get": {}, "post": {}},
            "/orders/{id}": {"parameters": [], "get": {}, "delete": {}, "summary": "x"},
            "/users/{user}/orders/{id}": {"get": {}},
        },
    }
    assert parse_operations(json.dumps(spec)) == [
        Operation("GET", "/orders/{id}"),
        Operation("DELETE", "/orders/{id}"),
        Operation("GET", "/users/{user}/orders/{id}"),
    ]


def test_accepts_yaml():
    text = "openapi: 3.0.3\npaths:\n  /a/{id}:\n    patch: {}\n"
    assert parse_operations(text) == [Operation("PATCH", "/a/{id}")]


@pytest.mark.parametrize(
    "text", ["", "[]", "a: [", '{"swagger": "2.0", "paths": {}}', '{"openapi": "3.0.0"}']
)
def test_rejects_other_documents(text):
    with pytest.raises(SpecError):
        parse_operations(text)
