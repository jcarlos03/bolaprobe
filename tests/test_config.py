import copy

import pytest
import yaml

from bolaprobe.config import ConfigError, load_config

VALID = {
    "target": "http://127.0.0.1:8000",
    "openapi": "openapi.json",
    "authorized_hosts": ["127.0.0.1:8000"],
    "users": {"A": {"token_env": "T_A"}, "B": {"token_env": "T_B"}},
    "resources": [
        {
            "path": "/orders/{id}",
            "name": "order",
            "create": {"path": "/orders", "body": {"note": "{{marker}}"}},
            "update": {"put": {"note": "{{marker}}"}},
        },
        {
            "path": "/profile/{id}",
            "name": "profile",
            "existing": {"id": 1, "attacker_id": 2, "private_field": "email"},
        },
    ],
}
ENV = {"T_A": "token-a", "T_B": "token-b"}


def load(tmp_path, data, env=ENV):
    file = tmp_path / "bolaprobe.yml"
    file.write_text(data if isinstance(data, str) else yaml.safe_dump(data), encoding="utf-8")
    return load_config(file, env)


def test_valid_config(tmp_path):
    config = load(tmp_path, VALID)
    assert config.owner.token == "token-a"
    assert config.attacker.name == "B"
    assert config.openapi == str(tmp_path / "openapi.json")
    order, profile = config.resources
    assert order.create.id_field == "id"
    assert order.update == {"PUT": {"note": "{{marker}}"}}
    assert (order.sensitivity, order.public) == ("normal", False)
    assert (profile.existing.id, profile.existing.attacker_id) == (1, 2)


def broken(path, value):
    data = copy.deepcopy(VALID)
    node = data
    for key in path[:-1]:
        node = node[key]
    if value is None:
        del node[path[-1]]
    else:
        node[path[-1]] = value
    return data


@pytest.mark.parametrize(
    ("path", "value", "message"),
    [
        (["target"], None, "target"),
        (["authorized_hosts"], None, "authorized_hosts"),
        (["authorized_hosts"], "127.0.0.1:8000", "authorized_hosts"),
        (["resources"], [], "resources"),
        (["users", "B"], None, "users.B"),
        (["resources", 0, "pubic"], True, "pubic"),
        (["resources", 0, "sensitivity"], "extreme", "sensitivity"),
        (["resources", 0, "public"], "no", "public"),
        (["resources", 0, "path"], "/orders", "path"),
        (["resources", 0, "create"], None, "create"),
        (["resources", 0, "create", "body"], {"note": "fixed"}, "marker"),
        (["resources", 0, "update", "put"], {"note": "fixed"}, "marker"),
        (["resources", 0, "update", "delete"], {"note": "{{marker}}"}, "delete"),
        (["resources", 0, "create", "body"], {"note": "{{marker}}", "n": float("nan")}, "JSON"),
        (["resources", 0, "create", "id_field"], "CHANGE_ME", r"resources\[0\].create.id_field"),
        (["resources", 1, "path"], "/orders/{id}", "twice"),
        (["resources", 1, "existing", "attacker_id"], None, "attacker_id"),
        (["resources", 1, "existing", "attacker_id"], 1, "different"),
    ],
)
def test_mistakes_are_explained(tmp_path, path, value, message):
    with pytest.raises(ConfigError, match=message):
        load(tmp_path, broken(path, value))


@pytest.mark.parametrize("text", ["", "- a", "a: [", "42"])
def test_files_that_are_not_a_mapping(tmp_path, text):
    with pytest.raises(ConfigError):
        load(tmp_path, text)


def test_tokens_must_exist_and_differ(tmp_path):
    with pytest.raises(ConfigError, match="T_B"):
        load(tmp_path, VALID, {"T_A": "x"})
    with pytest.raises(ConfigError, match="same token"):
        load(tmp_path, VALID, {"T_A": "x", "T_B": "x"})


def test_missing_file(tmp_path):
    with pytest.raises(ConfigError, match="Cannot read"):
        load_config(tmp_path / "nope.yml", ENV)


@pytest.mark.parametrize("token", ["contrase\u00f1a", "two words", "line\n"])
def test_impossible_tokens_are_explained_without_printing_them(tmp_path, token):
    with pytest.raises(ConfigError, match="T_A") as error:
        load(tmp_path, VALID, ENV | {"T_A": token})
    assert token not in str(error.value)


def test_unquoted_dates_stay_as_text(tmp_path):
    text = yaml.safe_dump(VALID).replace(
        "note: '{{marker}}'", "{note: '{{marker}}', d: 2026-01-31}"
    )
    text = text.replace("body:\n      {", "body: {").replace("put:\n      {", "put: {")
    assert load(tmp_path, text).resources[0].create.body["d"] == "2026-01-31"


def test_id_can_be_chosen_by_the_client(tmp_path):
    body = {"title": "{{id}}", "secret": "{{marker}}"}
    data = broken(["resources", 0, "create", "body"], body)
    assert load(tmp_path, data).resources[0].create.id_field is None
    data["resources"][0]["create"]["id_field"] = "id"
    with pytest.raises(ConfigError, match="not both"):
        load(tmp_path, data)


def test_an_unfinished_field_name_is_refused_too(tmp_path):
    data = broken(["resources", 0, "create", "body"], {"CHANGE_ME": "{{marker}}"})
    with pytest.raises(ConfigError, match=r"resources\[0\]\.create\.body\.CHANGE_ME"):
        load(tmp_path, data)


@pytest.mark.parametrize("value", [["low"], {"low": 1}, 1])
def test_sensitivity_of_the_wrong_type_is_explained(tmp_path, value):
    with pytest.raises(ConfigError, match="sensitivity"):
        load(tmp_path, broken(["resources", 0, "sensitivity"], value))


def test_a_file_that_contains_itself_is_explained(tmp_path):
    text = yaml.safe_dump(VALID).replace("      note: '{{marker}}'", "      note: &x [*x]", 1)
    with pytest.raises(ConfigError, match="nested"):
        load(tmp_path, text)


@pytest.mark.parametrize("key", [1, False, None])
def test_body_keys_must_be_strings(tmp_path, key):
    body = {key: "x", str(key): "{{marker}}"}
    with pytest.raises(ConfigError, match=r"resources\[0\].create.body.*string"):
        load(tmp_path, broken(["resources", 0, "create", "body"], body))
