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
