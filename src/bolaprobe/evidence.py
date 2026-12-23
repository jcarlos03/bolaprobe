"""Search and compare response bodies."""

from typing import Any

from bolaprobe.client import Reply

# Shorter strings must match a whole value: "Ana" would otherwise be found inside "Banana".
MIN_SUBSTRING = 6


def flatten(value: Any) -> dict[tuple, Any]:
    """Map the path of every leaf to its value: {"a": [1]} becomes {("a", 0): 1}."""
    leaves = {}
    pending = [((), value)]  # A stack, because recursion would fail on deeply nested bodies.
    while pending:
        path, node = pending.pop()
        if isinstance(node, dict) and node:
            pending += [((*path, key), child) for key, child in node.items()]
        elif isinstance(node, list) and node:
            pending += [((*path, index), child) for index, child in enumerate(node)]
        else:
            leaves[path] = node
    return leaves


def same(left: Any, right: Any) -> bool:
    """Equality that does not treat True as 1."""
    return left == right and isinstance(left, bool) == isinstance(right, bool)


def matches(value: Any, wanted: Any) -> bool:
    """Whether a value is the wanted one, or a text that contains it."""
    if isinstance(wanted, str) and isinstance(value, str) and len(wanted) >= MIN_SUBSTRING:
        return wanted in value
    return same(value, wanted)


def contains_value(reply: Reply, wanted: Any) -> bool:
    """Look for a value in the body and in the headers."""
    values = [*flatten(reply.body).values(), *(value for _, value in reply.headers)]
    return any(matches(value, wanted) for value in values)


def stored_marker(reply: Reply, sent: Any, marker: str, object_id: str | int) -> bool:
    """Verify one record. Never use an echoed request in metadata as proof of ownership."""
    if not reply.ok or not reply.is_json:
        return False
    expected = {
        path: value
        for path, value in flatten(sent).items()
        if path and isinstance(value, str) and marker in value
    }
    if not expected:
        return False

    record = reply.body
    if isinstance(record, dict):
        wrappers = [record[k] for k in ("data", "item") if isinstance(record.get(k), dict | list)]
        if wrappers:
            if len(wrappers) != 1 or any(path[0] in record for path in expected):
                return False
            record = wrappers[0]
    if isinstance(record, list) and len(record) == 1:
        record = record[0]
    if not isinstance(record, dict):
        return False
    if "id" in record and str(record["id"]) != str(object_id):
        return False
    fields = flatten(record)
    return all(fields.get(path) in (value, f"<p>{value}</p>") for path, value in expected.items())


def shared_fields(owner: Reply, attacker: Reply, object_id: Any, *known: Any) -> list[str]:
    """Names of fields holding the same informative value in both responses.

    Fields are matched by name and not by position, so an object wrapped in
    {"data": ...} is still recognized. ``known`` has bodies that B already had, such as the
    one B sent: an API that repeats them is not giving anything away.
    """

    def informative(body: Any) -> list[tuple[str, Any]]:
        pairs = []
        for path, value in flatten(body).items():
            names = [part for part in path if isinstance(part, str)]
            if not names or value in (None, "", [], {}) or isinstance(value, bool):
                continue
            if str(value) != str(object_id):
                pairs.append((names[-1], value))
        return pairs

    theirs = informative(attacker.body)
    old = [pair for body in known for pair in informative(body)]
    return sorted(
        {
            name
            for name, value in informative(owner.body)
            if (name, value) in theirs and (name, value) not in old
        }
    )


def changed(first: Reply, second: Reply, after: Reply) -> bool:
    """Whether ``after`` differs from the baseline.

    The baseline is read twice so that fields which differ on every read, such
    as a view counter, are not mistaken for a change.
    """
    one, two, new = (flatten(reply.body) for reply in (first, second, after))
    missing = object()
    volatile = {p for p in one | two if not same(one.get(p, missing), two.get(p, missing))}
    return any(
        not same(two.get(path, missing), new.get(path, missing))
        for path in (two | new).keys() - volatile
    )
