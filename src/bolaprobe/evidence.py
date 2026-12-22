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


def contains_value(reply: Reply, wanted: Any) -> bool:
    """Look for a value in the body and in the headers."""
    for value in [*flatten(reply.body).values(), *(value for _, value in reply.headers)]:
        if same(value, wanted):
            return True
        if isinstance(wanted, str) and isinstance(value, str):
            if len(wanted) >= MIN_SUBSTRING and wanted in value:
                return True
    return False


def shared_fields(owner: Reply, attacker: Reply, object_id: Any) -> list[str]:
    """Names of fields holding the same informative value in both responses.

    Fields are matched by name and not by position, so an object wrapped in
    {"data": ...} is still recognized.
    """

    def informative(reply: Reply) -> list[tuple[str, Any]]:
        pairs = []
        for path, value in flatten(reply.body).items():
            names = [part for part in path if isinstance(part, str)]
            if not names or value in (None, "", [], {}) or isinstance(value, bool):
                continue
            if str(value) != str(object_id):
                pairs.append((names[-1], value))
        return pairs

    theirs = informative(attacker)
    return sorted({name for name, value in informative(owner) if (name, value) in theirs})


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
