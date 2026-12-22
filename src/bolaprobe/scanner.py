"""Run the controls and the attacks, then clean up."""

import secrets
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

from bolaprobe.client import ProbeError, Reply, ScopedClient, Step, User
from bolaprobe.config import MARKER, OBJECT_ID, Config, ConfigError, Resource, fill
from bolaprobe.evidence import contains_value
from bolaprobe.openapi import PATH_PARAMETER, Operation
from bolaprobe.verdict import Severity, Verdict, judge_read, judge_write, severity_for

VERBS = {"GET": "reads", "PUT": "replaces", "PATCH": "modifies", "DELETE": "deletes"}
GONE = {404, 410}


@dataclass(frozen=True)
class Finding:
    method: str
    path: str
    action: str
    verdict: Verdict
    reason: str
    severity: Severity | None = None
    steps: list[Step] = field(default_factory=list)
    resource: Resource | None = None
    evidence: Any = None  # The private or written value, highlighted in the report


@dataclass(frozen=True)
class PlannedTest:
    operation: Operation
    resource: Resource | None
    skip_reason: str | None

    @property
    def action(self) -> str:
        if self.resource is None or self.operation.method not in VERBS:
            return "-"
        return f"user B {VERBS[self.operation.method]} user A's {self.resource.name}"


@dataclass(frozen=True)
class OwnedObject:
    """An object created by the tool. Writes are only ever sent to these."""

    resource: Resource
    owner: User
    id: str | int
    marker: str

    @property
    def path(self) -> str:
        return object_path(self.resource, self.id)


def object_path(resource: Resource, object_id: str | int) -> str:
    return PATH_PARAMETER.sub(lambda _: quote(str(object_id), safe=""), resource.path)


def get_field(body: Any, dotted_name: str) -> Any:
    for name in dotted_name.split("."):
        body = body.get(name) if isinstance(body, dict) else None
    return body


def new_marker() -> str:
    return f"bp-{secrets.token_hex(8)}"


def plan(config: Config, operations: list[Operation]) -> list[PlannedTest]:
    """Decide what will be tested, and say why for everything that will not."""
    resources = {resource.path: resource for resource in config.resources}
    if unknown := resources.keys() - {operation.path for operation in operations}:
        raise ConfigError(f"Not in the OpenAPI file: {', '.join(sorted(unknown))}")

    def skip_reason(operation: Operation, resource: Resource | None) -> str | None:
        method = operation.method
        if len(PATH_PARAMETER.findall(operation.path)) > 1:
            return "Paths with more than one ID are not supported."
        if method not in VERBS:
            return "POST actions are not supported."
        if resource is None:
            return "This path is not in the configuration."
        if method != "GET" and resource.create is None:
            return "Only objects created by bolaprobe are modified."
        if method in ("PUT", "PATCH") and method not in resource.update:
            return f"No {method} body in the configuration."
        return None

    return [
        PlannedTest(operation, resource, skip_reason(operation, resource))
        for operation in operations
        for resource in [resources.get(operation.path)]
    ]


class Scanner:
    def __init__(self, client: ScopedClient, config: Config, operations: list[Operation]):
        self.client = client
        self.a, self.b = config.owner, config.attacker
        self.operations = set(operations)
        self.tests = plan(config, operations)
        self.created: list[OwnedObject] = []
        self.leftovers: list[str] = []
        self._attacker_problems: dict[str, str | None] = {}

    def run(self) -> list[Finding]:
        findings = []
        try:
            for test in self.tests:
                findings.append(self._run_test(test))
                log = self.client.log
                if log and all(step.status is None for step in log):
                    raise ProbeError(f"Could not reach {self.client.target}")
        finally:
            self._clean_up()
        return findings

    def _run_test(self, test: PlannedTest) -> Finding:
        method, path = test.operation.method, test.operation.path
        if test.skip_reason:
            return Finding(
                method, path, test.action, Verdict.SKIPPED, test.skip_reason, resource=test.resource
            )
        first_step, evidence = len(self.client.log), None
        try:
            if test.resource.existing:
                verdict, reason, evidence = self._read_existing(test.resource)
            else:
                self._check_attacker(test.resource)
                if method == "GET":
                    verdict, reason, evidence = self._read_created(test.resource)
                else:
                    verdict, reason, evidence = self._write(test.resource, method)
        except ProbeError as error:
            verdict, reason = Verdict.INCONCLUSIVE, str(error)
        severity = None
        if verdict is Verdict.VULNERABLE:
            severity = severity_for(method, test.resource.sensitivity)
        steps = self.client.log[first_step:]
        return Finding(
            method, path, test.action, verdict, reason, severity, steps, test.resource, evidence
        )

    # Building blocks

    def _create(self, resource: Resource, user: User) -> OwnedObject:
        marker, recipe = new_marker(), resource.create
        chosen_id = f"test-{secrets.token_hex(8)}"
        body = fill(fill(recipe.body, MARKER, marker), OBJECT_ID, chosen_id)
        try:
            reply = self.client.send(user, "POST", recipe.path, body)
        except ProbeError:
            self.leftovers.append(
                f"POST {recipe.path} got no answer; it may have created an object"
            )
            raise
        if not reply.ok:
            raise ProbeError(
                f"Control failed: user {user.name} could not create the {resource.name} "
                f"(HTTP {reply.status})."
            )
        object_id = get_field(reply.body, recipe.id_field) if recipe.id_field else chosen_id
        # "." and ".." would point to a different URL.
        usable = isinstance(object_id, (str, int)) and not isinstance(object_id, bool)
        if not usable or object_id in ("", ".", ".."):
            self.leftovers.append(f"POST {recipe.path} created an object without a usable ID")
            raise ProbeError(f"The create response has no usable '{recipe.id_field}'.")
        if any(o.resource is resource and str(o.id) == str(object_id) for o in self.created):
            raise ProbeError("The create request returned an object that already existed.")
        created = OwnedObject(resource, user, object_id, marker)
        self.created.append(created)
        return created

    def _read_own(self, target: OwnedObject) -> Reply:
        reply = self.client.send(target.owner, "GET", target.path)
        if not contains_value(reply, target.marker):
            raise ProbeError(
                f"Control failed: user {target.owner.name} cannot read their own "
                f"{target.resource.name} (HTTP {reply.status})."
            )
        return reply

    def _check_attacker(self, resource: Resource) -> None:
        """Prove that B's account works. Otherwise a bad token would look like good security."""
        if Operation("GET", resource.path) not in self.operations:
            raise ProbeError("The API has no GET for this path, so results cannot be checked.")
        if resource.path not in self._attacker_problems:
            self._attacker_problems[resource.path] = None
            try:
                self._read_own(self._create(resource, self.b))
            except ProbeError as error:
                self._attacker_problems[resource.path] = str(error)
        if problem := self._attacker_problems[resource.path]:
            raise ProbeError(problem)

    # Tests

    def _read_created(self, resource: Resource) -> tuple[Verdict, str, Any]:
        target = self._create(resource, self.a)
        owner = self._read_own(target)
        return self._attack_read(resource, target.path, target.id, target.marker, owner)

    def _read_existing(self, resource: Resource) -> tuple[Verdict, str, Any]:
        existing = resource.existing
        path = object_path(resource, existing.id)
        owner = self.client.send(self.a, "GET", path)
        value = get_field(owner.body, existing.private_field)
        if not owner.ok or value in (None, "") or isinstance(value, (bool, dict, list)):
            raise ProbeError(
                f"Control failed: user A cannot read '{existing.private_field}' "
                f"(HTTP {owner.status})."
            )
        if existing.attacker_id is not None:
            own = self.client.send(self.b, "GET", object_path(resource, existing.attacker_id))
            if not own.ok or get_field(own.body, existing.private_field) is None:
                raise ProbeError(
                    f"Control failed: user B cannot read their own {resource.name} "
                    f"(HTTP {own.status})."
                )
            if contains_value(own, value):
                raise ProbeError(
                    f"'{existing.private_field}' has the same value for A and B, "
                    "so it cannot identify A's data."
                )
        return self._attack_read(resource, path, existing.id, value, owner)

    def _attack_read(
        self, resource: Resource, path: str, object_id: Any, private_value: Any, owner: Reply
    ) -> tuple[Verdict, str, Any]:
        attacker = self.client.send(self.b, "GET", path, phase="attack")
        after = self.client.send(self.a, "GET", path, phase="check")
        anonymous = None
        if contains_value(attacker, private_value) and not resource.public:
            anonymous = self.client.send(None, "GET", path, phase="check")
        verdict, reason = judge_read(
            private_value, object_id, owner, attacker, after, anonymous, resource.public
        )
        return verdict, reason, private_value

    def _write(self, resource: Resource, method: str) -> tuple[Verdict, str, Any]:
        def attempt(user: User, target: OwnedObject) -> tuple[Reply | None, str | None, Reply]:
            """Write as ``user``, then read the object as its owner.

            The object is read even if the write got no answer, because the API may have
            carried it out before the connection was lost.
            """
            marker = body = None
            attack = user is self.b
            if method != "DELETE":
                marker = new_marker()
                body = fill(resource.update[method], MARKER, marker)
                body = fill(body, OBJECT_ID, str(target.id))
            try:
                phase = "attack" if attack else "control"
                reply = self.client.send(user, method, target.path, body, phase)
            except ProbeError:
                reply = None
            phase = "check" if attack else "control"
            after = self.client.send(self.a, "GET", target.path, phase=phase)
            if after.status in GONE:
                self.created.remove(target)  # Nothing to clean up, and its ID may be reused.
            return reply, marker, after

        # If A cannot do this either, B being rejected would prove nothing.
        reply, marker, after = attempt(self.a, self._create(resource, self.a))
        worked = contains_value(after, marker) if marker else after.status in GONE
        if not worked:
            raise ProbeError(
                f"Control failed: {method} had no visible effect for user A, the owner "
                f"({f'HTTP {reply.status}' if reply else 'no answer'})."
            )

        target = self._create(resource, self.a)
        before, before_again = self._read_own(target), self._read_own(target)
        reply, marker, after = attempt(self.b, target)
        verdict, reason = judge_write(target.marker, marker, before, before_again, reply, after)
        landed = marker and contains_value(after, marker)
        return verdict, reason, marker if landed else target.marker

    def _clean_up(self) -> None:
        for item in self.created:
            description = f"{item.path} (user {item.owner.name})"
            if Operation("DELETE", item.resource.path) not in self.operations:
                self.leftovers.append(description)
                continue
            try:
                reply = self.client.send(item.owner, "DELETE", item.path, phase="cleanup")
            except ProbeError:
                self.leftovers.append(description)
                continue
            if not reply.ok and reply.status not in GONE:
                self.leftovers.append(description)
