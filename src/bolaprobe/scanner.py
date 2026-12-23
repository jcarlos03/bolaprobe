"""Run the controls and the attacks, then clean up."""

import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

from bolaprobe.client import ProbeError, Reply, ScopedClient, Step, User
from bolaprobe.config import MARKER, OBJECT_ID, Config, ConfigError, Resource, fill
from bolaprobe.evidence import contains_value, matches, stored_marker
from bolaprobe.openapi import PATH_PARAMETER, Operation
from bolaprobe.verdict import (
    GONE,
    Effect,
    Judgement,
    Severity,
    Verdict,
    judge_read,
    judge_write,
    severity_for,
)

ATTEMPTS = {"GET": "read", "PUT": "replace", "PATCH": "modify", "DELETE": "delete"}
RESULTS = {"GET": "reads", "PUT": "replaces", "PATCH": "modifies", "DELETE": "deletes"}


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
    effect: Effect | None = None


@dataclass(frozen=True)
class PlannedTest:
    operation: Operation
    resource: Resource | None
    skip_reason: str | None

    def action(self, effect: Effect | None = None) -> str:
        """Say what B did, or only what B tried when nothing else has been shown."""
        method = self.operation.method
        if self.resource is None or method not in ATTEMPTS:
            return "-"
        target = f"user A's {self.resource.name}"
        if effect is Effect.LEAKED:
            return f"user B sees {target} in the answer to {method}"
        if effect is Effect.DELETED:
            return f"user B deletes {target}{'' if method == 'DELETE' else f' with {method}'}"
        if effect:
            return f"user B {RESULTS[method]} {target}"
        return f"user B tries to {ATTEMPTS[method]} {target}"


@dataclass
class OwnedObject:
    """An object created by the tool. Writes are only ever sent to these.

    An ID in the answer to a create request is not enough to be one of them, because the API
    may have returned an older object. The owner must have read this scan's marker in it.
    """

    resource: Resource
    owner: User
    id: str | int
    marker: str
    sent: Any
    last_write: tuple[str, Any] | None = None

    def verified(self, reply: Reply) -> bool:
        marker, body = self.last_write or (self.marker, self.sent)
        return stored_marker(reply, body, marker, self.id)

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
        if method not in ATTEMPTS:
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
        # Path of an object of B's, and how to tell that B can read it.
        self._attacker_proof: dict[str, tuple[str, Callable[[Reply], bool]]] = {}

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
            reason = test.skip_reason
            return Finding(
                method, path, test.action(), Verdict.SKIPPED, reason, resource=test.resource
            )
        first_step, evidence = len(self.client.log), None
        try:
            if test.resource.existing:
                judgement, evidence = self._read_existing(test.resource)
            else:
                self._check_attacker(test.resource)
                if method == "GET":
                    judgement, evidence = self._read_created(test.resource)
                else:
                    judgement, evidence = self._write(test.resource, method)
            verdict, reason, effect = judgement
            if verdict is Verdict.OK and effect is not Effect.PUBLIC:
                self._check_attacker_again(test.resource)
        except ProbeError as error:
            verdict, reason, effect = Verdict.INCONCLUSIVE, str(error), None
        severity = None
        if verdict is Verdict.VULNERABLE:
            severity = severity_for(effect, test.resource.sensitivity)
        return Finding(
            method,
            path,
            test.action(effect),
            verdict,
            reason,
            severity,
            self.client.log[first_step:],
            test.resource,
            evidence,
            effect,
        )

    # Building blocks

    def _create(self, resource: Resource, user: User) -> tuple[OwnedObject, Reply]:
        """Create an object and return it with its owner's first look at it."""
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
            if reply.status >= 500:
                self.leftovers.append(
                    f"POST {recipe.path} failed with {reply.status}; it may have created an object"
                )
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
        created = OwnedObject(resource, user, object_id, marker, body)
        try:
            seen = self._read_own(created)
        except ProbeError:
            self.leftovers.append(
                f"{created.path} (user {user.name}): not confirmed as created by this scan, "
                "so it was not touched"
            )
            raise
        self.created.append(created)
        if matches(str(object_id), marker):
            raise ProbeError(
                f"The API builds the ID from the field with {MARKER}, so B would know it. "
                "Put the marker in another field."
            )
        return created, seen

    def _read_own(self, target: OwnedObject) -> Reply:
        reply = self.client.send(target.owner, "GET", target.path)
        if not target.verified(reply):
            if reply.ok:
                raise ProbeError(
                    f"Control failed: user {target.owner.name} read their own "
                    f"{target.resource.name}, but not the value that was sent in the field "
                    f"with {MARKER}."
                )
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
                own, _ = self._create(resource, self.b)
                self._attacker_proof[resource.path] = (own.path, own.verified)
            except ProbeError as error:
                self._attacker_problems[resource.path] = str(error)
        if problem := self._attacker_problems[resource.path]:
            raise ProbeError(problem)

    def _check_attacker_again(self, resource: Resource) -> None:
        """Prove that B was blocked for not being the owner, and not for a session that expired."""
        if resource.path not in self._attacker_proof:
            raise ProbeError(
                "B was blocked, but there is no object of B's to prove that the account works. "
                "Add attacker_id to the configuration."
            )
        path, readable = self._attacker_proof[resource.path]
        reply = self.client.send(self.b, "GET", path)
        if not readable(reply):
            raise ProbeError(
                f"B was blocked, but could no longer read their own {resource.name} either "
                f"(HTTP {reply.status}). The session may have expired."
            )

    # Tests

    def _read_created(self, resource: Resource) -> tuple[Judgement, Any]:
        target, owner = self._create(resource, self.a)
        return self._attack_read(
            resource, target.path, target.id, target.marker, owner, target.verified
        )

    def _read_existing(self, resource: Resource) -> tuple[Judgement, Any]:
        existing = resource.existing
        path = object_path(resource, existing.id)
        owner = self.client.send(self.a, "GET", path)
        value = get_field(owner.body, existing.private_field)
        if not owner.ok or value in (None, "") or isinstance(value, (bool, dict, list)):
            raise ProbeError(
                f"Control failed: user A cannot read '{existing.private_field}' "
                f"(HTTP {owner.status})."
            )
        if matches(str(existing.id), str(value)):
            raise ProbeError(
                f"'{existing.private_field}' is part of the object's ID, which B already knows. "
                "Choose another private_field."
            )
        if existing.attacker_id is not None:

            def readable(reply: Reply) -> bool:
                return reply.ok and get_field(reply.body, existing.private_field) is not None

            own_path = object_path(resource, existing.attacker_id)
            own = self.client.send(self.b, "GET", own_path)
            if not readable(own):
                raise ProbeError(
                    f"Control failed: user B cannot read their own {resource.name} "
                    f"(HTTP {own.status})."
                )
            if contains_value(own, value):
                raise ProbeError(
                    f"'{existing.private_field}' has the same value for A and B, "
                    "so it cannot identify A's data."
                )
            self._attacker_proof[resource.path] = (own_path, readable)
        return self._attack_read(
            resource,
            path,
            existing.id,
            value,
            owner,
            lambda reply: reply.ok and get_field(reply.body, existing.private_field) == value,
        )

    def _attack_read(
        self,
        resource: Resource,
        path: str,
        object_id: Any,
        private_value: Any,
        owner: Reply,
        verified: Callable[[Reply], bool],
    ) -> tuple[Judgement, Any]:
        attacker = self.client.send(self.b, "GET", path, phase="attack")
        try:
            after = self.client.send(self.a, "GET", path, phase="check")
            if not verified(after):
                after = None
        except ProbeError:
            after = None
        anonymous = None
        if contains_value(attacker, private_value) and not resource.public:
            try:
                anonymous = self.client.send(None, "GET", path, phase="check")
            except ProbeError:
                anonymous = None
        judgement = judge_read(
            private_value, object_id, owner, attacker, after, anonymous, resource.public
        )
        return judgement, private_value

    def _read_state(self, item: OwnedObject, phase: str) -> Reply:
        """Repeat a missing read once before treating the object as absent."""
        reply = self.client.send(item.owner, "GET", item.path, phase=phase)
        if reply.status in GONE:
            reply = self.client.send(item.owner, "GET", item.path, phase=phase)
        return reply

    def _confirm_absence(self, target: OwnedObject, missing: Reply) -> tuple[Reply | None, bool]:
        """Check the original again after the control and retain uncertain cleanup entries."""
        self.created.remove(target)  # The control may be assigned the same ID.
        keep = True
        try:
            try:
                control, _ = self._create(target.resource, self.a)
            except ProbeError:
                return missing, False
            if control.path == target.path:
                # A has just read the new object at this address, so the old one is gone.
                keep = False
                return missing, True
            try:
                latest = self.client.send(target.owner, "GET", target.path, phase="check")
            except ProbeError:
                return None, False
            keep = latest.status not in GONE
            return latest, not keep
        finally:
            if keep:
                self.created.append(target)

    def _write(self, resource: Resource, method: str) -> tuple[Judgement, Any]:
        def attempt(
            user: User, target: OwnedObject
        ) -> tuple[Reply | None, str | None, Any, Reply | None]:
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
            try:
                after = self._read_state(target, phase)
            except ProbeError:
                after = None
            if after and marker and stored_marker(after, body, marker, target.id):
                target.last_write = (marker, body)
            return reply, marker, body, after

        # If A cannot do this either, B being rejected would prove nothing.
        spare, _ = self._create(resource, self.a)
        reply, marker, _, after = attempt(self.a, spare)
        missing = after is not None and after.status in GONE
        if missing:
            self.created.remove(spare)
        worked = spare.last_write is not None if marker else missing
        if not worked:
            raise ProbeError(
                f"Control failed: {method} had no visible effect for user A, the owner "
                f"({f'HTTP {reply.status}' if reply else 'no answer'})."
            )

        target, before = self._create(resource, self.a)
        before_again = self._read_own(target)
        public_view = self.client.send(self.b, "GET", target.path) if resource.public else None
        reply, marker, body, after = attempt(self.b, target)
        others_found = False
        if after and after.status in GONE:
            after, others_found = self._confirm_absence(target, after)
            if after and marker and stored_marker(after, body, marker, target.id):
                target.last_write = (marker, body)
        judgement = judge_write(
            target.marker,
            marker,
            target.id,
            before,
            before_again,
            reply,
            after,
            body,
            others_found=others_found,
            public_view=public_view,
        )
        return judgement, marker if target.last_write else target.marker

    def _clean_up(self) -> None:
        for item in self.created:
            try:
                problem = self._delete(item)
            except ProbeError:
                problem = "no answer, so it may still be there"
            if problem:
                self.leftovers.append(f"{item.path} (user {item.owner.name}): {problem}")

    def _delete(self, item: OwnedObject) -> str | None:
        """Delete one object and return the problem, if any.

        The owner looks before and after: the ID may belong to something else by now, and
        an API can answer 200 without having deleted anything.
        """
        if Operation("DELETE", item.resource.path) not in self.operations:
            return "the API has no DELETE for it"

        found = self._read_state(item, "cleanup")
        if found.status in GONE:
            return "already missing before cleanup; deletion could not be verified"
        if not item.verified(found):
            return f"not deleted, because it no longer has this scan's data (HTTP {found.status})"
        try:
            self.client.send(item.owner, "DELETE", item.path, phase="cleanup")
        except ProbeError:
            pass  # It may have worked anyway.
        left = self._read_state(item, "cleanup")
        if left.status in GONE:
            return None
        return f"could not confirm that it was deleted (HTTP {left.status})"
