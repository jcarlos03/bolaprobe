# bolaprobe design

## Goal

Given an OpenAPI description and two test users, find out whether user B can read,
change or delete objects that belong to user A. This is Broken Object Level
Authorization (BOLA, also called IDOR), API1 in the OWASP API Security Top 10 2023.

The tool must be small enough to read in one sitting, and every result must be explainable.

Out of scope for v1: web interface, AI, other vulnerability classes.

## How ownership is known

| Option | Good | Bad |
|---|---|---|
| User lists object IDs by hand | Simple | Delete tests destroy the listed data |
| Infer owners from responses | Little configuration | Wrong for shared or public data |
| **Create the objects as each user (chosen)** | Owner is known | Each resource needs a creation recipe |

Every created object carries a random marker. User B never sends A's marker, so finding it
in B's response proves that B received A's data.

Some APIs let the client choose the ID, such as a book identified by its title. The `{{id}}`
placeholder covers them. It is a different value from the marker because an error that repeats
the ID back to B is not a leak.

Objects that cannot be created, such as a profile, are configured with an ID and a private
field. Only reads are tested on them.

An ID in the answer to a create request does not prove that the object is new, because some APIs
return an existing one. So the owner reads the object first, and it is only used, changed or
deleted if the marker is in the field where it was sent. Before the final delete the owner looks
again. What this cannot detect is an API that overwrites an older object when asked to create
one, or another program that changes the object between the read and the delete.

There are two different questions, and mixing them up caused several bugs:

- Did somebody receive the marker? It counts wherever it is, including headers and errors.
- Is the marker stored in this object? It only counts in a successful JSON answer with a single
  object, either directly or inside `data`, `item` or a list with one element. The field must be
  in the same place and have the same value that was sent, although a `<p>` around it is
  accepted. If the answer has a different `id`, it is another object.

The second question decides whether the tool may change or delete something, so it is strict on
purpose. Some APIs repeat the last request next to the object. An earlier version accepted the
marker there and, in a simulated API, deleted an object that was not its own. The price is that
an API with another shape gets `INCONCLUSIVE`, and its test objects are listed instead of deleted.

## Telling real flaws from false positives

Controls run first: A must be able to read A's object, and B must be able to read B's own
object. Without the second one, an expired token for B would look like good security. If B ends
up blocked, B reads their own object once more, because a session can also expire halfway.

A private field that is part of the object's ID is refused: B already knows it from the URL.

| What B gets when reading A's object | Result |
|---|---|
| A's marker, in the body or a header, whatever the status code | `VULNERABLE` |
| A's marker, but the check without a login got no answer, 429 or 5xx | `REVIEW` |
| Some of A's fields but not the marker, whatever the status code | `REVIEW` |
| 403, 404 or 410 while A can still read it | `OK` |
| 2xx without any of A's data (an error inside a 200) | `OK` |
| A's marker, but it is also readable without logging in | `REVIEW`, or `OK` if declared public |
| Anything else (401, 422, 429, 5xx, redirects) | `INCONCLUSIVE` |

## PUT, PATCH and DELETE

Each test uses objects made only for that test.

1. Control: A performs the operation on a spare object. If that fails, a rejection of B
   would prove nothing, so the result is `INCONCLUSIVE`.
2. B attempts it on another of A's objects.
3. A reads that object again. **The verdict comes from what A sees, not from B's status code.**
   This also happens when B's request gets no answer, because the API may have carried it out
   before the connection was lost.
4. If A gets 404 or 410 twice, A creates and reads another object and then looks for the first
   one again. That tells a deletion from an API that has stopped finding things for a moment. If
   the new object was given the same ID, as SQLite often does, the first one is no longer there.
5. At the end the tool deletes what it created and reads it again. Anything that is still there,
   or that cannot be confirmed as deleted, is listed.

What B asked for and what B achieved are kept apart, so that the report never says more than the
evidence does:

| What the evidence shows after B's request | Result | Effect |
|---|---|---|
| A keeps getting 404 or 410, but can find a new object | `VULNERABLE` | `deleted` |
| A finds the value that B wrote, in its field | `VULNERABLE` | `changed` |
| B's answer has A's marker, and B cannot read it elsewhere | `VULNERABLE` | `leaked` |
| A gets 403, or cannot find a new object either | `REVIEW`, since the cause is unknown | |
| A sees a different change | `REVIEW` | |
| B's answer has some of A's fields that B did not send and cannot read elsewhere | `REVIEW` | |
| Nothing changed, and B got 2xx, 403, 404 or 410 | `OK` | |
| Anything else | `INCONCLUSIVE` | |

An object that the API hides from its owner for good looks the same as a deleted one. For a
resource declared public, B reads the object before the attempt, and only what goes beyond that
counts as a leak. Being public to read never makes a write acceptable.

## Severity

It depends on the effect. Reading, leaking and modifying start at `high`, deleting at `critical`.
A resource marked with `low` or `high` sensitivity moves one level down or up.
This is a triage order, not a CVSS score.

## Safety

- Requests go only to `host:port` pairs listed in `authorized_hosts`.
- A host that is not loopback must also be confirmed on the command line.
- Redirects, proxy environment variables and the OpenAPI `servers` list are ignored.
- Cookies are never stored, so a session given to A cannot reach B or the request without a login.
- `--dry-run` prints the plan without contacting the API under test, except to download the
  OpenAPI file when it is configured as a URL.
- Tokens come from environment variables and are redacted from every output, also when the API
  returns them with the usual URL or JSON escapes. Other secrets and encodings are not detected.
- Output files that would replace the configuration, the OpenAPI file or each other are refused
  before the scan starts. Windows path components ending in a dot or space are rejected.
- Configuration field names must be strings. Quote numeric keys to avoid ambiguous JSON names.
- The HTML report escapes everything that came from the API. The JSON output leaves response
  bodies out.

## Modules

| File | Responsibility |
|---|---|
| `config.py` | Load and validate the YAML file |
| `openapi.py` | List the operations that take an object ID |
| `client.py` | Send requests, enforce the authorized hosts, keep a request log |
| `evidence.py` | Search and compare response bodies |
| `verdict.py` | Turn evidence into a verdict (pure functions) and assign severity |
| `scanner.py` | Run controls and attacks, clean up |
| `report.py` | Terminal, HTML and JSON output |
| `starter.py` | Draft a configuration from an OpenAPI file |
| `demo/` | One API with a vulnerable and a fixed mode |

## Limits of v1

OpenAPI 3.x, JSON bodies, bearer tokens, one ID in the path, and B attacking A only.
Operations with an ID in the path that fall outside those limits are reported as `SKIPPED`. Paths
without an ID, and the HEAD and OPTIONS methods, are not listed at all, so the report does not
cover the whole contract.
