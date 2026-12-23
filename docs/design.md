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
| **Create the objects as each user (chosen)** | Can verify a per-object marker | Each resource needs a creation recipe |

Every created object carries a random marker. User B never sends A's marker, so finding it
in B's response proves that B received A's data.

Some APIs let the client choose the ID, such as a book identified by its title. The `{{id}}`
placeholder covers them. It is a different value from the marker because an error that repeats
the ID back to B is not a leak.

Objects that cannot be created, such as a profile, are configured with an ID and a private
field. Only reads are tested on them.

An ID in the answer to a create request does not prove that the object is new, because some APIs
return an existing one. The owner must first read back a successful JSON response containing
the exact submitted value at the marked field's path. A header or an unrelated field cannot
establish ownership. Before cleanup the owner checks the latest verified value again. This
cannot protect against an upsert or a concurrent change between the read and delete requests.

## Telling real flaws from false positives

Controls run first: A must be able to read A's object, and B must be able to read B's own
object. Without the second one, an expired token for B would look like good security. If B ends
up blocked, B reads their own object once more, because a session can also expire halfway.

A private field that is part of the object's ID is refused: B already knows it from the URL.

| What B gets when reading A's object | Result |
|---|---|
| A's private marker in the body or a header, with anonymous access ruled out by the control | `VULNERABLE` |
| A's marker and a failed anonymous control | `REVIEW` |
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
3. A reads the object again, even if B received no answer. A missing read (404 or 410)
   triggers one more read. A contradictory rejection keeps the object under review.
4. Cleanup checks the owner and marker, requests deletion and checks for absence twice.
   The report lists any cleanup it could not verify.

What B asked for and what B achieved are kept apart, so that the report never says more than the
evidence does:

| What the evidence shows after B's request | Result | Effect |
|---|---|---|
| A gets two consecutive 404/410 responses and B received 2xx or no answer | `VULNERABLE` | `deleted` |
| A verifies B's marked field in a successful JSON read | `VULNERABLE` | `changed` |
| B's answer has A's private marker, even if A's read fails | `VULNERABLE` | `leaked` |
| A gets 403 or the denial conflicts with the missing reads | `REVIEW` | |
| Only a declared public copy was returned on a rejected write and the object stayed intact | `OK` | |
| A sees a different change | `REVIEW` | |
| B's answer has some of A's fields, other than those B sent | `REVIEW` | |
| Nothing changed, and B got 2xx, 403, 404 or 410 | `OK` | |
| Anything else | `INCONCLUSIVE` | |

Deletion is inferred from observations. Persistent access masking and concurrent changes can
look like deletion. A public read declaration grants no write permission.

## Severity

It depends on the effect. Reading, leaking and modifying start at `high`, deleting at `critical`. A resource marked with `low`
or `high` sensitivity moves one level down or up. This is a triage order, not a CVSS score.

## Safety

- Requests go only to `host:port` pairs listed in `authorized_hosts`.
- A host that is not loopback must also be confirmed on the command line.
- Redirects, proxy environment variables and the OpenAPI `servers` list are ignored.
- Cookies are never stored, so a session given to A cannot reach B or the request without a login.
- `--dry-run` prints the plan without contacting the API under test, except to download the
  OpenAPI file when it is configured as a URL.
- Known tokens are masked in output fields, including common URL and JSON escapes.
  This does not sanitize unrelated secrets or arbitrary encodings.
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
