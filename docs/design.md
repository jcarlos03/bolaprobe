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
| **Create the objects as each user (chosen)** | Owner is certain | Each resource needs a creation recipe |

Every created object carries a random marker. User B never sends A's marker, so finding it
in B's response proves that B received A's data.

Some APIs let the client choose the ID, such as a book identified by its title. The `{{id}}`
placeholder covers them. It is a different value from the marker because an error that repeats
the ID back to B is not a leak.

Objects that cannot be created, such as a profile, are configured with an ID and a private
field. Only reads are tested on them, so the tool never modifies an object it did not create.

## Telling real flaws from false positives

Controls run first: A must be able to read A's object, and B must be able to read B's own
object. Without the second one, an expired token for B would look like good security.

| What B gets when reading A's object | Result |
|---|---|
| A's marker, in the body or a header, whatever the status code | `VULNERABLE` |
| 403, 404 or 410 while A can still read it | `OK` |
| 2xx without any of A's data (an error inside a 200) | `OK` |
| 2xx with some of A's fields but not the marker | `REVIEW` |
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
4. At the end the tool deletes what it created and lists anything left behind.

## Severity

Reading and modifying start at `high`, deleting at `critical`. A resource marked with `low`
or `high` sensitivity moves one level down or up. This is a triage order, not a CVSS score.

## Safety

- Requests go only to `host:port` pairs listed in `authorized_hosts`.
- A host that is not loopback must also be confirmed on the command line.
- Redirects, proxy environment variables and the OpenAPI `servers` list are ignored.
- `--dry-run` prints the plan without contacting the API under test, except to download the
  OpenAPI file when it is configured as a URL.
- Tokens come from environment variables and are redacted from the report.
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
Operations outside those limits are reported as `SKIPPED` so coverage is not overstated.
