# bolaprobe

**Finds out whether one API user can read, change or delete another user's data.**

You log in to a shop and your order is at `/orders/12`. You change the 12 to a 13 and see
someone else's order. That flaw is called Broken Object Level Authorization (BOLA, or IDOR), and it is
[number 1 in the OWASP API Security Top 10 2023](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/).

bolaprobe reads the API's OpenAPI file, creates test data as user A, and tries to reach it as user B.

![Report of the vulnerable demo API: four vulnerable operations, with the requests that prove the DELETE flaw](docs/images/report-vulnerable.png)

## Try it

The repository includes a demo API with a vulnerable and a fixed mode. You need Python 3.12 or newer.

```console
git clone https://github.com/jcarlos03/bolaprobe
cd bolaprobe
python -m venv .venv
.venv\Scripts\activate             # Linux and macOS: source .venv/bin/activate
pip install -e ".[demo]"
python -m demo --mode vulnerable
```

Open a second terminal in the same folder, activate the environment and run the scan. These tokens are
fake and only work in the demo.

```powershell
# PowerShell
$env:BOLAPROBE_TOKEN_A = "demo-token-alice"
$env:BOLAPROBE_TOKEN_B = "demo-token-bob"
bolaprobe demo/bolaprobe.yml --html report.html
```

```bash
# Linux and macOS
export BOLAPROBE_TOKEN_A=demo-token-alice BOLAPROBE_TOKEN_B=demo-token-bob
bolaprobe demo/bolaprobe.yml --html report.html
```

```text
GET     /orders/{order_id}        user B reads user A's order     VULNERABLE  high
PUT     /orders/{order_id}        user B replaces user A's order  VULNERABLE  high
PATCH   /orders/{order_id}        user B modifies user A's order  VULNERABLE  high
DELETE  /orders/{order_id}        user B deletes user A's order   VULNERABLE  critical
GET     /notes/{note_id}          user B reads user A's note      OK
...
4 VULNERABLE, 5 OK, 1 SKIPPED
```

Restart the demo with `--mode fixed` and the same scan finds
[no vulnerable operations](docs/images/report-fixed.png). Both modes share their code: the fix is the
ownership check in `find_order`, in [`demo/api.py`](demo/api.py).

## How it decides

**Whose object is it?** User A creates it, so there is no need to guess. It carries a random marker that B
never sends. If the marker appears in B's response, B has received A's data.

**Did the write really happen?** After B sends a PUT, PATCH or DELETE, A reads the object again. The result
depends on what A sees, not on the status code B got.

**Could the test itself be wrong?** Control requests run first. A must be able to do the operation, and B must be able to
read B's own object. Otherwise an expired token would look like good security.

| Result | Meaning |
|---|---|
| `VULNERABLE` | B reached A's data, and the report shows the requests |
| `OK` | B was stopped, including a 404, or a 200 with an error inside |
| `REVIEW` | Something looks odd, such as a partial match or data readable without logging in |
| `INCONCLUSIVE` | A control failed, or B got an unrelated error such as 422 or 500 |
| `SKIPPED` | Not supported or not configured, with the reason |

Reading and modifying are `high`, deleting is `critical`. Each resource can move one level with
`sensitivity: low` or `high`. This is a triage order, not a CVSS score.

The reasons behind these choices are in [`docs/design.md`](docs/design.md).

## Test your own API

Copy [`demo/bolaprobe.yml`](demo/bolaprobe.yml), which is commented, and describe how to create each kind of
object. Use two test accounts in a test environment, because the scan creates, changes and deletes data.

| Option | Effect |
|---|---|
| `--html FILE` | Write the HTML report |
| `--dry-run` | Show the plan without testing anything |
| `--confirm-host HOST:PORT` | Confirm a target that is not your own computer |

The exit code is 0 when every test that ran is OK, 1 when something is vulnerable, 2 on errors and 3 when a person needs to
look at the results.

**Only test systems that you own or have written permission to test.** The tool refuses any host
missing from `authorized_hosts`, does not follow redirects, and only modifies objects it created.
Tokens are read from environment variables and removed from the report. The report does include API
responses, so check it before sharing it.

## Limits

- It supports OpenAPI 3.x, JSON bodies, bearer tokens and paths with one ID.
- It tests B against A, not roles, groups or shared objects.
- A and B must be different accounts. Two tokens for one account produce false results.
- An API that applies changes with a delay may look safe, because A reads the object immediately.
- `OK` means that this test found no flaw. It does not prove that the API is secure.
- It has been tested against the included demo and simulated faulty APIs, not real-world applications.

## Similar tools

The idea is not new. I built this to learn how to detect the flaw reliably, and these projects are worth knowing:

| Tool | Approach |
|---|---|
| [Autorize](https://github.com/Quitten/Autorize) | Burp Suite extension that replays your traffic as another user |
| [bola](https://github.com/Mutasem-mk4/bola) | Learns who owns what from recorded traffic and compares responses |
| [IDORacle](https://github.com/dc-infosec/IDORacle) | Confirms write flaws with markers and an owner re-read, the same principle used here. It credits BACScan for the token mechanism |
| [apidor](https://github.com/bm402/apidor) | Tries request variations using two tokens and a YAML definition |
| [fuzz-lightyear](https://github.com/Yelp/fuzz-lightyear) | Looks for IDOR with stateful Swagger fuzzing |

bolaprobe is smaller in scope. It starts from an OpenAPI file, needs no proxy or recorded traffic, covers reads and
writes, and comes with an API to practise on. For testing web applications by hand, Autorize is the more established choice.

## Development

```console
pip install -e ".[dev]"
pytest
ruff check .
```

The tests start both demo modes on a local port and check that every planted flaw is found in the vulnerable one and
none in the fixed one. They also simulate broken APIs: bad tokens, reused IDs and lost connections.

## License

[MIT](LICENSE)
