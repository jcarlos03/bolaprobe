# bolaprobe

You open your order in a shop and the address ends in `/orders/12`. You type 13 instead, and there is
somebody else's order. The shop checked that you were logged in, but never that the order was yours.

The flaw is called Broken Object Level Authorization (BOLA, also known as IDOR), and it is the first entry in the
[OWASP API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/).
bolaprobe looks for it with two test accounts: it creates something as user A, then tries to read, change and
delete it as user B.

![Report of a scan: B could read, replace, change and delete A's orders, but not A's notes or profile](docs/images/report-vulnerable.png)

## Running it on the demo

There is a small shop API in this repository that can run with the flaw or without it. With Python 3.12
or later:

```console
git clone https://github.com/jcarlos03/bolaprobe
cd bolaprobe
python -m venv .venv
.venv\Scripts\activate             # Linux and macOS: source .venv/bin/activate
pip install -e ".[demo]"
python -m demo --mode vulnerable
```

Leave it running. In another terminal, with the environment activated:

```powershell
$env:BOLAPROBE_TOKEN_A = "demo-token-alice"     # Linux and macOS: export BOLAPROBE_TOKEN_A=demo-token-alice
$env:BOLAPROBE_TOKEN_B = "demo-token-bob"
bolaprobe demo/bolaprobe.yml --html report.html
```

It should find four vulnerable operations. Stop the demo, start it with `--mode fixed`, scan again and they
are [all blocked](docs/images/report-fixed.png). What changes between the two is one ownership check, in the
`find_order` function of [demo/api.py](demo/api.py).

## Why not just look at the status code

Because APIs say 200 when they mean no, and sometimes say no after doing the work.

So when A creates an object, bolaprobe hides a random value in it. If that value turns up in something B
receives, B has read A's data. For writes, A opens the object again after B's attempt, and what A finds there
decides the result.

A and B also have to pass a control first. B must be able to read an object of their own, for example, and
again after being blocked. Without that, an expired token would make any API look safe.

Some cases that were wrong at first or needed special care, each with its own test:

- The private value leaks in a response header while the body looks harmless.
- B's delete works, but the connection drops before the answer arrives.
- B's delete works, but the API answers 403 or 500.
- A gets a 404 twice, and then the object is back. So before calling it deleted, A creates and reads another
  object and looks for the first one once more.
- The API reuses the ID of an object that has just been deleted.
- A create request returns the ID of an older object. An early version would have deleted that object while
  cleaning up. Now it touches nothing unless A finds the random value in the field where it was sent.
- The API repeats the last request next to somebody else's object, random value included. That copy must not
  count as proof that the object is A's.
- B's delete is refused, but the refusal includes A's data. That is a leak, not a deletion.
- An API that wraps its answers in `{"data": ...}`. One fix for the cases above broke this one.
- The API gives A a session cookie, which must not travel with B's requests.
- An error message repeats the ID that B asked for, which is not a leak.
- The response is nested thousands of levels deep to crash whatever reads it.

When the evidence is not enough, the result is `REVIEW` or `INCONCLUSIVE` instead of a guess. The full rules
are in the [design notes](docs/design.md).

## Trying it on someone else's API

I also ran it against [VAmPI](https://github.com/erev0s/VAmPI), a well-known practice API written by another
author, using [this configuration](examples/vampi.yml):

| VAmPI mode | Reading another user's book | Reading a profile |
|---|---|---|
| Vulnerable | `VULNERABLE` | `REVIEW`, anyone can read it without logging in |
| Secure | `OK` | `REVIEW`, same reason |

This was commit `9d79f9d` in December 2026, on Windows with Python 3.14 and two new users called alice and bob.
VAmPI's pinned packages do not start on that Python version, so I installed Flask 2.2.5 and Werkzeug 2.3.8 and
left its code alone.

It does not catch everything there. VAmPI also lets one user change another's password, and bolaprobe skips
that operation because there is no way to read a password back and confirm the change.

## Using it on your own API

Use a test environment with data you can afford to lose and two test accounts, since the scan creates, changes
and deletes objects.
**Only scan systems that are yours or that you have written permission to test.**

```console
bolaprobe my-api.yml --init openapi.json
```

This drafts a configuration from the OpenAPI file and writes `CHANGE_ME` wherever a person has to decide.
[The demo configuration](demo/bolaprobe.yml) has comments explaining each part. After that:

```console
bolaprobe my-api.yml --dry-run
bolaprobe my-api.yml --html report.html --json results.json
```

The first command shows the plan without testing anything, although it does download the OpenAPI file if you
gave a URL. The exit code of a scan is 0 if everything tested was OK, 1 if something is vulnerable, 2 if there
was an error and 3 if a result needs a closer look.

bolaprobe only connects to the hosts listed in the configuration, asks for confirmation if one is not your own
computer, and does not follow redirects or keep cookies. It only changes or deletes an object after finding its
own random value in it, and it lists whatever it could not delete. That cannot protect an older object if your
API overwrites it when asked to create a new one.

Tokens come from environment variables and are removed from the results, also when the API sends them back in
the usual URL or JSON escapes. Other encodings could get through, and the responses can contain personal data,
so read the results before sharing them.

## What it cannot do

It works with OpenAPI 3, JSON, bearer tokens and one ID per path. Paths without an ID do not appear in the
results at all.

When A reads an object, the answer must hold that object alone, either directly or inside `data`, `item` or a
list with one element. With another shape, such as `{"order": {...}}`, or if the field with the random value is
renamed or rewritten, the result is `INCONCLUSIVE`. The object created for the test then stays in the API, and
the scan says where. An object that the API hides from its owner for good looks the same as a deleted one.

It knows nothing about roles, groups or objects shared on purpose, and it may miss a change that the API applies
with a delay. If A and B are the same account, the results are meaningless. An `OK` means that this test found
nothing, not that the API is secure.

## Other tools

I made this to understand the problem properly, not because nothing existed.
[Autorize](https://github.com/Quitten/Autorize) is the usual choice if you work with Burp Suite.
[bola](https://github.com/Mutasem-mk4/bola) learns who owns what from recorded traffic.
[IDORacle](https://github.com/dc-infosec/IDORacle) confirms writes with planted values and a second read, the same
principle used here, and credits earlier academic work (BACScan) for it.
[fuzz-lightyear](https://github.com/Yelp/fuzz-lightyear) and [apidor](https://github.com/bm402/apidor) are worth
a look too.

## Tests

```console
pip install -e ".[dev]"
pytest
```

They scan both versions of the demo on a local port and a set of simulated APIs that misbehave on purpose.
[GitHub runs them](https://github.com/jcarlos03/bolaprobe/actions) on Windows and Linux, with Python 3.12 and
3.14, after every push to `main`.

[MIT license](LICENSE)
