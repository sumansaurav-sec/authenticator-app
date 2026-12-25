# authenticator-app

A time-based one-time password (TOTP) lab: turn a shared secret and the clock into the
six-digit codes you type at login, then use a code twice, stop that, and see why none of
it stops a fake login page.

Python 3 standard library and one HTML file. Nothing to install.

## Run it

```
python3 lab.py                 # the lab in the terminal
python3 server.py              # the interactive page, at http://127.0.0.1:8000
python3 -m unittest -v         # the tests
```

The first line `lab.py` prints compares our function with an official test value from
RFC 6238. If it does not say OK, the script stops.

```
RFC 6238 check  T=59  expected 94287082  got 94287082  OK
```

## The files

| File | What it is |
|---|---|
| `totp.py` | The algorithm: time step, HMAC-SHA1, truncate to six digits |
| `verifier.py` | The server's check: drift window, last accepted step, attempt limit |
| `lab.py` | Prints the RFC check, the next three codes, and a code used twice |
| `server.py` | A login server for the page. Listens on this machine only, keeps everything in memory |
| `web/index.html` | The page: a phone, the real sign-in page, a fake one, and the server's log |
| `test_totp.py` | RFC 4226 and RFC 6238 test values, plus replay, drift and lockout cases |
| `plan.md` | The approach and the reasoning behind it |

## The page

- **The tape** across the top shows each 30-second step with its code. Green steps are
  the ones the server accepts right now. Hatched steps have been used and are refused.
- **The phone** computes its codes in the browser, separately from the server's Python.
  "Show the working" lays out the sum for the current code.
- **Two sign-in pages**, identical except for the address. The second belongs to an
  attacker and passes your code to the real site.
- **The server** has two settings to change: refuse a code the second time, and how much
  clock drift to allow.

The page ends with four things to try, which cover the questions below.

## The lab questions

**How long would a stolen code stay useful?**
At most 30 seconds on a server that accepts only the current step. A server that allows
one step of clock drift either side accepts a code across three steps, about 90 seconds.
Whoever steals the secret, not a code, can produce every future code.

**A code can be used twice within its window.**
`verifier.py` stores the last accepted step for each user and accepts a code only if its
step is later. That refuses the same code again, and also an older code once a newer one
has been used.

**Why does this code not stop a fake login page?**
The code proves you hold the secret but says nothing about which site you typed it into,
so a fake page can pass it on to the real site within seconds and log in as you.

## This is a teaching demo

- Secrets are held in memory, unencrypted, and are sent to the browser so the page can
  play the phone. A real server would do neither.
- There are no passwords or sessions. The page assumes the password step already passed.
- The attempt limit is five wrong codes, then a 60-second lock, per user.
- Do not reuse a secret from this demo for a real account.
