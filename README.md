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

## A walk through the page

### 1. When it opens

![The page as it first loads](docs/screenshots/1-overview.jpg)

The phone on the left shows the current code and counts down to the next one. On the
tape, the three green steps are the codes the server would accept right now: its own
step and one either side. Nothing has been typed yet, so the log is empty.

### 2. Use a code twice

![The same code refused the second time](docs/screenshots/2-code-used-twice.jpg)

Press "Type the phone's code", then "Sign in", then "Sign in" again. The first attempt
is accepted and the second is refused as already used. On the tape, that step and every
earlier one are now hatched out. Untick "Refuse a code the second time" and the same
code works as often as you like.

### 3. Type a code into the fake page

![The attacker signed in, and the real page refuses the victim](docs/screenshots/3-fake-page.jpg)

Give the phone's code to the page on the right, then try it on the real page. The fake
page says it could not sign you in. The yellow note and the log show what it did
instead: it passed the code to the real site, the attacker was accepted, and you were
then refused because the code had been used.

### 4. Move the clock, and see the working

![Phone clock 30 seconds behind, with the working shown](docs/screenshots/4-clock-drift-and-working.jpg)

Drag the slider to put the phone's clock out. Here it is 30 seconds behind, so the blue
"phone clock" line sits one step left of the server's. "Clock drift allowed" is set to
2 steps, which widens the green band to five codes, about 150 seconds. "Show the
working" lays out the sum behind the code on the phone, with the four chosen bytes
highlighted.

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

## Licence

MIT. See [LICENSE](LICENSE).
