# Plan: build an authenticator app (TOTP)

Goal: turn a shared secret and the clock into the six-digit codes you type at login, then
break it and patch it in the three ways the lab asks, with a browser front end where each
step can be watched and poked at.

Status: built. See `README.md` for how to run it. Two things changed from this plan while
building: the checking logic went into its own file, `verifier.py`, so the terminal lab and
the server share it; and the page gained a timeline of steps across the top.

---

## 1. What we are building

Three pieces, each small enough to read in one sitting:

| Piece | File | What it is |
|---|---|---|
| Core | `totp.py` | The algorithm: HOTP (RFC 4226) and TOTP (RFC 6238), about 30 lines |
| Verifier | `verifier.py` | The server's check: drift window, last accepted step, attempt limit |
| Lab script | `lab.py` | Prints the RFC check, the next three codes, and the replay demo in the terminal |
| Server | `server.py` | A tiny login server that verifies codes and remembers the last accepted step per user |
| Front end | `web/index.html` | One page: authenticator on the left, login form on the right, a "what the server saw" log |
| Tests | `test_totp.py` | RFC test vectors plus replay and drift cases |

Stack: **Python 3 standard library only** (`hmac`, `hashlib`, `struct`, `http.server`) and
**plain HTML/CSS/JS** with no build step.

Why this stack:

- The point of the lab is the algorithm. A dependency like `pyotp` would hide the exact
  30 lines we are here to learn.
- No `pip install`, no `npm install`. `python3 server.py` and open the page.
- The replay fix is *server-side state*. That needs a real server, which is why a
  front-end-only demo is not enough: a browser checking its own codes proves nothing.

---

## 2. The algorithm, step by step

```
counter = floor(unix_time / 30)              # which 30-second step are we in
mac     = HMAC-SHA1(secret, counter as 8 bytes big-endian)
offset  = mac[19] & 0x0f                     # last nibble picks where to read
number  = 4 bytes of mac starting at offset, top bit cleared
code    = number mod 10^6, zero-padded to 6 digits
```

Reasoning behind each line:

- **Shared secret**: both phone and server hold the same key, so both can compute the same
  code without talking to each other. That is also the weakness: the server stores
  something that can be stolen.
- **Time step instead of raw time**: the two clocks will never agree to the second.
  Dividing by 30 makes them agree on a coarse counter.
- **HMAC**: a keyed one-way function. Seeing many codes does not reveal the secret or the
  next code.
- **Dynamic truncation**: a 20-byte MAC is too long to type. The offset trick picks 4 bytes
  in a way that depends on the MAC itself. Clearing the top bit avoids signed/unsigned
  disagreements between languages.
- **mod 10^6**: six digits is a usability choice. It means one guess in a million, so the
  server must also rate-limit.

### First line of output: the RFC 6238 check

`lab.py` prints this first, before anything else:

```
RFC 6238 check  T=59  expected 94287082  got 94287082  OK
```

Secret is the ASCII string `12345678901234567890`, time is 59 seconds, SHA-1, 8 digits.
Our six-digit version of the same input must be `287082`. If this line says anything other
than OK, nothing after it can be trusted, so the script exits non-zero.

---

## 3. The three "then change it" tasks

### 3a. Print the code for the next three time steps

`lab.py` prints the current step and the next three, with the wall-clock window for each.

Answer to "how long would a stolen code stay useful?":

- Strict server (accepts only the current step): at most **30 seconds**, usually less,
  because part of the window has already passed when the code is stolen.
- Realistic server (accepts one step either side for clock drift): a code is accepted
  across **three steps, about 90 seconds**.
- The uncomfortable part this task shows: anyone holding the secret can print codes for
  *any* future time. Codes expire, the secret does not.

The front end shows this as a row of upcoming codes and a slider for the server's drift
tolerance, so the acceptance window can be seen widening.

### 3b. Refuse a code the second time

Before the fix, the same code logs in twice inside its window. We demonstrate that
first, on purpose, then fix it.

The fix: the server stores `last_accepted_step` for each user and accepts a code only if
its step is **strictly greater** than that value.

```
for step in (now-1, now, now+1):
    if code matches totp(secret, step):
        if step <= last_accepted_step[user]:  -> reject, "already used"
        last_accepted_step[user] = step       -> accept
```

Why store the step and not the code: with drift tolerance, an older step's code could
otherwise be accepted after a newer one. "Strictly greater" closes both the replay and
the going-backwards case with one integer per user.

Other details in the verifier:

- `hmac.compare_digest` for the comparison, so timing does not leak how many digits matched.
- A small attempt limit per user, because six digits is only a million possibilities.

In the front end there is a "replay protection" toggle. Off: submit the same code twice,
both succeed. On: the second is refused and the log says why.

### 3c. One sentence: why does this not stop a fake login page?

Draft answer, to be confirmed by trying it in the demo:

> The code proves you hold the secret but says nothing about which site you typed it
> into, so a fake page can pass it on to the real site within seconds and log in as you.

The front end gets a third panel, "fake login page", that takes the code the user types
and forwards it to the real server. It succeeds, even with replay protection on, because
the attacker uses the code first. This is the gap that passkeys / WebAuthn close by
binding the response to the site's origin.

---

## 4. Front end layout

One page, three columns, plus a log:

1. **Authenticator** (the phone): secret in Base32, current code, countdown ring, next
   three codes. A "show the working" section reveals counter, HMAC hex, offset, and the
   4 bytes chosen, updating live.
2. **Login server**: username and code fields, toggles for replay protection and drift
   tolerance, last accepted step shown per user.
3. **Fake login page**: looks like the login form, relays whatever is typed.
4. **Server log**: every attempt with step, result, and reason.

A "time offset" control shifts the authenticator's clock, to show drift being tolerated
and then not.

The browser computes codes with Web Crypto (`crypto.subtle`, HMAC-SHA1) so the phone side
really is independent from the server. Two implementations agreeing is itself a check.

---

## 5. Build order

1. `totp.py` and `test_totp.py`. Done when all RFC 6238 SHA-1 vectors pass.
2. `lab.py`: RFC line first, then next three codes, then replay before and after.
3. `server.py`: enrol, verify, state, log endpoints. Tested with `curl` before any UI.
4. `web/index.html`: authenticator panel, then login panel, then fake page panel.
5. Run it in a browser and walk through every task in section 3 by hand.
6. `README.md`: how to run, plus the written answers to 3a and 3c.

Each step is checked before the next starts. The order matters: the front end is worth
nothing if the core disagrees with the RFC.

---

## 6. What we are learning

- **How 2FA codes actually work**: no network, no magic, just HMAC over a clock.
- **Test vectors**: in crypto code, "looks right" is worthless. One published value
  settles it.
- **Statelessness has a cost**: a pure function of secret and time can be replayed.
  Fixing that needs memory on the server.
- **Security vs. usability trade-offs**: drift tolerance helps real users and triples the
  attacker's window. Six digits are typeable and guessable.
- **What TOTP does not protect against**: phishing and relay, a stolen server database,
  and malware on the phone. Knowing the limits is the main takeaway.
- **Why the industry is moving to passkeys**: the answer to 3c is the reason.

---

## 7. Deliberately out of scope

- QR code scanning (we show the `otpauth://` URI as text instead).
- Real user accounts, passwords, or a database. State lives in memory and resets on restart.
- SHA-256 / SHA-512 variants, beyond a parameter in `totp.py`.
- Encrypting the secret at rest. Worth a note in the README, not worth building here.

This is a teaching demo. The secrets in it are demo values and must not be reused for a
real account.
