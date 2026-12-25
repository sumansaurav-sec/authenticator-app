"""The lab, in the terminal. Run with: python3 lab.py"""

import base64
import sys
import time

from totp import STEP_SECONDS, hotp, time_step, totp
from verifier import Verifier

RFC_SECRET = b"12345678901234567890"
RFC_TIME = 59
RFC_EXPECTED = "94287082"

# A demo value only. Never reuse it for a real account.
DEMO_SECRET = b"lab-demo-secret-0001"
USER = "alice"


def clock(unix_time):
    return time.strftime("%H:%M:%S", time.localtime(unix_time))


def rfc_check():
    got = totp(RFC_SECRET, RFC_TIME, digits=8)
    ok = got == RFC_EXPECTED
    print(f"RFC 6238 check  T={RFC_TIME}  expected {RFC_EXPECTED}  got {got}  "
          f"{'OK' if ok else 'FAIL'}")
    return ok


def upcoming_codes(now):
    step = time_step(now)
    left = STEP_SECONDS - int(now % STEP_SECONDS)

    print("\n1. The current code and the next three time steps")
    print(f"   secret (Base32)  {base64.b32encode(DEMO_SECRET).decode()}")
    print(f"   time now         {clock(now)}  (step {step}, {left}s left)\n")
    print("   step      valid from  until     code")
    for i in range(4):
        s = step + i
        start = s * STEP_SECONDS
        label = "now" if i == 0 else f"+{i}"
        print(f"   {s}  {clock(start)}    {clock(start + STEP_SECONDS)}  "
              f"{hotp(DEMO_SECRET, s)}  {label}")

    print("\n   How long would a stolen code stay useful?")
    print(f"   - Strict server (current step only): at most {STEP_SECONDS}s. "
          f"The current one has {left}s left.")
    print(f"   - Server allowing one step of drift either side: the code is")
    print(f"     accepted across 3 steps, about {3 * STEP_SECONDS}s.")
    print("   - Whoever holds the secret can print every future code, as this")
    print("     table just did. Codes expire; the secret does not.")


def attempt(verifier, code, now, label):
    accepted, reason, _ = verifier.verify(USER, code, now)
    print(f"   {label:<34} {code}  ->  "
          f"{'ACCEPTED' if accepted else 'REFUSED'} ({reason})")


def replay(now):
    step = time_step(now)
    code = hotp(DEMO_SECRET, step)
    older = hotp(DEMO_SECRET, step - 1)

    print("\n2. Using a code twice inside its window")

    print("\n   Before the fix: the server remembers nothing.")
    before = Verifier(replay_protection=False)
    before.enrol(USER, DEMO_SECRET)
    attempt(before, code, now, "first use")
    attempt(before, code, now, "second use, same code")

    print("\n   After the fix: the server stores the last accepted step.")
    after = Verifier(replay_protection=True)
    after.enrol(USER, DEMO_SECRET)
    attempt(after, code, now, "first use")
    print(f"   last accepted step for {USER} is now "
          f"{after.last_accepted_step[USER]}")
    attempt(after, code, now, "second use, same code")
    attempt(after, older, now, "previous step's code (going back)")
    attempt(after, hotp(DEMO_SECRET, step + 1), now + STEP_SECONDS,
            "next step's code, 30s later")


def fake_page():
    print("\n3. Why does this code not stop a fake login page?")
    print("   The code proves you hold the secret but says nothing about which")
    print("   site you typed it into, so a fake page can pass it on to the real")
    print("   site within seconds and log in as you.")


def main():
    # First line of output. If our function disagrees with the RFC,
    # nothing below can be trusted.
    if not rfc_check():
        sys.exit(1)

    now = time.time()
    upcoming_codes(now)
    replay(now)
    fake_page()


if __name__ == "__main__":
    main()
