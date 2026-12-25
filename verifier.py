"""The server's side of the login: is this code right, and is it fresh?

Kept apart from totp.py because this part has memory. Computing a code is
a pure function; refusing a code the second time needs state.
"""

import hmac
import time

from totp import hotp, time_step


class Verifier:
    def __init__(self, drift_steps=1, replay_protection=True,
                 max_failures=5, lockout_seconds=60):
        # How many steps either side of "now" we accept, for clock drift.
        self.drift_steps = drift_steps
        self.replay_protection = replay_protection
        # Six digits is one guess in a million, so guesses must be rationed.
        self.max_failures = max_failures
        self.lockout_seconds = lockout_seconds
        self.secrets = {}             # user -> secret bytes
        self.last_accepted_step = {}  # user -> highest step already used
        self.failures = {}            # user -> wrong codes in a row
        self.locked_until = {}        # user -> unix time the lock ends

    def enrol(self, user, secret):
        self.secrets[user] = secret
        self.last_accepted_step.pop(user, None)
        self.failures.pop(user, None)
        self.locked_until.pop(user, None)

    def verify(self, user, code, unix_time=None):
        """Returns (accepted, reason, step). `step` is the time step the
        code belongs to, or None if it matched nothing."""
        secret = self.secrets.get(user)
        if secret is None:
            return False, "unknown user", None

        if unix_time is None:
            unix_time = time.time()
        now = time_step(unix_time)

        # While locked, even the right code is refused. Otherwise the lock
        # would not slow down someone who is guessing.
        if self.locked_until.get(user, 0) > unix_time:
            return False, "too many attempts", None

        matched = None
        for step in range(now - self.drift_steps, now + self.drift_steps + 1):
            # compare_digest takes the same time whether 0 or 5 digits
            # match, so timing does not help someone guess digit by digit.
            if hmac.compare_digest(hotp(secret, step), str(code)):
                matched = step
        if matched is None:
            self.failures[user] = self.failures.get(user, 0) + 1
            if self.failures[user] >= self.max_failures:
                self.locked_until[user] = unix_time + self.lockout_seconds
                self.failures[user] = 0
            return False, "wrong code", None
        self.failures[user] = 0

        if self.replay_protection:
            last = self.last_accepted_step.get(user)
            # Strictly greater: refuses the same code again, and also an
            # older step's code after a newer one has been used.
            if last is not None and matched <= last:
                return False, "already used", matched
            self.last_accepted_step[user] = matched

        return True, "ok", matched
