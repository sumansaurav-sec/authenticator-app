"""Published test vectors. Run with: python3 -m unittest -v"""

import unittest

from totp import hotp, time_step, totp
from verifier import Verifier

# Both RFCs use this ASCII string as the SHA-1 secret.
SECRET = b"12345678901234567890"

# RFC 4226, Appendix D: counter 0..9, six digits.
RFC4226_VECTORS = [
    "755224", "287082", "359152", "969429", "338314",
    "254676", "287922", "162583", "399871", "520489",
]

# RFC 6238, Appendix B, SHA-1 rows: (unix time, eight-digit code).
RFC6238_VECTORS = [
    (59, "94287082"),
    (1111111109, "07081804"),
    (1111111111, "14050471"),
    (1234567890, "89005924"),
    (2000000000, "69279037"),
    (20000000000, "65353130"),
]


class HotpVectors(unittest.TestCase):
    def test_rfc4226(self):
        for counter, expected in enumerate(RFC4226_VECTORS):
            with self.subTest(counter=counter):
                self.assertEqual(hotp(SECRET, counter), expected)


class TotpVectors(unittest.TestCase):
    def test_rfc6238_sha1_eight_digits(self):
        for unix_time, expected in RFC6238_VECTORS:
            with self.subTest(unix_time=unix_time):
                self.assertEqual(totp(SECRET, unix_time, digits=8), expected)

    def test_six_digits_are_the_tail_of_eight(self):
        for unix_time, expected in RFC6238_VECTORS:
            with self.subTest(unix_time=unix_time):
                self.assertEqual(totp(SECRET, unix_time), expected[-6:])


class TimeSteps(unittest.TestCase):
    def test_step_boundaries(self):
        self.assertEqual(time_step(0), 0)
        self.assertEqual(time_step(29), 0)
        self.assertEqual(time_step(30), 1)
        self.assertEqual(time_step(59), 1)
        self.assertEqual(time_step(59.999), 1)

    def test_same_code_within_a_step_and_new_code_after(self):
        self.assertEqual(totp(SECRET, 30), totp(SECRET, 59))
        self.assertNotEqual(totp(SECRET, 59), totp(SECRET, 60))

    def test_leading_zeros_are_kept(self):
        code = totp(SECRET, 1111111109, digits=8)
        self.assertEqual(code, "07081804")
        self.assertEqual(len(code), 8)


class Replay(unittest.TestCase):
    NOW = 1_700_000_010  # a fixed moment, so no test straddles a boundary

    def make(self, **options):
        verifier = Verifier(**options)
        verifier.enrol("alice", SECRET)
        return verifier

    def test_without_protection_a_code_works_twice(self):
        verifier = self.make(replay_protection=False)
        code = totp(SECRET, self.NOW)
        self.assertTrue(verifier.verify("alice", code, self.NOW)[0])
        self.assertTrue(verifier.verify("alice", code, self.NOW)[0])

    def test_with_protection_the_second_use_is_refused(self):
        verifier = self.make()
        code = totp(SECRET, self.NOW)
        self.assertEqual(verifier.verify("alice", code, self.NOW)[:2],
                         (True, "ok"))
        self.assertEqual(verifier.verify("alice", code, self.NOW)[:2],
                         (False, "already used"))

    def test_older_step_is_refused_after_a_newer_one(self):
        verifier = self.make()
        self.assertTrue(
            verifier.verify("alice", totp(SECRET, self.NOW), self.NOW)[0])
        older = totp(SECRET, self.NOW - 30)
        self.assertEqual(verifier.verify("alice", older, self.NOW)[:2],
                         (False, "already used"))

    def test_next_step_is_accepted_afterwards(self):
        verifier = self.make()
        self.assertTrue(
            verifier.verify("alice", totp(SECRET, self.NOW), self.NOW)[0])
        later = self.NOW + 30
        self.assertTrue(
            verifier.verify("alice", totp(SECRET, later), later)[0])

    def test_users_do_not_share_state(self):
        verifier = self.make()
        verifier.enrol("bob", SECRET)
        code = totp(SECRET, self.NOW)
        self.assertTrue(verifier.verify("alice", code, self.NOW)[0])
        self.assertTrue(verifier.verify("bob", code, self.NOW)[0])


class Drift(unittest.TestCase):
    NOW = 1_700_000_010

    def verify(self, drift_steps, code_time):
        verifier = Verifier(drift_steps=drift_steps)
        verifier.enrol("alice", SECRET)
        return verifier.verify("alice", totp(SECRET, code_time), self.NOW)[:2]

    def test_one_step_either_side_is_accepted(self):
        for offset in (-30, 0, 30):
            with self.subTest(offset=offset):
                self.assertEqual(self.verify(1, self.NOW + offset),
                                 (True, "ok"))

    def test_two_steps_away_is_refused(self):
        for offset in (-60, 60):
            with self.subTest(offset=offset):
                self.assertEqual(self.verify(1, self.NOW + offset),
                                 (False, "wrong code"))

    def test_strict_server_accepts_only_the_current_step(self):
        self.assertEqual(self.verify(0, self.NOW), (True, "ok"))
        self.assertEqual(self.verify(0, self.NOW - 30), (False, "wrong code"))
        self.assertEqual(self.verify(0, self.NOW + 30), (False, "wrong code"))

    def test_wrong_code_and_unknown_user(self):
        verifier = Verifier()
        verifier.enrol("alice", SECRET)
        wrong = "%06d" % ((int(totp(SECRET, self.NOW)) + 1) % 10 ** 6)
        # Could collide with a neighbouring step's code one time in ~500,000
        # for a random secret; with this fixed secret and time it does not.
        self.assertEqual(verifier.verify("alice", wrong, self.NOW)[:2],
                         (False, "wrong code"))
        self.assertEqual(verifier.verify("mallory", wrong, self.NOW)[:2],
                         (False, "unknown user"))


class AttemptLimit(unittest.TestCase):
    NOW = 1_700_000_010

    def setUp(self):
        self.verifier = Verifier(max_failures=3, lockout_seconds=60)
        self.verifier.enrol("alice", SECRET)
        self.right = totp(SECRET, self.NOW)
        self.wrong = "%06d" % ((int(self.right) + 1) % 10 ** 6)

    def test_locks_after_too_many_wrong_codes(self):
        for _ in range(3):
            self.assertEqual(
                self.verifier.verify("alice", self.wrong, self.NOW)[:2],
                (False, "wrong code"))
        # Even the right code is refused while locked.
        self.assertEqual(
            self.verifier.verify("alice", self.right, self.NOW)[:2],
            (False, "too many attempts"))

    def test_lock_ends(self):
        for _ in range(3):
            self.verifier.verify("alice", self.wrong, self.NOW)
        later = self.NOW + 61
        self.assertEqual(
            self.verifier.verify("alice", totp(SECRET, later), later)[:2],
            (True, "ok"))

    def test_a_right_code_resets_the_count(self):
        self.verifier.verify("alice", self.wrong, self.NOW)
        self.verifier.verify("alice", self.wrong, self.NOW)
        self.assertTrue(
            self.verifier.verify("alice", self.right, self.NOW)[0])
        self.verifier.verify("alice", self.wrong, self.NOW)
        self.verifier.verify("alice", self.wrong, self.NOW)
        later = self.NOW + 30
        self.assertTrue(
            self.verifier.verify("alice", totp(SECRET, later), later)[0])


if __name__ == "__main__":
    unittest.main()
