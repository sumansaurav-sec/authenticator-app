"""HOTP (RFC 4226) and TOTP (RFC 6238), standard library only.

The whole idea: both sides hold the same secret, both look at the clock,
both compute the same short number.
"""

import hashlib
import hmac
import struct
import time

STEP_SECONDS = 30
DIGITS = 6


def time_step(unix_time=None, step_seconds=STEP_SECONDS):
    """Which step are we in? Clocks never agree to the second, so we
    divide time into coarse steps that both sides can agree on."""
    if unix_time is None:
        unix_time = time.time()
    return int(unix_time // step_seconds)


def hotp(secret, counter, digits=DIGITS, algorithm=hashlib.sha1):
    """One code for one counter value. `secret` is raw bytes."""
    # 1. The counter as 8 bytes, big-endian. Both sides must encode it
    #    identically or the MACs will differ.
    message = struct.pack(">Q", counter)

    # 2. Keyed one-way function. Seeing codes does not reveal the secret.
    mac = hmac.new(secret, message, algorithm).digest()

    # 3. Dynamic truncation: the low 4 bits of the last byte choose where
    #    to read 4 bytes from. Range 0..15, so it always fits in the MAC.
    offset = mac[-1] & 0x0F
    chunk = mac[offset:offset + 4]

    # 4. Clear the top bit so every language agrees it is a positive number.
    number = struct.unpack(">I", chunk)[0] & 0x7FFFFFFF

    # 5. Keep the last `digits` decimal digits, with leading zeros.
    return str(number % (10 ** digits)).zfill(digits)


def totp(secret, unix_time=None, digits=DIGITS, step_seconds=STEP_SECONDS,
         algorithm=hashlib.sha1):
    """The code for a moment in time: HOTP with the time step as counter."""
    return hotp(secret, time_step(unix_time, step_seconds), digits, algorithm)
