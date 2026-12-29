#!/usr/bin/env python3
"""Shared plumbing for the base58 Atheris harnesses (mayhem/harnesses/fuzz_*.py).

base58's documented error contract: invalid input to the decoders raises ValueError ("Invalid
character ..." / "Invalid checksum"; a non-ASCII str raises UnicodeEncodeError, a ValueError
subclass). Only ValueError is swallowed; any other exception, or a broken round-trip invariant, is a
finding.

The library is imported from the source tree at /mayhem (the launcher sets PYTHONPATH), never from an
installed copy, so a patch to /mayhem/base58 is what gets fuzzed.

Input layout for every harness: byte 0 selects options (alphabet, str-vs-bytes, autofix, ...), the
rest is the payload. An empty input is rejected with -1 (libFuzzer contract).
"""
import sys

import atheris

with atheris.instrument_imports():
    import base58
    from base58 import BITCOIN_ALPHABET, XRP_ALPHABET

# The alphabets upstream's own tests use (test_base58.py / test_base45.py).
BASE45_ALPHABET = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
ALPHABETS = (BITCOIN_ALPHABET, XRP_ALPHABET, BASE45_ALPHABET)


def options(data):
    """-> (option byte, payload) or None when there is no option byte."""
    if not data:
        return None
    return data[0], data[1:]


def as_input(payload, as_str):
    """The payload as a bytes or a str a caller would pass (latin-1 so every byte maps to a str)."""
    return payload.decode("latin-1") if as_str else payload


def valid_text(payload, alphabet, opt, check=False):
    """Text a caller would hold: the encoding of `payload` (option bit4), so decoders get past the
    character scan and, for the check variant, reach the checksum comparison. Option bit5 then
    swaps the last character for its alphabet neighbour (a corrupted checksum / value); bit6 swaps
    the first for a confusable one ('l' for '1', 'O' for '0'), exercising autofix. Not input
    patching: it is a second input mode alongside the raw-text one, chosen by the fuzzer."""
    enc = (base58.b58encode_check if check else base58.b58encode)(payload, alphabet=alphabet)
    if enc and opt & 32:
        i = alphabet.find(enc[-1:])
        enc = enc[:-1] + alphabet[(i + 1) % len(alphabet):][:1]
    if enc and opt & 64:
        enc = enc.replace(alphabet[:1], b"O", 1).replace(alphabet[1:2], b"l", 1)
    return enc


def run(test_one_input):
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
