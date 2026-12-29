#!/usr/bin/env python3
"""Atheris harness (ported from the legacy mayhemheroes integration, target base58-fuzz): encode paths.

b58encode / b58encode_check / b58encode_int round trips through their decoders, in every alphabet.
The legacy harness only did b58encode/b58decode; its pdb.set_trace() on mismatch (which would hang an
unattended fuzzer) is gone — a mismatch is an AssertionError, i.e. a finding.
Byte 0: bit0-1 alphabet, bit2 pass the payload as ascii str when it is ascii, bit3 signed int, bit4 autofix decode. Rest: the payload.
"""
from base58_fuzz_common import ALPHABETS, base58, options, run


def TestOneInput(data):
    o = options(data)
    if o is None:
        return -1
    opt, payload = o
    alphabet = ALPHABETS[(opt & 3) % len(ALPHABETS)]

    enc = base58.b58encode(payload, alphabet=alphabet)
    assert base58.b58decode(enc, alphabet=alphabet) == payload, "b58encode/b58decode round-trip failed"
    if opt & 4 and payload.isascii():
        assert base58.b58encode(payload.decode("ascii"), alphabet=alphabet) == enc, "str/bytes encode differ"

    assert base58.b58decode_check(base58.b58encode_check(payload, alphabet=alphabet), alphabet=alphabet) == payload

    # autofix decode of the same text, with the confusable characters of the bitcoin alphabet swapped in
    if opt & 16:
        fixed = base58.b58encode(payload).replace(b"1", b"l").replace(b"o", b"0")
        assert base58.b58decode(fixed, autofix=True) == payload, "autofix decode did not undo the confusables"
        assert base58.b58decode_int(fixed.decode(), autofix=True) == int.from_bytes(payload, "big")

    n = int.from_bytes(payload, "big", signed=bool(opt & 8))
    if n < 0:
        try:
            base58.b58encode_int(n, alphabet=alphabet)
        except ValueError:
            return
        raise AssertionError("b58encode_int accepted a negative integer")
    ei = base58.b58encode_int(n, alphabet=alphabet)
    assert base58.b58decode_int(ei, alphabet=alphabet) == n, "b58encode_int/b58decode_int round-trip failed"


if __name__ == "__main__":
    run(TestOneInput)
