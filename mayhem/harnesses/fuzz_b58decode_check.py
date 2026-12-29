#!/usr/bin/env python3
"""Atheris harness: base58.b58decode_check (checksum verification) on arbitrary bytes or str.

Byte 0: bit0-1 alphabet, bit2 str-vs-bytes, bit3 autofix, bit4 decode the valid encoding of the payload instead
(bit5/bit6 then corrupt it, see valid_text). Rest: the encoded text. Also checks
b58decode_check(b58encode_check(payload)) == payload, so the checksum path is exercised past the
verification step even though random input almost never carries a valid checksum.
"""
from base58_fuzz_common import ALPHABETS, as_input, base58, options, run, valid_text


def TestOneInput(data):
    o = options(data)
    if o is None:
        return -1
    opt, payload = o
    alphabet = ALPHABETS[(opt & 3) % len(ALPHABETS)]
    as_str = bool(opt & 4)
    autofix = bool(opt & 8)

    enc = base58.b58encode_check(payload, alphabet=alphabet)
    assert base58.b58decode_check(enc, alphabet=alphabet) == payload, "check round-trip failed"

    v = as_input(valid_text(payload, alphabet, opt, True) if opt & 16 else payload, as_str)
    try:
        out = base58.b58decode_check(v, alphabet=alphabet, autofix=autofix)
    except ValueError:
        return
    if not autofix:
        expect = v if b" " in alphabet else v.rstrip()
        assert base58.b58encode_check(out, alphabet=alphabet) == base58.scrub_input(expect), \
            "decode_check->encode_check is not the identity"


if __name__ == "__main__":
    run(TestOneInput)
