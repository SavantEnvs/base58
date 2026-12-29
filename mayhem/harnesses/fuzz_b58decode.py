#!/usr/bin/env python3
"""Atheris harness: base58.b58decode / b58decode_int on arbitrary bytes or str, any alphabet.

Byte 0: bit0-1 alphabet, bit2 str-vs-bytes, bit3 autofix, bit4 decode the valid encoding of the payload instead
(bit5/bit6 then corrupt it, see valid_text). Rest: the encoded text.
When decoding succeeds without autofix, re-encoding must give back the (rstripped) input.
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
    v = as_input(valid_text(payload, alphabet, opt) if opt & 16 else payload, as_str)

    try:
        n = base58.b58decode_int(v, alphabet=alphabet, autofix=autofix)
    except ValueError:
        n = None
    try:
        out = base58.b58decode(v, alphabet=alphabet, autofix=autofix)
    except ValueError:
        assert n is None, "b58decode_int accepted what b58decode rejected"
        return
    assert n is not None, "b58decode accepted what b58decode_int rejected"
    assert int.from_bytes(out, "big") == n, "b58decode / b58decode_int disagree"

    if not autofix:
        expect = v if b" " in alphabet else v.rstrip()
        expect = base58.scrub_input(expect)
        assert base58.b58encode(out, alphabet=alphabet) == expect, "decode->encode is not the identity"


if __name__ == "__main__":
    run(TestOneInput)
