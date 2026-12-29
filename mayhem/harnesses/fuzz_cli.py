#!/usr/bin/env python3
"""Atheris harness: the `python -m base58` command line (base58.__main__.main).

Byte 0: bit0 --decode, bit1 --check. Rest: the bytes on standard input (FILE defaults to '-'), which
main() reads, runs through the matching codec and writes to stdout. main() reports codec errors with
sys.exit(str(e)); that SystemExit is the CLI's documented failure mode and is caught. stdin/stdout are
swapped for fresh in-memory streams on every input, so nothing is kept between inputs.
"""
import io
import sys

import atheris

from base58_fuzz_common import base58, options, run

with atheris.instrument_imports():
    from base58 import __main__ as cli


def TestOneInput(data):
    o = options(data)
    if o is None:
        return -1
    opt, payload = o
    argv = ["base58"]
    if opt & 1:
        argv.append("-d")
    if opt & 2:
        argv.append("-c")

    old = sys.argv, sys.stdin, sys.stdout
    out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    sys.argv = argv
    sys.stdin = io.TextIOWrapper(io.BytesIO(payload), encoding="latin-1")
    sys.stdout = out
    try:
        cli.main()
    except SystemExit:
        pass
    finally:
        sys.argv, sys.stdin, sys.stdout = old

    if not (opt & 1):  # encode succeeded: the CLI output must decode back to the input
        out.flush()
        res = out.buffer.getvalue()
        check = bool(opt & 2)
        dec = base58.b58decode_check if check else base58.b58decode
        assert dec(res) == payload, "CLI encode output does not decode back to its input"


if __name__ == "__main__":
    run(TestOneInput)
