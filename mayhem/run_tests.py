#!/usr/bin/python3
"""run_tests.py — run base58's own pytest suite and print a parseable summary line.

Invoked through the /mayhem/base58-tests ELF launcher (which puts /mayhem first on PYTHONPATH), so the
tests exercise the checked-out source. test_base58.py / test_base45.py are known-answer tests: they
assert exact encodings, decodings, checksums and error cases, so a no-op or behavior-altering patch
fails them.
"""
import os
import sys

import pytest

SRC = os.environ.get("SRC", "/mayhem")


class Counter:
    def __init__(self):
        self.passed = self.failed = self.skipped = 0

    def pytest_runtest_logreport(self, report):
        if report.when == "call":
            if report.passed:
                self.passed += 1
            elif report.failed:
                self.failed += 1
            else:
                self.skipped += 1
        elif report.failed:  # setup/teardown error
            self.failed += 1
        elif report.skipped and report.when == "setup":
            self.skipped += 1


def main():
    os.chdir(SRC)
    c = Counter()
    pytest.main(["-q", "-p", "no:cacheprovider", "test_base58.py", "test_base45.py"], plugins=[c])
    tests = c.passed + c.failed + c.skipped
    print(f"RUNTESTS tests={tests} passed={c.passed} failed={c.failed} skipped={c.skipped}")
    return 0 if c.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
