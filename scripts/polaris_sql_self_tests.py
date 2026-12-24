# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""What the SQL self-tests said in the output of a schema load.

    python3 scripts/polaris_sql_self_tests.py LOG

LOG holds what psql printed while it loaded polaris_sql/00_load_all.sql. Exit 0 if every
self-test passed, 1 if one failed or the summary is missing. CI's steps "Load Polaris schema"
call this after the load, and polaris-ship.py run after its own.
"""
import re
import sys

_SQL_TOTAL = re.compile(r"^ *Total: (\d+) tests, (\d+) passed, (\d+) failed *$", re.M)
_SQL_FAILED_ROW = re.compile(r"^ +\d+ \| (?!FAIL|PASS)(\S.*?) *$", re.M)
_SQL_NOTICE = re.compile(r"NOTICE: +(TEST \S+ FAIL.*?) *$", re.M)


def sql_self_tests(text):
    """(passed, what a person reads) for the SQL self-tests in the output [text] of 00_load_all.sql.

    08_tests.sql records PASS or FAIL per test and lets the load go on: an operator's first start
    loads it too, and one drifted sample count must not stop that half way. So the output is read
    here. It has to hold one summary line, with tests in it and none failed, and
    12_v7_constraints.sql, which reports by notices, may not say FAIL."""
    totals = _SQL_TOTAL.findall(text)
    if len(totals) != 1:
        return False, "%d summary lines of 08_tests.sql in the load's output, not 1" % len(totals)
    ran, passed, failed = map(int, totals[0])
    said = "%d tests, %d passed, %d failed" % (ran, passed, failed)
    notices = _SQL_NOTICE.findall(text)
    if ran and passed == ran and not failed and not notices:
        return True, said
    rows = _SQL_FAILED_ROW.findall(text.partition("Failures (if any)")[2].partition("Total: ")[0])
    return False, "\n    ".join([said] + rows + notices)


def main(argv):
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[0], encoding="utf-8", errors="replace") as fh:
        passed, said = sql_self_tests(fh.read())
    print("sql self-tests: %s: %s" % ("PASS" if passed else "FAILED", said))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
