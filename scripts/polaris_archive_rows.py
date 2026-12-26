# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""The records of an audit archive's CSV file, read as records.

polaris-archive.sh exports each table with COPY ... CSV HEADER. A field may hold any text, a line break
included, so a record is not a line: these read the file as PostgreSQL wrote it. polaris-archive.sh
counts with `count`; polaris-purge.sh compares the rows it is about to delete with `keys`, by id and
timestamp (the primary key of the four tables it deletes from), never by their number alone.

    python3 polaris_archive_rows.py count FILE               how many records the file holds (0 for an empty file)
    python3 polaris_archive_rows.py keys  FILE ID_COLUMN TABLE
                                                            TABLE, id and event_timestamp of each record, one line
                                                            each, tab-separated, as COPY FROM reads them

Exit 0 on success, 1 when the file cannot be read as such an export, 2 on a usage error.
"""
import csv
import re
import sys

USAGE = """usage: polaris_archive_rows.py count FILE
       polaris_archive_rows.py keys  FILE ID_COLUMN TABLE
"""
ID = re.compile(r"-?[0-9]{1,19}")
# A TIMESTAMP as COPY writes it (ISO). What `keys` prints is read by COPY FROM inside the purge's own
# session, so nothing but a number and a date reaches it.
AT = re.compile(r"[0-9]{4,6}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?( BC)?|-?infinity")


class NotAnExport(Exception):
    pass


def records(path):
    """The header, then each record, as lists of fields."""
    csv.field_size_limit(sys.maxsize)
    with open(path, encoding="utf-8", errors="surrogateescape", newline="") as fh:
        try:
            yield from csv.reader(fh, strict=True)
        except csv.Error as e:
            raise NotAnExport("%s: %s" % (path, e))


def count(path):
    return max(0, sum(1 for _ in records(path)) - 1)


def keys(path, id_column):
    rows = records(path)
    header = next(rows, None)
    if header is None:
        return
    try:
        i, t = header.index(id_column), header.index("event_timestamp")
    except ValueError:
        raise NotAnExport("%s: no %s and event_timestamp columns" % (path, id_column))
    for n, row in enumerate(rows, 1):
        if len(row) != len(header) or not ID.fullmatch(row[i]) or not AT.fullmatch(row[t]):
            raise NotAnExport("%s: record %d holds no id and timestamp" % (path, n))
        yield row[i], row[t]


def main(argv):
    try:
        if argv[1:2] == ["count"] and len(argv) == 3:
            print(count(argv[2]))
        elif argv[1:2] == ["keys"] and len(argv) == 5:
            for row_id, at in keys(argv[2], argv[3]):
                sys.stdout.write("%s\t%s\t%s\n" % (argv[4], row_id, at))
        else:
            sys.stderr.write(USAGE)
            return 2
    except (NotAnExport, OSError) as e:
        sys.stderr.write("polaris_archive_rows: %s\n" % e)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
