"""Resolve scanner IPv4 inputs against the cached BGP.tools export."""
from contextlib import closing
import ipaddress
import os
from pathlib import Path
import sqlite3
import sys
import tempfile

from asn_routes import TABLE_MAX_AGE, cached_export, table_prefixes


def lookup(path, addresses):
    stat = path.stat()
    # cached_export holds the export lock while the index is built and read.
    # The download retains its inode when promoted into the shared cache.
    fingerprint = f'{stat.st_ino}:{stat.st_size}:{stat.st_mtime_ns}'
    index = path.parent / 'ipv4-v1.sqlite'
    if index.exists():
        with closing(sqlite3.connect(index)) as db:
            if db.execute('SELECT fingerprint FROM snapshot').fetchone() == (fingerprint,):
                return match(db, addresses)

    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
    try:
        snapshot = table_prefixes(path, range(1, 2**32))
        with closing(sqlite3.connect(temporary)) as db, db:
            db.execute('CREATE TABLE snapshot (fingerprint TEXT)')
            db.execute('INSERT INTO snapshot VALUES (?)', (fingerprint,))
            db.execute('CREATE TABLE routes (length INTEGER, address INTEGER, asn INTEGER, '
                       'PRIMARY KEY (length, address, asn)) WITHOUT ROWID')
            db.executemany('INSERT INTO routes VALUES (?, ?, ?)', (
                (network.prefixlen, int(network.network_address), origin)
                for origin, prefixes in snapshot.items() for prefix in prefixes if ':' not in prefix
                for network in (ipaddress.IPv4Network(prefix),)
            ))
            result = match(db, addresses)
        os.replace(temporary, index)
        return result
    finally:
        temporary.unlink(missing_ok=True)


def match(db, addresses):
    result = []
    for address in addresses:
        for length in range(32, -1, -1):
            shift = 32 - length
            start = (int(address) >> shift) << shift
            origins = db.execute('SELECT asn FROM routes WHERE length = ? AND address = ? ORDER BY asn',
                                 (length, start)).fetchall()
            if origins:
                prefix = ipaddress.IPv4Network((start, length))
                result.extend(f'{asn} | {address} | {prefix} | | | |' for (asn,) in origins)
                break
        else:
            result.append(f'NA | {address} | NA | | | |')
    return result


if __name__ == '__main__':
    try:
        addresses = sorted({ipaddress.IPv4Address(line) for line in Path(sys.argv[1]).read_text().split()})
        rows = cached_export('table.jsonl', TABLE_MAX_AGE, lambda path: lookup(path, addresses))
        print('\n'.join(rows))
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as error:
        sys.exit(f'BGP.tools: не удалось выполнить поиск по снимку. {error}')
