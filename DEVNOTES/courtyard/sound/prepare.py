# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Fetch only the notes, round robins and field recording used in the film."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import tempfile
from urllib.parse import quote
from urllib.request import urlopen


def sample(item):
    name, (remote, digest) = item
    file = Path(name)
    if file.is_absolute() or len(file.parts) != 2 or '..' in file.parts:
        raise ValueError(f'Unexpected sample path {file}')
    if file.exists():
        if sha256(file.read_bytes()).hexdigest() != digest:
            raise ValueError(f'Unexpected file at {file}. Move it before downloading.')
        return
    if verify:
        raise FileNotFoundError(file)
    origin = origins.get(file.parent.name, origins['Freesound'])
    address = origin + quote(remote)
    file.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=file.parent) as staging:
        temp = Path(staging)/'note'
        with urlopen(address, timeout=60) as source:
            data = source.read(64 * 1024 * 1024)
        if sha256(data).hexdigest() != digest:
            raise ValueError(f'{file} does not match the source in the score')
        temp.write_bytes(data)
        temp.replace(file)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true', help='only check local files')
    verify = parser.parse_args().verify
    manifest = json.loads(Path(__file__).with_name('sources.json').read_text())
    origins = manifest['origins']
    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(sample, manifest['samples'].items()))
    print(f"Verified {len(manifest['samples'])} samples.")
