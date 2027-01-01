#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""figer_pyc.py RACINE : juste avant mksquashfs. Les .pyc validés par empreinte (checked-hash, PEP 552) passent en « unchecked-hash » :
Python ne relit plus chaque source au chargement. L'image entière est vérifiée par dm-verity, la comparaison est donc faite ici, une fois.
Un .pyc qui ne correspond pas à sa source arrête la construction. Ceux validés par date sont laissés tels quels."""
import _imp
import os
import re
import sys


def figer(racine: str) -> tuple[int, int]:
    n = autres = 0
    for d, sous, fichiers in os.walk(racine):
        sous.sort()
        if os.path.basename(d) != '__pycache__':
            continue
        for f in sorted(fichiers):
            p = os.path.join(d, f)
            if not f.endswith('.pyc') or os.path.islink(p):
                continue
            with open(p, 'rb') as h:
                b = h.read(16)
            if len(b) < 16 or b[4:8] != b'\x03\0\0\0':
                autres += 1
                continue
            try:
                source = os.path.join(os.path.dirname(d), re.sub(r'\.[^.]+(\.opt-[^.]+)?\.pyc$', '.py', f))
                with open(source, 'rb') as h:
                    bon = _imp.source_hash(int.from_bytes(b[:4], 'little'), h.read()) == b[8:16]
            except FileNotFoundError:
                autres += 1                                        # sans source : Python ne charge pas ce .pyc
                continue
            if not bon:
                raise SystemExit(f'{p} : ne correspond pas à sa source')
            s = os.stat(p)
            with open(p, 'r+b') as h:
                h.seek(4)
                h.write(b'\x01')
            os.utime(p, ns=(s.st_atime_ns, s.st_mtime_ns))
            n += 1
    return n, autres


if __name__ == '__main__':
    if len(sys.argv) != 2 or not os.path.isdir(sys.argv[1]):
        raise SystemExit('figer_pyc.py RACINE')
    print('code Python figé : %d fichier(s), %d laissé(s) tel(s) quel(s)' % figer(sys.argv[1]))
