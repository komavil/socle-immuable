#!/usr/bin/python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Noms utilisés mais définis nulle part dans un module Python (l'erreur « name … is not defined » n'apparaît sinon qu'à l'exécution de
la ligne, par exemple dans un fil de fond). Bibliothèque standard seule : le module est compilé, jamais exécuté.

    noms_definis.py CHEMIN…      fichiers ou dossiers (_vendor, node_modules, dist et dossiers cachés laissés de côté) ; code 1 si un nom manque
"""
from __future__ import annotations

import builtins
import dis
import sys
import types
from pathlib import Path

CONNUS = set(dir(builtins)) | {'__file__', '__name__', '__doc__', '__path__', '__package__', '__spec__', '__builtins__', '__module__',
                               '__qualname__', '__annotations__', '__class__', '__conditional_annotations__', 'WindowsError'}
ECARTES = {'_vendor', 'node_modules', 'dist', 'site-packages'}


def manquants(source: str, nom: str = '?') -> list[tuple[int, str]]:
    """[(ligne, nom)] ; liste vide pour un module qui importe « * » (noms inconnaissables sans l'exécuter)."""
    try:
        module = compile(source, nom, 'exec', dont_inherit=True)
    except SyntaxError as e:
        return [(e.lineno or 0, f'syntaxe ({e.msg})')]
    definis, lus, pile = set(), [], [(module, True)]
    while pile:
        code, est_module = pile.pop()
        locaux = set()
        ligne = code.co_firstlineno
        for i in dis.get_instructions(code):
            ligne = (i.positions.lineno if i.positions else None) or ligne
            if i.opname == 'CALL_INTRINSIC_1' and 'IMPORT_STAR' in str(i.argrepr):
                return []
            if i.opname == 'STORE_GLOBAL' or (est_module and i.opname == 'STORE_NAME'):
                definis.add(i.argval)
            elif i.opname == 'STORE_NAME':
                locaux.add(i.argval)
            elif i.opname in ('LOAD_GLOBAL', 'LOAD_NAME', 'LOAD_FROM_DICT_OR_GLOBALS') and i.argval not in locaux:
                lus.append((ligne, i.argval))
        pile += [(c, False) for c in code.co_consts if isinstance(c, types.CodeType)]
    return sorted({(n, x) for n, x in lus if x not in definis and x not in CONNUS})


def fichiers(chemins) -> list[Path]:
    out = []
    for c in map(Path, chemins):
        out += [c] if c.is_file() else [f for f in sorted(c.rglob('*.py'))
                                        if not any(p in ECARTES or p.startswith('.') for p in f.relative_to(c).parts)]
    return out


def main(chemins) -> int:
    ko = [f'{f}:{n}: {x}' + ('' if x.startswith('syntaxe') else ' : nom défini nulle part') for f in fichiers(chemins) for n, x in manquants(f.read_text(encoding='utf-8'), str(f))]
    print('\n'.join(ko) or f'{len(fichiers(chemins))} fichiers : tous les noms sont définis')
    return 1 if ko else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
