# SPDX-License-Identifier: AGPL-3.0-or-later
"""Aucun nom utilisé sans être défini, dans tout le Python du socle."""
import importlib.util
from pathlib import Path

ICI = Path(__file__).resolve().parents[1]
s = importlib.util.spec_from_file_location('noms_definis', ICI / 'outils/noms_definis.py')
N = importlib.util.module_from_spec(s)
s.loader.exec_module(N)


def test_nom_absent_vu_meme_dans_un_fil_de_fond():
    t = 'import os\nX = 1\nclass A:\n    y = X\n    z = y\ndef f():\n    global G\n    G = os.name\n    def g():\n        return oublie.x(G, A, len)\n    return g\n'
    assert N.manquants(t) == [(10, 'oublie')]
    assert N.manquants('from os import *\nprint(getcwd())\n') == []


def test_tous_les_noms_du_socle_sont_definis():
    fs = N.fichiers([ICI / 'bin', ICI / 'construction', ICI / 'outils', ICI / 'tests']) + [ICI / 'bin/socle-installateur']
    assert len(fs) > 25
    assert [(f.name, m) for f in fs if (m := N.manquants(f.read_text(encoding='utf-8'), str(f)))] == []


def test_noms_syntaxe_fausse_dite():
    assert N.manquants('def f():\n  x = 1\n    y = 2\n')[0][1].startswith('syntaxe')
