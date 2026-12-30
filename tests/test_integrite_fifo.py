# SPDX-License-Identifier: AGPL-3.0-or-later
"""Contrôle d'intégrité (scan_executables) : le disque de données appartient en partie au compte du service, qui peut
remplacer un fichier ordinaire par une FIFO ou un lien entre lstat et l'ouverture ; le contrôle ne doit ni bloquer ni
suivre le lien (revue de sécurité de l'appliance kyslog/kisk 1.8.0, constat S1-01)."""
import importlib.util
import os
import re
import threading
from pathlib import Path

ICI = Path(__file__).resolve().parent.parent


def charger():
    spec = importlib.util.spec_from_file_location('socle_test_fifo', ICI / 'bin' / 'socle.py')
    s = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(s)
    return s


def test_fifo_substituee_ne_bloque_pas(tmp_path, monkeypatch):
    s = charger()
    (tmp_path / 'ordinaire').write_bytes(b'donnee')
    os.mkfifo(tmp_path / 'piege')
    vrai = os.lstat
    faux = vrai(tmp_path / 'ordinaire')
    monkeypatch.setattr(s.os, 'lstat', lambda p, *a, **k: faux if str(p).endswith('piege') else vrai(p, *a, **k))
    res = []
    th = threading.Thread(target=lambda: res.append(s.scan_executables(str(tmp_path))), daemon=True)
    th.start()
    th.join(5)
    try:
        assert not th.is_alive() and res == [[]]
    finally:
        if th.is_alive():
            os.close(os.open(tmp_path / 'piege', os.O_WRONLY | os.O_NONBLOCK))


def test_elf_detecte_lien_ignore(tmp_path):
    s = charger()
    (tmp_path / 'binaire').write_bytes(b'\x7fELF' + b'\0' * 12)
    (tmp_path / 'script').write_text('#!/bin/sh\n')
    (tmp_path / 'script').chmod(0o755)
    os.symlink('/bin/sh', tmp_path / 'lien')
    assert sorted(s.scan_executables(str(tmp_path))) == ['/binaire (binaire ELF)', "/script (droit d'exécution)"]


def test_controle_planifie_borne():
    u = (ICI / 'systemd' / 'socle-integrite.service').read_text()
    assert re.search(r'^TimeoutStartSec=\S+', u, re.M)
