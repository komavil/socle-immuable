# SPDX-License-Identifier: AGPL-3.0-or-later
"""Adresse des publications et des mises à jour : organisation « komavil ». L'ancienne (compte personnel) ne revient ni dans le
code, ni dans la documentation publiée."""
import re
import subprocess
from pathlib import Path

ICI = Path(__file__).resolve().parents[1]
ANCIEN = 'gregoryroche' + 'virt'
# mentions légitimes du compte (jamais une adresse de dépôt) : relecteur GitHub, adresse d'auteur des commits
EXCEPTIONS = {'.github/CODEOWNERS': rf'@{ANCIEN}\b'}


def fichiers():
    r = subprocess.run(['git', '-C', str(ICI), 'ls-files', '-z'], capture_output=True, text=True)
    noms = r.stdout.split('\0') if r.returncode == 0 else [str(p.relative_to(ICI)) for p in ICI.rglob('*') if p.is_file()]
    return [n for n in noms if n and (ICI / n).is_file()]


def test_ancienne_adresse_absente():
    trouves = []
    for n in fichiers():
        t = (ICI / n).read_bytes().decode('utf-8', 'ignore')
        if n in EXCEPTIONS:
            t = re.sub(EXCEPTIONS[n], '', t)
        trouves += [f'{n}: {l.strip()[:120]}' for l in t.splitlines() if ANCIEN in l]
    assert trouves == []


def test_adresse_inscrite_dans_limage():
    b = (ICI / 'construction/build-socle.sh').read_text(encoding='utf-8')
    assert '"${SOCLE_DEPOT:-komavil/socle-immuable}" > "$W/socle.conf"' in b
