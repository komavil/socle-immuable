# SPDX-License-Identifier: AGPL-3.0-or-later
"""Flux GitHub : ce qui ne doit jamais changer sans être vu (secrets, publication, actions épinglées)."""
import re
from pathlib import Path

import pytest

yaml = pytest.importorskip('yaml')
D = Path(__file__).resolve().parents[1] / '.github/workflows'
FLUX = {f.name: yaml.safe_load(f.read_text()) for f in D.glob('*.yml')}


@pytest.mark.parametrize('f', sorted(FLUX))
def test_actions_epinglees_et_droits_minimaux(f):
    texte = (D / f).read_text()
    for u in re.findall(r'uses: (\S+)', texte):
        assert u.startswith('./') or re.fullmatch(r'[\w./-]+@[0-9a-f]{40}', u), u
    assert FLUX[f]['permissions'] == {'contents': 'read'}
    assert 'pull_request' not in FLUX[f][True] and 'push' not in FLUX[f][True]      # clé YAML « on » = True


def test_conteneurs_epingles_par_empreinte():
    """L'image Debian des flux fabrique le socle : une étiquette déplacée ne doit rien y changer sans être vue."""
    vus = [m for f in D.glob('*.yml') for m in re.findall(r'(?<![\w/.-])debian:\S+', f.read_text())]
    assert len(vus) == 2 and all(re.fullmatch(r'debian:trixie(-slim)?@sha256:[0-9a-f]{64}', m) for m in vus), vus


def test_secrets_seulement_dans_le_travail_protege():
    for f, y in FLUX.items():
        for nom, t in y['jobs'].items():
            if 'secrets.' in str(t):
                assert (f, nom) == ('socle.yml', 'signer') and t['environment'] == 'publication'
                assert t['if'] == '${{ !inputs.candidat }}' and '--privileged' not in str(t)


def test_la_veille_ne_publie_jamais():
    t = (D / 'veille-debian.yml').read_text()
    y = FLUX['veille-debian.yml']
    assert 'release create' not in t and 'release upload' not in t and 'git push' not in t and 'secrets' not in t.replace('aucun secret', '')
    assert all('contents' not in j.get('permissions', {}) for j in y['jobs'].values())
    assert y['jobs']['candidat']['with']['candidat'] is True
    c = y[True]['schedule'][0]
    minute, heure = c['cron'].split()[:2]
    assert int(minute) not in (0, 15, 30, 45) and int(heure) < 6 and c['timezone'] == 'Europe/Paris'


def test_release_toujours_en_brouillon():
    for f in D.glob('*.yml'):
        for l in f.read_text().splitlines():
            if 'gh release create' in l:
                assert '--draft' in l


def test_un_trousseau_neuf_par_signature():
    """gpg-agent réécrit la clé importée à la première signature ; la suivante, dans le même trousseau, peut échouer (« Corrupted protection »)."""
    t = (Path(__file__).resolve().parent.parent / '.github/workflows/socle.yml').read_text()
    boucle = next(b for b in t.split('for a in amd64 arm64; do')[1:] if '--detach-sign' in b).split('\n          done')[0]
    rangs = [boucle.index(m) for m in ('install -d', '--import', '--detach-sign', 'gpgconf --kill all', 'rm -rf "$GNUPGHOME"')]
    assert rangs == sorted(rangs) and t.count('--import') == 1
