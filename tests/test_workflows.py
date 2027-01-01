# SPDX-License-Identifier: AGPL-3.0-or-later
"""Flux GitHub : ce qui ne doit jamais changer sans être vu (secrets, publication, actions épinglées)."""
import hashlib
import re
import subprocess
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


def test_cle_et_jeton_jamais_dans_la_meme_etape():
    """N-7 : la signature ne voit pas le jeton, la publication ne voit pas la clé ; le contrôle des fichiers passe avant les deux."""
    e = FLUX['socle.yml']['jobs']['signer']['steps']
    cle, jeton = ([i for i, s in enumerate(e) if m in str(s)] for m in ('secrets.', 'github.token'))
    controle = [i for i, s in enumerate(e) if 'controler-artefact.sh' in str(s)]
    assert len(cle) == len(jeton) == len(controle) == 1 and controle < cle < jeton
    assert 'env' not in FLUX['socle.yml']['jobs']['signer']


def test_artefact_du_socle_controle_avant_signature(tmp_path):
    def sommes(d, *noms):
        return ''.join(f'{hashlib.sha256((d / n).read_bytes()).hexdigest()}  {n}\n' for n in noms)

    def neuf(nom):
        d = tmp_path / nom
        h = d / 'entetes-noyau-1.2.3'
        h.mkdir(parents=True)
        (h / 'linux-headers.deb').write_text('deb')
        (d / 'entetes-noyau-1.2.3.sha256').write_text(sommes(h, 'linux-headers.deb'))
        (d / 'socle.env').write_text('VERSION=1.2.3\nARCH=amd64\n')
        (d / 'socle_1.2.3.efi').write_text('uki')
        (d / 'construction.env').write_text('DUREE=1\n')
        (d / 'SHA256SUMS').write_text(sommes(d, 'socle_1.2.3.efi', 'socle.env', 'entetes-noyau-1.2.3.sha256'))
        return d

    def controle(d, a='amd64', v='1.2.3'):
        return subprocess.run(['bash', str(D.parents[1] / 'construction/controler-artefact.sh'), a, v, str(d)], capture_output=True, text=True).returncode
    d = neuf('bon')
    assert controle(d) == 0 and not (d / 'construction.env').exists() and controle(d) == 0
    assert controle(d, a='arm64') != 0 and controle(d, v='1.2.4') != 0
    for i, abimer in enumerate((lambda d: (d / 'en-trop.iso').write_text('x'), lambda d: (d / '.cache').write_text('x'),
                                lambda d: (d / 'entetes-noyau-1.2.3/en-trop.deb').write_text('x'), lambda d: (d / 'dossier').mkdir(),
                                lambda d: (d / 'socle_1.2.3.efi').write_text('autre'), lambda d: (d / 'socle_1.2.3.efi').unlink(),
                                lambda d: (d / 'entetes-noyau-1.2.3/linux-headers.deb').write_text('autre'),
                                lambda d: (d / 'lien').symlink_to('/etc/passwd'))):
        d = neuf(f'mauvais{i}')
        abimer(d)
        assert controle(d) != 0, i
