# SPDX-License-Identifier: AGPL-3.0-or-later
"""outils/veille-debian.py : dépôts et Security Tracker simulés (aucun accès réseau), InRelease signés par une clé
jetable, versions confrontées à `dpkg --compare-versions`."""
import gzip
import hashlib
import importlib.util
import io
import json
import lzma
import os
import shutil
import subprocess
import tempfile
import urllib.error
from email.message import Message
from pathlib import Path

import pytest

ICI = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('veille_debian', ICI / 'outils/veille-debian.py')
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)

SBOM = '''bash bash 5.2.37-2+b5
linux-image-6.12.48+deb13-amd64 linux-signed-amd64 6.12.48-1
openssl openssl 3.5.1-1
sudo sudo 1.9.16p2-3
tzdata tzdata 2025b-4+deb13u1
'''
DEPOTS = {
    'trixie': '''Package: bash
Version: 5.2.37-2+b5
Source: bash (5.2.37-2)

Package: openssl
Version: 3.5.1-1

Package: linux-image-6.12.48+deb13-amd64
Source: linux-signed-amd64 (6.12.48+1)
Version: 6.12.48-1
Built-Using: linux (= 6.12.48-1)

Package: sudo
Version: 1.9.16p2-3

Package: tzdata
Version: 2025b-4+deb13u1
''',
    'trixie-updates': 'Package: tzdata\nVersion: 2026a-0+deb13u1\n',
    'trixie-security': '''Package: openssl
Version: 3.5.1-1+deb13u1

Package: sudo
Version: 1.9.16p2-3+deb13u1

Package: linux-image-6.12.57+deb13-amd64
Source: linux-signed-amd64 (6.12.57+1)
Version: 6.12.57-1
Built-Using: linux (= 6.12.57-1)
''',
}


def cve(statut, corrigee, urgence):
    return {'description': 'essai\x1b[31m', 'releases': {'trixie': {'status': statut, 'fixed_version': corrigee, 'urgency': urgence}}}


TRACKER = {
    'openssl': {'CVE-2026-0001': cve('resolved', '3.5.1-1+deb13u1', 'high'), 'CVE-2026-0002': cve('open', '', 'high'),
                'CVE-2020-0003': cve('resolved', '1.1.1-1', 'high')},
    'linux': {'CVE-2026-0004': cve('resolved', '6.12.57-1', 'not yet assigned')},
    'paquet-inconnu': {'CVE-2026-0009': cve('resolved', '1', 'high')},
}
DSA = '''[21 Dec 2026] DSA-7001-1 sudo - security update
\t{CVE-2026-0005}
\t[bookworm] - sudo 1.9.13p3-1+deb12u9
\t[trixie] - sudo 1.9.16p2-3+deb13u1
'''


class Reponse(io.BytesIO):
    def __init__(self, corps, **entetes):
        super().__init__(corps)
        self.headers = Message()
        self.headers['Content-Length'] = str(len(corps))
        for k, v in entetes.items():
            self.headers[k.replace('_', '-')] = v


class Toile:
    """Dépôts signés, tracker et DSA servis depuis la mémoire ; `demandes` garde les requêtes reçues."""

    def __init__(self, signer):
        self.f, self.demandes = {}, []
        for d, texte in DEPOTS.items():
            self.depot(d, texte, signer)
        self.f[V.URL_TRACKER] = gzip.compress(json.dumps(TRACKER).encode())
        self.f[V.URL_DSA] = DSA.encode()

    def depot(self, d, texte, signer, codename=None, valide='Sat, 01 Jan 2050 00:00:00 UTC'):
        base = f'{V.MIROIR_SECURITE if d.endswith("security") else V.MIROIR}/dists/{d}'
        lignes = []
        for comp in V.COMPOSANTS:
            x = lzma.compress((texte if comp == 'main' else '').encode())
            sha = hashlib.sha256(x).hexdigest()
            lignes.append(f' {sha} {len(x)} {comp}/binary-amd64/Packages.xz')
            self.f[f'{base}/{comp}/binary-amd64/by-hash/SHA256/{sha}'] = x
        self.f[f'{base}/InRelease'] = signer(f'Codename: {codename or d}\nDate: Mon, 28 Dec 2026 08:00:00 UTC\nValid-Until: {valide}\n'
                                             'Acquire-By-Hash: yes\nSHA256:\n' + '\n'.join(lignes) + '\n')

    def ouvrir(self, req, timeout=None):
        self.demandes.append(req)
        corps = self.f.get(req.full_url)
        if corps is None:
            raise urllib.error.HTTPError(req.full_url, 404, 'absent', Message(), None)
        etag = hashlib.sha256(corps).hexdigest()[:16]
        if req.get_header('If-none-match') == etag:
            raise urllib.error.HTTPError(req.full_url, 304, 'inchangé', Message(), None)
        return Reponse(corps, ETag=etag)


@pytest.fixture(scope='session')
def cle(tmp_path_factory):
    d = tmp_path_factory.mktemp('veille')
    home = Path(tempfile.mkdtemp(prefix='vg', dir='/tmp'))
    home.chmod(0o700)
    env = {**os.environ, 'GNUPGHOME': str(home)}
    for nom in ('debian', 'intrus'):
        subprocess.run(['gpg', '--batch', '--passphrase', '', '--quick-gen-key', nom, 'ed25519', 'sign', 'never'],
                       env=env, check=True, capture_output=True)
    subprocess.run(['gpg', '--batch', '--output', str(d / 'debian.gpg'), '--export', 'debian'], env=env, check=True, capture_output=True)

    def signer(texte, qui='debian'):
        return subprocess.run(['gpg', '--batch', '-u', qui, '--clearsign'], input=texte.encode(), env=env, check=True,
                              capture_output=True).stdout
    signer.trousseau = str(d / 'debian.gpg')
    yield signer
    subprocess.run(['gpgconf', '--homedir', str(home), '--kill', 'all'], capture_output=True)
    shutil.rmtree(home, ignore_errors=True)


@pytest.fixture
def veille(tmp_path, cle, monkeypatch):
    toile = Toile(cle)
    vrai = V.Cache
    monkeypatch.setattr(V, 'Cache', lambda d, h=False: vrai(d, h, ouvrir=toile.ouvrir))

    def lancer(*options, sbom=SBOM):
        f = tmp_path / 'paquets-socle-0.0.1.txt'
        f.write_text(sbom)
        sortie = tmp_path / 'r.json'
        code = V.main(['--sbom', str(f), '--json', str(sortie), '--cache', str(tmp_path / 'cache'), '--trousseau', cle.trousseau, *options])
        return code, json.loads(sortie.read_text()) if sortie.exists() else None
    lancer.toile, lancer.cle = toile, cle
    return lancer


def test_socle_arm64_compare_aux_index_arm64(veille, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(V, 'COMPOSANTS', ('main',))
    toile, arm = veille.toile, {}
    for url, corps in toile.f.items():                     # mêmes dépôts, publiés pour arm64 seulement
        if url.endswith('/InRelease'):
            d = url.split('/')[-2]
            x = lzma.compress(DEPOTS[d].replace('amd64', 'arm64').encode())
            sha = hashlib.sha256(x).hexdigest()
            arm[f'{url.removesuffix("InRelease")}main/binary-arm64/by-hash/SHA256/{sha}'] = x
            arm[url] = veille.cle(f'Codename: {d}\nDate: Mon, 28 Dec 2026 08:00:00 UTC\nValid-Until: Sat, 01 Jan 2050 00:00:00 UTC\n'
                                         f'Acquire-By-Hash: yes\nSHA256:\n {sha} {len(x)} main/binary-arm64/Packages.xz\n')
    toile.f.update(arm)
    (tmp_path / 'arm64_paquets-socle-0.0.1.txt').write_text(SBOM.replace('amd64', 'arm64'))
    a = ['--sbom', str(tmp_path), '--json', str(tmp_path / 'r.json'), '--cache', str(tmp_path / 'c'), '--trousseau', veille.cle.trousseau]
    assert V.main([*a, '--arch', 'arm64']) == 1
    r = json.loads((tmp_path / 'r.json').read_text())
    assert (r['architecture'], r['socle'], r['erreurs']) == ('arm64', '0.0.1', [])
    noyau = next(e for e in r['correctifs'] if e['source'] == 'linux')
    assert noyau['binaires'][0]['remplace_par'] == 'linux-image-6.12.57+deb13-arm64'
    assert V.main(a) == 2                                  # liste d'arm64 jamais prise pour celle d'amd64
    assert 'aucun fichier paquets-socle-' in capsys.readouterr().err


def test_correctifs_de_securite_et_simples_versions(veille, capsys):
    code, r = veille()
    assert code == 1 and r['socle'] == '0.0.1' and r['erreurs'] == []
    par = {e['source']: e for e in r['correctifs']}
    assert set(par) == {'openssl', 'sudo', 'linux', 'tzdata'}
    assert [c['id'] for c in par['openssl']['cves']] == ['CVE-2026-0001'] and par['openssl']['gravite'] == 'haute'
    assert par['sudo']['motif'] == 'dsa' and par['sudo']['dsa'][0]['id'] == 'DSA-7001-1'
    assert par['tzdata']['type'] == 'mise_a_jour'
    # noyau : le paquet change de nom à chaque version, le vrai source est celui de Built-Using
    assert par['linux']['binaires'][0]['remplace_par'] == 'linux-image-6.12.57+deb13-amd64' and par['linux']['cves'][0]['id'] == 'CVE-2026-0004'
    texte = capsys.readouterr().out
    assert 'CORRECTIFS DE SÉCURITÉ DISPONIBLES : 3 paquets source' in texte and '\x1b' not in texte + json.dumps(r, ensure_ascii=False)


def test_rien_a_signaler_puis_strict(veille):
    ajour = 'openssl openssl 3.5.1-1+deb13u1\ntzdata tzdata 2025b-4+deb13u1\n'
    assert veille(sbom=ajour)[0] == 0
    assert veille('--strict', sbom=ajour)[0] == 1


def test_cache_requetes_conditionnelles_et_hors_ligne(veille):
    veille()
    n = len(veille.toile.demandes)
    assert veille()[0] == 1
    suite = veille.toile.demandes[n:]
    assert suite and all(r.get_header('If-none-match') for r in suite)         # aucun index redemandé
    n = len(veille.toile.demandes)
    assert veille('--hors-ligne')[0] == 1 and len(veille.toile.demandes) == n


def test_rien_de_la_machine_ne_part(veille):
    veille()
    for r in veille.toile.demandes:
        assert r.get_header('User-agent') == V.AGENT and r.data is None and 'openssl' not in r.full_url


@pytest.mark.parametrize('cas, attendu', [
    ('autre_cle', 'aucune clé du trousseau'), ('modifie', 'signature FAUSSE'), ('codename', 'nom de code'),
    ('perime', 'périmé'), ('hors_bloc', 'structure inattendue'), ('index', 'empreinte SHA-256'), ('absent', 'HTTP 404')])
def test_depot_refuse_code_2(veille, cas, attendu):
    t, cle = veille.toile, veille.cle
    d, texte = 'trixie-security', DEPOTS['trixie-security']
    url = f'{V.MIROIR_SECURITE}/dists/{d}/InRelease'
    if cas == 'autre_cle':
        t.depot(d, texte, lambda x: cle(x, 'intrus'))
    elif cas == 'modifie':
        t.f[url] = t.f[url].replace(b'2026', b'2027')
    elif cas == 'codename':
        t.depot(d, texte, cle, codename='sid')
    elif cas == 'perime':
        t.depot(d, texte, cle, valide='Fri, 01 Jan 2021 00:00:00 UTC')
    elif cas == 'hors_bloc':
        t.f[url] += b'SHA256:\n'
    elif cas == 'index':
        k = next(k for k in t.f if d in k and '/main/' in k)
        t.f[k] = t.f[k][:-1] + bytes([t.f[k][-1] ^ 1])
    else:
        del t.f[url]
    code, r = veille()
    assert code == 2 and any(attendu in e for e in r['erreurs']), r['erreurs']


def test_tracker_coupe_ou_absent_code_2(veille):
    veille.toile.f[V.URL_TRACKER] = gzip.compress(json.dumps(TRACKER).encode()[:-20])
    code, r = veille()
    assert code == 2 and 'tracker' in r['erreurs'][0]


def test_dsa_absentes_simple_avertissement(veille):
    del veille.toile.f[V.URL_DSA]
    code, r = veille()
    assert code == 1 and 'DSA' in r['avertissements'][0]


@pytest.mark.parametrize('texte', ['', 'openssl 3.5.1-1\n', 'openssl openssl $(id)\n', '../x y 1\n'])
def test_sbom_abime_jamais_pris_pour_rien_a_signaler(veille, texte):
    assert veille(sbom=texte) == (2, None)


@pytest.mark.parametrize('url', ['file:///etc/passwd', 'https://u:p@miroir.example/debian', 'ftp://x/'])
def test_adresses_refusees(veille, url):
    assert veille('--miroir', url)[0] == 2


VERSIONS = ['1.0', '1.0-1', '1.0-1+deb13u1', '1.0-1+b1', '1.0~rc1-1', '1:0.9-1', '1.0.10-1', '1.0.9-1', '1.0-1~deb13u1', '1.0a-1', '01.0-1',
            '6.12.48-1', '6.12.122-1', '1.9.16p2-3', '1.9.16p2-3+deb13u8', '2.41-12', '2.41-12+deb13u1']


@pytest.mark.skipif(not shutil.which('dpkg'), reason='dpkg absent')
def test_comparaison_identique_a_dpkg():
    for a in VERSIONS:
        for b in VERSIONS:
            op = {-1: 'lt', 0: 'eq', 1: 'gt'}[V.comparer(a, b)]
            assert subprocess.run(['dpkg', '--compare-versions', a, op, b]).returncode == 0, (a, op, b)


def test_sbom_dun_dossier_plus_grande_version(tmp_path):
    for v in ('0.0.2', '0.0.10', '0.0.9'):
        (tmp_path / f'paquets-socle-{v}.txt').write_text(SBOM)
    assert V.version_socle(V.trouver_sbom(tmp_path)) == '0.0.10'
