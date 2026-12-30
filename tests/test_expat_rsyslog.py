# SPDX-License-Identifier: AGPL-3.0-or-later
"""libexpat1 refait avec les correctifs amont (construction/refaire-expat.sh) et rsyslog sans omusrmsg : ce qui se contrôle
sans construire l'image. La construction du paquet elle-même demande le réseau (dépôts Debian)."""
import hashlib
import importlib.util
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ICI = Path(__file__).resolve().parents[1]
SCRIPT = (ICI / 'construction/refaire-expat.sh').read_text(encoding='utf-8')
BUILD = (ICI / 'construction/build-socle.sh').read_text(encoding='utf-8')
COUCHE = (ICI / 'construction/construire-couche.sh').read_text(encoding='utf-8')
CORRECTIF = ICI / 'construction/correctifs/expat/cve-2026.patch'
ATTENDUE = re.search(r"^ATTENDUE='(.*)'$", SCRIPT, re.M)[1]


def test_correctif_relu():
    h = hashlib.sha256(CORRECTIF.read_bytes()).hexdigest()
    origine = (CORRECTIF.parent / 'ORIGINE.md').read_text(encoding='utf-8')
    assert f'SOMME={h}\n' in SCRIPT and h in origine and ATTENDUE in origine
    p = CORRECTIF.read_text(encoding='utf-8')
    for cve, pr in (('117610', 1444), ('118370', 1450), ('141595', 1535), ('137992', 1537)):
        assert f'CVE-2026-{cve}' in p and f'/pull/{pr}' in p and f'CVE-2026-{cve} | [PR {pr}]' in origine
    assert re.findall(r'^\+\+\+ (.*)$', p, re.M) == ['b/expat/lib/xmlparse.c']


def test_correctif_modifie_refuse(tmp_path):
    d = tmp_path / 'construction'
    shutil.copytree(ICI / 'construction', d)
    with open(d / 'correctifs/expat/cve-2026.patch', 'a') as f:
        f.write('\n')
    r = subprocess.run([d / 'refaire-expat.sh', tmp_path], capture_output=True, text=True)
    assert r.returncode == 1 and 'différent de celui qui a été relu' in r.stderr and r.stdout == ''


@pytest.mark.skipif(not shutil.which('dpkg'), reason='dpkg absent')
def test_la_version_debian_suivante_reprend_la_main():
    refait = f'{ATTENDUE}+socle1'
    for v in ('2.9.0-1~deb13u2', '2.9.0-1', '2.10.0-1~deb13u1'):
        assert subprocess.run(['dpkg', '--compare-versions', v, 'gt', refait]).returncode == 0, v
    assert subprocess.run(['dpkg', '--compare-versions', refait, 'gt', ATTENDUE]).returncode == 0


def test_veille_debian_previent(tmp_path):
    s = importlib.util.spec_from_file_location('veille_expat', ICI / 'outils/veille-debian.py')
    v = importlib.util.module_from_spec(s)
    s.loader.exec_module(v)
    f = tmp_path / 'paquets-socle-0.0.3.txt'
    f.write_text(f'libexpat1 expat {ATTENDUE}+socle1 {ATTENDUE}+socle1\n')
    sbom = v.lire_sbom(f)

    def depot(x):
        return {'libexpat1': [{'nom': 'libexpat1', 'version': x, 'depot': 'trixie-security', 'source': 'expat', 'version_source': x,
                               'construit_avec': [], 'explicite': False}]}
    assert v.comparer_depots(sbom, depot(ATTENDUE)) == ([], [])
    r, _ = v.comparer_depots(sbom, depot('2.9.0-1~deb13u2'))
    assert r[0]['disponible'] == '2.9.0-1~deb13u2'


def test_essais_du_paquet_lances_et_environnement_jetable():
    assert 'make -C build check' in SCRIPT and 'nocheck' not in SCRIPT and '--format=null' in SCRIPT
    assert 'deb-src $S trixie-security main' in SCRIPT and 'allow-unauthenticated' not in SCRIPT and 'trusted=yes' not in SCRIPT
    assert BUILD.index('refaire-expat.sh') < BUILD.index('mmdebstrap --mode=root') < BUILD.index('libexpat1 : paquet refait non installé')


def test_rsyslog_sans_omusrmsg(tmp_path):
    c = tmp_path / 'rsyslog.conf'
    c.write_text('mail.*\t-/var/log/mail.log\n#\n# Emergencies are sent to everybody logged in.\n#\n*.emerg\t\t\t\t:omusrmsg:*\n')
    s = re.search(r"^(sed -i '/omusrmsg/d') /etc/rsyslog\.conf$", BUILD, re.M)
    subprocess.run(['sh', '-c', f'{s[1]} "$1"', 'sh', c], check=True)
    assert 'omusrmsg' not in c.read_text() and 'mail.log' in c.read_text()


@pytest.mark.parametrize('texte', [BUILD, COUCHE], ids=['socle', 'appli'])
def test_construction_arretee_si_omusrmsg_reste(texte, tmp_path):
    ligne = next(x for x in texte.splitlines() if x.lstrip().startswith('if grep -rs omusrmsg'))
    d = tmp_path / 'etc/rsyslog.d'
    d.mkdir(parents=True)
    (tmp_path / 'etc/rsyslog.conf').write_text('*.* /var/log/syslog\n')

    def lancer():
        return subprocess.run(['bash', '-euo', 'pipefail', '-c', ligne], env={'R': str(tmp_path), 'PATH': '/usr/bin:/bin'},
                              capture_output=True, text=True)
    assert lancer().returncode == 0
    (d / '60-x.conf').write_text('*.emerg action(type="omusrmsg" users="*")\n')
    assert lancer().returncode == 1


def test_vex_du_socle_livre_et_exploitable():
    """Chaque déclaration vise un paquet précis (purl versionné) et dit pourquoi ; expat vise la version refaite."""
    import json
    v = json.loads((ICI / 'vex.cdx.json').read_text(encoding='utf-8'))
    assert v['bomFormat'] == 'CycloneDX' and v['vulnerabilities']
    for x in v['vulnerabilities']:
        a = x['analysis']
        assert a['state'] in ('not_affected', 'resolved') and a.get('detail') and x['affects']
        assert all(re.fullmatch(r'pkg:deb/debian/[^@]+@.+', r['ref']) for r in x['affects'])
    assert '"$ICI/vex.cdx.json" "$L/vex.cdx.json"' in (ICI / 'construction/integrer.sh').read_text(encoding='utf-8')
