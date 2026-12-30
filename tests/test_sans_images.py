# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pillow et les bibliothèques d'images absents du socle : python3-qrcode est refait sans cette dépendance
(construction/refaire-paquet.sh), les QR codes restent produits en SVG. Paquet Debian et apt simulés, sans réseau."""
import importlib.util
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ICI = Path(__file__).resolve().parents[1]
BUILD = (ICI / 'construction/build-socle.sh').read_text(encoding='utf-8')
IMAGES = ('python3-pil libdeflate0 libfreetype6 libfribidi0 libgraphite2-3 libharfbuzz0b libimagequant0 libjbig0 libjpeg62-turbo liblcms2-2 '
          'liblerc4 libopenjp2-7 libraqm0 libsharpyuv0 libtiff6 libwebp7 libwebpdemux2 libwebpmux3 libxau6 libxcb1 libxdmcp6').split()


def outil():
    s = importlib.util.spec_from_file_location('simuler_images', ICI / 'outils/simuler-paquets.py')
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


def deb(tmp, depends='python3:any, python3-pillow'):
    d = tmp / 'origine'
    (d / 'DEBIAN').mkdir(parents=True)
    (d / 'usr/share/doc/python3-qrcode').mkdir(parents=True)
    (d / 'usr/share/doc/python3-qrcode/copyright').write_text('BSD-3-Clause\n')
    (d / 'DEBIAN/control').write_text(f'Package: python3-qrcode\nSource: python-qrcode\nVersion: 8.2-1\nArchitecture: all\n'
                                      f'Maintainer: x <x@invalid>\nDepends: {depends}\nDescription: essai\n')
    (d / 'DEBIAN').chmod(0o755)
    f = tmp / 'python3-qrcode_8.2-1_all.deb'
    subprocess.run(['dpkg-deb', '--root-owner-group', '-b', d, f], check=True, capture_output=True)
    return f


def refaire(f, out):
    out.mkdir()
    return subprocess.run([ICI / 'construction/refaire-paquet.sh', f, 'python3-pillow', out], capture_output=True, text=True,
                          env=os.environ | {'SOURCE_DATE_EPOCH': '1700000000'})


@pytest.mark.skipif(not shutil.which('dpkg-deb'), reason='dpkg-deb absent')
def test_paquet_refait(tmp_path):
    f = deb(tmp_path)
    a, b = refaire(f, tmp_path / 'a'), refaire(f, tmp_path / 'b')
    assert a.returncode == b.returncode == 0, a.stderr
    pa, pb = Path(a.stdout.strip()), Path(b.stdout.strip())
    assert pa.read_bytes() == pb.read_bytes()                                       # reproductible
    champs = subprocess.run(['dpkg-deb', '-W', '--showformat=${Package}|${Version}|${source:Package}|${source:Version}|${Depends}', pa],
                            capture_output=True, text=True, check=True).stdout
    assert champs == 'python3-qrcode|8.2-1+0socle1|python-qrcode|8.2-1|python3:any'
    assert './usr/share/doc/python3-qrcode/copyright' in subprocess.run(['dpkg-deb', '-c', pa], capture_output=True, text=True).stdout


@pytest.mark.skipif(not shutil.which('dpkg-deb'), reason='dpkg-deb absent')
def test_paquet_debian_change_arrete_la_construction(tmp_path):
    p = refaire(deb(tmp_path, 'python3:any, python3-pil'), tmp_path / 'a')
    assert p.returncode == 1 and 'à revoir' in p.stderr and not list((tmp_path / 'a').iterdir())


@pytest.mark.skipif(not shutil.which('dpkg'), reason='dpkg absent')
@pytest.mark.parametrize('neuve', ['8.2-1+deb13u1', '8.2-2', '8.3-1'])
def test_une_version_debian_corrigee_reste_plus_recente(neuve):
    assert subprocess.run(['dpkg', '--compare-versions', '8.2-1+0socle1', 'lt', neuve]).returncode == 0
    assert subprocess.run(['dpkg', '--compare-versions', '8.2-1+0socle1', 'gt', '8.2-1']).returncode == 0      # apt ne la remplace pas


def test_liste_du_socle_sans_images():
    m = outil()
    demandes = set(m.paquets_du_socle(BUILD))
    assert not demandes & {*IMAGES, 'python3-qrcode', 'python3-pillow'} and 'libgomp1' in demandes
    assert m.paquets_refaits(BUILD) == {'python3-qrcode': 'python3-pillow'}
    assert 'plymouth' in demandes                                                     # apporte libpng16, seule bibliothèque d'images admise
    motif = re.search(r"IMAGES=.*grep -E '(.*?)'", BUILD)[1]                          # contrôle bloquant de l'image construite
    assert all(re.fullmatch(motif, f'ii  {p}') for p in IMAGES) and not re.fullmatch(motif, 'ii  python3-qrcode')
    assert 'force-depends' not in BUILD and 'force-depends' not in (ICI / 'construction/refaire-paquet.sh').read_text()


def test_paquets_refaits_installes_par_dpkg():
    """« apt-get install --no-download ./x.deb » s'arrête : « Pathname to install is not absolute ». dpkg n'ouvre aucun réseau et
    échoue si une dépendance manque."""
    assert '--no-download' not in BUILD
    assert BUILD.count('dpkg -i "/tmp/refaits/') == 2 and 'apt-get check' in BUILD


def test_simulation_apt_voit_le_paquet_refait():
    f = outil().refaire('Package: python3-qrcode\nSource: python-qrcode\nVersion: 8.2-1\nDepends: python3:any, python3-pillow\n', 'python3-pillow')
    assert 'Version: 8.2-1+0socle1' in f and 'Depends: python3:any\n' in f and 'pillow' not in f


def test_qr_code_svg_sans_pillow():
    pytest.importorskip('qrcode')
    code = ('import sys\nclass B:\n def find_spec(self, n, p=None, t=None):\n  if n.split(".")[0] == "PIL": raise ImportError("PIL interdit")\n'
            'sys.meta_path.insert(0, B())\nimport io, qrcode, qrcode.image.svg as s\nb = io.BytesIO()\n'
            'qrcode.make("essai", image_factory=s.SvgPathImage).save(b)\nassert b"<svg" in b.getvalue() and "PIL" not in sys.modules\n')
    p = subprocess.run(['python3', '-I', '-c', code], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr


def test_aucun_import_de_pil():
    """Sauf les deux outils qui préparent les images d'écran avant la construction : ils ne sont pas dans l'image du socle."""
    integrer = (ICI / 'construction/integrer.sh').read_text(encoding='utf-8')
    prepa = ('ecran-appli.py', 'polices-ecran.py')
    assert not any(f in integrer for f in prepa)
    for f in (x for d in ('bin', 'construction', 'outils') for x in (ICI / d).iterdir() if x.is_file() and x.name not in prepa):
        assert not re.search(r'^\s*(import|from) PIL\b', f.read_text(encoding='utf-8'), re.M), f


def test_veille_debian_suit_le_paquet_refait():
    s = importlib.util.spec_from_file_location('veille_images', ICI / 'outils/veille-debian.py')
    v = importlib.util.module_from_spec(s)
    s.loader.exec_module(v)
    sbom = [{'nom': 'python3-qrcode', 'source': 'python-qrcode', 'version': '8.2-1+0socle1', 'version_source': '8.2-1'}]

    def depot(version):
        return {'python3-qrcode': [{'nom': 'python3-qrcode', 'version': version, 'depot': 'trixie-security', 'source': 'python-qrcode',
                                    'version_source': version, 'construit_avec': [], 'explicite': False}]}
    assert v.comparer_depots(sbom, depot('8.2-1')) == ([], [])
    r, absents = v.comparer_depots(sbom, depot('8.2-1+deb13u1'))
    assert absents == [] and (r[0]['source_installee'], r[0]['disponible']) == ('8.2-1', '8.2-1+deb13u1')
    c = {'CVE-2026-0001': {'statut': 'resolved', 'corrigee': '8.2-1+deb13u1', 'urgence': 'high', 'titre': 'x'}}
    assert v.analyser(r, {'python-qrcode': c}, [], 'trixie')[0]['cves'][0]['id'] == 'CVE-2026-0001'
