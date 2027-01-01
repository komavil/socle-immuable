# SPDX-License-Identifier: AGPL-3.0-or-later
"""Code Python de l'image d'une appli compilé à la construction (construction/compiler_python.sh) : tout le code de l'appli,
rien du socle, .pyc validés par empreinte, mêmes octets d'une construction à l'autre. Le chroot est simulé."""
import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ICI = Path(__file__).resolve().parent.parent
SCRIPT = ICI / 'construction' / 'compiler_python.sh'
CODE = "PORTS = frozenset({'https', 'ssh', 'syslog', 'iscsi', 'nfs', 'smb'})\n\n\ndef servir(port='https'):\n    return port in PORTS\n"


def image(base: Path, date: int) -> dict:
    """Une appli installée dans l'overlay : paquet dans /opt, module Debian déjà compilé par date, script sans extension."""
    d = {n: base / n for n in ('haut', 'bas', 'racine')}
    (d['bas'] / 'usr/lib/socle-immuable').mkdir(parents=True)
    (d['bas'] / 'usr/lib/socle-immuable/socle.py').write_text('X = 1\n')
    for r in ('haut', 'racine'):
        for f in ('opt/appli/appli/__init__.py', 'opt/appli/appli/moteur.v2.py', 'usr/lib/python3/dist-packages/module.py',
                  'usr/lib/socle-immuable/socle.py'):
            p = d[r] / f
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(CODE)
            os.utime(p, (date, date))
        (d[r] / 'opt/appli/modele.py').write_text('def {{ nom }}():\n')
        (d[r] / 'opt/appli/lancer').write_text('#!/usr/bin/python3\n')
    subprocess.run([sys.executable, '-m', 'compileall', '-q', str(d['racine'] / 'usr/lib/python3')], check=True)
    faux = base / 'outils'
    faux.mkdir()
    (faux / 'chroot').write_text('#!/bin/bash\nR="$1"; shift\ncase "$*" in *compileall*) (cd "$R" && sed "s|^/||" | "$@") ;; *) "$@" ;; esac\n')
    (faux / 'chroot').chmod(0o755)
    return d


def compiler(base: Path, d: dict):
    return subprocess.run([str(SCRIPT), *(x for n, p in d.items() for x in (f'--{n}', str(p)))], capture_output=True, text=True,
                          env={**os.environ, 'PATH': f'{base}/outils:{os.environ["PATH"]}'})


def pyc(d: dict) -> dict:
    return {str(p.relative_to(d['racine'])): p.read_bytes() for p in sorted(d['racine'].rglob('*.pyc'))}


@pytest.fixture
def construite(tmp_path):
    d = image(tmp_path, 1_700_000_000)
    r = compiler(tmp_path, d)
    assert r.returncode == 0, r.stderr
    return d, r


def test_tout_le_code_de_l_appli_valide_par_empreinte(construite):
    d, r = construite
    tag = sys.implementation.cache_tag
    c = pyc(d)
    assert set(c) == {f'opt/appli/appli/__pycache__/__init__.{tag}.pyc', f'opt/appli/appli/__pycache__/moteur.v2.{tag}.pyc',
                      f'usr/lib/python3/dist-packages/__pycache__/module.{tag}.pyc'}            # rien du socle, ni du script
    empreinte = importlib.util.source_hash(CODE.encode())
    for b in c.values():
        assert int.from_bytes(b[4:8], 'little') == 0b11 and b[8:16] == empreinte                # PEP 552 : checked-hash
    assert '3 fichier(s), 1 laissé' in r.stdout and 'modele.py' in r.stderr                     # modèle nommé, pas fatal


def test_memes_octets_d_une_construction_a_l_autre(construite, tmp_path):
    autre = tmp_path / 'autre'
    d = image(autre, 1_800_000_000)                     # autres dates de fichiers
    assert compiler(autre, d).returncode == 0
    assert pyc(d) == pyc(construite[0])


def test_source_changee_jamais_servie_depuis_l_ancien_pyc(construite):
    d, _ = construite
    p = d['racine'] / 'opt/appli/appli/__init__.py'
    t = p.stat().st_mtime
    lire = lambda: subprocess.run([sys.executable, '-c', 'import appli; print(appli.servir("nfs"))'], cwd=p.parents[1], check=True,  # noqa: E731
                                  capture_output=True, text=True, env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'}).stdout.strip()
    assert lire() == 'True'
    p.write_text(CODE.replace("'nfs', ", "'nfz', "))     # même taille, même date
    os.utime(p, (t, t))
    assert lire() == 'False'


def test_sans_python_ou_rien_de_compile(tmp_path):
    d = image(tmp_path, 1)
    for r in ('haut', 'racine'):
        shutil.rmtree(d[r] / 'opt/appli/appli')
        shutil.rmtree(d[r] / 'usr/lib/python3')
    r = compiler(tmp_path, d)
    assert r.returncode == 1 and 'aucun fichier Python compilé' in r.stderr
    for r in ('haut', 'racine'):
        (d[r] / 'opt/appli/modele.py').unlink()
    assert compiler(tmp_path, d).returncode == 0


def test_compilation_tuee_en_route_dite(tmp_path):
    """Mémoire épuisée : les .pyc laissés par les paquets Debian ne passent pas pour le résultat."""
    d = image(tmp_path, 1)
    f = tmp_path / 'outils' / 'chroot'
    f.write_text(f.read_text().replace('*compileall*) ', '*compileall*) exit 137; '))
    r = compiler(tmp_path, d)
    assert r.returncode == 1 and 'interrompue (code 137)' in r.stderr


def test_appele_par_la_chaine_commune_avant_l_image():
    s = (ICI / 'construction/construire-couche.sh').read_text()
    f = s[s.index('if [ "$ETAPE" = finir ]'):]
    assert f.index('compiler_python.sh') < f.index('\n  demonter\n') < f.index('mksquashfs')
    assert os.access(SCRIPT, os.X_OK)


# ------------------------------------------------------------------------------------------- code du socle lui-même (--socle)
def socle(base: Path, date: int) -> Path:
    """Image du socle simulée : son code réel, et un module de Debian déjà compilé qui ne doit pas être touché."""
    r = image(base, date)['racine']
    d = r / 'usr/lib/socle-immuable'
    for f in (ICI / 'bin').glob('*.py'):
        shutil.copy(f, d / f.name)
        os.utime(d / f.name, (date, date))
    return r


def compiler_socle(base: Path, *a):
    return subprocess.run([str(SCRIPT), *map(str, a)], capture_output=True, text=True,
                          env={**os.environ, 'PATH': f'{base}/outils:{os.environ["PATH"]}'})


def test_code_du_socle_compile_en_entier_et_lui_seul(tmp_path):
    r = socle(tmp_path, 1_700_000_000)
    debian = {k: v for k, v in pyc({'racine': r}).items()}
    p = compiler_socle(tmp_path, '--socle', r)
    assert p.returncode == 0, p.stderr
    d, tag, c = r / 'usr/lib/socle-immuable', sys.implementation.cache_tag, pyc({'racine': r})
    assert debian and {k: c.pop(k) for k in debian} == debian                                    # paquets Debian : intacts
    assert set(c) == {f'usr/lib/socle-immuable/__pycache__/{f.stem}.{tag}.pyc' for f in d.glob('*.py')} and len(c) >= 5
    for k, b in c.items():
        source = (d / (Path(k).name.split('.')[0] + '.py')).read_bytes()
        assert int.from_bytes(b[4:8], 'little') == 0b11 and b[8:16] == importlib.util.source_hash(source)


def test_socle_compile_reproductible_et_utilise_en_lecture_seule(tmp_path):
    lus = []
    for n, date in (('un', 1_700_000_000), ('deux', 1_800_000_000)):
        (tmp_path / n).mkdir()
        r = socle(tmp_path / n, date)
        assert compiler_socle(tmp_path / n, '--socle', r).returncode == 0
        lus.append(pyc({'racine': r}))
    un, deux = ({k: v for k, v in x.items() if 'socle-immuable' in k} for x in lus)
    assert un and un == deux
    v = subprocess.run([sys.executable, '-B', '-v', '-c', 'import socle_voies'], cwd=tmp_path / 'deux/racine/usr/lib/socle-immuable',
                       capture_output=True, text=True, env={**os.environ, 'PYTHONPATH': '.'})
    assert v.returncode == 0 and 'matches' in v.stderr and "code object from '" in v.stderr


def test_socle_incomplet_ou_mal_appele_arrete_la_construction(tmp_path):
    r = socle(tmp_path, 1)
    (r / 'usr/lib/socle-immuable/casse.py').write_text('def (:\n')
    p = compiler_socle(tmp_path, '--socle', r)
    assert p.returncode == 1 and 'casse.py' in p.stderr and 'non compilé' in p.stderr
    (tmp_path / 'vide').mkdir()
    assert compiler_socle(tmp_path, '--socle', tmp_path / 'vide').returncode == 1
    for a in (('--socle',), ('--socle', ''), ('--socle', r, '--bas', r), ('--socle', tmp_path / 'rien')):
        assert compiler_socle(tmp_path, *a).returncode == 2, a


def test_build_socle_compile_apres_tout_changement_et_avant_la_signature():
    b = (ICI / 'construction/build-socle.sh').read_text()
    i = b.index('"$ICI/compiler_python.sh" --socle "$R"')
    assert b.index('"$ICI/integrer.sh" --socle') < b.rindex("<<'CHROOT'", 0, i) < i < b.index('artefacts-socle --racine')


# --------------------------------------------------------------------------- .pyc figés juste avant mksquashfs (figer_pyc.py)
def figer(racine: Path):
    return subprocess.run([sys.executable, '-I', str(ICI / 'construction' / 'figer_pyc.py'), str(racine)], capture_output=True, text=True)


def test_pyc_figes_source_plus_relue(construite):
    d, _ = construite
    avant = pyc(d)
    r = figer(d['racine'])
    assert r.returncode == 0 and f'{len(avant)} fichier(s)' in r.stdout, r.stderr
    for n, b in pyc(d).items():
        assert b[4:8] == b'\x01\0\0\0' and b[8:] == avant[n][8:]                                # PEP 552 : unchecked-hash, code inchangé
    assert f'0 fichier(s), {len(avant)} laissé' in figer(d['racine']).stdout                     # rejouable


def test_pyc_sans_rapport_avec_sa_source_refuse(construite):
    d, _ = construite
    (d['racine'] / 'usr/lib/python3/dist-packages/module.py').write_text('x = 666\n')
    r = figer(d['racine'])
    assert r.returncode != 0 and 'ne correspond pas à sa source' in r.stderr


def test_toutes_les_images_figees_et_en_blocs_de_128_ko():
    for f, n in (('construire.sh', 2), ('construire-couche.sh', 1)):
        t = (ICI / 'construction' / f).read_text()
        assert t.count('figer_pyc.py" ') == n == t.count('  mksquashfs "') == t.count(' -b 128K ') and '-b 1M' not in t
