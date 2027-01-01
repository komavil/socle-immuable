# SPDX-License-Identifier: AGPL-3.0-or-later
"""bin/socle_effacer.py : vrais montages imbriqués, dans un espace de noms (unshare), sans droits."""
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'bin'))
import socle_effacer as effacer  # noqa: E402

ESPACE = ['unshare', '--map-root-user', '--mount', '--propagation', 'private']
DEBUT = '''
import os, subprocess, sys
from pathlib import Path
import socle_effacer as effacer
d, v = Path(sys.argv[1]) / "app", Path(sys.argv[1]) / "volume"
def monter(*a): subprocess.run(["mount", *map(str, a)], check=True)
(d / "a/b/c").mkdir(parents=True); (d / "a/reglage").write_text("x"); (d / "a/b/reglage").write_text("x"); (d / "vide/plus/bas").mkdir(parents=True)
v.mkdir(); (v / "donnee").write_text("précieux")
def reste(): return sorted(str(p.relative_to(d)) for p in d.rglob("*"))
'''


def jouer(tmp_path, code):
    try:
        if subprocess.run([*ESPACE, 'true'], capture_output=True, timeout=20).returncode:
            pytest.skip('espace de noms refusé ici')
    except OSError:
        pytest.skip('unshare absent')
    p = subprocess.run([*ESPACE, sys.executable, '-c', DEBUT + textwrap.dedent(code), str(tmp_path)], capture_output=True, text=True, timeout=60,
                       env={**os.environ, 'PYTHONPATH': str(Path(effacer.__file__).parent)})
    assert p.returncode == 0, p.stderr


def test_montage_ordinaire(tmp_path):
    jouer(tmp_path, '''
        monter("-t", "tmpfs", "t", d / "a/b/c"); (d / "a/b/c/donnee").write_text("précieux"); (d / "a/b/c/sous").mkdir()
        effacer.vider(str(d))
        assert reste() == ["a", "a/b", "a/b/c", "a/b/c/donnee", "a/b/c/sous"], reste()
    ''')


def test_montage_lie_du_meme_systeme_de_fichiers(tmp_path):
    """Ni st_dev ni os.path.ismount ne le voient."""
    jouer(tmp_path, '''
        monter("--bind", v, d / "a/b/c")
        assert os.lstat(d / "a/b/c").st_dev == os.lstat(d).st_dev and not os.path.ismount(d / "a/b/c")
        effacer.vider(str(d))
        assert reste() == ["a", "a/b", "a/b/c", "a/b/c/donnee"] and (v / "donnee").read_text() == "précieux", reste()
    ''')


def test_fichier_monte_garde_sans_echec(tmp_path):
    jouer(tmp_path, '''
        monter("--bind", v / "donnee", d / "a/b/reglage")
        effacer.vider(str(d))
        assert reste() == ["a", "a/b", "a/b/reglage"] and (v / "donnee").read_text() == "précieux", reste()
    ''')


def test_montage_par_un_lien_symbolique(tmp_path):
    """Le lien part, pas ce qu'il montre ; le volume monté à travers lui reste, où qu'il soit."""
    jouer(tmp_path, '''
        (d / "lien").symlink_to(d / "a/b/c"); (d / "dehors").symlink_to(v)
        monter("-t", "tmpfs", "t", d / "lien"); (d / "a/b/c/donnee").write_text("précieux")
        effacer.vider(str(d))
        assert reste() == ["a", "a/b", "a/b/c", "a/b/c/donnee"] and (v / "donnee").exists(), reste()
    ''')


def test_dossier_de_depart_lui_meme_monte(tmp_path):
    """Cas de l'appliance : chaque dossier gardé est un montage du disque de données. Il est vidé ; un montage dessous, non."""
    jouer(tmp_path, '''
        monter("-t", "tmpfs", "t", d); (d / "x/y").mkdir(parents=True); (d / "x/f").write_text("x")
        monter("--bind", v, d / "x/y")
        effacer.vider(str(d))
        assert reste() == ["x", "x/y", "x/y/donnee"] and os.path.ismount(d), reste()
    ''')


@pytest.mark.parametrize('cible, apres', [('a/b/c', 'sur un dossier pas encore visité'), ('a', 'sur le dossier en cours')])
def test_montage_apparu_pendant_l_effacement(tmp_path, cible, apres):
    """Monté une fois la liste du dossier lue, puis une fois le dossier ouvert."""
    jouer(tmp_path, f'''
        vrai, fait = effacer._contenu, []
        def contenu(ici, chemin, *a):
            if chemin == str(d / "a") and not fait:
                fait.append(1); monter("--bind", v, d / "{cible}")
            return vrai(ici, chemin, *a)
        effacer._contenu = contenu
        effacer.vider(str(d))
        assert fait and (d / "{cible}/donnee").read_text() == "précieux" and (v / "donnee").exists(), reste()
        subprocess.run(["umount", str(d / "{cible}")], check=True)
        assert not [x for x in reste() if x.endswith("reglage")], reste()
    ''')


def test_gardes_liens_et_dossier_absent(tmp_path):
    d, ailleurs = tmp_path / 'd', tmp_path / 'ailleurs'
    (d / 'sous/garde').mkdir(parents=True)
    (d / 'sous/garde/f').write_text('x')
    (d / 'sous/efface').write_text('x')
    ailleurs.mkdir()
    (ailleurs / 'f').write_text('x')
    (d / 'lien').symlink_to(ailleurs)
    effacer.vider(str(d), [str(d / 'sous/garde')])
    assert sorted(str(p.relative_to(d)) for p in d.rglob('*')) == ['sous', 'sous/garde', 'sous/garde/f'] and (ailleurs / 'f').exists()
    (tmp_path / 'l').symlink_to(ailleurs)
    effacer.vider(str(tmp_path / 'l'))
    effacer.vider(str(tmp_path / 'absent'))
    assert (ailleurs / 'f').exists()


@pytest.mark.skipif(os.geteuid() == 0, reason='root passe outre les droits')
def test_erreur_remontee(tmp_path):
    (tmp_path / 'd/ferme').mkdir(parents=True)
    (tmp_path / 'd/ferme/f').write_text('x')
    os.chmod(tmp_path / 'd/ferme', 0o500)
    try:
        with pytest.raises(PermissionError):
            effacer.vider(str(tmp_path / 'd'))
    finally:
        os.chmod(tmp_path / 'd/ferme', 0o700)


def test_retirer_garde_un_montage_et_le_dossier_qui_le_porte(tmp_path):
    jouer(tmp_path, '''
        monter("--bind", v, d / "a/b/c")
        effacer.retirer(str(d))
        assert reste() == ["a", "a/b", "a/b/c", "a/b/c/donnee"] and (v / "donnee").read_text() == "précieux", reste()
        subprocess.run(["umount", str(d / "a/b/c")], check=True)
        effacer.retirer(str(d))
        assert not d.exists() and (v / "donnee").exists()
    ''')


def test_retirer_lien_fichier_absent(tmp_path):
    d = tmp_path / 'd'
    d.mkdir()
    (d / 'f').write_text('x')
    (tmp_path / 'lien').symlink_to(d)
    effacer.retirer(str(tmp_path / 'lien'))
    assert (d / 'f').exists() and not (tmp_path / 'lien').is_symlink()
    for p in (d / 'f', d, d):
        effacer.retirer(str(p))
        assert not p.exists()


def test_aucun_autre_effacement_recursif_dans_le_socle():
    bin_ = Path(effacer.__file__).parent
    fautes = [f'{f.name}:{i}' for f in bin_.iterdir() if f.is_file() for i, l in enumerate(f.read_text().splitlines(), 1)
              if 'rmtree(' in l or 'rm -r' in l]
    assert not fautes, f'passer par socle_effacer : {fautes}'
