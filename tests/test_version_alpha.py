# SPDX-License-Identifier: AGPL-3.0-or-later
"""Version d'appli à suffixe (0.0.1-alpha) : même texte partout, de l'étiquette Git au nom de partition, et un ordre SemVer
(0.0.1-alpha < 0.0.1 < 0.0.2-alpha). Le socle, dont les noms de fichiers sont comparés par systemd, garde un numéro x.y.z."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import test_couches as tc
from test_couches import cles, machine  # noqa: F401  (fixtures)

ICI = Path(__file__).resolve().parent.parent
A1, A2 = '0.0.1-alpha', '0.0.2-alpha'
PRODUIT_LONG = 'kstore-vcenter'


@pytest.fixture
def alpha(machine):  # noqa: F811
    m = machine
    m.poser('kyslog', A1, tc.RH_A1)
    (m.d / 'actif').write_text(A1 + '\n')
    m.etat.update(appli_version=A1)
    return m


def test_ordre(machine):  # noqa: F811
    ordre = ['0.0.0', '0.0.1-alpha', '0.0.1-beta', '0.0.1-rc', '0.0.1', '0.0.2-alpha', '0.0.2', '0.0.10-alpha', '1.9.14']
    for a, b in zip(ordre, ordre[1:]):
        assert machine.C.num(a) < machine.C.num(b), (a, b)
        assert machine.S._cmp(a, b) == -1 and machine.S._cmp(b, a) == 1
    assert machine.S._cmp(A1, A1) == 0


@pytest.mark.parametrize('v, ok', [(A1, True), ('1.2.3-rc', True), ('0.0.1', True), ('0.0.1-', False), ('0.0.1-ALPHA', False), ('0.0.1~alpha', False),
                                   ('0.0.1-alpha.1', False), ('0.0.1-alpha-x', False), ('0.0.1-gamma', False), ('01.0.1-alpha', False),
                                   ('0.0.1-alpha\n', False), ('../0.0.1-alpha', False)])
def test_forme_identique_au_demarrage_et_en_service(machine, v, ok):  # noqa: F811
    assert bool(machine.C.VER_APPLI_RE.fullmatch(v)) is ok
    p = subprocess.run(['sh', '-c', f'. "{ICI}/initramfs/socle-couches"; couche_version_appli_ok "$1"', 'sh', v], capture_output=True)
    if '\n' not in v:                               # une valeur lue par l'initramfs n'a jamais de saut de ligne
        assert (p.returncode == 0) is ok, p.stderr


def test_socle_sans_suffixe(machine):  # noqa: F811
    """systemd-sysupdate et systemd-boot classent « 0.0.1-alpha » APRÈS « 0.0.1 » : jamais de suffixe pour le socle."""
    if shutil.which('systemd-analyze'):
        r = subprocess.run(['systemd-analyze', 'compare-versions', A1, 'lt', '0.0.1'])
        assert r.returncode != 0
    with pytest.raises(machine.S.SocleErreur):
        machine.C.paires_analyser(f'PAIRES=1\nAPP=kyslog\nSERIE=1\nCOURANTE=0.0.3-alpha:{A1}\nSOCLE=0.0.3-alpha:x:1\nPAIRE=0.0.3-alpha:{A1}\n', 'kyslog')
    k = tc.manifeste('kyslog', A1, tc.RH_A1, smin='0.0.1-alpha')
    r = machine.C.compatible_versions(machine.C.manifeste_analyser(k), {'version': '0.0.1', 'niveau': '1', 'noyau': tc.N1})
    assert 'SOCLE_MIN' in r


def test_mise_a_jour_alpha_suivante(alpha):
    src = tc.source(alpha, [f'0.0.1:{A1}', f'0.0.1:{A2}'], serie=2)
    alpha.poser('kyslog', A2, tc.RH_A2, dossier=src)
    r = alpha.C.maj_verifier(str(src))
    assert r['erreur'] is None and r['cible'] == f'0.0.1:{A2}' and [e['vers'] for e in r['etapes']] == [A2]


def test_alpha_vers_version_finale(alpha):
    src = tc.source(alpha, [f'0.0.1:{A1}', '0.0.1:0.0.1'], serie=2)
    alpha.poser('kyslog', '0.0.1', tc.RH_A2, dossier=src)
    assert alpha.C.maj_verifier(str(src))['cible'] == '0.0.1:0.0.1'


@pytest.mark.parametrize('serie_installee', [None, 2])
def test_machine_en_version_plus_haute_ne_prend_jamais_lalpha(machine, serie_installee):  # noqa: F811
    """Une appliance déjà en 1.7.0, même pointée sur la nouvelle adresse, ne voit ni n'accepte 0.0.1-alpha."""
    if serie_installee:
        machine.paires(machine.d, ['0.0.1:1.6.9', '0.0.1:1.7.0'], serie=serie_installee)
    src = tc.source(machine, [f'0.0.1:{A1}'], serie=1)
    machine.poser('kyslog', A1, tc.RH_A2, dossier=src)
    r = machine.C.maj_verifier(str(src))
    assert r['code'] == 1 and r['nouvelle'] is None and r['etapes'] == []
    assert ('plus ancienne (série 1)' if serie_installee else 'plus récent que la paire validée') in r['erreur']
    with pytest.raises(machine.S.SocleErreur):
        machine.C.maj_appliquer(str(src))
    assert not (machine.d / 'essai').exists()


def test_etat_essai_actif_et_versions(alpha):
    C = alpha.C
    assert C.actif_lire() == A1
    C.essai_ecrire(A2)
    assert C.essai_lire() == {'version': A2, 'restants': 2}


def test_initramfs_demarre_et_essaie_une_alpha(alpha):
    assert f'APPLI {A1} (actif)' in tc.initramfs(alpha, tc.CHARGER).stdout
    alpha.poser('kyslog', A2, tc.RH_A2)
    tc.essai(alpha, A2)
    assert f'APPLI {A2} (essai)' in tc.initramfs(alpha, tc.CHARGER).stdout


def test_noms_de_partition_gpt_dans_36_caracteres():
    for v in (A1, '99.99.99-alpha'):
        assert len(f'{PRODUIT_LONG}_{v}_verity') <= 36


def test_nom_de_volume_iso():
    """ECMA-119 : majuscules, chiffres et « _ », 32 caractères."""
    t = (ICI / 'construction/construire.sh').read_text()
    f = re.search(r'^volume_iso\(\) .*$', t, re.M)[0]
    for label, v in (('KSTOREVC', A1), ('KYSLOG', '0.0.10-alpha'), ('KSTORE', '1.9.14')):
        r = subprocess.run(['bash', '-c', f'{f}\nvolume_iso "$1" "$2"', 'x', label, v], capture_output=True, text=True, check=True).stdout.strip()
        assert re.fullmatch(r'[A-Z0-9_]{1,32}', r), r
    assert t.count('$(volume_iso "$') == 2


@pytest.mark.parametrize('script', ['bin/socle-disque', 'construction/construire-couche.sh'])
def test_scripts_acceptent_le_suffixe_pour_lappli_seulement(script):
    t = (ICI / script).read_text()
    motifs = re.findall(r'\^\[0-9\]\+\\\.\[0-9\]\+\\\.\[0-9\]\+(\S*?)\$', t)
    assert '(-(alpha|beta|rc))?' in motifs and '' in motifs


def test_jeu_dessai_incremente_un_numero_a_suffixe():
    f = re.search(r'^plus\(\) .*$', (ICI / 'outils/jeu-essai.sh').read_text(), re.M)[0]
    for v, n, attendu in ((A1, 1, A2), ('1.7.1', 2, '1.7.3')):
        assert subprocess.run(['bash', '-c', f'set -eu\n{f}\nplus {v} {n}'], capture_output=True, text=True).stdout.strip() == attendu


def test_message_traduit(machine):  # noqa: F811
    M = tc.charger('socle_messages_alpha', ICI / 'bin/socle_messages.py')
    fr = 'manifeste ou signature absents'
    assert M.en(f'kyslog {A1} : {fr}') == f'kyslog {A1}: {M.en(fr)}' != f'kyslog {A1} : {fr}'


def test_liste_de_paires_neuve(tmp_path):
    """Première version publiée : série 1, sans liste précédente ; la suivante la continue."""
    import test_paires as tp
    l, s = tmp_path / 'kyslog.paires', tp.socle(tmp_path, '0.0.3')
    assert tp.lancer('ajouter', '--liste', l, '--socle', s, '--appli', tp.appli(tmp_path, A1, '0.0.3', '0.0.3')) == 0
    assert tp.P.lire(l)[1]['serie'] == 1
    assert tp.lancer('ajouter', '--liste', l, '--socle', s, '--appli', tp.appli(tmp_path, A2, '0.0.3', '0.0.3')) == 0
    assert tp.P.lire(l)[1]['courante'] == ('0.0.3', A2)
    assert tp.lancer('ajouter', '--liste', l, '--socle', s, '--appli', tp.appli(tmp_path, '0.0.1', '0.0.3', '0.0.3')) == 1
