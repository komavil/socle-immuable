# SPDX-License-Identifier: AGPL-3.0-or-later
"""Restes des revues de sécurité corrigés dans le socle (2026-12-28), sans root ni VM :
- S2-B1 : disque de données lié par un jeton aléatoire en plus de l'UUID (valeur affichée, recopiable) ;
- S2-B2 : copie de vérification d'une mise à jour envoyée hors de la RAM, dossiers temporaires supprimés ;
- S2-B3 : anciennes versions signées réécrites par le crochet SOCLE_CONFIG_EXPURGER de l'appli ;
- N3-8 : clé de signature jamais recréée par une lecture, « clé absente » distinguée de « signature fausse » ;
- N3-10 : enregistrement de la configuration en échec gardé et levé en alerte ;
- N1-6 : le mot de passe de maintenance n'est pas dit « à usage unique »."""
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ICI = Path(__file__).resolve().parent.parent


def charger():
    spec = importlib.util.spec_from_file_location('socle_restes', ICI / 'bin' / 'socle.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


@pytest.fixture
def socle(tmp_path, monkeypatch):
    s = charger()
    run, conf, donnees, lib = (tmp_path / n for n in ('run', 'run/conf', 'donnees', 'lib'))
    for d in (conf, donnees / 'socle', lib):
        d.mkdir(parents=True)
    (donnees / 'socle').chmod(0o755)                   # comme sur l'appliance ; avec un umask 002, le socle le refuserait à raison
    (lib / 'app.conf').write_text('SOCLE_APP=essai\nSOCLE_LABEL=ESSAI\n')
    e = f'{donnees}/socle'
    for k, v in {'LIB': str(lib), 'RUN': str(run), 'CONF': str(conf), 'DONNEES': str(donnees), 'ETAT_SOCLE': e,
                 'DONNEES_UUID': f'{conf}/donnees.uuid', 'REGLAGES': f'{e}/reglages.json',
                 'CLE_CONFIG': f'{e}/config.cle', 'CONFIG_DERNIERE': f'{e}/config.derniere'}.items():
        monkeypatch.setattr(s, k, v)
    s.montes = {str(conf), str(donnees)}
    vrai = os.path.ismount
    monkeypatch.setattr(s.os.path, 'ismount', lambda p: p in s.montes or (p not in (str(conf), str(donnees)) and vrai(p)))
    monkeypatch.setattr(s, '_remonter', lambda mode: None)
    monkeypatch.setattr(s, 'etat_initramfs', lambda: {'donnees': '/dev/essai'})
    monkeypatch.setattr(s, '_uuid_donnees', lambda: '11111111-2222-3333-4444-555555555555')
    s.journaux, s.alertes = [], []
    monkeypatch.setattr(s, 'journal', lambda msg, prio='info': s.journaux.append(msg))
    monkeypatch.setattr(s, 'alerte', lambda code, niveau, msg, delai=60: s.alertes.append((code, niveau, msg)))
    s.t, s.conf, s.donnees, s.runp = tmp_path, conf, donnees, run
    return s


def enregistrer(s, texte, auteur='admin', motif=''):
    f = s.t / 'config.yaml'
    f.write_text(texte)
    return s.config_enregistrer(str(f), auteur, motif)


# ------------------------------------------------------------------------------------------- S2-B1
def test_machine_neuve_recoit_ses_propres_identifiants(socle, monkeypatch):
    """Toutes les machines d'une même OVA portent les UUID ext4 de la construction : tirés de nouveau au premier démarrage,
    jamais ensuite, ni sur un disque qui a déjà servi."""
    uu = ['11111111-2222-3333-4444-555555555555']
    vus = []

    def run(cmd, **k):
        vus.append(cmd)
        if cmd[-1] == '/dev/essai':
            uu[0] = '99999999-2222-3333-4444-555555555555'
        return subprocess.CompletedProcess(cmd, 0, '', '')
    monkeypatch.setattr(socle, 'run', run)
    monkeypatch.setattr(socle, 'etat_initramfs', lambda: {'conf': '/dev/conf', 'donnees': '/dev/essai'})
    monkeypatch.setattr(socle, '_uuid_donnees', lambda: uu[0])
    assert socle.lier_donnees()['lie'] == uu[0] == '99999999-2222-3333-4444-555555555555'
    assert [c[-1] for c in vus] == ['/dev/conf', '/dev/essai'] and vus[0][:3] == ['tune2fs', '-U', 'random']
    socle.lier_donnees()
    socle.lier_donnees(forcer=True)
    for f in ('donnees.uuid', 'donnees.jeton'):
        (socle.conf / f).unlink()
    socle.lier_donnees()                                 # disque qui a déjà un jeton : adopté tel quel
    assert len(vus) == 2


def test_lier_ecrit_uuid_et_empreinte_du_jeton(socle):
    r = socle.lier_donnees()
    assert r['lie'] == '11111111-2222-3333-4444-555555555555' and r['jeton'] is True
    jeton = socle.donnees / 'socle' / 'liaison.jeton'
    assert jeton.stat().st_mode & 0o777 == 0o600
    assert len(jeton.read_text().strip()) == 64
    attendu = (socle.conf / 'donnees.jeton').read_text().strip()
    assert attendu == hashlib.sha256(jeton.read_bytes()).hexdigest()
    # le jeton lui-même n'est ni sur la partition de configuration, ni dans le journal, ni dans le résultat
    assert jeton.read_text().strip() not in (socle.conf / 'donnees.jeton').read_text()
    assert jeton.read_text().strip() not in json.dumps(r) + ' '.join(socle.journaux)


def test_deja_lie_rien_ne_change(socle):
    socle.lier_donnees()
    avant = ((socle.conf / 'donnees.jeton').read_text(), (socle.donnees / 'socle' / 'liaison.jeton').read_text())
    r = socle.lier_donnees()
    assert r['detail'] == 'déjà lié' and r['jeton'] is True
    assert avant == ((socle.conf / 'donnees.jeton').read_text(), (socle.donnees / 'socle' / 'liaison.jeton').read_text())


def test_machine_liee_par_l_uuid_seul_recoit_son_jeton(socle):
    (socle.conf / 'donnees.uuid').write_text('11111111-2222-3333-4444-555555555555\n')     # socle d'avant le jeton
    r = socle.lier_donnees()
    assert r['detail'] == 'jeton de liaison ajouté'
    assert (socle.conf / 'donnees.jeton').read_text().strip() == socle._jeton_empreinte()


def test_uuid_different_sans_forcer_rien_n_est_ecrit(socle):
    (socle.conf / 'donnees.uuid').write_text('99999999-2222-3333-4444-555555555555\n')
    r = socle.lier_donnees()
    assert r['lie'].startswith('99999999') and not (socle.conf / 'donnees.jeton').exists()


def test_forcer_garde_le_jeton_present_et_relie(socle):
    socle.lier_donnees()
    jeton = (socle.donnees / 'socle' / 'liaison.jeton').read_text()
    (socle.conf / 'donnees.uuid').write_text('99999999-2222-3333-4444-555555555555\n')
    r = socle.lier_donnees(forcer=True)
    assert r['detail'] == 'lié' and (socle.conf / 'donnees.uuid').read_text().startswith('11111111')
    assert (socle.donnees / 'socle' / 'liaison.jeton').read_text() == jeton


def test_forcer_sans_disque_monte_retire_la_liaison(socle):
    socle.lier_donnees()
    socle.montes.discard(str(socle.donnees))       # disque remplacé : refusé par l'initramfs, donc pas monté
    assert socle.lier_donnees()['lie'] is None and (socle.conf / 'donnees.uuid').exists()
    r = socle.lier_donnees(forcer=True)
    assert r.get('delie') is True
    assert not (socle.conf / 'donnees.uuid').exists() and not (socle.conf / 'donnees.jeton').exists()


def test_jeton_jamais_lu_au_travers_d_un_lien(socle):
    secret = socle.t / 'secret'
    secret.write_text('x' * 64)
    (socle.donnees / 'socle' / 'liaison.jeton').symlink_to(secret)
    assert socle._jeton_empreinte() == ''
    socle.lier_donnees()                            # le lien est retiré, un vrai jeton est écrit
    assert not (socle.donnees / 'socle' / 'liaison.jeton').is_symlink()
    assert secret.read_text() == 'x' * 64


def _fonction_shell(nom: str) -> str:
    t = (ICI / 'initramfs' / 'socle').read_text()
    d = t.index(f'{nom}()\n{{')
    return t[d:t.index('\n}\n', d) + 3]


@pytest.mark.parametrize('cas, attendu', [('bon', 0), ('autre', 1), ('absent', 1), ('lien', 1), ('court', 1)])
def test_initramfs_compare_le_jeton(tmp_path, cas, attendu):
    """socle_jeton_ok du script d'initramfs, mount / umount simulés par une copie de dossier."""
    disque = tmp_path / 'disque'
    (disque / 'socle').mkdir(parents=True)
    bon = 'a' * 64 + '\n'
    if cas in ('bon', 'court'):
        (disque / 'socle' / 'liaison.jeton').write_text(bon)
    elif cas == 'autre':
        (disque / 'socle' / 'liaison.jeton').write_text('b' * 64 + '\n')
    elif cas == 'lien':
        (tmp_path / 'ailleurs').write_text(bon)
        (disque / 'socle' / 'liaison.jeton').symlink_to(tmp_path / 'ailleurs')
    h = hashlib.sha256(bon.encode()).hexdigest()
    if cas == 'court':
        h = h[:40]
    script = (f'SOCLE="{tmp_path}/run"\nmkdir -p "$SOCLE"\n'
              f'mount() {{ cp -a "{disque}/." "$6/"; }}\numount() {{ rm -rf "$1"; }}\n'
              + _fonction_shell('socle_jeton_ok') + f'socle_jeton_ok /dev/essai "{h}"\n')
    assert subprocess.run(['sh', '-c', script]).returncode == attendu


def test_initramfs_un_disque_sans_le_jeton_est_ignore():
    t = (ICI / 'initramfs' / 'socle').read_text()
    assert 'ro,noload,noexec,nosuid,nodev' in t                     # rien n'est écrit sur un disque étranger
    assert 'socle_jeton_ok "$_dev" "$jeton"' in t and 'jeton=invalide' in t
    assert 'sha256sum' in (ICI / 'initramfs' / 'hook').read_text()
    assert subprocess.run(['sh', '-n', str(ICI / 'initramfs' / 'socle')]).returncode == 0


# ------------------------------------------------------------------------------------------- S2-B2
def _source(s, taille=3000):
    src = s.t / 'envoi'
    src.mkdir()
    noms = {}
    for n in ('essai_1.2.0_' + '0' * 8 + '-0000-0000-0000-' + '0' * 12 + '.root.raw',
              'essai_1.2.0_' + '1' * 8 + '-1111-1111-1111-' + '1' * 12 + '.verity.raw', 'essai_1.2.0.efi'):
        (src / n).write_bytes(os.urandom(taille))
        noms[n] = hashlib.sha256((src / n).read_bytes()).hexdigest()
    sums, sig = s.t / 'SHA256SUMS', s.t / 'SHA256SUMS.gpg'
    sums.write_text(''.join(f'{h}  {n}\n' for n, h in noms.items()))
    sig.write_bytes(b'sig')
    return src, noms, str(sums), str(sig)


def test_copie_de_verification_sur_le_disque_de_donnees(socle):
    src, noms, sums, sig = _source(socle)
    t = socle._copie_verifiee(str(src), 'essai', '1.2.0', noms, sums, sig)
    assert t.startswith(f'{socle.donnees}/socle/maj/maj-')         # plus dans /run (RAM)
    assert os.stat(t).st_mode & 0o777 == 0o700 and os.stat(os.path.dirname(t)).st_mode & 0o777 == 0o700
    assert sorted(os.listdir(t)) == sorted(list(noms) + ['SHA256SUMS', 'SHA256SUMS.gpg'])
    assert not socle.runp.joinpath('maj').exists() and not [n for n in os.listdir(socle.runp) if n.startswith('maj-')]


def test_copie_en_ram_seulement_si_elle_y_tient(socle, monkeypatch):
    src, noms, sums, sig = _source(socle)
    socle.montes.discard(str(socle.donnees))                        # pas de disque de données
    t = socle._copie_verifiee(str(src), 'essai', '1.2.0', noms, sums, sig)
    assert t.startswith(f'{socle.runp}/maj-')
    monkeypatch.setattr(socle, 'MAJ_MARGE', 1 << 60)
    with pytest.raises(socle.SocleErreur, match='mémoire insuffisante'):
        socle._copie_verifiee(str(src), 'essai', '1.2.0', noms, sums, sig)
    assert len([n for n in os.listdir(socle.runp) if n.startswith('maj-')]) == 1     # rien de plus n'est créé


def test_place_insuffisante_refus_avant_toute_copie(socle, monkeypatch):
    src, noms, sums, sig = _source(socle)
    monkeypatch.setattr(socle, 'MAJ_MARGE', 1 << 60)
    with pytest.raises(socle.SocleErreur, match='place insuffisante'):
        socle._copie_verifiee(str(src), 'essai', '1.2.0', noms, sums, sig)
    assert os.listdir(f'{socle.donnees}/socle/maj') == []


def test_dossier_de_copie_ecrivable_par_d_autres_refuse(socle):
    src, noms, sums, sig = _source(socle)
    maj = socle.donnees / 'socle' / 'maj'
    maj.mkdir()
    maj.chmod(0o777)
    t = socle._copie_verifiee(str(src), 'essai', '1.2.0', noms, sums, sig)
    assert t.startswith(f'{socle.runp}/maj-') and any('pas un dossier de root seul' in j for j in socle.journaux)


def test_fichier_forge_ou_qui_grossit_refuse_et_rien_ne_reste(socle, monkeypatch):
    src, noms, sums, sig = _source(socle)
    efi = src / 'essai_1.2.0.efi'
    bon = efi.read_bytes()
    efi.write_bytes(bon[:-1] + bytes([bon[-1] ^ 1]))
    with pytest.raises(socle.SocleErreur, match='empreinte différente'):
        socle._copie_verifiee(str(src), 'essai', '1.2.0', noms, sums, sig)
    assert os.listdir(f'{socle.donnees}/socle/maj') == []
    efi.write_bytes(bon)
    vrai = os.lstat

    def lstat(p, *a, **k):                          # taille relevée avant que le fichier grossisse
        st = vrai(p, *a, **k)
        return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, st.st_uid, st.st_gid, 10, 0, 0, 0)) \
            if str(p).endswith('.efi') else st
    monkeypatch.setattr(socle.os, 'lstat', lstat)
    with pytest.raises(socle.SocleErreur, match='taille changée'):
        socle._copie_verifiee(str(src), 'essai', '1.2.0', noms, sums, sig)
    monkeypatch.setattr(socle.os, 'lstat', vrai)
    assert os.listdir(f'{socle.donnees}/socle/maj') == []


def test_restes_d_une_mise_a_jour_interrompue_purges(socle):
    for d in (socle.donnees / 'socle' / 'maj' / 'maj-vieux', socle.runp / 'maj-vieux', socle.runp / 'sums-vieux'):
        d.mkdir(parents=True)
        (d / 'f').write_bytes(b'x')
    (socle.runp / 'conf' / 'garde').write_text('x')
    socle._purger_copies()
    assert os.listdir(socle.donnees / 'socle' / 'maj') == []
    assert sorted(x for x in os.listdir(socle.runp) if not x.endswith('.verrou')) == ['conf']


def test_dossier_des_empreintes_supprime_apres_la_mise_a_jour(socle, monkeypatch):
    src, noms, sums, sig = _source(socle)
    for n in ('SHA256SUMS', 'SHA256SUMS.gpg'):
        (src / n).write_bytes((socle.t / n).read_bytes())
    monkeypatch.setattr(socle, 'verifier_signature', lambda f, g: (True, 'ok'))
    monkeypatch.setattr(socle, 'maj_verifier', lambda source: {'nouvelle': '1.2.0', 'courante': '1.1.0'})
    monkeypatch.setattr(socle, '_definitions', lambda source: str(socle.t))
    vus = []

    def sysupdate(defs, *a, timeout=7200):
        vus.append(sorted(os.listdir(f'{socle.donnees}/socle/maj')))
        return subprocess.CompletedProcess([], 1, '', 'écriture refusée')
    monkeypatch.setattr(socle, '_sysupdate', sysupdate)
    with pytest.raises(socle.SocleErreur, match='systemd-sysupdate'):
        socle.maj_appliquer(str(src))
    assert len(vus) == 1 and len(vus[0]) == 1                       # la copie existait pendant l'écriture
    assert os.listdir(f'{socle.donnees}/socle/maj') == []
    assert sorted(x for x in os.listdir(socle.runp) if not x.endswith('.verrou')) == ['conf']               # ni maj-*, ni sums-* dans /run
    # signature refusée : le dossier des empreintes ne reste pas non plus
    monkeypatch.setattr(socle, 'verifier_signature', lambda f, g: (False, 'signature fausse'))
    with pytest.raises(socle.SocleErreur, match='refusées'):
        socle.maj_appliquer(str(src))
    assert sorted(x for x in os.listdir(socle.runp) if not x.endswith('.verrou')) == ['conf']


# ------------------------------------------------------------------------------------------- N3-8
def test_lecture_ne_cree_jamais_la_cle(socle):
    enregistrer(socle, 'a: 1\n')
    os.unlink(socle.CLE_CONFIG)                     # disque de données remplacé
    liste = socle.config_liste()
    c = socle.config_courante()
    assert not os.path.exists(socle.CLE_CONFIG)
    assert liste[0]['valide'] is False and liste[0]['raison'] == 'cle_absente'
    assert c['n'] is None and c['cle_absente'] is True and c['retour_arriere'] is False
    with pytest.raises(socle.SocleErreur, match='clé de signature absente'):
        socle.config_lire(1)
    assert not os.path.exists(socle.CLE_CONFIG)


def test_signature_fausse_distinguee_de_cle_absente(socle):
    enregistrer(socle, 'a: 1\n')
    (socle.conf / 'gen' / '1.yaml').write_text('a: 2\n')
    assert socle.config_liste()[0]['raison'] == 'signature'
    c = socle.config_courante()
    assert c['cle_absente'] is False and c['refusees'] == [1]
    with pytest.raises(socle.SocleErreur, match='signature invalide'):
        socle.config_lire(1)


def test_cle_recreee_seulement_par_un_enregistrement_et_signalee(socle):
    enregistrer(socle, 'a: 1\n')
    assert socle.alertes == []                      # premier enregistrement : clé créée, rien à signaler
    os.unlink(socle.CLE_CONFIG)
    r = enregistrer(socle, 'a: 2\n')
    assert r['n'] == 2 and os.path.getsize(socle.CLE_CONFIG) == 32
    assert [a[:2] for a in socle.alertes] == [('socle-config-cle', 'warning')]
    assert '1 versions' in socle.alertes[0][2]
    c = socle.config_courante()
    assert c['n'] == 2 and c['refusees'] == [] and c['cle_absente'] is False
    assert {x['n']: x['raison'] for x in socle.config_liste()} == {2: None, 1: 'signature'}


# ------------------------------------------------------------------------------------------- N3-10
def test_enregistrement_en_echec_garde_et_alerte_une_fois(socle):
    enregistrer(socle, 'a: 1\n')
    for _ in range(3):                              # « échoue en boucle »
        with pytest.raises(OSError):
            socle.config_enregistrer(str(socle.t / 'absent.yaml'), 'admin')
    e = json.loads((socle.donnees / 'socle' / 'config-echec.json').read_text())
    assert e['echecs'] == 3 and e['derniere_version'] == 1 and 'absent.yaml' in e['erreur']
    assert [a[:2] for a in socle.alertes] == [('socle-config-enregistrement', 'danger')]     # une alerte, pas trois
    c = socle.config_courante()
    assert c['n'] == 1 and c['echec_enregistrement']['echecs'] == 3
    r = enregistrer(socle, 'a: 2\n')
    assert r['n'] == 2 and not (socle.donnees / 'socle' / 'config-echec.json').exists()
    assert socle.alertes[-1][:2] == ('socle-config-enregistrement', 'ok')
    assert socle.config_courante()['echec_enregistrement'] is None


def test_l_appli_signale_qu_elle_ne_peut_pas_produire_sa_configuration(socle):
    enregistrer(socle, 'a: 1\n')
    assert socle.main(['config-echec', '--erreur', 'base restaurée invalide :\n colonne absente', '--auteur', 'api']) == 0
    c = socle.config_courante()
    assert c['echec_enregistrement']['erreur'] == 'base restaurée invalide : colonne absente'
    assert 'n° 1' in socle.alertes[-1][2]
    enregistrer(socle, 'a: 1\n')                    # texte inchangé : c'est un succès, l'échec est levé
    assert socle.config_courante()['echec_enregistrement'] is None


# ------------------------------------------------------------------------------------------- S2-B3
FILTRE = ("import sys\nl = sys.stdin.read().splitlines(True)\n"
          "sys.stdout.write(''.join(x for x in l if 'password_hash' not in x))\n")


def _crochet(s, code=FILTRE, rev=None):
    f = s.t / 'expurger.py'
    f.write_text(code)
    (Path(s.LIB) / 'app.conf').write_text('SOCLE_APP=essai\nSOCLE_LABEL=ESSAI\n'
                                          f'SOCLE_CONFIG_EXPURGER="{sys.executable} {f}"\n'
                                          + (f'SOCLE_CONFIG_EXPURGER_REV={rev}\n' if rev else ''))


def test_sans_crochet_rien(socle):
    enregistrer(socle, 'admin:\n  password_hash: scrypt$x\n')
    assert socle.config_expurger() == {'crochet': False}
    assert 'password_hash' in (socle.conf / 'gen' / '1.yaml').read_text()


def test_anciennes_versions_reecrites_et_resignees(socle):
    enregistrer(socle, 'nom: a\nadmin:\n  password_hash: scrypt$vieux\n', 'admin1', 'avant')
    enregistrer(socle, 'nom: b\n', 'admin1', 'après')
    enregistrer(socle, 'nom: c\n  password_hash: scrypt$autre\n')
    (socle.conf / 'gen' / '3.yaml').write_text('nom: forgé\n  password_hash: z\n')       # signature fausse : pas touchée
    meta1 = socle._gen(1)['meta']
    _crochet(socle)
    r = socle.config_expurger()
    assert r['reecrites'] == [1] and r['inchangees'] == 1 and r['ignorees'] == [3] and r['erreurs'] == []
    g = socle._gen(1)
    assert g['valide'] and g['texte'] == b'nom: a\nadmin:\n'
    assert {k: g['meta'][k] for k in meta1} == meta1 and g['meta']['expurgee'] > 0
    assert (socle.conf / 'gen' / '1.yaml').stat().st_mode & 0o777 == 0o600
    assert 'password_hash' in (socle.conf / 'gen' / '3.yaml').read_text()
    assert socle.config_courante()['n'] == 2
    assert 'scrypt' not in ' '.join(socle.journaux)
    # une seule fois par révision du crochet
    assert socle.config_expurger().get('deja_fait') is True
    _crochet(socle, rev='2')
    assert socle.config_expurger()['inchangees'] == 2


def test_crochet_en_echec_rien_n_est_reecrit_et_reprise(socle):
    enregistrer(socle, 'admin:\n  password_hash: scrypt$vieux\n')
    for code in ('import sys\nsys.exit(3)\n', 'pass\n'):            # code d'erreur ; sortie vide
        _crochet(socle, code)
        r = socle.config_expurger()
        assert r['reecrites'] == [] and r['erreurs'][0]['n'] == 1
        assert 'password_hash' in (socle.conf / 'gen' / '1.yaml').read_text() and socle._gen(1)['valide']
        assert not (socle.donnees / 'socle' / 'config-expurgee').exists()
    _crochet(socle)
    assert socle.config_expurger()['reecrites'] == [1]              # repris au passage suivant


# ------------------------------------------------------------------------------------------- N1-6
def test_plus_de_mode_maintenance():
    """Remplacé par l'accès système : ni commande, ni compte, ni texte restant."""
    for f in ('bin/socle.py', 'bin/socle_console.py', 'bin/socle_messages.py', 'docs/technique.md'):
        if (ICI / f).exists():                      # copie du socle sans la console d'administration
            x = (ICI / f).read_text().lower()
            assert 'mode maintenance' not in x and 'maintenance mode' not in x and 'maintenance_ouvrir' not in x and 'maintenance-ouvrir' not in x, f


# ------------------------------------------------------------------------------------------- écran et journal
def _socle():
    import importlib.util
    from pathlib import Path
    s = importlib.util.spec_from_file_location('socle_ecran', Path(__file__).resolve().parents[1] / 'bin/socle.py')
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


def test_aucun_carre_a_la_console():
    """Tout ce que la console affiche existe dans sa police (page de codes 437)."""
    from pathlib import Path
    S = _socle()
    assert S.texte_ecran('MENU — À l’essai… « é »') == "MENU - A l'essai... « é »"
    for f in ('socle.py', 'socle_console.py', 'socle_messages.py', 'socle-installateur'):
        S.texte_ecran((Path(__file__).resolve().parents[1] / 'bin' / f).read_text()).encode('cp437')
    # l'initramfs écrit sans passer par là : ses textes affichés n'ont que des caractères de cette police
    t = (Path(__file__).resolve().parents[1] / 'initramfs/socle').read_text()
    bloc = t[t.index('socle_choisir_machine()'):t.index('mount_top()')]
    for ligne in bloc.splitlines():
        if 'echo ' in ligne and not ligne.strip().startswith('#'):
            ligne.encode('cp437')


def test_message_ecrit_une_seule_fois_au_journal(monkeypatch, tmp_path, capsys):
    import subprocess
    import sys
    S, faits = _socle(), []
    monkeypatch.setattr(S.subprocess, 'run', lambda cmd, **k: faits.append(cmd[-1]) or subprocess.CompletedProcess(cmd, 0))
    S.journal('à la main')
    assert faits == ['à la main'] and 'à la main' in capsys.readouterr().err
    with open(tmp_path / 'journal', 'w+') as f:                       # service : sa sortie d'erreur est déjà le journal
        st = S.os.fstat(f.fileno())
        monkeypatch.setenv('JOURNAL_STREAM', f'{st.st_dev}:{st.st_ino}')
        monkeypatch.setattr(sys, 'stderr', f)
        S.journal('en service')
        f.seek(0)
        assert faits[1:] == ['en service'] and f.read() == ''
