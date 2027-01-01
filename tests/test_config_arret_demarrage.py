# SPDX-License-Identifier: AGPL-3.0-or-later
"""Sauvegarde de la configuration avant l'arrêt et choix au démarrage (socle.py), sans root ni VM : partition de
configuration, disque de données et destination simulés dans un dossier temporaire ; crochet de destination = script
shell qui copie dans un dossier (comme le type « local » de ksocle)."""
import importlib.util
import json
import re
import subprocess
import os
import threading
import time
from pathlib import Path

import pytest

ICI = Path(__file__).resolve().parent.parent
CROCHET = """#!/bin/sh
# destination simulée : dossier $DEST ; MODE=lent|absente|panne
D="{dest}"
case "$(cat {mode} 2>/dev/null)" in
  lent) sleep 30 & wait; exit 0 ;;
  absente) exit 69 ;;
  panne) echo "NT_STATUS_LOGON_FAILURE password=hunter2" >&2; exit 1 ;;
esac
case "$1" in
  envoyer) cp "$2" "$D/$3" ;;
  lister) ls -1 "$D" ;;
  recuperer) cp "$D/$2" "$3" ;;
  supprimer) rm -f "$D/$2" ;;
  *) exit 2 ;;
esac
"""


def charger():
    spec = importlib.util.spec_from_file_location('socle_test', ICI / 'bin' / 'socle.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


@pytest.fixture
def socle(tmp_path, monkeypatch):
    s = charger()
    run, conf, donnees, lib, dest = (tmp_path / n for n in ('run', 'run/conf', 'donnees', 'lib', 'dest'))
    for d in (conf, donnees / 'socle', lib, dest):
        d.mkdir(parents=True)
    crochet = lib / 'destination.sh'
    crochet.write_text(CROCHET.format(dest=dest, mode=tmp_path / 'mode'))
    crochet.chmod(0o755)
    (lib / 'app.conf').write_text(f'SOCLE_APP=essai\nSOCLE_LABEL=ESSAI\nSOCLE_VERSION=1.0.0\n'
                                  f'SOCLE_CONFIG_DESTINATION="{crochet}"\n')
    e = f'{donnees}/socle'
    for k, v in {'LIB': str(lib), 'RUN': str(run), 'CONF': str(conf), 'DONNEES': str(donnees), 'ETAT_SOCLE': e,
                 'REGLAGES': f'{e}/reglages.json', 'CLE_CONFIG': f'{e}/config.cle',
                 'CONFIG_DERNIERE': f'{e}/config.derniere', 'CONFIG_ARRET': f'{e}/config-arret.json',
                 'CHOIX': f'{run}/choix-config', 'CHOIX_ETAT': f'{run}/choix-config/etat.json',
                 'CHOIX_DISTANTES': f'{run}/choix-config/distantes.json', 'CONFIG_ECART': f'{run}/config-ecart.json'}.items():
        monkeypatch.setattr(s, k, v)
    vrai_ismount = os.path.ismount
    monkeypatch.setattr(s.os.path, 'ismount', lambda p: p in (str(conf), str(donnees)) or vrai_ismount(p))
    monkeypatch.setattr(s, '_remonter', lambda mode: None)
    monkeypatch.setattr(s, 'actif', lambda: True)
    monkeypatch.setattr(s, 'etat_initramfs', lambda: {})
    monkeypatch.setattr(s, 'version_app', lambda: s.app_conf()['SOCLE_VERSION'])
    monkeypatch.setattr(s, '_motif_arret', lambda: 'redémarrage')
    monkeypatch.setattr(s.socket, 'gethostname', lambda: 'noeud-01a')
    s.journaux, s.alertes, s.lances = [], [], []
    monkeypatch.setattr(s, 'journal', lambda msg, prio='info': s.journaux.append(msg))
    monkeypatch.setattr(s, 'alerte', lambda code, niveau, msg, delai=60: s.alertes.append((code, niveau, msg)))
    monkeypatch.setattr(s, 'run', lambda argv, check=True, entree=None, timeout=None: s.lances.append(argv))
    s.t = tmp_path
    s.dest = dest
    s.mode = tmp_path / 'mode'
    return s


def enregistrer(s, texte: str, auteur='admin'):
    f = s.t / 'cfg.yaml'
    f.write_text(texte)
    return s.config_enregistrer(str(f), auteur, 'essai')['n']


def reglages_conf(s, monkeypatch, **conf):
    r = s.reglages()
    r['configuration'].update(conf)
    monkeypatch.setattr(s, 'reglages', lambda: json.loads(json.dumps(r)))


# ---------------------------------------------------------------------------------------------- export signé, chiffré
def test_export_relu_et_verifie(socle):
    n = enregistrer(socle, 'reseau:\n  ip: 10.0.0.5\nadmin_password: s3cret\n')
    nom, octets = socle.config_exporter()
    a = socle.export_analyser_nom(nom, 'essai')
    assert a and a['n'] == n and a['hote'] == 'noeud-01a'
    assert octets.startswith(socle.EXPORT_MAGIC)
    assert b's3cret' not in octets and b'10.0.0.5' not in octets          # texte chiffré
    o = socle.config_ouvrir_export(octets, nom)
    assert o['texte'] == b'reseau:\n  ip: 10.0.0.5\nadmin_password: s3cret\n' and o['meta']['n'] == n


@pytest.mark.parametrize('alterer', ['chiffre', 'entete', 'magique', 'nom', 'appli'])
def test_export_altere_refuse(socle, alterer):
    enregistrer(socle, 'a: 1\n')
    nom, o = socle.config_exporter()
    if alterer == 'chiffre':
        o = o[:-1] + bytes([o[-1] ^ 1])
    elif alterer == 'entete':
        o = o.replace(b'"auteur":"admin"', b'"auteur":"pirate"')
    elif alterer == 'magique':
        o = b'X' + o[1:]
    elif alterer == 'nom':
        nom = nom.replace('-c1.', '-c7.')
    else:
        (Path(socle.LIB) / 'app.conf').write_text('SOCLE_APP=autre\n')
    with pytest.raises(socle.SocleErreur):
        socle.config_ouvrir_export(o, nom)


def test_export_autre_machine_refuse(socle):
    enregistrer(socle, 'a: 1\n')
    nom, o = socle.config_exporter()
    Path(socle.CLE_CONFIG).write_bytes(os.urandom(32))       # autre disque de données = autre clé
    with pytest.raises(socle.SocleErreur, match='autre machine'):
        socle.config_ouvrir_export(o, nom)


def test_signature_hmac_revérifiee_apres_dechiffrement(socle, monkeypatch):
    enregistrer(socle, 'a: 1\n')
    nom, o = socle.config_exporter()
    vraie = socle._signature
    monkeypatch.setattr(socle, '_signature', lambda t, m: '0' * 64 if m.get('n') == 1 else vraie(t, m))
    monkeypatch.setattr(socle, '_cle_export', lambda: socle.hmac.new(socle._cle(), b'socle-config-export-v1',
                                                                      socle.hashlib.sha256).digest())
    with pytest.raises(socle.SocleErreur, match='signature'):
        socle.config_ouvrir_export(o, nom)


def test_nom_analyse(socle):
    assert socle.export_analyser_nom('essai-noeud-01a-20261227-213000-c12.kconf', 'essai')['hote'] == 'noeud-01a'
    for mauvais in ('essai-noeud-20261227-213000-c12.kbak', '../essai-x-20261227-213000-c1.kconf',
                    'autre-x-20261227-213000-c1.kconf', 'essai--20261227-213000-c1.kconf'):
        assert socle.export_analyser_nom(mauvais, 'essai') is None


# ---------------------------------------------------------------------------------------------- avant l'arrêt
def test_sauver_avant_arret_et_retention(socle, monkeypatch):
    reglages_conf(socle, monkeypatch, retention=2)
    (socle.dest / 'essai-autre-20200101-000000-c1.kconf').write_bytes(b'x')     # autre machine : jamais supprimé
    for i in range(3):
        enregistrer(socle, f'v: {i}\n')
        (socle.dest / f'essai-noeud-01a-2020010{i}-000000-c9.kconf').write_bytes(b'x') if i < 2 else None
    r = socle.config_sauver()
    assert r['resultat'] == 'envoyée'
    noms = sorted(p.name for p in socle.dest.iterdir())
    miens = [n for n in noms if n.startswith('essai-noeud-01a-')]
    assert len(miens) == 2 and r['nom'] in miens and 'essai-autre-20200101-000000-c1.kconf' in noms
    assert json.loads(Path(socle.CONFIG_ARRET).read_text())['ok'] is True
    assert socle.alertes[-1][:2] == ('socle-config-arret', 'ok')
    assert not list(Path(socle.CHOIX).glob('*.kconf'))                            # rien ne traîne en RAM


def test_destination_muette_arret_borne_et_alerte(socle, monkeypatch):
    reglages_conf(socle, monkeypatch, delai_envoi_s=2)
    enregistrer(socle, 'a: 1\n')
    socle.mode.write_text('lent')
    t0 = time.monotonic()
    r = socle.config_sauver()
    assert time.monotonic() - t0 < 8
    assert r['resultat'] == 'échec' and 'pas de réponse' in r['detail']
    assert socle.alertes[-1][:2] == ('socle-config-arret', 'danger')
    assert json.loads(Path(socle.CONFIG_ARRET).read_text())['ok'] is False


def test_panne_sans_secret_dans_le_journal(socle):
    enregistrer(socle, 'a: 1\n')
    socle.mode.write_text('panne')
    assert socle.config_sauver()['resultat'] == 'échec'
    tout = json.dumps([socle.alertes, socle.journaux, Path(socle.CONFIG_ARRET).read_text()])
    assert 'hunter2' not in tout and 'NT_STATUS_LOGON_FAILURE' in tout


def test_sans_destination_pas_d_alerte(socle):
    enregistrer(socle, 'a: 1\n')
    socle.mode.write_text('absente')
    assert socle.config_sauver()['resultat'] == 'sans destination'
    assert not socle.alertes


def test_cli_config_sauver_jamais_en_echec(socle, capsys):
    socle.mode.write_text('panne')
    enregistrer(socle, 'a: 1\n')
    assert socle.main(['config-sauver']) == 0


def test_sauvegarde_desactivee(socle, monkeypatch):
    reglages_conf(socle, monkeypatch, sauvegarde_arret=False)
    enregistrer(socle, 'a: 1\n')
    assert socle.config_sauver()['resultat'] == 'désactivée' and not list(socle.dest.iterdir())


# ---------------------------------------------------------------------------------------------- au démarrage
def lancer(s, monkeypatch, touches=(), attente=0.4, brut=False):
    """Menu réel sur un pseudo-terminal. `touches` : frappes, l'une après l'autre. Rend (résultat, texte affiché)."""
    import io
    import pty
    maitre, esclave = pty.openpty()
    entree = os.fdopen(esclave, 'r')
    sortie = io.StringIO()
    monkeypatch.setattr(s.sys, 'stdin', entree)
    monkeypatch.setattr(s.sys, 'stdout', sortie)
    monkeypatch.setattr(s, '_ports_serie', lambda: [])

    def taper():
        for t in touches:
            time.sleep(attente)
            os.write(maitre, t)
    th = threading.Thread(target=taper)
    th.start()
    r = s.demarrage_choix()
    th.join()
    entree.close()
    os.close(maitre)
    return r, sortie.getvalue()


def redemarrages(s):
    return [a for a in s.lances if a[0] == 'systemd-run']


def test_sans_personne_la_derniere_version_apres_le_delai(socle, monkeypatch):
    reglages_conf(socle, monkeypatch, delai_choix_s=1)
    enregistrer(socle, 'v: 1\n')
    enregistrer(socle, 'v: 2\n')
    t0 = time.monotonic()
    r, texte = lancer(socle, monkeypatch)
    assert 0.8 < time.monotonic() - t0 < 3
    assert r['resultat'] == 'dernière' and r['n'] == 2 and len(socle.config_liste()) == 2 and not redemarrages(socle)
    ligne = next(l for l in texte.splitlines() if l.startswith('> '))
    assert 'version 2' in ligne and 'admin : essai' in ligne and re.search(r'\d\d/\d\d/\d{4} \d\d:\d\d:\d\d', ligne)
    assert 'NAS' not in texte and 'BOOT CONFIGURATION' in texte


def test_delai_par_defaut_dix_secondes(socle):
    assert socle.reglages()['configuration']['delai_choix_s'] == 10


def test_ancienne_version_enregistree_une_seule_fois_sans_redemarrage(socle, monkeypatch):
    reglages_conf(socle, monkeypatch, delai_choix_s=5)
    enregistrer(socle, 'v: 1\nadmin_password: ancien\n')
    enregistrer(socle, 'v: 2\nadmin_password: nouveau\n')
    r, texte = lancer(socle, monkeypatch, [b'd2\r', b'2\r', b'o\r'])
    assert r['resultat'] == 'enregistrée' and r['n'] == 3 and r['choisie'] == 1
    assert socle.config_lire(None).startswith(b'v: 1') and not redemarrages(socle)
    assert '+v: 1' in texte and 'ancien' not in texte and 'nouveau' not in texte
    assert socle.config_liste()[0]['motif'].startswith('choix au démarrage : version 1 du ')
    reglages_conf(socle, monkeypatch, delai_choix_s=1)                 # démarrage suivant : dernière gardée, rien de plus
    r, _ = lancer(socle, monkeypatch)
    assert r['resultat'] == 'dernière' and len(socle.config_liste()) == 3


def test_entree_seule_demarre_tout_de_suite(socle, monkeypatch):
    reglages_conf(socle, monkeypatch, delai_choix_s=60)
    enregistrer(socle, 'v: 1\n')
    t0 = time.monotonic()
    r, _ = lancer(socle, monkeypatch, [b'\r'])
    assert r['resultat'] == 'dernière' and time.monotonic() - t0 < 5


def test_une_touche_arrete_le_decompte_puis_inactivite(socle, monkeypatch):
    reglages_conf(socle, monkeypatch, delai_choix_s=1)
    monkeypatch.setattr(socle, 'CHOIX_INACTIVITE_S', 3)
    enregistrer(socle, 'v: 1\n')
    enregistrer(socle, 'v: 2\n')
    t0 = time.monotonic()
    r, _ = lancer(socle, monkeypatch, [b'x'])
    assert 3 <= time.monotonic() - t0 < 6 and r['resultat'] == 'dernière' and len(socle.config_liste()) == 2


def test_menu_borne_malgre_des_touches(socle, monkeypatch):
    reglages_conf(socle, monkeypatch, delai_choix_s=1)
    monkeypatch.setattr(socle, 'CHOIX_MAX_S', 2)
    enregistrer(socle, 'v: 1\n')
    t0 = time.monotonic()
    lancer(socle, monkeypatch, [b'x'] * 6)
    assert time.monotonic() - t0 < 4


def test_version_abimee_signalee_non_proposee_precedente_prise(socle, monkeypatch):
    reglages_conf(socle, monkeypatch, delai_choix_s=1)
    enregistrer(socle, 'v: 1\n')
    enregistrer(socle, 'v: 2\n')
    Path(socle.CONF, 'gen', '2.yaml').write_text('v: pirate\n')
    r, texte = lancer(socle, monkeypatch)
    assert r['n'] == 1 and 'version 1' in texte and 'Version(s) 2 : signature refusée' in texte
    assert not re.search(r'\[ *\d+\].*version 2', texte)
    socle.demarrage_alertes()
    a = next(x for x in socle.alertes if x[0] == 'socle-config-refusee')
    assert a[1] == 'danger' and 'version 1 est en service' in a[2] and len(socle.config_liste()) == 2


def test_sans_console_derniere_version_sans_attente_ni_erreur(socle, monkeypatch):
    import io
    monkeypatch.setattr(socle.sys, 'stdin', io.StringIO())
    monkeypatch.setattr(socle, '_ports_serie', lambda: ['/dev/absent0'])
    enregistrer(socle, 'v: 1\n')
    t0 = time.monotonic()
    r = socle.demarrage_choix()
    assert r['resultat'] == 'dernière' and r['qui'] == 'automatique (aucune console)' and time.monotonic() - t0 < 2


def test_choix_par_le_port_serie(socle, monkeypatch):
    import io
    import pty
    reglages_conf(socle, monkeypatch, delai_choix_s=5)
    enregistrer(socle, 'v: 1\n')
    enregistrer(socle, 'v: 2\n')
    maitre, esclave = pty.openpty()
    monkeypatch.setattr(socle.sys, 'stdin', io.StringIO())
    monkeypatch.setattr(socle, '_ports_serie', lambda: [os.ttyname(esclave)])
    vu = []

    def operateur():
        for t in (b'2\r', b'y\r'):
            time.sleep(0.5)
            vu.append(os.read(maitre, 65536))
            os.write(maitre, t)
        time.sleep(0.5)
        vu.append(os.read(maitre, 65536))
    th = threading.Thread(target=operateur)
    th.start()
    r = socle.demarrage_choix()
    th.join()
    os.close(maitre)
    os.close(esclave)
    assert r['choisie'] == 1 and b'BOOT CONFIGURATION' in b''.join(vu)


def test_port_serie_seulement_s_il_existe(socle, monkeypatch):
    d = {'/sys/class/tty/console/active': 'tty0 ttyS1', '/sys/class/tty/ttyS0/type': '0'}
    monkeypatch.setattr(socle, 'lire', lambda p, defaut=None: d.get(p, defaut))
    assert socle._ports_serie() == ['/dev/ttyS1']
    d['/sys/class/tty/ttyS0/type'] = '4'
    assert socle._ports_serie() == ['/dev/ttyS1', '/dev/ttyS0']


def test_mise_en_service_rapide_sans_menu(socle, monkeypatch):
    enregistrer(socle, 'v: 1\n')
    for voie in ('kexec', 'soft-reboot'):
        monkeypatch.setattr(socle, 'etat_initramfs', lambda v=voie: {'voie': v})
        t0 = time.monotonic()
        assert socle.demarrage_choix()['resultat'] == 'ignoré' and time.monotonic() - t0 < 1


def test_menu_en_erreur_derniere_version(socle, monkeypatch):
    enregistrer(socle, 'v: 1\n')
    monkeypatch.setattr(socle, '_boucle_menu', lambda *a: 1 / 0)
    r = socle.demarrage_choix()
    assert r['resultat'] == 'dernière' and 'ZeroDivisionError' in r['qui'] and len(socle.config_liste()) == 1


def test_choix_non_enregistre_dit_a_l_administrateur(socle, monkeypatch):
    enregistrer(socle, 'v: 1\n')
    enregistrer(socle, 'v: 2\n')
    monkeypatch.setattr(socle, '_boucle_menu', lambda *a: (1, 'console'))
    monkeypatch.setattr(socle, '_ecrire_tmp', lambda o, n: (_ for _ in ()).throw(OSError(28, 'No space left')))
    r = socle.demarrage_choix()
    assert r['resultat'] == 'échec' and r['n'] == 2
    socle.demarrage_alertes()
    assert socle.alertes[-1][:2] == ('socle-config-choix', 'danger') and 'No space left' in socle.alertes[-1][2]


# ---------------------------------------------------------------------------------------------- retour sans rendre un accès retiré
def revenir(s, corps: str):
    """Crochet SOCLE_CONFIG_REVENIR simulé : « $1 » version en service, « $2 » ancienne, « $3 » sortie."""
    c = s.t / 'revenir'
    c.write_text('#!/bin/sh\n' + corps + '\n')
    c.chmod(0o755)
    conf = Path(s.LIB, 'app.conf')
    conf.write_text(conf.read_text() + f'SOCLE_CONFIG_REVENIR="{c}"\n')


GARDE_COMPTES = 'grep -v "^comptes" "$2" > "$3"; grep "^comptes" "$1" >> "$3"'


def test_choix_au_demarrage_compte_supprime_reste_supprime(socle, monkeypatch):
    revenir(socle, GARDE_COMPTES)
    enregistrer(socle, 'nom: a\ncomptes: [eve, bob]\n')
    enregistrer(socle, 'nom: b\ncomptes: [bob]\n')
    monkeypatch.setattr(socle, '_boucle_menu', lambda *a: (1, 'console'))
    r = socle.demarrage_choix()
    assert r['resultat'] == 'enregistrée' and r['n'] == 3 and r['detail'] == socle.RETIRES
    assert socle.config_lire(None) == b'nom: a\ncomptes: [bob]\n' and not socle.alertes
    vu = socle._retour_apercu(socle.config_lire(1))
    assert vu.startswith('Les accès retirés depuis') and 'eve' not in vu
    assert not list(Path(socle.RUN).glob('revenir-*'))


@pytest.mark.parametrize('corps, dit', [('echo "nœud d\'un cluster" >&2; exit 1', 'nœud d\'un cluster'), ('exit 0', 'rien rendu'), (': > "$3"', 'rien rendu'),
                                        ('ln -s "$2" "$3"', 'rien rendu'), ('sleep 30', 'pas de réponse')])
def test_retour_refuse_derniere_version_gardee_et_alerte(socle, monkeypatch, corps, dit):
    vrai = socle.config_revenir
    monkeypatch.setattr(socle, 'config_revenir', lambda t: vrai(t, 1))
    revenir(socle, corps)
    enregistrer(socle, 'v: 1\n')
    enregistrer(socle, 'v: 2\n')
    monkeypatch.setattr(socle, '_boucle_menu', lambda *a: (1, 'console'))
    t0 = time.monotonic()
    r = socle.demarrage_choix()
    assert r['resultat'] == 'échec' and r['n'] == 2 and dit in r['detail'] and time.monotonic() - t0 < 5
    assert socle.config_lire(None) == b'v: 2\n' and len(socle.config_liste()) == 2
    socle.demarrage_alertes()
    assert socle.alertes[-1][:2] == ('socle-config-choix', 'danger') and dit in socle.alertes[-1][2]


def test_retour_relu_par_l_appli_avant_signature(socle, monkeypatch):
    revenir(socle, 'echo "pas une configuration" > "$3"')
    c = socle.t / 'lire'
    c.write_text('#!/bin/sh\ngrep -q "^v:" "$2" && echo "{}" || { echo "format inconnu" >&2; exit 1; }\n')
    c.chmod(0o755)
    Path(socle.LIB, 'app.conf').write_text(Path(socle.LIB, 'app.conf').read_text() + f'SOCLE_CONSOLE="{c}"\n')
    enregistrer(socle, 'v: 1\n')
    enregistrer(socle, 'v: 2\n')
    with pytest.raises(socle.SocleErreur, match='texte invalide .*format inconnu'):
        socle.config_revenir(b'v: 1\n')


def test_reprise_de_la_destination_refusee_ou_sans_les_acces_retires(socle):
    enregistrer(socle, 'nom: a\ncomptes: [eve, bob]\n')
    socle.config_sauver()
    enregistrer(socle, 'nom: b\ncomptes: [bob]\n')
    revenir(socle, 'test ! -e "$(dirname "$0")/refus" || { echo refus >&2; exit 1; }; ' + GARDE_COMPTES)
    socle.VERIFICATEUR = lambda u, secret, ctx: True
    cid = socle.distantes_lister()['versions'][0]['id']
    (socle.t / 'refus').touch()
    with pytest.raises(socle.SocleErreur, match='refus'):
        socle.distantes_reprendre(cid, oui())
    assert len(socle.config_liste()) == 2 and socle.alertes[-1][:2] == ('socle-config-choix', 'danger')
    (socle.t / 'refus').unlink()
    socle.distantes_reprendre(cid, oui())
    assert socle.config_lire(None) == b'nom: a\ncomptes: [bob]\n' and socle.alertes[-1][:2] == ('socle-config-choix', 'ok')


def test_version_en_service_falsifiee_rien_sans_choix_puis_reprise_entiere(socle):
    enregistrer(socle, 'nom: a\ncomptes: [eve]\n')
    socle.config_sauver()
    revenir(socle, 'exit 1')
    f = Path(socle.CONF, 'gen', socle.config_liste()[0]['fichier']) if 'fichier' in socle.config_liste()[0] else next(
        x for x in Path(socle.CONF, 'gen').iterdir() if b'comptes' in x.read_bytes())
    f.write_bytes(f.read_bytes().replace(b'eve', b'mal'))
    avant = sorted(x.name for x in Path(socle.CONF, 'gen').iterdir())
    assert socle.config_courante()['n'] is None
    socle.demarrage_choix()
    assert sorted(x.name for x in Path(socle.CONF, 'gen').iterdir()) == avant      # personne n'a choisi : rien d'écrit
    socle.VERIFICATEUR = lambda u, secret, ctx: True
    r = socle.distantes_reprendre(socle.distantes_lister()['versions'][0]['id'], oui())
    assert r['entiere'] and socle.config_lire(None) == b'nom: a\ncomptes: [eve]\n'
    assert socle.alertes[-1] == ('socle-config-choix', 'warning', socle.SANS_COMPARAISON)


def test_sans_version_en_service_copie_choisie_reprise_entiere(socle):
    enregistrer(socle, 'nom: a\ncomptes: [eve]\n')
    socle.config_sauver()
    revenir(socle, 'exit 1')                                        # rien à comparer : jamais appelé
    for f in Path(socle.CONF, 'gen').iterdir():
        f.unlink()
    socle.VERIFICATEUR = lambda u, secret, ctx: True
    assert socle.config_courante()['n'] is None and socle.demarrage_choix()['resultat'] == 'aucune configuration'
    assert not socle.config_liste()                                  # rien sans le choix de quelqu'un
    r = socle.distantes_reprendre(socle.distantes_lister()['versions'][0]['id'], oui())
    assert r['entiere'] and socle.config_lire(None) == b'nom: a\ncomptes: [eve]\n'
    assert socle.alertes[-1] == ('socle-config-choix', 'warning', socle.SANS_COMPARAISON)


def test_heures_dans_le_fuseau_enregistre(socle, monkeypatch):
    monkeypatch.setattr(socle, '_fuseau', lambda: 'Asia/Tokyo')
    enregistrer(socle, 'v: 1\n')
    monkeypatch.setattr(socle, '_fuseau', lambda: '')               # au menu, le fuseau n'est pas encore appliqué
    assert socle._versions_locales()[0][0]['date'].endswith(' JST')


def test_alerte_de_l_arret_relevee_au_demarrage(socle):
    enregistrer(socle, 'a: 1\n')
    socle.mode.write_text('panne')
    socle.config_sauver()
    socle.alertes.clear()
    socle.demarrage_alertes()
    assert socle.alertes[0][:2] == ('socle-config-arret', 'danger')


# ---------------------------------------------------------------------------------------------- versions de la destination
def version_seulement_sur_la_destination(s):
    """Version 2 enregistrée, copiée, puis perdue avec la partition de configuration."""
    enregistrer(s, 'v: 1\n')
    enregistrer(s, 'v: 2\n')
    s.config_sauver()
    for ext in ('yaml', 'sig'):
        Path(s.CONF, 'gen', f'2.{ext}').unlink()
    Path(s.CONFIG_DERNIERE).write_text('1\n')


def oui():
    return {'machine': 'noeud-01a', 'utilisateur': 'admin', 'secret': 'bon'}


def test_reprise_depuis_la_destination(socle):
    version_seulement_sur_la_destination(socle)
    l = socle.distantes_lister()
    assert l['destination']['etat'] == 'ok' and [c['n'] for c in l['versions']] == [2]
    cid = l['versions'][0]['id']
    assert '+v: 2' in socle.distantes_differences(cid)
    with pytest.raises(socle.SocleErreur):
        socle.distantes_reprendre(cid, oui())                       # sans vérificateur de l'appli : refusé
    socle.VERIFICATEUR = lambda u, secret, ctx: secret == 'bon'
    with pytest.raises(socle.SocleErreur):
        socle.distantes_reprendre(cid, {**oui(), 'secret': 'faux'})
    assert len(socle.config_liste()) == 1
    r = socle.distantes_reprendre(cid, oui())
    assert socle.config_lire(None) == b'v: 2\n' and r['resultat'] == 'redémarrage' and len(redemarrages(socle)) == 1
    assert any('--property=After=systemd-bless-boot.service' in a for a in socle.lances)
    assert not list(Path(socle.CHOIX).glob('*.kconf'))


def test_destination_muette_ou_fichier_altere(socle, monkeypatch):
    version_seulement_sur_la_destination(socle)
    f = next(socle.dest.iterdir())
    f.write_bytes(f.read_bytes()[:-1] + b'x')
    l = socle.distantes_lister()
    assert not l['versions'] and len(l['destination']['refusees']) == 1
    reglages_conf(socle, monkeypatch, delai_envoi_s=2)
    socle.mode.write_text('lent')
    t0 = time.monotonic()
    assert socle.distantes_lister()['destination']['etat'] == 'injoignable' and time.monotonic() - t0 < 6


# ---------------------------------------------------------------------------------------------- réglages en service comparés
def reelle(s, texte: str, avant: str = ''):
    """Crochet SOCLE_CONFIG_REELLE simulé : rend le texte donné."""
    (s.t / 'reelle').write_text(texte)
    c = s.t / 'reelle.sh'
    c.write_text(f'#!/bin/sh\n{avant}\ncat {s.t}/reelle\n')
    c.chmod(0o755)
    conf = Path(s.LIB, 'app.conf')
    if 'SOCLE_CONFIG_REELLE' not in conf.read_text():
        conf.write_text(conf.read_text() + f'SOCLE_CONFIG_REELLE="{c}"\n')


def nouvelle_version(s, v: str):
    conf = Path(s.LIB, 'app.conf')
    conf.write_text(re.sub(r'SOCLE_VERSION=.*', f'SOCLE_VERSION={v}', conf.read_text()))


BASE = 'nom: a\ntotp_secret: vieux\nvolumes:\n- name: v1\n  taille: 10\n- name: v2\n  taille: 20\n'


def test_demarrage_identique_rien(socle):
    enregistrer(socle, BASE)
    reelle(socle, BASE)
    assert socle.config_verifier(3, 0)['etat'] == 'identique'
    assert len(socle.config_liste()) == 1 and not [a for a in socle.alertes if a[1] != 'ok']


def test_demarrage_different_alerte_sans_rien_enregistrer(socle):
    enregistrer(socle, BASE)
    reelle(socle, BASE.replace('nom: a', 'nom: b').replace('vieux', 'neuf').replace('- name: v2\n  taille: 20\n', ''))
    r = socle.config_verifier(2, 0)
    assert r['etat'] == 'ecart' and len(socle.config_liste()) == 1 and socle.config_lire(None) == BASE.encode()
    code, niveau, msg = socle.alertes[-1]
    assert (code, niveau) == ('socle-config-ecart', 'danger')
    assert 'nom : a → b' in msg and 'volumes[v2].taille : 20 → absent' in msg and 'totp_secret : ••••' in msg
    assert 'vieux' not in msg and 'neuf' not in msg and 'vieux' not in Path(socle.CONFIG_ECART).read_text()
    n = len(socle.alertes)
    socle.config_verifier(1, 0)                                         # même différence : pas d'alerte répétée
    assert [a[0] for a in socle.alertes[n:]] == ['socle-config-controle']
    reelle(socle, BASE)
    assert socle.config_verifier(1, 0)['etat'] == 'identique' and socle.config_ecart() is None
    assert ('socle-config-ecart', 'ok') in [a[:2] for a in socle.alertes]


def test_ecart_garde_par_une_personne_nomme_dans_l_historique(socle):
    enregistrer(socle, BASE)
    reelle(socle, BASE.replace('nom: a', 'nom: b'))
    socle.config_verifier(1, 0)
    enregistrer(socle, BASE.replace('nom: a', 'nom: b').replace('10', '11'))
    m = socle.config_liste()[0]['motif']
    assert m.startswith('essai ; réglages différents constatés le ') and m.endswith(' repris : nom')
    assert socle.config_ecart() is None


def test_changement_en_cours_pas_une_alerte(socle, monkeypatch):
    enregistrer(socle, BASE)
    apres = BASE.replace('nom: a', 'nom: b')
    reelle(socle, apres)
    monkeypatch.setattr(socle.time, 'sleep', lambda s: enregistrer(socle, apres))      # la personne l'enregistre entre deux regards
    assert socle.config_verifier(3, 20)['etat'] == 'identique' and socle.config_ecart() is None


def test_ordre_des_elements_pas_un_reglage(socle):
    enregistrer(socle, BASE)
    reelle(socle, 'volumes:\n- name: v2\n  taille: 20\n- name: v1\n  taille: 10\nnom: a\ntotp_secret: vieux\n')
    assert socle.config_verifier(1, 0)['etat'] == 'identique'
    socle.config_sauver()
    assert len(socle.config_liste()) == 1


def test_premiere_mise_en_service(socle):
    reelle(socle, BASE)
    assert socle.config_verifier(1, 0)['etat'] == 'premiere'
    assert [x['motif'] for x in socle.config_liste()] == ['première mise en service']


def test_versions_toutes_refusees_rien_par_dessus(socle):
    enregistrer(socle, BASE)
    Path(socle.CONF, 'gen', '1.yaml').write_text('x: 1\n')
    reelle(socle, BASE)
    assert socle.config_verifier(1, 0)['etat'] == 'sans reference'
    socle.config_sauver()
    assert len(socle.config_liste()) == 1


def test_format_d_une_nouvelle_version_enregistre_une_fois(socle):
    enregistrer(socle, BASE)
    nouvelle_version(socle, '1.1.0')
    reelle(socle, BASE + 'langue: fr\n')
    assert socle.config_verifier(1, 0)['etat'] == 'format'
    assert socle.config_liste()[0]['motif'] == 'format de la version 1.1.0 : +langue'
    assert socle.config_verifier(1, 0)['etat'] == 'identique' and len(socle.config_liste()) == 2
    assert not [a for a in socle.alertes if a[1] == 'danger']


@pytest.mark.parametrize('avant,apres', [(BASE + 'x: 1\n', BASE.replace('nom: a', 'nom: b') + 'langue: fr\n'),
                                         (BASE, 'nom: a\ntotp_secret: vieux\nvolumes: []\nlangue: fr\n')])
def test_nouvelle_version_vraie_difference_signalee(socle, avant, apres):
    """Une valeur changée ou des éléments disparus ne passent pas pour un changement de format."""
    enregistrer(socle, avant)
    nouvelle_version(socle, '1.1.0')
    reelle(socle, apres)
    r = socle.config_verifier(1, 0)
    assert r['etat'] == 'ecart' and len(socle.config_liste()) == 1 and all(x['reglage'] != 'langue' for x in r['ecarts'])


def test_ancienne_version_choisie_garde_son_format(socle, monkeypatch):
    enregistrer(socle, BASE)
    nouvelle_version(socle, '1.1.0')
    enregistrer(socle, BASE.replace('nom: a', 'nom: b') + 'langue: fr\n')
    monkeypatch.setattr(socle, '_boucle_menu', lambda *a: (1, 'console'))
    assert socle.demarrage_choix()['n'] == 3
    reelle(socle, BASE + 'langue: fr\n')
    assert socle.config_verifier(1, 0)['etat'] == 'format' and socle.config_ecart() is None


def test_reglages_non_lus_alerte(socle):
    enregistrer(socle, BASE)
    reelle(socle, BASE, 'echo "moteur absent" >&2; exit 3')
    assert socle.config_verifier(2, 0)['etat'] == 'échec' and len(socle.config_liste()) == 1
    assert socle.alertes[-1][:2] == ('socle-config-controle', 'danger') and 'moteur absent' in socle.alertes[-1][2]


# ---------------------------------------------------------------------------------------------- arrêt : réglages en service relus
def test_arret_enregistre_ce_qui_ne_l_etait_pas_puis_copie(socle):
    enregistrer(socle, BASE)
    reelle(socle, BASE.replace('nom: a', 'nom: b'))
    r = socle.config_sauver()
    assert r['resultat'] == 'envoyée' and r['nom'].endswith('-c2.kconf')
    assert socle.config_liste()[0]['motif'] == 'arrêt : réglages changés depuis la version 1 : nom'
    assert socle.config_ouvrir_export((socle.dest / r['nom']).read_bytes(), r['nom'])['texte'].startswith(b'nom: b')
    assert socle.config_verifier(1, 0)['etat'] == 'identique'          # démarrage suivant : même configuration qu'à l'arrêt


def test_arret_crochet_en_echec_derniere_version_copiee_et_alerte_au_demarrage(socle):
    enregistrer(socle, BASE)
    reelle(socle, BASE, 'echo "base illisible" >&2; exit 1')
    r = socle.config_sauver()
    assert r['resultat'] == 'envoyée' and 'illisible' not in r
    m = json.loads(Path(socle.CONFIG_ARRET).read_text())
    assert m['ok'] is False and 'base illisible' in m['detail']
    socle.alertes.clear()
    socle.demarrage_alertes()
    assert socle.alertes[0][:2] == ('socle-config-arret', 'danger') and 'base illisible' in socle.alertes[0][2]


def test_reglages_illisibles_et_rien_d_envoye_signale(socle, monkeypatch):
    enregistrer(socle, BASE)
    reelle(socle, BASE, 'sleep 60')
    vraie = socle.config_reelle
    monkeypatch.setattr(socle, 'config_reelle', lambda delai: vraie(1))
    monkeypatch.setattr(socle, '_destination', lambda *a, delai=0: (socle.EX_SANS_DESTINATION, '', ''))
    r = socle.config_sauver('reinitialisation')
    assert r['resultat'] == 'sans destination' and 'pas de réponse' in r['illisible']


@pytest.mark.parametrize('code, illisible', [(65, True), (1, False)])
def test_destination_reglages_illisibles_ou_injoignable(socle, monkeypatch, code, illisible):
    enregistrer(socle, BASE)
    monkeypatch.setattr(socle, '_destination', lambda *a, delai=0: (code, '', 'base fermée'))
    r = socle.config_sauver('reinitialisation')
    assert r['resultat'] == 'échec' and r.get('illisible') == ('base fermée' if illisible else None)


def test_raison_derniere_ligne_de_python_lignes_entieres_d_un_outil(socle, monkeypatch):
    dit = []
    monkeypatch.setattr(socle, 'journal', lambda m, n='info': dit.append(m))

    def p(err, out=''):
        return subprocess.CompletedProcess([], 1, out, err)
    trace = 'Traceback (most recent call last):\n  File "x.py", line 1, in f\n    g()\n    ~^^\nPermissionError: [Errno 13] refusé : /data\n\n'
    assert socle.raison(p(trace)) == socle._court(trace) == 'PermissionError: [Errno 13] refusé : /data'
    assert any('line 1' in x for x in dit)                                       # le détail au journal
    assert socle.raison(p('    ~~~~^^^^^^\nValueError: coupée\n')) == 'ValueError: coupée'
    dit.clear()
    assert socle.raison(p('sfdisk: /dev/sdz: cannot open: No medium found\nsfdisk: échec\n')) == \
        'sfdisk: /dev/sdz: cannot open: No medium found | sfdisk: échec' and not dit
    assert socle.raison(p('une ligne trop longue pour tenir avec la suivante\nla cause\n'), 30) == 'la cause' and len(dit) == 2
    assert socle.raison(p('', 'mot de passe: abc')) == 'mot de passe: ***' and socle.raison(p('')) == 'code 1'


def test_arret_crochet_muet_borne(socle, monkeypatch):
    enregistrer(socle, BASE)
    reelle(socle, BASE, 'sleep 60')
    vraie = socle.config_reelle
    monkeypatch.setattr(socle, 'config_reelle', lambda delai: vraie(1))
    t0 = time.monotonic()
    assert socle.config_sauver()['resultat'] == 'envoyée' and time.monotonic() - t0 < 5
    assert 'pas de réponse' in json.loads(Path(socle.CONFIG_ARRET).read_text())['detail']


def test_arret_copie_desactivee_reglages_enregistres_quand_meme(socle, monkeypatch):
    reglages_conf(socle, monkeypatch, sauvegarde_arret=False)
    enregistrer(socle, BASE)
    reelle(socle, BASE.replace('nom: a', 'nom: b'))
    assert socle.config_sauver()['resultat'] == 'désactivée' and len(socle.config_liste()) == 2


def test_identite_lue_dans_les_fichiers(socle, tmp_path):
    etc, d = tmp_path / 'etc', tmp_path / 'reseau'
    etc.mkdir(), d.mkdir()
    (etc / 'hostname').write_text('noeud\n')
    (etc / 'hosts').write_text('127.0.0.1 localhost\n127.0.1.1 noeud noeud.exemple.org\n')
    (etc / 'localtime').symlink_to('/usr/share/zoneinfo/Europe/Paris')
    (etc / 'ntp.conf').write_text('[Time]\nNTP=a b\n')
    (d / '10-x-ens1.network').write_text('[Match]\nName=ens1\n\n[Network]\nLinkLocalAddressing=no\nVLAN=ens1.20\n')
    (d / '10-x-ens1.20.network').write_text('[Match]\nName=ens1.20\n\n[Network]\nAddress=192.0.2.5/24\nGateway=192.0.2.254\n'
                                            'DNS=192.0.2.1\nDNS=192.0.2.2\nDomains=exemple.org\n')
    i = socle.identite_en_service('10-x-', None, str(d), str(etc), str(etc / 'ntp.conf'))
    assert i == {'hostname': 'noeud', 'domaine': 'exemple.org', 'ntp': ['a', 'b'], 'fuseau': 'Europe/Paris', 'passerelle': '192.0.2.254',
                 'dns': ['192.0.2.1', '192.0.2.2'], 'interfaces': [{'carte': 'ens1', 'vlan': 20, 'mode': 'statique', 'adresse': '192.0.2.5/24'}]}
    aucune = {'interfaces': [{'carte': 'ens1', 'vlan': 0}]}               # carte réglée « aucune » par la personne : gardée
    assert len(socle.identite_en_service('10-x-', aucune, str(d), str(etc))['interfaces']) == 2
    (etc / 'localtime').unlink()
    assert socle.identite_en_service('10-x-', None, str(d), str(etc))['fuseau'] == 'UTC'          # localtime(5) : pas de lien = UTC
    (etc / 'localtime').symlink_to('/usr/share/zoneinfo/UTC')              # lui-même un lien vers Etc/UTC : le nom réglé est rendu
    assert socle.identite_en_service('10-x-', None, str(d), str(etc))['fuseau'] == 'UTC'
    (etc / 'localtime').unlink()
    (etc / 'localtime').symlink_to('/etc/ailleurs')
    with pytest.raises(socle.SocleErreur):
        socle.identite_en_service('10-x-', None, str(d), str(etc))        # illisible : refusé, jamais une identité sans fuseau


# ---------------------------------------------------------------------------------------------- différences
def test_differences_secrets_masques(socle):
    debut, fin = b'-----BEGIN PRIV' + b'ATE KEY-----', b'-----END PRIV' + b'ATE KEY-----'     # fausse clé, sans en-tête de clé dans ce fichier
    avant = (b'hostname: a\nadmin_password: ancien\ncle_privee: |\n  AAAA\n  BBBB\nntp: 1.1.1.1\n'
             b'cert: |\n  ' + debut + b'\n  ZZZZ\n  ' + fin + b'\n')
    apres = (b'hostname: b\nadmin_password: nouveau\ncle_privee: |\n  AAAA\n  BBBB\nntp: 1.1.1.1\n'
             b'cert: |\n  ' + debut + b'\n  YYYY\n  ' + fin + b'\n')
    d = socle.differences(avant, apres)
    for secret in ('ancien', 'nouveau', 'AAAA', 'ZZZZ', 'YYYY'):
        assert secret not in d
    assert '-hostname: a' in d and '+hostname: b' in d
    assert '-admin_password: ••••' in d and '+admin_password: ••••' in d        # valeur changée : visible, masquée
    assert '-cle_privee' not in d and '+cle_privee' not in d                    # identique : contexte seulement
    assert re.search(r'^-.*•••• \(bloc PEM masqué', d, re.M)                  # bloc PEM changé, masqué


# ---------------------------------------------------------------------------------------------- réglages
def test_reglages_configuration(socle):
    r = socle.valider_reglages({'configuration': {'delai_choix_s': 45, 'retention': 10}})
    assert r['configuration']['delai_choix_s'] == 45 and r['configuration']['sauvegarde_arret'] is True
    for mauvais in ({'delai_choix_s': 601}, {'delai_envoi_s': 5}, {'retention': 0}, {'sauvegarde_arret': 1},
                    {'delai_choix_s': True}, {'inconnu': 1}):
        with pytest.raises(socle.SocleErreur):
            socle.valider_reglages({'configuration': mauvais})


def test_unites_systemd():
    a = (ICI / 'systemd' / 'socle-config-arret.service').read_text()
    assert 'ExecStop=-/usr/sbin/socle config-sauver' in a and 'RemainAfterExit=yes' in a
    assert 'After=network.target' in a and 'TimeoutStopSec=' in a and 'DefaultDependencies=no' not in a
    c = (ICI / 'systemd' / 'socle-config-choix.service').read_text()
    assert 'TTYPath=/dev/tty1' in c and 'DefaultDependencies=no' in c and 'network-online' not in c
    avant = re.search(r'^Before=(.*)$', c, re.M)[1].split()
    assert {'network-pre.target', 'sysinit.target'} <= set(avant)
    assert 'socle-console-reprise.service' in re.search(r'^After=(.*)$', c, re.M)[1]
    assert 'WantedBy=sysinit.target' in c
    i = (ICI / 'construction' / 'integrer.sh').read_text()
    assert all(u in i for u in ('socle-config-arret.service', 'socle-config-choix.service', 'socle-config-alertes.service',
                                'socle-config-controle.timer'))
    assert 'network-online' not in re.search(r'^After=(.*)$', a, re.M)[1]


# ---------------------------------------------------------------------------------------------- corrections de la relecture
@pytest.mark.parametrize('avant,apres', [
    (b'{"smb": {"user": "u", "password": "ancien1"}}', b'{"smb": {"user": "u", "password": "nouveau1"}}'),
    (b'smb: {user: u, password: ancien1}\n', b'smb: {user: u, password: nouveau1}\n'),
    (b'passwords:\n  - ancien1\n  - ancien2\nx: 1\n', b'passwords:\n  - nouveau1\nx: 1\n'),
    (b'url: smb://u:ancien1@nas/x\n', b'url: smb://u:nouveau1@nas/x\n'),
    (b'pwd: ancien1\nbearer: ancien2\n', b'pwd: nouveau1\nbearer: nouveau2\n'),
])
def test_masquage_structures(socle, avant, apres):
    d = socle.differences(avant, apres)
    assert not any(x in d for x in ('ancien1', 'ancien2', 'nouveau1', 'nouveau2')), d


@pytest.mark.parametrize('sans_yaml', [False, True])
def test_masquage_sans_pyyaml(socle, monkeypatch, sans_yaml):
    import builtins
    if sans_yaml:
        vrai = builtins.__import__
        monkeypatch.setattr(builtins, '__import__',
                            lambda n, *a, **k: (_ for _ in ()).throw(ImportError()) if n == 'yaml' else vrai(n, *a, **k))
    d = socle.differences(b'smb: {user: u, password: ancien1}\nk:\n  secret:\n    - ancien2\n',
                          b'smb: {user: v, password: ancien1}\nk:\n  secret:\n    - nouveau2\n')
    assert 'ancien1' not in d and 'ancien2' not in d and 'nouveau2' not in d


def test_menu_borne_meme_si_l_horloge_recule(socle, monkeypatch):
    reglages_conf(socle, monkeypatch, delai_choix_s=1)
    enregistrer(socle, 'v: 1\n')
    heures = iter(range(10_000_000, 0, -3600))                   # l'heure murale recule d'une heure à chaque appel
    monkeypatch.setattr(socle.time, 'time', lambda: float(next(heures)))
    t0 = time.monotonic()
    assert lancer(socle, monkeypatch)[0]['resultat'] == 'dernière'
    assert time.monotonic() - t0 < 4


def test_nom_futur_ou_different_du_contenu(socle):
    enregistrer(socle, 'v: 1\n')
    nom, o = socle.config_exporter()
    faux = nom.replace(nom.split('-')[-3], '20990101')             # même contenu, nom daté de 2099
    (socle.dest / faux).write_bytes(o)
    with pytest.raises(socle.SocleErreur, match='nom du fichier'):
        socle.config_ouvrir_export(o, faux)
    cands, dest = socle._candidats_distants(10)
    assert not dest['refusees'] and all(c.get('fichier') != faux for c in cands)   # écarté sans être récupéré


def test_exception_pendant_la_sauvegarde_alerte(socle, monkeypatch):
    enregistrer(socle, 'v: 1\n')
    monkeypatch.setattr(socle, '_ecrire_tmp', lambda o, n: (_ for _ in ()).throw(OSError(28, 'No space left')))
    r = socle.config_sauver()
    assert r['resultat'] == 'échec' and socle.alertes[-1][:2] == ('socle-config-arret', 'danger')
    assert json.loads(Path(socle.CONFIG_ARRET).read_text())['ok'] is False


def test_configuration_absente_et_configuration_illisible_ne_sont_pas_confondues(socle):
    """Aucune version (première mise en service) et versions invérifiables n'appellent pas la même conduite."""
    assert socle.config_courante()['etat'] == 'aucune'
    enregistrer(socle, BASE)
    enregistrer(socle, BASE.replace('nom: a', 'nom: b'))
    c = socle.config_courante()
    assert (c['etat'], c['n'], c['refusees']) == ('valable', 2, [])
    d = Path(socle.CONF, 'gen')
    d.joinpath('2.yaml').write_text('nom: pirate\n')
    c = socle.config_courante()
    assert (c['etat'], c['n'], c['refusees']) == ('valable', 1, [2])
    d.joinpath('1.yaml').write_text('nom: pirate\n')
    c = socle.config_courante()
    assert (c['etat'], c['n'], c['refusees']) == ('illisible', None, [2, 1])
