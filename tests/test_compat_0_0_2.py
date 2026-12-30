# SPDX-License-Identifier: AGPL-3.0-or-later
"""Une machine en socle 0.0.2 passe en 0.0.3 par la mise à jour normale, et sait en revenir : un test par format partagé entre
les deux versions. Les textes ci-dessous sont ceux que la 0.0.2 publiée écrit, octet pour octet. « ancien » : le code même de la
0.0.2, tiré de l'historique git (sauté dans un dépôt cloné sans historique)."""
import importlib.util
import json
import re
import subprocess

import pytest

from test_couches import CHARGER, ICI, N1, RH_A2, charger, cles, initramfs, machine, signer  # noqa: F401
from test_voies import banc  # noqa: F401

V002 = '2bf1d91'                                         # son bin/ est, octet pour octet, celui de l'image 0.0.2 signée
MANIFESTE_002 = f'''MANIFESTE=1
COUCHE=appli
APP=kyslog
LABEL=KYSLOG
VERSION=1.7.1
KSOCLE=0.5.6
ROOTHASH={RH_A2}
ARCHITECTURE=x86-64
SOCLE_MIN=0.0.2
SOCLE_MAX=%s
SYSEXT_LEVEL=1
OCTETS=65597440
SOCLE=0.0.2
'''
PAIRES_002 = f'''PAIRES=1
APP=kyslog
SERIE=%d
DATE=2026-12-29T11:26:27Z
COURANTE=%s
SOCLE=0.0.2:{N1}:1
SOCLE=0.0.3:{N1}:1
PAIRE=0.0.2:1.7.0
PAIRE=0.0.2:1.7.1
PAIRE=0.0.3:1.7.1
'''
ESSAI_002 = 'VERSION=1.7.1\nESSAIS=2\n'


def git(*a):
    return subprocess.run(['git', '-C', str(ICI), *a], capture_output=True, text=True)


@pytest.fixture
def ancien(machine, tmp_path, monkeypatch):                                                                     # noqa: F811
    """Le socle 0.0.2, sur la même machine simulée."""
    d = tmp_path / 'ancien'
    d.mkdir()
    for f in ('socle.py', 'socle_couches.py', 'socle_voies.py', 'socle_messages.py'):
        p = git('show', f'{V002}:bin/{f}')
        if p.returncode:
            pytest.skip(f'{V002} absent de ce dépôt (cloné sans historique)')
        (d / f).write_text(p.stdout)
    s = importlib.util.spec_from_file_location('socle_002', d / 'socle.py')
    S = importlib.util.module_from_spec(s)
    s.loader.exec_module(S)
    C = S._couches()
    assert C.__file__ == str(d / 'socle_couches.py')
    for k in ('ESP', 'LIB', 'RUN', 'etat_initramfs', 'os_release', 'efivar', 'journal', 'alerte'):
        monkeypatch.setattr(S, k, getattr(machine.S, k))
    monkeypatch.setattr(C, 'SOCLE_BAS', str(machine.bas))
    return S


def poser(m, nom, texte, d=None):
    f = (d or m.d) / nom
    f.write_text(texte)
    signer(m.cles, 'kyslog', f)
    return f


# ------------------------------------------------------------------------------------------- manifeste et niveau
def test_niveau_inchange_les_applis_de_la_0_0_2_restent_acceptees(machine):                                       # noqa: F811
    assert (ICI / 'construction/niveau').read_text().strip() == '1'
    machine.socle_version('0.0.3')
    k = machine.C.manifeste_analyser(MANIFESTE_002 % '0.0.3')
    assert machine.C.compatible(k, machine.C.socle_info()) is None
    # construite avant la 0.0.3 : refusée, l'appli et le socle passent ensemble (paire signée)
    r = machine.C.compatible(machine.C.manifeste_analyser(MANIFESTE_002 % '0.0.2'), machine.C.socle_info())
    assert 'accepte le socle de 0.0.2 à 0.0.2, ce socle est en 0.0.3' in r


def test_manifeste_ecrit_par_la_0_0_3_lu_par_la_0_0_2(machine, ancien):                                           # noqa: F811
    s = (ICI / 'construction/construire-couche.sh').read_text()
    bloc = s[s.index('echo "MANIFESTE=1"'):s.index('} > "$OUT/${APP}_${VER}.manifeste"')]
    assert re.findall(r'(?:echo "|sed \'s/\^/)([A-Z_]+)=', bloc) == [
        'MANIFESTE', 'COUCHE', 'APP', 'LABEL', 'VERSION', 'KSOCLE', 'ROOTHASH', 'ARCHITECTURE', 'SOCLE_MIN', 'SOCLE_MAX', 'SYSEXT_LEVEL',
        'NOYAU', 'OCTETS', 'SOCLE']
    assert ancien._couches().manifeste_analyser(MANIFESTE_002 % '0.0.3') == machine.C.manifeste_analyser(MANIFESTE_002 % '0.0.3')


# ------------------------------------------------------------------------------------------- liste signée des paires
def test_liste_des_paires(machine, ancien):                                                                       # noqa: F811
    t = PAIRES_002 % (2, '0.0.3:1.7.1')
    poser(machine, 'kyslog.paires', t)
    neuf, vieux = machine.C.paires_installees(), ancien._couches().paires_installees()
    assert neuf == vieux and ('0.0.3', '1.7.1') in neuf['paires'] and neuf['serie'] == 2


# ------------------------------------------------------------------------------------------- essai et version en service (ESP)
def test_essai_ecrit_par_la_0_0_2_pris_par_la_0_0_3(machine):                                                     # noqa: F811
    poser(machine, 'kyslog_1.7.1.manifeste', (MANIFESTE_002 % '0.0.9').replace('SOCLE_MIN=0.0.2', 'SOCLE_MIN=0.0.1'))
    (machine.d / 'essai').write_text(ESSAI_002)
    assert machine.C.essai_lire() == {'version': '1.7.1', 'restants': 2} and machine.C.actif_lire() == '1.7.0'
    assert 'APPLI 1.7.1' in initramfs(machine, CHARGER).stdout
    assert machine.C.essai_lire()['restants'] == 1


def test_essai_reporte_compris_des_deux_cotes(machine, ancien):                                                   # noqa: F811
    """Socle 0.0.3 à l'essai, retour automatique sur le 0.0.2 : il lit l'essai de l'appli que la 0.0.3 a reporté ou repris."""
    machine.C.essai_ecrire('1.7.1')
    assert (machine.d / 'essai').read_text() == ESSAI_002
    machine.C.essai_reporter()
    assert (machine.d / 'essai').read_text() == ESSAI_002 + 'REPORT=1\n'
    assert ancien._couches().essai_lire() == {'version': '1.7.1', 'restants': 2}
    machine.C.essai_non_reporte()
    assert (machine.d / 'essai').read_text() == ESSAI_002


def test_plus_hautes_versions_validees(machine, ancien, tmp_path, monkeypatch):                                   # noqa: F811
    """versions.json de la 0.0.2 relu par la 0.0.3 : pas d'écart à la montée ; retour non demandé toujours vu."""
    conf = tmp_path / 'conf'
    conf.mkdir()
    (conf / 'versions.json').write_text('{"produit": "kyslog", "max": {"socle": "0.0.2", "appli": "1.7.0"}, "retour": {}}')
    for S in (machine.S, ancien):
        monkeypatch.setattr(S, 'CONF', str(conf))
        monkeypatch.setattr(S, 'ETAT_SOCLE', str(tmp_path / 'absent'))
    machine.socle_version('0.0.3')
    assert machine.C.versions_ecart() is None and ancien._couches().versions_ecart() is None
    machine.socle_version('0.0.1')
    assert 'plus ancien que la version 0.0.2' in machine.C.versions_ecart()


# ------------------------------------------------------------------------------------------- fichiers écrits par la mise à jour
def test_noms_et_emplacements_de_la_mise_a_jour():
    """La 0.0.2 en service écrit elle-même la 0.0.3 : noms de fichiers, partitions, essais de l'UKI."""
    t = {f.name: f.read_text() for f in (ICI / 'sysupdate.d').iterdir()}
    motifs = sorted(set(re.findall(r'(@APP@_@v\S*)', ' '.join(t.values()))))
    assert motifs == sorted(['@APP@_@v', '@APP@_@v+@l-@d.efi', '@APP@_@v+@l.efi', '@APP@_@v.efi', '@APP@_@v_@u.root.raw',
                             '@APP@_@v_@u.verity.raw', '@APP@_@v_verity'])
    assert sum('TriesLeft=2' in x for x in t.values()) == 1


def test_racine_suivante_meme_contrat():
    """Voie soft-reboot de la 0.0.2 vers la 0.0.3 : l'ancienne assemble la racine avec l'initramfs de la nouvelle."""
    assert 'SOCLE_SUITE_NIVEAU=1\n' in (ICI / 'initramfs/socle').read_text()
    assert charger('socle_niveau', ICI / 'bin/socle.py')._voies().SUITE_NIVEAU == '1'


def test_voie_courte_sans_les_nouveaux_fichiers(banc):                                                            # noqa: F811
    banc.attend_socle(initrd=b'2')
    assert banc.voie() == 'soft-reboot'                  # ni voies-permises ni complet-depuis : rien de plus n'est exigé


# ------------------------------------------------------------------------------------------- app.conf, réglages, crochets
def test_app_conf_de_la_0_0_2_suffit(banc):                                                                       # noqa: F811
    """Aucune clé nouvelle à déclarer : la même intégration garde ses voies."""
    banc.attend_appli()
    assert 'SOCLE_COMPLET_DEPUIS' not in banc.conf and banc.voie() == 'services'


def test_reglages_de_la_0_0_2_gardes(machine, ancien, tmp_path, monkeypatch):                                     # noqa: F811
    r = json.loads(json.dumps(ancien.REGLAGES_DEFAUT))
    r['nettoyage'] |= {'actif': True, 'heure': '04:15'}
    r['voies']['kexec'] = False
    f = tmp_path / 'reglages.json'
    f.write_text(json.dumps(r))
    for S in (machine.S, ancien):
        monkeypatch.setattr(S, 'REGLAGES', str(f))
    assert ancien.reglages() == r
    del r['maintenance']                          # remplacé par l'accès système : la clé d'avant est ignorée, le reste est gardé
    assert machine.S.reglages() == r


@pytest.mark.parametrize('appel', [(), (True,), (True, 'interface', 1), (False, 'demande')])
def test_appels_python_des_applis(machine, ancien, monkeypatch, appel):                                           # noqa: F811
    """Fonctions que les moteurs des applis appellent, avec les arguments d'aujourd'hui, et mêmes clés rendues."""
    vus = []
    for S in (machine.S, ancien):
        monkeypatch.setattr(S, 'app_conf', lambda *a: {'SOCLE_NETTOYAGE_PRET': 'true'})
        monkeypatch.setattr(S, 'redemarrer_complet', lambda: 0)
        monkeypatch.setattr(S, 'entrees', lambda: [])
        vus.append(S.nettoyage(*appel))
    assert vus[0] == vus[1] == {'resultat': 'redémarrage', 'detail': ''}


def test_crochet_de_la_0_0_2_ne_connait_pas_labandon(machine, monkeypatch, tmp_path):                             # noqa: F811
    """Crochet d'avant : « nettoyage » n'est pas une voie, il répond 2 et ne fait rien ; le socle n'en fait pas une panne."""
    c, trace = tmp_path / 'crochet', tmp_path / 'trace'
    c.write_text(f'#!/bin/sh\ncase "$2" in services|soft-reboot|kexec|complet) echo "$@" >> {trace} ;; *) echo usage >&2; exit 2 ;; esac\n')
    c.chmod(0o755)
    monkeypatch.setattr(machine.S, 'app_conf', lambda *a: {'SOCLE_NETTOYAGE_PRET': 'true', 'SOCLE_VOIE_PRETE': str(c)})
    monkeypatch.setattr(machine.S, 'redemarrer_complet', lambda: 1)
    monkeypatch.setattr(machine.S, 'entrees', lambda: [])
    assert machine.S.nettoyage()['resultat'] == 'refusé' and not trace.exists()


# ------------------------------------------------------------------------------------------- suivi, ligne de commande, unités
def test_suivi_et_historique_de_la_0_0_2_relus(banc):                                                             # noqa: F811
    d = {'id': 'a1', 'cible': {'couche': 'socle', 'nom': 'socle', 'de': '0.0.2', 'version': '0.0.3', 'paire': '0.0.3:1.7.1'}, 'voie': 'soft-reboot',
         'demandee': None, 'ecartees': [], 'etapes': [{'nom': 'reussie', 'ts': 2.0}], 'etape': 'reussie', 'resultat': 'reussie', 'debut': 1, 'fin': 2}
    (banc.donnees / 'socle/voies-historique.json').write_text(json.dumps([d]))
    (banc.donnees / 'socle/voie.json').write_text(json.dumps(d))
    assert banc.V.historique()[-1]['cible']['version'] == '0.0.3' and banc.V.suivi()['voie'] == 'soft-reboot'


def test_commandes_de_la_0_0_2_toutes_gardees():
    """Sauf les deux de l'ancienne page de choix au démarrage (menu de la console, dans le même démarrage) et le mode maintenance (accès
    système : acces-ouvrir, acces-fermer, acces-etat)."""
    p = git('show', f'{V002}:bin/socle.py')
    if p.returncode:
        pytest.skip(f'{V002} absent de ce dépôt (cloné sans historique)')
    noms = lambda t: set(re.findall(r"cmd (?:==|in \() ?'([a-z-]+)'", t))                                          # noqa: E731
    assert len(noms(p.stdout)) > 20 and noms(p.stdout) - {'demarrage-choisir', 'demarrage-differences', 'maintenance-ouvrir', 'maintenance-fermer', 'maintenance-etat'} \
        <= noms((ICI / 'bin/socle.py').read_text())
    vieux = set(git('ls-tree', '--name-only', V002, 'systemd/').stdout.split())
    assert vieux and vieux <= {f'systemd/{f.name}' for f in (ICI / 'systemd').iterdir()}


