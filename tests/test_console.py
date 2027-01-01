# SPDX-License-Identifier: AGPL-3.0-or-later
"""Console d'administration (socle.py + socle_console.py), sans root ni VM : partition de configuration, disque de
données et appli simulés (crochet SOCLE_CONSOLE = petit script Python, configuration JSON qui contient l'identité),
écran simulé (suite de touches et de saisies)."""
import importlib.util
import json
import time
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ICI = Path(__file__).resolve().parent.parent

APPLI = r'''#!/usr/bin/env python3
# appli simulée : crochet SOCLE_CONSOLE (verifier / lire / ecrire / reset-admin)
import json, sys
TRACE = {trace!r}
open(TRACE, 'a').write(json.dumps(sys.argv[1:]) + '\n')
a = sys.argv[1]
if a == 'verifier':
    u, p = sys.stdin.read().split('\n')[:2]
    sys.exit(0 if (u, p) == ('admin', 'bon-mot-de-passe') else 1)
if a == 'lire':
    c = json.load(open(sys.argv[2]))
    print(json.dumps({{**c['identite'], 'langue': c.get('langue')}}))
elif a == 'ecrire':
    c = json.load(open(sys.argv[2]))
    ident = json.load(open(sys.argv[3]))
    if ident['hostname'] == 'refuse':
        print('nom refusé par l appli', file=sys.stderr)
        sys.exit(1)
    c['identite'] = ident
    c['netplan'] = open(sys.argv[4]).read()
    json.dump(c, open(sys.argv[5], 'w'))
elif a == 'reset-admin':
    print('Compte administrateur réinitialisé ; Code de premier accès : ABCD-EF01-2345-6789')
else:
    sys.exit(2)
'''
APPLIQUER = '''#!/bin/sh
echo "$1" >> {trace}
[ "$(cat {mode} 2>/dev/null)" = panne ] && exit 1
exit 0
'''
IDENTITE = {'hostname': 'noeud-01a', 'domaine': 'exemple.lan', 'ntp': ['ntp.exemple.lan'], 'fuseau': 'Europe/Paris',
            'interfaces': [{'carte': 'ens192', 'vlan': 0, 'mode': 'dhcp', 'adresse': ''}], 'passerelle': '', 'dns': []}


def charger():
    spec = importlib.util.spec_from_file_location('socle_test_console', ICI / 'bin' / 'socle.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def charger_ui():
    sys.path.insert(0, str(ICI / 'bin'))
    import socle_console
    return socle_console


@pytest.fixture
def socle(tmp_path, monkeypatch):
    s = charger()
    run, conf, donnees, lib, zi = (tmp_path / n for n in ('run', 'run/conf', 'donnees', 'lib', 'zoneinfo'))
    for d in (conf, donnees / 'socle', lib, zi / 'Europe', tmp_path / 'cgroup'):
        d.mkdir(parents=True)
    (zi / 'Europe' / 'Paris').write_text('TZif')
    (zi / 'UTC').write_text('TZif')
    trace, mode = tmp_path / 'trace', tmp_path / 'mode'
    appli = lib / 'appli.py'
    appli.write_text(APPLI.format(trace=str(trace)))
    appli.chmod(0o755)
    app = lib / 'appliquer.sh'
    app.write_text(APPLIQUER.format(trace=tmp_path / 'appliquees', mode=mode))
    app.chmod(0o755)
    (lib / 'app.conf').write_text(f'SOCLE_APP=essai\nSOCLE_LABEL=ESSAI\nSOCLE_VERSION=1.0.0\n'
                                  f'SOCLE_CONSOLE="{sys.executable} {appli}"\nSOCLE_CONFIG_APPLIQUER="{app}"\n'
                                  )
    e = f'{donnees}/socle'
    for k, v in {'LIB': str(lib), 'RUN': str(run), 'CONF': str(conf), 'DONNEES': str(donnees), 'ETAT_SOCLE': e,
                 'REGLAGES': f'{e}/reglages.json', 'CLE_CONFIG': f'{e}/config.cle',
                 'CONFIG_DERNIERE': f'{e}/config.derniere', 'CONSOLE_ESSAI': f'{e}/console-essai.json',
                 'CONSOLE_AUDIT': f'{e}/console-audit.jsonl', 'CONSOLE_TMP': f'{run}/console',
                 'CONSOLE_ECHECS': f'{run}/console-echecs.json', 'ZONEINFO': str(zi),
                 'CHOIX': f'{run}/choix-config', 'CGROUPES': str(tmp_path / 'cgroup')}.items():
        monkeypatch.setattr(s, k, v)
    vrai_ismount = os.path.ismount
    monkeypatch.setattr(s.os.path, 'ismount', lambda p: p in (str(conf), str(donnees)) or vrai_ismount(p))
    monkeypatch.setattr(s, '_remonter', lambda mode: None)
    monkeypatch.setattr(s, 'actif', lambda: True)
    monkeypatch.setattr(s, 'etat_initramfs', lambda: {})
    monkeypatch.setattr(s.socket, 'gethostname', lambda: 'noeud-01a')
    monkeypatch.setattr(s.shutil, 'which', lambda n: None)        # ni netplan ni ping sur la machine de test
    s.journaux, s.alertes, s.lances = [], [], []
    monkeypatch.setattr(s, 'journal', lambda msg, prio='info': s.journaux.append(msg))
    monkeypatch.setattr(s, 'alerte', lambda code, niveau, msg, delai=60: s.alertes.append((code, niveau, msg)))
    monkeypatch.setattr(s, 'run', lambda argv, check=True, entree=None, timeout=None: s.lances.append(argv))
    s.t, s.trace, s.mode, s.appliquees = tmp_path, trace, mode, tmp_path / 'appliquees'
    s.VERIFICATEUR = None
    f = tmp_path / 'cfg.json'
    f.write_text(json.dumps({'app': 'essai', 'identite': IDENTITE, 'secret_admin': 'hunter2'}))
    s.config_enregistrer(str(f), 'installation', 'premier démarrage')
    return s


def courante(s) -> dict:
    return json.loads(s.config_lire(None))


def ident(**k):
    d = json.loads(json.dumps(IDENTITE))
    d.update(k)
    return d


def fixe(adr='192.0.2.20/24', carte='ens192', vlan=0):
    return {'carte': carte, 'vlan': vlan, 'mode': 'statique', 'adresse': adr}


# ============================================================================================== validation
def test_validation_normalise(socle):
    d = socle.identite_valider(ident(hostname=' Noeud-02B ', domaine='Exemple.LAN.', ntp='a.exemple.lan, 192.0.2.1',
                                     interfaces=[fixe('192.0.2.20/24'), {'carte': 'ens224', 'mode': 'dhcp', 'vlan': 30}],
                                     passerelle='192.0.2.254', dns='192.0.2.53; 2001:db8::53'), ['ens192', 'ens224'])
    assert d['hostname'] == 'noeud-02b' and d['domaine'] == 'exemple.lan'
    assert d['ntp'] == ['a.exemple.lan', '192.0.2.1'] and d['dns'] == ['192.0.2.53', '2001:db8::53']
    assert d['interfaces'] == [fixe(), {'carte': 'ens224', 'vlan': 30, 'mode': 'dhcp', 'adresse': ''}]


@pytest.mark.parametrize('champs,code', [
    ({'hostname': 'Noeud_01'}, 'hostname'), ({'hostname': '-a'}, 'hostname'), ({'hostname': 'a' * 64}, 'hostname'),
    ({'domaine': 'ex..lan'}, 'domaine'), ({'ntp': ['-oProxy=x']}, 'ntp'), ({'ntp': [f'n{i}.lan' for i in range(9)]}, 'ntp_nb'),
    ({'fuseau': 'Mars/Olympus'}, 'fuseau'), ({'fuseau': '../../etc/passwd'}, 'fuseau'),
    ({'interfaces': [{'carte': 'eth9', 'mode': 'dhcp'}]}, 'carte'),
    ({'interfaces': [{'carte': 'ens192', 'mode': 'dhcp', 'vlan': 4095}]}, 'vlan'),
    ({'interfaces': [{'carte': 'ens192', 'mode': 'dhcp', 'vlan': True}]}, 'vlan'),
    ({'interfaces': [{'carte': 'ens192', 'mode': 'dhcp'}, {'carte': 'ens192', 'mode': 'aucune'}]}, 'doublon'),
    ({'interfaces': [{'carte': 'ens192', 'mode': 'bridge'}]}, 'mode'),
    ({'interfaces': [fixe('192.0.2.20')]}, 'adresse'), ({'interfaces': [fixe('192.0.2.300/24')]}, 'adresse'),
    ({'interfaces': [fixe('192.0.2.20/4')]}, 'adresse'),
    ({'interfaces': [fixe('192.0.2.0/24')]}, 'adresse_reseau'), ({'interfaces': [fixe('192.0.2.255/24')]}, 'adresse_reseau'),
    ({'interfaces': [fixe('127.0.0.5/8')]}, 'adresse_speciale'), ({'interfaces': [fixe('224.0.0.5/24')]}, 'adresse_speciale'),
    ({'interfaces': [fixe('169.254.1.1/16')]}, 'adresse_speciale'),
    ({'interfaces': [fixe('192.0.2.20/24'), fixe('192.0.2.30/25', 'ens224')]}, 'chevauchement'),
    ({'interfaces': [fixe('192.0.2.20/24'), fixe('192.0.2.20/32', 'ens224')]}, 'meme_adresse'),
    ({'interfaces': [{'carte': 'ens192', 'mode': 'aucune'}]}, 'aucun_acces'), ({'interfaces': []}, 'aucun_acces'),
    ({'interfaces': [fixe()], 'passerelle': '198.51.100.1'}, 'passerelle_hors'),
    ({'interfaces': [fixe()], 'passerelle': '192.0.2.20'}, 'passerelle_egale'),
    ({'interfaces': [fixe()], 'passerelle': 'routeur'}, 'passerelle'),
    ({'passerelle': '192.0.2.254'}, 'passerelle_hors'),            # DHCP seul : pas de passerelle fixe
    ({'dns': ['dns.exemple.lan']}, 'dns'), ({'dns': ['0.0.0.0']}, 'dns'),
    ({'dns': ['192.0.2.1', '192.0.2.2', '192.0.2.3', '192.0.2.4']}, 'dns_nb'),
])
def test_validation_refus(socle, champs, code):
    with pytest.raises(socle.IdentiteErreur) as e:
        socle.identite_valider(ident(**champs), ['ens192', 'ens224'])
    assert e.value.code == code and str(e.value) and e.value.en and str(e.value) != e.value.en


def test_messages_fr_en_memes_parametres(socle):
    for code, (fr, en) in socle.IDENTITE_MESSAGES.items():
        assert set(re.findall(r'{(\w+)}', fr)) == set(re.findall(r'{(\w+)}', en)), code


def test_vlan_et_carte_sans_adresse(socle):
    d = socle.identite_valider(ident(interfaces=[{'carte': 'ens192', 'mode': 'aucune'},
                                                 fixe('10.20.0.5/24', 'ens192', 20)], passerelle='10.20.0.254'),
                               ['ens192'])
    assert [x['vlan'] for x in d['interfaces']] == [0, 20]


# ============================================================================================== netplan
def test_netplan_fixe_passerelle_dns(socle):
    import yaml
    d = socle.identite_valider(ident(interfaces=[fixe(), {'carte': 'ens224', 'mode': 'dhcp'}],
                                     passerelle='192.0.2.254', dns=['192.0.2.53']))
    n = yaml.safe_load(socle.reseau_netplan(d))['network']
    assert n['version'] == 2 and n['renderer'] == 'networkd'
    e = n['ethernets']['ens192']
    assert e['dhcp4'] is False and e['addresses'] == ['192.0.2.20/24']
    assert e['routes'] == [{'to': 'default', 'via': '192.0.2.254'}]
    assert e['nameservers'] == {'addresses': ['192.0.2.53'], 'search': ['exemple.lan']}
    assert n['ethernets']['ens224'] == {'dhcp4': True, 'dhcp6': False}


def test_netplan_vlan_parent_sans_adresse(socle):
    import yaml
    d = socle.identite_valider(ident(interfaces=[fixe('10.20.0.5/24', 'ens192', 20)], passerelle='10.20.0.254'))
    n = yaml.safe_load(socle.reseau_netplan(d))['network']
    assert n['ethernets']['ens192'] == {'dhcp4': False, 'dhcp6': False, 'link-local': [], 'optional': True}
    v = n['vlans']['ens192.20']
    assert v['id'] == 20 and v['link'] == 'ens192' and v['addresses'] == ['10.20.0.5/24']
    assert v['routes'][0]['via'] == '10.20.0.254'


def test_netplan_dhcp_avec_dns_impose(socle):
    import yaml
    d = socle.identite_valider(ident(dns=['192.0.2.53'], domaine=''))
    e = yaml.safe_load(socle.reseau_netplan(d))['network']['ethernets']['ens192']
    assert e['dhcp4'] is True and e['dhcp4-overrides'] == {'use-dns': False}
    assert e['nameservers'] == {'addresses': ['192.0.2.53']}


def test_netplan_controle_par_netplan_generate(socle, monkeypatch, tmp_path):
    faux = tmp_path / 'netplan'
    faux.write_text('#!/bin/sh\n[ "$1" = generate ] && [ "$2" = --root-dir ] && grep -q "id: 20" "$3"/etc/netplan/*.yaml '
                    '|| { echo "Error in network definition: bad" >&2; exit 1; }\n')
    faux.chmod(0o755)
    monkeypatch.setattr(socle.shutil, 'which', lambda n: str(faux) if n == 'netplan' else None)
    ok = socle.identite_valider(ident(interfaces=[fixe('10.20.0.5/24', 'ens192', 20)]))
    assert socle.netplan_verifier(socle.reseau_netplan(ok)) is None
    assert 'bad' in socle.netplan_verifier(socle.reseau_netplan(socle.identite_valider(ident())))


def test_resume_et_reseau_differe(socle):
    a = socle.identite_valider(ident())
    b = socle.identite_valider(ident(hostname='noeud-02a', interfaces=[fixe()]))
    assert socle.reseau_differe(a, b) and not socle.reseau_differe(a, socle.identite_valider(ident(hostname='x')))
    assert not socle.reseau_differe(a, socle.identite_valider(ident(dns=['192.0.2.53'])))
    r = socle.identite_resume(a, b)
    assert 'hostname : noeud-01a → noeud-02a' in r and 'ens192 : dhcp → 192.0.2.20/24' in r


# ============================================================================================== application, essai, retour
def test_nom_change_sans_essai(socle):
    r = socle.console_appliquer(ident(hostname='noeud-02a'), 'console (admin)')
    assert r['resultat'] == 'appliquée' and not r['essai'] and r['n'] == 2
    c = courante(socle)
    assert c['identite']['hostname'] == 'noeud-02a' and c['secret_admin'] == 'hunter2'   # reste de la config gardé
    assert socle.config_liste()[0]['valide'] and socle.config_liste()[0]['auteur'] == 'console (admin)'
    assert not os.path.exists(socle.CONSOLE_ESSAI)
    assert socle.appliquees.read_text().split() == [f'{socle.CONF}/gen/2.yaml']
    audit = [json.loads(l) for l in Path(socle.CONSOLE_AUDIT).read_text().splitlines()]
    assert audit[-1]['action'] == 'configuration' and audit[-1]['detail']['version'] == 2
    assert 'hunter2' not in Path(socle.CONSOLE_AUDIT).read_text() + ''.join(socle.journaux)


def test_inchange(socle):
    assert socle.console_appliquer(ident(), 'console (admin)')['resultat'] == 'inchangée'
    assert len(socle.config_liste()) == 1


def test_reseau_essai_puis_confirmation(socle):
    r = socle.console_appliquer(ident(interfaces=[fixe()], passerelle='192.0.2.254'), 'console (admin)')
    assert r['essai'] and r['resultat'] == 'appliquée'
    e = socle.essai_etat()
    assert e['etat'] == 'essai' and e['n_avant'] == 1 and e['n_essai'] == 2 and 0 < e['reste_s'] <= 120
    armee = [a for a in socle.lances if a[0] == 'systemd-run']
    assert armee and '--on-active=120' in armee[-1] and 'console-retour' in armee[-1]
    assert '--unit=socle-console-retour-2' in armee[-1] and '--minuterie' in armee[-1]
    # minuterie armée après l'application (crochet SOCLE_CONFIG_APPLIQUER déjà passé)
    assert socle.appliquees.read_text().split() == [f'{socle.CONF}/gen/2.yaml']
    assert courante(socle)['netplan'].count('via: "192.0.2.254"') == 1
    socle.essai_confirmer(socle.CONSOLE, 'console (admin)')
    assert socle.essai_etat() is None
    assert ['systemctl', 'stop', 'socle-console-retour-2.timer'] in socle.lances
    assert courante(socle)['identite']['passerelle'] == '192.0.2.254'


def test_reseau_non_confirme_retour_automatique(socle):
    socle.console_appliquer(ident(interfaces=[fixe()]), 'console (admin)')
    r = socle.essai_retour('délai de confirmation écoulé')
    assert r['reprise'] == 1 and r['n'] == 3 and r['resultat'] == 'appliquée'
    assert courante(socle)['identite'] == IDENTITE
    h = socle.config_liste()
    assert h[0]['auteur'] == 'socle (retour automatique)' and 'version 1 reprise' in h[0]['motif']
    assert [x['n'] for x in h] == [3, 2, 1]                       # tout reste dans l'historique
    assert socle.essai_etat() is None
    assert socle.alertes[-1][:2] == ('socle-console-reseau', 'warn')
    assert socle.essai_retour('encore') == {'resultat': 'aucun essai'}


def test_retour_abandonne_si_configuration_changee_entre_temps(socle):
    socle.console_appliquer(ident(interfaces=[fixe()]), 'console (admin)')
    f = socle.t / 'web.json'
    f.write_text(json.dumps({'app': 'essai', 'identite': ident(interfaces=[fixe()], hostname='web')}))
    socle.config_enregistrer(str(f), 'admin (web)', 'page Réseau')
    assert socle.essai_retour('délai')['resultat'] == 'abandonné'
    assert courante(socle)['identite']['hostname'] == 'web' and socle.alertes[-1][1] == 'danger'


def test_essai_en_cours_bloque_un_autre_changement(socle):
    socle.console_appliquer(ident(interfaces=[fixe()]), 'console (admin)')
    with pytest.raises(socle.SocleErreur, match='essai réseau est en cours'):
        socle.console_appliquer(ident(hostname='autre', interfaces=[fixe()]), 'console (admin)')


def test_sans_application_a_chaud_redemarrage_puis_delai_apres_le_menu(socle):
    socle.mode.write_text('panne')
    r = socle.console_appliquer(ident(interfaces=[fixe()]), 'console (admin)')
    assert r['resultat'] == 'redémarrage' and socle.essai_etat()['etat'] == 'au_redemarrage'
    assert any('--property=After=boot-complete.target' in a for a in socle.lances)
    # filet posé pendant l'application, retiré : le délai repart au démarrage suivant
    assert socle.lances[-1] == ['systemctl', 'stop', 'socle-console-retour-2.timer'] or \
        ['systemctl', 'stop', 'socle-console-retour-2.timer'] in socle.lances[-3:]
    socle.lances.clear()
    assert socle.console_reprise()['resultat'] == 'plus tard'          # tôt au démarrage : rien
    assert not any(a[0] == 'systemd-run' for a in socle.lances)
    r = socle.console_suite()                                          # après le menu de démarrage
    assert r['resultat'] == 'essai' and socle.essai_etat()['etat'] == 'essai'
    assert any('--on-active=120' in a for a in socle.lances)


def test_minuterie_ne_retourne_pas_un_essai_au_redemarrage(socle):
    socle.mode.write_text('panne')
    socle.console_appliquer(ident(interfaces=[fixe()]), 'console (admin)')
    assert socle.essai_retour('délai', minuterie=True) == {'resultat': 'ignoré'}
    assert socle.essai_etat()['etat'] == 'au_redemarrage'


def test_menu_de_demarrage_autre_version_essai_abandonne(socle):
    socle.mode.write_text('panne')
    socle.console_appliquer(ident(interfaces=[fixe()]), 'console (admin)')
    f = socle.t / 'autre.json'
    f.write_text(json.dumps({'app': 'essai', 'identite': ident(hostname='autre')}))
    socle.config_enregistrer(str(f), 'choix au démarrage', 'console')
    assert socle.console_suite()['resultat'] == 'abandonné' and socle.essai_etat() is None


def test_redemarrage_pendant_l_essai_retour_avant_l_appli(socle):
    socle.console_appliquer(ident(interfaces=[fixe()]), 'console (admin)')
    socle.appliquees.unlink()
    r = socle.console_reprise()                                        # avant l'appli : enregistrée, pas appliquée
    assert r['reprise'] == 1 and courante(socle)['identite'] == IDENTITE
    assert 'redémarrage pendant l\'essai' in socle.config_liste()[0]['motif']
    assert not socle.appliquees.exists() and not socle.alertes
    r = socle.console_suite()                                          # appli lancée : appliquée, alerte
    assert r['resultat'] == 'appliquée' and socle.appliquees.read_text().split() == [f'{socle.CONF}/gen/3.yaml']
    assert socle.alertes[-1][:2] == ('socle-console-reseau', 'warn') and socle.essai_etat() is None


def test_preparation_interrompue_rien_a_reprendre(socle):
    Path(socle.CONSOLE_ESSAI).write_text(json.dumps({'etat': 'preparation', 'n_avant': 1, 'sha_avant': 'x'}))
    assert socle.console_reprise()['resultat'] == 'abandonné'
    assert len(socle.config_liste()) == 1 and socle.essai_etat() is None


def test_preparation_interrompue_apres_enregistrement_retour(socle):
    sha = socle._gen(1)['sha256']
    f = socle.t / 'essai.json'
    f.write_text(json.dumps({'app': 'essai', 'identite': ident(interfaces=[fixe()])}))
    Path(socle.CONSOLE_ESSAI).write_text(json.dumps({'etat': 'preparation', 'n_avant': 1, 'sha_avant': sha}))
    socle.config_enregistrer(str(f), 'console (admin)', 'essai')      # coupure juste après l'enregistrement
    assert socle.console_reprise()['reprise'] == 1 and courante(socle)['identite'] == IDENTITE


def test_minuterie_non_creee_retour_immediat(socle, monkeypatch):
    class P:
        returncode = 1
    monkeypatch.setattr(socle, 'run', lambda argv, check=True, entree=None, timeout=None:
                        P() if argv[0] == 'systemd-run' and 'console-retour' in argv else None)
    r = socle.console_appliquer(ident(interfaces=[fixe()]), 'console (admin)')
    assert r['reprise'] == 1 and not r['essai'] and courante(socle)['identite'] == IDENTITE
    assert socle.essai_etat() is None


def test_console_tuee_pendant_l_application_retour_automatique(socle, monkeypatch):
    """L'appli relance getty@tty1 pendant l'application : la console est tuée avant la fin. Le retour a lieu quand même."""
    vrai = socle._appliquer_version

    def tuee(n):
        armee = [a for a in socle.lances if a[0] == 'systemd-run' and 'console-retour' in a]
        assert armee and '--on-active=270' in armee[-1]                # filet armé AVANT l'application
        vrai(n)
        raise SystemExit(143)
    monkeypatch.setattr(socle, '_appliquer_version', tuee)
    with pytest.raises(SystemExit):
        socle.console_appliquer(ident(interfaces=[fixe()]), 'console (admin)')
    assert socle.essai_etat()['etat'] == 'application' and not socle.essai_echu()
    monkeypatch.setattr(socle, '_appliquer_version', vrai)
    r = socle.essai_retour('délai', minuterie=True)
    assert r['reprise'] == 1 and courante(socle)['identite'] == IDENTITE and socle.essai_etat() is None


def test_application_interrompue_et_minuterie_perdue(socle):
    e = {'etat': 'application', 'n_avant': 1, 'n_essai': 2, 'delai_s': 120, 'debut': int(time.time()) - 200}
    Path(socle.CONSOLE_ESSAI).write_text(json.dumps(e))
    assert not socle.essai_echu()
    Path(socle.CONSOLE_ESSAI).write_text(json.dumps({**e, 'debut': int(time.time()) - 301}))
    assert socle.essai_echu()


def test_retour_en_echec_alerte_et_nouvel_essai(socle, monkeypatch):
    socle.console_appliquer(ident(interfaces=[fixe()]), 'console (admin)')
    vrai = socle.config_enregistrer
    monkeypatch.setattr(socle, 'config_enregistrer', lambda *a, **k: (_ for _ in ()).throw(OSError('disque plein')))
    socle.lances.clear()
    assert socle.essai_retour('délai', minuterie=True)['resultat'] == 'échec'
    assert socle.alertes[-1][1] == 'danger' and socle.essai_etat()['etat'] == 'essai'
    # autre nom d'unité : le retour tourne dans le service socle-console-retour-2, l'arrêter le tuerait avant de réarmer
    assert any('--on-active=60' in a and '--unit=socle-console-retour-2-1' in a for a in socle.lances)
    assert ['systemctl', 'stop', 'socle-console-retour-2.timer', 'socle-console-retour-2.service'] not in socle.lances
    monkeypatch.setattr(socle, 'config_enregistrer', vrai)
    assert socle.essai_retour('délai', minuterie=True)['reprise'] == 1


def test_filet_echeance_depassee(socle, monkeypatch):
    socle.console_appliquer(ident(interfaces=[fixe()]), 'console (admin)')
    assert not socle.essai_echu()
    t = socle.time.time() + 200
    monkeypatch.setattr(socle.time, 'time', lambda: t)
    assert socle.essai_echu()


def test_appli_qui_ignore_un_champ_refusee(socle, monkeypatch):
    app = Path(socle.LIB) / 'appli.py'
    app.write_text(app.read_text().replace("    c['identite'] = ident\n", "    ident['dns'] = []\n    c['identite'] = ident\n"))
    with pytest.raises(socle.SocleErreur, match='pas tout repris'):
        socle.console_appliquer(ident(dns=['192.0.2.53']), 'console (admin)')
    assert len(socle.config_liste()) == 1


def test_version_d_avant_alteree_pas_de_retour(socle):
    socle.console_appliquer(ident(interfaces=[fixe()]), 'console (admin)')
    Path(socle.CONF, 'gen', '1.yaml').write_text('{"altere": true}')
    assert socle.essai_retour('délai')['resultat'] == 'impossible' and socle.alertes[-1][1] == 'danger'


def test_refus_de_l_appli_rien_enregistre(socle):
    with pytest.raises(socle.SocleErreur, match='refusée par l\'appli : nom refusé'):
        socle.console_appliquer(ident(hostname='refuse', interfaces=[fixe()]), 'console (admin)')
    assert len(socle.config_liste()) == 1 and socle.essai_etat() is None


def test_validation_avant_tout_appel_a_l_appli(socle):
    with pytest.raises(socle.IdentiteErreur):
        socle.console_appliquer(ident(interfaces=[fixe('192.0.2.0/24')]), 'console (admin)')
    assert 'ecrire' not in (socle.trace.read_text() if socle.trace.exists() else '')


def test_confirmation_web_revérifiee(socle):
    socle.console_appliquer(ident(interfaces=[fixe()]), 'console (admin)')
    with pytest.raises(socle.SocleErreur):
        socle.essai_confirmer({'machine': 'noeud-01a', 'utilisateur': 'admin', 'secret': 'x'})   # sans vérificateur
    socle.VERIFICATEUR = lambda u, p, c: (u, p) == ('admin', 'bon')
    with pytest.raises(socle.SocleErreur):
        socle.essai_confirmer({'machine': 'autre', 'utilisateur': 'admin', 'secret': 'bon'})
    assert socle.essai_confirmer({'machine': 'noeud-01a', 'utilisateur': 'admin', 'secret': 'bon'})['confirme'] == 2


# ============================================================================================== connexion, audit, divers
def test_connexion_par_le_crochet_secret_sur_l_entree(socle):
    assert socle.console_connexion('admin', 'bon-mot-de-passe') == 'console (admin)'
    with pytest.raises(socle.SocleErreur):
        socle.console_connexion('admin', 'faux-secret')
    tout = socle.trace.read_text() + Path(socle.CONSOLE_AUDIT).read_text() + ''.join(socle.journaux)
    assert 'bon-mot-de-passe' not in tout and 'faux-secret' not in tout
    actions = [json.loads(l)['action'] for l in Path(socle.CONSOLE_AUDIT).read_text().splitlines()]
    assert actions == ['connexion', 'connexion refusée']


def test_connexion_bloquee_apres_5_echecs_meme_apres_relance(socle):
    for _ in range(5):
        with pytest.raises(socle.SocleErreur):
            socle.console_connexion('admin', 'faux')
    socle._echecs.clear()                              # nouveau processus (getty relancé) : limite gardée en RAM
    with pytest.raises(socle.SocleErreur, match='trop d'):
        socle.console_connexion('admin', 'bon-mot-de-passe')


def test_connexion_bloquee_tous_comptes(socle):
    for i in range(15):
        with pytest.raises(socle.SocleErreur):
            socle.console_connexion(f'compte{i}', 'faux')
    with pytest.raises(socle.SocleErreur, match='trop d'):
        socle.console_connexion('admin', 'bon-mot-de-passe')


def test_identite_mal_formee_montree(socle):
    f = socle.t / 'vieille.json'
    f.write_text(json.dumps({'app': 'essai', 'identite': {**IDENTITE, 'interfaces': [{'carte': 'ens192', 'vlan': 'abc',
                                                                                   'mode': 'pont'}, 'x']}}))
    socle.config_enregistrer(str(f), 'vieux', 'vieux')
    lu = socle.identite_lire()
    assert lu['erreur'] and lu['identite']['interfaces'] == [{'carte': 'ens192', 'vlan': 0, 'mode': 'aucune',
                                                             'adresse': ''}]


def test_connexion_sans_crochet_refusee(socle):
    (Path(socle.LIB) / 'app.conf').write_text('SOCLE_APP=essai\nSOCLE_LABEL=ESSAI\n')
    with pytest.raises(socle.SocleErreur, match='aucun vérificateur'):
        socle.console_connexion('admin', 'bon-mot-de-passe')
    assert not socle.console_integree()


def test_audit_borne(socle, monkeypatch):
    monkeypatch.setattr(socle, 'CONSOLE_AUDIT_MAX', 10)
    for i in range(30):
        socle.console_audit('console (admin)', f'action {i}')
    l = Path(socle.CONSOLE_AUDIT).read_text().splitlines()
    assert len(l) <= 11 and json.loads(l[-1])['action'] == 'action 29'


def test_reset_admin_par_le_crochet(socle):
    r = socle.console_reset_admin('console (admin)')
    assert 'ABCD-EF01' in r['sortie'] and 'ABCD' not in Path(socle.CONSOLE_AUDIT).read_text()


def test_ping_refuse_les_options(socle):
    for c in ('-f', '--', 'a b', '', '192.0.2.1;id'):
        with pytest.raises(socle.SocleErreur):
            socle.test_ping(c)
    assert 'ping' in socle.test_ping('192.0.2.1')['sortie']        # ping absent : dit, sans erreur


def test_reglages_console(socle):
    assert socle.reglages()['console'] == {'actif': True, 'delai_confirmation_s': 120, 'inactivite_min': 10}
    assert socle.valider_reglages({'console': {'delai_confirmation_s': 300}})['console']['delai_confirmation_s'] == 300
    for v in ({'delai_confirmation_s': 10}, {'delai_confirmation_s': True}, {'inactivite_min': 0}, {'actif': 'oui'}):
        with pytest.raises(socle.SocleErreur):
            socle.valider_reglages({'console': v})


def test_langue(socle):
    assert socle.console_langue() == 'fr'
    with open(socle.LIB + '/app.conf', 'a') as f:
        f.write('SOCLE_LANGUE=en\n')
    assert socle.console_langue() == 'en'


def test_cli_valider_et_netplan(socle, tmp_path, capsys):
    f = tmp_path / 'i.json'
    f.write_text(json.dumps(ident(interfaces=[fixe()], passerelle='192.0.2.254')))
    assert socle.main(['console-netplan', str(f)]) == 0 and 'via: "192.0.2.254"' in capsys.readouterr().out
    f.write_text(json.dumps(ident(passerelle='192.0.2.254')))
    assert socle.main(['console-valider', str(f)]) == 1
    assert json.loads(capsys.readouterr().out)['code'] == 'passerelle_hors'


def test_unites_et_integration():
    g = (ICI / 'systemd' / 'getty@tty1.service.d' / 'socle-console.conf').read_text()
    assert 'ExecStart=\n' in g and 'ExecStart=-/usr/sbin/socle console' in g
    assert 'StandardError=journal' in g
    rep = (ICI / 'systemd' / 'socle-console-reprise.service').read_text()
    assert 'Before=sysinit.target' in rep and 'DefaultDependencies=no' in rep and 'console-reprise' in rep
    su = (ICI / 'systemd' / 'socle-console-suite.service').read_text()
    assert 'After=multi-user.target' in su and 'console-suite' in su
    i = (ICI / 'construction' / 'integrer.sh').read_text()
    assert 'socle_console.py' in i and 'getty@tty1.service.d' in i and 'import curses' in i
    assert 'socle-console-reprise.service socle-console-suite.service' in i


# ============================================================================================== écran (socle_console.py)
class Fini(Exception):
    pass


class Faux:
    """Écran simulé : chaque touche() / saisir() prend l'élément suivant de la liste."""

    def __init__(self, suite):
        self.suite, self.pages = list(suite), []

    def page(self, titre, lignes, pied='', choix=None):
        self.pages.append((titre, list(lignes)))

    def _suivant(self):
        if not self.suite:
            raise Fini()
        return self.suite.pop(0)

    def touche(self, attente):
        return self._suivant()

    def saisir(self, invite, defaut='', masque=False, attente=600):
        return self._suivant()

    def fin(self, texte=False):
        pass

    def messages(self):
        self.pages.append(('messages', []))

    accueil, progression = (getattr(charger_ui().Ecran, n) for n in ('accueil', 'progression'))

    def texte(self):
        return '\n'.join(l for _, ls in self.pages for l in ls)


def console(socle, suite, langue='fr'):
    ui = charger_ui()
    c = ui.Console(socle, Faux(suite), langue)
    c.qui = 'console (admin)'
    return ui, c


def test_textes_complets():
    ui = charger_ui()
    for k, (fr, en) in ui.T.items():
        assert fr and en and set(re.findall(r'{(\w+)', fr)) == set(re.findall(r'{(\w+)', en)), k
    utilises = set(re.findall(r"self\.t\(\s*'(\w+)'\s*[,)]", (ICI / 'bin' / 'socle_console.py').read_text()))
    assert utilises <= set(ui.T)


def test_menu_sans_shell_acces_ferme(socle):
    _, c = console(socle, ['Q'])
    with pytest.raises(charger_ui().Deconnexion):
        c.menu()
    t = c.e.texte()
    assert 'Shell' not in t and 'Réseau' in t and 'Redémarrer ou éteindre' in t


def test_menu_shell_acces_ouvert(socle, monkeypatch):
    (Path(socle.RUN) / 'acces.json').write_text('{"ouvert": true, "vu": true, "fin": 4000000000}')
    vu = []
    monkeypatch.setattr(os, 'execv', lambda p, a: vu.append(a) or (_ for _ in ()).throw(Fini()))
    _, c = console(socle, ['S'])
    with pytest.raises(Fini):
        c.menu()
    assert vu == [['login', '-p', '--', 'root']]


def test_ecran_nom(socle):
    _, c = console(socle, ['noeud-09z', '', 'o', 'x'])
    c.ecran_nom()
    d = courante(socle)['identite']
    assert d['hostname'] == 'noeud-09z' and d['domaine'] == ''


def test_ecran_nom_annule_sans_oui(socle):
    _, c = console(socle, ['noeud-09z', '', 'n', 'x'])
    c.ecran_nom()
    assert courante(socle)['identite']['hostname'] == 'noeud-01a'


def test_ecran_reseau_essai_confirme(socle, monkeypatch):
    monkeypatch.setattr(socle, 'cartes_reseau', lambda declarees=(): [{'carte': 'ens192', 'mac': '00:50:56:00:00:01', 'etat': 'UP',
                                                         'adresses': []}])
    monkeypatch.setattr(socle, 'adresses_web', lambda: ['https://192.0.2.20/'])
    monkeypatch.setattr(socle, 'passerelle_active', lambda: '192.0.2.254')
    _, c = console(socle, ['1', 'f', '192.0.2.20/24', 'P', '192.0.2.254', 'D', '192.0.2.53', 'A', 'o', 'C', 'x'])
    c.ecran_reseau()
    assert socle.essai_etat() is None
    d = courante(socle)['identite']
    assert d['interfaces'] == [fixe()] and d['passerelle'] == '192.0.2.254' and d['dns'] == ['192.0.2.53']
    t = c.e.texte()
    assert 'ESSAI de 120 s' in t and 'https://192.0.2.20/' in t and 'Réseau confirmé.' in t


def test_ecran_reseau_valeurs_recues_du_dhcp(socle, monkeypatch):
    dhcp = {**fixe(), 'mode': 'dhcp', 'adresse': ''}
    socle.console_appliquer(ident(interfaces=[dhcp], passerelle='', dns=[], domaine='essai.test'), 'essai')
    socle._essai_effacer()
    monkeypatch.setattr(socle, 'cartes_reseau', lambda declarees=(): [{'carte': 'ens192', 'mac': '', 'etat': 'UP', 'adresses': ['192.0.2.77/24']}])
    monkeypatch.setattr(socle, 'passerelle_active', lambda: '192.0.2.254')
    monkeypatch.setattr(socle, 'dns_actifs', lambda: ['192.0.2.53'])
    _, c = console(socle, ['ECHAP'])
    c.ecran_reseau()
    t = c.e.texte()
    assert 'DHCP 192.0.2.77/24' in t and 'Passerelle : 192.0.2.254 (DHCP)' in t and 'DNS : 192.0.2.53 (DHCP)' in t
    assert courante(socle)['identite']['passerelle'] == ''                       # montré, jamais enregistré à la place de la personne


def test_clavier_change_depuis_le_menu_et_garde(socle, monkeypatch):
    poses = []
    monkeypatch.setattr(socle._clavier(), 'poser', lambda n: poses.append(n) or True)
    _, c = console(socle, ['K', 'Q'])
    with pytest.raises(charger_ui().Deconnexion):
        c.menu()
    assert poses == ['us'] and 'Clavier (actuel : FR)' in c.e.texte() and 'Clavier (actuel : US)' in c.e.texte()
    with pytest.raises(socle.SocleErreur):
        socle.console_clavier('de')


def signer(socle, langue):
    f = socle.t / 'langue.json'
    f.write_text(json.dumps({'app': 'essai', 'langue': langue, 'identite': IDENTITE}))
    socle.config_enregistrer(str(f), 'essai', 'essai')


def test_clavier_deduit_de_la_langue_tant_que_personne_n_a_choisi(socle):
    fichier = Path(socle.CONF, 'clavier')
    for langue, attendu in (('fr', 'fr'), ('en', 'us')):
        signer(socle, langue)
        assert socle.console_langue() == langue and socle.console_clavier() == attendu and not fichier.exists()
    for choix in ('fr', 'us'):                                                   # un choix enregistré ne suit plus la langue
        socle._clavier().ecrire(socle.CONF, choix)
        for langue in ('fr', 'en'):
            signer(socle, langue)
            assert socle.console_clavier() == choix


@pytest.mark.parametrize('choisi, poses_attendues, clavier', [('', ['us'], 'us'), ('fr', [], 'fr')])
def test_premier_demarrage_langue_ecrite_apres_la_console(socle, monkeypatch, choisi, poses_attendues, clavier):
    """OVA en anglais : la console démarre avant que l'appli ait signé sa première configuration."""
    poses = []
    monkeypatch.setattr(socle._clavier(), 'poser', lambda n: poses.append(n) or True)
    for p in (Path(socle.CONF) / 'gen').glob('*'):
        p.unlink()
    if choisi:
        socle._clavier().ecrire(socle.CONF, choisi)
    _, c = console(socle, ['ENTREE'])
    assert c.a_relire and (c.langue, c.clavier) == ('fr', 'fr')
    signer(socle, 'en')
    assert c.accueil()
    assert not c.a_relire and (c.langue, c.clavier) == ('en', clavier) and poses == poses_attendues
    assert Path(socle.CONF, 'clavier').exists() is bool(choisi)


def test_chiffres_sans_maj_en_clavier_francais(socle):
    _, c = console(socle, ['à', 'é'])
    assert c.choisir('T', [('1', 'un'), ('2', 'deux')]) == '2'
    c.clavier, c.e.suite = 'us', ['é', '1']
    assert c.choisir('T', [('1', 'un'), ('2', 'deux')]) == '1'


def test_accueil_touches_avec_l_etat_actuel(socle):
    ui, c = console(socle, [])
    for langue, attendu in (('fr', 'K : clavier (actuel : FR)    L : langue (actuelle : français)'), ('en', 'K: keyboard (now: FR)    L: language (now: English)')):
        c.langue = langue
        assert c.t('autre', k='FR') == attendu
    assert ui.T['m_clavier'][0].format(k='US') == 'Clavier (actuel : US)' and ui.T['m_langue'][1] == 'Language (now: English)'


def test_ecran_reseau_erreur_affichee_rien_change(socle, monkeypatch):
    monkeypatch.setattr(socle, 'cartes_reseau', lambda declarees=(): [{'carte': 'ens192', 'mac': '', 'etat': 'UP', 'adresses': []}])
    _, c = console(socle, ['1', 'f', '192.0.2.0/24', 'A', 'x'], langue='en')
    with pytest.raises(Fini):
        c.ecran_reseau()
    assert 'network or broadcast address' in c.e.texte() and len(socle.config_liste()) == 1


def liens(monkeypatch, socle, *noms):
    """« ip -j -d addr show » : (nom, genre d'interface virtuelle ou None)."""
    brut = [{'ifname': n, 'link_type': 'loopback' if n == 'lo' else 'ether', 'address': '00:50:56:00:00:01', 'operstate': 'UP',
             **({'linkinfo': {'info_kind': g}} if g else {})} for n, g in noms]
    vrai = socle.subprocess.run
    monkeypatch.setattr(socle.subprocess, 'run', lambda c, *a, **k: subprocess.CompletedProcess(c, 0, json.dumps(brut), '')
                        if list(c[:3]) == ['ip', '-j', '-d'] else vrai(c, *a, **k))


def test_cartes_virtuelles_seulement_si_declarees(socle, monkeypatch):
    liens(monkeypatch, socle, ('lo', None), ('ens192', None), ('bond0', 'bond'), ('bond1', 'bond'), ('br0', 'bridge'), ('vlan30', 'vlan'),
          ('veth0', 'veth'), ('docker0', 'bridge'), ('tun0', 'tun'))
    noms = lambda *a: [c['carte'] for c in socle.cartes_reseau(*a)]  # noqa: E731
    assert noms() == ['ens192']
    # bond9 déclaré mais absent de la machine ; veth0 et tun0 déclarés mais d'un genre refusé
    assert noms({'bond0', 'br0', 'vlan30', 'bond9', 'veth0', 'tun0'}) == ['ens192', 'bond0', 'br0', 'vlan30']


@pytest.mark.parametrize('present', (True, False))
def test_ecran_reseau_adresse_sur_un_agregat(socle, monkeypatch, present):
    socle.console_appliquer(ident(interfaces=[{**fixe(), 'carte': 'bond0'}]), 'essai')
    socle._essai_effacer()
    avant = courante(socle)['identite']
    assert avant['interfaces'][0]['carte'] == 'bond0'
    liens(monkeypatch, socle, ('ens192', None), ('ens224', None), *([('bond0', 'bond')] if present else []))
    monkeypatch.setattr(socle, 'adresses_web', lambda: ['https://192.0.2.21/'])
    monkeypatch.setattr(socle, 'passerelle_active', lambda: '')
    _, c = console(socle, ['3', 'f', '192.0.2.21/24', 'A', *(['o', 'C'] if present else []), 'x'])
    try:
        c.ecran_reseau()
    except Fini:
        assert not present
    d = courante(socle)['identite']
    if present:
        assert d['interfaces'] == [{**fixe(), 'carte': 'bond0', 'adresse': '192.0.2.21/24'}], c.e.texte()
    else:
        assert d == avant and 'bond0' in c.e.texte()


def test_ecran_essai_au_redemarrage_annulable(socle):
    socle.mode.write_text('panne')
    socle.console_appliquer(ident(interfaces=[fixe()]), 'console (admin)')
    _, c = console(socle, ['A', 'x'])
    c.ecran_essai()
    assert socle.essai_etat() is None and courante(socle)['identite'] == IDENTITE


def test_menu_erreur_inattendue_session_gardee(socle, monkeypatch):
    monkeypatch.setattr(socle, 'identite_lire', lambda delai=60: (_ for _ in ()).throw(ValueError('x')))
    _, c = console(socle, ['2', 'x', 'Q'])
    with pytest.raises(charger_ui().Deconnexion):
        c.menu()
    assert 'ValueError' in c.e.texte()


def test_ecran_arret_confirmation(socle, monkeypatch):
    vu = []
    monkeypatch.setattr(socle, 'console_arret', lambda a, q: vu.append(a))
    _, c = console(socle, ['r', 'n', 'x'])
    c.ecran_arret()
    assert vu == []
    _, c = console(socle, ['e', 'o'])
    monkeypatch.setattr(charger_ui().time, 'sleep', lambda n: (_ for _ in ()).throw(Fini()))
    with pytest.raises(Fini):
        c.ecran_arret()
    assert vu == ['poweroff']
    monkeypatch.setattr(socle, 'console_arret', lambda a, q: (_ for _ in ()).throw(socle.SocleErreur('refus')))
    _, c = console(socle, ['r', 'o', 'x'])
    c.ecran_arret()
    assert 'refus' in c.e.texte()


def test_ecran_reset_exige_le_nom(socle):
    _, c = console(socle, ['autre', 'x'])
    c.ecran_reset()
    assert 'ABCD' not in c.e.texte()
    _, c = console(socle, ['noeud-01a', 'x'])
    c.ecran_reset()
    assert 'ABCD-EF01-2345-6789' in c.e.texte()


def test_inactivite_deconnecte(socle, monkeypatch):
    ui, c = console(socle, [None])
    c.inactivite = 0
    c.dernier -= 1
    with pytest.raises(ui.Deconnexion):
        c.menu()


def test_main_agetty_si_non_integree(socle, monkeypatch):
    ui = charger_ui()
    (Path(socle.LIB) / 'app.conf').write_text('SOCLE_APP=essai\nSOCLE_LABEL=ESSAI\n')
    vu = []
    monkeypatch.setattr(os, 'execv', lambda p, a: vu.append(a))
    ui.main(socle)
    monkeypatch.setattr(socle, 'etat_initramfs', lambda: {'secours': '1'})
    (Path(socle.LIB) / 'app.conf').write_text('SOCLE_APP=essai\nSOCLE_CONSOLE=/bin/true\n')
    ui.main(socle)
    (Path(socle.LIB) / 'app.conf').write_text('SOCLE_APP=essai\nSOCLE_CONSOLE=/bin/true\n')
    monkeypatch.setattr(socle, 'etat_initramfs', lambda: {})
    monkeypatch.setattr(ui, 'EcranCurses', lambda: (_ for _ in ()).throw(RuntimeError('terminfo')))
    monkeypatch.setattr(os, 'dup2', lambda a, b: None)
    ui.main(socle)                                    # curses impossible : agetty
    assert len(vu) == 3 and all(a[0] == '/sbin/agetty' for a in vu)


# ============================================================================================== coupure (ksocle)
COUPURE = r'''#!/usr/bin/env python3
# appli simulée : crochet SOCLE_COUPURE (etat / retablir)
import json, sys
ETAT = {etat!r}
open({trace!r}, 'a').write(json.dumps(sys.argv[1:]) + '\n')
e = json.load(open(ETAT))
if sys.argv[1] == 'etat':
    print(json.dumps(e))
elif sys.argv[1] == 'retablir':
    e['coupee'] = False
    json.dump(e, open(ETAT, 'w'))
    print('Interface remise en service.')
else:
    sys.exit(2)
'''


@pytest.fixture
def coupee(socle, tmp_path):
    etat, trace = tmp_path / 'coupure.json', tmp_path / 'trace-coupure'
    etat.write_text(json.dumps({'coupee': True, 'depuis': 1_798_000_000, 'declencheurs': [
        {'id': 'CVE-2099-0001', 'module': 'PyJWT', 'version': '2.8.0', 'severite': 'critique', 'corrigee': '2.9.9'}]}))
    script = Path(socle.LIB) / 'coupure.py'
    script.write_text(COUPURE.format(etat=str(etat), trace=str(trace)))
    conf = Path(socle.LIB) / 'app.conf'
    conf.write_text(conf.read_text() + f'SOCLE_COUPURE="{sys.executable} {script}"\n')
    socle.COUPURE_CACHE.clear()
    socle.coupe_trace = trace
    return socle


def test_coupure_sans_crochet_rien(socle):
    assert socle.coupure_etat() is None
    _, c = console(socle, [])
    c.question_coupure()                         # aucune page, aucune question
    assert c.e.pages == []


def test_coupure_question_a_la_connexion_non_laisse_coupee(coupee):
    _, c = console(coupee, ['', 'x'])            # Entrée = non (défaut N)
    c.question_coupure()
    t = c.e.texte()
    assert 'Coupée le' in t and 'CVE-2099-0001' in t and 'PyJWT 2.8.0' in t and 'corrigée en 2.9.9' in t
    assert 'laissée coupée' in t
    assert 'retablir' not in coupee.coupe_trace.read_text()
    assert any('laissée coupée' in j for j in coupee.journaux)


def test_coupure_question_oui_retablit_et_journalise(coupee):
    _, c = console(coupee, ['o', 'x'])
    c.question_coupure()
    assert '["retablir", "--qui", "console (admin)"]' in coupee.coupe_trace.read_text()
    assert any('remise en service' in j for j in coupee.journaux)
    assert coupee.coupure_etat()['coupee'] is False          # cache vidé après la remise en service


def test_coupure_bandeau_et_entree_de_menu(coupee):
    _, c = console(coupee, ['Q'])
    with pytest.raises(charger_ui().Deconnexion):
        c.menu()
    t = c.e.texte()
    assert 'INTERFACE D\'ADMINISTRATION COUPÉE' in t and '[C]' in t


def test_coupure_appli_muette_affichee(coupee, monkeypatch):
    conf = Path(coupee.LIB) / 'app.conf'
    conf.write_text(conf.read_text().replace('SOCLE_COUPURE=', 'SOCLE_COUPURE="/bin/false" #'))
    coupee.COUPURE_CACHE.clear()
    e = coupee.coupure_etat()
    assert e.get('erreur') and not e.get('coupee')
    _, c = console(coupee, ['Q'])
    with pytest.raises(charger_ui().Deconnexion):
        c.menu()
    assert 'illisible' in c.e.texte()


def test_coupure_refus_de_l_appli(coupee, monkeypatch):
    monkeypatch.setattr(coupee, '_crochet_coupure', lambda *a, **k: (3, '', 'pas la console'))
    with pytest.raises(coupee.SocleErreur):
        coupee.coupure_retablir('console (admin)')


def test_tirets_longs_remplaces(socle):
    """Essai réel du 2026-12-29 : la police de la console Linux affiche un carré à la place d'un tiret long."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'bin'))
    import socle_console as C
    cls = next(v for v in vars(C).values() if isinstance(v, type) and hasattr(v, '_ligne'))
    e = cls.__new__(cls)
    e.utf8, e.texte = True, socle.texte_ecran
    assert e._t('MENU — é – à…') == 'MENU - é - à...'


def test_accueil_montre_les_lignes_de_lappli(socle, monkeypatch, tmp_path):
    """Une seule langue, celle choisie ; L la change. Le code de premier accès n'est lisible qu'ici (essai réel du 2026-12-29)."""
    f = tmp_path / 'accueil.json'
    f.write_text(json.dumps({'fr': [['Code de premier accès', 'AAAA-BBBB\x1b[2J']], 'en': [['First access code', 'AAAA-BBBB']]}))
    monkeypatch.setattr(socle, 'ACCUEIL', str(f))
    monkeypatch.setattr(socle.os, 'fstat', lambda fd, v=os.fstat: os.stat_result([v(fd)[0] & ~0o022, *v(fd)[1:4], 0, *v(fd)[5:]]))
    assert socle.accueil_appli('fr') == [('Code de premier accès', 'AAAA-BBBB [2J')]
    monkeypatch.setattr(socle, 'adresses_web', lambda: ['https://192.0.2.20/'])
    monkeypatch.setattr(socle._etapes(), 'demarrage', lambda s: {'code': '06', 'part': 1.0, 'echec': None, 'attend': []})
    _, c = console(socle, ['l', 'ENTREE'])
    c.langue = 'fr'
    assert c.accueil() is True
    vu = c.e.texte()
    assert 'Code de premier accès : AAAA-BBBB' in vu and 'First access code : AAAA-BBBB' in vu and 'https://192.0.2.20/' in vu


def test_accueil_reinitialisation_inachevee(socle, monkeypatch):
    """Interface fermée : ni adresse à ouvrir, ni « En service »."""
    monkeypatch.setattr(socle, 'adresses_web', lambda: ['https://192.0.2.20/'])
    monkeypatch.setattr(socle, 'accueil_appli', lambda langue: [])
    monkeypatch.setattr(socle._etapes(), 'demarrage', lambda s: {'code': '06', 'part': 1.0, 'echec': None, 'attend': []})
    monkeypatch.setattr(socle._acces(), 'reinit_en_attente', lambda: True)
    _, c = console(socle, ['ENTREE'])
    c.langue = 'fr'
    assert c.accueil() is True
    vu = c.e.texte()
    assert 'Application fermée' in vu and 'Réinitialisation inachevée' in vu and 'https://' not in vu and 'En service' not in vu


@pytest.mark.parametrize('contenu', ['', '[]', '{', '{"fr": 3}', '{"fr": [["a"], [1, 2], "x", ["", "v"]]}', '[' * 60000])
def test_accueil_illisible_sans_erreur(socle, monkeypatch, tmp_path, contenu):
    f = tmp_path / 'accueil.json'
    f.write_text(contenu)
    monkeypatch.setattr(socle, 'ACCUEIL', str(f))
    monkeypatch.setattr(socle.os, 'fstat', lambda fd, v=os.fstat: os.stat_result([v(fd)[0] & ~0o022, *v(fd)[1:4], 0, *v(fd)[5:]]))
    assert socle.accueil_appli('fr') == []


def test_accueil_borne_et_refuse_un_fichier_d_un_autre(socle, monkeypatch, tmp_path):
    f = tmp_path / 'accueil.json'
    monkeypatch.setattr(socle, 'ACCUEIL', str(f))
    assert socle.accueil_appli('fr') == []                                  # absent
    f.write_text(json.dumps({'fr': [['l' * 999, 'v' * 9999]] * 20}))
    if os.getuid():
        assert socle.accueil_appli('fr') == []                              # pas écrit par root
    monkeypatch.setattr(socle.os, 'fstat', lambda fd, v=os.fstat: os.stat_result([0o100600, *v(fd)[1:4], 0, *v(fd)[5:]]))
    f.write_text(json.dumps({'fr': [['l' * 999, 'v' * 900]] * 20}))
    r = socle.accueil_appli('fr')
    assert len(r) == 10 and len(r[0][0]) == 40 and len(r[0][1]) == 300
    (tmp_path / 'lien.json').symlink_to(f)
    monkeypatch.setattr(socle, 'ACCUEIL', str(tmp_path / 'lien.json'))
    assert socle.accueil_appli('fr') == []


def test_ecran_arret_met_en_service_la_mise_a_jour_en_attente(socle, monkeypatch):
    lances = []
    monkeypatch.setattr(socle, 'deux_images', lambda: True)
    monkeypatch.setattr(socle, 'voie_etat', lambda: {'attente': {'nom': 'socle', 'de': '0.0.1', 'version': '0.0.2'}})
    monkeypatch.setattr(socle, 'voie_decision', lambda: {'voie': 'soft-reboot', 'raison': 'le noyau ne change pas', 'cible': {'version': '0.0.2'},
                                                         'ecartees': [{'voie': 'services', 'raison': 'le système (socle) change'}]})
    monkeypatch.setattr(socle, 'maj_activer', lambda v, conf: lances.append(conf is socle.CONSOLE) or {'voie': 'soft-reboot'})
    _, c = console(socle, ['m', 'n', 'x'])
    c.ecran_arret()
    assert not lances and 'le noyau ne change pas' in c.e.texte() and 'le système (socle) change' in c.e.texte()
    _, c = console(socle, ['u', 'y', 'x'], langue='en')
    c.ecran_arret()
    assert lances == [True] and 'the kernel does not change' in c.e.texte() and 'the system (base) changes' in c.e.texte()
    monkeypatch.setattr(socle, 'voie_decision', lambda: {'voie': None, 'raison': 'l\'appli demande d\'attendre : copie', 'ecartees': []})
    _, c = console(socle, ['m', 'x'])
    c.ecran_arret()
    assert lances == [True] and 'demande d\'attendre' in c.e.texte()


# ---------------------------------------------------------------------------------------------- configuration signée : écran
def reelle(socle, texte):
    f = socle.t / 'reelle'
    f.write_text(texte)
    conf = Path(socle.LIB, 'app.conf')
    if 'SOCLE_CONFIG_REELLE' not in conf.read_text():
        conf.write_text(conf.read_text() + f'SOCLE_CONFIG_REELLE="/bin/cat {f}"\n')


@pytest.mark.parametrize('touche', ['1', '2'])
def test_ecran_configuration_garder_ou_remettre(socle, monkeypatch, touche):
    monkeypatch.setattr(socle, 'CONFIG_ECART', str(socle.t / 'ecart.json'))
    signe = json.loads(socle.config_lire(None))
    service = {**signe, 'identite': {**signe['identite'], 'hostname': 'autre'}}
    reelle(socle, json.dumps(service))
    assert socle.config_verifier(1, 0)['etat'] == 'ecart' and len(socle.config_liste()) == 1
    _, c = console(socle, ['x', touche, 'x'])
    c.ecran_config()
    assert socle.config_ecart() is None
    assert courante(socle)['identite']['hostname'] == ('autre' if touche == '1' else signe['identite']['hostname'])
    assert len(socle.config_liste()) == (2 if touche == '1' else 1) and (touche == '1') != socle.appliquees.exists()


def test_ecran_configuration_reprise_de_la_destination(socle, monkeypatch):
    fait = []
    v = {'id': 'd0', 'n': 4, 'date': '01/12/2026 10:00:00', 'motif': 'essai', 'fichier': 'f'}
    monkeypatch.setattr(socle, 'distantes_lister', lambda: {'versions': [v], 'destination': {'etat': 'ok', 'detail': ''}})
    monkeypatch.setattr(socle, 'distantes_differences', lambda i: '+hostname: autre')
    monkeypatch.setattr(socle, 'distantes_reprendre', lambda i, conf: fait.append((i, conf)) or {'resultat': 'appliquée', 'n': 5})
    _, c = console(socle, ['x', '3', '1', 'n', 'x'])
    c.ecran_config()
    assert not fait
    _, c = console(socle, ['x', '3', '1', 'y', 'x'], langue='en')
    c.ecran_config()
    assert fait == [('d0', socle.CONSOLE)] and 'Version 5: applied.' in c.e.texte() and 'access removed since then stays removed' in c.e.texte()
