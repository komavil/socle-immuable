# SPDX-License-Identifier: AGPL-3.0-or-later
"""Accès système (root à la console, SSH), réinitialisation de l'appliance, étapes et écrans, sans root ni VM."""
import json
import os
import shutil
import struct
import subprocess
import sys
import time
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_console import Faux, charger_ui, console, courante, socle  # noqa: E402,F401

ICI = Path(__file__).resolve().parent.parent
MDP = 'un mot de passe root'


@pytest.fixture
def acces(socle, monkeypatch):  # noqa: F811
    A = socle._acces()
    A.ombre = []
    monkeypatch.setattr(A, '_ombre', lambda h: A.ombre.append(h))
    monkeypatch.setattr(A, 'pare_feu', lambda o, r=None, a=None: A.ombre.append(('22', o, list(r or []), *([a] if a else []))) or 1)
    monkeypatch.setattr(A, '_cle_hote', lambda: '/x/cle')
    return A


def commandes(s):
    return [' '.join(map(str, a)) for a in s.lances]


# ------------------------------------------------------------------------------------------------ mot de passe root
def test_mot_de_passe_root_empreinte_seule(socle, acces):  # noqa: F811
    for m in ('onze-carac.', 'x' * 257, 'avec\nretour-ligne', 'nul\x00nul-nul-nul', None):
        with pytest.raises(socle.SocleErreur):
            acces.root_mot_de_passe(m, 'admin', socle.CONSOLE)
    with pytest.raises(socle.SocleErreur):
        acces.root_mot_de_passe(MDP, 'admin')                      # confirmation du moteur root exigée
    acces.root_mot_de_passe(MDP, 'admin', socle.CONSOLE)
    assert acces.root_verifier(MDP) and not acces.root_verifier(MDP + 'x') and not acces.root_verifier('')
    ecrits = ''.join(p.read_text(errors='replace') for p in Path(socle.t).rglob('*') if p.is_file())
    assert MDP not in ecrits and '$y$' in ecrits
    assert acces.etat()['mot_de_passe'] is True and '$y$' not in json.dumps(acces.etat())
    assert not acces.ombre                                          # accès fermé : rien dans /etc/shadow
    assert any('mot de passe root défini' in x for x in socle.journaux)


def test_empreinte_jamais_en_ligne_de_commande(socle, monkeypatch):  # noqa: F811
    A, vu = socle._acces(), []
    monkeypatch.setattr(A.subprocess, 'run', lambda a, **k: vu.append((a, k['input'])) or types.SimpleNamespace(returncode=0))
    A._ombre('$y$empreinte')
    A._ombre(None)
    assert vu == [(['chpasswd', '-e'], 'root:$y$empreinte\n'), (['chpasswd', '-e'], 'root:!*\n')]


def test_root_sans_mot_de_passe_refuse_en_meme_temps_de_calcul(socle, acces):  # noqa: F811
    assert not acces.root_verifier('') and not acces.root_verifier('n importe quoi')


def test_console_connexion_root_puis_menu(socle, acces, monkeypatch):  # noqa: F811
    with pytest.raises(socle.SocleErreur):
        socle.console_connexion('root', MDP)
    acces.root_mot_de_passe(MDP, 'admin', socle.CONSOLE)
    assert 'root' in socle.console_connexion('root', MDP)
    assert 'admin' in socle.console_connexion('admin', 'bon-mot-de-passe')
    assert 'root' not in ''.join(socle.trace.read_text().splitlines()[-3:])       # jamais transmis à l'appli
    for _ in range(5):                                              # limites d'échecs communes
        with pytest.raises(socle.SocleErreur):
            socle.console_connexion('root', 'faux-mot-de-passe')
    with pytest.raises(socle.SocleErreur, match='trop d'):
        socle.console_connexion('root', MDP)


# ------------------------------------------------------------------------------------------------ ouverture, SSH
def test_ouvrir_exige_un_mot_de_passe(socle, acces):  # noqa: F811
    with pytest.raises(socle.SocleErreur, match='mot de passe root'):
        acces.ouvrir('1h', True, (), 'admin', socle.CONSOLE)
    assert not acces.etat()['ouvert'] and not acces.ombre


def test_ouvrir_une_heure_puis_fin(socle, acces, monkeypatch):  # noqa: F811
    acces.root_mot_de_passe(MDP, 'admin', socle.CONSOLE)
    e = acces.ouvrir('1h', True, ['192.0.2.7/24', '2001:db8::/64'], 'admin', socle.CONSOLE)
    assert e['ouvert'] and e['ssh'] and not e['permanent'] and 3590 < e['fin'] - time.time() <= 3600
    assert e['reseaux'] == ['192.0.2.0/24', '2001:db8::/64'] and ('22', True, e['reseaux']) in acces.ombre
    c = Path(socle.RUN, 'ssh/sshd_config').read_text()
    assert 'AllowUsers root@192.0.2.0/24 root@2001:db8::/64' in c and 'PermitEmptyPasswords no' in c and 'AllowTcpForwarding no' in c
    l = commandes(socle)
    assert any(x == 'systemctl restart socle-ssh.service' for x in l) and any(x.startswith('systemd-run --on-active=') for x in l)
    assert acces.ombre[0].startswith('$y$') and socle.alertes[-1][:2] == ('socle-acces', 'warning')
    # durée écoulée, minuterie perdue : compte comme fermé
    j = json.loads(Path(socle.RUN, 'acces.json').read_text())
    Path(socle.RUN, 'acces.json').write_text(json.dumps(dict(j, fin=time.time() - 1)))
    assert not acces.etat()['ouvert'] and not acces.etat()['ssh']
    socle.lances.clear()
    assert acces.echeance() and not acces.echeance()              # contrôle de 5 min
    l = commandes(socle)
    assert 'systemctl stop socle-ssh.service' in l and not any('terminate-user' in x for x in l)      # sessions en cours gardées
    assert acces.ombre[-2:] == [None, ('22', False, [])] and not Path(socle.RUN, 'ssh').exists()


def test_fermer_ferme_les_sessions(socle, acces):  # noqa: F811
    acces.root_mot_de_passe(MDP, 'admin', socle.CONSOLE)
    acces.ouvrir('8h', False, (), 'admin', socle.CONSOLE)
    assert not acces.etat()['ssh'] and ('22', True, []) not in acces.ombre
    acces.fermer('admin')
    assert 'loginctl terminate-user root' in commandes(socle) and acces.ouvert_depuis_demarrage()


def test_jusqu_a_desactivation_reprise_au_demarrage(socle, acces):  # noqa: F811
    acces.root_mot_de_passe(MDP, 'admin', socle.CONSOLE)
    acces.ouvrir('permanent', True, (), 'admin', socle.CONSOLE)
    os.unlink(f'{socle.RUN}/acces.json')                            # redémarrage : la RAM est vide
    assert not acces.etat()['ouvert']
    assert acces.demarrage()['ssh'] and acces.etat()['permanent']
    acces.fermer('admin')
    os.unlink(f'{socle.RUN}/acces.json')
    assert not acces.demarrage()['ouvert']
    # ouverture pour une durée : jamais reprise
    acces.ouvrir('8h', True, (), 'admin', socle.CONSOLE)
    os.unlink(f'{socle.RUN}/acces.json')
    assert not acces.demarrage()['ouvert']


def test_ouverture_en_echec_tout_est_referme(socle, acces, monkeypatch):  # noqa: F811
    acces.root_mot_de_passe(MDP, 'admin', socle.CONSOLE)
    vrai = socle.run

    def run(argv, **k):
        if argv[:2] == ['systemctl', 'restart']:
            raise socle.SocleErreur('sshd en échec')
        return vrai(argv, **k)
    monkeypatch.setattr(socle, 'run', run)
    with pytest.raises(socle.SocleErreur, match='non ouvert'):
        acces.ouvrir('permanent', True, (), 'admin', socle.CONSOLE)
    assert not acces.etat()['ouvert'] and acces.ombre[-2:] == [None, ('22', False, [])] and acces._garde()['permanent'] is None


def test_reseaux_et_duree_invalides(socle, acces):  # noqa: F811
    acces.root_mot_de_passe(MDP, 'admin', socle.CONSOLE)
    for d, r in (('2h', ()), ('1h', ['bidon']), ('1h', ['1.2.3.4 ; rm']), ('1h', [f'10.0.{i}.0/24' for i in range(17)])):
        with pytest.raises(socle.SocleErreur):
            acces.ouvrir(d, True, r, 'admin', socle.CONSOLE)
    assert not acces.etat()['ouvert']


@pytest.mark.skipif(not shutil.which('ssh-keygen'), reason='ssh-keygen absent')
def test_cles_ssh(socle, acces, tmp_path):  # noqa: F811
    def cle(t, *o):
        f = tmp_path / f'k{t}{"".join(o)}'
        subprocess.run(['ssh-keygen', '-q', '-t', t, *o, '-N', '', '-C', 'poste', '-f', str(f)], check=True)
        return f.with_name(f.name + '.pub').read_text().strip()
    bonne = cle('ed25519')
    e = acces.cles_definir([bonne, '', bonne], 'admin', socle.CONSOLE)
    assert len(e['cles']) == 1 and e['cles'][0]['empreinte'].startswith('SHA256:') and e['cles'][0]['commentaire'] == 'poste'
    for k in ('command="sh" ' + bonne, 'ssh-dss AAAA', 'ssh-ed25519 ' + 'A' * 68, cle('rsa', '-b', '2048')):
        with pytest.raises(socle.SocleErreur):
            acces.cles_definir([k], 'admin', socle.CONSOLE)
    assert len(acces.etat()['cles']) == 1


SSHD = next((p for p in ('/usr/sbin/sshd',) if os.path.exists(p)), None)


@pytest.mark.skipif(not SSHD, reason='sshd absent')
def test_configuration_sshd_acceptee_par_sshd(socle, monkeypatch, tmp_path):  # noqa: F811
    A = socle._acces()
    cle = tmp_path / 'hote'
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(cle)], check=True)
    monkeypatch.setattr(A, '_cle_hote', lambda: str(cle))
    for adresse in (None, '192.0.2.10', '2001:db8::10'):
        A._ecrire_ssh(['192.0.2.0/24'], adresse)
        p = subprocess.run([SSHD, '-t', '-f', f'{socle.RUN}/ssh/sshd_config'], capture_output=True, text=True)
        assert p.returncode == 0 or 'Missing privilege separation directory' in p.stderr, p.stderr


def test_cle_d_hote_creee_une_fois(socle, monkeypatch):  # noqa: F811
    A = socle._acces()

    def run(argv, check=True, **k):
        socle.lances.append(argv)
        if argv[0] == 'ssh-keygen':
            Path(argv[-1]).write_text('clé')
    monkeypatch.setattr(socle, 'run', run)
    assert A._cle_hote() == A._cle_hote() and sum(a[0] == 'ssh-keygen' for a in socle.lances) == 1
    assert Path(A._cle_hote()).stat().st_mode & 0o777 == 0o600


def test_pare_feu_dans_chaque_chaine_d_entree(socle, monkeypatch):  # noqa: F811
    A = socle._acces()
    regles = {'nftables': [
        {'chain': {'family': 'inet', 'table': 'filter', 'name': 'input', 'type': 'filter', 'hook': 'input'}},
        {'chain': {'family': 'ip', 'table': 'v4', 'name': 'entree', 'type': 'filter', 'hook': 'input'}},
        {'chain': {'family': 'inet', 'table': 'filter', 'name': 'forward', 'type': 'filter', 'hook': 'forward'}},
        {'chain': {'family': 'inet', 'table': 'filter', 'name': 'aide'}},
        {'rule': {'family': 'inet', 'table': 'filter', 'chain': 'input', 'handle': 9, 'comment': 'socle-ssh'}},
        {'rule': {'family': 'inet', 'table': 'filter', 'chain': 'input', 'handle': 4, 'comment': 'https'}}]}
    vu = []
    monkeypatch.setattr(socle, 'run', lambda a, check=True, **k: vu.append(' '.join(a)) or types.SimpleNamespace(stdout=json.dumps(regles)))
    assert A.pare_feu(False) == 0
    assert vu[1:] == ['nft delete rule inet filter input handle 9']       # la sienne seulement
    vu.clear()
    assert A.pare_feu(True, ['192.0.2.0/24', '2001:db8::/64']) == 3
    ajouts = [x for x in vu if 'insert' in x]
    assert ajouts[0].startswith('nft insert rule inet filter input ip saddr { 192.0.2.0/24 } tcp dport 22')
    assert 'ip6 saddr { 2001:db8::/64 }' in ajouts[1] and 'ip v4 entree ip saddr' in ajouts[2]
    vu.clear()
    assert A.ssh_parefeu() == 0 and not any('insert' in x for x in vu)    # accès fermé : rechargement sans port 22


@pytest.fixture
def une_adresse(socle, acces, monkeypatch):  # noqa: F811
    """Appli qui sert le port 22 sur d'autres adresses ; `r['dit']` : réponse de son crochet, `r['posees']` : adresses de la machine."""
    r = {'dit': '192.0.2.10', 'posees': ['192.0.2.10', '192.0.2.50']}
    vrai, conf = socle.run, socle.app_conf

    def run(argv, **k):
        if argv[0] == '/x/ctl':
            if r['dit'] is None:
                raise socle.SocleErreur('/x/ctl : adresse inconnue')
            return types.SimpleNamespace(stdout=r['dit'] + '\n', returncode=0)
        if argv[:3] == ['ip', '-j', 'addr']:
            return types.SimpleNamespace(stdout=json.dumps([{'addr_info': [{'local': x} for x in r['posees']]}]), returncode=0)
        return vrai(argv, **k)
    monkeypatch.setattr(socle, 'run', run)
    monkeypatch.setattr(socle, 'app_conf', lambda *a: {**conf(*a), 'SOCLE_SSH_ADRESSE': '/x/ctl socle-ssh-adresse'})
    acces.root_mot_de_passe(MDP, 'admin', socle.CONSOLE)
    return r


def _conf_ssh(s):
    return Path(s.RUN, 'ssh/sshd_config')


def test_ssh_sur_toutes_les_adresses_par_defaut(socle, acces):  # noqa: F811
    acces.root_mot_de_passe(MDP, 'admin', socle.CONSOLE)
    e = acces.ouvrir('1h', True, (), 'admin', socle.CONSOLE)
    assert 'ListenAddress' not in _conf_ssh(socle).read_text() and e['ssh_adresse'] is None and not e['ssh_attente']
    assert ('22', True, []) in acces.ombre and not acces.ssh_suivre()


def test_ssh_limite_a_l_adresse_d_administration(socle, acces, une_adresse):  # noqa: F811
    e = acces.ouvrir('1h', True, ['192.0.2.0/24'], 'admin', socle.CONSOLE)
    assert '\nListenAddress 192.0.2.10\n' in _conf_ssh(socle).read_text() and e['ssh_adresse'] == '192.0.2.10'
    assert ('22', True, ['192.0.2.0/24'], '192.0.2.10') in acces.ombre and not acces.ssh_suivre()


@pytest.mark.parametrize('dit', [None, '', 'bidon', '0.0.0.0', '127.0.0.1', '192.0.2.99', '192.0.2.10 192.0.2.50'])
def test_ssh_refuse_sans_adresse_d_administration(socle, acces, une_adresse, dit):  # noqa: F811
    une_adresse['dit'] = dit
    with pytest.raises(socle.SocleErreur, match='adresse d\'administration inconnue, SSH non ouvert'):
        acces.ouvrir('1h', True, (), 'admin', socle.CONSOLE)
    assert not acces.etat()['ouvert'] and not _conf_ssh(socle).exists() and 'systemctl restart socle-ssh.service' not in commandes(socle)
    assert acces.ouvrir('1h', False, (), 'admin', socle.CONSOLE)['ouvert']        # la console seule n'en dépend pas


def test_ssh_suit_l_adresse_d_administration(socle, acces, une_adresse):  # noqa: F811
    acces.ouvrir('permanent', True, (), 'admin', socle.CONSOLE)
    une_adresse.update(dit='192.0.2.50')
    socle.lances.clear()
    assert acces.ssh_suivre() and acces.etat()['ssh_adresse'] == '192.0.2.50' and 'ListenAddress 192.0.2.50\n' in _conf_ssh(socle).read_text()
    assert 'systemctl restart socle-ssh.service' in commandes(socle) and not any('terminate-user' in x for x in commandes(socle))
    # adresse perdue : sshd arrêté et port fermé, une seule alerte ; l'accès à la console reste
    une_adresse.update(dit=None)
    assert acces.ssh_suivre() and not acces.ssh_suivre() and acces.etat()['ssh_attente'] and acces.etat()['ouvert']
    assert not _conf_ssh(socle).exists() and acces.ombre[-1] == ('22', False, []) and socle.alertes[-1][:2] == ('socle-acces-ssh', 'warning')
    une_adresse.update(dit='192.0.2.10')
    assert acces.ssh_suivre() and not acces.etat()['ssh_attente'] and socle.alertes[-1][:2] == ('socle-acces-ssh', 'ok')
    # redémarrage avant que l'adresse soit connue : la console tout de suite, SSH ensuite
    os.unlink(f'{socle.RUN}/acces.json')
    une_adresse.update(dit=None)
    e = acces.demarrage()
    assert e['ouvert'] and e['ssh_attente'] and acces._garde()['permanent']
    une_adresse.update(dit='192.0.2.10')
    assert acces.ssh_suivre() and acces.etat()['ssh_adresse'] == '192.0.2.10'


def test_pare_feu_limite_a_une_adresse(socle, monkeypatch):  # noqa: F811
    A = socle._acces()
    regles = {'nftables': [{'chain': {'family': 'inet', 'table': 'filtre', 'name': 'entree', 'type': 'filter', 'hook': 'input'}},
                           {'chain': {'family': 'ip6', 'table': 'v6', 'name': 'entree', 'type': 'filter', 'hook': 'input'}}]}
    vu = []
    monkeypatch.setattr(socle, 'run', lambda a, check=True, **k: vu.append(' '.join(a)) or types.SimpleNamespace(stdout=json.dumps(regles)))
    assert A.pare_feu(True, ['198.51.100.0/24', '2001:db8::/64'], '192.0.2.10') == 1
    assert vu[-1].startswith('nft insert rule inet filtre entree ip saddr { 198.51.100.0/24 } ip daddr 192.0.2.10 tcp dport 22 ')
    assert A.pare_feu(True, [], '192.0.2.10') == 1 and ' entree ip daddr 192.0.2.10 tcp dport 22 ' in vu[-1]


def test_unites_acces():
    n = (ICI / 'systemd/nftables.service.d/socle-ssh.conf').read_text()
    assert 'ExecStartPost=-/usr/sbin/socle ssh-parefeu' in n and 'ExecReload=-/usr/sbin/socle ssh-parefeu' in n
    i = (ICI / 'construction/integrer.sh').read_text()
    assert 'nftables.service.d/socle-ssh.conf' in i and 'mask ssh.service ssh.socket' in i and 'ssh_host_*' in i and '/ecran/licences/' in i
    assert '[Install]' not in (ICI / 'systemd/socle-ssh.service').read_text()


# ------------------------------------------------------------------------------------------------ dépannage, installation
@pytest.fixture
def partition(socle, monkeypatch, tmp_path):  # noqa: F811
    """Partition de configuration d'une machine arrêtée : un dossier « monté » par lien de contenu."""
    A = socle._acces()
    disque = tmp_path / 'disque'
    disque.mkdir()

    def run(argv, check=True, **k):
        socle.lances.append(argv)
        if argv[0] == 'mount':
            os.rmdir(argv[-1])
            os.symlink(disque, argv[-1])
        elif argv[0] == 'umount':
            os.unlink(argv[-1])
            os.mkdir(argv[-1])
    monkeypatch.setattr(socle, 'run', run)
    monkeypatch.setattr(A.subprocess, 'run', lambda *a, **k: types.SimpleNamespace(stdout='/dev/sda10\n', returncode=0, stderr=''))
    return disque


def test_depannage_redefinit_root_sans_l_ancien(socle, partition, monkeypatch):  # noqa: F811
    A = socle._acces()
    with pytest.raises(socle.SocleErreur, match='support d'):
        A.root_depannage(MDP)                                       # jamais depuis la machine en service
    monkeypatch.setattr(socle, 'etat_initramfs', lambda: {'secours': '1'})
    s = partition / 'sceaux'
    s.mkdir()
    (s / A.SCEAU).write_text(json.dumps({'empreinte': '$y$j9T$ancienne-empreinte-12345', 'cles': ['ssh-ed25519 X'], 'permanent': {'ssh': True}}))
    assert A.root_depannage(MDP) == {'partition': '/dev/sda10', 'cles_retirees': 1}
    g = json.loads((s / A.SCEAU).read_text())
    assert A._bon(MDP, g['empreinte']) and g['cles'] == [] and g['permanent'] is None and g['depannage']
    # au démarrage suivant de la machine : alerte rouge et journal, une seule fois
    monkeypatch.setattr(A, '_garde', lambda: dict(g))
    monkeypatch.setattr(A, '_garder', lambda d: g.update(d))
    A.alertes()
    assert [a[1] for a in socle.alertes if a[0] == 'socle-root-depannage'] == ['danger']
    A.alertes()
    assert len([a for a in socle.alertes if a[0] == 'socle-root-depannage']) == 1


def test_installation_pose_le_mot_de_passe_sans_alerte(socle, partition):  # noqa: F811
    A = socle._acces()
    A.root_installation('/dev/sda10', MDP)
    g = json.loads((partition / 'sceaux' / A.SCEAU).read_text())
    assert A._bon(MDP, g['empreinte']) and g['depannage'] is None
    with pytest.raises(socle.SocleErreur):
        A.root_installation('/dev/sda10', 'court')


# ------------------------------------------------------------------------------------------------ réinitialisation
@pytest.fixture
def reinit(socle, acces, monkeypatch, tmp_path):  # noqa: F811
    r = types.SimpleNamespace(appels=[], refus='', arrets=[])
    persiste = tmp_path / 'var-appli'
    (persiste / 'sous').mkdir(parents=True)
    (persiste / 'sous/base.sqlite').write_text('données')
    r.persiste = persiste

    def crochet(*a, delai=0):
        r.appels.append(a)
        return (1, r.refus) if r.refus and a[0] == 'pret' else (0, '')
    monkeypatch.setattr(acces, '_crochet', crochet)
    monkeypatch.setattr(socle, 'config_sauver', lambda m: {'resultat': 'ok', 'detail': m})
    monkeypatch.setattr(socle, 'console_arret', lambda q, par: r.arrets.append(q))
    vrai = socle.app_conf
    monkeypatch.setattr(socle, 'app_conf', lambda: dict(vrai(), SOCLE_PERSISTE=str(persiste)))
    return r


def test_reinit_refusee_par_l_appli_ou_sans_sauvegarde(socle, acces, reinit, monkeypatch):  # noqa: F811
    reinit.refus = 'nœud actif du cluster'
    with pytest.raises(socle.SocleErreur, match='nœud actif'):
        acces.reinitialiser('donnees', 'admin', socle.CONSOLE)
    reinit.refus = ''
    monkeypatch.setattr(socle, 'config_sauver', lambda m: {'resultat': 'échec', 'detail': 'disque plein'})
    with pytest.raises(socle.SocleErreur, match='disque plein'):
        acces.reinitialiser('reglages', 'admin', socle.CONSOLE)
    with pytest.raises(socle.SocleErreur):
        acces.reinitialiser('tout', 'admin', socle.CONSOLE)
    with pytest.raises(socle.SocleErreur):
        acces.reinitialiser('donnees', 'admin')
    assert not reinit.arrets and acces.reinit_appliquer() == {'resultat': 'rien à faire'}


@pytest.mark.parametrize('choix', ['reglages', 'donnees'])
def test_reinit_au_demarrage_suivant(socle, acces, reinit, choix):  # noqa: F811
    acces.root_mot_de_passe(MDP, 'admin', socle.CONSOLE)
    assert acces.reinitialiser(choix, 'admin', socle.CONSOLE)['redemarrage'] and reinit.arrets == ['reboot']
    assert (reinit.persiste / 'sous/base.sqlite').exists() and socle.config_courante()['n']        # rien avant le redémarrage
    assert acces.reinit_appliquer() == {'resultat': 'fait', 'choix': choix}
    assert (reinit.persiste / 'sous').exists() == (choix == 'reglages')
    assert ('appliquer', choix) in reinit.appels
    assert socle.config_courante()['etat'] == 'aucune' and not acces._garde()['empreinte'] and not acces._garde()['permanent']
    assert Path(socle.CONF, 'avant-reinit').exists() == (choix == 'reglages')
    assert acces.reinit_appliquer() == {'resultat': 'rien à faire'}
    acces.alertes()
    acces.alertes()
    assert len([a for a in socle.alertes if a[0] == 'socle-reinit']) == 1


def test_reinit_ne_franchit_pas_un_montage(acces, tmp_path, monkeypatch):
    d = tmp_path / 'd'
    (d / 'volume/clients').mkdir(parents=True)
    (d / 'volume/clients/fichier').write_text('client')
    (d / 'base').write_text('x')
    dehors = tmp_path / 'dehors'
    dehors.mkdir()
    (dehors / 'garde').write_text('x')
    os.symlink(dehors, d / 'lien')
    monkeypatch.setattr(acces, '_montages', lambda: {str(d / 'volume')})
    acces.vider(str(d))
    assert (d / 'volume/clients/fichier').read_text() == 'client' and (dehors / 'garde').exists()
    assert not (d / 'base').exists() and not (d / 'lien').is_symlink()


def test_reinit_incomplete_rejouee(socle, acces, reinit, monkeypatch):  # noqa: F811
    acces.reinitialiser('reglages', 'admin', socle.CONSOLE)
    monkeypatch.setattr(acces, '_crochet', lambda *a, **k: (1, 'base verrouillée'))
    assert acces.reinit_appliquer()['resultat'] == 'incomplet' and Path(socle.CONF, 'reinit.json').exists()
    monkeypatch.setattr(acces, '_crochet', lambda *a, **k: (0, ''))
    assert acces.reinit_appliquer()['resultat'] == 'fait'


def test_reinit_sans_disque_de_donnees_rien_efface(socle, acces, reinit, monkeypatch):  # noqa: F811
    acces.reinitialiser('donnees', 'admin', socle.CONSOLE)
    monkeypatch.setattr(socle.os.path, 'ismount', lambda p: p == socle.CONF)
    with pytest.raises(socle.SocleErreur, match='rien n'):
        acces.reinit_appliquer()
    assert (reinit.persiste / 'sous/base.sqlite').exists()


def test_ecran_reinit_mot_de_passe_et_nom(socle, acces, monkeypatch):  # noqa: F811
    vu = []
    monkeypatch.setattr(acces, 'reinitialiser', lambda c, q, k: vu.append(c))
    monkeypatch.setattr(charger_ui().time, 'sleep', lambda n: None)
    for suite, attendu in ((['1', 'bon-mot-de-passe', 'autre-nom', 'ENTREE'], []), (['Q'], []),
                           (['2', 'bon-mot-de-passe', 'noeud-01a'], ['donnees'])):
        vu.clear()
        _, c = console(socle, suite)
        c.compte = 'admin'
        c.ecran_reinit()
        assert vu == attendu
    _, c = console(socle, ['1', 'mauvais-mot-de-passe', 'noeud-01a'])
    c.compte = 'admin'
    vu.clear()
    with pytest.raises(socle.SocleErreur):
        c.ecran_reinit()
    assert not vu


# ------------------------------------------------------------------------------------------------ étapes
def unites(**k):
    base = {'local-fs.target': 'active', 'network-pre.target': 'active', 'network-online.target': 'active', 'a.service': 'active',
            'socle-sain.service': 'inactive', 'socle-reinit.service': 'inactive'}
    base.update({n.replace('_', '-').replace('--', '.'): v for n, v in k.items()})
    return {n: {'Id': n, 'LoadState': 'loaded', 'ActiveState': v, 'Result': 'exit-code' if v == 'failed' else 'success', 'ExecMainStatus': '1',
                'NRestarts': '0', 'Job': '0', 'SubState': ''} for n, v in base.items()}


@pytest.mark.parametrize('etat,code,echec', [
    ({'local_fs--target': 'inactive'}, '01', None), ({'socle_reinit--service': 'activating'}, '07', None),
    ({'network_pre--target': 'inactive'}, '03', None), ({'network_online--target': 'inactive', 'a--service': 'activating'}, '04', None),
    ({'a--service': 'activating'}, '05', None), ({}, '05', None), ({'a--service': 'failed'}, '05', 'a.service'),
    ({'socle_sain--service': 'failed'}, '05', 'socle-sain.service'), ({'socle_sain--service': 'active'}, '06', None)])
def test_etapes_reelles(socle, monkeypatch, etat, code, echec):  # noqa: F811
    E = socle._etapes()
    monkeypatch.setattr(E, 'unites', lambda n: unites(**etat))
    monkeypatch.setattr(E, '_services', lambda s: ['a.service'])
    e = E.demarrage(socle)
    assert (e['code'], e['echec']) == (code, echec) and (e['part'] == 1.0) == (code == '06')


def test_suivre_cent_pour_cent_seulement_quand_l_appli_repond(socle, monkeypatch):  # noqa: F811
    E = socle._etapes()
    suite = iter([{}, {'a--service': 'activating'}, {'socle_sain--service': 'active'}])
    monkeypatch.setattr(E, 'unites', lambda n: unites(**next(suite)))
    monkeypatch.setattr(E, '_services', lambda s: ['a.service'])
    monkeypatch.setattr(E.time, 'sleep', lambda n: None)
    vu = []
    monkeypatch.setattr(E, '_plymouth', lambda *a: vu.append(a[-1]))
    assert E.suivre(socle) == 0
    parts = [int(x[-3:]) for x in vu if x.startswith('--status')]
    assert parts == sorted(parts) and parts[-1] == 100 and all(p < 100 for p in parts[:-1]) and vu[-1] == '--retain-splash'


def test_suivre_etape_bloquee_rend_l_ecran(socle, monkeypatch):  # noqa: F811
    E = socle._etapes()
    h = [0.0]
    monkeypatch.setattr(E, 'unites', lambda n: unites())
    monkeypatch.setattr(E, '_services', lambda s: ['a.service'])
    monkeypatch.setattr(E.time, 'monotonic', lambda: h[0])
    monkeypatch.setattr(E.time, 'sleep', lambda n: h.__setitem__(0, h[0] + 30))
    vu = []
    monkeypatch.setattr(E, '_plymouth', lambda *a: vu.append(a))
    E.suivre(socle)
    assert vu[-1] == ('quit', '--retain-splash') and E.lire(socle)['bloque'] is True


def test_panne_en_clair(socle):  # noqa: F811
    E = socle._etapes()
    for ligne, mot in (('bind: Address already in use', 'port'), ('OSError: No space left on device', 'place'), ('sqlite3: database disk image is malformed', 'base')):
        fr, en = E.expliquer('kyslog.service', {'Result': 'exit-code', 'ExecMainStatus': '1'}, [ligne])
        assert mot in fr and fr.startswith('Le service kyslog') and en.startswith('Service kyslog')
    assert 'code 3' in E.expliquer('x.service', {'Result': 'exit-code', 'ExecMainStatus': '3'}, [])[0]


def test_console_panne_affichee(socle, monkeypatch):  # noqa: F811
    E = socle._etapes()
    monkeypatch.setattr(E, 'demarrage', lambda s: {'code': '05', 'part': .6, 'echec': 'a.service', 'attend': []})
    monkeypatch.setattr(E, 'panne', lambda s, u: {'unite': u, 'fr': 'Le service a n\'a pas démarré : le port est déjà utilisé', 'en': 'x', 'lignes': ['bind']})
    _, c = console(socle, ['ENTREE'])
    c.accueil()
    assert 'le port est déjà utilisé' in c.e.texte() and 'bind' in c.e.texte()


# ------------------------------------------------------------------------------------------------ écran graphique
@pytest.fixture
def graphique():
    sys.path.insert(0, str(ICI / 'bin'))
    import socle_ecran
    return socle_ecran


class FauxTampon:
    def __init__(self, l, h):
        self.l, self.h, self.fd, self.vues = l, h, os.open(os.devnull, os.O_RDWR), []

    def montrer(self, b):
        self.vues.append(bytes(b))

    def fermer(self):
        os.close(self.fd)


def test_sans_carte_graphique_ecran_texte(socle, graphique, monkeypatch, tmp_path):  # noqa: F811
    monkeypatch.setattr(graphique, 'FB', str(tmp_path / 'absent'))
    assert graphique.ouvrir({'SOCLE_APP': 'essai'}) is None
    faux = tmp_path / 'fichier'                                    # tampon qui ne répond pas aux ioctl
    faux.write_bytes(b'x' * 100)
    monkeypatch.setattr(graphique, 'FB', str(faux))
    assert graphique.ouvrir({'SOCLE_APP': 'essai'}) is None
    ui = charger_ui()
    monkeypatch.setattr(ui, 'EcranCurses', lambda t: 'texte')
    assert ui._ecran(socle) == 'texte'


def test_plantage_de_l_ecran_repasse_en_texte(socle, graphique, monkeypatch):  # noqa: F811
    ui = charger_ui()

    class Casse(Faux):
        def accueil(self, a):
            raise RuntimeError('peinture')

        def fin(self, texte=False):
            self.texte_rendu = getattr(self, 'texte_rendu', False) or texte
    e = Casse([])
    monkeypatch.setattr(ui, '_ecran', lambda s: e)
    monkeypatch.setattr(ui, '_attendre_plymouth', lambda: None)
    monkeypatch.setattr(ui.os, 'dup2', lambda a, b: None)
    monkeypatch.setattr(ui.signal, 'signal', lambda *a: None)
    monkeypatch.setattr(ui.time, 'sleep', lambda n: None)
    monkeypatch.setattr(ui.Console, 'accueil', lambda self: self.e.accueil({}))
    monkeypatch.setattr(socle, 'console_integree', lambda: True)
    assert ui.main(socle) == 0 and e.texte_rendu and Path(socle.RUN, 'ecran-en-panne').exists()
    monkeypatch.undo()


@pytest.mark.parametrize('l,h', [(640, 480), (800, 600), (1024, 768), (1920, 1080), (3840, 2160)])
def test_dessins_a_toutes_les_resolutions(graphique, l, h):
    p = graphique.Polices(str(ICI / 'ecran/polices.bin'))
    d = graphique.Dessin(l, h, {'app': 'kstore-vcenter', 'couleur': (0x29, 0x98, 0x8e), 'image': None}, p)
    long = 'mot ' * 200
    d.page('Titre très long ' * 10, [long, '!' + long] * 30, 'pied', 2)
    d.page('Mot de passe', ['ligne'], '', None, 'Saisie : ' + '•' * 256)
    d.progression({'app': 'kstore', 'version': '0.0.1-alpha', 'titre': long, 'erreur': True, 'part': .5, 'lignes': [long] * 30, 'aide': 'aide'})
    assert len(d.t.b) == l * h * 4


def test_changement_de_resolution(graphique, monkeypatch):
    monkeypatch.setattr(graphique, 'Clavier', lambda fd: types.SimpleNamespace(rendre=lambda: None))
    p = graphique.Polices(str(ICI / 'ecran/polices.bin'))
    e = graphique.EcranGraphique({'app': 'x', 'couleur': (1, 2, 3), 'image': None}, p, FauxTampon(1024, 768), os.open(os.devnull, os.O_RDWR))
    neuf = FauxTampon(800, 600)
    monkeypatch.setattr(e, '_devant', lambda: True)
    monkeypatch.setattr(e, '_taille_changee', lambda: True)
    monkeypatch.setattr(graphique, 'Tampon', lambda: neuf)
    e.page('T', ['l'])
    assert e.fb is neuf and len(neuf.vues[-1]) == 800 * 600 * 4


@pytest.mark.parametrize('c', ['#3fa7ba', '#509ed5', '#e5864b', '#dcaf31', '#95b13b', '#8288de', '#000000', '#ffffff'])
def test_texte_lisible_sur_la_couleur(graphique, c):
    v = graphique.couleur(c)
    assert graphique.contraste(graphique.lisible(v), v) >= 4.5


def test_couleur_invalide(graphique):
    assert graphique.couleur('rouge') == graphique.DEFAUT == graphique.couleur(None)


def test_theme_complet():
    d = ICI / 'ecran/theme'
    sys.path.insert(0, str(ICI / 'bin'))
    import socle_etapes
    for c in socle_etapes.ETAPES:
        for l in ('fr', 'en'):
            b = (d / f'etape-{l}{c}.png').read_bytes()
            assert b[:8] == b'\x89PNG\r\n\x1a\n' and struct.unpack('>I', b[16:20])[0] <= 1024
    assert set(socle_etapes.PART) == set(socle_etapes.ETAPES)
