# SPDX-License-Identifier: AGPL-3.0-or-later
"""Accès système : mot de passe root de la machine, shell à la console et SSH pour une durée ; réinitialisation de l'appliance.

Un seul compte (root), un mot de passe, une durée, un journal. Modèle : ESXi (compte root, menu de la console protégé par son mot de passe,
ESXi Shell et SSH fermés par défaut et ouverts pour une durée).
- Le mot de passe root ouvre le menu de la console en permanence. Le shell et SSH, seulement quand l'accès système est ouvert.
- Seule l'empreinte (yescrypt, crypt(5)) est gardée, sur la partition de configuration, avec les clés SSH autorisées et l'ouverture « jusqu'à
  désactivation » : état scellé de root, hors de portée du service de l'appli, conservé d'une version à l'autre, jamais exporté.
- Fermé : /etc/shadow n'a pas d'empreinte pour root, sshd ne tourne pas, le port 22 n'est pas ouvert.
- Fin de la durée ou fermeture demandée : plus de nouvelle connexion, sessions coupées (SSH et console). « Fermé » n'est annoncé qu'une fois
  vérifié qu'aucun de leurs processus ne reste.
- Auteur écrit dans l'audit : celui dont root a vérifié la confirmation (mot de passe commun : « nom transmis par l'application »). Fermer n'en demande pas ; l'audit dit alors « auteur non vérifié ».
- Ce qui est changé à la main sous / est en RAM et disparaît au redémarrage ; dit à chaque connexion.

S = module socle (socle.py), posé par socle._acces().
"""
from __future__ import annotations

import contextlib
import ctypes
import glob
import hmac
import ipaddress
import json
import os
import re
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import time

S = None
SCEAU = 'acces-systeme'
MDP_MIN, MDP_MAX = 12, 256               # règle commune des appliances (ksocle)
DUREES = {'1h': 3600, '8h': 8 * 3600, 'permanent': 0}
CLES_MAX, RESEAUX_MAX = 32, 16
CLE_RE = re.compile(r'(ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|ssh-rsa) ([A-Za-z0-9+/]{60,4000}={0,3})(?: ([^\x00-\x1f\x7f]{0,120}))?')
UNITE = 'socle-ssh.service'
SSH, CONSOLES = (UNITE,), ('system-getty.slice/*', 'system-serial*getty.slice/*')      # groupes de contrôle, sous S.CGROUPES
MARQUE = 'socle-ssh'                     # commentaire des règles de pare-feu
REINIT = ('reglages', 'donnees')


def _ram() -> str:
    return f'{S.RUN}/acces.json'


def _auteur(confirmation, action: str, auteur: str) -> str:
    """Nom écrit dans l'audit de root. L'auteur donné par l'appelant ne vaut que pour la console et la ligne de commande (déjà root)."""
    qui = S.confirmer(confirmation, action)
    return S.qui_ecrit(auteur if confirmation is S.CONSOLE else qui)


# ---------------------------------------------------------------------------------------------- état gardé
def _garde() -> dict:
    """{'empreinte', 'cles', 'permanent': {'ssh', 'reseaux', 'par', 'depuis'} ou None, 'depannage': date ou None}"""
    try:
        d = json.loads(S.sceau_lire(SCEAU) or b'{}')
    except ValueError:
        d = {}
    d = d if isinstance(d, dict) else {}
    p = d.get('permanent') if isinstance(d.get('permanent'), dict) else None
    e = d.get('empreinte')
    return {'empreinte': e if isinstance(e, str) and re.fullmatch(r'\$[A-Za-z0-9./$=,]{20,200}', e) else None,
            'cles': [c for c in d.get('cles') or [] if isinstance(c, str) and CLE_RE.fullmatch(c)][:CLES_MAX],
            'permanent': p, 'depannage': d.get('depannage') if isinstance(d.get('depannage'), int) else None}


def _garder(d: dict):
    if not S.sceller(SCEAU, json.dumps(d, ensure_ascii=False, sort_keys=True).encode()):
        raise S.SocleErreur('partition de configuration absente : accès système non enregistré')


def _courant() -> dict:
    """Ouverture en cours (RAM) ; une durée écoulée compte comme fermée, même si sa minuterie a été perdue."""
    try:
        d = json.loads(S.lire(_ram(), '{}') or '{}')
    except ValueError:
        d = {}
    ouvert = bool(d.get('ouvert')) and (not d.get('fin') or d['fin'] > time.time())
    return dict(d, ouvert=ouvert, vu=bool(d.get('vu')))


def ouvert_depuis_demarrage() -> bool:
    """Un shell a pu changer ce qui tourne : seul un redémarrage complet l'efface."""
    return _courant()['vu']


def etat() -> dict:
    g, c = _garde(), _courant()
    return {'mot_de_passe': bool(g['empreinte']), 'ouvert': c['ouvert'], 'ssh': bool(c['ouvert'] and c.get('ssh')),
            'ssh_attente': bool(c['ouvert'] and c.get('attente')), 'ssh_adresse': c.get('adresse') if c['ouvert'] else None,
            'permanent': bool(c['ouvert'] and not c.get('fin')), 'fin': c.get('fin') if c['ouvert'] else None,
            'depuis': c.get('depuis') if c['ouvert'] else None, 'par': c.get('par') if c['ouvert'] else None,
            'reseaux': c.get('reseaux') or [] if c['ouvert'] else [], 'cles': [_decrire(x) for x in g['cles']],
            'root_par_depannage': g['depannage'], 'durees': list(DUREES)}


# ---------------------------------------------------------------------------------------------- mot de passe root
def _libcrypt():
    c = ctypes.CDLL('libcrypt.so.1', use_errno=True)
    c.crypt.restype = c.crypt_gensalt.restype = ctypes.c_char_p
    c.crypt.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    c.crypt_gensalt.argtypes = [ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p, ctypes.c_int]
    return c


def empreinte(secret: str) -> str:
    c = _libcrypt()
    sel = c.crypt_gensalt(b'$y$', 0, None, 0)
    h = c.crypt(secret.encode(), sel) if sel else None
    if not h or not h.startswith(b'$y$'):
        raise S.SocleErreur('empreinte du mot de passe impossible (libcrypt)')
    return h.decode()


def _bon(secret: str, attendu: str | None) -> bool:
    """Même temps de calcul quand aucun mot de passe n'est défini."""
    ref = attendu or '$y$j9T$aaaaaaaaaaaaaaaaaaaaaa$' + 'a' * 43
    h = _libcrypt().crypt(secret.encode(), ref.encode()) or b''
    return bool(attendu) and hmac.compare_digest(h, ref.encode())


def controler_secret(secret) -> str:
    if not isinstance(secret, str) or not MDP_MIN <= len(secret) <= MDP_MAX or any(ord(c) < 32 or ord(c) == 127 for c in secret):
        raise S.SocleErreur(f'mot de passe root : {MDP_MIN} à {MDP_MAX} caractères, sur une ligne')
    return secret


def root_verifier(secret: str) -> bool:
    """Connexion « root » de la console ; les limites d'échecs sont celles de console_connexion."""
    return isinstance(secret, str) and len(secret) <= MDP_MAX and _bon(secret, _garde()['empreinte'])


def root_mot_de_passe(secret: str, auteur: str = '?', confirmation=None) -> dict:
    """Défini ou changé par l'administrateur (interface, menu) ou à la mise en service. L'ancien n'est pas demandé : l'oubli se règle ainsi."""
    auteur = _auteur(confirmation, 'mot de passe root', auteur)
    controler_secret(secret)
    g = _garde()
    _garder(dict(g, empreinte=empreinte(secret), depannage=None))
    if _courant()['ouvert']:
        _ombre(_garde()['empreinte'])
    S.console_audit(auteur, 'mot de passe root changé' if g['empreinte'] else 'mot de passe root défini')
    return etat()


def _ombre(h: str | None):
    """Empreinte de root dans /etc/shadow (en RAM) : présente seulement quand l'accès est ouvert."""
    # par l'entrée standard : une ligne de commande est lisible par le compte de l'appli
    p = subprocess.run(['chpasswd', '-e'], input=f'root:{h or "!*"}\n', capture_output=True, text=True, timeout=30)
    if p.returncode:
        raise S.SocleErreur(f'compte root non modifié : {p.stderr.strip()[:200]}')


# ---------------------------------------------------------------------------------------------- clés SSH
def _decrire(cle: str) -> dict:
    import base64
    import hashlib
    t, b, c = CLE_RE.fullmatch(cle).groups()
    try:
        e = base64.b64encode(hashlib.sha256(base64.b64decode(b + '=' * (-len(b) % 4))).digest()).decode().rstrip('=')
    except ValueError:
        e = '?'
    return {'type': t, 'empreinte': f'SHA256:{e}', 'commentaire': c or ''}


def cles_definir(cles: list[str], auteur: str = '?', confirmation=None) -> dict:
    """Liste complète des clés publiques autorisées pour root. Aucune option (« command= », « from= ») n'est acceptée."""
    auteur = _auteur(confirmation, 'clés SSH', auteur)
    propres = [' '.join(str(c).split()) for c in cles if str(c).strip()]
    if len(propres) > CLES_MAX:
        raise S.SocleErreur(f'clés SSH : {CLES_MAX} au plus')
    for c in propres:
        if not CLE_RE.fullmatch(c):
            raise S.SocleErreur('clé SSH refusée : une clé publique par ligne (ed25519, ecdsa ou rsa), sans option')
        with tempfile.NamedTemporaryFile('w', dir=S.RUN, suffix='.pub') as f:
            f.write(c + '\n')
            f.flush()
            p = subprocess.run(['ssh-keygen', '-l', '-f', f.name], capture_output=True, text=True, timeout=10)
        if p.returncode or (c.startswith('ssh-rsa') and int((p.stdout.split() or ['0'])[0]) < 3072):
            raise S.SocleErreur('clé SSH refusée : illisible, ou RSA de moins de 3072 bits')
    propres = list(dict.fromkeys(propres))
    _garder(dict(_garde(), cles=propres))
    if _courant().get('ssh'):
        _ecrire_ssh(_courant().get('reseaux') or [])
    S.console_audit(auteur, 'clés SSH de root changées', {'cles': [_decrire(c)['empreinte'] for c in propres]})
    return etat()


# ---------------------------------------------------------------------------------------------- SSH
def _reseaux(l) -> list[str]:
    out = []
    for x in l or []:
        try:
            out.append(str(ipaddress.ip_network(str(x).strip(), strict=False)))
        except ValueError:
            raise S.SocleErreur(f'réseau autorisé invalide : {str(x)[:60]}') from None
    if len(out) > RESEAUX_MAX:
        raise S.SocleErreur(f'réseaux autorisés : {RESEAUX_MAX} au plus')
    return list(dict.fromkeys(out))


def _cle_hote() -> str:
    """Clé d'hôte propre à la machine : créée au premier usage, gardée sur le disque de données. L'image n'en contient aucune."""
    d = S._etat('ssh')
    p = f'{d}/ssh_host_ed25519_key'
    if S._lire_ordinaire(p) is None:
        os.makedirs(d, mode=0o700, exist_ok=True)
        for x in (p, p + '.pub'):
            if os.path.lexists(x):
                os.unlink(x)
        S.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', '', '-f', p])
    os.chmod(p, 0o600)
    return p


def adresse_ssh() -> str | None:
    """None : sshd écoute sur toutes les adresses (cas courant). Une appli qui sert elle-même le port 22 sur d'autres adresses déclare
    SOCLE_SSH_ADRESSE dans app.conf : commande qui rend l'adresse d'administration. SocleErreur si cette adresse est inconnue ou n'est pas
    posée sur la machine : sshd ne s'ouvre alors pas."""
    cmd = S.app_conf().get('SOCLE_SSH_ADRESSE')
    if not cmd:
        return None
    try:
        dit = S.run(shlex.split(cmd), timeout=20).stdout.strip()
        a = ipaddress.ip_address(dit)
        if a.is_unspecified or a.is_loopback or a.is_multicast or a.is_link_local:
            raise ValueError(dit)
        posees = {i.get('local') for x in json.loads(S.run(['ip', '-j', 'addr', 'show'], timeout=10).stdout or '[]') for i in x.get('addr_info') or []}
        if str(a) not in posees:
            raise ValueError(f'{a} n\'est pas posée sur la machine')
    except Exception as x:
        raise S.SocleErreur(f'adresse d\'administration inconnue, SSH non ouvert ({S._court(str(x)) or "aucune adresse"})') from None
    return str(a)


def _ecrire_ssh(reseaux: list[str], adresse: str | None = None):
    d = f'{S.RUN}/ssh'
    os.makedirs(d, mode=0o700, exist_ok=True)
    g = _garde()
    S.ecrire_atomique(f'{d}/authorized_keys', ''.join(c + '\n' for c in g['cles']), 0o600)
    qui = ' '.join(f'root@{r}' for r in reseaux) or 'root'
    S.ecrire_atomique(f'{d}/sshd_config', f"""# écrit par le socle à chaque ouverture de l'accès SSH
Port 22
{f'ListenAddress {adresse}' if adresse else '# toutes les adresses de la machine'}
HostKey {_cle_hote()}
PidFile none
AllowUsers {qui}
PermitRootLogin yes
AuthorizedKeysFile {d}/authorized_keys
PasswordAuthentication yes
KbdInteractiveAuthentication no
PermitEmptyPasswords no
UsePAM yes
MaxAuthTries 3
MaxSessions 4
LoginGraceTime 30
MaxStartups 5:50:10
PerSourcePenalties authfail:30s noauth:10s max:10m
ClientAliveInterval 60
ClientAliveCountMax 3
AllowTcpForwarding no
AllowStreamLocalForwarding no
AllowAgentForwarding no
PermitTunnel no
X11Forwarding no
PermitUserEnvironment no
PermitUserRC no
PrintMotd no
SyslogFacility AUTHPRIV
LogLevel VERBOSE
Subsystem sftp internal-sftp -l INFO -f AUTHPRIV
""", 0o600)
    # exigé par sshd même pour contrôler sa configuration ; systemd l'efface à chaque arrêt du service (RuntimeDirectory=)
    S.run(['install', '-d', '-m', '0755', '/run/sshd'])
    S.run(['/usr/sbin/sshd', '-t', '-f', f'{d}/sshd_config'])


def pare_feu(ouvrir: bool, reseaux: list[str] | None = None, adresse: str | None = None) -> int:
    """Port 22 dans chaque chaîne d'entrée filtrante déjà en place : dans nftables un refus d'une autre table l'emporterait sur une table à
    nous. Rappelé quand l'appli recharge ses règles (« socle ssh-parefeu »). `adresse` : destination acceptée, toutes sinon. Rend le nombre
    de chaînes ouvertes."""
    try:
        j = json.loads(S.run(['nft', '-j', '-a', 'list', 'ruleset'], check=False).stdout or '{}').get('nftables', [])
    except (ValueError, OSError):
        return 0
    for r in (x['rule'] for x in j if 'rule' in x):
        if r.get('comment') == MARQUE:
            S.run(['nft', 'delete', 'rule', r['family'], r['table'], r['chain'], 'handle', str(r['handle'])], check=False)
    if not ouvrir:
        return 0
    v4 = [r for r in reseaux or [] if ':' not in r]
    v6 = [r for r in reseaux or [] if ':' in r]
    n = 0
    for c in (x['chain'] for x in j if 'chain' in x):
        if c.get('type') != 'filter' or c.get('hook') != 'input' or c['family'] not in ('inet', 'ip', 'ip6'):
            continue
        regles = [[]] if not reseaux else [[f, 'saddr', '{ ' + ', '.join(l) + ' }'] for f, l in (('ip', v4), ('ip6', v6)) if l]
        for r in regles:
            if adresse:
                famille = 'ip6' if ':' in adresse else 'ip'
                if r and r[0] != famille:
                    continue                              # réseau de l'autre famille : aucun paquet ne peut correspondre
                r = [*r, famille, 'daddr', adresse]
            if r and c['family'] not in ('inet', r[0]):
                continue
            S.run(['nft', 'insert', 'rule', c['family'], c['table'], c['name'], *r, 'tcp', 'dport', '22', 'ct', 'state', 'new', 'counter',
                   'accept', 'comment', f'"{MARQUE}"'])
            n += 1
    return n


def ssh_parefeu() -> int:
    c = _courant()
    return pare_feu(bool(c['ouvert'] and c.get('ssh') and not c.get('attente')), c.get('reseaux') or [], c.get('adresse'))


# ---------------------------------------------------------------------------------------------- ouvrir, fermer
def _lancer_ssh(o: dict, adresse: str | None):
    _ecrire_ssh(o['reseaux'], adresse)
    pare_feu(True, o['reseaux'], adresse)
    S.run(['systemctl', 'restart', UNITE])


def _noter(o: dict):
    S.ecrire_atomique(_ram(), json.dumps(dict(o, ouvert=True, vu=True), ensure_ascii=False), 0o600)


def _appliquer(o: dict, attendre: bool = False):
    """Ouvre pour de bon ; en cas d'échec tout est refermé. `attendre` (démarrage) : adresse d'administration pas encore connue, la console
    s'ouvre et SSH suivra (ssh_suivre)."""
    try:
        adresse = None
        if o['ssh']:
            try:
                adresse = adresse_ssh()
            except S.SocleErreur as x:
                if not attendre:
                    raise
                o = dict(o, attente=True)
                _alerte_attente(str(x))
        if adresse:
            o = dict(o, adresse=adresse)
        _ombre(_garde()['empreinte'])
        S.run(['systemctl', 'start', 'auditd.service'], check=False)         # commandes de root journalisées (pam_tty_audit → auditd → syslog)
        _noter(o)
        if o['ssh'] and not o.get('attente'):
            _lancer_ssh(o, adresse)
        else:
            _fermer_ssh()
            if _couper_sessions(SSH):
                raise S.SocleErreur('des sessions SSH restent ouvertes')
        S.run(['systemctl', 'stop', 'socle-acces-fin.timer'], check=False)
        if o['fin']:
            S.run(['systemd-run', f'--on-active={max(1, int(o["fin"] - time.time()))}', '--unit=socle-acces-fin', '--collect',
                   sys.executable, f'{S.LIB}/socle.py', 'acces-fermer', '--expire'])
    except Exception as x:
        _refermer()
        raise S.SocleErreur(f'accès système non ouvert : {S._court(str(x))}') from None


def ouvrir(duree: str, ssh: bool, reseaux=(), auteur: str = '?', confirmation=None) -> dict:
    """Shell à la console, et SSH si demandé. « permanent » : jusqu'à désactivation, redémarrages compris."""
    if duree not in DUREES:
        raise S.SocleErreur('durée : 1h, 8h ou permanent')
    auteur = _auteur(confirmation, 'accès système', auteur)
    g, r = _garde(), _reseaux(reseaux)
    if not g['empreinte']:
        raise S.SocleErreur('définir d\'abord le mot de passe root')
    t = int(time.time())
    o = {'ssh': bool(ssh), 'reseaux': r, 'par': auteur, 'depuis': t, 'fin': t + DUREES[duree] if DUREES[duree] else None}
    permanent = None if o['fin'] else {'ssh': o['ssh'], 'reseaux': r, 'par': auteur, 'depuis': t}
    _appliquer(o)
    try:
        if g['permanent'] != permanent:
            _garder(dict(g, permanent=permanent))
    except S.SocleErreur:
        _refermer()
        raise
    quoi = 'console et SSH' if ssh else 'console'
    S.console_audit(auteur, f'accès système ouvert ({quoi}, {duree})', {'reseaux': r} if r else None)
    S.alerte('socle-acces', 'warning', f'accès système ouvert par {auteur} : {quoi}, ' +
             (f'jusqu\'à {time.strftime("%H:%M", time.localtime(o["fin"]))}' if o['fin'] else 'jusqu\'à désactivation'), delai=10)
    return etat()


def _alerte_attente(raison: str):
    S.alerte('socle-acces-ssh', 'warning', f'{raison} ; nouvel essai toutes les 5 minutes, la console reste ouverte', delai=10)


def ssh_suivre() -> bool:
    """Contrôle de 5 min, quand SSH est limité à l'adresse d'administration : sshd garde l'adresse de son lancement, il est relancé si elle a
    changé (sessions ouvertes gardées), arrêté si elle n'est plus connue. Vrai si quelque chose a changé."""
    c = _courant()
    if not (c['ouvert'] and c.get('ssh') and (c.get('adresse') or c.get('attente'))):
        return False
    o = {k: v for k, v in c.items() if k not in ('ouvert', 'vu', 'attente', 'adresse')}
    try:
        a = adresse_ssh()
    except S.SocleErreur as x:
        if c.get('attente'):
            return False
        _fermer_ssh()
        _noter(dict(o, attente=True))
        _alerte_attente(str(x))
        return True
    if a and a == c.get('adresse'):
        return False
    try:
        _lancer_ssh(o, a)
    except Exception as x:
        _fermer_ssh()
        _noter(dict(o, attente=True))
        _alerte_attente(f'SSH non ouvert : {S._court(str(x))}')
        return True
    _noter(dict(o, adresse=a) if a else o)
    S.journal(f'accès SSH : écoute sur {a or "toutes les adresses"}')
    S.alerte('socle-acces-ssh', 'ok', f'accès SSH ouvert sur {a or "toutes les adresses"}', delai=10)
    return True


def _fermer_ssh():
    S.run(['systemctl', 'stop', UNITE], check=False)
    with contextlib.suppress(Exception):
        pare_feu(False)
    S.effacer_dossier(f'{S.RUN}/ssh')


def _sessions(groupes) -> list[int]:
    """Processus des sessions de root, relevés dans les groupes de contrôle : ni pam_systemd ni logind ne les connaissent ici. Le menu de la
    console, ses commandes et l'invite de connexion n'en sont pas."""
    vus = []
    for g in groupes:
        for d in glob.glob(f'{S.CGROUPES}/{g}'):
            for ici, _, _ in os.walk(d):
                with contextlib.suppress(OSError), open(f'{ici}/cgroup.procs') as f:
                    vus += [p for p in map(int, f.read().split()) if p != os.getpid() and (g == UNITE or not _menu(p))]
    return vus


def _menu(pid: int, proc: str = '/proc') -> bool:
    """Le processus lancé par systemd dont celui-ci descend est le menu ou l'invite. Shell ouvert : c'est « login », qui les a remplacés."""
    try:
        while True:
            with open(f'{proc}/{pid}/stat') as f:
                nom, suite = f.read().split('(', 1)[1].rsplit(')', 1)
            parent = int(suite.split()[1])
            if parent <= 1:
                break
            pid = parent
        with open(f'{proc}/{pid}/cmdline', 'rb') as f:
            a = f.read().split(b'\0')
    except (OSError, IndexError):
        return False
    return nom == 'agetty' or (b'/usr/sbin/socle' in a and b'console' in a)


def _couper_sessions(groupes=None) -> int:
    """Tue les sessions jusqu'à ce qu'il n'en reste plus ; rend ce qui reste après 5 s. Appelé depuis l'une d'elles : va quand même au bout."""
    if not os.path.isdir(S.CGROUPES):
        raise S.SocleErreur('sessions de root non contrôlées : groupes de contrôle illisibles')
    groupes = groupes or SSH + CONSOLES
    with contextlib.suppress(ValueError):                 # ValueError : hors du fil principal (moteur root), qui n'est dans aucune session
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
    fin = time.monotonic() + 5
    while True:
        reste = _sessions(groupes)
        if not reste or time.monotonic() > fin:
            return len(reste)
        for p in reste:
            with contextlib.suppress(OSError):
                os.kill(p, signal.SIGKILL)
        time.sleep(0.05)


def _refermer() -> str:
    """Rend la raison pour laquelle l'accès n'est pas entièrement fermé, vide sinon."""
    with contextlib.suppress(Exception):
        _ombre(None)
    _fermer_ssh()
    try:
        n = _couper_sessions()
        reste = f'{n} processus de sessions root encore en marche' if n else ''
    except Exception as x:
        reste = S._court(str(x))
    d = _courant()
    S.ecrire_atomique(_ram(), json.dumps({'ouvert': False, 'vu': d['vu'], 'reste': reste}, ensure_ascii=False), 0o600)
    return reste


def fermer(auteur: str = '?', expire: bool = False, confirmation=None) -> dict:
    """Toujours possible, sans mot de passe : geste de sécurité. Sans confirmation vérifiée par root, l'audit le dit."""
    if confirmation is not S.CONSOLE:
        auteur = f'auteur non vérifié ({str(auteur)[:64]})'
    c, g = _courant(), _garde()
    if expire and c.get('ouvert') and not c.get('fin'):
        return etat()                                     # rouvert « jusqu'à désactivation » entre-temps
    reste = _refermer()
    S.run(['systemctl', 'stop', 'socle-acces-fin.timer'], check=False)
    if g['permanent']:
        _garder(dict(g, permanent=None))
    if reste:
        S.console_audit('durée écoulée' if expire else auteur, 'fermeture de l\'accès système incomplète', {'raison': reste})
        S.alerte('socle-acces', 'danger', f'accès système pas entièrement fermé : {reste} ; redémarrer la machine', delai=10)
        raise S.SocleErreur(f'accès système pas entièrement fermé : {reste} ; redémarrer la machine')
    S.console_audit('durée écoulée' if expire else auteur, 'accès système fermé')
    if c.get('attente'):
        S.alerte('socle-acces-ssh', 'ok', 'accès système fermé', delai=10)
    S.alerte('socle-acces', 'ok', 'accès système fermé' + (' (durée écoulée)' if expire else f' par {auteur}'), delai=10)
    return etat()


def echeance() -> bool:
    """Filet : durée écoulée sans que la minuterie ait fermé, ou sessions restées à la fermeture."""
    try:
        d = json.loads(S.lire(_ram(), '{}') or '{}')
    except ValueError:
        return False
    passe = bool(d.get('ouvert') and d.get('fin') and d['fin'] <= time.time())
    if not passe and not d.get('reste'):
        return False
    try:
        fermer('socle (nouvel essai)', expire=passe, confirmation=S.CONSOLE)
    except Exception as x:
        S.journal(f'accès système non refermé : {S._court(str(x))}', 'err')
    return True


def exiger_ouvert(action: str):
    """Gestes de dernier recours : forcer une bascule, lier un autre disque de données."""
    if not _courant()['ouvert']:
        raise S.SocleErreur(f'{action} : ouvrir d\'abord l\'accès système')


def demarrage() -> dict:
    """Au démarrage : accès « jusqu'à désactivation » repris ; tout autre accès est fermé par le redémarrage lui-même."""
    p = _garde()['permanent']
    if p and S.etat_initramfs().get('secours') != '1':
        _appliquer({'ssh': bool(p.get('ssh')), 'reseaux': _reseaux(p.get('reseaux')), 'par': S.qui_ecrit(p.get('par')), 'depuis': p.get('depuis'), 'fin': None},
                   attendre=True)
        S.console_audit('démarrage', 'accès système repris (jusqu\'à désactivation)')
    return etat()


def alertes():
    """Une fois l'appli prête à les montrer."""
    g = _garde()
    if g['depannage']:
        S.alerte('socle-root-depannage', 'danger', 'mot de passe root redéfini depuis le support d\'installation le ' +
                 time.strftime('%Y-%m-%d %H:%M', time.localtime(g['depannage'])) + ' : si ce n\'est pas vous, changez-le', delai=10)
        S.console_audit('dépannage', 'mot de passe root redéfini depuis le support d\'installation')
        _garder(dict(g, depannage=None))
    if _courant()['ouvert'] and not _courant().get('fin'):
        S.alerte('socle-acces', 'warning', 'accès système ouvert jusqu\'à désactivation' + (' (console et SSH)' if _courant().get('ssh') else ' (console)'), delai=10)
    try:
        r = json.loads(S._lire_ordinaire(S._etat('reinit-resultat.json')) or b'null')
    except ValueError:
        r = None
    if isinstance(r, dict) and not r.get('dit'):
        if r.get('ok'):
            S.alerte('socle-reinit', 'warning', f'appliance réinitialisée ({"réglages et données" if r.get("choix") == "donnees" else "réglages, données gardées"}) '
                     f'par {S.qui_ecrit(r.get("par"))}', delai=10)
        else:
            S.alerte('socle-reinit', 'danger', f'réinitialisation incomplète : {str(r.get("detail"))[:300]}', delai=10)
        S.ecrire_atomique(S._etat('reinit-resultat.json'), json.dumps(dict(r, dit=True), ensure_ascii=False), 0o600)


# ---------------------------------------------------------------------------------------------- dépannage (support d'installation)
def _deja_montee(part: str) -> bool:
    try:
        return os.path.ismount(S.CONF) and os.stat(part).st_rdev == os.stat(S.CONF).st_dev
    except OSError:
        return False


@contextlib.contextmanager
def _inscriptible(part: str):
    """Partition de configuration ouverte en écriture. En dépannage l'initramfs l'a déjà montée en lecture seule : un second montage, en
    écriture, serait refusé (EBUSY) ; celui en place est rouvert le temps d'écrire."""
    if _deja_montee(part):
        with S._verrou_config():
            S._remonter('rw')
            try:
                yield S.CONF
            finally:
                S._relire_seule()
        return
    with tempfile.TemporaryDirectory(dir=S.RUN) as m:
        S.run(['mount', '-o', 'rw,nosuid,nodev,noexec', part, m])
        try:
            yield m
        finally:
            S.run(['umount', m])


def _poser(part: str, secret: str, depannage: int | None) -> dict:
    """Écrit l'état d'accès sur la partition de configuration d'une machine arrêtée ; rend l'état remplacé."""
    with _inscriptible(part) as m:
        d, f = f'{m}/sceaux', f'{m}/sceaux/{SCEAU}'
        if os.path.islink(d):
            raise S.SocleErreur('partition de configuration refusée : lien symbolique')
        os.makedirs(d, mode=0o700, exist_ok=True)
        try:
            g = json.loads(S._lire_ordinaire(f) or b'{}')
        except ValueError:
            g = {}
        # ni clé SSH ni ouverture d'avant : elles peuvent être celles de la personne qu'on écarte
        S.ecrire_atomique(f, json.dumps({'empreinte': empreinte(secret), 'cles': [], 'permanent': None, 'depannage': depannage},
                                        sort_keys=True), 0o600)
    return g if isinstance(g, dict) else {}


def root_installation(part: str, secret: str) -> None:
    """Installateur : mot de passe root choisi au clavier, écrit (empreinte seule) sur la partition de configuration neuve."""
    _poser(part, controler_secret(secret), None)


def root_depannage(secret: str) -> dict:
    """Présence physique : mot de passe root de la machine redéfini sans connaître l'ancien. Écrit sur la partition de configuration de la
    machine, signalé et journalisé à son prochain démarrage."""
    if S.etat_initramfs().get('secours') != '1':
        raise S.SocleErreur('possible seulement depuis le support d\'installation (« Dépanner une machine installée »)')
    controler_secret(secret)
    label = S.app_conf()['SOCLE_LABEL']
    p = subprocess.run(['blkid', '-c', '/dev/null', '-t', f'LABEL={label}-CONF', '-o', 'device'], capture_output=True, text=True)
    parts = p.stdout.split()
    if len(parts) != 1:
        raise S.SocleErreur(f'{len(parts)} partitions {label}-CONF trouvées : ne laisser branché que le disque de la machine à dépanner')
    g = _poser(parts[0], secret, int(time.time()))
    S.journal(f'dépannage : mot de passe root redéfini sur {parts[0]}, clés SSH retirées', 'notice')
    return {'partition': parts[0], 'cles_retirees': len(g.get('cles') or [])}


def secours_ouvrir() -> dict:
    """Système du support d'installation : root avec un mot de passe temporaire montré à l'écran, jusqu'au redémarrage."""
    import secrets
    mdp = secrets.token_urlsafe(12)
    _ombre(empreinte(mdp))
    S.run(['systemctl', 'start', 'auditd.service'], check=False)
    S.ecrire_atomique(_ram(), json.dumps({'ouvert': True, 'vu': True, 'ssh': False, 'par': 'dépannage', 'depuis': int(time.time()), 'fin': None}), 0o600)
    S.journal('dépannage : accès système ouvert à la console (présence physique)', 'notice')
    return {'compte': 'root', 'mot_de_passe': mdp}


# ---------------------------------------------------------------------------------------------- réinitialiser l'appliance
def _marque_reinit() -> str:
    return f'{S.CONF}/reinit.json'


def _crochet(*a, delai: float = 600) -> tuple[int, str]:
    import shlex
    cmd = S.app_conf().get('SOCLE_REINITIALISER')
    if not cmd:
        return 127, 'crochet SOCLE_REINITIALISER non déclaré'
    try:
        p = subprocess.run(shlex.split(cmd) + list(a), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=delai)
        return p.returncode, S._court(p.stderr or p.stdout)
    except (OSError, subprocess.TimeoutExpired) as x:
        return 124, type(x).__name__


class ConfigIllisible(Exception):
    """Données effacées, configuration illisible : accord demandé à la console (root, nom de la machine retapé)."""


def reinitialiser(choix: str, auteur: str = '?', confirmation=None, sans_sauvegarde: str | None = None) -> dict:
    """reglages : retour aux réglages d'usine, données de l'appli gardées. donnees : réglages et données de l'appli effacés.
    La configuration est d'abord sauvegardée ; l'effacement se fait au démarrage suivant, avant tout service de l'appli.
    Configuration illisible (appli abîmée) : refus ; pour `donnees`, `sans_sauvegarde` = nom de la machine retapé à la console."""
    if choix not in REINIT:
        raise S.SocleErreur('réinitialisation : reglages ou donnees')
    auteur = _auteur(confirmation, 'réinitialisation', auteur)
    rc, err = _crochet('pret', choix, delai=60)
    if rc:
        raise S.SocleErreur(f'réinitialisation refusée : {err or rc}')
    # déjà demandée et pas finie : configuration sauvegardée à la première demande, appli fermée depuis, donc plus lisible
    avant = S._lire_ordinaire(_marque_reinit()) if reinit_en_attente() else None
    s = {'resultat': 'déjà sauvegardée'} if avant else S.config_sauver('reinitialisation')
    if s.get('illisible'):
        raison = f'configuration illisible, donc non sauvegardée ({S._court(s["illisible"])})'
        if choix != 'donnees' or confirmation is not S.CONSOLE:
            raise S.SocleErreur(f'réinitialisation refusée : {raison}')
        if sans_sauvegarde is None:
            raise ConfigIllisible(raison)
        if sans_sauvegarde.strip() != socket.gethostname():
            raise S.SocleErreur('réinitialisation refusée : nom de la machine différent')
        S.journal(f'réinitialisation (donnees) demandée par {auteur} sans sauvegarde : {raison}', 'err')
        s = {'resultat': 'sans sauvegarde, configuration illisible'}
    if s.get('resultat') == 'échec':
        raise S.SocleErreur(f'réinitialisation refusée : configuration non sauvegardée ({s.get("detail")})')
    with S._verrou_config():
        S._remonter('rw')
        try:
            S.ecrire_atomique(_marque_reinit(), json.dumps({'choix': choix, 'par': auteur, 'ts': int(time.time())}), 0o600)
            S._sync_dossier(S.CONF)
        finally:
            S._relire_seule()
    S.console_audit(auteur, f'réinitialisation demandée ({choix})', {'sauvegarde': s.get('resultat')})
    try:
        S.console_arret('reboot', auteur)
    except S.SocleErreur:
        with S._verrou_config():
            S._remonter('rw')
            try:                             # une demande pas finie reste : sans sa marque, l'appli s'ouvrirait avec les anciens comptes
                S.ecrire_atomique(_marque_reinit(), avant, 0o600) if avant else os.unlink(_marque_reinit())
            finally:
                S._relire_seule()
        raise
    return {'choix': choix, 'sauvegarde': s, 'redemarrage': True}


def vider(d: str) -> None:
    """Contenu d'un dossier, sans suivre un lien ni entrer dans un montage, même apparu pendant l'effacement (socle_effacer)."""
    S._effaceur().vider(d)


def _effacer(p: str) -> None:
    """Une erreur remonte : la marque reste, la réinitialisation recommence au démarrage suivant."""
    S._effaceur().retirer(p)


def reinit_en_attente() -> bool:
    """Demandée et pas finie : le service de l'appli reste fermé (unité conditionnée par la marque), un redémarrage recommence."""
    return os.path.lexists(_marque_reinit())


def _reinit_bilan(j: dict, erreur: str = '') -> dict:
    S.ecrire_atomique(S._etat('reinit-resultat.json'), json.dumps(
        {'ok': not erreur, 'choix': j['choix'], 'par': j.get('par'), 'ts': int(time.time()), 'detail': erreur}, ensure_ascii=False), 0o600)
    S.journal(f'appliance réinitialisée ({j["choix"]}), demandée par {j.get("par")}' + (f' : incomplète, {erreur}' if erreur else ''),
              'err' if erreur else 'notice')
    return {'resultat': 'incomplet' if erreur else 'fait', 'choix': j['choix']}


def reinit_appliquer() -> dict:
    """socle-reinit.service, avant le choix de la configuration et l'appli. Rejouable : la marque ne part qu'à la fin."""
    try:
        j = json.loads(S._lire_ordinaire(_marque_reinit()) or b'null')
    except ValueError:
        j = None
    if not isinstance(j, dict) or j.get('choix') not in REINIT:
        return {'resultat': 'rien à faire'}
    choix = j['choix']
    if not os.path.ismount(S.DONNEES):
        raise S.SocleErreur('réinitialisation : disque de données absent, rien n\'est effacé')
    # données de l'appli d'abord, clés et réglages ensuite : coupure au milieu = recommencé au démarrage suivant
    if choix == 'donnees':
        persiste, gardes = f'{S.DONNEES}/persiste', []
        for d in S.app_conf().get('SOCLE_PERSISTE', '').split():
            if re.fullmatch(r'/[\w./-]+', d) and '..' not in d:
                vider(d)
                gardes.append(persiste + d)
                if not os.path.ismount(d):
                    vider(persiste + d)
        # dossiers d'une version précédente compris ; ceux d'aujourd'hui restent, vides : ils sont montés à leur place dans le système
        S._effaceur().vider(persiste, gardes)
    rc, err = _crochet('appliquer', choix)
    if rc:
        # comptes de l'appli encore là : rien d'autre n'est effacé. Le mot de passe root reste, seul moyen de se connecter à la console
        # pour redémarrer ou tout effacer ; l'appli, elle, ne démarre pas
        return _reinit_bilan(j, err or f'code {rc}')
    with os.scandir(S.ETAT_SOCLE) as it:                  # noms commençant par un point compris : restes d'une écriture coupée
        noms = [e.name for e in it]
    for n in noms:
        garde = ('liaison.jeton',) if choix == 'donnees' else ('liaison.jeton', 'config.cle', 'integrite-historique.json', 'voies-historique.json',
                                                               'console-audit.jsonl', 'ssh')
        if n not in garde:
            _effacer(f'{S.ETAT_SOCLE}/{n}')
    if choix == 'donnees':
        vider(f'{S.DONNEES}/fichiers')
    with S._verrou_config():
        S._remonter('rw')
        try:
            # versions signées gardées pour une reprise à la main. Coupure juste après le renommage : « gen » n'existe plus, la copie reste
            copie, gen = f'{S.CONF}/avant-reinit', f'{S.CONF}/gen'
            if choix == 'donnees' or os.path.isdir(gen):
                _effacer(copie)
            if choix == 'reglages' and os.path.isdir(gen):
                os.rename(gen, copie)
            for p in ('courant', 'gen', 'sceaux'):
                _effacer(f'{S.CONF}/{p}')
            os.unlink(_marque_reinit())
            S._sync_dossier(S.CONF)
        finally:
            S._relire_seule()
    return _reinit_bilan(j)
