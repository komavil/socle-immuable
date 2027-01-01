#!/usr/bin/python3
"""Socle « OS immuable » des appliances — outil d'exploitation (Python 3, bibliothèque standard seulement).

Installé dans /usr/lib/socle-immuable/socle.py (lien /usr/sbin/socle). L'appli décrit son intégration dans
/usr/lib/socle-immuable/app.conf (variables shell SOCLE_*, lues ici sans exécution) ; voir docs/socle-os-immuable.md.

Commandes (root) :
  etat                         état complet (JSON) : image, emplacements, entrées de démarrage, configuration, données,
                               contrôle d'intégrité, accès système, nettoyage
  integrite [--planifie]       contrôle d'intégrité : image en service relue bloc par bloc (veritysetup verify),
                               table dm-verity, ESP (UKI contre les empreintes signées, chargeur contre l'image),
                               disque de données (exécutables) ; alerte de l'appli en cas d'écart
  attester [--depuis URL]      empreintes de l'image en service comparées à celles publiées (SHA256SUMS signé)
  sain                         contrôle de santé du démarrage (boot-complete.target) ; échec d'un essai → redémarrage
  fichiers-sauver              fichiers d'identité (machine-id, clés SSH d'hôte…) recopiés sur le disque de données
  config-enregistrer FICHIER [--auteur A] [--motif M]   nouvelle version signée de la configuration (historique)
  config-liste                 historique (JSON) : version, date, auteur, motif, signature valide
  config-lire [N]              texte d'une version (dernière valide par défaut) ; refus si la signature est fausse
  config-courante              dernière version valide (JSON : n, chemin, refusees) ; signale une version modifiée
                               (cle_absente : clé de signature absente, rien n'est vérifiable ; echec_enregistrement)
  config-echec --erreur TEXTE  l'appli signale qu'elle n'a pas pu produire ou enregistrer sa configuration (alerte,
                               état gardé jusqu'au prochain enregistrement réussi)
  config-expurger [--forcer]   historique signé réécrit par le crochet SOCLE_CONFIG_EXPURGER de l'appli (valeurs qui
                               ne doivent plus y être : anciennes empreintes de mot de passe…), versions resignées
  lier-donnees [--forcer]      disque de données lié à la machine (UUID + jeton de liaison) ; --forcer : disque remplacé
  config-sauver [--motif M]    réglages en service relus (SOCLE_CONFIG_REELLE) et enregistrés s'ils diffèrent, puis version exportée (chiffrée, signée) vers la destination de la sauvegarde
                               de l'appli (crochet SOCLE_CONFIG_DESTINATION) ; ExecStop= de socle-config-arret.service :
                               délai borné, jamais d'échec (l'arrêt continue), alerte si la destination ne répond pas
  config-controler FICHIER     réglages en service (export de l'appli) comparés à la dernière version signée : différents = alerte qui
                               nomme chaque réglage, rien d'enregistré (config-ecart : différences en cours)
  config-verifier              même comparaison, réglages en service rendus par le crochet SOCLE_CONFIG_REELLE de l'appli (après le
                               démarrage, puis toutes les 5 min : socle-config-controle.timer)
  demarrage-choix              menu de démarrage (socle-config-choix.service, avant l'appli et le réseau) : versions gardées sur la
                               machine, dernière présélectionnée, prise après le délai réglé (10 s)
  demarrage-alertes            une fois l'appli lancée : dernière copie de l'arrêt en échec, version refusée, choix non repris
  demarrage-etat               ce que le menu de ce démarrage a fait
  distantes-lister / distantes-differences ID / distantes-reprendre ID   configurations gardées sur la destination
  maj-verifier [--source URL|DOSSIER]   versions disponibles (systemd-sysupdate list)
  maj-appliquer [--source URL|DOSSIER]  nouvelle version écrite dans l'emplacement libre (systemd-sysupdate update)
  basculer VERSION             démarrage suivant sur l'entrée VERSION (bootctl set-oneshot) puis redémarrage
  Appliance à deux images (socle, appli ; socle_couches.py) :
  maj-appliquer [--source S] [--couche socle|appli]   UNE image écrite (signature de sa clé, compatibilité avec
                               l'autre, image relue), puis redémarrage ; refus tant qu'une autre attend
  basculer VERSION --couche socle|appli   autre emplacement de l'image, redémarrage (paire validée exigée)
  compat RACINE_SOCLE MANIFESTE   règle de compatibilité d'une appli contre une image de socle montée
  voie-decision [--voie V]     mise à jour en attente : voie qui serait prise (services, soft-reboot, kexec, complet) et
                               raison de chaque voie écartée ; ne change rien
  maj-activer [--voie V]       mise en service de la mise à jour en attente par la voie la plus courte qui est sûre
                               (ou V) ; repli automatique sur un redémarrage complet
  voie-etat                    progression, dernière mise en service, durée de coupure mesurée, historique
  redemarrer-complet           redémarrage par le microprogramme, quoi qu'il y ait de préparé
  kexec-oublier                essai de relance directe du noyau raté sur ce matériel : oublié, de nouveau permis
  nettoyage [--maintenant]     redémarrage « nettoyage » (accord de l'appli : un nœud HA après l'autre)
  reglages-appliquer           minuteries du nettoyage et du contrôle d'intégrité selon les réglages
  reglages [JSON]              lit / écrit les réglages du socle (disque de données, socle/reglages.json)
  acces-ouvrir 1h|8h|permanent [--ssh] [--reseaux R,R]   accès système : shell de root à la console, et SSH (port 22) si
                               demandé ; permanent = jusqu'à désactivation, redémarrages compris ; commandes journalisées
  acces-fermer                 fin de l'accès système (sessions fermées) ; acces-etat : ce qui est ouvert
  root-mot-de-passe            mot de passe root de la machine (entrée standard) ; depuis le support d'installation
                               (« Dépanner ») : redéfini sans connaître l'ancien
  acces-cles                   clés SSH publiques de root (entrée standard, une par ligne, liste complète)
  reinitialiser reglages|donnees   retour aux réglages d'usine (données gardées, ou effacées), au redémarrage qui suit ;
                               les disques de stockage ne sont jamais touchés
  ssh-parefeu                  port 22 rouvert dans les règles que l'appli vient de recharger (si l'accès SSH est ouvert)
  etapes [--arret]             étapes du démarrage ou de l'arrêt envoyées à l'écran (plymouth)
  reinstaller DISQUE           (dépannage depuis l'ISO) système réécrit depuis le support, configuration et
                               données conservées
  console                      console d'administration sur la console (getty@tty1, socle_console.py) : connexion
                               du compte administrateur de l'appli, puis réseau (IP fixe / DHCP par carte, VLAN,
                               passerelle, DNS), nom, NTP et fuseau, test réseau, adresse web, accès système,
                               redémarrer / éteindre, reset-admin ; sans crochet SOCLE_CONSOLE : agetty habituel
  clavier fr|us                disposition du clavier de la console, gardée pour les démarrages suivants
  console-retour [--motif M] [--minuterie]   retour arrière de l'essai réseau (minuterie socle-console-retour-N)
  console-reprise              tôt au démarrage (avant l'appli) : essai interrompu = version d'avant réenregistrée
  console-suite                après le menu de démarrage : ce retour appliqué et alerté ; essai appliqué par
                               redémarrage = délai de confirmation qui repart
  console-essai-etat / console-essai-confirmer   essai réseau en cours, confirmation (root)
  console-valider FICHIER      identité JSON validée et normalisée (refus : message FR / EN)
  console-netplan FICHIER      document netplan de l'identité JSON (pour les applis qui écrivent du netplan)
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request

LIB = '/usr/lib/socle-immuable'
RUN = '/run/socle'
CONF = f'{RUN}/conf'
DONNEES_UUID = f'{CONF}/donnees.uuid'
DONNEES = '/var/lib/socle/donnees'
CGROUPES = '/sys/fs/cgroup/system.slice'      # processus de chaque service (cgroup.procs)
ETAT_SOCLE = f'{DONNEES}/socle'           # état du socle sur le disque de données
REGLAGES = f'{ETAT_SOCLE}/reglages.json'
CLE_CONFIG = f'{ETAT_SOCLE}/config.cle'   # clé HMAC de signature de la configuration (32 octets, 0600)
CONFIG_DERNIERE = f'{ETAT_SOCLE}/config.derniere'   # numéro de la dernière version écrite (retour arrière hors interface)
MAJ_MARGE = 256 << 20                               # place laissée libre après la copie de vérification d'une mise à jour
INTEGRITE = f'{RUN}/integrite.json'
INTEGRITE_HIST = f'{ETAT_SOCLE}/integrite-historique.json'
ESP = '/efi'
EFIG = '4a67b082-0a4c-41cf-b6c7-440b29bb8c4f'
PUBRING = '/usr/lib/systemd/import-pubring.gpg'
GEN_MAX = 100
VER_RE = re.compile(r'^\d+\.\d+\.\d+$')
# chargeur UEFI et type de la partition racine (UAPI Discoverable Partitions Specification) de l'architecture de la machine
EFI_ARCH, T_ROOT = ('aa64', 'B921B045-1DF0-41C3-AF44-4C6F280D3FAE') if os.uname().machine == 'aarch64' else \
    ('x64', '4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709')
CHARGEUR = f'systemd-boot{EFI_ARCH}.efi'
# Appli : suffixe SemVer permis (0.0.1-alpha < 0.0.1-beta < 0.0.1-rc < 0.0.1). Jamais pour le socle : systemd-sysupdate et systemd-boot
# classent « 0.0.1-alpha » après « 0.0.1 » (UAPI.10).
SUFFIXES = ('alpha', 'beta', 'rc')
VER_APPLI_RE = re.compile(r'^(\d+\.\d+\.\d+)(?:-(alpha|beta|rc))?\Z')
REGLAGES_DEFAUT = {
    'nettoyage': {'actif': False, 'jour': 'Sun', 'heure': '03:30'},
    'integrite': {'actif': True, 'intervalle_min': 60, 'redemarrage_auto': False},
    # configuration : sauvegarde vers la destination avant chaque arrêt, choix au démarrage (délai en s, 0 = aucun menu,
    # dernière version prise tout de suite), versions gardées par machine sur la destination, délai de la destination
    'configuration': {'sauvegarde_arret': True, 'retention': 30, 'delai_envoi_s': 60, 'choix_demarrage': True,
                      'delai_choix_s': 10},
    # console d'administration (tty1) : menu actif, délai de confirmation d'un changement réseau avant le retour
    # automatique, déconnexion après inactivité
    'console': {'actif': True, 'delai_confirmation_s': 120, 'inactivite_min': 10},
    # mise en service d'une mise à jour : voies courtes permises (l'appli doit aussi les déclarer, SOCLE_VOIES)
    'voies': {'services': True, 'soft_reboot': True, 'kexec': True},
}
JOURS = ('Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun', '*')


def _etat(nom: str) -> str:
    """Fichier d'état du socle sur le disque de données (root) : liaison.jeton (jeton aléatoire du disque de données
    lié, 0600, jamais affiché), config-echec.json (dernier enregistrement de la configuration en échec, effacé au
    succès), config-expurgee (révision du crochet SOCLE_CONFIG_EXPURGER déjà passée), maj/ (copie de vérification
    d'une mise à jour envoyée, 0700)."""
    return f'{ETAT_SOCLE}/{nom}'


def _jeton_conf() -> str:
    """Empreinte SHA-256 (64 hex) du jeton de liaison, à côté de donnees.uuid sur la partition de configuration :
    comparée par l'initramfs, jamais affichée."""
    return os.path.join(os.path.dirname(DONNEES_UUID), 'donnees.jeton')


class SocleErreur(Exception):
    pass


# ============================================================================================== confirmation (moteur root)
# Basculer, réinstaller, ouvrir l'accès système : la confirmation « nom de la machine + mot de passe
# (ou code TOTP) » n'est plus vérifiée seulement par l'API web (processus du service) ; le moteur root de l'appli la
# revérifie ici avant d'agir. Un service compromis qui parle directement au moteur root (socket local) ne passe plus
# ces actions sans le secret d'un administrateur. L'appli déclare son vérificateur dans son moteur root :
#     socle.VERIFICATEUR = fonction(utilisateur: str, secret: str, contexte: dict) -> bool
# (lecture par root de la base de comptes de l'appli, fichier ordinaire sans lien ; anti-rejeu TOTP propre au moteur).
# Sans vérificateur déclaré : refus (jamais d'acceptation par défaut). Ligne de commande root et
# dépannage depuis le support d'installation (présence physique) : CONSOLE.
CONSOLE = object()
VERIFICATEUR = None
CONFIRMATION_ECHECS_MAX = 5          # échecs par utilisateur dans la fenêtre → refus sans vérifier
CONFIRMATION_FENETRE = 300
_echecs: dict[str, list[float]] = {}


TRANSMIS = 'mot de passe de l\'appliance confirmé, nom transmis par l\'application'
QUI_MAX = 160                              # un nom de 64 caractères après TRANSMIS


def qui_ecrit(qui) -> str:
    """Auteur tel qu'il est écrit dans l'audit, les alertes et les états de root."""
    return re.sub(r"[^\w@.,:'() -]", '_', str(qui))[:QUI_MAX] or '?'


def confirmer(confirmation, action: str) -> str:
    """Vérifie la confirmation d'une action sensible (moteur root). Renvoie l'auteur à écrire ; SocleErreur sinon. Vérificateur qui porte
    `secret_partage = True` : il contrôle un mot de passe commun, pas à qui il est ; l'auteur rendu le dit au lieu du nom seul."""
    if confirmation is CONSOLE:
        return 'console'
    if not isinstance(confirmation, dict):
        raise SocleErreur(f'{action} : confirmation exigée par le moteur root (nom de la machine et mot de passe)')
    machine, qui, secret = confirmation.get('machine'), confirmation.get('utilisateur'), confirmation.get('secret')
    if not isinstance(machine, str) or not hmac.compare_digest(machine.encode(), socket.gethostname().encode()):
        raise SocleErreur(f'{action} : confirmation refusée par le moteur root (nom de la machine)')
    if not isinstance(qui, str) or not 1 <= len(qui) <= 256 or not isinstance(secret, str) or len(secret) > 4096:
        raise SocleErreur(f'{action} : confirmation refusée par le moteur root (utilisateur ou secret)')
    if VERIFICATEUR is None:
        raise SocleErreur(f'{action} : aucun vérificateur de confirmation déclaré par l\'appli : refus')
    maintenant = time.time()
    e = [t for t in _echecs.get(qui, []) if maintenant - t < CONFIRMATION_FENETRE]
    _echecs[qui] = e
    if len(e) >= CONFIRMATION_ECHECS_MAX:
        journal(f'{action} : confirmation refusée par le moteur root ({qui} : trop d\'échecs)', 'notice')
        raise SocleErreur(f'{action} : trop d\'échecs de confirmation, réessayer dans quelques minutes')
    try:
        bon = VERIFICATEUR(qui, secret, dict(confirmation)) is True
    except Exception as x:          # vérificateur en erreur = refus
        journal(f'{action} : vérificateur de confirmation en erreur ({type(x).__name__})', 'err')
        bon = False
    if not bon:
        e.append(maintenant)
        journal(f'{action} : confirmation refusée par le moteur root ({qui})', 'notice')
        raise SocleErreur(f'{action} : confirmation refusée par le moteur root (mot de passe ou code)')
    _echecs.pop(qui, None)
    if getattr(VERIFICATEUR, 'secret_partage', False) is True:
        qui = f'{TRANSMIS} : {_qui_propre(qui)}'
    journal(f'{action} : confirmation vérifiée par le moteur root ({qui})')
    return qui


# ============================================================================================== outils
def run(argv, check=True, entree=None, timeout=None) -> subprocess.CompletedProcess:
    p = subprocess.run(argv, capture_output=True, text=True, input=entree, timeout=timeout)
    if check and p.returncode != 0:
        raise SocleErreur(f'{" ".join(argv[:3])} : {(p.stderr or p.stdout).strip()[:500]}')
    return p


def lire(p: str, defaut=None):
    try:
        with open(p) as f:
            return f.read()
    except OSError:
        return defaut


def ecrire_atomique(p: str, texte: str | bytes, mode=0o644):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(p), prefix='.socle-')
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(texte.encode() if isinstance(texte, str) else texte)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, p)
    except BaseException:                    # partition pleine : chaque essai raté prendrait encore de la place
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _sortie_au_journal() -> bool:
    """Sortie d'erreur déjà reliée au journal (systemd.exec(5), JOURNAL_STREAM « périphérique:inode ») : service lancé par systemd."""
    try:
        st = os.fstat(sys.stderr.fileno())
        return os.environ.get('JOURNAL_STREAM') == f'{st.st_dev}:{st.st_ino}'
    except (OSError, ValueError, AttributeError):
        return False


# police de la console Linux (page de codes 437) : ce qu'elle n'a pas s'afficherait en carré plein
_ECRAN = {'—': '-', '–': '-', '…': '...', '’': "'", '‘': "'", '“': '"', '”': '"', 'œ': 'oe', 'Œ': 'OE', '›': '>', '‹': '<', '•': '*', '\u202f': ' '}


def texte_ecran(t: str) -> str:
    """Texte sans aucun caractère absent de la police de la console (accents retirés seulement s'il le faut : « À » devient « A »)."""
    import unicodedata
    out = []
    for c in str(t):
        c = _ECRAN.get(c, c)
        if ord(c[0]) >= 128:
            try:
                c.encode('cp437')
            except UnicodeEncodeError:
                c = ''.join(x for x in unicodedata.normalize('NFKD', c) if ord(x) < 128) or '?'
        out.append(c)
    return ''.join(out)


def journal(msg: str, prio='info'):
    """Message au journal (et au syslog distant s'il est configuré) sous l'étiquette « socle », une seule fois."""
    try:
        subprocess.run(['logger', '-t', 'socle', '-p', f'authpriv.{prio}' if prio == 'notice' else f'daemon.{prio}', msg],
                       timeout=10)
        if _sortie_au_journal():
            return
    except Exception:
        pass
    print(msg, file=sys.stderr, flush=True)


def app_conf(chemin: str | None = None) -> dict:
    """Variables SOCLE_* de app.conf (affectations shell simples, jamais exécutées)."""
    out = {}
    for l in (lire(chemin or f'{LIB}/app.conf', '') or '').splitlines():
        m = re.match(r'^(SOCLE_[A-Z_]+)=(.*)$', l.strip())
        if m:
            v = m.group(2).strip()
            try:
                v = ' '.join(shlex.split(v))
            except ValueError:
                pass
            out[m.group(1)] = v
    return out


def etat_initramfs() -> dict:
    out = {}
    for l in (lire(f'{RUN}/etat', '') or '').splitlines():
        if '=' in l:
            k, v = l.split('=', 1)
            out[k] = v
    return out


def os_release() -> dict:
    out = {}
    for l in (lire('/usr/lib/os-release', '') or '').splitlines():
        if '=' in l:
            k, v = l.split('=', 1)
            out[k] = v.strip('"')
    return out


def efivar(nom: str) -> str | None:
    try:
        with open(f'/sys/firmware/efi/efivars/{nom}-{EFIG}', 'rb') as f:
            return f.read()[4:].decode('utf-16-le').rstrip('\0')
    except OSError:
        return None


def en_essai() -> bool:
    """Démarrage d'une entrée à compteur pas encore confirmée : le fichier de l'entrée porte encore « +essais »
    (systemd-bless-boot le renomme sans compteur une fois boot-complete.target atteint)."""
    f = _voies().entree_courante()
    if f is not None:                       # noyau relancé ou gardé : les variables du chargeur décrivent l'entrée d'avant
        return '+' in f and os.path.exists(f'{ESP}/EFI/Linux/{f}') and not _voies().a_chaud()
    p = efivar('LoaderBootCountPath')
    if not p:
        return False
    return os.path.exists(ESP + p.replace('\\', '/'))


def essais_epuises() -> bool:
    """Entrée démarrée alors qu'elle n'avait plus d'essai : systemd-boot la prend en dernier recours, quand aucune autre
    entrée n'est éligible. La redémarrer ne servirait à rien (boucle) : on reste démarré et on alerte.
    systemd-boot décompte l'essai au démarrage : au dernier essai, le fichier est déjà renommé « +0-n ». « +0 » seul ne
    suffit donc pas : tant qu'une autre entrée (hors clé de secours) est saine ou à l'essai, c'était le dernier essai et
    le redémarrage mène à elle (retour automatique)."""
    f = _voies().entree_courante()
    p = f'/{f}' if f is not None else (efivar('LoaderBootCountPath') or '').replace('\\', '/')
    if not re.search(r'\+0(-\d+)?\.efi$', p):
        return False
    courante = p.rsplit('/', 1)[-1].lower()
    autres = [e for e in entrees() if not e['secours'] and e['fichier'].lower() != courante and e['essais_restants'] != 0]
    return not autres


def actif() -> bool:
    return 'boot=socle' in (lire('/proc/cmdline', '') or '').split()


_COUCHES = None


class _Soi:
    """Ce module, quand l'appli l'a chargé par son chemin sans l'inscrire dans sys.modules."""
    def __getattr__(self, nom):
        try:
            return globals()[nom]
        except KeyError:
            raise AttributeError(nom) from None


def _couches():
    """Module de l'appliance à deux images (socle_couches.py, même dossier), chargé à la demande."""
    global _COUCHES
    if _COUCHES is None:
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            'socle_couches', os.path.join(os.path.dirname(os.path.realpath(__file__)), 'socle_couches.py'))
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        m.S = sys.modules.get(__name__) or _Soi()
        _COUCHES = m
    return _COUCHES


_VOIES = None


def _voies():
    """Module de la mise en service par la voie la plus courte (socle_voies.py, même dossier), chargé à la demande."""
    global _VOIES
    if _VOIES is None:
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            'socle_voies', os.path.join(os.path.dirname(os.path.realpath(__file__)), 'socle_voies.py'))
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        m.S = sys.modules.get(__name__) or _Soi()
        _VOIES = m
    return _VOIES


def _voisin(nom: str):
    """Module du même dossier, chargé à la demande ; S = ce module (les tests remplacent ses fonctions)."""
    if nom not in _VOISINS:
        import importlib.util
        spec = importlib.util.spec_from_file_location(nom, os.path.join(os.path.dirname(os.path.realpath(__file__)), f'{nom}.py'))
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        m.S = sys.modules.get(__name__) or _Soi()
        _VOISINS[nom] = m
    return _VOISINS[nom]


_VOISINS: dict = {}


def _acces():
    """Accès système (root à la console, SSH) et réinitialisation : socle_acces.py."""
    return _voisin('socle_acces')


def _effaceur():
    return _voisin('socle_effacer')


def effacer_dossier(d: str) -> None:
    """Tout effacement récursif du socle : jamais à travers un lien ni un montage (socle_effacer). Dossier de travail : erreurs ignorées."""
    _effaceur().retirer(d, ignorer=True)


def _etapes():
    return _voisin('socle_etapes')


def redemarrer_complet() -> int:
    """Redémarrage par le microprogramme et le chargeur, le seul qui efface tout. « systemctl reboot » ne suffit pas : il
    devient un kexec si un noyau est chargé, un soft-reboot si /run/nextroot est monté (systemctl(1)).
    La demande est attendue : lancée en arrière-plan depuis une unité, elle serait tuée avec elle avant de partir. « -i » :
    un verrou logind ne retient pas un redémarrage que le socle a décidé (l'accord de l'appli passe par ses crochets)."""
    _voies().degager()
    env = os.environ | {'SYSTEMCTL_SKIP_AUTO_KEXEC': '1', 'SYSTEMCTL_SKIP_AUTO_SOFT_REBOOT': '1'}
    try:
        rc = subprocess.run(['systemctl', 'reboot', '-i'], env=env, stdin=subprocess.DEVNULL, timeout=60).returncode
    except (OSError, subprocess.TimeoutExpired) as e:
        rc = 1
        journal(f'systemctl reboot : {type(e).__name__}', 'err')
    if rc:
        # logind refuse (verrou « block » : sans polkit, « -i » ne suffit pas, même à root) ou ne répond pas : même arrêt propre,
        # demandé directement à systemd. reboot.target ne devient ni kexec ni soft-reboot.
        try:
            rc = subprocess.run(['systemctl', 'start', '--no-block', '--job-mode=replace-irreversibly', 'reboot.target'],
                                stdin=subprocess.DEVNULL, timeout=60).returncode
        except (OSError, subprocess.TimeoutExpired):
            rc = 1
    if rc and _arret_en_cours():
        journal('redémarrage refusé par systemd : un arrêt est déjà en cours', 'warning')
        return 0
    if rc:
        journal('redémarrage refusé par systemd', 'err')
    return rc


def _arret_en_cours() -> bool:
    """La machine s'arrête ou redémarre déjà : rien à rétablir. systemd muet : non."""
    try:
        p = subprocess.run(['systemctl', 'is-system-running'], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return (p.stdout or '').strip() == 'stopping'


def deux_images() -> bool:
    """Appliance à deux images (socle, appli) : dit par l'initramfs (/run/socle/etat)."""
    return etat_initramfs().get('couches') == '2'


def _app_image(cf: dict) -> str:
    """Nom de l'image système : « socle » avec deux images, le produit quand tout est dans une seule image."""
    return 'socle' if deux_images() else cf.get('SOCLE_APP', '')


def version_app() -> str:
    """Version de l'appli en service : celle de son image (deux images), sinon celle de l'image unique."""
    return etat_initramfs().get('appli_version', '') if deux_images() else os_release().get('IMAGE_VERSION', '')


def sha256_fichier(p: str, taille: int | None = None) -> str:
    h = hashlib.sha256()
    reste = taille
    with open(p, 'rb') as f:
        while True:
            n = 4 << 20 if reste is None else min(4 << 20, reste)
            if n == 0:
                break
            b = f.read(n)
            if not b:
                break
            h.update(b)
            if reste is not None:
                reste -= len(b)
    return h.hexdigest()


def uuid_de(h32: str) -> str:
    return f'{h32[:8]}-{h32[8:12]}-{h32[12:16]}-{h32[16:20]}-{h32[20:32]}'


def alerte(code: str, niveau: str, message: str, delai: float = 60):
    """Alerte transmise à l'appli (SOCLE_ALERTE de app.conf : commande, puis code niveau message) ; délai borné (à
    l'arrêt : quelques secondes)."""
    journal(f'alerte {code} ({niveau}) : {message}', 'warning' if niveau != 'ok' else 'info')
    cmd = app_conf().get('SOCLE_ALERTE')
    if cmd:
        try:
            subprocess.run(shlex.split(cmd) + [code, niveau, message], timeout=delai, stdin=subprocess.DEVNULL,
                           capture_output=True)
        except Exception as e:
            journal(f'alerte non transmise à l\'appli : {e}', 'err')


def reglages() -> dict:
    """Réglages enregistrés, contrôlés à la lecture : le fichier est sur le disque de données, une section invalide est
    remplacée par ses valeurs d'usine."""
    r = json.loads(json.dumps(REGLAGES_DEFAUT))
    try:
        brut = json.loads(_lire_ordinaire(REGLAGES) or b'{}')
    except (ValueError, RecursionError):
        brut = {}
    for k, v in (brut.items() if isinstance(brut, dict) else ()):
        if k in r and isinstance(v, dict):
            essai = r | {k: r[k] | {kk: vv for kk, vv in v.items() if kk in r[k]}}
            try:
                r = _controler_reglages(essai)
            except (SocleErreur, TypeError):
                continue
    return r


def valider_reglages(r: dict) -> dict:
    out = reglages()
    for k, v in (r or {}).items():
        if k not in out or not isinstance(v, dict):
            raise SocleErreur(f'réglage inconnu : {str(k)[:40]}')
        for kk, vv in v.items():
            if kk not in out[k]:
                raise SocleErreur(f'réglage inconnu : {k}.{str(kk)[:40]}')
            out[k][kk] = vv
    return _controler_reglages(out)


def _controler_reglages(out: dict) -> dict:
    n, i = out['nettoyage'], out['integrite']
    if not isinstance(n['actif'], bool) or n['jour'] not in JOURS or not re.fullmatch(r'([01]\d|2[0-3]):[0-5]\d', str(n['heure'])):
        raise SocleErreur('nettoyage : actif (booléen), jour (Mon…Sun ou *), heure HH:MM')
    if not isinstance(i['actif'], bool) or not isinstance(i['redemarrage_auto'], bool) or \
            not isinstance(i['intervalle_min'], int) or not 15 <= i['intervalle_min'] <= 1440:
        raise SocleErreur('intégrité : intervalle de 15 à 1440 min')
    c = out['configuration']

    def entier(v, a, b):
        return isinstance(v, int) and not isinstance(v, bool) and a <= v <= b
    if not isinstance(c['sauvegarde_arret'], bool) or not isinstance(c['choix_demarrage'], bool) or \
            not entier(c['retention'], 1, 365) or not entier(c['delai_envoi_s'], 10, 120) or \
            not entier(c['delai_choix_s'], 0, 600):
        raise SocleErreur('configuration : sauvegarde_arret et choix_demarrage (booléens), rétention de 1 à 365, '
                          'délai de la destination de 10 à 120 s, délai du choix de 0 à 600 s')
    k = out['console']
    if not isinstance(k['actif'], bool) or not entier(k['delai_confirmation_s'], 30, 600) or \
            not entier(k['inactivite_min'], 1, 60):
        raise SocleErreur('console : actif (booléen), délai de confirmation de 30 à 600 s, inactivité de 1 à 60 min')
    if not all(isinstance(v, bool) for v in out['voies'].values()):
        raise SocleErreur('voies : services, soft_reboot et kexec (booléens)')
    return out


# ============================================================================================== disque, entrées
def disque() -> str:
    d = etat_initramfs().get('disque', '')
    if not re.fullmatch(r'[a-z0-9]{2,32}', d):
        raise SocleErreur('disque système inconnu (démarrage hors socle ?)')
    return d


def table_partitions() -> list[dict]:
    p = run(['sfdisk', '--json', f'/dev/{disque()}'])
    t = json.loads(p.stdout)['partitiontable']
    return t.get('partitions') or []


def entrees() -> list[dict]:
    """UKI de l'ESP (EFI/Linux) : version, essais restants / faits (Automatic Boot Assessment)."""
    out = []
    rep = f'{ESP}/EFI/Linux'
    if not os.path.isdir(rep):
        return out
    courante = _voies().entree_courante()
    choisie = (efivar('LoaderEntrySelected') or '') if courante is None else courante.split('+')[0].removesuffix('.efi') + '.efi'
    for n in sorted(os.listdir(rep)):
        m = re.fullmatch(r'(?:(secours)-)?([a-z][a-z0-9-]*)_(\d+\.\d+\.\d+)(?:\+(\d+)(?:-(\d+))?)?\.efi', n)
        if not m:
            continue
        restants = int(m.group(4)) if m.group(4) is not None else None
        out.append({'fichier': n, 'app': m.group(2), 'version': m.group(3), 'secours': bool(m.group(1)),
                    'essais_restants': restants, 'essais_faits': int(m.group(5)) if m.group(5) else (0 if restants is not None else None),
                    'etat': 'saine' if restants is None else ('en échec' if restants == 0 else 'à l\'essai'),
                    'demarree': choisie.lower() == n.lower() or choisie.lower().startswith(n.split('+')[0].lower() + '+')
                    or choisie.lower() == (n.split('+')[0] + '.efi').lower()})
    return out


def emplacements() -> list[dict]:
    out = []
    try:
        parts = table_partitions()
    except Exception:
        return out
    rh = etat_initramfs().get('roothash', '')
    en_service = uuid_de(rh[:32]) if len(rh) == 64 else ''
    for p in parts:
        t = (p.get('type') or '').upper()
        if t != T_ROOT:
            continue
        nom = p.get('name') or ''
        m = re.fullmatch(r'([a-z][a-z0-9-]*)_(\d+\.\d+\.\d+)', nom)
        out.append({'partition': p.get('node'), 'nom': nom, 'version': m.group(2) if m else None,
                    'uuid': (p.get('uuid') or '').lower(), 'vide': nom == '_empty',
                    'en_service': (p.get('uuid') or '').lower() == en_service, 'taille': p.get('size', 0) * 512})
    return out


# ============================================================================================== intégrité
def _sums_locaux(version: str, app: str) -> tuple[dict, bool, str]:
    """SHA256SUMS signé de la version, copié sur l'ESP à l'installation / la mise à jour. (empreintes, signature ok, détail)"""
    base = f'{ESP}/socle/{app}_{version}.SHA256SUMS'
    texte = lire(base)
    if texte is None:
        return {}, False, 'empreintes de la version absentes de l\'ESP'
    ok, detail = verifier_signature(base, base + '.gpg')
    return parse_sums(texte), ok, detail


def parse_sums(texte: str) -> dict:
    out = {}
    for l in texte.splitlines():
        m = re.fullmatch(r'([0-9a-f]{64}) [ *](.+)', l.strip())
        if m:
            out[m.group(2)] = m.group(1)
    return out


def roothash_publiee(sums: dict, app: str, version: str) -> str:
    """Empreinte racine reconstituée depuis les noms publiés (<app>_<v>_<uuid racine>.root.raw / <uuid verity>.verity.raw)."""
    def u(suffixe):
        for k in sums:
            m = re.fullmatch(rf'{re.escape(app)}_{re.escape(version)}_([0-9a-f-]{{36}})\.{suffixe}\.raw', k)
            if m:
                return m.group(1).replace('-', '')
        return ''
    r, v = u('root'), u('verity')
    return r + v if r and v else ''


def verifier_signature(fichier: str, sig: str) -> tuple[bool, str]:
    if not os.path.exists(sig):
        return False, 'signature absente'
    if not os.path.exists(PUBRING):
        return False, 'clé publique de l\'éditeur absente de l\'image'
    p = run(['gpgv', '--ignore-time-conflict', '--keyring', PUBRING, sig, fichier], check=False)
    if p.returncode == 0:
        m = re.search(r'(?:using \w+ key|clé \w+) ([0-9A-F]{16,40})', p.stderr)
        return True, 'signature valide' + (f' (clé {m.group(1)[-16:]})' if m else '')
    return False, 'signature invalide : ' + (p.stderr.strip().splitlines() or ['?'])[-1][:200]


def scan_executables(racine: str = DONNEES, limite: int = 50) -> list[str]:
    """Fichiers exécutables sur le disque de données (droit d'exécution ou binaire ELF) : il ne doit y en avoir aucun.
    Un fichier texte qui commence par #! sans droit d'exécution n'est pas compté : c'est une donnée (ex. nftables.conf,
    lu par nft -f) que noexec empêche de toute façon de lancer directement."""
    trouves = []
    if not os.path.isdir(racine):
        return trouves
    for dp, dns, fns in os.walk(racine):
        dns[:] = [d for d in dns if d != 'lost+found']
        for n in fns:
            p = os.path.join(dp, n)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            motif = None
            if st.st_mode & 0o111:
                motif = 'droit d\'exécution'
            else:
                # le dossier appartient au compte du service : entre lstat et l'ouverture, il peut remplacer le
                # fichier par un lien ou une FIFO (open bloquant à vie) ; O_NOFOLLOW|O_NONBLOCK puis fstat sur le
                # descripteur, seul un fichier ordinaire est lu (revue de sécurité S1-01)
                try:
                    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0))
                except OSError:
                    continue
                try:
                    if not stat.S_ISREG(os.fstat(fd).st_mode):
                        continue
                    if os.read(fd, 4) == b'\x7fELF':
                        motif = 'binaire ELF'
                except OSError:
                    pass
                finally:
                    os.close(fd)
            if motif:
                trouves.append(f'{p[len(racine):] or "/"} ({motif})')
                if len(trouves) >= limite:
                    return trouves
    return trouves


def uki_ligne(fichier: str) -> str | None:
    """Ligne de commande du noyau rangée dans une UKI (section .cmdline du fichier PE), ou None si elle est illisible."""
    import struct
    try:
        with open(fichier, 'rb') as f:
            tete = f.read(4096)
            pe = struct.unpack_from('<I', tete, 0x3c)[0]
            if tete[:2] != b'MZ' or tete[pe:pe + 4] != b'PE\0\0':
                return None
            nb, opt = struct.unpack_from('<H', tete, pe + 6)[0], struct.unpack_from('<H', tete, pe + 20)[0]
            for i in range(min(nb, 64)):
                nom, taille, _, brut, pos = struct.unpack_from('<8sIIII', tete, pe + 24 + opt + 40 * i)
                if nom.rstrip(b'\0') == b'.cmdline':
                    f.seek(pos)
                    return f.read(min(taille, brut, 65536)).split(b'\0')[0].decode('utf-8', 'replace').strip()
    except (OSError, struct.error, IndexError):
        pass
    return None


def ligne_ajoutee(fichier: str) -> str | None:
    """Ce que la ligne de commande du démarrage porte EN PLUS (ou à la place) de celle de l'UKI en service : '' si elles
    sont identiques, None si l'UKI est illisible. Un module additionnel de systemd-boot, une entrée de démarrage ou
    l'hyperviseur (chaîne SMBIOS) peuvent la changer sans toucher à l'UKI, dont l'empreinte reste bonne."""
    attendue = uki_ligne(fichier)
    if attendue is None:
        return None
    a, r = ' '.join(attendue.split()), ' '.join((lire('/proc/cmdline', '') or '').split())
    if r == a:
        return ''
    return r[len(a):].strip() if r.startswith(a + ' ') else r or '(vide)'


def _uki_du_noyau(fichier: str) -> str:
    """UKI dont vient le noyau qui tourne : celle du système en service, sauf après un soft-reboot (noyau gardé)."""
    n = _voies()._entree_noyau() if _voies().voie_demarrage() == 'soft-reboot' else ''
    return f'{ESP}/EFI/Linux/{n or fichier}'


def controle_ligne(fichier: str) -> tuple[bool, str]:
    """(conforme, détail) : ligne de commande du démarrage comparée à celle de l'UKI signée. Un ajout de l'hyperviseur
    est affiché sans être un écart : il tient déjà toute la machine."""
    plus = ligne_ajoutee(fichier)
    if plus == '':
        return True, 'identique à celle de l\'UKI signée'
    if plus is None:
        return False, 'section .cmdline de l\'UKI illisible'
    if plus == _voies().ligne_ajout_attendu():
        return True, 'UKI signée, plus la marque de la relance directe du noyau (kexec)'
    if plus == ' '.join(smbios_ajouts()):
        return True, f'UKI signée, plus un ajout de l\'hyperviseur (SMBIOS) : {plus[:200]}'
    return False, f'DIFFÉRENTE de celle de l\'UKI signée : {plus[:200]}'


def smbios_ajouts() -> list[str]:
    """Ajouts à la ligne de commande demandés par l'hyperviseur (chaînes SMBIOS de type 11, smbios-type-11(7))."""
    import glob
    run(['modprobe', '-q', 'dmi_sysfs'], check=False)
    out = []
    for p in sorted(glob.glob('/sys/firmware/dmi/entries/11-*/raw')):
        try:
            with open(p, 'rb') as f:
                b = f.read(65536)
        except OSError:
            continue
        for s in b[b[1]:].split(b'\0') if len(b) > 1 else ():
            m = re.fullmatch(r'io\.systemd\.(?:stub|boot)\.kernel-cmdline-extra=(.*)', s.decode('utf-8', 'replace'), re.S)
            if m:
                out.append(' '.join(m.group(1).split()))
    return out


LOADER_CONF_RE = re.compile(r'timeout \d{1,3}|console-mode [a-z0-9]+|editor no|auto-entries no|auto-firmware no|default (secours-|[a-z][a-z0-9-]*_)\*')


PI_EMPREINTES = '/usr/lib/socle-immuable/raspberry-pi.sha256'


def _pi_ecarts() -> list[str]:
    """Raspberry Pi : son programme de démarrage lit la racine de l'ESP (config.txt, start4.elf, et recovery.bin ou autoboot.txt s'ils y
    sont). Liste fermée ; RPI_EFI.fd garde ses réglages dans son propre fichier, seul son nom est contrôlé."""
    connus: dict[str, set] = {}
    for l in (lire(PI_EMPREINTES, '') or '').splitlines():
        if l.strip() and not l.startswith('#'):
            h, n = l.split(None, 1)
            connus.setdefault(n.lower(), set()).add(h)
    if not connus:                                    # socle amd64
        return []
    out = []
    for d in ('', 'overlays/'):
        for e in sorted(os.scandir(f'{ESP}/{d}') if os.path.isdir(f'{ESP}/{d}') else (), key=lambda e: e.name):
            n = d + e.name
            if e.is_dir(follow_symlinks=False):
                if d or e.name.lower() not in ('efi', 'loader', 'socle', 'overlays'):
                    out.append(f'{n}/')
            elif not e.is_file(follow_symlinks=False) or n.lower() not in connus:
                out.append(n)
            elif n.lower() != 'rpi_efi.fd' and sha256_fichier(e.path) not in connus[n.lower()]:
                out.append(f'{n} (différent du fichier livré)')
    return out


def esp_ecarts(app: str) -> list[str]:
    """Fichiers de l'ESP qui peuvent changer ce qui démarre sans être du socle : liste fermée. Sans Secure Boot, rien
    n'empêche de les poser disque en main ; ce contrôle les fait voir (étude, « Limites »)."""
    out, sums = _pi_ecarts(), {}
    chargeurs = {f'efi/boot/boot{EFI_ARCH}.efi', f'efi/systemd/{CHARGEUR}'}
    for racine, dossiers, fichiers in os.walk(ESP):
        rel = os.path.relpath(racine, ESP)
        rel = '' if rel == '.' else rel + '/'
        bas = rel.lower()
        for d in list(dossiers):
            if os.path.islink(os.path.join(racine, d)):
                out.append(rel + d)
        if bas == 'efi/linux/':
            out += [f'{rel}{d}/' for d in dossiers]         # <uki>.efi.extra.d : modules lus par systemd-stub
            dossiers[:] = []
        for n in sorted(fichiers):
            chemin, c = rel + n, (rel + n).lower()
            if bas.startswith('loader/'):
                if c not in ('loader/loader.conf', 'loader/random-seed', 'loader/entries.srel'):
                    out.append(chemin)
            elif c.endswith('.efi') and c not in chargeurs:
                m = re.fullmatch(r'(secours-)?([a-z][a-z0-9-]*)_(\d+\.\d+\.\d+)(?:\+\d+(?:-\d+)?)?\.efi', n)
                if bas != 'efi/linux/' or not m or m.group(2) != app:
                    out.append(chemin)
                    continue
                v = m.group(3)
                if v not in sums:
                    s, ok, _ = _sums_locaux(v, app)
                    sums[v] = s if ok else {}
                if sums[v].get(f'{m.group(1) or ""}{app}_{v}.efi') != sha256_fichier(os.path.join(racine, n)):
                    out.append(f'{chemin} (absente des empreintes signées ou différente)')
    conf = [l.strip() for l in (lire(f'{ESP}/loader/loader.conf', '') or '').splitlines() if l.strip()]
    if 'editor no' not in conf or any(not LOADER_CONF_RE.fullmatch(l) for l in conf):
        out.append('loader/loader.conf (réglages inattendus)')
    # systemd-boot lit aussi une partition XBOOTLDR, et le microprogramme toute autre ESP du disque
    try:
        parts = table_partitions()
    except Exception:
        parts = []
    types = [(p.get('type') or '').upper() for p in parts]
    out += [f'{p.get("node")} (partition de démarrage en plus)' for p in parts
            if (p.get('type') or '').upper() == 'BC13C2FF-59E6-4262-A352-B275FD6F7172']
    if types.count('C12A7328-F81F-11D2-BA4B-00A0C93EC93B') > 1:
        out.append('seconde partition EFI sur le disque système')
    return out


# Écarts qu'un redémarrage peut corriger : ils ne vivent qu'en mémoire. Un écart sur un disque (image, ESP, exécutable posé par un
# service dans les données) serait encore là ensuite, et la machine redémarrerait à chaque contrôle.
REDEMARRAGE_UTILE = {'dm-verity', 'blocs lus', 'appli : dm-verity', 'appli : blocs lus', 'montage des données', 'bascule préparée'}


def _redemarrage_auto_permis() -> bool:
    """Un redémarrage automatique au plus par jour, noté AVANT d'être demandé ; sans disque de données pour le noter : aucun."""
    if not os.path.ismount(DONNEES):
        return False
    p = f'{ETAT_SOCLE}/integrite-redemarrage.json'
    try:
        ts = json.loads(_lire_ordinaire(p) or b'0')
        if isinstance(ts, (int, float)) and abs(time.time() - ts) < 86400:
            return False
        ecrire_atomique(p, json.dumps(int(time.time())), 0o600)
    except (OSError, ValueError, RecursionError):
        return False
    return True


def integrite(planifie: bool = False, verrou_tenu: bool = False) -> dict:
    """verrou_tenu : l'appelant tient déjà le verrou des mises à jour (et n'écrit rien) ; l'ESP est alors contrôlée elle aussi."""
    noter_heure()
    t0 = time.time()
    e = etat_initramfs()
    cf = app_conf()
    app = _app_image(cf)
    osr = os_release()
    version = osr.get('IMAGE_VERSION', '')
    controles = []

    def c(nom, ok, detail):
        controles.append({'controle': nom, 'ok': bool(ok), 'detail': detail})

    rh = e.get('roothash', '')
    # 1. table dm-verity de la racine
    dm = e.get('dm_systeme') or 'socle-root'
    p = run(['dmsetup', 'table', dm], check=False)
    c('dm-verity', p.returncode == 0 and ' verity ' in f' {p.stdout} ' and rh in p.stdout,
      'racine servie par dm-verity, empreinte attendue' if rh in p.stdout else f'table inattendue : {p.stdout.strip()[:120] or p.stderr.strip()[:120]}')
    s = run(['veritysetup', 'status', dm], check=False)
    corrompu = 'corrupted' in s.stdout.lower()
    c('blocs lus', s.returncode == 0 and not corrompu, 'aucun bloc altéré lu depuis le démarrage' if not corrompu else 'bloc altéré détecté')
    # 2. relecture complète de l'image (espace utilisateur, sans passer par la cible dm)
    data, hsh = e.get('partition_systeme', ''), e.get('partition_verity', '')
    if data and hsh and e.get('media') == 'disque':
        t = time.time()
        v = run(['veritysetup', 'verify', data, hsh, rh], check=False, timeout=3600)
        c('image système', v.returncode == 0, f'relue bloc par bloc en {time.time() - t:.0f} s' if v.returncode == 0
          else 'ÉCART : ' + (v.stderr.strip() or v.stdout.strip())[:200])
    elif e.get('media') == 'cd':
        c('image système', True, 'support d\'installation (lecture seule)')
    # 3. ESP : chargeur contre la copie de l'image (vérifiée), UKI contre les empreintes signées
    if os.path.isdir(f'{ESP}/EFI'):
        ref = f'/usr/lib/systemd/boot/efi/{CHARGEUR}'
        if os.path.exists(ref):
            h = sha256_fichier(ref)
            for f in (f'EFI/BOOT/BOOT{EFI_ARCH.upper()}.EFI', f'EFI/systemd/{CHARGEUR}'):
                pf = f'{ESP}/{f}'
                if os.path.exists(pf):
                    hf = sha256_fichier(pf)
                    autre = '' if hf == h else next((v for v in sorted({x['version'] for x in entrees()}) for s, ok, _ in
                                                     (_sums_locaux(v, app),) if ok and s.get(CHARGEUR) == hf), '')
                    c(f'chargeur {f}', hf == h or autre, 'identique à celui de l\'image' if hf == h else
                      (f'celui de la version {autre} installée, signé' if autre else 'DIFFÉRENT de celui de l\'image'))
        sums, sig_ok, detail = _sums_locaux(version, app)
        c('empreintes signées', sig_ok, detail)
        cle_secours = e.get('secours') == '1'
        nom = f'{"secours-" if cle_secours else ""}{app}_{version}.efi'
        ent = [x for x in entrees() if x['version'] == version and x['secours'] == cle_secours]
        if sig_ok and nom in sums and ent:
            h = sha256_fichier(f'{ESP}/EFI/Linux/{ent[0]["fichier"]}')
            c('UKI en service', h == sums[nom], f'{ent[0]["fichier"]} conforme aux empreintes signées' if h == sums[nom] else f'{ent[0]["fichier"]} DIFFÉRENTE des empreintes signées')
            c('ligne de commande du noyau', *controle_ligne(_uki_du_noyau(ent[0]['fichier'])))
            # empreinte racine publiée (UUID des fichiers) = empreinte servie
            pub = roothash_publiee(sums, app, version)
            if pub:
                c('empreinte racine publiée', pub == rh, 'identique à l\'empreinte servie' if pub == rh else 'différente de l\'empreinte servie')
        elif sig_ok:
            c('UKI en service', False, 'UKI de la version en service introuvable')
        with _verrou_maj(attendre=False) as libre:
            if libre or verrou_tenu:
                ecarts_esp = esp_ecarts(app)
                c('fichiers de démarrage', not ecarts_esp, 'aucun fichier inattendu sur l\'ESP' if not ecarts_esp
                  else f'{len(ecarts_esp)} inattendu(s) sur l\'ESP : ' + ', '.join(ecarts_esp[:5]))
            else:
                c('fichiers de démarrage', True, 'mise à jour en cours, contrôlés au prochain passage')
    # 3 bis. image de l'appli (appliance à deux images) : dm-verity, relecture, manifeste signé, compatibilité
    if deux_images():
        _couches().integrite(c)
    _voies().integrite(c)
    # 4. disque de données
    if os.path.ismount(DONNEES):
        mo = [l.split() for l in (lire('/proc/self/mounts', '') or '').splitlines()]
        opts = next((m[3] for m in mo if len(m) > 3 and m[1] == DONNEES), '')
        c('montage des données', all(o in opts.split(',') for o in ('noexec', 'nosuid', 'nodev')), f'options {opts}')
        ex = scan_executables()
        c('exécutables sur les données', not ex, 'aucun' if not ex else f'{len(ex)} trouvé(s) : ' + ', '.join(ex[:5]))
        lie, servi = (lire(DONNEES_UUID, '') or '').strip(), _uuid_donnees()
        if lie:
            attendu = (lire(_jeton_conf(), '') or '').strip()
            if lie != servi:
                c('disque de données lié', False, f'UUID {servi} au lieu de {lie}')
            elif not attendu:
                c('disque de données lié', True, f'UUID {servi} (jeton de liaison posé au prochain démarrage)')
            else:
                bon = hmac.compare_digest(attendu, _jeton_empreinte())
                c('disque de données lié', bon, f'UUID {servi}, jeton de liaison conforme' if bon
                  else f'UUID {servi}, jeton de liaison absent ou différent')
    elif not (deux_images() and e.get('socle_seul') == '1'):
        c('disque de données', False, 'absent : état de l\'appli en RAM')
    ok = all(x['ok'] for x in controles)
    r = {'ts': int(time.time()), 'ok': ok, 'duree_s': round(time.time() - t0, 1), 'version': version,
         'roothash': rh, 'controles': controles, 'planifie': planifie}
    ecrire_atomique(INTEGRITE, json.dumps(r, ensure_ascii=False, indent=1))
    try:
        hist = json.loads(_lire_ordinaire(INTEGRITE_HIST) or b'[]')
        hist = [x for x in hist if isinstance(x, dict)][-199:] + [{k: r[k] for k in ('ts', 'ok', 'duree_s')} |
                                                                  {'ecarts': [x['controle'] for x in controles if not x['ok']]}]
        if os.path.ismount(DONNEES):
            ecrire_atomique(INTEGRITE_HIST, json.dumps(hist), 0o600)
    except Exception:
        pass
    if not ok:
        ecarts = '; '.join(f'{x["controle"]} : {x["detail"]}' for x in controles if not x['ok'])
        alerte('socle-integrite', 'danger', f'contrôle d\'intégrité en échec : {ecarts}')
        if planifie and reglages()['integrite']['redemarrage_auto'] and \
                any(not x['ok'] and x['controle'] in REDEMARRAGE_UTILE for x in controles) and _redemarrage_auto_permis():
            journal('intégrité : redémarrage propre automatique demandé (réglage)', 'warning')
            # unité à part : lancé en simple enfant, il serait tué avec ce contrôle dès qu'il se termine
            p = run(['systemd-run', '--no-block', '--collect', '--unit=socle-nettoyage-integrite', sys.executable, __file__,
                     'nettoyage', '--maintenant', '--motif', 'integrite'], check=False)
            if p.returncode and run(['systemctl', 'is-active', '--quiet', 'socle-nettoyage-integrite.service'], check=False).returncode:
                alerte('socle-nettoyage', 'warn', 'redémarrage « nettoyage » non fait (integrite) : unité systemd refusée')
    else:
        alerte('socle-integrite', 'ok', 'contrôle d\'intégrité réussi')
    return r


# ============================================================================================== attestation
def attester(depuis: str | None = None) -> dict:
    """Empreinte de l'image en service comparée à celle publiée : SHA256SUMS de la release (signature vérifiée avec la
    clé de l'éditeur embarquée dans l'image), UUID des fichiers = empreinte racine, UKI comparée octet pour octet."""
    cf = app_conf()
    app, depot = _app_image(cf), cf.get('SOCLE_GITHUB', '')
    if deux_images():
        depot = _couches()._depot('socle')
    version = os_release().get('IMAGE_VERSION', '')
    rh = etat_initramfs().get('roothash', '')
    base = depuis or f'https://github.com/{depot}/releases/download/v{version}'
    if base.startswith('/'):                                # dossier local de root (fichiers publiés sur un support)
        base = 'file://' + base
    out = {'ts': int(time.time()), 'version': version, 'source': base, 'roothash': rh, 'controles': []}
    ent = [x for x in entrees() if x['version'] == version and not x['secours']]
    uki = sha256_fichier(f'{ESP}/EFI/Linux/{ent[0]["fichier"]}') if ent else None
    out['uki_sha256'] = uki
    try:
        with tempfile.TemporaryDirectory() as t:
            for n in ('SHA256SUMS', 'SHA256SUMS.gpg'):
                req = urllib.request.Request(f'{base}/{_nom_publie(n)}', headers={'User-Agent': 'socle-immuable'})
                with urllib.request.urlopen(req, timeout=30) as r, open(f'{t}/{n}', 'wb') as f:
                    _recopier(r, f, 4 << 20, n, 60)
            ok, detail = verifier_signature(f'{t}/SHA256SUMS', f'{t}/SHA256SUMS.gpg')
            out['controles'].append({'controle': 'signature des empreintes publiées', 'ok': ok, 'detail': detail})
            sums = parse_sums(lire(f'{t}/SHA256SUMS', ''))
    except Exception as e:
        out['ok'] = False
        out['erreur'] = f'empreintes publiées injoignables : {e}'
        return out
    pub = roothash_publiee(sums, app, version)
    out['roothash_publiee'] = pub
    out['controles'].append({'controle': 'empreinte racine (dm-verity)', 'ok': bool(pub) and pub == rh,
                             'detail': 'identique' if pub == rh else ('absente de la publication' if not pub else 'DIFFÉRENTE')})
    pu = sums.get(f'{app}_{version}.efi')
    out['uki_sha256_publiee'] = pu
    out['controles'].append({'controle': 'image noyau unifiée (UKI)', 'ok': bool(pu) and pu == uki,
                             'detail': 'identique' if pu == uki else ('absente de la publication' if not pu else 'DIFFÉRENTE')})
    if os.path.isdir(f'{ESP}/EFI') and ent:
        (ok, detail), ecarts_esp = controle_ligne(_uki_du_noyau(ent[0]['fichier'])), esp_ecarts(app)
        out['controles'].append({'controle': 'ligne de commande du noyau', 'ok': ok, 'detail': detail})
        out['controles'].append({'controle': 'fichiers de démarrage', 'ok': not ecarts_esp, 'detail': 'aucun fichier inattendu sur l\'ESP'
                                 if not ecarts_esp else f'{len(ecarts_esp)} inattendu(s) sur l\'ESP : ' + ', '.join(ecarts_esp[:5])})
    if deux_images():
        _couches().attester(depuis, out)
    out['ok'] = all(x['ok'] for x in out['controles'])
    return out


# ============================================================================================== santé, fichiers
SONDE_SANTE = 1                              # secondes entre deux regards sur le service principal
SAIN_COURT = (90, 120, 180)                  # mise en service sans redémarrage complet : plancher, défaut, plafond (secondes)
PROGRES_MAX = 3600                           # un démarrage qui avance ne prolonge jamais l'attente au-delà


def attente_sante(court: bool) -> int:
    """Secondes laissées à l'appli pour répondre. `court` : mise en service sans redémarrage complet (SOCLE_SAIN_ATTENTE_COURTE),
    où la version précédente doit revenir vite ; le démarrage complet garde son délai long (SOCLE_SAIN_ATTENTE)."""
    conf = app_conf()
    if not court:
        return int(conf.get('SOCLE_SAIN_ATTENTE', '900') or 900)
    bas, defaut, haut = SAIN_COURT
    v = conf.get('SOCLE_SAIN_ATTENTE_COURTE', '')
    return min(haut, max(bas, int(v))) if re.fullmatch(r'\d{1,6}', v) else defaut


def _progres() -> str:
    """Avancement que l'appli écrit pendant un démarrage long (SOCLE_PROGRES, fichier sous /run) : seul son changement compte.
    Le service peut écrire ce qu'il veut : ni lien ni fichier spécial suivi, 200 octets lus, rien n'est affiché ni exécuté."""
    f = app_conf().get('SOCLE_PROGRES', '')
    if not re.fullmatch(r'/run(/[A-Za-z0-9_-][A-Za-z0-9._-]*)+', f):
        return ''
    try:
        fd = os.open(f, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return ''
    try:
        return os.read(fd, 200).decode('utf-8', 'replace') if stat.S_ISREG(os.fstat(fd).st_mode) else ''
    except OSError:
        return ''
    finally:
        os.close(fd)


def controle_sante(court: bool, reste: float | None = None, guet: float | None = None) -> str:
    """Contrôle de santé de l'appli (SOCLE_SAIN) : '' = saine, sinon la cause. `guet` : version à l'essai, démarrée à cette
    heure ; la panne se lit alors dans les faits (service qui s'arrête en erreur, erreur fatale déclarée), sans attendre le
    délai, qui ne reste que pour une appli vivante mais muette. Ce délai est prolongé tant que l'appli signale qu'elle avance
    (migration de sa base) : une version saine mais lente n'est jamais interrompue au milieu d'une écriture. `court` : délai de
    la mise en service sans redémarrage complet. `reste` : secondes déjà entamées."""
    cmd = app_conf().get('SOCLE_SAIN')
    if not cmd:
        return ''
    v = _voies()
    delai = attente_sante(court)
    debut = time.monotonic()
    fin = debut + (delai if reste is None else reste)
    p = subprocess.Popen(shlex.split(cmd), stdin=subprocess.DEVNULL, start_new_session=True)
    vu, vus = _progres(), 0
    while True:
        try:
            if p.wait(max(0.0, min(SONDE_SANTE, fin - time.monotonic()))) == 0:
                return ''
            cause = v.panne(guet) if guet is not None else ''
            return cause or 'contrôle de santé de l\'appli en échec' + (v.dernieres(v.principal(), guet) if guet is not None else '')
        except subprocess.TimeoutExpired:
            pass
        n = _progres()
        if n and n != vu:
            vu, fin = n, max(fin, min(time.monotonic() + delai, debut + PROGRES_MAX))
        cause = v.panne(guet) if guet is not None else ''
        vus = vus + 1 if cause else 0                    # deux regards de suite : jamais un état de passage
        if vus >= 2 or time.monotonic() >= fin:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(p.pid, signal.SIGKILL)
            p.wait()
            return cause or 'l\'appli ne répond pas dans le délai du contrôle de santé' + (
                v.dernieres(v.principal(), guet) if guet is not None else '')


def sain() -> int:
    v = _voies()
    if v.bascule_manquee():
        journal('racine préparée non prise par systemd : redémarrage complet', 'err')
        redemarrer_complet()
        return 1
    e = etat_initramfs()
    if e.get('donnees') and e.get('media') == 'disque' and not os.path.ismount(DONNEES):
        # soft-reboot demandé à la main, sans racine préparée : systemd a démonté le disque de données, rien ne le remonte
        journal('disque de données démonté : redémarrage complet', 'err')
        redemarrer_complet()
        return 1
    essai = efivar('LoaderBootCountPath') is not None if v.entree_courante() is None else en_essai()
    if _acces().reinit_en_attente():
        # appli fermée exprès, pas en panne : l'attendre cacherait l'accueil, qui dit quoi faire. Essai ou voie rapide : redémarrage complet
        journal('réinitialisation pas finie : appli fermée, santé non contrôlée', 'err')
        if essai or v.voie_demarrage() != 'complet' or (deux_images() and _couches().essai_en_cours()):
            redemarrer_complet()
            return 1
        return 0
    ok = True
    if deux_images() and e.get('socle_seul') == '1' and e.get('media') == 'disque' and e.get('secours') != '1':
        # aucune appli chargée : jamais un démarrage sain (un socle à l'essai serait validé alors que rien ne tourne)
        journal('socle seul : aucune image d\'appli chargée, démarrage non sain', 'err')
        ok = False
    else:
        cause = controle_sante(v.voie_demarrage() == 'soft-reboot', guet=v.guet_depuis())
        ok = not cause
        if cause:
            v.noter_panne(cause)
            v.dernier_essai()
    if ok and (perdues := v.cartes_perdues()):
        # le contrôle de l'appli interroge souvent 127.0.0.1 : il ne voit pas une machine devenue injoignable
        journal(f'cartes réseau non revenues : {", ".join(perdues)}', 'err')
        ok = False
    if ok:
        journal(f'démarrage sain{" (essai validé)" if essai else ""}')
        if deux_images():
            try:
                _couches().sain_ok()           # version à l'essai de l'appli → version en service
            except Exception as e:
                journal(f'essai de l\'appli non fermé : {e}', 'err')
        try:
            v.valider()
        except Exception as e:
            journal(f'mise en service non terminée : {e}', 'err')
        v.oublier_panne()                      # montrée ci-dessus par la version reprise
        try:
            fichiers_sauver()
        except Exception as e:
            journal(f'fichiers d\'identité non sauvés : {e}', 'warning')
        return 0
    if deux_images() and not essai and _couches().essai_en_cours():
        # appli à l'essai non saine : l'initramfs a décompté l'essai à ce démarrage ; au dernier, il reprend la
        # version en service
        journal(f'{_couches().essai_en_cours()} à l\'essai NON saine : redémarrage (retour automatique à la '
                f'version en service une fois les essais épuisés)', 'err')
        redemarrer_complet()
        return 1
    if essai and not essais_epuises():
        journal('démarrage d\'essai NON sain : redémarrage (l\'entrée perd un essai, retour automatique ensuite)', 'err')
        redemarrer_complet()
    elif v.voie_demarrage() != 'complet':
        journal('démarrage NON sain après une mise en service sans redémarrage complet : redémarrage complet', 'err')
        redemarrer_complet()
    else:
        alerte('socle-sante', 'danger', 'contrôle de santé du démarrage en échec')
    return 1


def fichiers_sauver() -> list[str]:
    if not os.path.ismount(DONNEES):
        return []
    faits = []
    for f in app_conf().get('SOCLE_FICHIERS', '').split():
        if not f.startswith('/') or not os.path.isfile(f):
            continue
        dst = f'{DONNEES}/fichiers{f}'
        garde = _lire_ordinaire(dst)
        if garde is not None and garde == _lire_ordinaire(f):
            continue
        if os.path.lexists(dst) and (os.path.islink(dst) or not os.path.isfile(dst)):
            os.unlink(dst) if not os.path.isdir(dst) or os.path.islink(dst) else _effaceur().retirer(dst)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        st = os.stat(f)
        shutil.copy2(f, dst)
        os.chmod(dst, stat.S_IMODE(st.st_mode) & 0o666)
        os.chown(dst, st.st_uid, st.st_gid)
        faits.append(f)
    return faits


# ============================================================================================== disque de données lié
# Le disque de données est lié à la machine par deux valeurs gardées sur la partition de configuration (disque système) :
# l'UUID de son système de fichiers (donnees.uuid) et l'empreinte SHA-256 d'un jeton aléatoire (donnees.jeton) écrit
# sur le disque de données lui-même (socle/liaison.jeton, root, 0600). L'initramfs ne monte que le disque qui porte
# l'UUID, l'étiquette ET le jeton : l'UUID est une valeur affichée et recopiable (un client iSCSI / NVMe peut la donner
# à son volume), le jeton n'est jamais affiché ni exporté, et la partition de configuration n'en garde que l'empreinte.
def _uuid_donnees() -> str:
    dev = etat_initramfs().get('donnees', '')
    if not dev:
        return ''
    p = run(['blkid', '-c', '/dev/null', '-s', 'UUID', '-o', 'value', dev], check=False)
    u = (p.stdout or '').strip()
    return u if re.fullmatch(r'[0-9a-fA-F-]{8,36}', u) else ''


def _jeton_empreinte() -> str:
    """SHA-256 du jeton de liaison du disque de données monté ('' : absent, lien, fichier spécial ou trop court).
    Même calcul que l'initramfs (sha256 des 4096 premiers octets du fichier)."""
    try:
        fd = os.open(_etat('liaison.jeton'), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return ''
    with os.fdopen(fd, 'rb') as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            return ''
        b = f.read(4096)
    return hashlib.sha256(b).hexdigest() if len(b) >= 32 else ''


def _jeton_assurer() -> str:
    """Jeton de liaison présent sur le disque de données (créé s'il manque : 32 octets aléatoires en hexadécimal) ;
    renvoie son empreinte. Un jeton déjà là est gardé : l'empreinte de la partition de configuration reste valable si
    l'écriture suivante est interrompue."""
    h = _jeton_empreinte()
    if not h:
        try:
            os.unlink(_etat('liaison.jeton'))          # lien ou fichier spécial posé à la place : retiré, jamais suivi
        except OSError:
            pass
        ecrire_atomique(_etat('liaison.jeton'), secrets.token_hex(32) + '\n', 0o600)
        h = _jeton_empreinte()
    if not h:
        raise SocleErreur('jeton de liaison du disque de données illisible')
    return h


def _identifiants_neufs(u: str) -> str:
    """Premier démarrage d'une machine déployée depuis une image (OVA) : toutes portent les identifiants de systèmes de
    fichiers posés à la construction. De nouveaux sont tirés pour la configuration et les données (ext4 monté, tune2fs(8)) :
    deux appliances ne se confondent plus quand l'hyperviseur rattache un disque de l'une à l'autre. Renvoie l'UUID des
    données ; sans effet si le système de fichiers ne le permet pas, le jeton de liaison les départage déjà."""
    e = etat_initramfs()
    for dev in (e.get('conf', ''), e.get('donnees', '')):
        if dev:
            try:
                p = run(['tune2fs', '-U', 'random', dev], check=False)
                detail = raison(p, 200) if p.returncode else ''
            except (OSError, SocleErreur, subprocess.TimeoutExpired) as ex:        # jamais bloquant pour la liaison
                detail = str(ex)[:200]
            if detail:
                journal(f'identifiant de {dev} gardé : {detail}')
    return _uuid_donnees() or u


def lier_donnees(forcer: bool = False) -> dict:
    """Lie le disque de données monté à la machine : UUID et empreinte du jeton de liaison écrits sur la partition de
    configuration (s'ils manquent, ou forcer : disque de données remplacé, accès système ouvert). Une machine liée par
    le seul UUID (socle d'avant le jeton) reçoit son jeton au premier démarrage. Forcer sans disque de données monté
    (disque remplacé, donc refusé par l'initramfs) : liaison retirée, le disque étiqueté présent au démarrage suivant
    est lié à son tour."""
    if etat_initramfs().get('secours') == '1':
        return {'lie': None, 'detail': 'dépannage depuis le support d\'installation : rien à lier'}
    if not os.path.ismount(CONF):
        return {'lie': None, 'detail': 'disque de données ou partition de configuration absent'}
    actuel = (lire(DONNEES_UUID, '') or '').strip()
    if not os.path.ismount(DONNEES):
        if forcer and (actuel or os.path.lexists(_jeton_conf())):
            _remonter('rw')
            try:
                for f in (DONNEES_UUID, _jeton_conf()):
                    try:
                        os.unlink(f)
                    except OSError:
                        pass
                for n in SCEAUX_APPLI:        # disque remplacé sur ordre de l'administrateur : ses comptes seront adoptés
                    _sceau_retirer(n)
                os.sync()
            finally:
                _remonter('ro')
            journal(f'liaison du disque de données retirée (UUID {actuel or "?"}) : le disque étiqueté présent au '
                    'prochain démarrage sera lié', 'notice')
            return {'lie': None, 'detail': 'liaison retirée : disque lié au prochain démarrage', 'delie': True}
        return {'lie': None, 'detail': 'disque de données ou partition de configuration absent'}
    u = _uuid_donnees()
    if not u:
        raise SocleErreur('UUID du disque de données illisible')
    jeton = (lire(_jeton_conf(), '') or '').strip()
    if actuel and not forcer and (jeton or actuel != u):
        return {'lie': actuel, 'detail': 'déjà lié', 'jeton': bool(jeton)}
    # première liaison, ou jeton à ajouter (machine liée par l'UUID seul) : le disque monté a été choisi sans jeton.
    # Plusieurs disques candidats à ce démarrage (compte de l'initramfs) = on ne sait pas lequel est celui de la
    # machine : rien n'est scellé, l'administrateur tranche (lier-donnees --forcer, accès système ouvert) (revue Y2-4 / T3-3)
    cand = str(etat_initramfs().get('donnees_candidats') or '')
    if not forcer and cand.isdigit() and int(cand) > 1:
        alerte('socle-donnees-ambigu', 'danger',
               f'{cand} disques portent l\'étiquette et l\'identifiant du disque de données : liaison refusée, '
               'retirer le disque en trop puis redémarrer (ou « socle lier-donnees --forcer », accès système ouvert)')
        raise SocleErreur(f'{cand} disques de données candidats : liaison refusée')
    if not forcer and not jeton and os.path.lexists(_etat('liaison.jeton')):
        # jeton déjà sur le disque alors que la partition de configuration n'en garde pas l'empreinte : liaison
        # retirée hors commande, disque venu d'ailleurs, ou coupure entre les deux écritures — signalé, pas refusé
        alerte('socle-donnees-jeton-present', 'warning',
               'le disque de données porte déjà un jeton de liaison que la partition de configuration ne connaît pas : '
               'adopté, à vérifier si ce disque n\'est pas celui attendu')
    neuf = not forcer and not actuel and not jeton and not os.path.lexists(_etat('liaison.jeton'))
    h = _jeton_assurer()
    _remonter('rw')
    try:
        if neuf:
            u = _identifiants_neufs(u)
        ecrire_atomique(DONNEES_UUID, u + '\n', 0o644)
        ecrire_atomique(_jeton_conf(), h + '\n', 0o600)
        if forcer:
            for n in SCEAUX_APPLI:        # disque remplacé sur ordre de l'administrateur : ses comptes sont adoptés
                _sceau_retirer(n)
        os.sync()
    finally:
        _remonter('ro')
    if actuel == u and not forcer:
        journal(f'disque de données lié (UUID {u}) : jeton de liaison ajouté', 'notice')
        return {'lie': u, 'detail': 'jeton de liaison ajouté', 'jeton': True}
    journal(f'disque de données lié à la machine : UUID {u} et jeton de liaison'
            + (f' (remplace {actuel})' if actuel else ''), 'notice')
    return {'lie': u, 'detail': 'lié', 'jeton': True}


# ============================================================================================== état scellé
# Un petit état détenu par root (empreinte du mot de passe de l'appliance) est gardé en DOUBLE : sur le disque de données,
# où l'appli le lit et l'écrit, et sur la partition de configuration (disque système), qui fait foi. Qui écrit le disque
# de données machine éteinte (disque rattaché à une autre VM, copie modifiée) ne peut plus choisir ce mot de passe : au
# démarrage suivant, la copie qui fait foi est remise et l'écart est signalé (revue T-13). L'administrateur légitime
# garde le sien : rien n'est jamais bloqué. Limite : qui écrit aussi le disque système n'est pas arrêté (docs/technique.md).
SCEAU_NOM_RE = re.compile(r'^[a-z][a-z0-9-]{0,31}$')
SCEAU_MAX = 1 << 20
# comptes, jetons et réglages de connexion de l'appli (ksocle.sceau). L'image d'appli qui les scelle le déclare dans son
# app.conf : SOCLE_SCEAUX="acces".
SCEAUX_APPLI = ('acces', 'cluster')          # déclarés par l'appli dans app.conf (SOCLE_SCEAUX) : comptes, clé et membres du cluster


def _sceau(nom: str) -> str:
    if not SCEAU_NOM_RE.fullmatch(nom):
        raise SocleErreur('nom d\'état scellé invalide')
    return f'{CONF}/sceaux/{nom}'


def _lire_ordinaire(p: str, maxi: int = SCEAU_MAX) -> bytes | None:
    """Fichier ordinaire, jamais au travers d'un lien, taille bornée ; None s'il manque, est vide ou n'en est pas un."""
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        b = os.read(fd, maxi + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    return b if 0 < len(b) <= maxi else None


def _json_donnees(p: str):
    """JSON du disque de données, qui n'est pas de confiance : ni FIFO, ni lien, ni fichier démesuré ; None si illisible."""
    try:
        return json.loads(_lire_ordinaire(p) or b'null')
    except (ValueError, RecursionError):
        return None


def sceaux_possibles() -> bool:
    """Partition de configuration montée : une absence de sceau veut alors bien dire « jamais scellé »."""
    return os.path.ismount(CONF)


def _sceau_ram(nom: str) -> str:
    return f'{RUN}/sceaux/{os.path.basename(_sceau(nom))}'


def sceau_lire(nom: str) -> bytes | None:
    """Copie qui fait foi ; None : aucune (machine d'avant les sceaux, disque système neuf, partition absente). Une copie de
    secours en RAM (`sceller(…, secours=True)`) passe avant, jusqu'à l'arrêt."""
    p = _sceau(nom)
    if not os.path.ismount(CONF):
        return None
    return _lire_ordinaire(_sceau_ram(nom)) or _lire_ordinaire(p)


def sceller(nom: str, contenu: bytes, secours: bool = False) -> bool:
    """Écrit la copie qui fait foi. Un fichier du disque de données s'écrit après elle : une coupure entre les deux laisse
    la nouvelle valeur, remise au démarrage. (Sceau « acces » de ksocle : la base est écrite avant ; une coupure annule le
    changement, pas encore confirmé.) False sans partition de configuration (rien à sceller) ; SocleErreur si elle n'a pas
    pu être écrite : l'appelant renonce alors au changement, sinon il serait annulé au démarrage suivant. `secours` (accès
    remis à la console) : partition non inscriptible = copie gardée en RAM (root), valable jusqu'à l'arrêt. Tant que cette
    copie de secours existe, les écritures suivantes la suivent : l'administrateur doit pouvoir recréer son compte."""
    try:
        fait = _sceller(nom, contenu)
    except SocleErreur as e:
        deja = _lire_ordinaire(_sceau_ram(nom)) is not None
        if not (secours or deja) or not 0 < len(contenu) <= SCEAU_MAX:
            raise
        os.makedirs(f'{RUN}/sceaux', mode=0o700, exist_ok=True)
        ecrire_atomique(_sceau_ram(nom), contenu, 0o600)
        if deja:
            journal(f'état scellé « {nom} » gardé en RAM seulement, perdu à l\'arrêt : {e}', 'err')
        else:
            alerte(f'socle-sceau-{nom}-ram', 'danger',
                   f'partition de configuration non inscriptible ({e}) : les accès changés maintenant valent jusqu\'au prochain '
                   'redémarrage, puis les anciens reviennent. Vérifier le disque système (plein ou en erreur), ou le réinstaller '
                   'avec le support d\'installation, qui garde les données')
        return True
    try:
        os.unlink(_sceau_ram(nom))
    except OSError:
        pass
    return fait


def _sceller(nom: str, contenu: bytes) -> bool:
    p = _sceau(nom)
    if not 0 < len(contenu) <= SCEAU_MAX:
        raise SocleErreur('état à sceller vide ou trop grand')
    if not os.path.ismount(CONF):
        return False
    with _verrou_config():
        if _lire_ordinaire(p) == contenu:
            return True
        try:
            _remonter('rw')
            try:
                os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
                ecrire_atomique(p, contenu, 0o600)
                _sync_dossier(os.path.dirname(p))      # pas de sync(2) : il attendrait tous les disques de la machine
                _sync_dossier(CONF)
            finally:
                _relire_seule()
        except OSError as e:
            raise SocleErreur(f'partition de configuration non inscriptible : {e}') from e
    if _lire_ordinaire(p) != contenu:
        raise SocleErreur('partition de configuration : état scellé relu différent')
    return True


def _relire_seule():
    """Partition de configuration remise en lecture seule. L'écriture précédente a réussi : un échec ici est signalé, pas
    levé (l'appelant annulerait un changement déjà scellé, qui reviendrait au démarrage suivant)."""
    try:
        _remonter('ro')
    except (SocleErreur, OSError) as e:
        journal(f'partition de configuration non remise en lecture seule : {e}', 'err')


def _sceau_retirer(nom: str) -> bool:
    """À appeler partition de configuration ouverte en écriture."""
    p = _sceau(nom)
    if not os.path.lexists(p):
        return False
    os.unlink(p)
    _sync_dossier(os.path.dirname(p))
    return True


def sceau_oublier(nom: str, motif: str) -> bool:
    """Copie qui fait foi retirée : l'état du disque de données est adopté au prochain contrôle. Réservé à root, pour un
    geste explicite (disque de données remplacé, image d'appli qui ne scelle pas)."""
    if not os.path.ismount(CONF) or not os.path.lexists(_sceau(nom)):
        return False
    with _verrou_config():
        try:
            _remonter('rw')
            try:
                fait = _sceau_retirer(nom)
            finally:
                _relire_seule()
        except OSError as e:
            raise SocleErreur(f'partition de configuration non inscriptible : {e}') from e
    if fait:
        journal(f'état scellé « {nom} » retiré : {motif}', 'notice')
    return fait


def sceaux_suspendre() -> bool:
    """Au démarrage. Image d'appli qui ne scelle pas les accès (retour à une version d'avant) : elle changera un mot de
    passe sans mettre la copie scellée à jour ; gardée, celle-ci remettrait l'ancien mot de passe à la mise à jour suivante.
    Elle est retirée, puis l'état en place sera adopté. L'image en service est choisie sur le disque système : une écriture
    du disque de données ne mène pas ici."""
    cf = app_conf()
    if not cf.get('SOCLE_APP'):
        return False
    return any([sceau_oublier(n, f'{cf["SOCLE_APP"]} en service ne scelle pas « {n} »')
                for n in SCEAUX_APPLI if n not in cf.get('SOCLE_SCEAUX', '').split()])


def sceau_controler(nom: str, chemin: str, libelle: str) -> str:
    """Au démarrage, avant tout usage de `chemin` (disque de données) : « conforme » ; « scelle » (première fois : la
    valeur en place est adoptée) ; « retabli » (fichier modifié, retiré ou remplacé hors de l'appli : copie qui fait foi
    remise, alerte) ; « absent » (ni l'un ni l'autre, ou pas de partition de configuration)."""
    foi, place = sceau_lire(nom), _lire_ordinaire(chemin)
    if foi is None:
        return 'scelle' if place is not None and sceller(nom, place) else 'absent'
    if place == foi:
        return 'conforme'               # une alerte d'avant reste jusqu'à son acquittement : le redémarrage ne l'efface pas
    if os.path.islink(chemin) or (os.path.lexists(chemin) and not os.path.isfile(chemin)):
        if os.path.isdir(chemin) and not os.path.islink(chemin):
            _effaceur().retirer(chemin)
        else:
            os.unlink(chemin)
    ecrire_atomique(chemin, foi, 0o600)
    alerte(f'socle-sceau-{nom}', 'danger',
           f'{libelle} : modifié sur le disque de données hors de l\'appli (ou disque de données remplacé, ou remis à un '
           'ancien état) ; la valeur gardée par la machine a été remise')
    return 'retabli'


# ============================================================================================== configuration
def _remonter(mode: str):
    run(['mount', '-o', f'remount,{mode}', CONF])


class CleAbsente(SocleErreur):
    """Clé de signature de la configuration absente (disque de données neuf, remplacé ou réinitialisé)."""


def _cle() -> bytes:
    """Clé HMAC de la configuration. Une lecture (liste, version courante, export) ne la crée jamais : clé absente =
    CleAbsente, que l'appelant distingue d'une signature fausse. Seul un enregistrement la crée (_cle_assurer)."""
    if not os.path.ismount(DONNEES):
        raise SocleErreur('disque de données absent : clé de signature de la configuration indisponible')
    b = None
    try:
        with open(CLE_CONFIG, 'rb') as f:
            b = f.read(64)
    except OSError:
        pass
    if not b or len(b) != 32:
        raise CleAbsente('clé de signature de la configuration absente du disque de données')
    return b


def _cle_assurer() -> None:
    """Avant un enregistrement : clé créée si elle manque. Jamais en silence quand des versions existent déjà : tout
    l'historique signé avec l'ancienne clé n'est plus vérifiable."""
    try:
        _cle()
        return
    except CleAbsente:
        pass
    anciennes = len(_gens())
    ecrire_atomique(CLE_CONFIG, secrets.token_bytes(32), 0o600)
    if anciennes:
        journal(f'clé de signature de la configuration recréée : les {anciennes} versions déjà présentes ne sont '
                'plus vérifiables (disque de données neuf ou remplacé)', 'warning')
        alerte('socle-config-cle', 'warning', f'clé de signature de la configuration recréée : {anciennes} '
               'versions antérieures ne sont plus vérifiables (disque de données neuf ou remplacé)')
    else:
        journal('clé de signature de la configuration créée (premier enregistrement)', 'notice')


def _signature(texte: bytes, meta: dict) -> str:
    m = json.dumps(meta, sort_keys=True, ensure_ascii=False).encode()
    return hmac.new(_cle(), hashlib.sha256(texte).digest() + b'\n' + m, hashlib.sha256).hexdigest()


def _gens() -> list[int]:
    try:
        return sorted(int(n[:-5]) for n in os.listdir(f'{CONF}/gen') if re.fullmatch(r'\d+\.yaml', n))
    except OSError:
        return []


@contextlib.contextmanager
def _verrou_config():
    """Un seul écrivain de l'historique signé à la fois (enregistrement, expurgation) : verrou flock(2) sur un fichier que
    seul root ouvre, en RAM (partition en lecture seule comprise)."""
    import fcntl
    os.makedirs(RUN, mode=0o755, exist_ok=True)
    fd = os.open(f'{RUN}/config.verrou', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _sync_dossier(p: str):
    """Entrée de dossier (création, renommage) rendue durable."""
    try:
        fd = os.open(p, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _expurge_journal(n: int) -> tuple[str, bytes | None, dict | None]:
    """Journal d'une réécriture en cours par config_expurger (gen/<n>.expurge : nouveau texte et nouvelle signature
    dans UN fichier, écrit avant de toucher <n>.yaml et <n>.sig). Le texte et sa signature étant deux fichiers, une
    coupure entre leurs deux écritures laissait une version à signature fausse, perdue pour de bon (revue Y2-2).
    Rend ('absent' | 'valide' | 'invalide' | 'inverifiable', texte, signature) : « valide » = signé par la clé de la
    machine pour ce numéro ; il fait alors foi à la place de la paire, que la reprise termine."""
    try:
        with open(os.open(f'{CONF}/gen/{n}.expurge', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC),
                  'rb') as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return 'invalide', None, None
            brut = f.read((8 << 20) + 1)
    except OSError:
        return 'absent', None, None
    try:
        import base64
        d = json.loads(brut)
        texte = base64.b64decode(d['texte'], validate=True)
        sig = d['sig']
        meta = sig['meta']
        if not isinstance(sig.get('hmac'), str) or not isinstance(meta, dict) or meta.get('n') != n \
                or len(texte) > 4 << 20:
            return 'invalide', None, None
        attendu = _signature(texte, meta)
    except SocleErreur:                      # clé absente, disque de données absent : rien n'est vérifiable
        return 'inverifiable', None, None
    except Exception:
        return 'invalide', None, None
    if not hmac.compare_digest(sig['hmac'], attendu):
        return 'invalide', None, None
    return 'valide', texte, sig


def _expurge_reprendre() -> list[int]:
    """Termine les réécritures interrompues (journal valide : paire réécrite d'après lui ; journal invalide ou
    orphelin : retiré, la paire en place reste ce qu'elle est). Appelé partition de configuration en écriture."""
    faits = []
    try:
        noms = sorted(x for x in os.listdir(f'{CONF}/gen') if re.fullmatch(r'\d+\.expurge', x))
    except OSError:
        return faits
    for nom in noms:
        n = int(nom[:-8])
        etat, texte, sig = _expurge_journal(n)
        if etat == 'inverifiable':
            continue                         # gardé : repris quand la clé sera lisible
        if etat == 'valide' and os.path.exists(f'{CONF}/gen/{n}.yaml'):
            ecrire_atomique(f'{CONF}/gen/{n}.yaml', texte, 0o600)
            ecrire_atomique(f'{CONF}/gen/{n}.sig', json.dumps(sig, ensure_ascii=False), 0o600)
            _sync_dossier(f'{CONF}/gen')
            faits.append(n)
        try:
            os.unlink(f'{CONF}/gen/{nom}')
        except OSError:
            pass
    if noms:
        _sync_dossier(f'{CONF}/gen')
    return faits


def _gen(n: int) -> dict:
    etat_j, texte_j, sig_j = _expurge_journal(n)
    if etat_j == 'valide':                   # réécriture interrompue : le journal signé fait foi
        texte, sig = texte_j, sig_j
    else:
        texte = open(f'{CONF}/gen/{n}.yaml', 'rb').read()
        try:
            sig = json.loads(lire(f'{CONF}/gen/{n}.sig', '{}') or '{}')
        except ValueError:
            sig = {}
    if not isinstance(sig, dict):
        sig = {}
    meta = sig.get('meta') or {}
    # raison d'un refus : « cle_absente » (rien n'est vérifiable, ce n'est pas une altération constatée), « non_signee »,
    # « signature » (fichier modifié hors de l'interface), « indisponible » (disque de données absent)
    raison = None
    try:
        # numéro signé = numéro du fichier : une ancienne version recopiée sous un numéro plus récent est refusée
        if not sig.get('hmac') or not isinstance(sig['hmac'], str):
            raison = 'non_signee'
        elif meta.get('n') != n or not hmac.compare_digest(sig['hmac'], _signature(texte, meta)):
            raison = 'signature'
    except CleAbsente:
        raison = 'cle_absente'
    except SocleErreur:
        raison = 'indisponible'
    return {'n': n, 'texte': texte, 'meta': meta, 'valide': raison is None, 'raison': raison,
            'sha256': hashlib.sha256(texte).hexdigest()}


def _ligne(texte, n: int = 300) -> str:
    """Texte d'erreur réduit à une ligne imprimable (journal, alerte, état)."""
    return re.sub(r'\s+', ' ', ''.join(c if c.isprintable() else ' ' for c in str(texte))).strip()[:n]


def config_echec(erreur, auteur: str = '?') -> dict:
    """Enregistrement de la configuration en échec (appelé par le socle, et par l'appli quand elle ne peut pas produire
    son fichier : base restaurée invalide, export en erreur…). L'état de l'appli a alors changé sans nouvelle version
    signée : au démarrage suivant, c'est la dernière version signée, plus ancienne, qui serait réappliquée. L'échec est
    gardé (disque de données), montré par « socle etat » / config-courante, et levé en alerte (une par heure au plus
    tant qu'il dure) au lieu de rester une erreur de page."""
    try:
        avant = json.loads(_lire_ordinaire(_etat('config-echec.json')) or b'null')
    except (ValueError, RecursionError):
        avant = None
    avant = avant if isinstance(avant, dict) else {}
    ts = int(time.time())
    try:
        n = max(_gens(), default=None)
    except Exception:
        n = None
    e = {'ts': ts, 'depuis': avant.get('depuis') or ts, 'echecs': int(avant.get('echecs') or 0) + 1,
         'erreur': _ligne(erreur), 'auteur': _ligne(auteur, QUI_MAX), 'derniere_version': n,
         'alerte_ts': avant.get('alerte_ts') or 0}
    alerter = ts - int(e['alerte_ts'] or 0) >= 3600
    if alerter:
        e['alerte_ts'] = ts
    if os.path.ismount(DONNEES):
        try:
            ecrire_atomique(_etat('config-echec.json'), json.dumps(e, ensure_ascii=False), 0o600)
        except OSError:
            pass
    journal(f'configuration NON enregistrée ({e["echecs"]} échec(s)) : {e["erreur"]}', 'err')
    if alerter:
        alerte('socle-config-enregistrement', 'danger', 'la configuration n\'a pas pu être enregistrée : '
               f'{e["erreur"]} — au prochain démarrage, la dernière version signée'
               + (f' (n° {n})' if n else '') + ' serait réappliquée, sans les changements faits depuis')
    return e


def _config_echec_lire() -> dict | None:
    try:
        e = json.loads(_lire_ordinaire(_etat('config-echec.json')) or b'null')
    except (ValueError, RecursionError):
        return None
    return {k: e.get(k) for k in ('ts', 'depuis', 'echecs', 'erreur', 'derniere_version')} if isinstance(e, dict) else None


def _config_echec_lever():
    if not os.path.lexists(_etat('config-echec.json')):
        return
    try:
        os.unlink(_etat('config-echec.json'))
    except OSError:
        return
    journal('configuration de nouveau enregistrée')
    alerte('socle-config-enregistrement', 'ok', 'la configuration est de nouveau enregistrée')


def config_enregistrer(fichier: str, auteur: str = '?', motif: str = '', fuseau: str | None = None, version: str | None = None) -> dict:
    """Nouvelle version signée. Un échec (partition absente ou pleine, fichier illisible…) est signalé (config_echec :
    état gardé, alerte) avant d'être rendu à l'appelant ; le succès suivant lève le signalement. `fuseau`, `version` : repris de la
    version d'origine quand c'est elle qui est enregistrée de nouveau."""
    try:
        with _verrou_config():
            r = _config_enregistrer(fichier, auteur, motif, fuseau, version)
    except (SocleErreur, OSError, ValueError) as e:
        config_echec(e, auteur)
        raise
    _config_echec_lever()
    if not r['inchange']:
        _ecart_lever(f'réglages enregistrés en version {r["n"]}')
    return r


def _config_enregistrer(fichier: str, auteur: str, motif: str, fuseau: str | None = None, version: str | None = None) -> dict:
    if not os.path.ismount(CONF):
        raise SocleErreur('partition de configuration absente')
    texte = open(fichier, 'rb').read()
    if len(texte) > 4 << 20:
        raise SocleErreur('fichier de configuration trop grand')
    gens = _gens()
    if gens:
        der = _gen(gens[-1])
        if der['valide'] and der['sha256'] == hashlib.sha256(texte).hexdigest():
            return {'n': gens[-1], 'inchange': True}
    n = (gens[-1] + 1) if gens else 1
    # réglages différents constatés au démarrage et repris par cet enregistrement : nommés dans le motif, jamais passés sous silence
    e = config_ecart()
    if e and gens and der['valide']:
        change = {x['reglage'] for x in ecarts_config(der['texte'], texte)}
        repris = [x['reglage'] for x in e['ecarts'] if x['reglage'] in change]
        if repris:
            motif = f'{str(motif)[:150]} ; réglages différents constatés le {_date(e["ts"])} repris : {", ".join(repris)}'
    meta = {'n': n, 'ts': int(time.time()), 'auteur': str(auteur)[:QUI_MAX], 'motif': str(motif)[:300],
            'version_app': version or version_app(), 'fuseau': _fuseau() if fuseau is None else fuseau}
    _cle_assurer()          # seul endroit où la clé de signature est créée
    sig = {'meta': meta, 'hmac': _signature(texte, meta)}
    _remonter('rw')
    try:
        os.makedirs(f'{CONF}/gen', exist_ok=True)
        ecrire_atomique(f'{CONF}/gen/{n}.yaml', texte, 0o600)
        ecrire_atomique(f'{CONF}/gen/{n}.sig', json.dumps(sig, ensure_ascii=False), 0o600)
        ecrire_atomique(f'{CONF}/courant', f'{n}\n', 0o644)
        ecrire_atomique(CONFIG_DERNIERE, f'{n}\n', 0o600)      # sur le disque de données, à côté de la clé
        for v in _gens()[:-GEN_MAX]:
            for ext in ('yaml', 'sig', 'expurge'):
                try:
                    os.unlink(f'{CONF}/gen/{v}.{ext}')
                except OSError:
                    pass
        os.sync()
    finally:
        _remonter('ro')
    journal(f'configuration enregistrée : version {n} ({auteur}{" : " + motif if motif else ""})')
    return {'n': n, 'inchange': False}


# ---------------------------------------------------------------------------------------------- réglages en service comparés
# Une version n'est enregistrée que pour un changement fait par une personne (tout de suite) et, s'il en restait un, à l'arrêt. Le
# démarrage compare seulement les réglages en service à la version signée : différents = alerte qui nomme chaque réglage, rien
# d'enregistré ni de corrigé ; une personne garde les réglages en service (nouvelle version) ou remet la version signée.
CONFIG_ECART = f'{RUN}/config-ecart.json'             # différences en cours (RAM : la comparaison est refaite à chaque démarrage)


def _structure(texte: bytes):
    """Document lu (JSON, sinon YAML) ; None s'il ne se lit pas."""
    t = texte.decode('utf-8', 'replace')
    try:
        return json.loads(t)
    except ValueError:
        pass
    try:
        import yaml
        return yaml.safe_load(t)
    except Exception:
        return None


def _aplatir(o, chemin: str = '', motif: str = '', feuilles: dict | None = None, listes: dict | None = None) -> tuple[dict, dict]:
    """({chemin : (motif, valeur)}, {motif de liste : vide ou non}) ; un élément de liste est repéré par son nom, sinon par son rang :
    l'ordre d'une liste d'éléments nommés n'est pas un réglage."""
    feuilles, listes = {} if feuilles is None else feuilles, {} if listes is None else listes
    if isinstance(o, dict):
        for k, v in o.items():
            _aplatir(v, f'{chemin}.{k}' if chemin else str(k), f'{motif}.{k}' if motif else str(k), feuilles, listes)
    elif isinstance(o, list) and (not o or any(isinstance(x, (dict, list)) for x in o)):
        listes[motif] = listes.get(motif, False) or bool(o)
        noms = []
        for x in o:
            if isinstance(x, dict) and x.get('carte') and x.get('vlan'):
                noms.append(f'{x["carte"]}.{x["vlan"]}')
                continue
            noms.append(next((str(x[c]) for c in ('name', 'nom', 'id', 'carte', 'username') if isinstance(x, dict) and
                              isinstance(x.get(c), (str, int))), None))
        for i, x in enumerate(o):
            nom = noms[i] if noms[i] is not None and noms.count(noms[i]) == 1 else str(i)
            _aplatir(x, f'{chemin}[{nom}]', f'{motif}[]', feuilles, listes)
    else:
        feuilles[chemin] = (motif, o)
    return feuilles, listes


def ecarts_config(avant: bytes, apres: bytes) -> list[dict]:
    """Réglages différents entre deux textes : [{reglage, avant, apres, format}], secrets masqués ; None = absent. `format` : le réglage
    n'existe nulle part de l'autre côté (champ ajouté ou retiré par une version de l'appli), au lieu d'une valeur changée."""
    k = secrets.token_bytes(32)

    def tag(v: str) -> str:
        return hmac.new(k, v.encode(), hashlib.sha256).hexdigest()[:8]
    a, b = _structure(avant), _structure(apres)
    if not isinstance(a, (dict, list)) or not isinstance(b, (dict, list)):
        return [] if avant == apres else [{'reglage': 'fichier', 'avant': 'illisible' if not isinstance(a, (dict, list)) else 'lisible',
                                           'apres': 'illisible' if not isinstance(b, (dict, list)) else 'lisible', 'format': False}]
    (fa, la), (fb, lb) = _aplatir(_masquer_struct(a, tag)), _aplatir(_masquer_struct(b, tag))
    ma, mb = {m for m, _ in fa.values()}, {m for m, _ in fb.values()}

    def nouveau(motif: str, motifs: set, listes: dict) -> bool:
        if motif in motifs:
            return False
        parents = [motif[:i] for i in range(len(motif)) if motif.startswith('[]', i)]
        return not any(listes.get(p) is False for p in parents)        # liste vide de l'autre côté : des éléments manquent
    absent = object()
    out = []
    for c in [*fa, *(x for x in fb if x not in fa)]:
        va, vb = fa.get(c, (None, absent))[1], fb.get(c, (None, absent))[1]
        if va is not absent and vb is not absent:
            if va != vb:
                out.append({'reglage': c, 'avant': _valeur(va), 'apres': _valeur(vb), 'format': False})
        elif vb is absent:
            out.append({'reglage': c, 'avant': _valeur(va), 'apres': None, 'format': nouveau(fa[c][0], mb, lb)})
        else:
            out.append({'reglage': c, 'avant': None, 'apres': _valeur(vb), 'format': nouveau(fb[c][0], ma, la)})
    return out


def _valeur(v) -> str:
    return _ligne(v if isinstance(v, str) else json.dumps(v, ensure_ascii=False), 200)


def config_ecart() -> dict | None:
    """Différences en cours {ts, n, ecarts}, None si les réglages en service sont ceux de la version signée."""
    e = json.loads(lire(CONFIG_ECART, 'null') or 'null')
    return e if isinstance(e, dict) and e.get('ecarts') else None


def _ecart_lever(raison: str):
    if config_ecart():
        with contextlib.suppress(OSError):
            os.unlink(CONFIG_ECART)
        alerte('socle-config-ecart', 'ok', f'configuration : {raison}', delai=10)


def config_ecarts_signaler(n: int, ecarts: list[dict]) -> dict:
    """Réglages en service différents de la version n : alerte qui les nomme, une fois par jeu de différences. Liste vide : levée."""
    if not ecarts:
        _ecart_lever(f'les réglages en service sont ceux de la version {n}')
        return {'etat': 'identique', 'n': n, 'ecarts': []}
    cle = [(x['reglage'], x['avant'] is None, x['apres'] is None) for x in ecarts]
    deja = config_ecart()
    os.makedirs(RUN, exist_ok=True)
    ecrire_atomique(CONFIG_ECART, json.dumps({'ts': deja['ts'] if deja else int(time.time()), 'n': n, 'ecarts': ecarts[:200], 'nombre': len(ecarts)},
                                             ensure_ascii=False), 0o600)
    if not deja or deja['n'] != n or cle != [(x['reglage'], x['avant'] is None, x['apres'] is None) for x in deja['ecarts']]:
        dit = ' ; '.join(f'{x["reglage"]} : {"absent" if x["avant"] is None else x["avant"]} → {"absent" if x["apres"] is None else x["apres"]}'
                         for x in ecarts[:12])
        alerte('socle-config-ecart', 'danger', f'configuration : {len(ecarts)} réglage(s) en service différent(s) de la version {n} '
               f'(enregistré → en service) : {dit}' + (f' ; et {len(ecarts) - 12} autre(s)' if len(ecarts) > 12 else '')
               + '. Rien n\'a été enregistré ni corrigé : garder les réglages en service ou remettre la version signée', delai=10)
    return {'etat': 'ecart', 'n': n, 'ecarts': ecarts}


def config_garder(confirmation=None) -> dict:
    """Différence constatée : une personne garde les réglages en service (nouvelle version signée)."""
    qui = confirmer(confirmation, 'réglages en service gardés')
    texte = config_reelle()
    if texte is None:
        raise SocleErreur('l\'appli ne donne pas ses réglages en service')
    r = _enregistrer_texte(texte, qui, 'réglages en service gardés')
    _ecart_lever(f'réglages enregistrés en version {r["n"]}')
    return r


def config_remettre(confirmation=None) -> dict:
    """Différence constatée : une personne remet la dernière version signée (appliquée à chaud par l'appli, sinon redémarrage)."""
    confirmer(confirmation, 'version signée remise')
    n = config_courante()['n']
    if n is None:
        raise SocleErreur('aucune configuration signée')
    r = _appliquer_version(n)
    if r['resultat'] == 'appliquée':
        _ecart_lever(f'les réglages en service sont ceux de la version {n}')
    return {**r, 'n': n}


def config_controler(texte: bytes) -> dict:
    """Réglages en service (export de l'appli) comparés à la dernière version signée. N'enregistre que dans deux cas : aucune version
    encore (première mise en service), ou format changé par une nouvelle version de l'appli sans aucune valeur différente."""
    if not os.path.ismount(CONF):
        raise SocleErreur('partition de configuration absente')
    if not _gens():
        r = _enregistrer_texte(texte, 'socle', 'première mise en service')
        return {'etat': 'premiere', 'n': r['n'], 'ecarts': []}
    c = config_courante()
    if c['n'] is None:                                       # clé absente, disque refusé, signatures fausses : déjà signalé
        return {'etat': 'sans reference', 'n': None, 'ecarts': []}
    ref = config_lire(c['n'])
    if ref == texte:
        return config_ecarts_signaler(c['n'], [])
    ecarts = ecarts_config(ref, texte)
    if c['meta'].get('version_app') != version_app():
        if not (vrais := [x for x in ecarts if not x['format']]):
            noms = ', '.join(('+' if x['avant'] is None else '-') + x['reglage'] for x in ecarts[:12])
            r = _enregistrer_texte(texte, 'socle', f'format de la version {version_app()}' + (f' : {noms}' if noms else ''))
            return {'etat': 'format', 'n': r['n'], 'ecarts': []}
        ecarts = vrais
    return config_ecarts_signaler(c['n'], ecarts)


def config_reelle(delai: float = 30) -> bytes | None:
    """Réglages en service rendus par le crochet SOCLE_CONFIG_REELLE de l'appli (texte au format de ses versions signées, sur la sortie) ;
    None sans crochet. Lancé en root, service de l'appli arrêté ou non. SocleErreur s'il échoue : jamais un texte incomplet."""
    cmd = app_conf().get('SOCLE_CONFIG_REELLE')
    if not cmd:
        return None
    p = subprocess.Popen(shlex.split(cmd), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    try:
        out, err = p.communicate(timeout=max(1.0, delai))
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(p.pid, signal.SIGKILL)
        p.communicate()
        raise SocleErreur(f'réglages en service non lus : pas de réponse en {int(delai)} s') from None
    if p.returncode != 0 or not out.strip():
        raise SocleErreur(f'réglages en service non lus : {_court(err.decode("utf-8", "replace")) or f"code {p.returncode}"}')
    return out


def config_verifier(essais: int = 3, pause: float = 20) -> dict:
    """Au démarrage, une fois l'appli lancée, puis périodiquement : réglages en service comparés à la version signée. Une différence n'est
    signalée que si elle dure (`essais` regards) : un changement en cours n'est pas encore enregistré."""
    if not actif() or etat_initramfs().get('secours') == '1' or not os.path.ismount(CONF) or not app_conf().get('SOCLE_CONFIG_REELLE'):
        return {'etat': 'ignoré'}
    for i in range(essais):
        if i:
            time.sleep(pause)
        try:
            texte, erreur = config_reelle(), ''
        except (SocleErreur, OSError) as e:
            texte, erreur = b'', str(e)
            continue
        c = config_courante()
        if c['n'] is None or not ecarts_config(config_lire(c['n']), texte):
            break
    if erreur:
        alerte('socle-config-controle', 'danger', f'configuration : {erreur}', delai=10)
        return {'etat': 'échec', 'detail': erreur}
    alerte('socle-config-controle', 'ok', 'configuration : réglages en service comparés à la version signée', delai=10)
    return config_controler(texte)


def config_arret(texte: bytes) -> dict:
    """Réglages en service au moment de l'arrêt : enregistrés s'ils diffèrent de la dernière version signée."""
    c = config_courante()
    if _gens() and c['n'] is None:
        return {'n': None, 'inchange': True}                  # aucune version vérifiable : déjà signalé, rien par-dessus
    if c['n'] is None:
        return _enregistrer_texte(texte, 'socle', 'première mise en service')
    ecarts = ecarts_config(config_lire(c['n']), texte)
    if not ecarts:
        return {'n': c['n'], 'inchange': True}
    noms = ', '.join(x['reglage'] for x in ecarts[:12])
    return _enregistrer_texte(texte, 'socle', f'arrêt : réglages changés depuis la version {c["n"]} : {noms}')


def config_liste() -> list[dict]:
    out = []
    cour = (lire(f'{CONF}/courant', '') or '').strip()
    for n in reversed(_gens()):
        g = _gen(n)
        out.append({'n': n, 'valide': g['valide'], 'raison': g['raison'], 'courante': str(n) == cour, 'sha256': g['sha256'],
                    'octets': len(g['texte']), **{k: g['meta'].get(k) for k in ('ts', 'auteur', 'motif', 'version_app')}})
    return out


def config_courante() -> dict:
    """Dernière version à signature valide ; les versions plus récentes à signature fausse sont refusées.
    etat : « aucune » (partition de configuration vide : première mise en service, ou système réinstallé), « illisible » (des versions existent, aucune n'est
    vérifiable : ne rien enregistrer par-dessus) ou « valable » (n ; `refusees` non vide = version précédente reprise).
    cle_absente : des versions existent mais la clé de signature manque (disque de données neuf ou remplacé) — aucune
    n'est vérifiable, ce n'est pas une altération constatée. indisponible : disque de données absent ou refusé, même
    conséquence. echec_enregistrement : dernier enregistrement en échec
    (la version rendue peut être plus ancienne que l'état de l'appli)."""
    refusees = []
    sans_cle = False
    indisponible = False
    echec = _config_echec_lire()
    try:
        derniere = int((lire(CONFIG_DERNIERE, '') or '0').strip() or 0)
    except ValueError:
        derniere = 0
    for n in reversed(_gens()):
        g = _gen(n)
        if g['valide']:
            # versions plus récentes que la dernière écrite par la machine disparues : retour arrière hors interface
            return {'etat': 'valable', 'n': n, 'chemin': f'{CONF}/gen/{n}.yaml', 'refusees': refusees, 'meta': g['meta'],
                    'retour_arriere': derniere > n, 'derniere_ecrite': derniere or None, 'cle_absente': False,
                    'indisponible': False, 'echec_enregistrement': echec}
        sans_cle = sans_cle or g['raison'] == 'cle_absente'
        indisponible = indisponible or g['raison'] == 'indisponible'
        refusees.append(n)
    # indisponible : disque de données absent ou refusé, la clé est injoignable — rien n'est vérifiable, ce n'est pas
    # une signature fausse (revue Y2-6)
    return {'etat': 'illisible' if refusees or indisponible else 'aucune', 'n': None, 'chemin': None, 'refusees': refusees,
            'retour_arriere': derniere > 0 and not sans_cle and not indisponible,
            'derniere_ecrite': derniere or None, 'cle_absente': sans_cle, 'indisponible': indisponible,
            'echec_enregistrement': echec}


def config_lire(n: int | None) -> bytes:
    if n is None:
        c = config_courante()
        if c['n'] is None:
            raise SocleErreur('aucune configuration signée')
        n = c['n']
    g = _gen(n)
    if g['raison'] == 'cle_absente':
        raise SocleErreur(f'version {n} : clé de signature absente du disque de données (disque neuf ou remplacé), '
                          'signature invérifiable — refusée')
    if not g['valide']:
        raise SocleErreur(f'version {n} : signature invalide (fichier modifié hors de l\'interface) — refusée')
    return g['texte']


def config_expurger(forcer: bool = False) -> dict:
    """Historique signé réécrit par le crochet facultatif SOCLE_CONFIG_EXPURGER de l'appli (commande : texte d'une
    version sur l'entrée standard, texte sans les valeurs qui ne doivent plus y être sur la sortie, code 0). Une
    version dont le texte change est réécrite à sa place et resignée (numéro, date, auteur et motif gardés, « expurgee »
    = date). Les versions non vérifiables ne sont pas touchées. Fait une fois par révision du crochet
    (SOCLE_CONFIG_EXPURGER_REV, « 1 » par défaut), au démarrage (socle-reglages.service) ; borné à 5 min, repris au
    démarrage suivant s'il n'a pas fini."""
    cf = app_conf()
    cmd = cf.get('SOCLE_CONFIG_EXPURGER')
    if not cmd:
        return {'crochet': False}
    rev = cf.get('SOCLE_CONFIG_EXPURGER_REV', '1')
    if not forcer and (_lire_ordinaire(_etat('config-expurgee')) or b'').strip() == rev.encode():
        return {'crochet': True, 'deja_fait': True, 'revision': rev}
    if not os.path.ismount(CONF) or not os.path.ismount(DONNEES):
        return {'crochet': True, 'detail': 'partition de configuration ou disque de données absent'}
    with _verrou_config():
        return _config_expurger(cmd, rev)


def _config_expurger(cmd: str, rev: str) -> dict:
    r = {'crochet': True, 'revision': rev, 'reecrites': [], 'inchangees': 0, 'ignorees': [], 'erreurs': []}
    fin = time.monotonic() + 300
    try:
        en_attente = any(x.endswith('.expurge') for x in os.listdir(f'{CONF}/gen'))
    except OSError:
        en_attente = False
    if en_attente:                           # réécriture interrompue au démarrage précédent : terminée d'abord
        _remonter('rw')
        try:
            r['reprises'] = _expurge_reprendre()
            os.sync()
        finally:
            _remonter('ro')
    a_ecrire = []
    for n in _gens():
        if time.monotonic() > fin:
            r['erreurs'].append({'n': n, 'erreur': 'délai dépassé'})
            break
        g = _gen(n)
        if not g['valide']:
            r['ignorees'].append(n)
            continue
        try:
            p = subprocess.run(shlex.split(cmd), input=g['texte'], capture_output=True, timeout=60)
        except (OSError, ValueError, subprocess.TimeoutExpired) as e:
            r['erreurs'].append({'n': n, 'erreur': _ligne(e, 120)})
            continue
        if p.returncode != 0 or not p.stdout.strip() or len(p.stdout) > 4 << 20:
            r['erreurs'].append({'n': n, 'erreur': f'crochet : code {p.returncode}'})     # jamais la sortie (secrets)
            continue
        if p.stdout == g['texte']:
            r['inchangees'] += 1
            continue
        meta = dict(g['meta'], expurgee=int(time.time()))
        a_ecrire.append((n, p.stdout, {'meta': meta, 'hmac': _signature(p.stdout, meta)}))
    if a_ecrire:
        _remonter('rw')
        try:
            import base64
            for n, texte, sig in a_ecrire:
                # journal d'abord (un seul fichier, durable) : une coupure entre le texte et sa signature ne perd
                # plus la version, _gen lit le journal et la reprise termine la paire (revue Y2-2)
                ecrire_atomique(f'{CONF}/gen/{n}.expurge', json.dumps(
                    {'texte': base64.b64encode(texte).decode(), 'sig': sig}, ensure_ascii=False), 0o600)
                _sync_dossier(f'{CONF}/gen')
                ecrire_atomique(f'{CONF}/gen/{n}.yaml', texte, 0o600)
                ecrire_atomique(f'{CONF}/gen/{n}.sig', json.dumps(sig, ensure_ascii=False), 0o600)
                _sync_dossier(f'{CONF}/gen')
                os.unlink(f'{CONF}/gen/{n}.expurge')
                r['reecrites'].append(n)
            _sync_dossier(f'{CONF}/gen')
            os.sync()
        finally:
            _remonter('ro')
        for n in r['reecrites']:             # une version valide avant la passe doit l'être après
            if not _gen(n)['valide']:
                r['erreurs'].append({'n': n, 'erreur': 'version non vérifiable après réécriture'})
        journal(f'historique de configuration expurgé par l\'appli : versions {r["reecrites"]} réécrites et resignées',
                'notice')
    if not r['erreurs']:
        ecrire_atomique(_etat('config-expurgee'), rev + '\n', 0o600)
    else:
        journal(f'historique de configuration : expurgation incomplète ({len(r["erreurs"])} version(s) en erreur), '
                'reprise au prochain démarrage', 'warning')
    return r


# ============================================================================================== configuration : arrêt et démarrage
# Configuration sauvée avant chaque arrêt sur la destination définie ; au démarrage, choix dans une liste datée, avant toute application.
# - Avant tout arrêt ou redémarrage (demandé, « nettoyage », mise à jour, nœud HA : tous passent par shutdown.target),
#   socle-config-arret.service (ExecStop=, ordonné après le réseau : arrêté avant lui) appelle « socle config-sauver » :
#   la version en service est exportée, chiffrée et signée, vers la destination de la sauvegarde de l'appli (SMB / NFS /
#   SFTP, par le crochet SOCLE_CONFIG_DESTINATION de l'appli, qui garde la destination et son mot de passe). Délai
#   borné ; destination muette = arrêt continué, alerte levée (et relevée au démarrage suivant).
# - Au démarrage, socle-config-choix.service (console et port série) montre les versions gardées sur la machine AVANT que l'appli
#   n'applique sa configuration : ni réseau ni service à ce stade. La dernière est présélectionnée et prise après le délai réglé (10 s
#   par défaut). Une version plus ancienne choisie est enregistrée comme nouvelle version signée : l'appli, lancée ensuite, applique
#   la dernière version, donc celle-là, dans ce même démarrage. Ce menu ne lance aucun redémarrage.
# - Versions gardées sur la destination : après le démarrage, sur demande d'une personne (distantes_*).
CONFIG_ARRET = f'{ETAT_SOCLE}/config-arret.json'     # résultat de la dernière sauvegarde avant l'arrêt
CHOIX = f'{RUN}/choix-config'                         # tmpfs, 0700 : état du choix au démarrage, fichiers récupérés
CHOIX_ETAT = f'{CHOIX}/etat.json'
CHOIX_DISTANTES = f'{CHOIX}/distantes.json'    # dernière liste lue sur la destination
EXPORT_MAGIC = b'SOCLECONF1\n'
EXPORT_EXT = '.kconf'
EXPORT_MAX = 5 << 20
EXPORT_TETE_MAX = 64 << 10
EX_ILLISIBLE = 65                 # crochet : réglages de l'appli illisibles (données abîmées), rien n'a pu être essayé
EX_SANS_DESTINATION = 69          # crochet : aucune destination réglée dans l'appli (pas une panne : pas d'alerte)
CHOIX_DEST_MAX = 20               # fichiers de la destination récupérés et vérifiés (les plus récents)
CHOIX_INACTIVITE_S = 120          # sans touche pendant ce temps après la première : démarrage avec la dernière version
CHOIX_MAX_S = 900                 # au plus 15 min de menu : jamais de démarrage bloqué
SENSIBLE_RE = re.compile(r'pass|mdp|mot.?de.?passe|secret|token|jeton|cl[eé]|key|phrase|priv|hash|totp|otp|psk|'
                         r'community|credential|auth|pwd|pw\b|bearer|cookie|pin\b|signature|salt|seed', re.I)
URL_CRED_RE = re.compile(r'(://[^/\s:@]*:)[^@\s/]+@')
EN_LIGNE_RE = re.compile(r'(["\']?)([\w.-]*(?:' + SENSIBLE_RE.pattern + r')[\w.-]*)\1(\s*[:=]\s*)'
                         r'("[^"]*"|\'[^\']*\'|[^,}\]\s]+)', re.I)
LIGNE_CLE_RE = re.compile(r'^(\s*(?:-\s+)?["\']?)([^:="\'#\s][^:="\'#]*?)(["\']?\s*[:=]\s*)(.*)$')


def _hote() -> str:
    h = re.sub(r'[^a-z0-9-]', '-', socket.gethostname().split('.')[0].lower()).strip('-')[:63]
    return h or 'hote'


def _aesgcm(cle: bytes):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        raise SocleErreur('python3-cryptography absent de l\'image : export de la configuration impossible')
    return AESGCM(cle)


def _cle_export() -> bytes:
    """Clé AES-256 des exports, dérivée de la clé de signature de la configuration (disque de données) : seule la
    machine qui garde ce disque relit ses exports (et personne ne les fabrique)."""
    return hmac.new(_cle(), b'socle-config-export-v1', hashlib.sha256).digest()


def export_nom(app: str, hote: str, ts: float, n: int) -> str:
    return f'{app}-{hote}-{time.strftime("%Y%m%d-%H%M%S", time.localtime(ts))}-c{n}{EXPORT_EXT}'


def export_analyser_nom(nom: str, app: str) -> dict | None:
    """Nom d'un export de cette appli (toute machine : le nom d'hôte change avec la configuration) ; None sinon."""
    m = re.fullmatch(rf'{re.escape(app)}-([a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?)-(\d{{8}}-\d{{6}})-c(\d{{1,9}})'
                     rf'{re.escape(EXPORT_EXT)}', nom or '')
    if not m:
        return None
    try:
        ts = time.mktime(time.strptime(m.group(2), '%Y%m%d-%H%M%S'))
    except (ValueError, OverflowError):
        ts = None
    return {'nom': nom, 'hote': m.group(1), 'horodatage': m.group(2), 'n': int(m.group(3)), 'ts': ts}


def config_exporter(n: int | None = None) -> tuple[str, bytes]:
    """Version n (en service par défaut) en fichier d'export : en-tête JSON lisible (appli, machine, date, méta et
    signature HMAC de la version) puis texte chiffré AES-256-GCM, en-tête en données associées (non falsifiable)."""
    if n is None:
        n = config_courante()['n']
        if n is None:
            raise SocleErreur('aucune configuration signée à exporter')
    g = _gen(n)
    if not g['valide']:
        raise SocleErreur(f'version {n} : signature invalide — non exportée')
    sig = json.loads(lire(f'{CONF}/gen/{n}.sig', '{}') or '{}')
    app, hote, maintenant = app_conf().get('SOCLE_APP', ''), _hote(), time.time()
    nonce = secrets.token_bytes(12)
    tete = {'format': 1, 'app': app, 'hote': hote, 'exporte': int(maintenant), 'meta': g['meta'],
            'hmac': sig['hmac'], 'nonce': nonce.hex()}
    ligne = json.dumps(tete, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode()
    chiffre = _aesgcm(_cle_export()).encrypt(nonce, g['texte'], ligne)
    return export_nom(app, hote, maintenant, n), EXPORT_MAGIC + ligne + b'\n' + chiffre


def config_ouvrir_export(octets: bytes, nom: str | None = None) -> dict:
    """Fichier d'export vérifié : magique, appli, déchiffrement authentifié (clé de cette machine), puis signature de
    la version (HMAC, comme une version locale). Toute anomalie = SocleErreur, jamais un texte non vérifié."""
    if not isinstance(octets, bytes) or len(octets) > EXPORT_MAX or not octets.startswith(EXPORT_MAGIC):
        raise SocleErreur('fichier de configuration exportée invalide (format)')
    reste = octets[len(EXPORT_MAGIC):]
    fin = reste.find(b'\n', 0, EXPORT_TETE_MAX)
    if fin < 0:
        raise SocleErreur('fichier de configuration exportée invalide (en-tête)')
    ligne, chiffre = reste[:fin], reste[fin + 1:]
    try:
        tete = json.loads(ligne)
        meta, nonce = tete['meta'], bytes.fromhex(tete['nonce'])
        assert tete.get('format') == 1 and isinstance(meta, dict) and isinstance(meta.get('n'), int)
        assert isinstance(meta.get('ts'), int) and isinstance(tete.get('hmac'), str) and len(nonce) == 12
    except Exception:
        raise SocleErreur('fichier de configuration exportée invalide (en-tête)')
    app = app_conf().get('SOCLE_APP', '')
    if tete.get('app') != app:
        raise SocleErreur('fichier de configuration d\'une autre appli : refusé')
    try:
        texte = _aesgcm(_cle_export()).decrypt(nonce, chiffre, ligne)
    except SocleErreur:
        raise
    except Exception:
        raise SocleErreur('configuration exportée refusée : fichier altéré ou chiffré par une autre machine')
    if not hmac.compare_digest(tete['hmac'], _signature(texte, meta)):
        raise SocleErreur('configuration exportée refusée : signature invalide')
    if nom is not None:
        a = export_analyser_nom(nom, app)
        if not a or a['n'] != meta['n'] or a['hote'] != tete.get('hote') or not isinstance(tete.get('exporte'), int) \
                or a['ts'] is None or abs(a['ts'] - tete['exporte']) > 14 * 3600:
            raise SocleErreur('configuration exportée refusée : nom du fichier différent de son contenu signé')
    return {'texte': texte, 'meta': meta, 'hote': tete.get('hote'), 'exporte': tete.get('exporte'),
            'sha256': hashlib.sha256(texte).hexdigest()}


def _sans_secret(l: str) -> str:
    return re.sub(r'(?i)((?:pass(?:word)?|mdp|mot de passe|secret|token|jeton)\s*[=:]\s*)\S+', r'\1***', l)


def _lignes_utiles(texte: str) -> tuple[list[str], bool]:
    """Lignes non vides, et si c'est une trace Python, même coupée (« Traceback », « ~~~^^^ »)."""
    l = [x for x in (''.join(c if c.isprintable() else ' ' for c in x).strip() for x in (texte or '').splitlines()) if x]
    return l, any(x.startswith('Traceback (most recent call last)') or re.fullmatch(r'[~^ ]*\^[~^ ]*', x) for x in l)


def _court(texte: str) -> str:
    """Première ligne utile d'une sortie (la dernière d'une trace Python : c'est elle qui dit la cause), sans valeur de mot de passe ou de
    jeton (journal, alertes)."""
    l, trace = _lignes_utiles(texte)
    return _sans_secret(l[-1 if trace else 0])[:200] if l else ''


def raison(p, borne: int = 300) -> str:
    """Pourquoi un programme a échoué, pour l'écran. Python : sa dernière ligne, jamais un bout de trace. Outil système : ses dernières
    lignes entières, la cause n'est pas toujours sur la dernière. Le reste au journal."""
    l, trace = _lignes_utiles((p.stderr or '') if (p.stderr or '').strip() else p.stdout)
    l = [_sans_secret(x) for x in l]
    if not l:
        return f'code {p.returncode}'
    n = 1
    while not trace and n < len(l) and len(' | '.join(l[-n - 1:])) <= borne:
        n += 1
    for x in l[-40:] if n < len(l) or len(l[-1]) > borne else ():
        journal(f'détail : {x}', 'warning')
    return ' | '.join(l[-n:])[:borne]


def _destination(action: str, *args: str, delai: float) -> tuple[int, str, str]:
    """Crochet SOCLE_CONFIG_DESTINATION de l'appli : « <cmd> envoyer FICHIER NOM | lister | recuperer NOM FICHIER |
    supprimer NOM » (recuperer reçoit aussi la taille maximale en octets : refuser au-delà). Code 0 = fait, 69 = aucune destination réglée, 65 = réglages de l'appli illisibles, autre = panne ; délai borné (groupe de processus
    tué à l'échéance : smbclient, sftp… compris). (-1, '', 'non déclaré') si l'appli n'a pas de crochet."""
    cmd = app_conf().get('SOCLE_CONFIG_DESTINATION')
    if not cmd:
        return -1, '', 'crochet SOCLE_CONFIG_DESTINATION non déclaré'
    try:
        p = subprocess.Popen(shlex.split(cmd) + [action, *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, start_new_session=True)
    except OSError as e:
        return 127, '', str(e)
    try:
        out, err = p.communicate(timeout=max(1.0, delai))
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, 9)
        except OSError:
            pass
        try:
            p.communicate(timeout=5)     # un descendant sorti du groupe peut garder le tube : ne jamais l'attendre
        except subprocess.TimeoutExpired:
            for f in (p.stdout, p.stderr):
                try:
                    f.close()
                except OSError:
                    pass
        return 124, '', f'pas de réponse de la destination en {int(max(1.0, delai))} s'
    return p.returncode, out or '', _court(err or out)


def _ecrire_tmp(octets: bytes, nom: str) -> str:
    os.makedirs(CHOIX, mode=0o700, exist_ok=True)
    os.chmod(CHOIX, 0o700)
    p = f'{CHOIX}/{nom}'
    ecrire_atomique(p, octets, 0o600)
    return p


def _motif_arret() -> str:
    try:
        p = subprocess.run(['systemctl', 'list-jobs', '--no-legend', '--plain'], capture_output=True, text=True,
                           timeout=5)
        for cible, motif in (('reboot.target', 'redémarrage'), ('kexec.target', 'redémarrage'),
                             ('soft-reboot.target', 'redémarrage'), ('poweroff.target', 'arrêt'), ('halt.target', 'arrêt')):
            if cible in p.stdout:
                return motif
    except Exception:
        pass
    return 'arrêt ou redémarrage'


HEURE = f'{ETAT_SOCLE}/heure'


def noter_heure() -> None:
    """Heure gardée sur le disque de données (date du fichier), toutes les heures et à l'arrêt : l'initramfs la remet sur une machine sans
    horloge sauvegardée (Raspberry Pi)."""
    if os.uname().machine == 'aarch64' and os.path.ismount(DONNEES):
        try:
            ecrire_atomique(HEURE, '')
        except OSError as e:
            journal(f'heure non gardée : {e}', 'err')


def config_sauver(motif: str = 'arret') -> dict:
    if motif == 'arret':
        noter_heure()
    try:
        if motif == 'arret':
            _voies().resynchroniser()
    except Exception as e:
        journal(f'fichiers d\'identité non reportés : {e}', 'err')
    try:
        r, illisible = _config_sauver(motif)
        # copie envoyée quand même : la version signée est à l'abri, seuls des réglages pas encore enregistrés manquent
        return {**r, 'illisible': illisible} if illisible and r.get('resultat') != 'envoyée' else r
    except Exception as e:                       # jamais de trace muette : marque + alerte, l'arrêt continue
        detail = f'{type(e).__name__} : {_court(str(e))}'
        try:
            if os.path.ismount(DONNEES):
                ecrire_atomique(CONFIG_ARRET, json.dumps({'ts': int(time.time()), 'ok': False, 'detail': detail,
                                                          'nom': None, 'motif': motif}, ensure_ascii=False), 0o600)
        except Exception:
            pass
        alerte('socle-config-arret', 'danger', f'configuration non sauvegardée avant l\'arrêt : {detail}', delai=5)
        return {'resultat': 'échec', 'detail': detail}


def _config_sauver(motif: str) -> tuple[dict, str]:
    """Résultat, et pourquoi les réglages en service n'ont pas pu être relus ('' : lus, ou rien à lire)."""
    lu = {'illisible': ''}
    return _config_sauver_lire(motif, lu), lu['illisible']


def _config_sauver_lire(motif: str, lu: dict) -> dict:
    """Sauvegarde de la version en service vers la destination (avant l'arrêt : ExecStop= de socle-config-arret).
    Jamais d'exception ni d'attente au-delà du délai réglé : l'arrêt continue toujours ; échec = alerte + marque sur le
    disque de données (alerte relevée au démarrage suivant)."""
    t0 = time.monotonic()
    r = reglages()['configuration']
    delai = r['delai_envoi_s']

    def reste() -> float:
        return delai - (time.monotonic() - t0)

    def marque(ok: bool, detail: str, nom: str | None = None) -> dict:
        if manque and detail != manque:
            ok, detail = False, f'{manque} ; copie : {detail}'
        res = {'ts': int(time.time()), 'ok': ok, 'detail': detail, 'nom': nom, 'motif': motif}
        try:
            if os.path.ismount(DONNEES):
                ecrire_atomique(CONFIG_ARRET, json.dumps(res, ensure_ascii=False), 0o600)
        except OSError:
            pass
        return res

    if not actif() or etat_initramfs().get('secours') == '1':
        return {'resultat': 'ignorée', 'detail': 'hors système immuable ou dépannage'}
    if motif == 'arret':
        if _voies().config_deja_sauvee():
            return {'resultat': 'déjà faite', 'detail': 'sauvegardée par la mise en service en cours'}
        motif = _motif_arret()
    # réglages en service relus d'abord : ce qui n'aurait pas encore été enregistré l'est ici, avant la copie
    manque = ''
    try:
        if (texte := config_reelle(30)) is not None:
            config_arret(texte)
    except (SocleErreur, OSError, ValueError) as e:
        manque = lu['illisible'] = str(e) or type(e).__name__
        journal(f'réglages en service non contrôlés avant l\'arrêt : {e}', 'err')
    t0 = time.monotonic()                                    # le délai réglé est celui de la destination
    if not r['sauvegarde_arret']:
        if manque:
            marque(False, manque)
        return {'resultat': 'désactivée'}
    try:
        nom, octets = config_exporter()
    except SocleErreur as e:
        journal(f'configuration non sauvegardée avant l\'arrêt : {e}', 'warning')
        marque(False, str(e))
        return {'resultat': 'rien à sauvegarder', 'detail': str(e)}
    tmp = _ecrire_tmp(octets, nom)
    try:
        rc, _, detail = _destination('envoyer', tmp, nom, delai=reste())
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    if rc == -1 or rc == EX_SANS_DESTINATION:
        journal(f'configuration non envoyée avant l\'{motif} : aucune destination ({detail or "non réglée"}) ; '
                'versions locales seulement')
        marque(True, 'aucune destination réglée')
        return {'resultat': 'sans destination', 'detail': detail}
    if rc != 0:
        if rc == EX_ILLISIBLE:
            lu['illisible'] = detail or f'code {rc}'
        m = marque(False, detail or f'code {rc}', nom)
        alerte('socle-config-arret', 'danger', f'configuration non sauvegardée avant l\'{motif} : {m["detail"]}',
               delai=max(3.0, min(10.0, reste() + 10)))
        return {'resultat': 'échec', 'detail': m['detail']}
    supprimes = []
    if reste() > 2:
        rc, out, _ = _destination('lister', delai=reste())
        if rc == 0:
            app, hote = app_conf().get('SOCLE_APP', ''), _hote()
            miens = sorted(a['nom'] for a in (export_analyser_nom(x.strip(), app) for x in out.splitlines())
                           if a and a['hote'] == hote)
            for vieux in miens[:-r['retention']]:
                if reste() <= 1 or _destination('supprimer', vieux, delai=reste())[0] != 0:
                    break
                supprimes.append(vieux)
    marque(True, 'envoyée', nom)
    journal(f'configuration version {nom.rsplit("-c", 1)[1][:-len(EXPORT_EXT)]} sauvegardée avant l\'{motif} : {nom}'
            + (f' ({len(supprimes)} ancienne(s) supprimée(s))' if supprimes else ''))
    alerte('socle-config-arret', 'ok', 'configuration sauvegardée avant l\'arrêt', delai=max(3.0, min(10.0, reste() + 10)))
    return {'resultat': 'envoyée', 'nom': nom, 'supprimes': supprimes}


# ---------------------------------------------------------------------------------------------- choix au démarrage
def _masquer_valeur(v, tag):
    return f'•••• ({tag(json.dumps(v, sort_keys=True, default=str))})'


def _masquer_struct(o, tag):
    """Structure lue (JSON / YAML) : tout ce qui est sous une clé sensible est remplacé, récursivement ; identifiants
    dans les URL masqués."""
    if isinstance(o, dict):
        return {k: (_masquer_valeur(v, tag) if SENSIBLE_RE.search(str(k)) else _masquer_struct(v, tag))
                for k, v in o.items()}
    if isinstance(o, list):
        return [_masquer_struct(v, tag) for v in o]
    if isinstance(o, str):
        if '-----BEGIN' in o:                    # certificat / clé PEM sous une clé au nom anodin (cert, tls…)
            return f'•••• (bloc PEM masqué, {tag(o)})'
        return URL_CRED_RE.sub(lambda m: m.group(1) + '••••@', o)
    return o


def _texte_masque(octets: bytes, tag) -> list[str]:
    """Lignes à comparer, secrets masqués : par la structure (JSON, puis YAML si PyYAML est dans l'image), sinon ligne
    par ligne (_masquer)."""
    texte = octets.decode('utf-8', 'replace')
    try:
        o = json.loads(texte)
        if isinstance(o, (dict, list)):
            return json.dumps(_masquer_struct(o, tag), indent=2, ensure_ascii=False).splitlines()
    except ValueError:
        pass
    try:
        import yaml
        o = yaml.safe_load(texte)
        if isinstance(o, (dict, list)):
            return yaml.safe_dump(_masquer_struct(o, tag), allow_unicode=True, sort_keys=False,
                                  default_flow_style=False).splitlines()
    except Exception:
        pass
    return _masquer(texte.splitlines(), tag)


def _masquer(lignes: list[str], tag) -> list[str]:
    """Secours ligne par ligne : valeur des clés sensibles (y compris en ligne : JSON / YAML compacts), lignes plus
    indentées sous une clé sensible (blocs, listes), blocs PEM et identifiants d'URL remplacés par « •••• (empreinte) » :
    l'empreinte (HMAC d'une clé aléatoire jetée après l'écran) montre qu'une valeur a changé sans rien en révéler."""
    out, bloc, indent_bloc, pem = [], None, -1, None

    def fermer_bloc():
        if bloc:
            out.append(' ' * (indent_bloc + 2) + f'•••• ({tag(chr(10).join(bloc))})')

    for l in lignes:
        if pem is not None:
            pem.append(l)
            if '-----END' in l:
                out.append(f'{l[:len(l) - len(l.lstrip())]}•••• (bloc PEM masqué, {tag(chr(10).join(pem))})')
                pem = None
            continue
        if bloc is not None:
            ind = len(l) - len(l.lstrip())
            if not l.strip() or ind > indent_bloc or (ind == indent_bloc and l.lstrip().startswith('- ')):
                bloc.append(l)
                continue
            fermer_bloc()
            bloc = None
        if '-----BEGIN' in l:
            pem = [l]
            continue
        l = URL_CRED_RE.sub(lambda m: m.group(1) + '••••@', l)
        m = LIGNE_CLE_RE.match(l)
        if m and SENSIBLE_RE.search(m.group(2)):
            v = m.group(4).strip()
            if not v or v.startswith('#') or re.fullmatch(r'[|>][+-]?\d?', v):
                out.append(f'{m.group(1)}{m.group(2)}{m.group(3)}{v if not v.startswith("#") else ""}'.rstrip())
                bloc, indent_bloc = [], len(l) - len(l.lstrip())
                continue
            out.append(f'{m.group(1)}{m.group(2)}{m.group(3)}•••• ({tag(v)})')
            continue
        out.append(EN_LIGNE_RE.sub(lambda x: f'{x.group(1)}{x.group(2)}{x.group(1)}{x.group(3)}•••• ({tag(x.group(4))})', l))
    if pem is not None:
        out.append('•••• (bloc PEM masqué, incomplet)')
    if bloc is not None:
        fermer_bloc()
    return out


def differences(avant: bytes, apres: bytes, titre_avant: str = 'en service', titre_apres: str = 'choisie',
                limite: int = 4000) -> str:
    import difflib
    k = secrets.token_bytes(32)

    def tag(v: str) -> str:
        return hmac.new(k, v.encode(), hashlib.sha256).hexdigest()[:8]
    a, b = _texte_masque(avant, tag), _texte_masque(apres, tag)
    d = list(difflib.unified_diff(a, b, titre_avant, titre_apres, lineterm=''))
    if not d:
        return '(aucune différence / no difference)'
    if len(d) > limite:
        d = d[:limite] + [f'… {len(d) - limite} ligne(s) de plus']
    return '\n'.join(d)


def _date(ts) -> str:
    return time.strftime('%d/%m/%Y %H:%M:%S', time.localtime(int(ts))) if ts else '?'


def _fuseau() -> str:
    """Fuseau de la machine (« Europe/Paris »), '' s'il n'est pas encore réglé."""
    p = os.path.realpath('/etc/localtime')
    f = p.split('/zoneinfo/', 1)[1] if '/zoneinfo/' in p else ''
    return f if re.fullmatch(r'[A-Za-z0-9_+/-]{1,64}', f) else ''


def _versions_locales() -> tuple[list[dict], list[int]]:
    """Versions gardées sur la machine, signature valide, la dernière enregistrée d'abord ; numéros refusés. Heures dans le fuseau noté
    à l'enregistrement : au menu, la configuration qui règle le fuseau n'est pas encore appliquée."""
    from zoneinfo import ZoneInfo
    import datetime
    out, refusees, zone = [], [], None
    for n in reversed(_gens()):
        g = _gen(n)
        if not g['valide']:
            refusees.append(n)
            continue
        m = g['meta']
        if zone is None and m.get('fuseau'):
            with contextlib.suppress(Exception):
                zone = ZoneInfo(str(m['fuseau']))
        out.append({'n': n, 'ts': m.get('ts'), 'auteur': m.get('auteur'), 'motif': m.get('motif'), 'version_app': m.get('version_app')})
    for c in out:
        try:
            c['date'] = datetime.datetime.fromtimestamp(int(c['ts']), zone or datetime.timezone.utc).strftime('%d/%m/%Y %H:%M:%S %Z')
        except (TypeError, ValueError, OverflowError, OSError):
            c['date'] = '?'
    return out, refusees


def _candidats_distants(delai: float) -> tuple[list[dict], dict]:
    """Versions gardées sur la destination de l'appli (déchiffrées, signature vérifiée), la plus récente d'abord, et son état
    {etat, detail, refusees}."""
    t0 = time.monotonic()
    vus, cands = set(), []
    dest = {'etat': 'ok', 'detail': '', 'refusees': []}
    app = app_conf().get('SOCLE_APP', '')
    rc, out, detail = _destination('lister', delai=delai)
    if rc == -1 or rc == EX_SANS_DESTINATION:
        dest.update(etat='non réglée' if rc == EX_SANS_DESTINATION else 'non déclarée', detail=detail)
        return [], dest
    if rc != 0:
        dest.update(etat='injoignable', detail=detail or f'code {rc}')
        return [], dest
    # nom daté dans le futur (fichier déposé pour noyer les vrais exports) : écarté sans être récupéré
    noms = [a for a in (export_analyser_nom(x.strip(), app) for x in out.splitlines())
            if a and a['ts'] is not None and a['ts'] <= time.time() + 14 * 3600]
    noms.sort(key=lambda a: (a['horodatage'], a['n']), reverse=True)
    for i, a in enumerate(noms[:CHOIX_DEST_MAX]):
        reste = delai - (time.monotonic() - t0)
        if reste <= 1:
            dest.update(etat='incomplète', detail=f'délai de {int(delai)} s atteint')
            break
        try:
            o = _distante_lire(f'd{i}', a['nom'], reste)
        except (SocleErreur, OSError) as e:
            dest['refusees'].append({'nom': a['nom'], 'raison': str(e)[:200]})
            continue
        m = o['meta']
        if (o['sha256'], m.get('ts')) in vus:
            continue
        vus.add((o['sha256'], m.get('ts')))
        cands.append({'id': f'd{i}', 'n': m.get('n'), 'fichier': a['nom'], 'hote': o['hote'], 'ts': m.get('ts'), 'date': _date(m.get('ts')),
                      'auteur': m.get('auteur'), 'motif': m.get('motif'), 'version_app': m.get('version_app'), 'sha256': o['sha256'],
                      'octets': len(o['texte'])})
    return sorted(cands, key=lambda c: c['ts'] or 0, reverse=True), dest


def _distante_lire(cid: str, nom: str, delai: float) -> dict:
    """Export récupéré sur la destination, déchiffré et vérifié."""
    os.makedirs(CHOIX, mode=0o700, exist_ok=True)
    local = f'{CHOIX}/{cid}{EXPORT_EXT}'
    rc, _, detail = _destination('recuperer', nom, local, str(EXPORT_MAX), delai=delai)
    try:
        if rc != 0:
            raise SocleErreur(f'destination : {detail or rc}')
        if os.path.getsize(local) > EXPORT_MAX:
            raise SocleErreur('fichier trop grand')
        with open(local, 'rb') as f:
            return config_ouvrir_export(f.read(EXPORT_MAX + 1), nom)
    finally:
        with contextlib.suppress(OSError):
            os.unlink(local)


def distantes_lister() -> dict:
    """Versions gardées sur la destination, à la demande d'une personne, une fois la machine démarrée."""
    cands, dest = _candidats_distants(reglages()['configuration']['delai_envoi_s'])
    os.makedirs(CHOIX, mode=0o700, exist_ok=True)
    ecrire_atomique(CHOIX_DISTANTES, json.dumps(cands, ensure_ascii=False), 0o600)
    for x in dest['refusees']:
        journal(f'destination des configurations : {x["nom"]} refusé ({x["raison"]})', 'warning')
    return {'versions': cands, 'destination': dest}


def _distante_texte(cid: str) -> tuple[dict, bytes]:
    c = next((x for x in json.loads(lire(CHOIX_DISTANTES, '[]') or '[]') if x['id'] == cid), None)
    if not c:
        raise SocleErreur('configuration inconnue')
    o = _distante_lire(cid, c['fichier'], reglages()['configuration']['delai_envoi_s'])
    if o['sha256'] != c['sha256']:
        raise SocleErreur('configuration changée depuis la liste : refusée')
    return c, o['texte']


def distantes_differences(cid: str) -> str:
    """Ce que la reprise de la version cid de la destination changerait (secrets masqués)."""
    return _retour_apercu(_distante_texte(cid)[1])


def distantes_reprendre(cid: str, confirmation=None) -> dict:
    """Version de la destination remise en service : confirmation revérifiée par root, nouvelle version signée, puis appliquée comme un
    changement fait à la console (crochet de l'appli, sinon redémarrage)."""
    qui = confirmer(confirmation, 'reprise d\'une configuration de la destination')
    c, texte = _distante_texte(cid)
    with _verrou_essai():
        try:
            r = _enregistrer_retour(texte, qui, f'reprise de la destination : version {c["n"]} du {c["date"]}', None, c['version_app'])
        except (SocleErreur, OSError, ValueError) as e:
            alerte('socle-config-choix', 'danger', f'configuration de la destination non reprise : {str(e)[:300]}', delai=10)
            raise
        alerte('socle-config-choix', *(('warning', SANS_COMPARAISON) if r['entiere'] else ('ok', 'configuration de la destination reprise')), delai=10)
        if r['inchange']:
            return {'resultat': 'inchangée', 'n': r['n'], 'entiere': r['entiere']}
        return {**_appliquer_version(r['n']), 'n': r['n'], 'entiere': r['entiere']}


REVENIR_S = 30                  # crochet SOCLE_CONFIG_REVENIR, au menu de démarrage comme ensuite
RETIRES = 'les accès retirés depuis restent retirés'
RETIRES_MENU = 'Les accès retirés depuis restent retirés / Access removed since then stays removed'
SANS_COMPARAISON = ('configuration reprise entière, sans version en service à laquelle la comparer : revoir les comptes et les accès, '
                    'un accès retiré depuis a pu revenir')


def config_revenir(texte: bytes, delai: float = REVENIR_S) -> tuple[bytes, bool]:
    """Texte à signer quand une personne revient à une ancienne configuration (menu de démarrage, copie de la destination, interface de
    l'appli) ; vrai si elle est reprise entière. Le crochet SOCLE_CONFIG_REVENIR de l'appli y laisse ce qui a été retiré depuis (comptes,
    accès, secrets). Aucune version vérifiable en service : rien à comparer, reprise entière. SocleErreur : ne rien signer."""
    cmd, cour = app_conf().get('SOCLE_CONFIG_REVENIR'), config_courante()
    if not cmd:
        return texte, False                       # refusé à la construction (garde_fou_couche.py)
    d = tempfile.mkdtemp(dir=RUN, prefix='revenir-')
    try:
        ancienne, sortie, entiere = f'{d}/ancienne', f'{d}/sortie', cour['n'] is None
        ecrire_atomique(ancienne, texte, 0o600)
        if entiere:
            sortie = ancienne
        else:
            ecrire_atomique(f'{d}/actuelle', config_lire(cour['n']), 0o600)
            p = subprocess.Popen(shlex.split(cmd) + [f'{d}/actuelle', ancienne, sortie], stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, start_new_session=True)
            try:
                _, err = p.communicate(timeout=max(1.0, delai))
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(p.pid, signal.SIGKILL)
                p.communicate()
                raise SocleErreur(f'retour à une configuration refusé : pas de réponse de l\'appli en {int(delai)} s') from None
            if p.returncode != 0:
                raise SocleErreur(f'retour à une configuration refusé par l\'appli : {_court(err.decode("utf-8", "replace")) or f"code {p.returncode}"}')
        rendu = _lire_ordinaire(sortie, 4 << 20)
        if not (rendu or b'').strip():
            raise SocleErreur('retour à une configuration refusé : l\'appli n\'a rien rendu')
        if app_conf().get('SOCLE_CONSOLE'):       # relue par l'appli et contrôlée par le socle, comme une configuration venue de la console
            try:
                _identite_de(sortie, delai)
            except (SocleErreur, ValueError) as e:
                raise SocleErreur(f'retour à une configuration refusé : texte invalide ({e})') from None
        return rendu, entiere
    finally:
        effacer_dossier(d)


def _retour_apercu(texte: bytes) -> str:
    """Différences entre la configuration en service et ce qu'un retour à `texte` signerait."""
    cour = config_courante()
    try:
        rendu, entiere = config_revenir(texte)
    except (SocleErreur, OSError, ValueError) as e:
        return str(e)
    return ((SANS_COMPARAISON if entiere else RETIRES_MENU) + '\n'
            + differences(config_lire(cour['n']) if cour['n'] is not None else b'', rendu))


def _enregistrer_retour(texte: bytes, qui: str, motif: str, fuseau: str | None, version: str | None) -> dict:
    rendu, entiere = config_revenir(texte)
    r = _enregistrer_texte(rendu, qui, motif, fuseau, version)
    return {**r, 'entiere': entiere}


def _enregistrer_texte(texte: bytes, qui: str, motif: str, fuseau: str | None = None, version: str | None = None) -> dict:
    tmp = _ecrire_tmp(texte, 'choisie.yaml')
    try:
        return config_enregistrer(tmp, qui, motif, fuseau, version)
    finally:
        with contextlib.suppress(OSError):
            os.unlink(tmp)


def _ecrire_choix(etat: dict):
    os.makedirs(CHOIX, mode=0o700, exist_ok=True)
    ecrire_atomique(CHOIX_ETAT, json.dumps(etat, ensure_ascii=False), 0o600)


def demarrage_etat() -> dict:
    """Ce que le menu de ce démarrage a fait."""
    return json.loads(lire(CHOIX_ETAT, 'null') or 'null') or {'etat': 'absent'}


def _appliquer_version(n: int, redemarrer: bool = True) -> dict:
    """Version n (déjà enregistrée et signée) appliquée : crochet SOCLE_CONFIG_APPLIQUER de l'appli s'il existe (à
    chaud), sinon (ou en échec) redémarrage une fois le démarrage validé. Commun au choix au démarrage et à la
    console d'administration."""
    cmd = app_conf().get('SOCLE_CONFIG_APPLIQUER')
    if cmd:
        try:
            p = subprocess.run(shlex.split(cmd) + [f'{CONF}/gen/{n}.yaml'], capture_output=True, text=True,
                               timeout=120)
            if p.returncode == 0:
                return {'resultat': 'appliquée'}
            journal(f'configuration non appliquée par l\'appli ({_court(p.stderr or p.stdout)}) : redémarrage', 'warning')
        except (OSError, subprocess.TimeoutExpired) as e:
            journal(f'configuration non appliquée par l\'appli ({type(e).__name__}) : redémarrage', 'warning')
    if not redemarrer:
        return {'resultat': 'non appliquée'}
    # Redémarrage une fois le démarrage validé (boot-complete.target) : un démarrage d'essai (mise à jour) ne perd pas
    # d'essai ; démarrage non sain = pas de redémarrage ici (socle-sain s'en charge).
    run(['systemd-run', '--no-block', '--collect', '--unit=socle-config-redemarrage',
         '--property=After=boot-complete.target', '--property=Requires=boot-complete.target',
         '--property=After=systemd-bless-boot.service',
         sys.executable, os.path.realpath(__file__), 'redemarrer-complet'], check=False)
    return {'resultat': 'redémarrage'}


def _ports_serie() -> list[str]:
    """Consoles série du noyau, et premier port série s'il existe vraiment (type 0 : aucun composant derrière)."""
    noms = [n for n in (lire('/sys/class/tty/console/active', '') or '').split() if not re.fullmatch(r'tty\d+', n)]
    for n in ('ttyS0', 'ttyAMA0'):                     # ttyAMA0 : port série des serveurs et des VM arm64 (PL011)
        if (lire(f'/sys/class/tty/{n}/type', '0') or '0').strip() != '0' and n not in noms:
            noms.append(n)
    return [f'/dev/{n}' for n in noms if re.fullmatch(r'[A-Za-z][A-Za-z0-9]{1,15}', n)]


class _Console:
    """Menu de démarrage sur tty1 (entrée et sortie de l'unité) et sur les ports série : saisie caractère par caractère, sans jamais
    bloquer. Un port sans personne ni câble est ignoré."""

    def __init__(self):
        self.ports: list[dict] = []
        self.prolonge = 0.0                       # quelqu'un répond : le compte à rebours de l'autre écran attend aussi
        if sys.stdin.isatty():
            self._ajouter(sys.stdin.fileno(), None)
        for p in _ports_serie():
            try:
                self._ajouter(f := os.open(p, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK | os.O_CLOEXEC), f)
            except OSError:
                continue

    def _ajouter(self, fd: int, sortie: int | None):
        import termios
        import tty
        try:
            a = termios.tcgetattr(fd)
            tty.setcbreak(fd)
            m = termios.tcgetattr(fd)
            m[0] &= ~(termios.IXON | termios.IXOFF)      # Ctrl-S arrêterait l'affichage, donc le démarrage
            if sortie is not None:
                m[2] |= termios.CLOCAL
            termios.tcsetattr(fd, termios.TCSANOW, m)
        except termios.error:
            if sortie is not None:
                os.close(sortie)
            return
        self.ports.append({'fd': fd, 'sortie': sortie, 'avant': a, 'tampon': ''})

    def fermer(self):
        import termios
        for p in self.ports:
            with contextlib.suppress(termios.error, OSError):
                termios.tcsetattr(p['fd'], termios.TCSANOW, p['avant'])
            if p['sortie'] is not None:
                with contextlib.suppress(OSError):
                    os.close(p['sortie'])
        self.ports = []

    def sans_ecran(self):
        """L'écran de la machine est servi en image : ne restent que les ports série."""
        import termios
        for p in [p for p in self.ports if p['sortie'] is None]:
            with contextlib.suppress(termios.error, OSError):
                termios.tcsetattr(p['fd'], termios.TCSANOW, p['avant'])
            self.ports.remove(p)

    def hauteur(self) -> int:
        try:
            return max(16, min(os.get_terminal_size(p['fd']).lines or 25 for p in self.ports))
        except (OSError, ValueError):
            return 25

    def _ecrire(self, p: dict, t: str):
        import select
        if p['sortie'] is None:
            sys.stdout.write(t)
            sys.stdout.flush()
            return
        b, fin = t.replace('\n', '\r\n').encode(), time.monotonic() + 3
        while b and time.monotonic() < fin:
            try:
                b = b[os.write(p['sortie'], b):]
            except BlockingIOError:
                select.select([], [p['sortie']], [], 0.2)
            except OSError:
                return

    def ecrire(self, t: str):
        t = texte_ecran(t)
        for p in self.ports:
            with contextlib.suppress(OSError):
                self._ecrire(p, t)

    def lire(self, attente: float) -> tuple[bool, str | None]:
        """(touche frappée, ligne validée par Entrée ou None)."""
        import select
        if not self.ports:
            time.sleep(attente)
            return False, None
        prets, _, _ = select.select([p['fd'] for p in self.ports], [], [], attente)
        touche = False
        for p in self.ports:
            if p['fd'] not in prets:
                continue
            try:
                ch = os.read(p['fd'], 64)
            except OSError:
                ch = b''
            if not ch:                                       # terminal fermé : plus rien à en attendre
                self.ports.remove(p)
                return touche, None
            for x in ch.decode('utf-8', 'ignore'):
                if x in '\r\n':
                    l, p['tampon'] = p['tampon'], ''
                    self._ecrire(p, '\n')
                    return True, l.strip()
                if x in '\x7f\b':
                    touche = True
                    if p['tampon']:
                        p['tampon'] = p['tampon'][:-1]
                        self._ecrire(p, '\b \b')
                elif x.isprintable():
                    touche = True
                    p['tampon'] = (p['tampon'] + x)[-20:]
                    self._ecrire(p, x)
                elif x == '\x1b':
                    touche = True
        return touche, None


def _menu_texte(versions: list[dict], refusees: list[int], debut: int, hauteur: int) -> tuple[str, int]:
    """Page du menu à partir de la version d'indice `debut` ; rend (texte, indice de la page suivante)."""
    place = max(4, hauteur - 11 - bool(refusees))
    l = ['\033[2J\033[H', 'CONFIGURATION AU DÉMARRAGE / BOOT CONFIGURATION', '']
    for i, c in enumerate(versions[debut:debut + place], debut + 1):
        motif = _ligne(' : '.join(str(x) for x in (str(c['auteur'] or '').replace(TRANSMIS, 'nom transmis'), c['motif']) if x), 34)
        l.append(f'{">" if i == 1 else " "} [{i:2}] {c["date"]:<25} version {c["n"]:<4} {motif}')
    suite = debut + place if debut + place < len(versions) else 0
    if refusees:
        l.append(f'  Version(s) {", ".join(map(str, refusees[:8]))} : signature refusée, non proposée(s) / rejected signature, not offered')
    l += ['', '  Entrée : la dernière (>) / Enter: the latest one (>)',
          '  N + Entrée : choisir / choose     dN + Entrée : différences / differences' + ('     s + Entrée : suite / more' if len(versions) > place else ''),
          '']
    return '\n'.join(l), suite


def _boucle_menu(versions: list[dict], refusees: list[int], delai: float, con) -> tuple[int | None, str]:
    """(numéro choisi, auteur) ; None = dernière version. Horloge monotone : l'heure de la machine peut changer pendant le menu."""
    debut = time.monotonic()
    fin, plafond, interactif, dit = debut + delai, debut + CHOIX_MAX_S, False, None
    page, suite = _menu_texte(versions, refusees, 0, con.hauteur())
    con.ecrire(page)
    while con.ports and (reste := max(fin, getattr(con, 'prolonge', 0)) - time.monotonic()) > 0:
        if not interactif and int(reste) != dit:
            dit = int(reste)
            con.ecrire(f'\r  Démarrage avec la dernière dans {dit + 1:3} s (une touche : attendre / starting, any key: wait) ')
        touche, ligne = con.lire(0.25)
        if touche:
            if not interactif and ligne is None:
                con.ecrire('\n')
            interactif, fin = True, min(plafond, time.monotonic() + CHOIX_INACTIVITE_S)
            con.prolonge = fin
        if ligne is None:
            continue
        if ligne == '':
            return None, 'console'
        if ligne.lower() == 's':
            page, suite = _menu_texte(versions, refusees, suite, con.hauteur())
            con.ecrire(page + '> ')
            continue
        m = re.fullmatch(r'([dD])?\s*(\d{1,3})', ligne)
        if not m or not 1 <= int(m.group(2)) <= len(versions):
            con.ecrire('  ? numéro inconnu / unknown number\n> ')
            continue
        c = versions[int(m.group(2)) - 1]
        dl = _retour_apercu(config_lire(c['n'])).splitlines()
        place = max(8, con.hauteur() - 6)
        con.ecrire('\n'.join(x[:200] for x in dl[:place]) + (f'\n… {len(dl) - place} ligne(s) de plus / more line(s)' if len(dl) > place else '') + '\n')
        if m.group(1):
            con.ecrire('> ')
            continue
        con.ecrire(f'Démarrer avec la version {c["n"]} du {c["date"]} ? / Start with it? (o/y = oui) ')
        rep = None
        while con.ports and rep is None and time.monotonic() < fin:
            touche, rep = con.lire(0.25)
            if touche:
                fin = min(plafond, time.monotonic() + CHOIX_INACTIVITE_S)
        if rep and rep.lower() in ('o', 'oui', 'y', 'yes'):
            return c['n'], 'console'
        con.ecrire(page + '> ')
    return None, 'automatique (délai écoulé)' if con.ports else 'automatique (aucune console)'


def _plymouth(ordre: str):
    with contextlib.suppress(OSError, subprocess.TimeoutExpired):
        subprocess.run(['plymouth', ordre], capture_output=True, timeout=5, stdin=subprocess.DEVNULL)


def _menu_image(ecran, versions: list[dict], refusees: list[int], delai: float, con, fini) -> tuple[int | None, str]:
    """Même menu que _boucle_menu, sur l'écran de la machine : flèches et Entrée, D : différences. Une touche arrête le compte à rebours ;
    `con` : ports série, servis en même temps ; `fini` : un choix y a été fait."""
    import socle_etapes
    debut, part = time.monotonic(), socle_etapes.PART['03']          # la barre du démarrage garde sa place pendant le menu
    fin, plafond, i, interactif = debut + delai, debut + CHOIX_MAX_S, 0, False
    while not fini.is_set() and (reste := max(fin, con.prolonge) - time.monotonic()) > 0:
        lignes = [f'[{k + 1}] {c["date"]}   version {c["n"]}   {str(c.get("motif") or "")[:44]}' for k, c in enumerate(versions[i // 9 * 9:][:9])]
        if refusees:
            lignes.append(f'!{len(refusees)} version(s) refusée(s), signature invalide / rejected, invalid signature')
        attend = interactif or con.prolonge > time.monotonic()
        ecran.page('Configuration', lignes, 'Entrée : démarrer / start    D : différences' if attend else
                   f'Démarrage avec la dernière dans {int(reste) + 1} s    (une touche : attendre / any key: wait)', i % 9, part)
        k = ecran.touche(0.25)
        if k is None:
            continue
        interactif = True
        con.prolonge = fin = min(plafond, time.monotonic() + CHOIX_INACTIVITE_S)
        nb = len(versions)
        if k in ('HAUT', 'BAS'):
            i = (i + (1 if k == 'BAS' else -1)) % nb
        elif k.isdigit() and k != '0' and i // 9 * 9 + int(k) <= nb:
            i = i // 9 * 9 + int(k) - 1
        elif k in ('d', 'D', 'ENTREE'):
            c = versions[i]
            if k == 'ENTREE' and i == 0:
                return None, 'console'
            dl = _retour_apercu(config_lire(c['n'])).splitlines()[:16]
            ecran.page(f'Version {c["n"]}, {c["date"]}', [x[:200] for x in dl],
                       'O / Y : démarrer avec elle / start with it    Échap : retour / back' if k == 'ENTREE' else 'Échap : retour / back', part=part)
            while not fini.is_set() and time.monotonic() < fin:
                q = ecran.touche(0.25)
                if q and k == 'ENTREE' and q in 'oOyY':
                    return c['n'], 'console'
                if q is not None:
                    break
    return None, 'automatique (délai écoulé)'


def _choisir_partout(versions: list[dict], refusees: list[int], delai: float, con) -> tuple[int | None, str]:
    """L'écran de la machine et les ports série en même temps : le premier choix fait gagne. Sans écran graphique : tout en texte."""
    import threading
    ecran = None
    try:
        sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
        import socle_ecran
        ecran = socle_ecran.ouvrir(app_conf())
    except Exception as x:
        journal(f'menu de démarrage : écran graphique impossible ({type(x).__name__})', 'warning')
    if ecran is None:
        return _boucle_menu(versions, refusees, delai, con)
    con.sans_ecran()
    fini, res = threading.Event(), []

    def serie():
        with contextlib.suppress(Exception):
            if con.ports:
                r = _boucle_menu(versions, refusees, delai, con)
                if r[1] == 'console':
                    res.append(r)
                    fini.set()
    f = threading.Thread(target=serie, daemon=True)
    f.start()
    try:
        r = _menu_image(ecran, versions, refusees, delai, con, fini)
    finally:
        ecran.fin()
        con.ports, ports = [], con.ports
        f.join(2)
        con.ports = ports
    return res[0] if res else r


def demarrage_choix() -> dict:
    """Menu de démarrage (socle-config-choix.service), avant l'unité de l'appli qui applique la dernière version signée. Sans console, sans
    personne ou en cas d'erreur : rien n'est enregistré, l'appli prend la dernière version valable. Toujours borné. Aucun redémarrage."""
    e = etat_initramfs()
    if not actif() or e.get('secours') == '1' or not os.path.ismount(CONF):
        return {'resultat': 'ignoré'}
    if _voies().voie_demarrage() != 'complet':
        return {'resultat': 'ignoré', 'detail': 'mise en service rapide : même configuration'}      # la coupure n'attend personne
    if _acces().reinit_en_attente():
        return {'resultat': 'ignoré', 'detail': 'réinitialisation pas finie : appli fermée'}
    r = reglages()['configuration']
    if not r['choix_demarrage'] or r['delai_choix_s'] <= 0:
        return {'resultat': 'ignoré'}
    effacer_dossier(CHOIX)
    versions, refusees = _versions_locales()
    if not versions:
        _ecrire_choix({'etat': 'termine', 'resultat': 'aucune configuration', 'refusees': refusees})
        return {'resultat': 'aucune configuration'}
    con, n, qui, bavard = None, None, '', False
    # Ctrl-C / Ctrl-\\ / Ctrl-Z sur la console n'arrêtent pas le menu ; toute erreur du menu = dernière version
    anciens = {sg: signal.signal(sg, signal.SIG_IGN) for sg in (signal.SIGINT, signal.SIGQUIT, signal.SIGTSTP)}
    try:
        # messages de systemd sur la console arrêtés pendant le menu (systemd(1) : SIGRTMIN+21, puis SIGRTMIN+20)
        bavard = subprocess.run(['systemctl', 'show', '-P', 'ShowStatus'], capture_output=True, text=True, timeout=5).stdout.strip() == 'yes'
        if bavard:
            os.kill(1, signal.SIGRTMIN + 21)
        _plymouth('deactivate')               # l'écran de démarrage rend la console, puis la reprend
        con = _Console()
        n, qui = _choisir_partout(versions, refusees, r['delai_choix_s'], con)
    except Exception as x:
        n, qui = None, f'automatique (menu interrompu : {type(x).__name__})'
        journal(f'menu de démarrage interrompu ({type(x).__name__}) : dernière configuration gardée', 'warning')
    der = versions[0]
    res = {'resultat': 'dernière', 'n': der['n']}
    if n is not None and n != der['n']:
        c = next(x for x in versions if x['n'] == n)
        try:
            with _verrou_essai():
                k = _enregistrer_retour(config_lire(n), qui, f'choix au démarrage : version {n} du {c["date"]}',
                                       _gen(der['n'])['meta'].get('fuseau') or '', c['version_app'])
            res = {'resultat': 'inchangée' if k['inchange'] else 'enregistrée', 'n': k['n'], 'choisie': n, 'detail': RETIRES}
            journal(f'configuration : version {n} du {c["date"]} choisie au démarrage ({qui}), enregistrée en version {k["n"]}', 'notice')
        except (SocleErreur, OSError, ValueError) as x:
            res = {'resultat': 'échec', 'n': der['n'], 'choisie': n, 'detail': str(x)[:300]}
            journal(f'configuration choisie au démarrage non reprise : {x}', 'err')
    try:
        if con:
            con.ecrire(f'\nConfiguration : version {res["n"]} ({res["resultat"]})\n' + (f'  {res["detail"]}\n' if res.get('detail') else ''))
            con.fermer()
    except Exception:
        pass
    _plymouth('reactivate')
    if bavard:
        with contextlib.suppress(OSError):
            os.kill(1, signal.SIGRTMIN + 20)
    for sg, h in anciens.items():
        signal.signal(sg, h)
    _ecrire_choix({'etat': 'termine', 'qui': qui, 'refusees': refusees, **res})
    return {**res, 'qui': qui}


def demarrage_alertes():
    """Ce que le démarrage doit dire à l'administrateur, une fois l'appli prête à le montrer : dernière sauvegarde avant l'arrêt en échec
    (l'alerte de l'arrêt a pu ne pas partir), versions refusées, choix non repris."""
    try:
        _acces().alertes()
    except Exception as x:
        journal(f'accès système : alertes non envoyées ({type(x).__name__})', 'err')
    m = _json_donnees(CONFIG_ARRET)
    if isinstance(m, dict) and m.get('ok') is False:
        alerte('socle-config-arret', 'danger', f'configuration non sauvegardée avant le dernier arrêt ({_date(m.get("ts"))}) : '
               f'{m.get("detail", "")}', delai=10)
    c = config_courante()
    if c['refusees'] and c['n'] is not None:
        alerte('socle-config-refusee', 'danger', f'configuration : version(s) {", ".join(map(str, c["refusees"]))} à la signature invalide, '
               f'refusée(s) ; la version {c["n"]} est en service', delai=10)
    e = demarrage_etat()
    if e.get('resultat') == 'échec':
        alerte('socle-config-choix', 'danger', f'configuration choisie au démarrage non reprise : {e.get("detail")}', delai=10)


# ============================================================================================== console d'administration
# Menu texte sur tty1 après connexion (interface : socle_console.py,
# curses de la bibliothèque standard). Ici la logique, sans écran :
# - identité système neutre : cartes (DHCP / adresse fixe / aucune, VLAN), passerelle, DNS, nom de la machine et
#   domaine, NTP, fuseau horaire ; validation complète avant toute écriture ; document netplan (aperçu, contrôle par
#   « netplan generate » si netplan est dans l'image, fourni aux applis qui l'utilisent) ;
# - aucune voie parallèle : l'appli traduit l'identité dans SON fichier de configuration (crochet SOCLE_CONSOLE :
#   lire / ecrire), le socle enregistre une nouvelle version SIGNÉE (historique) et l'applique comme le choix au
#   démarrage (crochet SOCLE_CONFIG_APPLIQUER, sinon redémarrage) ;
# - changement de réseau (cartes, VLAN, passerelle) = ESSAI, comme « commit confirmed » / « reload in » des switchs :
#   minuterie systemd indépendante du menu ; sans confirmation dans le délai (120 s par défaut), la version d'avant est
#   reprise (nouvelle version signée, gardée dans l'historique) et réappliquée ; redémarrage pendant l'essai = retour
#   au démarrage suivant (marque sur le disque de données) ;
# - connexion vérifiée par l'appli (compte administrateur, crochet SOCLE_CONSOLE verifier, secret sur l'entrée
#   standard, 5 échecs en 5 min → refus) ; journal d'audit (syslog + fichier borné sur le disque de données) ; aucun
#   secret affiché ni journalisé.
CONSOLE_ESSAI = f'{ETAT_SOCLE}/console-essai.json'      # essai réseau en cours (survit au redémarrage)
CONSOLE_AUDIT = f'{ETAT_SOCLE}/console-audit.jsonl'     # journal d'audit de la console (borné)
CONSOLE_AUDIT_MAX = 2000
CONSOLE_TMP = f'{RUN}/console'                          # tmpfs, 0700
CONSOLE_RETOUR = 'socle-console-retour'                 # minuterie transitoire du retour arrière
ZONEINFO = '/usr/share/zoneinfo'
HOTE_RE = re.compile(r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$')
DOMAINE_RE = re.compile(r'^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$')
NOM_HOTE_RE = re.compile(r'^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
                         r'(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$')
FUSEAU_RE = re.compile(r'^[A-Za-z0-9_+-]{1,32}(/[A-Za-z0-9_+-]{1,32}){0,2}$')
CARTE_RE = re.compile(r'^[A-Za-z0-9_-]{1,15}$')         # sans « . » : le VLAN se déclare à part
MODES = ('dhcp', 'statique', 'aucune')
NTP_MAX, DNS_MAX = 8, 3
IDENTITE_MESSAGES = {
    'format': ('identité système : objet attendu', 'system identity: object expected'),
    'hostname': ('nom de la machine : 1 à 63 caractères, minuscules, chiffres et « - » (ni en tête ni en fin) : {v}',
                 'host name: 1 to 63 characters, lowercase letters, digits and "-" (not first or last): {v}'),
    'domaine': ('domaine : noms séparés par des points (minuscules, chiffres, « - ») : {v}',
                'domain: dot-separated labels (lowercase letters, digits, "-"): {v}'),
    'ntp': ('serveur NTP refusé (nom ou adresse) : {v}', 'NTP server rejected (name or address): {v}'),
    'ntp_nb': (f'{NTP_MAX} serveurs NTP au plus', f'at most {NTP_MAX} NTP servers'),
    'fuseau': ('fuseau horaire inconnu : {v} (ex. Europe/Paris, UTC)', 'unknown time zone: {v} (e.g. Europe/Paris, UTC)'),
    'interfaces': ('cartes réseau : liste attendue', 'network cards: list expected'),
    'carte': ('carte réseau inconnue : {v}', 'unknown network card: {v}'),
    'mode': ('{c} : mode dhcp, statique ou aucune', '{c}: mode dhcp, static or none'),
    'vlan': ('{c} : VLAN de 1 à 4094 (0 = sans VLAN) : {v}', '{c}: VLAN 1 to 4094 (0 = no VLAN): {v}'),
    'doublon': ('{c} : carte (et VLAN) déclarée deux fois', '{c}: card (and VLAN) declared twice'),
    'adresse': ('{c} : adresse IPv4/préfixe attendue (ex. 192.0.2.20/24) : {v}',
                '{c}: IPv4 address/prefix expected (e.g. 192.0.2.20/24): {v}'),
    'adresse_reseau': ('{c} : {v} est l\'adresse du réseau ou de diffusion', '{c}: {v} is the network or broadcast address'),
    'adresse_speciale': ('{c} : adresse réservée refusée : {v}', '{c}: reserved address rejected: {v}'),
    'meme_adresse': ('{c} et {d} : même adresse', '{c} and {d}: same address'),
    'chevauchement': ('{c} et {d} : réseaux qui se chevauchent', '{c} and {d}: overlapping networks'),
    'aucun_acces': ('au moins une carte en DHCP ou en adresse fixe', 'at least one card with DHCP or a static address'),
    'passerelle': ('passerelle IPv4 attendue : {v}', 'IPv4 gateway expected: {v}'),
    'passerelle_hors': ('passerelle {v} hors des réseaux des adresses fixes', 'gateway {v} outside the static networks'),
    'passerelle_egale': ('passerelle {v} : adresse d\'une carte de la machine', 'gateway {v}: address of a machine card'),
    'dns': ('serveur DNS refusé (adresse IP attendue) : {v}', 'DNS server rejected (IP address expected): {v}'),
    'dns_nb': (f'{DNS_MAX} serveurs DNS au plus', f'at most {DNS_MAX} DNS servers'),
}


class IdentiteErreur(SocleErreur):
    """Valeur refusée par la validation : code + paramètres ; message français dans str(), anglais dans .en."""

    def __init__(self, code: str, **p):
        self.code, self.p = code, p
        fr, en = IDENTITE_MESSAGES[code]
        self.en = en.format(**p)
        super().__init__(fr.format(**p))


def _liste(v) -> list[str]:
    if v is None:
        return []
    if isinstance(v, str):
        v = re.split(r'[\s,;]+', v)
    if not isinstance(v, (list, tuple)):
        raise TypeError
    out = []
    for x in v:
        x = str(x).strip()
        if x and x not in out:
            out.append(x)
    return out


def _ipv4_hote(v: str, code: str, **p):
    import ipaddress
    try:
        a = ipaddress.IPv4Address(str(v).strip())
    except ValueError:
        raise IdentiteErreur(code, v=str(v)[:60], **p) from None
    if a.is_loopback or a.is_multicast or a.is_unspecified or a.is_link_local or a.is_reserved or \
            a in ipaddress.IPv4Network('0.0.0.0/8') or a == ipaddress.IPv4Address('255.255.255.255'):
        raise IdentiteErreur('adresse_speciale' if code == 'adresse' else code, v=str(a), **p)
    return a


def identite_valider(d, cartes: list[str] | None = None, zoneinfo: str | None = None) -> dict:
    """Identité système validée et normalisée ; IdentiteErreur à la première valeur refusée. cartes : noms des cartes
    présentes (contrôle d'existence), None = pas de contrôle (lecture d'une configuration)."""
    import ipaddress
    if not isinstance(d, dict):
        raise IdentiteErreur('format')
    hn = str(d.get('hostname') or '').strip().lower()
    if not HOTE_RE.fullmatch(hn):
        raise IdentiteErreur('hostname', v=hn[:70])
    dom = str(d.get('domaine') or '').strip().lower().rstrip('.')
    if dom and (len(dom) > 253 or not DOMAINE_RE.fullmatch(dom)):
        raise IdentiteErreur('domaine', v=dom[:70])
    try:
        ntp = _liste(d.get('ntp'))
    except TypeError:
        raise IdentiteErreur('ntp', v='?') from None
    if len(ntp) > NTP_MAX:
        raise IdentiteErreur('ntp_nb')
    for x in ntp:
        if x.startswith('-') or not (NOM_HOTE_RE.fullmatch(x) or _est_ip(x)):
            raise IdentiteErreur('ntp', v=x[:70])
    fz = str(d.get('fuseau') or 'UTC').strip()
    zi = zoneinfo or ZONEINFO
    if not FUSEAU_RE.fullmatch(fz) or '..' in fz or not os.path.isfile(os.path.join(zi, fz)):
        raise IdentiteErreur('fuseau', v=fz[:70])
    brut = d.get('interfaces') or []
    if not isinstance(brut, list):
        raise IdentiteErreur('interfaces')
    itf, vus = [], set()
    for x in brut:
        if not isinstance(x, dict):
            raise IdentiteErreur('interfaces')
        c = str(x.get('carte') or '').strip()
        if not CARTE_RE.fullmatch(c) or (cartes is not None and c not in cartes):
            raise IdentiteErreur('carte', v=c[:20])
        try:
            vl = int(x.get('vlan') or 0)
        except (TypeError, ValueError):
            raise IdentiteErreur('vlan', c=c, v=str(x.get('vlan'))[:10]) from None
        if isinstance(x.get('vlan'), bool) or not 0 <= vl <= 4094:
            raise IdentiteErreur('vlan', c=c, v=str(x.get('vlan'))[:10])
        nom = f'{c}.{vl}' if vl else c
        if (c, vl) in vus:
            raise IdentiteErreur('doublon', c=nom)
        vus.add((c, vl))
        mode = str(x.get('mode') or '').strip().lower()
        if mode not in MODES:
            raise IdentiteErreur('mode', c=nom)
        adr = ''
        if mode == 'statique':
            v = str(x.get('adresse') or '').strip()
            if '/' not in v:
                raise IdentiteErreur('adresse', c=nom, v=v[:60])
            try:
                i = ipaddress.IPv4Interface(v)
            except ValueError:
                raise IdentiteErreur('adresse', c=nom, v=v[:60]) from None
            if not 8 <= i.network.prefixlen <= 32:
                raise IdentiteErreur('adresse', c=nom, v=v[:60])
            _ipv4_hote(str(i.ip), 'adresse', c=nom)
            if i.network.prefixlen <= 30 and i.ip in (i.network.network_address, i.network.broadcast_address):
                raise IdentiteErreur('adresse_reseau', c=nom, v=str(i))
            adr = str(i)
        itf.append({'carte': c, 'vlan': vl, 'mode': mode, 'adresse': adr})
    itf.sort(key=lambda x: (x['carte'], x['vlan']))
    if not any(x['mode'] != 'aucune' for x in itf):
        raise IdentiteErreur('aucun_acces')
    fixes = [x for x in itf if x['mode'] == 'statique']
    for k, a in enumerate(fixes):
        ia = ipaddress.IPv4Interface(a['adresse'])
        for b in fixes[k + 1:]:
            ib = ipaddress.IPv4Interface(b['adresse'])
            na, nb = _nom_itf(a), _nom_itf(b)
            if ia.ip == ib.ip:
                raise IdentiteErreur('meme_adresse', c=na, d=nb)
            if ia.network.overlaps(ib.network):
                raise IdentiteErreur('chevauchement', c=na, d=nb)
    gw = str(d.get('passerelle') or '').strip()
    if gw:
        a = _ipv4_hote(gw, 'passerelle')
        if not any(a in ipaddress.IPv4Interface(x['adresse']).network for x in fixes):
            raise IdentiteErreur('passerelle_hors', v=gw)
        if any(a == ipaddress.IPv4Interface(x['adresse']).ip for x in fixes):
            raise IdentiteErreur('passerelle_egale', v=gw)
        gw = str(a)
    try:
        dns = _liste(d.get('dns'))
    except TypeError:
        raise IdentiteErreur('dns', v='?') from None
    if len(dns) > DNS_MAX:
        raise IdentiteErreur('dns_nb')
    out_dns = []
    for x in dns:
        try:
            a = ipaddress.ip_address(x)
        except ValueError:
            raise IdentiteErreur('dns', v=x[:60]) from None
        if a.is_unspecified or a.is_multicast:
            raise IdentiteErreur('dns', v=x[:60])
        out_dns.append(str(a))
    return {'hostname': hn, 'domaine': dom, 'ntp': ntp, 'fuseau': fz, 'interfaces': itf, 'passerelle': gw,
            'dns': out_dns}


def identite_en_service(prefixe: str, signee: dict | None = None, reseau_dir: str = '/etc/systemd/network', etc: str = '/etc', ntp: str = '') -> dict:
    """Identité lue dans ce que le système applique (nom, /etc/hosts, fuseau, NTP de timesyncd, fichiers systemd-networkd de l'appli), sans
    passer par un service : utilisable pendant l'arrêt. `signee` : identité signée (ordre de ses cartes). SocleErreur si un élément ne se lit pas : jamais une identité incomplète."""
    def lire_ou(p, facultatif=False):
        try:
            with open(p, encoding='utf-8') as f:
                return f.read()
        except FileNotFoundError:
            if facultatif:
                return ''
            raise SocleErreur(f'{p} absent') from None
    nom = lire_ou(f'{etc}/hostname').strip()
    m = re.search(rf'^127\.0\.1\.1\s+{re.escape(nom)}\s+{re.escape(nom)}\.(\S+)$', lire_ou(f'{etc}/hosts'), re.M)
    # nom porté par le lien, pas le fichier au bout : « UTC » est lui-même un lien vers « Etc/UTC » ; pas de lien = UTC (localtime(5))
    z = os.readlink(f'{etc}/localtime') if os.path.lexists(f'{etc}/localtime') else '/zoneinfo/UTC'
    if '/zoneinfo/' not in z:
        raise SocleErreur(f'{etc}/localtime : fuseau illisible')
    n = re.search(r'^NTP=(.*)$', lire_ou(ntp, True) if ntp else '', re.M)
    itf, gw, dns, meres = [], '', [], set()
    fichiers = sorted(x for x in os.listdir(reseau_dir) if x.startswith(prefixe) and x.endswith('.network'))
    for x in fichiers:
        cle = {}
        for l in lire_ou(os.path.join(reseau_dir, x)).splitlines():
            k, s, v = l.partition('=')
            if s:
                cle.setdefault(k.strip(), []).append(v.strip())
        carte = (cle.get('Name') or [''])[0]
        if not carte:
            raise SocleErreur(f'{x} : carte illisible')
        base, _, vlan = carte.partition('.')
        meres |= {v.partition('.')[0] for v in cle.get('VLAN', [])}
        mode = 'dhcp' if 'DHCP' in cle else 'statique' if 'Address' in cle else 'aucune'
        itf.append({'carte': base, 'vlan': int(vlan or 0), 'mode': mode, 'adresse': (cle.get('Address') or [''])[0]})
        gw = (cle.get('Gateway') or [gw])[0]
        dns = cle.get('DNS') or dns
    if not itf:
        raise SocleErreur(f'aucune carte réglée dans {reseau_dir}')
    ordre = {(x['carte'], x['vlan']): i for i, x in enumerate((signee or {}).get('interfaces') or [])}
    # carte sans adresse présente seulement parce qu'elle porte un VLAN : écrite par l'appli, pas un réglage
    itf = [x for x in itf if not (x['mode'] == 'aucune' and x['carte'] in meres and not x['vlan'] and (x['carte'], 0) not in ordre)]
    itf.sort(key=lambda x: (ordre.get((x['carte'], x['vlan']), len(ordre)), x['carte'], x['vlan']))
    return {'hostname': nom, 'domaine': m[1] if m else '', 'ntp': n[1].split() if n else [], 'fuseau': z.split('/zoneinfo/', 1)[1],
            'interfaces': itf, 'passerelle': gw, 'dns': dns}


def _est_ip(x: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(x)
        return True
    except ValueError:
        return False


def _nom_itf(x: dict) -> str:
    return f'{x["carte"]}.{x["vlan"]}' if x['vlan'] else x['carte']


def reseau_differe(a: dict, b: dict) -> bool:
    """Changement qui peut couper l'accès à la machine (cartes, VLAN, adresses, passerelle) : essai obligatoire."""
    return (a or {}).get('interfaces') != (b or {}).get('interfaces') or \
        (a or {}).get('passerelle', '') != (b or {}).get('passerelle', '')


def identite_resume(a: dict, b: dict) -> list[str]:
    """Changements lisibles (journal, motif de la version, écran de confirmation) ; aucune valeur secrète ici."""
    a = a or {}
    out = []
    for k in ('hostname', 'domaine', 'fuseau', 'passerelle'):
        if a.get(k, '') != b.get(k, ''):
            out.append(f'{k} : {a.get(k) or "—"} → {b.get(k) or "—"}')
    for k in ('ntp', 'dns'):
        if list(a.get(k) or []) != list(b.get(k) or []):
            out.append(f'{k} : {", ".join(a.get(k) or []) or "—"} → {", ".join(b.get(k) or []) or "—"}')
    av = {_nom_itf(x): x for x in a.get('interfaces') or []}
    ap = {_nom_itf(x): x for x in b.get('interfaces') or []}

    def txt(x):
        return x['adresse'] if x['mode'] == 'statique' else x['mode']
    for n in sorted(set(av) | set(ap)):
        if n not in ap:
            out.append(f'{n} : retirée')
        elif n not in av:
            out.append(f'{n} : {txt(ap[n])} (ajoutée)')
        elif txt(av[n]) != txt(ap[n]):
            out.append(f'{n} : {txt(av[n])} → {txt(ap[n])}')
    return out


def _q(v: str) -> str:
    return json.dumps(str(v), ensure_ascii=False)        # chaîne YAML entre guillemets (JSON ⊂ YAML 1.2)


def reseau_netplan(d: dict) -> str:
    """Document netplan (renderer networkd) de l'identité validée : aperçu de la console, contrôlé par « netplan
    generate » quand netplan est dans l'image, transmis au crochet ecrire de l'appli (qui peut le reprendre tel quel
    ou écrire ses fichiers systemd-networkd). Une passerelle par défaut sur la carte de son réseau ; DNS et domaine de
    recherche sur cette carte (sinon la première adresse fixe, sinon la première carte DHCP, DNS du DHCP ignorés)."""
    import ipaddress
    itf = d['interfaces']
    gw = d.get('passerelle') or ''
    porteuse = None
    if gw:
        porteuse = next(x for x in itf if x['mode'] == 'statique' and
                        ipaddress.IPv4Address(gw) in ipaddress.IPv4Interface(x['adresse']).network)
    dns_sur = porteuse or next((x for x in itf if x['mode'] == 'statique'), None) or \
        next((x for x in itf if x['mode'] == 'dhcp'), None)
    eth = {}
    for x in itf:
        if not x['vlan']:
            eth[x['carte']] = x
    for x in itf:
        if x['vlan'] and x['carte'] not in eth:
            eth[x['carte']] = {'carte': x['carte'], 'vlan': 0, 'mode': 'aucune', 'adresse': ''}

    def bloc(x, ind):
        p = ' ' * ind
        l = []
        if x['mode'] == 'dhcp':
            l.append(f'{p}dhcp4: true')
        else:
            l.append(f'{p}dhcp4: false')
        l.append(f'{p}dhcp6: false')
        if x['mode'] == 'statique':
            l.append(f'{p}addresses: [{_q(x["adresse"])}]')
        if x['mode'] == 'aucune':
            l.append(f'{p}link-local: []')
            l.append(f'{p}optional: true')
        if x is porteuse:
            l += [f'{p}routes:', f'{p}  - to: default', f'{p}    via: {_q(gw)}']
        if x is dns_sur and (d.get('dns') or d.get('domaine')):
            if x['mode'] == 'dhcp' and d.get('dns'):
                l.append(f'{p}dhcp4-overrides: {{use-dns: false}}')
            l.append(f'{p}nameservers:')
            if d.get('dns'):
                l.append(f'{p}  addresses: [{", ".join(_q(v) for v in d["dns"])}]')
            if d.get('domaine'):
                l.append(f'{p}  search: [{_q(d["domaine"])}]')
        return l
    out = ['# Réseau de la console d\'administration du socle (identité validée) / console network (validated)',
           'network:', '  version: 2', '  renderer: networkd', '  ethernets:']
    for c in sorted(eth):
        out.append(f'    {_q(c)}:')
        out += bloc(eth[c], 6)
    vl = [x for x in itf if x['vlan']]
    if vl:
        out.append('  vlans:')
        for x in vl:
            out += [f'    {_q(_nom_itf(x))}:', f'      id: {x["vlan"]}', f'      link: {_q(x["carte"])}']
            out += bloc(x, 6)
    return '\n'.join(out) + '\n'


def netplan_verifier(texte: str) -> str | None:
    """« netplan generate » dans une racine jetable quand netplan est dans l'image (kstore) : None = accepté (ou
    netplan absent : l'appli valide alors ses fichiers systemd-networkd dans son crochet ecrire)."""
    np = shutil.which('netplan')
    if not np:
        return None
    with tempfile.TemporaryDirectory(prefix='socle-netplan-') as t:
        os.makedirs(f'{t}/etc/netplan', mode=0o700)
        ecrire_atomique(f'{t}/etc/netplan/90-socle-console.yaml', texte, 0o600)
        try:
            p = subprocess.run([np, 'generate', '--root-dir', t], capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as e:
            return f'netplan generate : {type(e).__name__}'
        return None if p.returncode == 0 else f'netplan generate : {_court(p.stderr or p.stdout)}'


def _crochet_console(action: str, *args: str, entree: str | None = None, delai: float = 60) -> tuple[int, str, str]:
    """Crochet SOCLE_CONSOLE de l'appli : « <cmd> verifier » (utilisateur et secret sur l'entrée standard, une ligne
    chacun ; 0 = accepté), « lire CONFIG » (identité de la configuration en JSON sur la sortie), « ecrire CONFIG
    IDENTITE NETPLAN SORTIE » (nouvelle configuration complète écrite dans SORTIE ; refus = code ≠ 0 et une ligne de
    raison), « reset-admin » (procédure de secours existante de l'appli). (-1, '', …) si l'appli n'a pas de crochet."""
    cmd = app_conf().get('SOCLE_CONSOLE')
    if not cmd:
        return -1, '', 'crochet SOCLE_CONSOLE non déclaré'
    try:
        p = subprocess.run(shlex.split(cmd) + [action, *args], input=entree if entree is not None else '',
                           capture_output=True, text=True, timeout=delai)
    except subprocess.TimeoutExpired:
        return 124, '', f'pas de réponse de l\'appli en {int(delai)} s'
    except OSError as e:
        return 127, '', str(e)
    return p.returncode, p.stdout or '', _court(p.stderr or p.stdout)


def console_integree() -> bool:
    return bool(app_conf().get('SOCLE_CONSOLE')) and reglages()['console']['actif']


def console_applique_a_chaud() -> bool:
    return bool(app_conf().get('SOCLE_CONFIG_APPLIQUER'))


def console_audit(qui: str, action: str, detail=None):
    """Journal d'audit de la console : syslog (authpriv, renvoyé au syslog distant) + fichier borné sur le disque de
    données. Jamais de secret : les détails sont des noms, numéros, adresses et résultats."""
    qui = qui_ecrit(qui)
    d = json.dumps(detail, ensure_ascii=False, default=str) if detail is not None else ''
    journal(f'console : {action} ({qui}){" : " + _court(d) if d else ""}', 'notice')
    if not os.path.ismount(DONNEES):
        return
    try:
        l = json.dumps({'ts': int(time.time()), 'qui': qui, 'action': action, 'detail': detail}, ensure_ascii=False,
                       default=str)
        os.makedirs(ETAT_SOCLE, exist_ok=True)
        fd = os.open(CONSOLE_AUDIT, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'a') as f:
            f.write(l + '\n')
        lignes = (lire(CONSOLE_AUDIT, '') or '').splitlines()
        if len(lignes) > CONSOLE_AUDIT_MAX * 1.1:
            ecrire_atomique(CONSOLE_AUDIT, '\n'.join(lignes[-CONSOLE_AUDIT_MAX:]) + '\n', 0o600)
    except OSError as e:
        journal(f'journal d\'audit de la console non écrit : {e}', 'err')


def _qui_propre(u: str) -> str:
    return re.sub(r'[^\w@.-]', '_', str(u))[:64] or '?'


def _verificateur_crochet(utilisateur: str, secret: str, contexte: dict) -> bool:
    if '\n' in utilisateur or '\n' in secret:
        return False
    rc, _, _ = _crochet_console('verifier', entree=f'{utilisateur}\n{secret}\n', delai=30)
    return rc == 0


CONSOLE_ECHECS = f'{RUN}/console-echecs.json'           # échecs de connexion (tmpfs : survivent à la relance de getty)
CONSOLE_ECHECS_TOUS = 15                                # tous comptes confondus dans la fenêtre : refus


def _echecs_console(ajout: str | None = None) -> dict:
    try:
        e = json.loads(lire(CONSOLE_ECHECS, '{}') or '{}')
    except ValueError:
        e = {}
    maintenant = time.time()
    e = {k: [t for t in v if isinstance(t, (int, float)) and maintenant - t < CONFIRMATION_FENETRE]
         for k, v in (e if isinstance(e, dict) else {}).items() if isinstance(v, list)}
    e = {k: v for k, v in e.items() if v}
    if ajout is not None:
        e.setdefault(ajout, []).append(maintenant)
    if ajout is not None or os.path.exists(CONSOLE_ECHECS):
        try:
            ecrire_atomique(CONSOLE_ECHECS, json.dumps(e), 0o600)
        except OSError:
            pass
    return e


def console_connexion(utilisateur: str, secret: str) -> str:
    """Connexion à la console : root (mot de passe root de la machine, vérifié par le socle), ou compte administrateur de l'appli vérifié
    par son crochet (mot de passe ou code TOTP selon l'appli). Limite gardée en RAM (/run/socle, hors du processus : une relance de getty ne la remet pas à zéro) :
    5 échecs en 5 min par compte, 15 tous comptes confondus. Renvoie « console (compte) »."""
    global VERIFICATEUR
    if VERIFICATEUR is None and app_conf().get('SOCLE_CONSOLE'):
        VERIFICATEUR = _verificateur_crochet
    u = _qui_propre(utilisateur)
    e = _echecs_console()
    if len(e.get(u, [])) >= CONFIRMATION_ECHECS_MAX or sum(len(v) for v in e.values()) >= CONSOLE_ECHECS_TOUS:
        console_audit(f'console ({u})', 'connexion refusée (trop d\'échecs)')
        raise SocleErreur('trop d\'échecs de connexion, réessayer dans quelques minutes')
    try:
        if u == 'root':                 # mot de passe root de la machine : vérifié ici, donc utilisable quand l'appli est en panne
            if not _acces().root_verifier(str(secret)):
                raise SocleErreur('compte ou mot de passe refusé')
        else:
            confirmer({'machine': socket.gethostname(), 'utilisateur': str(utilisateur), 'secret': str(secret)}, 'console')
    except SocleErreur:
        _echecs_console(u)
        console_audit(f'console ({u})', 'connexion refusée')
        raise
    qui = f'console ({u})'
    console_audit(qui, 'connexion')
    return qui


def _identite_brute(j: dict) -> dict:
    """Identité refusée par la validation (configuration ancienne ou faite ailleurs), normalisée juste assez pour être
    montrée et corrigée à l'écran (types sûrs)."""
    itf = []
    for x in j.get('interfaces') or [] if isinstance(j.get('interfaces'), list) else []:
        if not isinstance(x, dict):
            continue
        try:
            vl = int(x.get('vlan') or 0)
        except (TypeError, ValueError):
            vl = 0
        itf.append({'carte': str(x.get('carte') or '')[:15], 'vlan': vl if 0 <= vl <= 4094 else 0,
                    'mode': str(x.get('mode') or 'aucune') if x.get('mode') in MODES else 'aucune',
                    'adresse': str(x.get('adresse') or '')[:43]})

    def liste(v):
        try:
            return _liste(v)
        except TypeError:
            return []
    return {'hostname': str(j.get('hostname') or '')[:63], 'domaine': str(j.get('domaine') or '')[:253],
            'ntp': liste(j.get('ntp')), 'fuseau': str(j.get('fuseau') or 'UTC')[:100], 'interfaces': itf,
            'passerelle': str(j.get('passerelle') or '')[:39], 'dns': liste(j.get('dns'))}


def _identite_de(chemin: str, delai: float = 60) -> dict:
    rc, out, err = _crochet_console('lire', chemin, delai=delai)
    if rc != 0:
        raise SocleErreur(f'identité non lue par l\'appli : {err or rc}')
    try:
        j = json.loads(out)
    except ValueError:
        raise SocleErreur('identité de l\'appli illisible (JSON attendu)') from None
    if not isinstance(j, dict):
        raise SocleErreur('identité de l\'appli illisible (objet attendu)')
    return j


def identite_lire(delai: float = 60) -> dict:
    """Identité de la configuration en service, lue par l'appli dans son format (crochet lire)."""
    c = config_courante()
    if c['n'] is None:
        raise SocleErreur('aucune configuration signée en service')
    j = _identite_de(c['chemin'], delai)
    langue = j.pop('langue', None)
    try:
        ident, erreur = identite_valider(j), None
    except IdentiteErreur as e:      # montrée telle quelle (types sûrs) pour la corriger
        ident, erreur = _identite_brute(j), e
    return {'identite': ident, 'n': c['n'], 'langue': langue if langue in ('fr', 'en') else None,
            'erreur': str(erreur) if erreur else None}


def _clavier():
    try:
        import socle_clavier
    except ImportError:
        sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
        import socle_clavier
    return socle_clavier


def console_clavier(nom: str | None = None, garder: bool = True, langue: str | None = None) -> str:
    """Disposition du clavier de la console : celle choisie, gardée sur la partition de configuration, sinon celle de la langue (`langue` : déjà
    connue de l'appelant). Avec `nom` : posée tout de suite et gardée."""
    c = _clavier()
    if nom is None:
        return c.lire(CONF) or c.de_langue(langue or console_langue())
    if nom not in c.CLAVIERS:
        raise SocleErreur('clavier : fr ou us')
    if not c.poser(nom):
        journal(f'console : clavier {nom} non posé (pas de console locale ?)', 'info')
    if garder and os.path.ismount(CONF):
        try:
            with _verrou_config():
                _remonter('rw')
                try:
                    c.ecrire(CONF, nom)
                finally:
                    _relire_seule()
        except (SocleErreur, OSError) as e:
            journal(f'console : clavier {nom} posé mais non gardé : {e}', 'warning')
    return nom


def console_langue() -> str:
    """Langue de l'appliance : SOCLE_LANGUE de app.conf, sinon celle de la configuration (crochet lire, 5 s au plus),
    sinon LANG de /etc/default/locale ; français par défaut."""
    v = app_conf().get('SOCLE_LANGUE', '')
    if v in ('fr', 'en'):
        return v
    try:
        lg = identite_lire(delai=5).get('langue')
        if lg:
            return lg
    except Exception:
        pass
    m = re.search(r'^\s*LANG=["\']?([a-z]{2})', lire('/etc/default/locale', '') or '', re.M)
    return 'en' if m and m.group(1) == 'en' else 'fr'


@contextlib.contextmanager
def _verrou_essai():
    import fcntl
    os.makedirs(RUN, exist_ok=True)
    fd = os.open(f'{RUN}/console-essai.verrou', os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _essai_lire() -> dict | None:
    try:
        e = json.loads(lire(CONSOLE_ESSAI, 'null') or 'null')
    except ValueError:
        e = {'etat': 'illisible'}
    return e if isinstance(e, dict) else ({'etat': 'illisible'} if e is not None else None)


def _essai_ecrire(e: dict):
    ecrire_atomique(CONSOLE_ESSAI, json.dumps(e, ensure_ascii=False), 0o600)


def _essai_effacer():
    try:
        os.unlink(CONSOLE_ESSAI)
    except OSError:
        pass


# États de la marque (disque de données) :
#   preparation    marque écrite, nouvelle version peut-être enregistrée (arrêt brutal entre les deux)
#   application    nouvelle version enregistrée, application en cours (minuterie « filet » armée : délai + 150 s)
#   essai          appliquée, minuterie armée (unité propre à l'essai), confirmation attendue avant « echeance »
#   au_redemarrage appliquée par redémarrage : le délai repart au démarrage suivant, après le menu de démarrage
#   retour_a_appliquer  version d'avant réenregistrée au démarrage (avant l'appli), à appliquer une fois l'appli lancée
APPLICATION_MAX_S = 150           # durée maximale d'une application (crochet de l'appli : 120 s) + marge


def _unite_retour(e: dict) -> str:
    k = int(e.get('relance') or 0)
    return f'{CONSOLE_RETOUR}-{int(e.get("n_essai") or 0)}' + (f'-{k}' if k else '')


def _armer_retour(e: dict, delai: int) -> bool:
    """Minuterie transitoire propre à l'essai ; False si systemd ne l'a pas créée (l'appelant fait alors le retour)."""
    u = _unite_retour(e)
    run(['systemctl', 'stop', f'{u}.timer', f'{u}.service'], check=False)
    run(['systemctl', 'reset-failed', f'{u}.timer', f'{u}.service'], check=False)
    p = run(['systemd-run', f'--on-active={int(delai)}', f'--unit={u}', '--collect',
             sys.executable, __file__, 'console-retour', '--minuterie', '--motif', 'délai de confirmation écoulé'],
            check=False)
    return getattr(p, 'returncode', 0) == 0


def _desarmer_retour(e: dict):
    run(['systemctl', 'stop', f'{_unite_retour(e)}.timer'], check=False)


def essai_etat() -> dict | None:
    """Essai réseau en cours (console ou page web de l'appli) : None, ou état + secondes restantes."""
    e = _essai_lire()
    if not e:
        return None
    if e.get('etat') == 'essai' and e.get('echeance'):
        e['reste_s'] = max(0, int(e['echeance'] - time.time()))
    return e


def essai_echu() -> bool:
    """Filet : échéance dépassée de plus de 30 s sans retour (minuterie perdue) → l'appelant lance essai_retour."""
    e = _essai_lire()
    if e and e.get('etat') == 'application':       # application interrompue (processus tué) et minuterie perdue
        return time.time() > int(e.get('debut') or 0) + int(e.get('delai_s') or 0) + APPLICATION_MAX_S + 30
    return bool(e) and e.get('etat') == 'essai' and bool(e.get('echeance')) and time.time() > e['echeance'] + 30


def console_appliquer(nouvelle: dict, qui: str, cartes: list[str] | None = None) -> dict:
    """Nouvelle identité (console) : validée, traduite par l'appli dans sa configuration (relue et comparée),
    enregistrée en version signée (historique), appliquée ; réseau changé = essai à confirmer dans le délai réglé,
    sinon retour automatique."""
    with _verrou_essai():
        if _essai_lire():
            raise SocleErreur('un essai réseau est en cours : le confirmer ou l\'annuler d\'abord')
        d = identite_valider(nouvelle, cartes)
        np = reseau_netplan(d)
        refus = netplan_verifier(np)
        if refus:
            raise SocleErreur(f'réseau refusé : {refus}')
        avant = identite_lire()['identite']
        resume = identite_resume(avant, d)
        if not resume:
            return {'resultat': 'inchangée', 'resume': []}
        reseau = reseau_differe(avant, d)
        cour = config_courante()
        os.makedirs(CONSOLE_TMP, mode=0o700, exist_ok=True)
        os.chmod(CONSOLE_TMP, 0o700)
        fi, fn, fo = (f'{CONSOLE_TMP}/{n}' for n in ('identite.json', 'netplan.yaml', 'configuration'))
        e = None
        try:
            ecrire_atomique(fi, json.dumps(d, ensure_ascii=False, indent=1), 0o600)
            ecrire_atomique(fn, np, 0o600)
            try:
                os.unlink(fo)
            except OSError:
                pass
            rc, _, err = _crochet_console('ecrire', cour['chemin'], fi, fn, fo, delai=60)
            if rc != 0:
                raise SocleErreur(f'configuration refusée par l\'appli : {err or rc}')
            try:
                taille = os.path.getsize(fo)
            except OSError:
                taille = 0
            if not 0 < taille <= 4 << 20:
                raise SocleErreur('configuration de l\'appli vide ou trop grande')
            # configuration produite relue par l'appli : elle doit porter exactement l'identité validée (une carte,
            # un VLAN ou un DNS ignoré par l'appli serait sinon un essai « réussi » sans changement)
            relu = _identite_de(fo)
            relu.pop('langue', None)
            try:
                relu = identite_valider(relu)
            except IdentiteErreur as x:
                raise SocleErreur(f'configuration de l\'appli incohérente : {x}') from None
            ecart = identite_resume(d, relu)
            if ecart:
                raise SocleErreur('l\'appli n\'a pas tout repris : ' + '; '.join(ecart)[:200])
            delai = reglages()['console']['delai_confirmation_s']
            if reseau:
                # marque écrite AVANT la nouvelle version : un arrêt brutal entre les deux reste rattrapable
                e = {'etat': 'preparation', 'n_avant': cour['n'], 'sha_avant': _gen(cour['n'])['sha256'], 'qui': qui,
                     'debut': int(time.time()), 'delai_s': delai, 'resume': resume}
                _essai_ecrire(e)
            try:
                r = config_enregistrer(fo, qui, ('console (essai réseau) : ' if reseau else 'console : ')
                                       + '; '.join(resume)[:250])
            except Exception:
                _essai_effacer()
                raise
        finally:
            for f in (fi, fn, fo):
                try:
                    os.unlink(f)
                except OSError:
                    pass
        if r['inchange']:
            _essai_effacer()
            return {'resultat': 'inchangée', 'resume': []}
        if e:
            e.update(etat='application', n_essai=r['n'])
            _essai_ecrire(e)
            # filet AVANT l'application : si ce processus est tué pendant qu'elle dure (la console tourne dans
            # getty@tty1, qu'une appli peut relancer), le retour automatique a quand même lieu
            if not _armer_retour(e, delai + APPLICATION_MAX_S):
                journal('console : minuterie du retour arrière non créée : réseau non appliqué', 'err')
                console_audit(qui, 'configuration', {'version': r['n'], 'changements': resume, 'essai': True,
                                                     'resultat': 'minuterie non créée'})
                return {**_essai_retour_verrouille('minuterie du retour non créée', 'socle (retour automatique)'),
                        'essai': False, 'resume': resume}
        res = _appliquer_version(r['n'])
        if e and res['resultat'] == 'redémarrage':
            # appliquée au redémarrage : le délai de confirmation repart au démarrage suivant (console-suite)
            _desarmer_retour(e)
            e.update(etat='au_redemarrage', echeance=None)
            _essai_ecrire(e)
        elif e:
            # minuterie réarmée APRÈS l'application : tout le délai reste pour vérifier et confirmer
            e.update(etat='essai', echeance=int(time.time()) + delai)
            _essai_ecrire(e)
            if not _armer_retour(e, delai):
                journal('console : minuterie du retour arrière non créée : retour immédiat', 'err')
                console_audit(qui, 'configuration', {'version': r['n'], 'changements': resume, 'essai': True,
                                                     'resultat': 'minuterie non créée'})
                return {**_essai_retour_verrouille('minuterie du retour non créée', 'socle (retour automatique)'),
                        'essai': False, 'resume': resume}
        console_audit(qui, 'configuration', {'version': r['n'], 'changements': resume, 'essai': bool(e),
                                             'resultat': res['resultat']})
        return {'resultat': res['resultat'], 'n': r['n'], 'essai': bool(e), 'echeance': e.get('echeance') if e else None,
                'resume': resume}


def essai_confirmer(confirmation=None, auteur: str | None = None) -> dict:
    """Réseau à l'essai confirmé (console : CONSOLE ; page web de l'appli : confirmation revérifiée par root, ce qui
    prouve en plus que l'interface répond avec le nouveau réseau). auteur = nom affiché seulement pour CONSOLE ; sinon
    le compte vérifié fait foi."""
    qui = confirmer(confirmation, 'console-reseau')
    if confirmation is CONSOLE and auteur:
        qui = auteur
    with _verrou_essai():
        e = _essai_lire()
        if not e or e.get('etat') != 'essai':
            raise SocleErreur('aucun essai réseau à confirmer')
        _desarmer_retour(e)
        _essai_effacer()
    console_audit(qui, 'réseau confirmé', {'version': e.get('n_essai'), 'changements': e.get('resume')})
    return {'confirme': e.get('n_essai')}


def essai_retour(motif: str, auteur: str = 'socle (retour automatique)', minuterie: bool = False) -> dict:
    """Retour arrière de l'essai réseau : version d'avant reprise (nouvelle version signée, historique) et
    réappliquée. Appelé par la minuterie (états « essai » et « application » interrompue), par « annuler » à la console ou par la page."""
    with _verrou_essai():
        e = _essai_lire()
        # « application » : verrou obtenu, donc le processus qui appliquait n'est plus là (tué) : retour aussi
        if minuterie and (not e or e.get('etat') not in ('essai', 'application')):
            return {'resultat': 'ignoré'}
        return _essai_retour_verrouille(motif, auteur)


def _reprendre_avant(e: dict, motif: str, auteur: str) -> dict | None:
    """Version d'avant réenregistrée (signature et empreinte revérifiées) ; None si impossible (alerte faite)."""
    cour = config_courante()
    if cour['n'] != e.get('n_essai'):
        _essai_effacer()
        alerte('socle-console-reseau', 'danger', f'essai réseau de la console : retour arrière non fait, '
               f'configuration changée entre-temps (version {cour["n"]})')
        console_audit(auteur, 'retour arrière abandonné', {'motif': motif, 'version': cour['n']})
        return {'resultat': 'abandonné', 'n': cour['n']}
    g = _gen(e['n_avant']) if isinstance(e.get('n_avant'), int) and \
        os.path.exists(f'{CONF}/gen/{e["n_avant"]}.yaml') else None
    if not g or not g['valide'] or g['sha256'] != e.get('sha_avant'):
        _essai_effacer()
        alerte('socle-console-reseau', 'danger', 'essai réseau de la console : version d\'avant illisible, '
               'retour arrière impossible (choisir une version dans l\'historique)')
        console_audit(auteur, 'retour arrière impossible', {'motif': motif, 'version_avant': e.get('n_avant')})
        return {'resultat': 'impossible'}
    os.makedirs(CONSOLE_TMP, mode=0o700, exist_ok=True)
    tmp = f'{CONSOLE_TMP}/retour'
    ecrire_atomique(tmp, g['texte'], 0o600)
    try:
        r = config_enregistrer(tmp, auteur, f'retour arrière de l\'essai réseau ({motif}) : version '
                               f'{e["n_avant"]} reprise')
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    return {'resultat': 'enregistrée', 'n': r['n'], 'reprise': e['n_avant']}


def _essai_retour_verrouille(motif: str, auteur: str) -> dict:
    """(verrou pris) Retour arrière complet : réenregistrement puis application, sous le verrou jusqu'au bout (aucun
    nouvel essai ni confirmation entre les deux). Échec de l'enregistrement : marque gardée, alerte, nouvel essai du
    retour dans 60 s."""
    e = _essai_lire()
    if not e:
        return {'resultat': 'aucun essai'}
    _desarmer_retour(e)
    if e.get('etat') == 'illisible' or not isinstance(e.get('n_avant'), int):
        _essai_effacer()
        alerte('socle-console-reseau', 'danger', 'essai réseau de la console : marque illisible, effacée '
               '(vérifier la configuration en service)')
        return {'resultat': 'abandonné'}
    if e.get('etat') == 'preparation':
        cour = config_courante()
        if cour['n'] in (None, e['n_avant']):      # arrêt avant l'enregistrement : rien n'a changé
            _essai_effacer()
            return {'resultat': 'abandonné'}
        e['n_essai'] = cour['n']                   # enregistrée juste avant l'arrêt : retour comme un essai
    try:
        r = _reprendre_avant(e, motif, auteur)
    except Exception as x:
        alerte('socle-console-reseau', 'danger', f'essai réseau de la console : retour arrière en échec ({_court(str(x))}), '
               'nouvel essai dans 60 s')
        console_audit(auteur, 'retour arrière en échec', {'motif': motif})
        if e.get('etat') in ('essai', 'application'):
            # autre nom d'unité : ce code tourne dans le service de la minuterie, l'arrêter le tuerait avant le réarmement
            e['relance'] = int(e.get('relance') or 0) + 1
            _essai_ecrire(e)
            _armer_retour(e, 60)
        return {'resultat': 'échec'}
    if r['resultat'] != 'enregistrée':
        return r
    _essai_effacer()
    res = _appliquer_version(r['n'])
    alerte('socle-console-reseau', 'warn', f'réseau changé à la console non confirmé ({motif}) : version '
           f'{e["n_avant"]} reprise (version {r["n"]})')
    console_audit(auteur, 'retour arrière', {'motif': motif, 'version_essai': e.get('n_essai'),
                                             'version_reprise': e['n_avant'], 'version': r['n'],
                                             'resultat': res['resultat']})
    return {'resultat': res['resultat'], 'n': r['n'], 'reprise': e['n_avant']}


def console_reprise() -> dict:
    """Tôt au démarrage (socle-console-reprise.service, avant sysinit.target et donc avant l'unité de configuration
    de l'appli si elle s'ordonne après) : essai interrompu par un redémarrage = version d'avant réenregistrée SANS
    l'appliquer (l'appli la prend à son démarrage) ; l'application à chaud et l'alerte viennent après le menu de
    démarrage (console_suite)."""
    if not actif() or etat_initramfs().get('secours') == '1':
        return {'resultat': 'ignoré'}
    with _verrou_essai():
        e = _essai_lire()
        if not e or e.get('etat') in ('au_redemarrage', 'retour_a_appliquer'):
            return {'resultat': 'rien' if not e else 'plus tard'}
        if e.get('etat') == 'illisible' or not isinstance(e.get('n_avant'), int):
            e = {'etat': 'retour_a_appliquer', 'n': None, 'illisible': True}
            _essai_ecrire(e)
            return {'resultat': 'illisible'}
        if e.get('etat') == 'preparation':
            cour = config_courante()
            if cour['n'] in (None, e['n_avant']):
                _essai_effacer()
                return {'resultat': 'abandonné'}
            e['n_essai'] = cour['n']
        motif = 'redémarrage pendant l\'essai'
        try:
            r = _reprendre_avant(e, motif, 'socle (retour automatique)')
        except Exception as x:
            journal(f'console : retour arrière au démarrage en échec : {x}', 'err')
            return {'resultat': 'échec'}
        if r['resultat'] != 'enregistrée':
            return r
        _essai_ecrire({'etat': 'retour_a_appliquer', 'n': r['n'], 'reprise': e['n_avant'],
                       'n_essai': e.get('n_essai'), 'motif': motif})
    journal(f'console : réseau à l\'essai non confirmé avant le redémarrage : version {e["n_avant"]} reprise '
            f'(version {r["n"]})', 'notice')
    return {'resultat': 'enregistrée', 'n': r['n'], 'reprise': e['n_avant']}


def console_suite() -> dict:
    """Après le menu de démarrage (socle-console-suite.service) : retour arrière du démarrage appliqué à chaud
    (crochet, jamais de redémarrage de plus : l'appli a démarré sur la version reprise) et alerté ; essai appliqué
    par redémarrage = délai de confirmation qui repart maintenant (console disponible)."""
    if not actif() or etat_initramfs().get('secours') == '1':
        return {'resultat': 'ignoré'}
    with _verrou_essai():
        e = _essai_lire()
        if not e:
            return {'resultat': 'rien'}
        if e.get('etat') == 'au_redemarrage':
            cour = config_courante()
            if cour['n'] != e.get('n_essai'):      # menu de démarrage : autre version choisie
                _essai_effacer()
                console_audit('socle', 'essai réseau abandonné', {'version': cour['n']})
                return {'resultat': 'abandonné'}
            delai = int(e.get('delai_s') or reglages()['console']['delai_confirmation_s'])
            e.update(etat='essai', echeance=int(time.time()) + delai)
            _essai_ecrire(e)
            if not _armer_retour(e, delai):
                return _essai_retour_verrouille('minuterie du retour non créée', 'socle (retour automatique)')
            journal(f'console : réseau à l\'essai après redémarrage, confirmation attendue sous {delai} s', 'notice')
            return {'resultat': 'essai', 'echeance': e['echeance']}
        if e.get('etat') == 'retour_a_appliquer':
            _essai_effacer()
            if e.get('illisible'):
                alerte('socle-console-reseau', 'danger', 'essai réseau de la console : marque illisible au démarrage, '
                       'effacée (vérifier la configuration en service)')
                return {'resultat': 'illisible'}
            res = _appliquer_version(e['n'], redemarrer=False) if config_courante()['n'] == e['n'] else \
                {'resultat': 'autre version choisie'}
            alerte('socle-console-reseau', 'warn', f'réseau changé à la console non confirmé avant le redémarrage : '
                   f'version {e.get("reprise")} reprise (version {e["n"]})')
            console_audit('socle (retour automatique)', 'retour arrière', {'motif': e.get('motif'),
                          'version_essai': e.get('n_essai'), 'version_reprise': e.get('reprise'), 'version': e['n'],
                          'resultat': res['resultat']})
            return {'resultat': res['resultat'], 'n': e['n']}
    return {'resultat': 'rien'}


def cartes_reseau(declarees=()) -> list[dict]:
    """Cartes Ethernet de la machine avec leur état et adresses. Agrégat, pont ou VLAN : seulement si son nom est dans
    declarees (configuration signée en service) ; toute autre interface virtuelle est écartée."""
    try:
        p = subprocess.run(['ip', '-j', '-d', 'addr', 'show'], capture_output=True, text=True, timeout=10)
        brut = json.loads(p.stdout or '[]')
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return []
    out = []
    for x in brut:
        n = x.get('ifname', '')
        genre = (x.get('linkinfo') or {}).get('info_kind')
        if n == 'lo' or x.get('link_type') != 'ether' or not CARTE_RE.fullmatch(n) or \
                genre and not (genre in ('bond', 'bridge', 'vlan') and n in declarees):
            continue
        out.append({'carte': n, 'mac': x.get('address', ''), 'etat': x.get('operstate', ''),
                    'permanente': x.get('permaddr') or x.get('address', ''),       # la même dans un agrégat ou hors de lui
                    'adresses': [f'{a["local"]}/{a["prefixlen"]}' for a in x.get('addr_info') or []
                                 if a.get('family') == 'inet']})
    return out


def adresses_web() -> list[str]:
    """Adresses de l'interface web : SOCLE_CONSOLE_URL de app.conf (« https://{ip}/ » par défaut) pour chaque
    adresse IPv4 globale de la machine (cartes et VLAN)."""
    modele = app_conf().get('SOCLE_CONSOLE_URL') or 'https://{ip}/'
    try:
        p = subprocess.run(['ip', '-j', '-4', 'addr', 'show', 'scope', 'global'], capture_output=True, text=True,
                           timeout=10)
        brut = json.loads(p.stdout or '[]')
    except (OSError, ValueError, subprocess.TimeoutExpired):
        brut = []
    out = []
    for x in brut:
        for a in x.get('addr_info') or []:
            if a.get('local') and '{ip}' in modele:
                u = modele.replace('{ip}', a['local'])
                if u not in out:
                    out.append(u)
    return out


ACCUEIL = '/etc/issue.d/accueil.json'      # écrit par l'appli (ksocle), d'un seul coup ; le texte <appli>.issue ne sert plus qu'à agetty
ACCUEIL_LIGNES, ACCUEIL_LIBELLE, ACCUEIL_VALEUR = 10, 40, 300


def accueil_appli(langue: str) -> list[tuple[str, str]]:
    """Lignes de l'écran d'accueil dans la langue choisie : {"fr": [[libellé, valeur], …], "en": …}. Il peut porter un mot de passe et un code :
    rien de son contenu ne va dans le journal. Absent, illisible, mal formé ou pas écrit par root : aucune ligne, sans erreur."""
    try:
        fd = os.open(ACCUEIL, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, 'rb') as f:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022 or st.st_size > 65536:
                return []
            d = json.loads(f.read(65536))
    except (OSError, ValueError, RecursionError):
        return []
    lignes = d.get('en' if langue == 'en' else 'fr') if isinstance(d, dict) else None

    def net(t: str, n: int) -> str:
        return ' '.join(''.join(c if c.isprintable() else ' ' for c in t[:n * 4]).split())[:n]
    out = []
    for x in lignes if isinstance(lignes, list) else []:
        if isinstance(x, list) and len(x) == 2 and all(isinstance(t, str) for t in x):
            lib, val = net(x[0], ACCUEIL_LIBELLE), net(x[1], ACCUEIL_VALEUR)
            if lib and val:
                out.append((lib, val))
    return out[:ACCUEIL_LIGNES]


def passerelle_active() -> str:
    try:
        p = subprocess.run(['ip', '-j', '-4', 'route', 'show', 'default'], capture_output=True, text=True, timeout=10)
        r = json.loads(p.stdout or '[]')
        return next((x['gateway'] for x in r if x.get('gateway')), '')
    except (OSError, ValueError, subprocess.TimeoutExpired, StopIteration):
        return ''


def dns_actifs() -> list[str]:
    t = lire('/run/systemd/resolve/resolv.conf') or lire('/etc/resolv.conf', '') or ''
    return [m.group(1) for m in re.finditer(r'^\s*nameserver\s+(\S+)', t, re.M)][:DNS_MAX]


def test_ping(cible: str, n: int = 3) -> dict:
    """Test réseau : ping (iputils-ping) d'un nom ou d'une adresse validés (jamais d'option passée en argument)."""
    cible = str(cible).strip()
    if not cible or cible.startswith('-') or not (_est_ip(cible) or NOM_HOTE_RE.fullmatch(cible)):
        raise SocleErreur('nom ou adresse attendu')
    ping = shutil.which('ping')
    if not ping:
        return {'ok': False, 'sortie': 'ping absent de l\'image / ping not in the image'}
    try:
        p = subprocess.run([ping, '-n', '-c', str(n), '-W', '2', '--', cible], capture_output=True, text=True,
                           timeout=n * 3 + 10)
    except subprocess.TimeoutExpired:
        return {'ok': False, 'sortie': 'délai dépassé / timeout'}
    return {'ok': p.returncode == 0, 'sortie': '\n'.join((p.stdout + p.stderr).strip().splitlines()[-4:])}


def test_dns(nom: str) -> dict:
    """Test de résolution DNS (getent ahosts : résolveur de la machine)."""
    nom = str(nom).strip()
    if not nom or nom.startswith('-') or not NOM_HOTE_RE.fullmatch(nom):
        raise SocleErreur('nom attendu')
    try:
        p = subprocess.run(['getent', 'ahosts', nom], capture_output=True, text=True, timeout=15)
    except subprocess.TimeoutExpired:
        return {'ok': False, 'adresses': []}
    adr = []
    for l in p.stdout.splitlines():
        a = l.split()[0] if l.split() else ''
        if a and a not in adr:
            adr.append(a)
    return {'ok': p.returncode == 0 and bool(adr), 'adresses': adr[:8]}


def _secret_double() -> str:
    import getpass
    m = getpass.getpass('Mot de passe root / root password : ')
    if m != getpass.getpass('Encore une fois / again : '):
        raise SocleErreur('les deux saisies sont différentes')
    return m


def console_reset_admin(qui: str) -> dict:
    """Réinitialisation de l'accès administrateur : procédure de secours existante de l'appli (<appli>-ctl
    reset-admin, par le crochet). Sa sortie (nouveau code de premier accès) est affichée à la console comme aujourd'hui,
    jamais journalisée."""
    rc, out, err = _crochet_console('reset-admin', delai=120)
    console_audit(qui, 'accès administrateur réinitialisé' if rc == 0 else 'réinitialisation refusée', {'code': rc})
    if rc != 0:
        raise SocleErreur(f'réinitialisation refusée par l\'appli : {err or rc}')
    return {'sortie': out.strip()[-2000:]}


# ---------------------------------------------------------------------- coupure automatique de l'interface (ksocle)
# ksocle 0.5.0 (ksocle/coupure.py) : une CVE haute ou critique sur un module de connexion coupe l'interface
# d'administration ; remise en service UNIQUEMENT depuis la console. Crochet SOCLE_COUPURE de l'appli (facultatif) :
# « <cmd> etat » (JSON {coupee, depuis, declencheurs:[{id, module, version, severite, corrigee}]}) et
# « <cmd> retablir --qui QUI » (root, console seulement : l'appli contrôle le terminal de contrôle). La console pose la
# question à chaque connexion tant que l'interface est coupée. Sans crochet : rien ne change.
COUPURE_CACHE: dict = {}


def _crochet_coupure(*args: str, delai: float = 30) -> tuple[int, str, str]:
    cmd = app_conf().get('SOCLE_COUPURE')
    if not cmd:
        return -1, '', 'crochet SOCLE_COUPURE non déclaré'
    try:
        p = subprocess.run(shlex.split(cmd) + list(args), input='', capture_output=True, text=True, timeout=delai)
    except subprocess.TimeoutExpired:
        return 124, '', f'pas de réponse de l\'appli en {int(delai)} s'
    except OSError as e:
        return 127, '', str(e)
    return p.returncode, p.stdout or '', _court(p.stderr or p.stdout)


def coupure_etat(cache_s: float = 30) -> dict | None:
    """État de la coupure (crochet « etat », gardé `cache_s` secondes) ; None sans crochet ; {'erreur': …} si l'appli
    ne répond pas (affiché, jamais pris pour « en service »)."""
    if not app_conf().get('SOCLE_COUPURE'):
        return None
    c = COUPURE_CACHE.get('etat')
    if c and time.monotonic() - c[0] < cache_s:
        return c[1]
    rc, out, err = _crochet_coupure('etat', delai=15)
    try:
        v = json.loads(out) if rc == 0 else None
    except ValueError:
        v = None
    if not isinstance(v, dict):
        v = {'erreur': err or f'code {rc}'}
    else:
        decl = []
        for d in (v.get('declencheurs') if isinstance(v.get('declencheurs'), list) else [])[:20]:
            if isinstance(d, dict):
                decl.append({k: _court(str(d.get(k) or ''))[:100] for k in ('id', 'module', 'version', 'severite',
                                                                          'corrigee')})
        v = {'coupee': v.get('coupee') is True, 'depuis': v.get('depuis') if isinstance(v.get('depuis'),
                                                                                        (int, float)) else None,
             'declencheurs': decl}
    COUPURE_CACHE['etat'] = (time.monotonic(), v)
    return v


def coupure_retablir(qui: str) -> dict:
    """Remise en service de l'interface d'administration, après la question posée à la console."""
    rc, out, err = _crochet_coupure('retablir', '--qui', re.sub(r'[^\w@.() -]', '_', str(qui))[:120], delai=120)
    COUPURE_CACHE.clear()
    console_audit(qui, 'interface d\'administration remise en service' if rc == 0 else 'remise en service refusée',
                  {'code': rc})
    if rc != 0:
        raise SocleErreur(f'remise en service refusée par l\'appli : {err or rc}')
    return {'sortie': out.strip()[-2000:]}


def coupure_maintenue(qui: str) -> None:
    console_audit(qui, 'interface d\'administration laissée coupée')


def console_arret(action: str, qui: str) -> dict:
    """Redémarrer / éteindre (confirmé à l'écran) : par systemctl, donc avec la sauvegarde de la configuration avant
    l'arrêt. Un essai réseau en cours est annulé au démarrage suivant (retour arrière) ; un essai appliqué par
    redémarrage commence à ce démarrage."""
    if action not in ('reboot', 'poweroff'):
        raise SocleErreur('action inconnue')
    console_audit(qui, 'redémarrage' if action == 'reboot' else 'arrêt', {'essai_reseau': bool(_essai_lire())})
    try:
        _voies().degager()                   # « reboot » ordinaire : ni racine préparée, ni noyau chargé
        p = subprocess.run(['systemctl', '--no-block', action], stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=30, env=os.environ | {'SYSTEMCTL_SKIP_AUTO_KEXEC': '1',
                                                                    'SYSTEMCTL_SKIP_AUTO_SOFT_REBOOT': '1'})
    except (OSError, subprocess.TimeoutExpired) as e:
        raise SocleErreur(f'systemctl {action} : {type(e).__name__}') from None
    if p.returncode != 0:
        raise SocleErreur(f'systemctl {action} : {_court(p.stderr or p.stdout)}')
    return {'resultat': action}


# ============================================================================================== mise à jour
def _definitions(source: str | None, app: str | None = None) -> str:
    """Définitions systemd-sysupdate générées dans /run (disque système réel, source URL ou dossier local)."""
    cf = app_conf()
    app = app or cf['SOCLE_APP']
    src = source or cf.get('SOCLE_MAJ_URL') or f'https://github.com/{cf.get("SOCLE_GITHUB")}/releases/latest/download'
    local = src.startswith('/')
    if local and not os.path.isdir(src):
        raise SocleErreur(f'dossier source {src} absent')
    if not local and not re.fullmatch(r'https://[A-Za-z0-9.-]+(:\d+)?(/[A-Za-z0-9._~%/-]*)?', src):
        raise SocleErreur('source : URL https ou dossier local')
    rep = f'{RUN}/sysupdate.d'
    effacer_dossier(rep)
    os.makedirs(rep)
    typ = 'regular-file' if local else 'url-file'
    dev = f'/dev/{disque()}'
    for n in sorted(os.listdir(f'{LIB}/sysupdate.d')):
        if not n.endswith('.transfer.in'):
            continue
        t = open(f'{LIB}/sysupdate.d/{n}').read()
        t = t.replace('@APP@', app).replace('@SOURCE_TYPE@', typ).replace('@SOURCE@', src).replace('@DISQUE@', dev)
        t = t.replace('@VERIFY@', 'no' if local else 'yes')
        ecrire_atomique(f'{rep}/{n[:-3]}', t)
    return rep


def _sysupdate(defs: str, *args, timeout=7200) -> subprocess.CompletedProcess:
    return run(['/usr/lib/systemd/systemd-sysupdate', f'--definitions={defs}', '--json=short', *args], check=False,
               timeout=timeout)


class _HttpsSeul(urllib.request.HTTPRedirectHandler):
    """Redirections suivies en https seulement (GitHub sert ses fichiers depuis un autre domaine)."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith('https://'):
            raise urllib.error.URLError('redirection hors https refusée')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def ouvrir_url(req, delai: int):
    return urllib.request.build_opener(_HttpsSeul).open(req, timeout=delai)


def _recopier(r, o, maxi: int, nom: str, duree: int):
    """Copie bornée en taille et en durée TOTALE : le délai de la prise ne vaut que par lecture, un serveur au
    compte-gouttes tiendrait la mise à jour sans fin."""
    lire_bloc, fin, reste = getattr(r, 'read1', r.read), time.monotonic() + duree, maxi
    for b in iter(lambda: lire_bloc(1 << 20), b''):
        reste -= len(b)
        if reste < 0:
            raise SocleErreur(f'{nom} : plus grand que la place prévue ({maxi >> 20} Mio) — refusé')
        if time.monotonic() > fin:
            raise SocleErreur(f'{nom} : téléchargement trop lent, abandonné')
        o.write(b)


def _sums_source(source: str) -> tuple[str, str]:
    """SHA256SUMS(.gpg) de la source, signature vérifiée (obligatoire, y compris pour un dossier local)."""
    t = tempfile.mkdtemp(dir=RUN, prefix='sums-')
    try:
        return _sums_source_dans(source, t)
    except BaseException:
        effacer_dossier(t)       # rien ne reste dans /run après un refus
        raise


def _nom_publie(n: str) -> str:
    return _couches().publie(n)


def _sums_source_dans(source: str, t: str) -> tuple[str, str]:
    for n in ('SHA256SUMS', 'SHA256SUMS.gpg'):
        p = _nom_publie(n)
        if source.startswith('/'):
            # dossier local écrit par le service de l'appli (envoi depuis le poste) : jamais un lien symbolique ni un
            # fichier spécial (/dev/zero remplirait /run), taille bornée (2026-12-27, revue du socle du plugin vCenter)
            try:
                fd = os.open(f'{source}/{p}', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            except OSError as e:
                raise SocleErreur(f'{n} : absent ou lien symbolique refusé ({e.strerror})') from None
            with os.fdopen(fd, 'rb') as f, open(f'{t}/{n}', 'wb') as o:
                if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                    raise SocleErreur(f'{n} : pas un fichier ordinaire')
                b = f.read((4 << 20) + 1)
                if len(b) > 4 << 20:
                    raise SocleErreur(f'{n} : fichier trop grand')
                o.write(b)
        else:
            req = urllib.request.Request(f'{source}/{p}', headers={'User-Agent': 'socle-immuable'})
            with ouvrir_url(req, 60) as r, open(f'{t}/{n}', 'wb') as f:
                _recopier(r, f, 4 << 20, n, 60)
    ok, detail = verifier_signature(f'{t}/SHA256SUMS', f'{t}/SHA256SUMS.gpg')
    if not ok:
        raise SocleErreur(f'empreintes de la source refusées : {detail}')
    return f'{t}/SHA256SUMS', f'{t}/SHA256SUMS.gpg'


def maj_verifier(source: str | None) -> dict:
    if deux_images():
        return _couches().maj_verifier(source)
    defs = _definitions(source)
    p = _sysupdate(defs, 'list', timeout=300)
    try:
        d = json.loads(p.stdout) if p.stdout.strip() else {}
    except ValueError:
        d = {'brut': p.stdout}
    cour = os_release().get('IMAGE_VERSION')
    vs = d.get('all') or [v.get('version') for v in (d if isinstance(d, list) else d.get('versions', [])) if isinstance(v, dict)]
    neuves = [v for v in vs if v and _cmp(v, cour) > 0]
    return {'courante': cour, 'disponibles': vs, 'nouvelle': max(neuves, key=_cle_version) if neuves else None,
            'code': p.returncode, 'erreur': raison(p, 500) if p.returncode else None}


def _cle_version(v: str):
    m = VER_APPLI_RE.match(v or '')
    return (*map(int, m[1].split('.')), SUFFIXES.index(m[2]) if m[2] else len(SUFFIXES)) if m else (0,)


def _cmp(a, b) -> int:
    return (_cle_version(a) > _cle_version(b)) - (_cle_version(a) < _cle_version(b))


def _dossier_root(p: str) -> bool:
    """Dossier de root que lui seul peut écrire (ni lien, ni écriture pour le groupe ou les autres)."""
    try:
        st = os.lstat(p)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and not st.st_mode & 0o022


@contextlib.contextmanager
def _verrou_maj(attendre: bool = True, nom: str = 'maj'):
    """Verrou (nom : « maj », ou « nettoyage ») d'une mise à jour en cours : flock(2) sur un fichier que seul root ouvre (sur le dossier, lisible
    par tous, n'importe quel service aurait pu le tenir et bloquer les mises à jour).
    attendre=False : rend False sans attendre s'il est tenu."""
    import fcntl
    os.makedirs(RUN, mode=0o755, exist_ok=True)
    fd = os.open(f'{RUN}/{nom}.verrou', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | (0 if attendre else fcntl.LOCK_NB))
        except OSError:
            yield False
            return
        yield True
    finally:
        os.close(fd)


def _purger_copies_hors_maj():
    """Purge des restes seulement si aucune mise à jour ne tourne : enregistrer les réglages pendant une mise à jour
    détruisait sa copie de vérification et ses empreintes (revue Y2-3)."""
    with _verrou_maj(attendre=False) as libre:
        if libre:
            _purger_copies()


def _purger_copies():
    """Restes d'une mise à jour interrompue (redémarrage, processus tué) : copies de vérification et empreintes."""
    for rep, prefixes in ((_etat('maj'), ('maj-',)), (RUN, ('maj-', 'sums-'))):
        try:
            noms = os.listdir(rep)
        except OSError:
            continue
        for n in noms:
            if n.startswith(prefixes) and not os.path.islink(f'{rep}/{n}'):
                effacer_dossier(f'{rep}/{n}')


def _dossier_copie(besoin: int) -> str:
    """Dossier (root, 0700) de la copie de vérification d'une mise à jour envoyée. Sur le disque de données quand il
    est monté (socle/maj, que seul root écrit) : une image de plusieurs centaines de Mo n'occupe plus la RAM. Sans
    disque de données : /run (RAM), seulement si la copie y tient avec une marge, en place libre du tmpfs et en
    mémoire disponible. Sinon refus, avant toute copie."""
    def libre(p: str) -> int:
        v = os.statvfs(p)
        return v.f_bavail * v.f_frsize

    if os.path.ismount(DONNEES):
        os.makedirs(_etat('maj'), mode=0o700, exist_ok=True)
        if _dossier_root(ETAT_SOCLE) and _dossier_root(_etat('maj')):
            os.chmod(_etat('maj'), 0o700)
            if libre(_etat('maj')) < besoin + MAJ_MARGE:
                raise SocleErreur(f'place insuffisante sur le disque de données pour vérifier la mise à jour '
                                  f'({(besoin + MAJ_MARGE) >> 20} Mio nécessaires)')
            return tempfile.mkdtemp(dir=_etat('maj'), prefix='maj-')
        journal(f'{_etat("maj")} : pas un dossier de root seul, copie de vérification en RAM', 'warning')
    ram = None
    m = re.search(r'^MemAvailable:\s+(\d+) kB', lire('/proc/meminfo', '') or '', re.M)
    if m:
        ram = int(m.group(1)) << 10
    if libre(RUN) < besoin + MAJ_MARGE or (ram is not None and ram < besoin + MAJ_MARGE):
        raise SocleErreur(f'mémoire insuffisante pour vérifier la mise à jour sans disque de données '
                          f'({(besoin + MAJ_MARGE) >> 20} Mio nécessaires)')
    return tempfile.mkdtemp(dir=RUN, prefix='maj-')


def _copie_verifiee(src: str, app: str, cible: str, noms: dict, sums: str, sig: str) -> str:
    """Copie dans un dossier que seul root écrit (disque de données, à défaut /run si la copie y tient : voir
    _dossier_copie) les fichiers de la version cible d'une source locale, chacun comparé à son empreinte signée ;
    refus si l'un manque, diffère, grossit pendant la copie ou n'est pas un fichier ordinaire. Renvoie le dossier,
    que l'appelant supprime."""
    attendus = {n: h for n, h in noms.items()
                if re.fullmatch(rf'{re.escape(app)}_{re.escape(cible)}(_[0-9a-f-]{{36}}\.(root|verity)\.raw|\.efi)', n)}
    genres = {'root': any(n.endswith('.root.raw') for n in attendus), 'verity': any(n.endswith('.verity.raw') for n in attendus),
              'efi': any(n.endswith('.efi') for n in attendus)}
    if not all(genres.values()):
        raise SocleErreur(f'version {cible} incomplète dans les empreintes signées')
    tailles = {}
    for n in attendus:
        chemin = os.path.join(src, _nom_publie(n))
        st = os.lstat(chemin) if os.path.lexists(chemin) else None
        if st is None or not stat.S_ISREG(st.st_mode):
            raise SocleErreur(f'{_nom_publie(n)} : fichier absent de la source')
        tailles[n] = st.st_size
    t = _dossier_copie(sum(tailles.values()))
    os.chmod(t, 0o700)
    try:
        for n, h in attendus.items():
            d = hashlib.sha256()
            try:
                fd = os.open(os.path.join(src, _nom_publie(n)), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            except OSError:
                raise SocleErreur(f'{n} : fichier absent de la source') from None
            with os.fdopen(fd, 'rb') as f, open(os.path.join(t, n), 'wb') as o:
                if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                    raise SocleErreur(f'{n} : fichier absent de la source')
                reste = tailles[n]
                for b in iter(lambda: f.read(1 << 20), b''):
                    reste -= len(b)
                    if reste < 0:           # fichier qui grossit pendant la copie : la place contrôlée ne vaut plus
                        raise SocleErreur(f'{n} : taille changée pendant la vérification — refusé')
                    d.update(b)
                    o.write(b)
            if d.hexdigest() != h:
                raise SocleErreur(f'{n} : empreinte différente de l\'empreinte signée — refusé')
        shutil.copyfile(sums, os.path.join(t, 'SHA256SUMS'))
        shutil.copyfile(sig, os.path.join(t, 'SHA256SUMS.gpg'))
    except BaseException:
        effacer_dossier(t)
        raise
    journal(f'mise à jour : {len(attendus)} fichiers de la version {cible} conformes aux empreintes signées')
    return t


def maj_appliquer(source: str | None, couche: str | None = None) -> dict:
    if deux_images():
        return _couches().maj_appliquer(source, couche)     # une seule image écrite, puis redémarrage
    cf = app_conf()
    src = source or cf.get('SOCLE_MAJ_URL') or f'https://github.com/{cf.get("SOCLE_GITHUB")}/releases/latest/download'
    with _verrou_maj(attendre=False) as libre:
        if not libre:
            raise SocleErreur('une mise à jour est déjà en cours')
        _purger_copies()            # restes d'une mise à jour interrompue, avant de compter la place
        sums, sig = _sums_source(src)
        try:
            return _maj_appliquer(source, src, cf, sums, sig)
        finally:
            effacer_dossier(os.path.dirname(sums))     # empreintes téléchargées ou copiées : rien ne reste


def _maj_appliquer(source: str | None, src: str, cf: dict, sums: str, sig: str) -> dict:
    defs = _definitions(source)
    v = maj_verifier(source)
    cible = v.get('nouvelle')
    if not cible:
        return {'resultat': 'à jour', 'courante': v['courante'], 'detail': v}
    noms = parse_sums(lire(sums, ''))
    if f'{cf["SOCLE_APP"]}_{cible}.efi' not in noms:
        raise SocleErreur(f'version {cible} absente des empreintes signées')
    verifie = None
    if src.startswith('/'):
        # source locale (fichiers envoyés, clé USB) : systemd-sysupdate ne contrôle pas les fichiers d'une source
        # « regular-file » ; chaque fichier de la version est copié dans /run puis comparé aux empreintes signées
        verifie = _copie_verifiee(src, cf['SOCLE_APP'], cible, noms, sums, sig)
        defs = _definitions(verifie)
    try:
        journal(f'mise à jour : écriture de la version {cible} dans l\'emplacement libre')
        p = _sysupdate(defs, 'update', cible)
    finally:
        if verifie:
            effacer_dossier(verifie)
    if p.returncode != 0:
        raise SocleErreur(f'systemd-sysupdate : {raison(p, 800)}')
    os.makedirs(f'{ESP}/socle', exist_ok=True)
    shutil.copyfile(sums, f'{ESP}/socle/{cf["SOCLE_APP"]}_{cible}.SHA256SUMS')
    shutil.copyfile(sig, f'{ESP}/socle/{cf["SOCLE_APP"]}_{cible}.SHA256SUMS.gpg')
    # empreintes des versions qui ne sont plus sur l'ESP retirées
    garde = {x['version'] for x in entrees()}
    for n in os.listdir(f'{ESP}/socle'):
        m = re.fullmatch(rf'{re.escape(cf["SOCLE_APP"])}_(\d+\.\d+\.\d+)\.SHA256SUMS(\.gpg)?', n)
        if m and m.group(1) not in garde:
            os.unlink(f'{ESP}/socle/{n}')
    os.sync()
    journal(f'mise à jour : version {cible} écrite, essayée au prochain démarrage (retour automatique si échec)')
    return {'resultat': 'écrite', 'version': cible, 'redemarrage_requis': True}


def basculer(version: str, confirmation=None, couche: str = 'socle') -> dict:
    if not (VER_APPLI_RE if couche == 'appli' else VER_RE).match(version):
        raise SocleErreur('version invalide')
    confirmer(confirmation, 'basculer')
    # verrou tenu de l'écriture à la demande de redémarrage : un « nettoyage » ne reporte pas entre les deux la version choisie
    with _verrou_maj(attendre=False) as libre:
        if not libre:
            raise SocleErreur('une mise à jour ou une mise en service est déjà en cours')
        if deux_images():
            if couche == 'appli':
                return _couches().basculer_appli(version)
            _couches().controler_bascule(couche, version)
            _couches()._noter_versions(('socle', version))
        e = [x for x in entrees() if x['version'] == version and not x['secours']]
        if not e:
            raise SocleErreur(f'aucune entrée de démarrage {version}')
        run(['bootctl', f'--esp-path={ESP}', 'set-oneshot', e[0]['fichier']])
        journal(f'démarrage suivant sur {e[0]["fichier"]} (une fois)')
        if redemarrer_complet() != 0:
            raise SocleErreur(f'redémarrage refusé par systemd : {_app_image(app_conf())} {version} sera prise au prochain redémarrage')
    return {'entree': e[0]['fichier']}


# ============================================================================================== mise en service (voies)
def voie_decision(voie: str | None = None) -> dict:
    """Voie qui serait prise pour la mise à jour en attente, raison de chaque voie écartée. Ne change rien ; relit l'image
    en entier (quelques secondes)."""
    return _voies().decision(voie)


def maj_activer(voie: str | None = None, confirmation=None) -> dict:
    """Met en service la mise à jour en attente par la voie la plus courte qui est sûre, ou par celle demandée. Rend la main
    tout de suite : progression dans voie_etat()."""
    qui = confirmer(confirmation, 'mise en service')
    return _voies().activer(voie, qui)


def voie_etat() -> dict:
    return _voies().etat()


def redemarrage_complet(confirmation=None) -> dict:
    """Bouton « Redémarrage complet » : sans condition, même si une voie plus courte existe."""
    qui = confirmer(confirmation, 'redémarrage complet')
    journal(f'redémarrage complet demandé par {qui}', 'notice')
    if redemarrer_complet() != 0:
        raise SocleErreur('redémarrage refusé par systemd')
    return {'resultat': 'redémarrage'}


# ============================================================================================== nettoyage
def _nettoyage_attendre(motif: str) -> str:
    """Raison de remettre à plus tard, ou ''. Vu AVANT de demander l'accord de l'appli (son accord ferme ses travaux) et revu après :
    image en cours d'écriture ou de mise en service, ou à l'essai sans démarrage encore déclaré sain. Un administrateur qui
    demande ce redémarrage (motif « demande ») n'attend pas la fin d'un essai."""
    with _verrou_maj(attendre=False) as libre:
        if not libre:
            return MAJ_OCCUPEE
    return _nettoyage_essai(motif)


MAJ_OCCUPEE = 'écriture ou mise en service d\'une image en cours'


def _nettoyage_essai(motif: str) -> str:
    if motif != 'demande' and (en_essai() or (deux_images() and _couches().essai_en_cours())):
        return 'image à l\'essai, démarrage pas encore déclaré sain'
    return ''


def _nettoyage_reporter(defaire: list):
    """Redémarrage « nettoyage » que personne n'a demandé (planifié, ou après un contrôle d'intégrité en échec) : la
    machine repart sur les images EN SERVICE. Une image écrite qui attend son premier démarrage continue d'attendre :
    c'est l'administrateur qui choisit quand l'essayer (bouton « Redémarrage nettoyage », motif « demande »).
    defaire : reçoit de quoi rendre la main si le redémarrage n'a pas lieu."""
    e = entrees()
    reportes = [f'{x["app"]} {x["version"]}' for x in e if not x['secours'] and x['essais_restants'] and not x['demarree']]
    if reportes:
        ici = [x for x in e if x['demarree'] and not x['secours'] and x['version'] == os_release().get('IMAGE_VERSION')]
        if not ici:
            raise SocleErreur('entrée de démarrage en service introuvable')
        avant = efivar('LoaderEntryOneShot') or ''       # retour arrière demandé et pas encore pris ; '' : variable retirée
        defaire.append(lambda: run(['bootctl', f'--esp-path={ESP}', 'set-oneshot', avant], check=False))
        run(['bootctl', f'--esp-path={ESP}', 'set-oneshot', ici[0]['fichier']])
    if deux_images():
        defaire.append(_couches().essai_non_reporte)
        reportes += _couches().essai_reporter()
    if reportes:
        journal(f'{", ".join(reportes)} : essai reporté, ce redémarrage garde les images en service', 'notice')


def _nettoyage_redemarrer(motif: str, sortie: str) -> tuple[int, str]:
    """Accord donné : dernier regard, report de l'image en attente et redémarrage, sans qu'une mise à jour puisse commencer entre
    les deux. (0, …) : la machine redémarre. Sinon rien ne reste préparé."""
    defaire: list = []
    with _verrou_maj(attendre=False) as libre:
        if not libre:
            return 75, MAJ_OCCUPEE
        try:
            if _arret_en_cours():                        # bascule demandée entre-temps : son essai n'est pas à reporter
                return 0, 'arrêt déjà en cours'
            attente = _nettoyage_essai(motif)
            if attente:
                return 75, attente
            if motif != 'demande':
                _nettoyage_reporter(defaire)
            journal(f'redémarrage « nettoyage » ({motif}) : {sortie or "accord de l\'appli"}', 'notice')
            if redemarrer_complet() == 0:
                return 0, sortie
            rc, raison = 1, 'redémarrage refusé par systemd'
        except (SocleErreur, OSError, ValueError, subprocess.SubprocessError) as e:
            rc, raison = 1, f'image en attente non reportée : {e}'
        for f in reversed(defaire):
            try:
                f()
            except (SocleErreur, OSError, ValueError, subprocess.SubprocessError) as e:
                journal(f'report de l\'essai non annulé : {e}', 'err')
        return rc, raison


def nettoyage(maintenant: bool = False, motif: str = 'planifie', reprise: int = 0, attentes: int = 0) -> dict:
    """Redémarrage qui efface les écritures système en RAM. L'appli donne son accord (SOCLE_NETTOYAGE_PRET : 0 = oui,
    75 = plus tard, autre = refus) ; « plus tard » : nouvel essai dans 10 min, 36 fois au plus (6 h).
    reprise : fois où l'APPLI a déjà dit « plus tard » (elle le reçoit) ; attentes : fois où le socle a remis de lui-même, jamais
    pour une demande d'administrateur : refusée tout de suite, avec la raison.
    Accord donné mais redémarrage abandonné : l'appli l'apprend par « SOCLE_VOIE_PRETE apres nettoyage annulee » (refusé sans
    effet par un crochet qui ne connaît pas ce mot : la pause de l'appli expire alors seule)."""
    if _arret_en_cours():
        return {'resultat': 'redémarrage', 'detail': 'arrêt déjà en cours'}
    # un seul à la fois, de la question posée à l'appli jusqu'au bout : l'abandon de l'un rouvrirait l'appli fermée pour l'autre
    with _verrou_maj(attendre=False, nom='nettoyage') as seul:
        if seul:
            rc, sortie, refus = _nettoyage_essayer(motif, reprise)
        else:
            rc, sortie, refus = 75, 'un redémarrage « nettoyage » est déjà en cours', False
    if rc == 75 and motif == 'demande' and not refus:
        rc = 1          # un administrateur l'apprend et redemande ; remis par le socle, son redémarrage tomberait plus tard, sans personne
    if rc == 0:
        return {'resultat': 'redémarrage', 'detail': sortie}
    if rc == 75 and reprise + attentes < 36:
        reprise, attentes = reprise + refus, attentes + (not refus)
        unite = f'socle-nettoyage-{"demande" if motif == "demande" else "reprise"}-{reprise + attentes}'
        # remis par le socle : 15 min et non 10, pour ne pas tomber sur l'heure de l'autre nœud d'un cluster, remis par son appli
        p = run(['systemd-run', f'--on-active={600 if refus else 900}', f'--unit={unite}', '--collect', sys.executable, __file__,
                 'nettoyage', '--motif', motif, '--reprise', str(reprise), '--attentes', str(attentes)], check=False)
        # refusé parce qu'une demande précédente attend déjà sous ce nom : elle fera l'affaire
        if p.returncode == 0 or run(['systemctl', 'is-active', '--quiet', f'{unite}.timer'], check=False).returncode == 0:
            journal(f'redémarrage « nettoyage » différé de {10 if refus else 15} min ({sortie})')
            return {'resultat': 'différé', 'detail': sortie}
        sortie = f'nouvel essai non programmé ; {sortie}'
    alerte('socle-nettoyage', 'warn', f'redémarrage « nettoyage » non fait ({motif}) : {sortie or rc}')
    return {'resultat': 'refusé', 'detail': sortie}


def _nettoyage_essayer(motif: str, reprise: int) -> tuple[int, str, bool]:
    """(code, détail, dit par l'appli) : 0 = la machine redémarre, 75 = plus tard, autre = refusé."""
    cmd = app_conf().get('SOCLE_NETTOYAGE_PRET')
    try:
        attente = _nettoyage_attendre(motif)
    except (SocleErreur, OSError, ValueError, subprocess.SubprocessError) as e:
        return 1, f'image en attente non reportée : {e}', False
    if attente:
        return 75, attente, False
    rc, sortie = 0, ''
    if cmd:
        try:
            p = subprocess.run(shlex.split(cmd) + [motif, str(reprise)], capture_output=True, text=True, errors='replace', timeout=1800,
                               stdin=subprocess.DEVNULL)
            rc, sortie = p.returncode, raison(p, 500) if p.returncode else (p.stdout + p.stderr).strip()[-500:]
            if rc:
                return rc, sortie, True
        except (OSError, ValueError, subprocess.TimeoutExpired) as e:
            rc, sortie = 1, f'accord de l\'appli : {type(e).__name__}'            # tué en route : il a pu fermer ses travaux
    if rc == 0:
        rc, sortie = _nettoyage_redemarrer(motif, sortie)
    # une mise en service commencée entre-temps, ou un arrêt demandé par ailleurs, a fermé l'appli pour son compte : la laisser
    if rc and cmd and not _arret_en_cours() and not _voies().engagee():
        _voies().crochet('apres', 'nettoyage', 'annulee', delai=60)
    return rc, sortie, False


def reglages_appliquer() -> dict:
    r = reglages()
    rep = '/run/systemd/system'
    n = r['nettoyage']
    os.makedirs(f'{rep}/socle-nettoyage.timer.d', exist_ok=True)
    jour = '' if n['jour'] == '*' else n['jour'] + ' '
    ecrire_atomique(f'{rep}/socle-nettoyage.timer.d/horaire.conf',
                    f'[Timer]\nOnCalendar=\nOnCalendar={jour}*-*-* {n["heure"]}:00\n')
    i = r['integrite']
    os.makedirs(f'{rep}/socle-integrite.timer.d', exist_ok=True)
    ecrire_atomique(f'{rep}/socle-integrite.timer.d/intervalle.conf',
                    # une valeur vide efface TOUTES les échéances (systemd.timer(5)), OnBootSec comprise : les deux sont remises
                    f'[Timer]\nOnUnitActiveSec=\nOnBootSec=15min\nOnUnitActiveSec={i["intervalle_min"]}min\n')
    run(['systemctl', 'daemon-reload'], check=False)
    for t, a in (('socle-nettoyage.timer', n['actif']), ('socle-integrite.timer', i['actif'])):
        run(['systemctl', 'start' if a else 'stop', t], check=False)
    if not i['actif']:
        # contrôle périodique coupé (réglage gardé sur le disque de données) : un contrôle par démarrage reste obligatoire
        run(['systemd-run', '--on-active=15min', '--unit=socle-integrite-demarrage', 'systemctl', 'start',
             'socle-integrite.service'], check=False)
    try:
        with _verrou_config():
            lier_donnees()
    except (SocleErreur, OSError) as e:
        journal(f'disque de données non lié : {e}', 'err')
    try:
        sceaux_suspendre()
    except (SocleErreur, OSError) as e:
        journal(f'état scellé des accès non retiré : {e}', 'err')
    try:
        _purger_copies_hors_maj()
        config_expurger()
    except Exception as e:      # jamais bloquant au démarrage
        journal(f'historique de configuration non expurgé : {e}', 'err')
    secours_console()
    return r


SECOURS_ISSUE = '/etc/issue.d/zz-socle-secours.issue'


def secours_console() -> None:
    """Dépannage depuis le support d'installation = présence physique devant la machine : compte root du support ouvert, mot de passe
    temporaire affiché à la console (bannière de connexion). Effacé au redémarrage comme tout le reste ; journalisé."""
    if etat_initramfs().get('secours') != '1':
        return
    try:
        m = _acces().secours_ouvrir()
    except (SocleErreur, OSError) as x:
        journal(f'dépannage : accès non ouvert : {x}', 'err')
        return
    try:
        k = console_clavier(console_clavier(), garder=False)      # celui de la machine si elle est ouverte, sinon celui de la langue
    except (SocleErreur, OSError, ValueError) as x:
        k = 'us'
        journal(f'dépannage : clavier non réglé : {x}', 'err')
    os.makedirs(os.path.dirname(SECOURS_ISSUE), exist_ok=True)
    ecrire_atomique(SECOURS_ISSUE,
                    '\nDÉPANNAGE / REPAIR\n'
                    f'  Compte / account : {m["compte"]}\n'
                    f'  Mot de passe temporaire / temporary password : {m["mot_de_passe"]}   (jusqu\'au redémarrage / until restart)\n'
                    '  Mot de passe root oublié / forgotten root password : socle root-mot-de-passe\n'
                    f'  Clavier / keyboard : {k.upper()}   |   socle clavier fr   |   socle clavier us\n'
                    '  Réinstaller le système, données gardées / reinstall, data kept : socle reinstaller /dev/<disque>\n\n', 0o600)


# ============================================================================================== réinstallation (secours)
def _reinstaller_deux_images(dev: str, app: str, label: str, sver: str, e: dict) -> dict:
    """Support d'installation, entrée « Dépanner » : le socle et l'appli du support réécrits sur le disque de la machine. Le support est monté
    sur /efi ; les images qu'il porte ont été relues bloc par bloc au démarrage, avant d'être servies."""
    ver, source = e.get('appli_version', ''), f'{ESP}/socle'
    if not VER_APPLI_RE.match(ver) or len(e.get('appli_roothash', '')) != 64:
        raise SocleErreur('aucune image d\'appli chargée depuis le support : réinstallation impossible')
    sums, ok, detail = _sums_locaux(sver, 'socle')
    if not ok or sha256_fichier(f'{source}/socle_{sver}.efi') != sums.get(f'socle_{sver}.efi'):
        raise SocleErreur(f'UKI du support différente des empreintes signées : refus ({detail})')
    _couches().manifeste_en_service()          # signature, produit et version revérifiés avant d'écrire
    p = run([f'{LIB}/socle-disque', 'reparer-images', '--disque', dev, '--socle', source, '--socle-version', sver,
             '--appli', source, '--app', app, '--label', label, '--version', ver], check=False, timeout=3600)
    if p.returncode != 0:
        raise SocleErreur(raison(p, 500))
    for couche, v in (('socle', sver), ('appli', ver)):
        _couches()._noter_versions((couche, v))     # version du support voulue, même plus ancienne
    journal(f'dépannage : système de {dev} réinstallé (socle {sver}, {app} {ver}), configuration et données conservées', 'notice')
    return {'disque': dev, 'version': ver, 'socle': sver}


def reinstaller(dev: str, confirmation=None) -> dict:
    e = etat_initramfs()
    if e.get('secours') != '1':
        raise SocleErreur('réinstallation possible seulement depuis le support d\'installation (« Dépanner une machine installée »)')
    if not re.fullmatch(r'/dev/[a-z0-9]{2,32}', dev) or dev == f'/dev/{disque()}':
        raise SocleErreur('disque de la machine attendu (pas le support)')
    confirmer(confirmation, 'reinstaller')
    cf = app_conf()
    app, label, ver = cf['SOCLE_APP'], cf['SOCLE_LABEL'], os_release().get('IMAGE_VERSION', '')
    rh = e['roothash']
    if deux_images():
        return _reinstaller_deux_images(dev, app, label, ver, e)
    with tempfile.TemporaryDirectory(dir='/var/tmp') as t:
        u1, u2 = uuid_de(rh[:32]), uuid_de(rh[32:])
        sums = parse_sums(lire(f'{ESP}/socle/{app}_{ver}.SHA256SUMS', '') or '')
        for src, nom in ((e['partition_systeme'], f'{app}_{ver}_{u1}.root.raw'), (e['partition_verity'], f'{app}_{ver}_{u2}.verity.raw')):
            # taille réelle de l'image : superbloc squashfs / verity (veritysetup dump)
            if nom.endswith('.root.raw'):
                d = run(['veritysetup', 'dump', e['partition_verity']]).stdout
                blocs = int(re.search(r'Data blocks:\s+(\d+)', d).group(1)) * int(re.search(r'Data block size:\s+(\d+)', d).group(1))
            else:
                d = run(['veritysetup', 'dump', e['partition_verity']]).stdout
                blocs = None
            with open(src, 'rb') as fi, open(f'{t}/{nom}', 'wb') as fo:
                if blocs is None:
                    blocs = os.path.getsize(src) if os.path.isfile(src) else int(run(['blockdev', '--getsize64', src]).stdout)
                reste = blocs
                while reste > 0:
                    b = fi.read(min(4 << 20, reste))
                    if not b:
                        break
                    fo.write(b)
                    reste -= len(b)
        shutil.copyfile(f'{ESP}/socle/{app}_{ver}.efi', f'{t}/{app}_{ver}.efi')
        shutil.copyfile(f'/usr/lib/systemd/boot/efi/{CHARGEUR}', f'{t}/{CHARGEUR}')
        for n in ('SHA256SUMS', 'SHA256SUMS.gpg'):
            if os.path.exists(f'{ESP}/socle/{app}_{ver}.{n}'):
                shutil.copyfile(f'{ESP}/socle/{app}_{ver}.{n}', f'{t}/{n}')
        if sums and f'{app}_{ver}.efi' in sums and sha256_fichier(f'{t}/{app}_{ver}.efi') != sums[f'{app}_{ver}.efi']:
            raise SocleErreur('UKI de la clé différente des empreintes signées : refus')
        p = run([f'{LIB}/socle-disque', 'reparer', '--disque', dev, '--artefacts', t, '--app', app, '--label', label,
                 '--version', ver], check=False, timeout=3600)
        if p.returncode != 0:
            raise SocleErreur(raison(p, 500))
    journal(f'secours : système de {dev} réinstallé en {app} {ver} (configuration et données conservées)', 'notice')
    return {'disque': dev, 'version': ver, 'detail': p.stdout.strip()}


# ============================================================================================== état
def etat() -> dict:
    e = etat_initramfs()
    osr = os_release()
    out = {'actif': actif(), 'media': e.get('media'), 'secours': e.get('secours') == '1', 'version': osr.get('IMAGE_VERSION'),
           'image': osr.get('IMAGE_ID'), 'roothash': e.get('roothash'), 'disque': e.get('disque'),
           'verification_demarrage_s': int(e['verification_s']) if e.get('verification_s', '').isdigit() else None,
           'conf': {'partition': e.get('conf') or None, 'montee': os.path.ismount(CONF)},
           'donnees': {'partition': e.get('donnees') or None, 'montee': os.path.ismount(DONNEES),
                       'fsck': int(e['fsck_donnees']) if e.get('fsck_donnees', '').isdigit() else None,
                       'lie': (lire(DONNEES_UUID, '') or '').strip() or None,
                       'jeton': bool((lire(_jeton_conf(), '') or '').strip())},
           'entrees': entrees(), 'emplacements': emplacements(),
           'entree_demarree': efivar('LoaderEntrySelected'), 'essai': en_essai(),
           'integrite': json.loads(lire(INTEGRITE, 'null') or 'null'),
           'acces': _acces().etat(), 'reglages': reglages(),
           'config_arret': _json_donnees(CONFIG_ARRET), 'choix_demarrage': demarrage_etat(),
           'console': {'integree': console_integree(), 'essai_reseau': essai_etat()}}
    for k, p in (('conf', CONF), ('donnees', DONNEES)):
        if os.path.ismount(p):
            s = os.statvfs(p)
            out[k].update(taille=s.f_blocks * s.f_frsize, libre=s.f_bavail * s.f_frsize)
    s = os.statvfs('/')
    out['ram'] = {'taille': s.f_blocks * s.f_frsize, 'utilise': (s.f_blocks - s.f_bfree) * s.f_frsize}
    try:
        out['config'] = config_courante()
        out['config'].pop('meta', None)
        out['config']['ecart'] = config_ecart()
    except Exception as ex:
        out['config'] = {'erreur': str(ex)}
    echec = lire(f'{ESP}/socle-echec.txt')
    if echec:
        out['dernier_echec_verification'] = echec.strip()
    if deux_images():
        out['deux_images'] = _couches().etat()
        out['voies'] = _voies().etat()
    return out


# ============================================================================================== CLI
def _opt(a: list, nom: str, defaut=None):
    if nom in a:
        i = a.index(nom)
        v = a[i + 1]
        del a[i:i + 2]
        return v
    return defaut


def main(argv: list[str]) -> int:
    a = list(argv)
    if not a:
        print(__doc__)
        return 2
    cmd = a.pop(0)
    try:
        if cmd == 'etat':
            r = etat()
        elif cmd == 'integrite':
            r = integrite('--planifie' in a)
            print(json.dumps(r, ensure_ascii=False, indent=1))
            return 0 if r['ok'] else 1
        elif cmd == 'attester':
            r = attester(_opt(a, '--depuis'))
        elif cmd == 'sain':
            return sain()
        elif cmd == 'fichiers-sauver':
            r = {'sauves': fichiers_sauver()}
        elif cmd == 'config-enregistrer':
            au, mo = _opt(a, '--auteur', '?'), _opt(a, '--motif', '')
            r = config_enregistrer(a[0], au, mo)
        elif cmd == 'config-liste':
            r = config_liste()
        elif cmd == 'config-lire':
            sys.stdout.buffer.write(config_lire(int(a[0]) if a else None))
            return 0
        elif cmd == 'config-courante':
            r = config_courante()
        elif cmd == 'config-sauver':
            r = config_sauver(_opt(a, '--motif', 'arret'))
            print(json.dumps(r, ensure_ascii=False, indent=1))
            return 0                             # jamais d'échec : l'arrêt continue toujours
        elif cmd == 'demarrage-choix':
            r = demarrage_choix()
            if sys.stdout.isatty():                  # tty1 : ce texte resterait sous l'image, et reviendrait au changement de console
                return 0
        elif cmd == 'demarrage-alertes':
            demarrage_alertes()
            r = {}
        elif cmd == 'demarrage-etat':
            r = demarrage_etat()
        elif cmd == 'config-controler':
            with open(a[0], 'rb') as f:
                r = config_controler(f.read(4 << 20))
        elif cmd == 'config-verifier':
            _acces().echeance()                      # même passage de 5 min : minuterie de fin perdue
            _acces().ssh_suivre()                    # adresse d'administration changée
            r = config_verifier()
        elif cmd == 'config-ecart':
            r = config_ecart()
        elif cmd == 'distantes-lister':
            r = distantes_lister()
        elif cmd == 'distantes-differences':
            sys.stdout.write(distantes_differences(a[0]) + '\n')
            return 0
        elif cmd == 'distantes-reprendre':
            r = distantes_reprendre(a[0], CONSOLE)   # root en ligne de commande
        elif cmd == 'maj-verifier':
            r = maj_verifier(_opt(a, '--source'))
        elif cmd == 'maj-appliquer':
            r = maj_appliquer(_opt(a, '--source'), _opt(a, '--couche'))
        elif cmd == 'basculer':
            co = _opt(a, '--couche', 'socle')
            r = basculer(a[0], CONSOLE, co)      # root en ligne de commande
        elif cmd == 'voie-decision':
            r = voie_decision(_opt(a, '--voie'))
        elif cmd == 'maj-activer':
            r = maj_activer(_opt(a, '--voie'), CONSOLE)
        elif cmd == 'voie-executer':                 # unité transitoire socle-voie seulement
            r = _voies().executer(a[0])
        elif cmd == 'voie-secours':                  # ExecStopPost= de la même unité
            r = _voies().secours()
        elif cmd == 'voie-etat':
            r = voie_etat()
        elif cmd == 'kexec-oublier':
            r = _voies().oublier_kexec()
        elif cmd == 'redemarrer-complet':
            r = redemarrage_complet(CONSOLE)
        elif cmd == 'compat':
            r = _couches().compat_cli(a[0], a[1])
            print(json.dumps(r, ensure_ascii=False, indent=1))
            return 0 if r['ok'] else 1
        elif cmd == 'nettoyage':
            mo, rep, att = _opt(a, '--motif', 'planifie'), int(_opt(a, '--reprise', '0')), int(_opt(a, '--attentes', '0'))
            r = nettoyage('--maintenant' in a, mo, rep, att)
        elif cmd == 'reglages-appliquer':
            r = reglages_appliquer()
        elif cmd == 'reglages':
            if a:
                r = valider_reglages(json.loads(a[0]))
                ecrire_atomique(REGLAGES, json.dumps(r, indent=1), 0o600)
                reglages_appliquer()
            else:
                r = reglages()
        elif cmd == 'acces-etat':
            r = _acces().etat()
        elif cmd == 'acces-ouvrir':
            qui, res = _opt(a, '--auteur', 'ligne de commande'), _opt(a, '--reseaux', '')
            r = _acces().ouvrir(a[0], '--ssh' in a, [x for x in res.split(',') if x], qui, CONSOLE)
        elif cmd == 'acces-fermer':
            r = _acces().fermer(_opt(a, '--auteur', 'ligne de commande'), expire='--expire' in a, confirmation=CONSOLE)
        elif cmd == 'acces-demarrage':
            r = _acces().demarrage()
        elif cmd == 'ssh-parefeu':
            r = {'chaines': _acces().ssh_parefeu()}
        elif cmd == 'root-mot-de-passe':
            m = _secret_double() if sys.stdin.isatty() else sys.stdin.readline().rstrip('\n')
            r = _acces().root_depannage(m) if etat_initramfs().get('secours') == '1' else \
                _acces().root_mot_de_passe(m, _opt(a, '--auteur', 'ligne de commande'), CONSOLE)
        elif cmd == 'acces-cles':
            r = _acces().cles_definir(sys.stdin.read(200000).splitlines(), _opt(a, '--auteur', 'ligne de commande'), CONSOLE)
        elif cmd == 'reinitialiser':
            try:
                r = _acces().reinitialiser(a[0], _opt(a, '--auteur', 'ligne de commande'), CONSOLE)
            except _acces().ConfigIllisible as e:
                raise SocleErreur(f'réinitialisation refusée : {e} (menu de la console, root)') from None
        elif cmd == 'reinit-appliquer':
            r = _acces().reinit_appliquer()
        elif cmd == 'etapes':
            return _etapes().suivre(sys.modules[__name__], 'arret' if '--arret' in a else 'demarrage')
        elif cmd == 'reinstaller':
            r = reinstaller(a[0], CONSOLE)
        elif cmd == 'config-echec':
            r = config_echec(_opt(a, '--erreur', 'enregistrement impossible'), _opt(a, '--auteur', '?'))
        elif cmd == 'config-expurger':
            r = config_expurger('--forcer' in a)
        elif cmd == 'lier-donnees':
            with _verrou_config():               # comme au démarrage : jamais en même temps qu'un scellement
                if '--forcer' in a:
                    _acces().exiger_ouvert('lier un autre disque de données')
                r = lier_donnees('--forcer' in a)
        elif cmd == 'console':
            sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
            import socle_console
            return socle_console.main(sys.modules[__name__])
        elif cmd == 'console-retour':
            mi = '--minuterie' in a
            r = essai_retour(_opt(a, '--motif', 'demandé'), minuterie=mi)
        elif cmd == 'clavier':
            print(console_clavier(a[0] if a else None))
        elif cmd == 'console-reprise':
            r = console_reprise()
        elif cmd == 'console-suite':
            r = console_suite()
        elif cmd == 'console-essai-etat':
            r = essai_etat()
        elif cmd == 'console-essai-confirmer':
            r = essai_confirmer(CONSOLE, 'root (ligne de commande)')
        elif cmd in ('console-valider', 'console-netplan'):
            try:
                d = identite_valider(json.loads(open(a[0]).read()))
            except IdentiteErreur as e:
                print(json.dumps({'erreur': str(e), 'error': e.en, 'code': e.code}, ensure_ascii=False))
                return 1
            except ValueError:
                print(json.dumps({'erreur': 'JSON illisible', 'error': 'unreadable JSON'}))
                return 1
            if cmd == 'console-netplan':
                sys.stdout.write(reseau_netplan(d))
                return 0
            r = d
        else:
            print(__doc__)
            return 2
    except SocleErreur as e:
        print(json.dumps({'erreur': str(e)}, ensure_ascii=False))
        return 1
    print(json.dumps(r, ensure_ascii=False, indent=1, default=str))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
