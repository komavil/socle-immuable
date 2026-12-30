# SPDX-License-Identifier: AGPL-3.0-or-later
"""Socle « OS immuable » — mise en service d'une mise à jour par la voie la plus courte qui est sûre.

Une image déjà écrite (socle_couches.maj_appliquer) attend sa mise en service. Quatre voies, de la plus courte à la plus
longue ; la première qui n'a aucune raison d'être écartée est prise, et la raison de chaque voie écartée est affichée :
  services     image de l'appli remplacée sous /usr, ses services relancés : la machine ne redémarre pas ;
  soft-reboot  systemd, tous les services et la racine sont remplacés, le noyau reste (systemd-soft-reboot.service(8)) ;
  kexec        le noyau en service lance le nouveau noyau, sans repasser par le microprogramme ni le chargeur ;
  complet      redémarrage ordinaire. Toujours possible, et repli automatique des trois autres.

Règles tenues ici :
  - une voie courte n'est permise que si l'appli la déclare (SOCLE_VOIES) ET fournit son crochet SOCLE_VOIE_PRETE, si les
    réglages ne l'interdisent pas, si la paire d'arrivée est dans la liste signée, et si la machine est saine : démarrage
    validé, intégrité bonne, aucun accès système ouvert depuis le démarrage (seul un redémarrage complet efface tout) ;
  - l'image visée est revérifiée en entier juste avant (signature, empreinte de chaque bloc) ;
  - socle : le retour automatique ne dépend pas de la voie, le compteur d'essais de l'ESP est décompté AVANT la bascule. Une
    coupure, à n'importe quelle étape, ramène à un démarrage ordinaire, qui essaie l'image puis revient à la précédente ;
  - appli remplacée à chaud : elle garde ses essais jusqu'au premier démarrage sain, qui la valide ou revient à la précédente ;
  - une UKI mise en service sans que le microprogramme l'ait lancée garde ses essais (marque socle/a-chaud) : tant qu'un
    redémarrage complet ne l'a pas prouvée, l'emplacement du socle précédent n'est pas réécrit.

S = module socle (socle.py), posé par socle._voies() ; ses fonctions restent remplaçables par les tests."""
from __future__ import annotations

import contextlib
import ctypes
import glob
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time

S = None
VOIES = ('services', 'soft-reboot', 'kexec', 'complet')
NEXTROOT = '/run/nextroot'
USR = '/usr'
SUITE_NIVEAU = '1'                       # contrat avec initramfs/socle (SOCLE_SUITE_NIVEAU) de l'image visée
UKI_MAX = 1 << 30
HISTORIQUE = 50
RAM_MARGE = 256 << 20
# hyperviseurs où kexec est pris sans demande explicite : le noyau 6.12 y arrête ses périphériques à la relance (vmxnet3 et
# pvscsi : .shutdown ; Hyper-V : hv_kexec_handler ; virtio : arrêt des accès mémoire par pci_device_shutdown). Ailleurs
# (Xen, inconnu) et sur un serveur physique : une première fois demandée par l'administrateur, console à portée.
VIRT_KEXEC = ('vmware', 'kvm', 'qemu', 'microsoft')
CLE_NOYAU = 'Debian Secure Boot CA'
SYS_KEXEC_FILE_LOAD = {'x86_64': 320}              # arm64 : absent, le noyau Debian y est construit sans CONFIG_KEXEC_FILE
KEXEC_FILE_UNLOAD = 1
LIGNE_MAX = 2016                         # kexec-bzimage64.c : longueur, zéro final et 30 octets réservés sous cmdline_size (2047)


class Raison(str):
    """Raison pour laquelle une voie est écartée (affichée, traduite par socle_messages)."""


def _refus(msg: str):
    """Image visée ou machine douteuse : rien n'est fait, pas même un redémarrage."""
    return S.SocleErreur(msg)


class Echec(Exception):
    """La voie courte n'a pas abouti alors que l'image est bonne : redémarrage complet à la place."""


# ============================================================================================== identité du démarrage
def voie_demarrage() -> str:
    """Voie par laquelle le système en service est arrivé (écrite par l'initramfs ou par la préparation)."""
    v = S.etat_initramfs().get('voie', 'complet')
    return v if v in VOIES else 'complet'


def entree_courante() -> str | None:
    """Fichier de l'ESP (EFI/Linux) de l'image système en service quand le chargeur n'a pas tourné ; None après un
    redémarrage complet. Les variables EFI de systemd-boot survivent à kexec et à soft-reboot : elles décrivent alors
    l'entrée PRÉCÉDENTE."""
    if voie_demarrage() == 'complet':
        return None
    n = S.etat_initramfs().get('entree', '')
    return n if re.fullmatch(r'[A-Za-z0-9._+-]+\.efi', n) else ''


def dernier_essai():
    """Version malade arrivée par un soft-reboot : pas de second essai. Il coûterait une nouvelle attente entière du contrôle
    de santé, machine injoignable ; le redémarrage complet qui suit reprend la version précédente. Le socle garde son second
    essai s'il est seul sur la machine. Les autres voies ne changent pas."""
    if voie_demarrage() != 'soft-reboot':
        return
    k = S._couches()
    try:
        if k.essai_en_cours():
            k.essai_ecrire(k.essai_lire()['version'], 0)
        f = entree_courante()
        if S.en_essai() and any(not e['secours'] and e['fichier'] != f and e['essais_restants'] != 0 for e in S.entrees()):
            base, faits = f.split('+')[0], re.search(r'-(\d+)\.efi$', f)
            _renommer(f, f'{base}+0-{int(faits[1]) if faits else 1}.efi')
    except (OSError, S.SocleErreur) as ex:               # partition de démarrage pleine : il reste le décompte ordinaire
        S.journal(f'essai restant non retiré : {ex}', 'err')


def _marque() -> str:
    return f'{S.ESP}/socle/a-chaud'


def a_chaud() -> str:
    """Version du socle en service que le microprogramme n'a encore jamais lancée, ou ''."""
    v = (S.lire(_marque(), '') or '').strip()
    return v if S.VER_RE.match(v) and v == S.os_release().get('IMAGE_VERSION') and \
        any(e['version'] == v and not e['secours'] and e['essais_restants'] for e in S.entrees()) else ''


def prouve() -> bool:
    """Socle en service lancé au moins une fois par le chargeur."""
    return '+' not in (entree_courante() or '')


def _entree_de(version: str) -> dict | None:
    return next((e for e in S.entrees() if e['version'] == version and not e['secours']), None)


def _renommer(ancien: str, neuf: str) -> str:
    rep = f'{S.ESP}/EFI/Linux'
    if ancien != neuf:
        os.replace(f'{rep}/{ancien}', f'{rep}/{neuf}')
        os.sync()
    return neuf


def _decompter(fichier: str) -> str:
    """Un essai de l'UKI consommé avant une bascule sans chargeur, comme systemd-boot le ferait (« +2 » → « +1-1 »)."""
    m = re.fullmatch(r'(.+?)\+(\d+)(?:-(\d+))?\.efi', fichier)
    if not m:
        return fichier
    restants = int(m.group(2))
    if restants < 1:
        raise _refus(f'{fichier} : plus aucun essai, cette version a déjà échoué')
    return _renommer(fichier, _apres_decompte(fichier))


def _apres_decompte(fichier: str) -> str:
    m = re.fullmatch(r'(.+?)\+(\d+)(?:-(\d+))?\.efi', fichier)
    return f'{m.group(1)}+{int(m.group(2)) - 1}-{int(m.group(3) or 0) + 1}.efi' if m else fichier


def _decompter_note(d: dict, fichier: str | None) -> str:
    """Décompte noté d'avance dans le suivi : _rendre_essai le défait si la bascule n'a pas lieu, même après un arrêt forcé."""
    es = S._couches().essai_lire() or {}
    d['rendre'] = {'fichier': fichier, 'neuf': _apres_decompte(fichier) if fichier else None, 'essai': es.get('version'),
                   'restants': es.get('restants')}
    _ecrire_suivi(d)
    return _decompter(fichier) if fichier else ''


# ============================================================================================== UKI
def _sections(b: bytes) -> dict[str, bytes]:
    """Sections d'une UKI (PE), coupées à leur taille utile : .linux garde alors la signature de Debian."""
    try:
        pe = struct.unpack_from('<I', b, 0x3c)[0]
        if b[:2] != b'MZ' or b[pe:pe + 4] != b'PE\0\0':
            raise ValueError
        nb, opt = struct.unpack_from('<H', b, pe + 6)[0], struct.unpack_from('<H', b, pe + 20)[0]
        out: dict[str, bytes] = {}
        for i in range(min(nb, 64)):
            nom, virt, _, brut, pos = struct.unpack_from('<8sIIII', b, pe + 24 + opt + 40 * i)
            n = nom.rstrip(b'\0').decode('ascii')
            t = min(virt, brut)
            if pos + t > len(b) or n in out:
                raise ValueError
            out[n] = b[pos:pos + t]
        return out
    except (struct.error, ValueError, IndexError):
        raise _refus('UKI illisible') from None


def uki_lire(fichier: str) -> dict:
    """UKI de l'ESP lue UNE fois en mémoire, comparée aux empreintes signées de sa version : ce qui est vérifié est ce qui
    sera chargé (la partition est inscriptible)."""
    m = re.fullmatch(r'socle_(\d+\.\d+\.\d+)(?:\+\d+(?:-\d+)?)?\.efi', fichier)
    if not m:
        raise _refus(f'{fichier} : pas une entrée du socle')
    v = m.group(1)
    sums, ok, detail = S._sums_locaux(v, 'socle')
    if not ok:
        raise _refus(f'socle {v} : empreintes signées refusées ({detail})')
    try:
        fd = os.open(f'{S.ESP}/EFI/Linux/{fichier}', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        raise _refus(f'{fichier} : absente de l\'ESP') from None
    with os.fdopen(fd, 'rb') as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise _refus(f'{fichier} : pas un fichier ordinaire')
        b = f.read(UKI_MAX + 1)
    attendu = sums.get(f'socle_{v}.efi')
    if len(b) > UKI_MAX or not attendu or hashlib.sha256(b).hexdigest() != attendu:
        raise _refus(f'{fichier} : différente de l\'empreinte signée')
    s = _sections(b)
    if not s.get('.linux') or not s.get('.initrd') or not s.get('.cmdline'):
        raise _refus('UKI illisible')
    ligne = ' '.join(s['.cmdline'].split(b'\0')[0].decode('utf-8', 'replace').split())
    rh = next((x.split('=', 1)[1] for x in ligne.split() if x.startswith('socle.roothash=')), '')
    if not re.fullmatch(r'[0-9a-f]{64}', rh) or S.roothash_publiee(sums, 'socle', v) not in ('', rh):
        raise _refus(f'{fichier} : empreinte racine invalide')
    return {'fichier': fichier, 'version': v, 'linux': s['.linux'], 'initrd': s['.initrd'], 'ligne': ligne, 'roothash': rh}


def _sans_roothash(ligne: str) -> list[str]:
    return [x for x in ligne.split() if not x.startswith('socle.roothash=')]


def _entree_noyau() -> str:
    """UKI dont vient le noyau qui tourne (il survit à un soft-reboot)."""
    e = S.etat_initramfs()
    n = (e.get('entree_noyau') if voie_demarrage() == 'soft-reboot' else entree_courante()) or ''
    if not n:
        n = next((x['fichier'] for x in S.entrees() if x['demarree'] and not x['secours']), '')
    stem = n.removesuffix('.efi').split('+')[0]          # l'entrée a pu être renommée depuis (essai validé)
    return next((x['fichier'] for x in S.entrees() if x['fichier'].removesuffix('.efi').split('+')[0] == stem), '')


def ligne_ajout_attendu() -> str:
    """Ce que kexec ajoute à la ligne de commande de l'UKI (contrôle d'intégrité) ; '' pour un autre démarrage."""
    e = S.etat_initramfs()
    if voie_demarrage() == 'kexec':
        return _ajout_kexec(e.get('entree', ''))
    return _ajout_kexec(e['noyau_kexec']) if e.get('noyau_kexec') else ''


def _ajout_kexec(fichier: str) -> str:
    return f'socle.voie=kexec socle.entree={fichier}'


# ============================================================================================== cible
def cible() -> dict:
    """Ce qui attend sa mise en service : UNE image (règle « une seule image à la fois »), ou, à défaut, ce que la mise à
    jour précédente a laissé à terminer."""
    c = S._couches()
    paire = c.paire_en_service()
    att = [e for e in S.entrees() if not e['secours'] and e['essais_restants'] and e['version'] != a_chaud()]
    es = None if c.essai_chaud() else c.essai_lire()
    if len(att) + bool(es) > 1:
        raise _refus('plusieurs images à l\'essai : redémarrage complet seulement')
    if att:
        return {'couche': 'socle', 'nom': 'socle', 'de': paire[0], 'version': att[0]['version'], 'fichier': att[0]['fichier'],
                'paire': (att[0]['version'], paire[1])}
    if es:
        if not es['restants']:
            raise _refus(f'{c.produit()} {es["version"]} : plus aucun essai, cette version a déjà échoué')
        return {'couche': 'appli', 'nom': c.produit(), 'de': paire[1], 'version': es['version'], 'paire': (paire[0], es['version'])}
    if a_chaud():
        return {'couche': 'preuve', 'nom': 'socle', 'de': paire[0], 'version': paire[0], 'paire': paire}
    if S.etat_initramfs().get('appli_origine') == 'chaud':
        return {'couche': 'liberer', 'nom': c.produit(), 'de': paire[1], 'version': paire[1], 'paire': paire}
    raise _refus('aucune mise à jour en attente')


# ============================================================================================== examen de l'image visée
def _partition(uuid: str) -> str:
    p = next((p.get('node') for p in S.table_partitions() if (p.get('uuid') or '').lower() == uuid), None)
    if not p:
        raise _refus(f'image absente : aucune partition du disque système ne porte l\'empreinte attendue ({uuid[:8]}…)')
    return p


@contextlib.contextmanager
def _ouvrir(rh: str, nom: str):
    """Image vérifiée bloc par bloc, ouverte sous dm-verity et montée en lecture seule, le temps du bloc « with »."""
    data, hsh = _partition(S.uuid_de(rh[:32])), _partition(S.uuid_de(rh[32:]))
    S._couches()._verifier_image(data, hsh, rh)
    rep = tempfile.mkdtemp(dir=S.RUN, prefix='examen-')
    dm = f'socle-examen-{nom}-{os.path.basename(rep)[7:]}'           # deux examens en même temps ne se gênent pas
    try:
        # --shared : la même image peut être déjà ouverte (en service, en cours de préparation) ; sinon EBUSY
        S.run(['veritysetup', 'open', data, dm, hsh, rh, '--restart-on-corruption', '--shared'])
        S.run(['mount', '-t', 'squashfs', '-o', 'ro,nodev', f'/dev/mapper/{dm}', rep])
        yield rep
    finally:
        S.run(['umount', '-l', rep], check=False)
        _fermer_dm(dm)
        with contextlib.suppress(OSError):
            os.rmdir(rep)


def _fermer_dm(nom: str):
    if os.path.exists(f'/dev/mapper/{nom}'):
        S.run(['dmsetup', 'remove', '--deferred', nom], check=False)


@contextlib.contextmanager
def examiner(c: dict):
    """Tout ce que la décision a besoin de savoir de l'image visée, vérifiée. x : uki (socle), man (appli), racine."""
    k = S._couches()
    if c['couche'] in ('preuve', 'liberer'):
        yield {}
        return
    if c['couche'] == 'appli':
        n = k.produit()
        base = k.esp(f'{n}_{c["version"]}.manifeste')
        man = k.manifeste_verifie(base, base + '.sig', 'appli', n, c['version'])
        r = k.compatible(man, k.socle_info())
        if r:
            raise _refus(r)
        with _ouvrir(man['ROOTHASH'], 'appli') as rep:
            yield {'man': man, 'racine': rep, 'roothash': man['ROOTHASH']}
        return
    uki = uki_lire(c['fichier'])
    with _ouvrir(uki['roothash'], 'socle') as rep:
        r = k.compatible(k.manifeste_en_service(), k.socle_info(rep))
        if r:
            raise _refus(r)
        yield {'uki': uki, 'racine': rep, 'roothash': uki['roothash']}


def _empreinte(p: str) -> tuple:
    st = os.lstat(p)
    try:
        attrs = tuple(sorted((a, os.getxattr(p, a, follow_symlinks=False)) for a in os.listxattr(p, follow_symlinks=False)
                             if not a.startswith('trusted.overlay.')))
    except OSError:
        attrs = ()
    if stat.S_ISREG(st.st_mode):
        contenu = S.sha256_fichier(p)
    elif stat.S_ISLNK(st.st_mode):
        contenu = os.readlink(p)
    else:
        contenu = st.st_rdev
    return st.st_mode, st.st_uid, st.st_gid, attrs, contenu


def differences(a: str, b: str) -> list[str]:
    """Chemins ajoutés, retirés ou changés (contenu, droits, propriétaire, attributs) entre deux arborescences."""
    def arbre(r: str) -> dict:
        out = {}
        for d, ds, fs in os.walk(r):
            for n in ds + fs:
                p = os.path.join(d, n)
                out[os.path.relpath(p, r)] = p
        return out
    x, y = arbre(a), arbre(b)
    return sorted(p for p in x.keys() | y.keys() if p not in x or p not in y or _empreinte(x[p]) != _empreinte(y[p]))


def _conf_de(racine: str) -> dict:
    return S.app_conf(f'{racine}/usr/lib/socle-immuable/app.conf')


def _dossier_appli() -> str:
    """Image de l'appli en service, montée (hors de la racine superposée)."""
    d = S.etat_initramfs().get('appli_dossier', '')
    return f'{S.RUN}/{d}' if re.fullmatch(r'appli-chaud-[0-9a-f]{8}', d) else f'{S.RUN}/appli'


# Fichiers qu'un remplacement sous /usr prend en compte en relançant les seuls services de l'appli. Tout le reste (/etc,
# unités, comptes, règles udev, modules, bibliothèques du système, droits élevés) n'est lu qu'au démarrage du système.
def _a_chaud_permis(chemin: str, nom: str, plus: list[str]) -> bool:
    if chemin.endswith('.pth') or re.search(r'(^|/)(site|user)customize\.py$', chemin):
        return False
    exacts = {'usr', 'usr/lib', 'usr/share', 'usr/share/doc', 'usr/lib/python3', 'usr/lib/python3/dist-packages', f'usr/lib/{nom}',
              f'usr/share/{nom}', f'usr/sbin/{nom}-ctl', f'usr/lib/extension-release.d/extension-release.{nom}', 'usr/lib/socle-immuable/app.conf'}
    bases = [f'usr/lib/{nom}/', f'usr/share/{nom}/', 'usr/share/doc/', 'usr/lib/python3/dist-packages/'] + plus
    return chemin in exacts or any(chemin.startswith(p) for p in bases)


def _plus_a_chaud(conf: dict) -> list[str]:
    return [p.strip('/') + '/' for p in conf.get('SOCLE_A_CHAUD', '').split()
            if re.fullmatch(r'/usr/(lib|libexec|share)/[a-z0-9][A-Za-z0-9._+-]*(/[A-Za-z0-9._+-]+)*/?', p) and '..' not in p
            and not re.match(r'/usr/lib/(systemd|modules|udev|firmware|socle-immuable|sysusers\.d|tmpfiles\.d|sysctl\.d|'
                             r'modprobe\.d|modules-load\.d|x86_64-linux-gnu|aarch64-linux-gnu|extension-release\.d)(/|$)', p)]


def _paquets_lus(p: str) -> dict | None:
    """Liste des paquets Debian d'une image (couches/<appli>.paquets : « paquet source version version-du-source ») ; None si ce
    n'est pas exactement ce que la construction écrit."""
    try:
        st = os.lstat(p)
        if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) & ~0o644 or st.st_size > 1 << 20:
            return None
        with open(p, encoding='ascii', newline='') as f:
            texte = f.read()
    except (OSError, ValueError):
        return None
    lignes = texte.removesuffix('\n').split('\n') if texte else []
    if any(not PAQUET_RE.fullmatch(l) for l in lignes):
        return None
    d = {l.split(' ')[0]: tuple(l.split(' ')[1:]) for l in lignes}
    return d if len(d) == len(lignes) else None


PAQUET_RE = re.compile(r'[a-z0-9][a-z0-9+.-]+ [a-z0-9][a-z0-9+.-]+ [0-9][A-Za-z0-9.+:~-]* [0-9][A-Za-z0-9.+:~-]*')


def _raison_paquets(avant: str, apres: str, nom: str) -> Raison | None:
    """Une appli livrée en paquet Debian change au moins le numéro de version de CE paquet dans la liste. Rien d'autre n'y change
    à chaud : mêmes paquets, et une version nouvelle seulement pour ceux dont le paquet source est l'appli. Un paquet de Debian
    remplacé (bibliothèque, outil) peut servir à un programme que la voie « services » ne relance pas. Les fichiers du paquet, eux,
    sont jugés un par un comme tous les autres (raison_services)."""
    a, b = _paquets_lus(avant), _paquets_lus(apres)
    if a is None or b is None or _empreinte(avant)[:4] != _empreinte(apres)[:4]:
        return Raison('liste des paquets de l\'appli illisible')
    autres = sorted(p for p in a.keys() | b.keys() if a.get(p) != b.get(p) and not
                    (p in a and p in b and a[p][0] == b[p][0] == nom))
    return Raison(f'paquets Debian changés : {", ".join(autres[:3])}{" …" if len(autres) > 3 else ""}') if autres else None


# ============================================================================================== décision
def _liste(v: str) -> list[str]:
    return [x for x in v.split() if x]


UNITE_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9@_.\\-]*\.(service|socket|target|timer|path)')


def _unites(conf: dict) -> list[str]:
    u = _liste(conf.get('SOCLE_SERVICES', ''))
    return u if all(UNITE_RE.fullmatch(x) for x in u) else []


def _propriete(u: str, p: str) -> str:
    return S.run(['systemctl', 'show', '-P', p, u], check=False).stdout.strip()


def _ponctuelle(u: str) -> bool:
    """Travail qui se termine de lui-même (sauvegarde planifiée…) ; un réglage posé au démarrage (RemainAfterExit) n'en est pas un."""
    return _propriete(u, 'Type') == 'oneshot' and _propriete(u, 'RemainAfterExit') == 'no'


# --- panne d'une version à l'essai, lue dans les faits
ERREUR_FATALE = '9e490e39207e4fce9a457c8f1fdabc54'      # MESSAGE_ID de l'erreur fatale déclarée par l'appli (ksocle/demarrage.py)


def principal() -> str:
    """Service qui rend l'appli : le premier de SOCLE_SERVICES, à défaut <appli>.service."""
    conf = S.app_conf()
    return (_unites(conf) or [f'{conf.get("SOCLE_APP", "")}.service'])[0]


def _etat_unite(u: str) -> dict:
    noms = ('ActiveState', 'SubState', 'Result', 'ExecMainStatus', 'NRestarts', 'Restart', 'Type')
    t = S.run(['systemctl', 'show', *(x for n in noms for x in ('-p', n)), u], check=False, timeout=20).stdout
    return dict(l.split('=', 1) for l in t.splitlines() if '=' in l)


def _lignes(u: str, depuis: float, *filtres: str, n: int = 20) -> list[dict]:
    """Lignes du journal écrites par l'unité elle-même : _SYSTEMD_UNIT est posé par journald d'après le processus
    (systemd.journal-fields(7)), un autre service ne peut pas le mettre."""
    try:
        r = S.run(['journalctl', '-q', '--no-pager', '-o', 'json', '-n', str(n), f'--since=@{depuis:.0f}', f'_SYSTEMD_UNIT={u}', *filtres],
                  check=False, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return []
    out = []
    for l in r.stdout.splitlines():
        with contextlib.suppress(ValueError):
            d = json.loads(l)
            if isinstance(d, dict):
                out.append(d)
    return out


def _ligne_journal(d: dict) -> str:
    m = d.get('MESSAGE')
    if isinstance(m, list):                              # octets non imprimables : journald rend une liste de nombres
        m = bytes(x for x in m if isinstance(x, int) and 0 <= x < 256).decode('utf-8', 'replace')
    return _sans_controle(str(m or ''), 200)


def _sans_controle(t: str, n: int) -> str:
    return re.sub(r'[\x00-\x1f\x7f-\x9f]+', ' ', t).strip()[:n]


RELANCE_ESSAI = '100ms'


def _relance_rapide(oui: bool) -> bool:
    """Version à l'essai par une voie courte : le service principal arrêté en erreur est relancé tout de suite. Il faut deux arrêts
    pour la dire en panne, et le délai ordinaire de l'unité (2 à 3 s) serait passé machine injoignable. Réglage en RAM, qui survit à un
    soft-reboot ; retiré dès que la version est validée ou rejetée. Vrai : retiré,
    systemd doit relire ses unités."""
    d = f'{os.path.dirname(NEXTROOT)}/systemd/system/{principal()}.d'
    p = f'{d}/socle-essai.conf'
    with contextlib.suppress(OSError):                    # jamais bloquant : le délai ordinaire de l'unité reste
        if oui:
            os.makedirs(d, exist_ok=True)
            S.ecrire_atomique(p, f'[Service]\nRestartSec={RELANCE_ESSAI}\n')
        elif os.path.lexists(p):
            os.unlink(p)
            with contextlib.suppress(OSError):
                os.rmdir(d)
            return True
    return False


def panne(depuis: float) -> str:
    """Panne certaine du service principal d'une version à l'essai, avec sa cause ; '' sinon. Deux faits seulement :
    une erreur fatale que l'appli déclare (MESSAGE_ID convenu), ou un service qui s'arrête en erreur (échec définitif, ou
    deux fois de suite : systemd le relancerait sans fin). Le texte des journaux n'est jamais interprété : une bonne version
    écrit aussi des erreurs."""
    u = principal()
    if fatales := _lignes(u, depuis, f'MESSAGE_ID={ERREUR_FATALE}', n=1):
        return f'erreur fatale au démarrage : {_ligne_journal(fatales[-1])}'
    e = _etat_unite(u)
    if e.get('Type') == 'oneshot' or not e.get('ActiveState'):
        return ''
    n = int(e['NRestarts']) if e.get('NRestarts', '').isdigit() else 0
    erreur = e.get('Result', 'success') != 'success'
    # NRestarts est augmenté à la relance : en attente de la deuxième, le service s'est arrêté deux fois
    if e['ActiveState'] == 'failed' or n >= 1 and erreur and e.get('SubState', '').startswith('auto-restart') or \
            n >= 2 and (erreur or e.get('Restart') not in ('always', 'on-success')):
        code = f', code {e["ExecMainStatus"]}' if e.get('ExecMainStatus', '0') != '0' else ''
        return f'{u} s\'arrête en erreur{code}' + dernieres(u, depuis)
    return ''


def dernieres(u: str, depuis: float) -> str:
    """Dernières lignes d'erreur du service ; à défaut (sortie d'erreur ordinaire, sans niveau), ses dernières lignes."""
    lignes = _lignes(u, depuis, '-p', 'err', n=3) or _lignes(u, depuis, n=3)
    t = ' | '.join(x for x in map(_ligne_journal, lignes) if x)
    return f' : {t}' if t else ''


def guet_depuis() -> float | None:
    """Heure à partir de laquelle les journaux parlent de la version à l'essai ; None : aucune version à l'essai."""
    if not (S.en_essai() or S._couches().essai_en_cours()):
        return None
    if voie_demarrage() == 'soft-reboot':                # même démarrage du noyau : rien d'avant la bascule
        d = suivi() or {}
        return float(d.get('coupure_debut') or time.time())
    m = re.match(r'[0-9.]+', S.lire('/proc/uptime', '') or '')
    return time.time() - float(m[0]) if m else time.time()


def _panne_fichier() -> str:
    return S._etat('panne.json')


def noter_panne(cause: str):
    """Gardée pour la version précédente, qui la montrera après le retour."""
    if guet_depuis() is None or not os.path.ismount(S.DONNEES):
        return
    with contextlib.suppress(OSError):
        S.ecrire_atomique(_panne_fichier(), json.dumps({'paire': ':'.join(S._couches().paire_en_service()), 'cause': cause[:700]},
                                                       ensure_ascii=False), 0o600)


def oublier_panne():
    with contextlib.suppress(OSError):
        os.unlink(_panne_fichier())


def cause_panne(socle: str = '', appli: str = '') -> str:
    """Cause notée par la version refusée (l'une des deux images), ' : …' ou ''."""
    try:
        d = json.loads(S._lire_ordinaire(_panne_fichier()) or b'{}')
    except (OSError, ValueError, RecursionError):
        return ''
    paire = str(d.get('paire') or '').split(':') if isinstance(d, dict) else []
    if len(paire) != 2 or not isinstance(d.get('cause'), str) or (socle and paire[0] != socle) or (appli and paire[1] != appli):
        return ''
    return ' : ' + _sans_controle(d['cause'], 700)


def _releve(unites: list[str]) -> tuple[list[str], list[str], Raison | None]:
    """(unités à arrêter, unités à relancer, raison d'écarter la voie « services »).
    À relancer : celles qui tournent, y compris celles qui attendent leur relance (« activating »).
    Une unité déclarée mais absente de la machine est ignorée : « systemctl stop » échouerait pour elle. Encore en marche sans son
    fichier, elle reste à arrêter.
    Service en échec, en cours d'arrêt ou d'état inconnu : cette voie ne le relancerait pas et la mise en service serait dite réussie
    sans lui ; aucun service en marche : rien à relancer, rien ne prouverait la nouvelle version. Le redémarrage complet, lui, repart de
    zéro. Travail ponctuel en échec : rien à relancer, sa minuterie s'en charge ; en cours : à relancer, mais il ne prouve rien."""
    a_arreter, actives, douteuses = [], [], []
    for u in unites:
        actif, charge = _propriete(u, 'ActiveState'), _propriete(u, 'LoadState')
        if charge == 'not-found' and actif in ('inactive', 'failed'):
            continue
        a_arreter.append(u)
        if actif in ('active', 'reloading', 'refreshing', 'activating'):
            actives.append(u)
        elif charge in ('error', 'bad-setting') or actif != 'inactive' and not (actif == 'failed' and _ponctuelle(u)):
            douteuses.append(u)
    if douteuses:
        return a_arreter, actives, Raison(f'services en échec, en cours d\'arrêt ou d\'état inconnu : {", ".join(douteuses[:3])}')
    return a_arreter, actives, None if any(not _ponctuelle(u) for u in actives) else Raison('aucun service de l\'appli en marche')


def _demarrage_valide() -> bool:
    return S.run(['systemctl', 'is-active', '--quiet', 'socle-sain.service'], check=False).returncode == 0


_VERROU = [False]                        # ce processus tient le verrou des mises à jour, sans rien écrire


@contextlib.contextmanager
def _tenu():
    _VERROU[0] = True
    try:
        yield
    finally:
        _VERROU[0] = False


def _integrite_bonne() -> bool:
    """Dernier contrôle d'intégrité bon et récent ; sinon il est refait maintenant."""
    try:
        r = json.loads(S.lire(S.INTEGRITE, 'null') or 'null')
    except ValueError:
        r = None
    if not isinstance(r, dict) or time.time() - r.get('ts', 0) > 7200 or r.get('ok') is not True:
        r = S.integrite(verrou_tenu=_VERROU[0])
    return r.get('ok') is True


def raison_commune(c: dict) -> Raison | None:
    """Raison qui écarte TOUTES les voies courtes, ou None."""
    e, k = S.etat_initramfs(), S._couches()
    if not S.deux_images():
        return Raison('machine à image unique : redémarrage complet à chaque mise à jour')
    if e.get('media') != 'disque' or e.get('secours') == '1' or e.get('socle_seul') == '1':
        return Raison('démarrage sur un support d\'installation ou le socle seul')
    if c['couche'] == 'preuve':
        return Raison('le socle en service n\'a pas encore démarré par le chargeur : seul un redémarrage complet le prouve')
    if S.en_essai() or k.essai_en_cours() or not _demarrage_valide():
        return Raison('démarrage en cours pas encore déclaré sain')
    if S._acces().ouvert_depuis_demarrage():
        return Raison('accès système ouvert depuis le démarrage : seul un redémarrage complet efface tout ce qui a été changé')
    if c['couche'] != 'liberer' and S._cmp(c['version'], c['de']) <= 0:
        return Raison('retour à une version plus ancienne')
    ecart = k.versions_ecart()
    if ecart:
        return Raison(ecart)
    liste = k.paires_installees()
    if not liste or tuple(c['paire']) not in liste['paires']:
        return Raison(f'la paire {":".join(c["paire"])} n\'est pas dans la liste signée des paires validées')
    if not S.app_conf().get('SOCLE_VOIE_PRETE'):
        return Raison('l\'appli ne déclare pas de contrôle avant bascule (SOCLE_VOIE_PRETE)')
    if not _integrite_bonne():
        return Raison('dernier contrôle d\'intégrité en échec')
    return None


def raison_image(c: dict, x: dict, v: str) -> Raison | None:
    """Voies permises par l'image visée elle-même (signée) : une version corrective peut exiger un redémarrage complet, pour elle
    seule (voies permises) ou pour toute machine encore plus ancienne qu'elle (« complet depuis »), même si elle a été sautée."""
    if c['couche'] == 'appli':
        conf = _conf_de(x['racine'])
        t, depuis = conf.get('SOCLE_VOIES', ''), conf.get('SOCLE_COMPLET_DEPUIS')
    elif c['couche'] == 'socle':
        t, depuis = (S.lire(f'{x["racine"]}/usr/lib/socle-immuable/{f}') for f in ('voies-permises', 'complet-depuis'))
    else:
        t = depuis = None
    if depuis is not None and not (S.VER_APPLI_RE.match(depuis.strip()) and S._cmp(c['de'], depuis.strip()) >= 0):
        return Raison(f'une version depuis {c["de"]} exige un redémarrage complet')
    return None if t is None or v in _liste(t) else Raison('la nouvelle version interdit cette voie')


def raison_services(c: dict, x: dict) -> Raison | None:
    if c['couche'] != 'appli':
        return Raison('le système (socle) change' if c['couche'] == 'socle' else
                      'la racine lit encore l\'image de l\'appli du démarrage')
    if S.etat_initramfs().get('appli_origine') == 'chaud':
        return Raison('l\'appli a déjà été remplacée depuis le démarrage')
    ici, neuf = S.app_conf(), _conf_de(x['racine'])
    if not _unites(ici):
        return Raison('l\'appli ne déclare pas ses services (SOCLE_SERVICES)')
    if {k: v for k, v in ici.items() if k != 'SOCLE_VERSION'} != {k: v for k, v in neuf.items() if k != 'SOCLE_VERSION'}:
        return Raison('l\'intégration de l\'appli au socle a changé (app.conf)')
    r = _releve(_unites(ici))[2]
    if r:
        return r
    plus = _plus_a_chaud(ici)
    hors = []
    paquets = f'usr/lib/socle-immuable/couches/{c["nom"]}.paquets'
    for p in differences(_dossier_appli(), x['racine']):
        f = os.path.join(x['racine'], p)
        if p == paquets:
            r = _raison_paquets(os.path.join(_dossier_appli(), p), f, c['nom'])
            if r:
                return r
            continue
        eleve = os.path.lexists(f) and (os.lstat(f).st_mode & 0o6000 and not os.path.isdir(f) or 'security.capability' in _xattrs(f))
        if eleve or not _a_chaud_permis(p, c['nom'], plus):
            hors.append('/' + p)
    if hors:
        return Raison(f'fichiers lus seulement au démarrage du système : {", ".join(hors[:3])}{" …" if len(hors) > 3 else ""}')
    return None


def _xattrs(p: str) -> list[str]:
    try:
        return os.listxattr(p, follow_symlinks=False)
    except OSError:
        return []


def _microcode(initrd: bytes) -> str:
    """Empreinte du microcode de processeur porté par l'initrd (première archive cpio, non compressée)."""
    h, i = hashlib.sha256(), 0
    while initrd[i:i + 6] in (b'070701', b'070702'):
        try:
            taille, long = int(initrd[i + 54:i + 62], 16), int(initrd[i + 94:i + 102], 16)
        except ValueError:
            break
        nom = initrd[i + 110:i + 110 + long - 1]
        debut = (i + 110 + long + 3) & ~3
        if nom == b'TRAILER!!!':
            # une archive par fabricant de processeur, l'une après l'autre, séparées par des zéros
            suite = re.compile(rb'\0*').match(initrd, debut).end()
            if initrd[suite:suite + 5] != b'07070':
                break
            i = suite
            continue
        if nom.startswith(b'kernel/x86/microcode/'):
            h.update(nom + b'\0' + initrd[debut:debut + taille])
        i = (debut + taille + 3) & ~3
    return h.hexdigest()


# lus par le noyau quand un pilote se charge : un soft-reboot garderait les anciens sans le dire
LUS_PAR_LE_NOYAU = ('usr/lib/firmware', 'usr/lib/modprobe.d', 'etc/modprobe.d')


def _non_rejouees() -> list[str]:
    """Unités du socle et de l'appli en service que l'arrêt n'atteint pas : sans dépendances par défaut ni conflit avec
    shutdown.target, elles restent « actives » d'une racine à l'autre et ne sont pas rejouées
    (systemd-soft-reboot.service(8), « Resource Pass-Through »)."""
    out = []
    for racine, motif in ((S._couches().SOCLE_BAS, 'socle-*.service'), (_dossier_appli(), '*.service')):
        for d in ('usr/lib/systemd/system', 'etc/systemd/system'):
            for f in sorted(glob.glob(f'{racine}/{d}/{motif}')):
                t = '\n'.join([S.lire(f, '') or ''] + [S.lire(p, '') or '' for p in sorted(glob.glob(f'{glob.escape(f)}.d/*.conf'))])
                v = re.findall(r'(?m)^DefaultDependencies\s*=\s*(\S+)', t)
                if v and v[-1].lower() in ('no', 'false', '0', 'off', 'n', 'f') and \
                        not re.search(r'(?m)^Conflicts\s*=.*\bshutdown\.target\b', t):
                    out.append(os.path.basename(f))
    return out


def raison_soft(c: dict, x: dict) -> Raison | None:
    r = _non_rejouees()
    if r:
        return Raison(f'unités qui ne seraient pas rejouées : {", ".join(r[:3])}')
    r = _restes_run()
    if r:
        return Raison(f'réglages posés dans /run, qui y survivraient : {", ".join(r[:3])}')
    k = S._couches()
    if c['couche'] == 'appli':
        ici = k.manifeste_en_service()
        if ici['NOYAU'] != x['man']['NOYAU'] or \
                differences(f'{_dossier_appli()}/usr/lib/modules', f'{x["racine"]}/usr/lib/modules'):
            return Raison('modules noyau de l\'appli changés : le noyau garderait les anciens')
        if any(differences(f'{_dossier_appli()}/{p}', f'{x["racine"]}/{p}') for p in LUS_PAR_LE_NOYAU):
            return Raison('microcode ou micrologiciels changés : le noyau garderait les anciens')
        script = k.SOCLE_BAS
    elif c['couche'] == 'socle':
        n = _entree_noyau()
        if not n:
            return Raison('image du noyau en service introuvable sur l\'ESP')
        ref = uki_lire(n)
        if ref['linux'] != x['uki']['linux']:
            return Raison('le noyau change')
        if _sans_roothash(ref['ligne']) != _sans_roothash(x['uki']['ligne']):
            return Raison('la ligne de commande du noyau change')
        if _microcode(ref['initrd']) != _microcode(x['uki']['initrd']) or \
                any(differences(f'{k.SOCLE_BAS}/{p}', f'{x["racine"]}/{p}') for p in LUS_PAR_LE_NOYAU):
            return Raison('microcode ou micrologiciels changés : le noyau garderait les anciens')
        script = x['racine']
    else:
        script = k.SOCLE_BAS
    if f'\nSOCLE_SUITE_NIVEAU={SUITE_NIVEAU}\n' not in (S.lire(f'{script}/usr/share/initramfs-tools/scripts/socle', '') or '') or \
            not os.path.isfile(f'{script}/usr/lib/socle-immuable/socle-suite'):
        return Raison('l\'image système visée ne sait pas être préparée depuis la machine en service')
    return None


# kmod-static-nodes.service écrit static-nodes.conf à chaque démarrage
RUN_CONNUS = (r'systemd/system/socle-(nettoyage|integrite)\.timer\.d|systemd/system/netplan-ovs-cleanup\.service|'
              r'systemd/system/[a-z-]+\.target\.wants|udev/rules\.d/\d\d-netplan[a-z0-9_.-]*\.rules|tmpfiles\.d/static-nodes\.conf')


def _restes_run() -> list[str]:
    """Fichiers de /run lus par systemd, udev, sysctl, tmpfiles ou modprobe du système suivant (/run survit à un
    soft-reboot), hors ceux du socle, de netplan et de systemd, nommés un par un. Constat, pas une barrière : un root malveillant
    a d'autres moyens (processus qui survit, noyau modifié) ; seul un redémarrage complet le chasse."""
    out = []
    for d in ('systemd/system', 'systemd/system.control', 'systemd/system.attached', 'systemd/system.conf.d', 'systemd/system-generators',
              'systemd/system-environment-generators', 'systemd/system-preset', 'extensions', 'confexts', 'udev/rules.d',
              'sysctl.d', 'tmpfiles.d', 'modprobe.d', 'modules-load.d', 'sysusers.d', 'binfmt.d', 'environment.d'):
        with contextlib.suppress(OSError):
            out += [f'/run/{d}/{n}' for n in sorted(os.listdir(f'{os.path.dirname(NEXTROOT)}/{d}'))
                    if not re.fullmatch(RUN_CONNUS, f'{d}/{n}')]
        if d == 'systemd/system':
            # réglages du socle (reglages_appliquer) : un seul fichier attendu dans chaque dossier
            out += [p for u, f in (('nettoyage', 'horaire'), ('integrite', 'intervalle'))
                    for p in sorted(glob.glob(f'{os.path.dirname(NEXTROOT)}/{d}/socle-{u}.timer.d/*')) if os.path.basename(p) != f'{f}.conf']
            out += [p for p in sorted(glob.glob(f'{os.path.dirname(NEXTROOT)}/{d}/*.wants/*')) if os.path.basename(p) != 'netplan-ovs-cleanup.service']
            # unités transitoires : une seule qui porte le nom d'une unité installée la remplacerait
            k = S._couches()
            t = f'{os.path.dirname(NEXTROOT)}/systemd/transient'
            out += [p for p in sorted(glob.glob(f'{t}/*')) if any(os.path.lexists(f'{r}/{u}/{os.path.basename(p).removesuffix(".d")}')
                    for r in (k.SOCLE_BAS, _dossier_appli()) for u in ('usr/lib/systemd/system', 'etc/systemd/system'))]
    return out


def _verrou_noyau() -> bool:
    m = re.search(r'\[(\w+)\]', S.lire('/sys/kernel/security/lockdown', '') or '')
    return bool(m) and m.group(1) != 'none'


def _materiel() -> dict:
    """Machine telle que kexec la voit : hyperviseur, modèle et version du microprogramme."""
    d = {k: (S.lire(f'/sys/class/dmi/id/{k}', '') or '').strip()[:64] for k in ('sys_vendor', 'product_name', 'bios_version')}
    v = S.run(['systemd-detect-virt', '--vm'], check=False).stdout.strip() or 'none'
    cartes, reel = _pci()
    return {'virt': v, 'reel': reel, 'id': '/'.join([v, *d.values(), hashlib.sha256(' '.join(cartes).encode()).hexdigest()[:8]])}


PCI = '/sys/bus/pci/devices'
PCI_VIRTUEL = {'0x15ad', '0x1af4', '0x1b36', '0x1234', '0x1414', '0x5853'}    # VMware, Red Hat (2), QEMU, Microsoft, Xen


def _pci() -> tuple[list[str], bool]:
    """Cartes de stockage, réseau, affichage et calcul, et : l'une d'elles est-elle réelle (attribuée à la VM) ?"""
    out, reel = set(), False
    for p in glob.glob(f'{PCI}/*'):
        c, v, d, s = ((S.lire(f'{p}/{n}', '') or '').strip() for n in ('class', 'vendor', 'device', 'subsystem_vendor'))
        if c[:4] in ('0x01', '0x02', '0x03', '0x0b', '0x12') or c[:6] in ('0x0c03', '0x0c04', '0x0c06'):    # dont USB, Fibre Channel, InfiniBand
            out.add(f'{c}:{v}:{d}:{s}')
            reel = reel or not {v, s} & PCI_VIRTUEL
    return sorted(out), reel


def _memoire() -> dict:
    try:
        d = json.loads(S._lire_ordinaire(S._etat('voies-kexec.json')) or b'{}')
    except (ValueError, RecursionError):
        d = {}
    return {k: v for k, v in d.items() if v in ('ok', 'echec')} if isinstance(d, dict) else {}


def raison_kexec(c: dict, x: dict, demandee: bool = False) -> Raison | None:
    if os.uname().machine not in SYS_KEXEC_FILE_LOAD:
        return Raison('architecture sans relance directe du noyau')
    if (S.lire('/proc/sys/kernel/kexec_load_disabled', '1') or '1').strip() != '0':
        return Raison('relance directe du noyau interdite par le noyau en service (kexec_load_disabled)')
    # noyau verrouillé : kexec_file_load exige une signature que le noyau sait vérifier. Le noyau de Debian 13 n'embarque que
    # la clé de ses modules : sans shim (qui apporte la clé de Debian), le chargement est refusé (EPERM)
    if _verrou_noyau() and CLE_NOYAU not in (S.lire('/proc/keys', '') or ''):
        return Raison('noyau verrouillé, clé de signature du noyau Debian inconnue de lui : il refuse d\'en lancer un autre')
    m, mem = _materiel(), _memoire()
    connu = mem.get(m['id'])
    if connu == 'echec' and not demandee:
        return Raison('la dernière relance directe du noyau n\'a pas abouti sur cette machine')
    if connu != 'ok' and (m['virt'] not in VIRT_KEXEC or m['reel']) and not demandee:
        return Raison('jamais essayée sur ce matériel : la demander une première fois, console à portée')
    u = x.get('uki') or uki_lire(_fichier_en_service())
    if len(f'{u["ligne"]} {_ajout_kexec(u["fichier"])}'.encode()) > LIGNE_MAX - 8:       # le nom peut gagner « +1-1 »
        return Raison('ligne de commande du noyau trop longue')
    libre = next((int(l.split()[1]) * 1024 for l in (S.lire('/proc/meminfo', '') or '').splitlines()
                  if l.startswith('MemAvailable:')), 0)
    if libre < 2 * (len(u['linux']) + len(u['initrd'])) + RAM_MARGE:
        return Raison('mémoire libre insuffisante pour charger le nouveau noyau')
    return None


def _fichier_en_service() -> str:
    e = _entree_de(S.os_release().get('IMAGE_VERSION', ''))
    if not e:
        raise _refus('entrée de démarrage en service introuvable')
    return e['fichier']


def crochet(quoi: str, voie: str, resultat: str = '', delai: int = 600) -> tuple[int, str]:
    """SOCLE_VOIE_PRETE <verifier|avant|apres> <voie> [résultat] : 0 = oui, 75 = plus tard, autre = non, pas cette voie.
    « verifier » ne change rien ; « avant » peut préparer l'appli ; « apres » la remet en route."""
    cmd = S.app_conf().get('SOCLE_VOIE_PRETE')
    if not cmd:
        return 0, ''
    try:
        p = subprocess.run(shlex.split(cmd) + [quoi, voie] + ([resultat] if resultat else []), capture_output=True, text=True,
                           errors='replace', timeout=delai, stdin=subprocess.DEVNULL)
        return p.returncode, (p.stdout + p.stderr).strip()[-300:]
    except (OSError, ValueError, subprocess.TimeoutExpired) as ex:
        return 1, type(ex).__name__


def decider(c: dict, x: dict, demandee: str | None = None) -> dict:
    """Voie la plus courte sans raison d'être écartée. voie=None : l'appli demande d'attendre (rien n'est fait)."""
    if demandee and demandee not in VOIES:
        raise _refus('voie : services, soft-reboot, kexec ou complet')
    regl, conf, ecartees = S.reglages()['voies'], S.app_conf(), []
    commune = None if demandee == 'complet' else raison_commune(c)
    out = {'cible': c | {'paire': ':'.join(c['paire'])}, 'demandee': demandee, 'ecartees': ecartees, 'voie': None, 'raison': None}
    for v in VOIES:
        r = None
        if v != 'complet':
            if demandee and VOIES.index(v) < VOIES.index(demandee):
                r = Raison('une voie plus longue a été demandée')
            elif commune:
                r = commune
            elif v not in _liste(conf.get('SOCLE_VOIES', '')):
                r = Raison('l\'appli ne permet pas cette voie (SOCLE_VOIES)')
            elif raison_image(c, x, v):
                r = raison_image(c, x, v)
            elif not regl[v.replace('-', '_')]:
                r = Raison('voie interdite par les réglages')
            else:
                r = {'services': raison_services, 'soft-reboot': raison_soft}[v](c, x) if v != 'kexec' \
                    else raison_kexec(c, x, demandee == 'kexec')
        if not r:
            rc, texte = crochet('verifier', v)
            if rc == 75:
                out['raison'] = Raison(f'l\'appli demande d\'attendre : {texte or "travail en cours"}')
                return out
            r = Raison(f'refusée par l\'appli : {texte or rc}') if rc else None
        if not r:
            out['voie'] = v
            break
        ecartees.append({'voie': v, 'raison': r})
        if v == demandee:
            break
    if out['voie']:
        out['raison'] = Raison({'services': 'seuls des fichiers de l\'appli changent',
                                'soft-reboot': 'le noyau ne change pas',
                                'kexec': 'le noyau ou ses modules changent',
                                'complet': 'aucune voie plus courte n\'est sûre ici' if demandee != 'complet' else
                                'demandé'}[out['voie']] if c['couche'] != 'liberer' or out['voie'] == 'complet' else
                               'libère l\'emplacement de la version précédente de l\'appli')
    else:
        out['raison'] = ecartees[-1]['raison']
    return out


def decision(demandee: str | None = None) -> dict:
    """Voie qui serait prise maintenant, et pourquoi. Ne change rien."""
    c = cible()
    with examiner(c) as x:
        return decider(c, x, demandee)


# ============================================================================================== progression
# /run/socle/voie.json : opération en cours (lue par l'interface). Copie sur le disque de données (socle/voie.json) : elle
# passe le redémarrage, le démarrage suivant la termine. Historique : socle/voies-historique.json.
def _suivi_run() -> str:
    return f'{S.RUN}/voie.json'


def _texte(x, n: int = 400) -> str | None:
    return ''.join(c for c in x if c.isprintable())[:n] if isinstance(x, str) else None


def _nombre(x) -> float | None:
    return x if isinstance(x, (int, float)) and not isinstance(x, bool) and abs(x) < 1e12 else None


def _propre(d) -> dict | None:
    """Suivi relu : le disque de données n'est pas de confiance. Champs connus seulement, typés et bornés, sans caractère de
    contrôle ; None si l'essentiel manque."""
    if not isinstance(d, dict) or not isinstance(d.get('cible'), dict) or not isinstance(d.get('id'), str):
        return None
    out = {k: _texte(d.get(k)) for k in ('id', 'voie', 'demandee', 'raison', 'qui', 'boot_id', 'etape', 'resultat', 'repli', 'suite', 'voie_prise')}
    out |= {k: _nombre(d.get(k)) for k in ('debut', 'fin', 'coupure_debut', 'coupure_s', 'config_sauvee', 'demandee_ts', 'avant')}
    out['cible'] = {k: _texte(d['cible'].get(k), 80) for k in ('couche', 'nom', 'de', 'version', 'paire')}

    def liste(k, f):
        return [f(x) for x in (d.get(k) if isinstance(d.get(k), list) else [])[:64] if isinstance(x, dict)]
    out['ecartees'] = liste('ecartees', lambda x: {'voie': _texte(x.get('voie'), 20), 'raison': _texte(x.get('raison'))})
    out['etapes'] = liste('etapes', lambda x: {'nom': _texte(x.get('nom'), 80), 'ts': _nombre(x.get('ts'))})
    r = d.get('rendre') if isinstance(d.get('rendre'), dict) else {}
    out['rendre'] = {k: _texte(r.get(k), 80) for k in ('fichier', 'neuf', 'essai')} | {'restants': _nombre(r.get('restants'))}
    out['cartes'] = [_texte(x, 20) for x in (d.get('cartes') if isinstance(d.get('cartes'), list) else [])[:64] if isinstance(x, str)]
    out['unites'] = [x for x in (d.get('unites') if isinstance(d.get('unites'), list) else [])[:64] if isinstance(x, str) and UNITE_RE.fullmatch(x)]
    return out


def _json(p: str) -> dict | None:
    try:
        return _propre(json.loads(S._lire_ordinaire(p) or b'null'))
    except (ValueError, RecursionError):
        return None


def suivi() -> dict | None:
    return _json(_suivi_run()) or _json(S._etat('voie.json'))


def engagee() -> bool:
    """Une mise en service de ce démarrage a fermé l'appli pour son compte : c'est elle qui la rouvrira."""
    d = suivi()
    return bool(d and d.get('avant') and d.get('resultat') == 'en_cours' and d.get('boot_id') == _boot_id())


def historique() -> list:
    try:
        h = json.loads(S._lire_ordinaire(S._etat('voies-historique.json')) or b'[]')
    except (ValueError, RecursionError):
        h = []
    return [y for x in h[-HISTORIQUE:] if (y := _propre(x))] if isinstance(h, list) else []


def _ecrire_suivi(d: dict):
    t = json.dumps(d, ensure_ascii=False)
    with contextlib.suppress(OSError):
        S.ecrire_atomique(_suivi_run(), t)
    if os.path.ismount(S.DONNEES):
        try:
            S.ecrire_atomique(S._etat('voie.json'), t, 0o600)
        except OSError as ex:
            S.journal(f'progression non gardée : {ex}', 'warning')


def etape(d: dict, nom: str, **k):
    d['etape'] = nom
    d['etapes'].append({'nom': nom, 'ts': round(time.time(), 1)})
    d.update(k)
    _ecrire_suivi(d)
    S.journal(f'mise en service ({d["voie"] or "?"}) : {nom}')


def clore(d: dict, resultat: str, raison: str = ''):
    """resultat : reussie, repli (réussie par un redémarrage complet à la place), annulee (rien n'a bougé), retour
    (ancienne version reprise)."""
    d.update(resultat=resultat, raison=raison or d.get('raison'), fin=round(time.time(), 1))
    if d.get('coupure_debut'):
        d['coupure_s'] = round(d['fin'] - d['coupure_debut'], 1)
    d['etapes'].append({'nom': resultat, 'ts': d['fin']})
    d['etape'] = resultat
    _ecrire_suivi(d)
    if os.path.ismount(S.DONNEES):
        with contextlib.suppress(OSError):
            S.ecrire_atomique(S._etat('voies-historique.json'), json.dumps(historique()[-HISTORIQUE + 1:] + [d], ensure_ascii=False), 0o600)
    S.alerte('socle-voie', {'reussie': 'ok', 'annulee': 'warning'}.get(resultat, 'warning' if resultat == 'repli' else 'danger'),
             f'mise en service {d["cible"]["nom"]} {d["cible"]["version"]} : {resultat}' + (f' — {raison}' if raison else ''))


def _boot_id() -> str:
    return (S.lire('/proc/sys/kernel/random/boot_id', '') or '').strip()


# ============================================================================================== lancement
def activer(demandee: str | None = None, qui: str = '?') -> dict:
    """Décide, puis lance la mise en service dans une unité à part : elle survit à l'arrêt des services de l'appli. Verrou des
    mises à jour tenu : ni deux demandes à la fois, ni une demande pendant une écriture."""
    with S._verrou_maj(attendre=False) as pris:
        if not pris:
            raise _refus('une mise à jour ou une mise en service est déjà en cours')
        with _tenu():
            return _activer(demandee, qui)


def _activer(demandee: str | None, qui: str) -> dict:
    d = suivi()
    if d and d.get('resultat') == 'en_cours' and d.get('boot_id') == _boot_id() and \
            (d.get('etape') in ('bascule', 'redémarrage') or _systemctl('is-active', '--quiet', 'socle-voie.service') == 0):
        raise _refus('une mise en service est déjà en cours')
    r = decision(demandee)
    if not r['voie']:
        raise _refus(f'mise en service non lancée : {r["raison"]}')
    ident = f'{int(time.time())}-{os.urandom(3).hex()}'
    s = {'id': ident, 'voie': r['voie'], 'demandee': demandee, 'cible': r['cible'], 'ecartees': r['ecartees'], 'raison': r['raison'],
         'qui': re.sub(r'[^\w@.() -]', '_', str(qui))[:64], 'debut': round(time.time(), 1), 'boot_id': _boot_id(), 'etape': None,
         'etapes': [], 'resultat': 'en_cours', 'fin': None, 'coupure_debut': None, 'coupure_s': None}
    etape(s, 'demandée')
    p = S.run(['systemd-run', '--no-block', '--collect', '--unit=socle-voie', '--property=TimeoutStopSec=300',
               f'--property=ExecStopPost={sys.executable} {os.path.join(S.LIB, "socle.py")} voie-secours', sys.executable, os.path.join(S.LIB, 'socle.py'), 'voie-executer', ident], check=False)
    if p.returncode != 0:
        clore(s, 'annulee', 'lancement impossible')
        raise _refus('mise en service non lancée : unité systemd refusée')
    S.journal(f'mise en service demandée par {s["qui"]} : {s["cible"]["nom"]} {s["cible"]["version"]}, voie {r["voie"]}', 'notice')
    return s


def executer(ident: str) -> dict:
    """Travail de l'unité socle-voie. Tout est redécidé et revérifié ici ; une voie qui échoue mène au redémarrage complet,
    une image douteuse n'en déclenche aucun."""
    d = suivi()
    if not d or d.get('id') != ident or d.get('resultat') != 'en_cours':
        raise _refus('mise en service inconnue ou déjà terminée')
    with S._verrou_maj(), _tenu():                       # une écriture en cours : on attend sa fin
        try:
            c = cible()
            etape(d, 'vérification')
            with examiner(c) as x:
                r = decider(c, x, d['demandee'])
                d.update(voie=r['voie'], ecartees=r['ecartees'], raison=r['raison'], cible=r['cible'])
                if not r['voie']:
                    raise _refus(r['raison'])
                _verifier_nextroot_libre()
                d['avant'] = round(time.time(), 1)       # dès ici l'appli peut être fermée : « apres » lui est dû
                _ecrire_suivi(d)
                rc, texte = crochet('avant', r['voie'])
                if rc:
                    crochet('apres', r['voie'], 'annulee')
                    raise _refus(f'l\'appli n\'a pas pu se préparer : {texte or rc}')
                try:
                    {'services': _services, 'soft-reboot': _soft, 'kexec': _kexec, 'complet': _complet}[r['voie']](d, c, x)
                except Exception as ex:       # y compris une erreur imprévue : les services peuvent être arrêtés
                    S.journal(f'voie {d["voie"]} en échec : {ex} ; redémarrage complet', 'err')
                    d['repli'] = str(ex)[:300]
                    _complet(d, c, x)
        except S.SocleErreur as ex:
            clore(d, 'annulee', str(ex))
    return d


def secours() -> dict:
    """ExecStopPost= de l'unité : le travail a été tué (mémoire, signal) après le début de la coupure, les services de
    l'appli peuvent être arrêtés. Redémarrage complet, sauf si la machine s'arrête déjà."""
    d = _json(_suivi_run())
    if not d or d.get('resultat') != 'en_cours' or d.get('demandee_ts') or S.run(['systemctl', 'is-system-running'], check=False).stdout.strip() == 'stopping':
        return {'redemarrage': False}
    _rendre_essai(d)
    if not d.get('coupure_debut'):
        # l'appli tourne toujours : rien de préparé ne doit rester, sinon le prochain « systemctl reboot » le prendrait
        ident = d['id'].rsplit('-', 1)[-1]
        if re.fullmatch(r'[0-9a-f]{6}', ident):
            _demonter_suite(f'{S.RUN}-suite-{ident}', f'-{ident}')
        degager()
        clore(d, 'annulee', 'travail interrompu')
        crochet('apres', d.get('voie') or 'complet', 'annulee', delai=60)
        return {'redemarrage': False}
    d['repli'] = 'travail interrompu'
    return {'redemarrage': _complet(d)}


def _rendre_essai(d: dict):
    """La bascule n'a pas eu lieu : l'essai décompté d'avance est rendu, sinon la version serait dite épuisée sans avoir démarré."""
    r, k = d.get('rendre') or {}, S._couches()
    a, n = r.get('fichier') or '', r.get('neuf') or ''
    motif = r'socle_\d+\.\d+\.\d+\+\d+(-\d+)?\.efi'
    if a != n and re.fullmatch(motif, a) and re.fullmatch(motif, n) and a.split('+')[0] == n.split('+')[0] and \
            os.path.exists(f'{S.ESP}/EFI/Linux/{n}'):
        _renommer(n, a)
    es = k.essai_lire()
    if es and es['version'] == r.get('essai') and es['restants'] < (r.get('restants') or 0) <= k.ESSAIS:
        k.essai_ecrire(es['version'], int(r['restants']))


def _verifier_nextroot_libre():
    """Une racine préparée par quelqu'un d'autre serait prise par le prochain « systemctl reboot » (systemctl(1)) : jamais
    réutilisée, jamais silencieuse."""
    if os.path.lexists(NEXTROOT) and (os.path.islink(NEXTROOT) or os.path.ismount(NEXTROOT) or os.listdir(NEXTROOT)):
        S.alerte('socle-voie-nextroot', 'danger', f'{NEXTROOT} contient une racine que le socle n\'a pas préparée')
        raise _refus(f'{NEXTROOT} contient une racine que le socle n\'a pas préparée : rien n\'est fait')


# ============================================================================================== voie « complet »
def degager():
    """Rien de préparé ne doit détourner un redémarrage complet : /run/nextroot démonté, noyau chargé oublié."""
    if os.path.lexists(NEXTROOT):
        if os.path.ismount(NEXTROOT):
            S.run(['umount', '-R', '-l', NEXTROOT], check=False)
        with contextlib.suppress(OSError):
            os.unlink(NEXTROOT) if os.path.islink(NEXTROOT) else os.rmdir(NEXTROOT)
    if (S.lire('/sys/kernel/kexec_loaded', '0') or '0').strip() == '1':
        with contextlib.suppress(OSError):
            _kexec_file_load(-1, -1, b'', KEXEC_FILE_UNLOAD)


def _complet(d: dict, *_) -> bool:
    d['voie'] = 'complet'
    etape(d, 'redémarrage', coupure_debut=d.get('coupure_debut') or round(time.time(), 1))
    if S.redemarrer_complet() != 0:
        if d.get('unites'):                              # services arrêtés par une voie courte : mieux vaut les rendre
            _systemctl('start', *d['unites'])
        clore(d, 'annulee', 'redémarrage refusé par systemd')
        crochet('apres', 'complet', 'annulee', delai=60)
        return False
    _demandee(d)
    return True


def _demandee(d: dict):
    """Demande acceptée par systemd ou logind (qui peut la retarder) : « secours » ne la remplace plus."""
    d['demandee_ts'] = round(time.time(), 1)
    _ecrire_suivi(d)


# ============================================================================================== voie « services »
def _systemctl(*a: str, delai: int = 300) -> int:
    try:
        return S.run(['systemctl', *a], check=False, timeout=delai).returncode
    except subprocess.TimeoutExpired:
        return 124


def _relancer(durables: list[str], ponctuelles: list[str], delai: int = 300) -> int:
    """Code des services durables. Travaux ponctuels relancés sans attendre : « systemctl start » attend leur fin et rend leur échec, qui
    n'est pas celui de la version."""
    rc = _systemctl('start', *durables, delai=delai)
    if ponctuelles:
        _systemctl('start', '--no-block', *ponctuelles)
    return rc


def _sante(debut: float | None = None, guet: float | None = None) -> str:
    """Contrôle de santé, délai court : '' = saine, sinon la cause. `debut` : le démarrage des services entame ce délai (30 s
    laissées au moins)."""
    reste = None if debut is None else max(30.0, S.attente_sante(True) - (time.monotonic() - debut))
    try:
        return S.controle_sante(True, reste, guet)
    except OSError as ex:
        return f'contrôle de santé de l\'appli impossible : {ex}'


def _services(d: dict, c: dict, x: dict):
    k, rh = S._couches(), x['roothash']
    court = rh[:8]
    dm, nom = f'socle-appli-{court}', f'appli-chaud-{court}'
    rep = f'{S.RUN}/{nom}'
    declarees = _unites(S.app_conf())
    unites, actives, raison = _releve(declarees)
    if absentes := [u for u in declarees if u not in unites]:
        S.journal(f'voie « services » : {", ".join(absentes)}, dans SOCLE_SERVICES, n\'existe pas sur cette machine', 'warning')
    if raison:                                           # changé depuis la décision : rien n'est encore arrêté
        raise Echec(raison)
    d['unites'] = actives
    ponctuelles = [u for u in actives if _ponctuelle(u)]  # vu avant l'arrêt et avant le remplacement de /usr
    durables = [u for u in actives if u not in ponctuelles]
    ancien_etat = S.lire(f'{S.RUN}/etat', '') or ''
    monte, raison = False, ''
    data, hsh = _partition(S.uuid_de(rh[:32])), _partition(S.uuid_de(rh[32:]))
    etape(d, 'préparation')
    _fermer_dm(dm)
    os.makedirs(rep, exist_ok=True)
    S.run(['veritysetup', 'open', data, dm, hsh, rh, '--restart-on-corruption', '--shared'])
    S.run(['mount', '-t', 'squashfs', '-o', 'ro,nodev', f'/dev/mapper/{dm}', rep])
    try:
        etape(d, 'arrêt des services', coupure_debut=round(time.time(), 1))
        if _systemctl('stop', *unites):
            raise Echec('services de l\'appli non arrêtés')
        # même principe que systemd-sysext : une superposition en lecture seule posée sur /usr. /etc ne change pas.
        S.run(['mount', '-t', 'overlay', '-o', f'ro,nodev,lowerdir={rep}/usr:{k.SOCLE_BAS}/usr', 'socle-usr', USR])
        monte = True
        etape(d, 'démarrage des services')
        _relance_rapide(True)
        _systemctl('daemon-reload')
        debut, guet = time.monotonic(), time.time()
        # 124 : démarrage encore en cours au bout du délai ; le contrôle de santé, qui voit s'il avance, décide
        if _relancer(durables, ponctuelles, S.attente_sante(True)) not in (0, 124):
            raison = 'services de la nouvelle version non démarrés' + dernieres(principal(), guet)
        elif cause := _sante(debut, guet):
            raison = f'la nouvelle version ne répond pas : {cause}'
    except Exception:
        # la voie est en cause, pas la version : ses essais restent, le redémarrage complet l'essaiera
        if monte:
            S.run(['umount', '-l', USR], check=False)
        _relance_rapide(False)
        raise
    if _relance_rapide(False) and not raison:            # au retour, le « daemon-reload » qui suit suffit
        _systemctl('daemon-reload')
    if not raison:
        _reecrire_etat(ancien_etat, {'appli_version': c['version'], 'appli_roothash': rh, 'appli_partition': data, 'appli_verity': hsh,
                                     'appli_origine': 'chaud', 'appli_dossier': nom, 'dm_appli': dm})
        k.essai_ecrire(c['version'])                     # essais gardés : le démarrage suivant la valide, ou revient à l'ancienne
        crochet('apres', 'services', 'reussie')
        clore(d, 'reussie')
        return
    # retour : l'ancienne image n'a pas bougé, elle est dessous
    etape(d, 'retour à la version précédente')
    _systemctl('stop', *unites)
    S.run(['umount', '-l', USR], check=False)
    _systemctl('daemon-reload')
    S.run(['umount', '-l', rep], check=False)
    _fermer_dm(dm)
    k.essai_fermer(raison)
    if _relancer(durables, ponctuelles) or _sante():
        raise Echec(f'{raison} ; ancienne version non repartie')
    crochet('apres', 'services', 'retour')
    clore(d, 'retour', raison)


def _reecrire_etat(texte: str, neuf: dict):
    lignes = [l for l in texte.splitlines() if l.split('=', 1)[0] not in neuf]
    S.ecrire_atomique(f'{S.RUN}/etat', '\n'.join(lignes + [f'{a}={b}' for a, b in neuf.items()]) + '\n')


# ============================================================================================== avant tout redémarrage court
def _sauver(d: dict):
    """Fait pendant que l'appli tourne encore : la sauvegarde de configuration ne rallonge pas la coupure."""
    etape(d, 'sauvegarde')
    S.fichiers_sauver()
    S.config_sauver('maj')
    d['cartes'] = _cartes()
    d['config_sauvee'] = round(time.time(), 1)
    _ecrire_suivi(d)


ATTENTE_CARTES = 60


def _cartes() -> list[str]:
    return sorted({x.get('permanente') or x['mac'] for x in S.cartes_reseau() if x['etat'] == 'UP' and x['mac']})


def cartes_perdues() -> list[str]:
    """Cartes réseau en service avant la bascule et absentes ou sans lien après une voie courte."""
    d = suivi()
    if voie_demarrage() == 'complet' or not d or d.get('resultat') != 'en_cours' or d.get('etape') != 'bascule':
        return []
    fin = time.monotonic() + ATTENTE_CARTES
    while (perdues := sorted(set(d['cartes']) - set(_cartes()))) and time.monotonic() < fin:
        time.sleep(1)                                    # un lien met parfois plusieurs secondes à revenir
    return perdues


def resynchroniser():
    """ExecStop= de socle-config-arret, pendant un soft-reboot : fichiers d'identité changés depuis la préparation (clé
    Kerberos renouvelée…) reportés dans la racine préparée, sinon l'ancienne copie reviendrait et écraserait la bonne."""
    d = _json(_suivi_run())
    if not d or d.get('resultat') != 'en_cours' or d.get('etape') != 'bascule' or d.get('voie') != 'soft-reboot' or not os.path.ismount(NEXTROOT):
        return
    S.fichiers_sauver()
    for f in _liste(S.app_conf().get('SOCLE_FICHIERS', '')):
        if f.startswith('/') and '..' not in f and os.path.isfile(f) and not os.path.islink(f):
            os.makedirs(os.path.dirname(NEXTROOT + f), exist_ok=True)
            S.run(['cp', '-a', '--', f, NEXTROOT + f], check=False)


def config_deja_sauvee() -> bool:
    """ExecStop= de socle-config-arret : déjà fait par la mise en service en cours."""
    d = _json(_suivi_run())
    return bool(d and d.get('resultat') == 'en_cours' and d.get('config_sauvee') and time.time() - d['config_sauvee'] < 900)


# ============================================================================================== voie « soft-reboot »
def _montages(prefixe: str) -> dict[str, dict]:
    """Montages dont le point est sous « prefixe » (le dernier posé sur un point l'emporte)."""
    out = {}
    for l in (S.lire('/proc/self/mountinfo', '') or '').splitlines():
        a, _, b = l.partition(' - ')
        g, dr = a.split(), b.split()
        if len(g) > 5 and len(dr) > 2 and (g[4] == prefixe or g[4].startswith(prefixe + '/')):
            out[g[4]] = {'type': dr[0], 'source': dr[1], 'options': dr[2].split(',')}
    return out


def _demonter_suite(suite: str, dm: str):
    if os.path.ismount(NEXTROOT):
        S.run(['umount', '-R', '-l', NEXTROOT], check=False)
    with contextlib.suppress(OSError):
        os.rmdir(NEXTROOT)
    for p in sorted(_montages(suite), key=len, reverse=True):
        S.run(['umount', '-l', p], check=False)
    for n in ('root', 'appli'):
        _fermer_dm(f'socle-{n}{dm}')
    if not _montages(suite):                             # jamais d'effacement à travers un montage resté en place
        shutil.rmtree(suite, ignore_errors=True)


def controler_suite(suite: str, dm: str, rh_socle: str, rh_appli: str, version: str):
    """La racine préparée est exactement celle demandée : deux images, sous dm-verity avec les bonnes empreintes, et rien
    d'autre dessous. Refait juste avant la bascule."""
    m = _montages(NEXTROOT)
    r = m.get(NEXTROOT)
    bas = next((o[9:] for o in r['options'] if o.startswith('lowerdir=')), '') if r else ''
    if not r or r['type'] != 'overlay' or bas != f'{suite}/appli:{suite}/lower':
        raise Echec('racine préparée différente de celle attendue')
    for n, rh in (('root', rh_socle), ('appli', rh_appli)):
        t = S.run(['dmsetup', 'table', f'socle-{n}{dm}'], check=False).stdout
        src = m.get(f'{NEXTROOT}/run/socle/{"lower" if n == "root" else "appli"}', {}).get('source')
        if ' verity ' not in t or rh not in t.split() or src != f'/dev/mapper/socle-{n}{dm}':
            raise Echec('image préparée sans la vérification attendue (dm-verity)')
    permis = [NEXTROOT, f'{NEXTROOT}/efi', f'{NEXTROOT}/run', f'{NEXTROOT}/run/socle', f'{NEXTROOT}/var/lib/socle/donnees'] + \
        [f'{NEXTROOT}{p}' for p in _liste(_conf_de(NEXTROOT).get('SOCLE_PERSISTE', ''))] + \
        [f'{NEXTROOT}/run/socle/{n}' for n in ('lower', 'appli', 'rw', 'conf')]
    hors = sorted(set(m) - set(permis))
    if hors:
        raise Echec(f'montage inattendu dans la racine préparée : {hors[0]}')
    e = dict(l.split('=', 1) for l in (S.lire(f'{suite}/etat', '') or '').splitlines() if '=' in l)
    if e.get('appli_version') != version or e.get('appli_roothash') != rh_appli or e.get('roothash') != rh_socle:
        raise Echec('racine préparée avec une autre version que celle demandée')


def _soft(d: dict, c: dict, x: dict):
    k, e = S._couches(), S.etat_initramfs()
    ident = d['id'].rsplit('-', 1)[-1]
    suite, dm = f'{S.RUN}-suite-{ident}', f'-{ident}'
    courante = _fichier_en_service()
    fichier = c['fichier'] if c['couche'] == 'socle' else courante
    uki = x.get('uki') or uki_lire(courante)
    source = x['racine'] if c['couche'] == 'socle' else k.SOCLE_BAS
    noyau = _entree_noyau()
    _sauver(d)
    etape(d, 'préparation de la nouvelle racine')
    neuf = _decompter_note(d, fichier) if c['couche'] == 'socle' else _decompter_note(d, None) or fichier
    try:
        os.makedirs(suite, mode=0o755)
        S.ecrire_atomique(f'{suite}/ligne', uki['ligne'] + '\n')
        S.ecrire_atomique(f'{suite}/liaison', ''.join(f'{a}={e[a]}\n' for a in
                                                      ('donnees_lie', 'donnees_jeton', 'donnees_candidats', 'fsck_donnees') if a in e)
                          + (f'noyau_kexec={S.etat_initramfs().get("noyau_kexec") or e.get("entree")}\n'
                             if voie_demarrage() == 'kexec' or e.get('noyau_kexec') else ''))
        env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'SOCLE_ENTREE': neuf, 'SOCLE_ENTREE_NOYAU': noyau,
               'SOCLE_SUITE_CONF': e.get('conf', ''), 'SOCLE_SUITE_DONNEES': e.get('donnees', ''), 'SOCLE_RACINE': NEXTROOT}
        p = subprocess.run(['/bin/sh', f'{source}/usr/lib/socle-immuable/socle-suite',
                            f'{source}/usr/share/initramfs-tools/scripts', suite, dm, f'{suite}/ligne', f'{suite}/liaison'],
                           env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=1800)
        if p.returncode != 0:
            raise Echec(f'nouvelle racine non préparée : {(p.stderr or p.stdout).strip()[-200:]}')
        rh_appli = x['roothash'] if c['couche'] == 'appli' else e.get('appli_roothash', '')
        controler_suite(suite, dm, uki['roothash'], rh_appli, c['paire'][1])
        # rien n'est rétabli après cette ligne : le démarrage suivant conclut
        etape(d, 'bascule', suite=os.path.basename(suite), coupure_debut=round(time.time(), 1))
        shutil.copyfile(_suivi_run(), f'{suite}/voie.json')
        controler_suite(suite, dm, uki['roothash'], rh_appli, c['paire'][1])
        if S._acces().ouvert_depuis_demarrage() or _restes_run():
            raise Echec('accès système ouvert ou réglages posés dans /run pendant la préparation')
        _relance_rapide(True)
        if _systemctl('soft-reboot', delai=60):
            raise Echec('systemd a refusé le redémarrage sans noyau')
        _demandee(d)
    except BaseException:
        _relance_rapide(False)
        _demonter_suite(suite, dm)
        _rendre_essai(d)
        raise


# ============================================================================================== voie « kexec »
def _kexec_file_load(fd_noyau: int, fd_initrd: int, ligne: bytes, drapeaux: int = 0):
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    r = libc.syscall(ctypes.c_long(SYS_KEXEC_FILE_LOAD[os.uname().machine]), ctypes.c_int(fd_noyau), ctypes.c_int(fd_initrd),
                     ctypes.c_ulong(len(ligne) + 1 if ligne else 0), ctypes.c_char_p(ligne if ligne else None), ctypes.c_ulong(drapeaux))
    if r != 0:
        n = ctypes.get_errno()
        raise OSError(n, os.strerror(n))


def _memfd(nom: str, octets: bytes) -> int:
    fd = os.memfd_create(nom, os.MFD_CLOEXEC)
    v = memoryview(octets)
    while v:
        v = v[os.write(fd, v):]
    os.lseek(fd, 0, os.SEEK_SET)
    return fd


def _charger_noyau(uki: dict, fichier: str):
    """Noyau, initrd et ligne de commande pris dans les octets vérifiés. Le noyau contrôle au mieux la signature du seul
    noyau : l'initrd et la ligne de commande ne sont couverts que par l'empreinte signée de l'UKI (uki_lire)."""
    ligne = f'{uki["ligne"]} {_ajout_kexec(fichier)}'.encode()
    if len(ligne) > LIGNE_MAX:
        raise Echec('ligne de commande du noyau trop longue')
    a = b = -1
    try:
        a, b = _memfd('socle-noyau', uki['linux']), _memfd('socle-initrd', uki['initrd'])
        _kexec_file_load(a, b, ligne)
    except OSError as ex:
        raise Echec(f'nouveau noyau refusé par le noyau en service : {ex.strerror}') from None
    finally:
        for fd in (a, b):
            if fd >= 0:
                os.close(fd)


def _kexec(d: dict, c: dict, x: dict):
    fichier = c['fichier'] if c['couche'] == 'socle' else _fichier_en_service()
    uki = x.get('uki') or uki_lire(fichier)
    _sauver(d)
    etape(d, 'chargement du nouveau noyau')
    neuf = _decompter_note(d, fichier) if c['couche'] == 'socle' else fichier
    try:
        # noté AVANT : une machine qui se fige ici et qu'on rallume ne reprendra pas cette voie d'elle-même
        _noter_kexec('echec')
        _charger_noyau(uki, neuf)
        etape(d, 'bascule', coupure_debut=round(time.time(), 1))
        if _systemctl('kexec', delai=60):
            raise Echec('systemd a refusé la relance du noyau')
        _demandee(d)
    except BaseException:
        with contextlib.suppress(OSError):
            _kexec_file_load(-1, -1, b'', KEXEC_FILE_UNLOAD)
        _rendre_essai(d)
        raise


def _noter_kexec(resultat: str | None):
    if not os.path.ismount(S.DONNEES):
        return
    m = _memoire()
    if resultat:
        m[_materiel()['id']] = resultat
    else:
        m.pop(_materiel()['id'], None)
    with contextlib.suppress(OSError):
        S.ecrire_atomique(S._etat('voies-kexec.json'), json.dumps(m), 0o600)


def oublier_kexec() -> dict:
    _noter_kexec(None)
    return {'materiel': _materiel()['id'], 'kexec': 'à essayer'}


# ============================================================================================== démarrage suivant
def valider():
    """Démarrage déclaré sain. Sans chargeur, l'entrée n'est pas « bénie » : elle garde deux essais et sa marque, le
    prochain redémarrage complet la prouvera (ou reviendra à la précédente)."""
    v = S.os_release().get('IMAGE_VERSION', '')
    f = entree_courante()
    if f is None:
        S._couches()._effacer(_marque())
    elif '+' in f and os.path.exists(f'{S.ESP}/EFI/Linux/{f}'):
        S._couches()._ecrire_esp(_marque(), v + '\n')
        _renommer(f, f'{f.split("+")[0]}+{S._couches().ESSAIS}.efi')
        S.journal(f'socle {v} validé sans passer par le chargeur : ses essais restent jusqu\'au prochain redémarrage complet')
    if _relance_rapide(False):
        _systemctl('daemon-reload')
    arrivee_kexec()
    _fermer_anciens()
    finir()


def _fermer_anciens():
    """Images de l'ancienne racine : fermées dès que plus rien ne les lit."""
    e = S.etat_initramfs()
    garde = {e.get('dm_systeme', 'socle-root'), e.get('dm_appli', 'socle-appli')}
    if e.get('appli_origine') == 'chaud':
        return                                           # la racine lit encore l'image de départ
    for l in S.run(['dmsetup', 'ls', '--target', 'verity'], check=False).stdout.splitlines():
        n = l.split()[0] if l.split() else ''
        if re.fullmatch(r'socle-(root|appli)(-[0-9a-f]+)?', n) and n not in garde:
            S.run(['dmsetup', 'remove', '--deferred', n], check=False)


def finir():
    """Termine le suivi laissé par la mise en service : voie réellement prise, version réellement en service."""
    d = suivi()
    if not d or d.get('resultat') != 'en_cours' or d.get('etape') not in ('bascule', 'redémarrage'):
        if d and d.get('resultat') == 'en_cours' and d.get('boot_id') != _boot_id():
            clore(d, 'repli' if _arrivee(d) else 'annulee', 'interrompue avant la bascule (coupure ou redémarrage)')
        return
    prise = voie_demarrage()
    if not _arrivee(d):
        res, raison = 'retour', 'nouvelle version non validée, version précédente reprise' + cause_panne(*_cible_paire(d))
    elif prise != d['voie'] or d.get('repli'):
        res, raison = 'repli', d.get('repli') or f'voie {d["voie"]} non aboutie, redémarrage complet à la place'
    else:
        res, raison = 'reussie', ''
    d['voie_prise'] = prise
    crochet('apres', prise, res)
    clore(d, res, raison)


def _cible_paire(d: dict) -> list[str]:
    p = str((d.get('cible') or {}).get('paire') or '').split(':')
    return p if len(p) == 2 else ['?', '?']


def _arrivee(d: dict) -> bool:
    return ':'.join(S._couches().paire_en_service()) == d.get('cible', {}).get('paire')


def arrivee_kexec():
    """Démarrage sain après kexec, cartes réseau revenues : la voie marche sur ce matériel."""
    if voie_demarrage() == 'kexec':
        _noter_kexec('ok')


def bascule_manquee() -> bool:
    """soft-reboot demandé mais systemd a gardé l'ancienne racine (switch_root en échec : il continue dessus)."""
    d = _json(_suivi_run())
    return bool(d and d.get('resultat') == 'en_cours' and d.get('etape') == 'bascule' and d.get('voie') == 'soft-reboot'
                and d.get('boot_id') == _boot_id() and S.etat_initramfs().get('suite') != d.get('suite'))


# ============================================================================================== intégrité, état
def integrite(c):
    """Bascule préparée par quelqu'un d'autre : elle serait prise par le prochain « systemctl reboot » ordinaire."""
    if _systemctl('is-active', '--quiet', 'socle-voie.service') == 0:
        return                                           # préparée par le socle, en ce moment même
    ecarts = []
    if os.path.lexists(NEXTROOT) and (os.path.islink(NEXTROOT) or os.path.ismount(NEXTROOT) or os.listdir(NEXTROOT)):
        ecarts.append(NEXTROOT)
    if (S.lire('/sys/kernel/kexec_loaded', '0') or '0').strip() == '1':
        ecarts.append('noyau chargé (kexec)')
    chaud = S.etat_initramfs().get('appli_origine') == 'chaud'
    if (USR in _montages(USR)) != chaud:
        ecarts.append(f'montage sur {USR}')
    c('bascule préparée', not ecarts, 'aucune' if not ecarts else 'hors du socle : ' + ', '.join(ecarts))


def etat() -> dict:
    """Pour la page « Système immuable ». Rapide (aucune image relue) : la décision détaillée est « decision() »."""
    try:
        c = cible()
        att = {'couche': c['couche'], 'nom': c['nom'], 'de': c['de'], 'version': c['version'], 'paire': ':'.join(c['paire'])}
    except S.SocleErreur:
        att = None
    conf = S.app_conf()
    return {'attente': att, 'demarrage': voie_demarrage(), 'suivi': suivi(), 'historique': historique()[-10:],
            'permises': [v for v in VOIES if v == 'complet' or (v in _liste(conf.get('SOCLE_VOIES', '')) and conf.get('SOCLE_VOIE_PRETE'))],
            'reglages': S.reglages()['voies'], 'a_prouver': a_chaud() or None,
            'kexec_materiel': _memoire().get(_materiel()['id'])}
