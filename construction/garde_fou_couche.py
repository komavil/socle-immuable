#!/usr/bin/python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Socle « OS immuable » — garde-fou de construction de l'image d'une appli.

L'image d'une appli est la DIFFÉRENCE obtenue en installant le produit par-dessus l'image du socle (overlay : socle
en bas, dossier vide en haut ; ce que le dossier du haut a reçu est l'image de l'appli, « la couche »). Ce script lit ce dossier et refuse la
construction si la couche ferait autre chose qu'AJOUTER des fichiers au socle :

  - suppression d'un fichier du socle (marque d'effacement de l'overlay) ou dossier du socle remplacé en bloc ;
  - fichier du socle modifié, sauf s'il est inscrit sur la liste « repris » du produit : son empreinte d'origine est
    alors écrite dans le manifeste, et le démarrage refuse la couche si le socle a changé ce fichier depuis ;
  - droits ou propriétaire d'un dossier du socle changés ;
  - compte ou groupe ajouté sans déclaration à identifiant fixe dans usr/lib/sysusers.d de la couche ;
  - paquet Debian du socle changé de version, ou paquet ajouté dont le paquet source est déjà dans le socle (un paquet
    source vit entièrement dans une seule couche) ;
  - unité de SOCLE_SERVICES (app.conf) absente des deux images : la voie « services » l'ignorerait, et le service mal nommé garderait
    l'ancien code après une mise en service dite réussie ;
  - configuration signée mal ordonnée : unité qui l'applique lancée sans attendre le menu de démarrage (socle-config-choix.service), service
    principal arrêté après la dernière lecture des réglages (socle-config-arret.service), ou crochet de configuration ou de console absent ;
  - chemin ou programme cité sans « - » par une unité de la couche et absent des deux images : systemd refuserait de lancer le service.

Les fichiers que plusieurs paquets alimentent et que l'initramfs refait au démarrage (comptes, cache de l'éditeur de
liens) et les restes de l'installation (caches, journaux, base dpkg, index apt) sont retirés de la couche.

Index des modules du noyau (usr/lib/modules/<noyau>/modules.*) : refait par l'étape « modules » de la construction, il
remplace celui du socle ; accepté pour les noyaux de --noyaux seulement (l'image exige alors ce noyau exact).

Usage : garde_fou_couche.py --haut DIR --bas DIR --app NOM [--repris FICHIER] [--paquets-bas F --paquets-fusion F]
                            [--bas-precedent DIR] [--noyaux FICHIER]
                            --exclusions SORTIE --manifeste-repris SORTIE --rapport SORTIE
  --paquets-* : sorties de « dpkg-query -W -f '${Package} ${source:Package} ${Version} ${source:Version}\\n' » (socle seul, socle + couche)
  --bas-precedent : image du socle précédent, sur lequel l'appli doit aussi tourner : l'empreinte de chaque fichier
  repris y est relevée en plus
Code de retour : 0 = couche acceptable, 1 = refus (raisons sur la sortie d'erreur et dans le rapport).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import stat
import sys

# refaits au démarrage par l'initramfs (scripts/socle, socle_regenerer) : jamais dans une couche
REGENERES = ('etc/passwd', 'etc/group', 'etc/shadow', 'etc/gshadow', 'etc/subuid', 'etc/subgid', 'etc/ld.so.cache')
# restes de l'installation : retirés de la couche (fichiers et sous-arbres)
JETES_FICHIERS = ('etc/passwd-', 'etc/group-', 'etc/shadow-', 'etc/gshadow-', 'etc/subuid-', 'etc/subgid-',
                  'etc/.pwd.lock', 'usr/sbin/policy-rc.d')
# boot : l'initramfs et le noyau sont ceux de l'UKI du socle, celui qu'un paquet régénère à l'installation ne sert pas ;
# var/lib/pam : état de pam-auth-update, sans usage en service (les fichiers etc/pam.d/common-*, eux, se « reprennent »)
JETES_ARBRES = ('boot', 'var/lib/pam', 'var/cache', 'var/log', 'var/lib/apt', 'var/lib/dpkg', 'var/lib/systemd', 'var/lib/ucf', 'var/tmp',
                'tmp', 'run', 'proc', 'sys', 'dev', 'root')
# Ajouts qui changent un fichier du socle sans le toucher (priorité de /etc sur /usr, de /usr/local/bin sur /usr/bin,
# bibliothèque préchargée…). Jamais permis : ce qui neutralise les contrôles du socle.
INTERDITS_RE = re.compile(r'^(usr/lib/socle-immuable/(?!app\.conf$|couches/)|etc/ld\.so\.preload$|usr/local/|(usr/lib|etc)/systemd/system-environment-generators/'
                          r'|(usr/lib|etc)/systemd/import-pubring\.gpg$|(usr/lib|etc)/systemd/system/(service|timer|socket|mount|target)\.d/'
                          r'|.*/(site|user)customize\.py$)')
# À déclarer un par un dans la liste « repris » du produit, précédés de « + » : droits élevés, authentification, générateurs
# d'unités (nfs-common, netplan et zfsutils-linux en livrent : lancés en root avant toute unité)
SENSIBLES_RE = re.compile(r'^((usr/lib|etc)/(sudoers\.d|pam\.d|udev/rules\.d|ld\.so\.conf\.d|systemd/system-generators)/.*|etc/profile\.d/.*|.*\.pth)$')
GENERATEUR_RE = re.compile(r'^(?:etc|usr/lib)/systemd/system-generators/([^/]+)$')
UNITE_RE = re.compile(r'^(?:etc|usr/lib)/systemd/system/([^/]+?)(?:\.d/[^/]+)?$')
INDEX_MODULES_RE = re.compile(r'^usr/lib/modules/([^/]+)/modules\.[a-z.]+$')
CHEMIN_RE = re.compile(r'^[A-Za-z0-9._+/@:,~=%\[\]-]+$')
REPRIS_RE = re.compile(r'^/[A-Za-z0-9._+/-]+$')


def sha256(p: str) -> str:
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def est_effacement(st: os.stat_result) -> bool:
    """Marque d'effacement d'overlayfs : périphérique caractère 0:0."""
    return stat.S_ISCHR(st.st_mode) and st.st_rdev == 0


def est_opaque(p: str) -> bool:
    for nom in ('trusted.overlay.opaque', 'user.overlay.opaque'):
        try:
            if os.getxattr(p, nom, follow_symlinks=False) in (b'y', b'x'):
                return True
        except OSError:
            pass
    return False


def dans(rel: str, arbres) -> bool:
    return any(rel == a or rel.startswith(a + '/') for a in arbres)


def comptes(texte: str) -> dict:
    """passwd ou group → {nom: identifiant numérique}"""
    out = {}
    for l in texte.splitlines():
        c = l.split(':')
        if len(c) >= 3 and c[2].isdigit():
            out[c[0]] = int(c[2])
    return out


SANS_GROUPE = 65534   # nogroup


def sysusers(haut: str) -> tuple[dict, dict, dict]:
    """Déclarations à identifiant fixe de la couche : ({utilisateur: uid}, {groupe: gid}, {utilisateur: gid principal}).

    « u nom uid:gid » ne crée aucun groupe (sysusers.d(5) : il doit exister ou être déclaré par une ligne « g ») ;
    « u nom uid » crée aussi le groupe du même nom."""
    us, gs, principaux = {}, {}, {}
    rep = os.path.join(haut, 'usr/lib/sysusers.d')
    if not os.path.isdir(rep):
        return us, gs, principaux
    for n in sorted(os.listdir(rep)):
        if not n.endswith('.conf'):
            continue
        for l in open(os.path.join(rep, n), encoding='utf-8', errors='replace').read().splitlines():
            c = l.split()
            if len(c) < 3 or c[0].startswith('#'):
                continue
            m = re.fullmatch(r'(\d+)(?::(\d+))?', c[2])
            if not m:
                continue
            if c[0] in ('u', 'u!'):
                us[c[1]] = int(m.group(1))
                if m.group(2):
                    principaux[c[1]] = int(m.group(2))
                else:
                    gs.setdefault(c[1], int(m.group(1)))
            elif c[0] == 'g':
                gs[c[1]] = int(m.group(1))
    return us, gs, principaux


def paquets(chemin: str) -> dict:
    out = {}
    for l in open(chemin, encoding='utf-8').read().splitlines():
        c = l.split()
        if len(c) == 4:
            out[c[0]] = (c[1], c[2], c[3])
    return out


def refus_services(haut: str, bas: str) -> list[str]:
    """SOCLE_SERVICES lu comme sur la machine (socle.py, app_conf : tous les mots de la ligne ; socle_voies.py, UNITE_RE)."""
    try:
        conf = open(os.path.join(haut, 'usr/lib/socle-immuable/app.conf'), encoding='utf-8').read()
    except FileNotFoundError:
        return []
    valeurs = re.findall(r'(?m)^\s*SOCLE_SERVICES=(.*)$', conf)
    try:
        noms = ' '.join(shlex.split(valeurs[-1])).split() if valeurs else []
    except ValueError:
        return ['app.conf : SOCLE_SERVICES illisible (guillemet non fermé)']
    out = []
    for u in noms:
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9@_.\\-]*\.(service|socket|target|timer|path)', u) or '@.' in u:
            out.append(f'app.conf : « {u} », dans SOCLE_SERVICES, n\'est pas un nom d\'unité')
        elif not any(os.path.lexists(os.path.join(r, d, f)) for r in (haut, bas) for d in
                     ('usr/lib/systemd/system', 'etc/systemd/system') for f in (u, re.sub(r'@.+\.', '@.', u))):
            out.append(f'app.conf : {u}, déclarée dans SOCLE_SERVICES, n\'est ni dans la couche ni dans le socle')
    return out


# où une couche pose ses unités, /etc d'abord (même priorité que systemd)
UNITES = ('etc/systemd/system', 'usr/lib/systemd/system')


def _unite(haut: str, nom: str) -> dict[str, list[str]]:
    """Clés d'une unité de la couche (tous les mots de chaque clé), fragments compris."""
    out: dict[str, list[str]] = {}
    fichiers = [f for d in UNITES for f in [os.path.join(haut, d, nom)] if os.path.isfile(f)][:1]   # /etc masque /usr/lib
    for d in UNITES:
        dd = os.path.join(haut, d, nom + '.d')
        if os.path.isdir(dd):
            fichiers += [os.path.join(dd, x) for x in sorted(os.listdir(dd)) if x.endswith('.conf')]
    for f in fichiers:
        if os.path.isfile(f):
            for l in open(f, encoding='utf-8', errors='replace'):
                k, s, v = l.partition('=')
                if s and not l.lstrip().startswith(('#', ';')):
                    out.setdefault(k.strip(), []).extend(v.split())
    return out


# crochets que toute appli déclare, et ce qui manque sans eux
CROCHETS_CONFIGURATION = {
    'SOCLE_CONFIG_REELLE': 'réglages en service jamais comparés à la configuration signée',
    'SOCLE_CONFIG_DESTINATION': 'configuration jamais copiée vers la destination de sauvegarde avant l\'arrêt',
    'SOCLE_CONFIG_APPLIQUER': 'configuration choisie appliquée par un redémarrage',
    'SOCLE_CONFIG_REVENIR': 'un retour à une ancienne configuration rendrait un accès retiré depuis',
    'SOCLE_CONSOLE': 'pas de console d\'administration sur l\'écran de la machine',
    'SOCLE_COUPURE': 'interface coupée sur une faille : pas de remise en service à la console',
    'SOCLE_REINITIALISER': 'pas de retour aux réglages d\'usine depuis la console'}
IMAGES_ECRAN = ('demarrage.png', 'accueil.png', 'nom.png', 'couleur.png')


def refus_configuration(haut: str) -> list[str]:
    """Ordre de la configuration signée : menu de démarrage, puis application ; à l'arrêt, service principal, puis lecture et copie."""
    try:
        conf = open(os.path.join(haut, 'usr/lib/socle-immuable/app.conf'), encoding='utf-8').read()
    except OSError:
        return []
    if not re.search(r'^SOCLE_APP=', conf, re.M):
        return []
    out = []
    for k, sans in CROCHETS_CONFIGURATION.items():
        if not re.search(rf'^{k}="?/[^\s"]+', conf, re.M):
            out.append(f'app.conf : {k} absent : {sans}')
    if not re.search(r'^SOCLE_COULEUR="?#[0-9a-fA-F]{6}"?\s*$', conf, re.M):
        out.append('app.conf : SOCLE_COULEUR absent (#rrvvbb, couleur de l\'appli à l\'écran de la machine)')
    if re.search(r'^SOCLE_COMPTE_MAINTENANCE=', conf, re.M):
        out.append('app.conf : SOCLE_COMPTE_MAINTENANCE n\'existe plus (accès système : compte root)')
    out += [f'usr/share/plymouth/themes/socle/{f} absent (outils/ecran-appli.py)' for f in IMAGES_ECRAN
            if not os.path.isfile(os.path.join(haut, 'usr/share/plymouth/themes/socle', f))]
    unites = {u for d in UNITES if os.path.isdir(os.path.join(haut, d)) for u in os.listdir(os.path.join(haut, d))
              if u.endswith('.service') and os.path.isfile(os.path.join(haut, d, u))}
    for u in sorted(unites):
        c = _unite(haut, u)
        if any(x in ('socle-config', 'socle-appliquer') for x in c.get('ExecStart', [])) and 'socle-config-choix.service' not in c.get('After', []):
            out.append(f'{u} : applique la configuration sans After=socle-config-choix.service (menu de démarrage)')
    s = re.search(r'^SOCLE_SERVICES="?([^\s"]+)', conf, re.M)
    if s and s[1].endswith('.service') and 'socle-config-arret.service' not in _unite(haut, s[1]).get('After', []):
        out.append(f'{s[1]} : After=socle-config-arret.service absent : des réglages changeraient après leur dernière lecture à l\'arrêt')
    return out


# options dont systemd exige que chaque chemin existe : sans « - », l'unité ne démarre pas (226/NAMESPACE ; systemd.exec(5))
CHEMINS_EXIGES = re.compile(r'^(ExecPaths|NoExecPaths|ReadOnlyPaths|ReadWritePaths|InaccessiblePaths|BindPaths|BindReadOnlyPaths|RootDirectory'
                            r'|WorkingDirectory)$')
EXEC = re.compile(r'^Exec(Start|StartPre|StartPost|Reload|Stop|StopPost|Condition)$')
# créés au démarrage, ou fournis par le noyau : invisibles à la construction
VOLATILS = re.compile(r'^/(run|proc|sys|dev|tmp|var|srv)(/|$)')


def _existe(chemin: str, racines: tuple[str, ...], sauts: int = 0) -> bool:
    """Chemin présent dans l'image (couche puis socle), liens suivis sans jamais sortir des racines."""
    fait = ''
    morceaux = [x for x in chemin.split('/') if x not in ('', '.')]
    for i, x in enumerate(morceaux):
        if x == '..':
            fait = os.path.dirname(fait)
            continue
        ici = next((p for r in racines for p in [os.path.join(r, fait.lstrip('/'), x)] if os.path.lexists(p)), None)
        if ici is None:
            return False
        if os.path.islink(ici):
            if sauts > 40:
                return False
            cible = os.readlink(ici)
            return _existe('/'.join([cible if cible.startswith('/') else f'{fait}/{cible}', *morceaux[i + 1:]]), racines, sauts + 1)
        fait += '/' + x
    return True


def refus_chemins(haut: str, bas: str) -> list[str]:
    """Chemins et programmes cités par les unités de la couche (fragments .d compris), absents de la couche et du socle."""
    out = []
    for d in UNITES:
        for rac, _, fichiers in os.walk(os.path.join(haut, d)):
            for f in fichiers:
                p = os.path.join(rac, f)
                if not f.endswith(('.service', '.conf')) or os.path.islink(p):
                    continue
                with open(p, encoding='utf-8', errors='replace') as x:
                    cles = re.findall(r'(?m)^(\w+)=(.*)$', x.read().replace('\\\n', ' '))
                propre = next((v.strip().lstrip('/') for k, v in cles if k == 'RootDirectory' and v.strip()), '')   # racine propre à l'unité
                for cle, v in cles:
                    for c in v.split()[:1 if EXEC.match(cle) else None] if EXEC.match(cle) or CHEMINS_EXIGES.match(cle) else ():
                        prefixe, c = re.fullmatch(r'"?([-+@:!|]*)([^:"]*).*', c).groups()
                        if '-' in prefixe or not c.startswith('/') or '%' in c or VOLATILS.match(c):
                            continue
                        r = '' if cle == 'RootDirectory' else propre
                        if not _existe(c, (os.path.join(haut, r), os.path.join(bas, r))):
                            out.append(f'{os.path.relpath(p, os.path.join(haut, d))} : {cle} cite {c}, absent de l\'image : le service ne démarrerait pas')
    return sorted(set(out))


def controler(haut: str, bas: str, repris: list[str], paquets_bas: dict | None = None,
              paquets_fusion: dict | None = None, bas_precedent: str | None = None, noyaux: list[str] | None = None) -> dict:
    refus: list[str] = []
    declares = {r[1:].lstrip('/') for r in repris if r.startswith('+')}
    repris = [r for r in repris if not r.startswith('+')]
    declares_vus: set[str] = set()
    st, sb = os.lstat(haut), os.lstat(bas)
    if (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid) != (stat.S_IMODE(sb.st_mode), sb.st_uid, sb.st_gid):
        refus.append(f'racine : droits {stat.S_IMODE(st.st_mode):o} {st.st_uid}:{st.st_gid} au lieu de {stat.S_IMODE(sb.st_mode):o} {sb.st_uid}:{sb.st_gid}')
    exclus: list[str] = []
    retires: list[str] = []
    repris_vus: dict[str, list[str]] = {}
    ajoutes = 0
    octets = 0
    for r in repris:
        if not REPRIS_RE.fullmatch(r) or '..' in r:
            refus.append(f'liste « repris » : chemin invalide {r!r}')
    for racine, dossiers, fichiers in os.walk(haut, topdown=True):
        relrac = os.path.relpath(racine, haut)
        relrac = '' if relrac == '.' else relrac
        garder = []
        for d in dossiers:
            rel = f'{relrac}/{d}' if relrac else d
            p = os.path.join(racine, d)
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                fichiers.append(d)
                continue
            if dans(rel, JETES_ARBRES):
                exclus.append(rel)
                retires.append(rel + '/')
                continue
            pb = os.path.join(bas, rel)
            if os.path.lexists(pb):
                sb = os.lstat(pb)
                if not stat.S_ISDIR(sb.st_mode):
                    refus.append(f'{rel} : fichier du socle remplacé par un dossier')
                elif est_opaque(p):
                    refus.append(f'{rel} : dossier du socle remplacé en bloc (supprimé puis recréé)')
                elif (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid) != (stat.S_IMODE(sb.st_mode), sb.st_uid, sb.st_gid):
                    refus.append(f'{rel} : droits ou propriétaire d\'un dossier du socle changés '
                                 f'({stat.S_IMODE(sb.st_mode):o} {sb.st_uid}:{sb.st_gid} → {stat.S_IMODE(st.st_mode):o} {st.st_uid}:{st.st_gid})')
            garder.append(d)
        dossiers[:] = garder
        for f in fichiers:
            rel = f'{relrac}/{f}' if relrac else f
            p = os.path.join(racine, f)
            st = os.lstat(p)
            if not CHEMIN_RE.fullmatch(rel):
                refus.append(f'{rel!r} : nom de fichier refusé (caractères)')
                continue
            if rel in REGENERES or rel in JETES_FICHIERS or dans(rel, JETES_ARBRES):
                exclus.append(rel)
                retires.append(rel)
                continue
            pb = os.path.join(bas, rel)
            if est_effacement(st):
                refus.append(f'{rel} : suppression d\'un fichier du socle (une couche n\'enlève rien)')
                continue
            if stat.S_ISCHR(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode):
                refus.append(f'{rel} : fichier spécial refusé dans une couche')
                continue
            m = UNITE_RE.fullmatch(rel)
            if INTERDITS_RE.match(rel):
                refus.append(f'{rel} : emplacement réservé au socle, ou qui changerait son comportement')
                continue
            g = GENERATEUR_RE.fullmatch(rel)
            if g and any(os.path.lexists(os.path.join(bas, d, g.group(1))) for d in
                         ('etc/systemd/system-generators', 'usr/lib/systemd/system-generators')):
                refus.append(f'{rel} : remplacerait un générateur du socle')
                continue
            if m and not os.path.lexists(pb) and any(os.path.lexists(os.path.join(bas, d, m.group(1))) for d in
                                                     ('etc/systemd/system', 'usr/lib/systemd/system')) and '/' + rel not in repris:
                if '+/' + rel not in {'+/' + x for x in declares}:
                    refus.append(f'{rel} : remplace ou complète l\'unité {m.group(1)} du socle (la déclarer : « +/{rel} »)')
                    continue
                declares_vus.add(rel)
            if not os.path.lexists(pb) and (SENSIBLES_RE.fullmatch(rel) or (stat.S_ISREG(st.st_mode) and st.st_mode & 0o6000)):
                if rel not in declares:
                    refus.append(f'{rel} : ajout sensible (droits élevés, authentification, chargement automatique) à déclarer '
                                 f'dans la liste « repris » du produit : « +/{rel} »')
                    continue
                declares_vus.add(rel)
            if not os.path.lexists(pb):
                ajoutes += 1
                octets += st.st_size if stat.S_ISREG(st.st_mode) else 0
                continue
            sb = os.lstat(pb)
            meme_meta = (st.st_mode, st.st_uid, st.st_gid) == (sb.st_mode, sb.st_uid, sb.st_gid)
            if stat.S_ISLNK(st.st_mode) and stat.S_ISLNK(sb.st_mode) and os.readlink(p) == os.readlink(pb):
                exclus.append(rel)          # recopié par l'overlay sans changement
                continue
            if stat.S_ISREG(st.st_mode) and stat.S_ISREG(sb.st_mode) and meme_meta and st.st_size == sb.st_size \
                    and sha256(p) == sha256(pb):
                exclus.append(rel)
                continue
            m = INDEX_MODULES_RE.fullmatch(rel)
            if m and m.group(1) in (noyaux or []) and stat.S_ISREG(st.st_mode) and stat.S_ISREG(sb.st_mode):
                octets += st.st_size
                continue
            if '/' + rel in repris:
                if not stat.S_ISREG(sb.st_mode) or not stat.S_ISREG(st.st_mode):
                    refus.append(f'{rel} : seul un fichier ordinaire peut être repris')
                    continue
                repris_vus['/' + rel] = [sha256(pb)]
                if bas_precedent:
                    pp = os.path.join(bas_precedent, rel)
                    if not os.path.isfile(pp) or os.path.islink(pp):
                        refus.append(f'{rel} : fichier repris absent du socle précédent')
                    elif sha256(pp) not in repris_vus['/' + rel]:
                        repris_vus['/' + rel].append(sha256(pp))
                octets += st.st_size
                continue
            refus.append(f'{rel} : fichier du socle modifié (l\'inscrire sur la liste « repris » du produit, ou le '
                         f'fournir autrement : fichier .d/, unité, lien)')
    for r in repris:
        if r not in repris_vus and REPRIS_RE.fullmatch(r):
            refus.append(f'liste « repris » : {r} n\'est pas modifié par la couche (ou absent du socle) — le retirer de la liste')
    for r in sorted(declares - declares_vus):
        refus.append(f'liste « repris » : +/{r} ne correspond à aucun ajout sensible — le retirer de la liste')
    # comptes : tout compte ajouté pendant l'installation doit être déclaré à identifiant fixe (sysusers.d de la couche)
    us, gs, principaux = sysusers(haut)
    for nom, gid in sorted(principaux.items()):
        # groupe principal choisi : un groupe de l'appli ou nogroup, jamais un groupe du socle (root, disk, sudo…)
        if gid != SANS_GROUPE and gid not in gs.values():
            refus.append(f'compte {nom} : groupe principal {gid} ni déclaré par la couche (ligne « g »), ni nogroup')
    for fichier, decl, quoi in (('etc/passwd', us, 'compte'), ('etc/group', gs, 'groupe')):
        ph, pb = os.path.join(haut, fichier), os.path.join(bas, fichier)
        base = comptes(open(pb, encoding='utf-8', errors='replace').read()) if os.path.isfile(pb) else {}
        if os.path.isfile(ph) and not os.path.islink(ph):
            for nom, ident in comptes(open(ph, encoding='utf-8', errors='replace').read()).items():
                if nom in base:
                    if base[nom] != ident:
                        refus.append(f'{quoi} {nom} : identifiant du socle changé ({base[nom]} → {ident})')
                    continue
                if decl.get(nom) != ident:
                    refus.append(f'{quoi} {nom} ({ident}) créé pendant l\'installation sans déclaration à identifiant '
                                 f'fixe dans usr/lib/sysusers.d de la couche')
        pris = {v: k for k, v in base.items()}
        for nom, ident in decl.items():
            if ident in pris and pris[ident] != nom:
                refus.append(f'{quoi} {nom} : identifiant {ident} déjà pris par « {pris[ident]} » dans le socle')
    refus += refus_services(haut, bas)
    refus += refus_configuration(haut)
    refus += refus_chemins(haut, bas)
    # paquets Debian
    nouveaux = {}
    if paquets_bas is not None and paquets_fusion is not None:
        sources_bas = {s for s, *_ in paquets_bas.values()}
        for nom, (src, ver, vsrc) in sorted(paquets_fusion.items()):
            if nom in paquets_bas:
                if paquets_bas[nom][1] != ver:
                    refus.append(f'paquet {nom} : version du socle changée par l\'installation de la couche '
                                 f'({paquets_bas[nom][1]} → {ver}) — reconstruire le socle d\'abord')
                continue
            nouveaux[nom] = (src, ver, vsrc)
            if src in sources_bas:
                refus.append(f'paquet {nom} : son paquet source « {src} » est déjà dans le socle (un paquet source vit '
                             f'dans une seule couche : mettre {nom} dans le socle)')
        for nom in paquets_bas:
            if nom not in paquets_fusion:
                refus.append(f'paquet {nom} : retiré du socle par l\'installation de la couche')
    return {'ok': not refus, 'refus': refus, 'exclusions': sorted(set(exclus)), 'retires': sorted(set(retires)),
            'repris': repris_vus, 'sensibles': sorted(declares_vus), 'fichiers_ajoutes': ajoutes, 'octets': octets,
            'paquets': {n: {'source': s, 'version': v, 'version_source': vs} for n, (s, v, vs) in nouveaux.items()}}


def main(argv: list[str]) -> int:
    a = argparse.ArgumentParser()
    a.add_argument('--haut', required=True)
    a.add_argument('--bas', required=True)
    a.add_argument('--app', required=True)
    a.add_argument('--repris')
    a.add_argument('--paquets-bas')
    a.add_argument('--paquets-fusion')
    a.add_argument('--bas-precedent')
    a.add_argument('--noyaux')
    a.add_argument('--exclusions', required=True)
    a.add_argument('--manifeste-repris', required=True)
    a.add_argument('--rapport', required=True)
    o = a.parse_args(argv)
    repris = []
    if o.repris:
        repris = [l.strip() for l in open(o.repris, encoding='utf-8').read().splitlines()
                  if l.strip() and not l.lstrip().startswith('#')]
    r = controler(o.haut, o.bas, repris, paquets(o.paquets_bas) if o.paquets_bas else None,
                  paquets(o.paquets_fusion) if o.paquets_fusion else None, o.bas_precedent,
                  open(o.noyaux, encoding='utf-8').read().split() if o.noyaux else [])
    with open(o.rapport, 'w', encoding='utf-8') as f:
        json.dump(r, f, ensure_ascii=False, indent=1)
    with open(o.exclusions, 'w', encoding='utf-8') as f:
        f.write(''.join(x + '\n' for x in r['exclusions']))
    with open(o.manifeste_repris, 'w', encoding='utf-8') as f:
        f.write(''.join(f'REPRIS={c}:{h}\n' for c, hs in sorted(r['repris'].items()) for h in hs))
    if not r['ok']:
        print(f'couche {o.app} REFUSÉE par le garde-fou de construction ({len(r["refus"])} raison(s)) :', file=sys.stderr)
        for x in r['refus']:
            print(f'  - {x}', file=sys.stderr)
        return 1
    print(f'garde-fou : couche {o.app} additive — {r["fichiers_ajoutes"]} fichiers ajoutés, {len(r["repris"])} repris, '
          f'{len(r["paquets"])} paquets, {len(r["retires"])} restes d\'installation retirés')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
