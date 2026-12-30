# SPDX-License-Identifier: AGPL-3.0-or-later
"""Socle « OS immuable » — appliance à deux images : le socle et l'appli.

Chargé par socle.py (même dossier) quand l'initramfs a démarré en deux images (/run/socle/etat : couches=2). Le socle
est une image commune à tous les produits ; l'appli (ksocle, code et paquets d'un produit) est une seconde image,
signée, sous dm-verity et en A/B, superposée au socle par l'initramfs (initramfs/socle-couches, qui applique au
démarrage les mêmes règles que ce module avant écriture).

Règles tenues ici :
  - l'image de l'appli ne s'écrit que si son manifeste est signé par LA clé du produit (clés publiques du socle en
    service : /usr/lib/socle-immuable/cles/<nom>.gpg), si son type et son nom sont ceux attendus, si elle accepte le
    socle en service, et si chaque bloc de l'image correspond à l'empreinte du manifeste ;
  - UNE SEULE IMAGE À LA FOIS : tant qu'une mise à jour (socle ou appli) attend son redémarrage ou sa validation,
    toute autre écriture est refusée ;
  - le retour arrière de l'appli est tenu par un fichier d'essai sur l'ESP (pendant, pour l'appli, du compteur d'essais
    que systemd-boot tient pour l'UKI du socle) : décompté par l'initramfs, effacé ici quand le démarrage est déclaré
    sain.

Le module socle est passé à l'initialisation (S) : ses fonctions (run, lire, journal…) restent remplaçables par les
tests.
"""
from __future__ import annotations

import calendar
import json
import os
import re
import shutil
import stat
import tempfile
import time
import urllib.request

S = None                                    # module socle (socle.py), posé par socle._couches()
ESSAIS = 2
MAN_MAX = 65536
MAN_LIGNE_RE = re.compile(r'^[A-Z_]{1,32}=[A-Za-z0-9._+:/-]*$')
NOM_RE = re.compile(r'^[a-z][a-z0-9-]{0,15}$')
RH_RE = re.compile(r'^[0-9a-f]{64}$')
VER_RE = re.compile(r'^(0|[1-9]\d{0,3})(\.(0|[1-9]\d{0,3})){2}$')                   # socle : x.y.z seulement
SUFFIXES = ('alpha', 'beta', 'rc')                    # appli : 0.0.1-alpha < 0.0.1-beta < 0.0.1-rc < 0.0.1
VER_APPLI_RE = re.compile(VER_RE.pattern[:-1] + r'(-(alpha|beta|rc))?$')
FORMES = {'socle': VER_RE, 'appli': VER_APPLI_RE}
# Architecture de la machine, au nom que systemd lui donne (extension-release, types de partition). Une image d'une autre architecture est
# refusée partout : manifeste signé de l'appli, liste signée des paires, socle.conf de l'image du socle.
ARCH = 'arm64' if os.uname().machine == 'aarch64' else 'x86-64'
# types de partition (UAPI Discoverable Partitions Specification) : « usr » et « usr-verity » de l'architecture
T_USR, T_USR_VERITY = {'x86-64': ('8484680C-9521-48C6-9C11-B0720656F69E', '77FF5F63-E7B6-4633-ACF4-1565B864C0E6'),
                       'arm64': ('B0E01050-EE5F-4390-949A-9101B17104E9', '6E11A4E7-FBCA-4DED-B9E9-E1A512BB664E')}[ARCH]
VIDE = '_appli_vide'                        # nom des partitions d'un emplacement libre de l'appli
SOCLE_BAS = '/run/socle/lower'              # image du socle en service, montée par l'initramfs


# ============================================================================================== état
def deux() -> bool:
    return S.etat_initramfs().get('couches') == '2'


def esp(*suite: str) -> str:
    return os.path.join(S.ESP, 'socle', 'couches', 'appli', *suite)


def produit() -> str:
    p = S.etat_initramfs().get('produit') or (S.lire(f'{S.ESP}/socle/produit', '') or '').strip()
    return p if NOM_RE.fullmatch(p or '') and p != 'socle' else ''


def num(v: str) -> tuple:
    n, _, s = v.partition('-')
    return (*map(int, n.split('.')), SUFFIXES.index(s) if s else len(SUFFIXES))


def socle_info(racine: str | None = None) -> dict:
    """Version, niveau et noyau d'une image de socle montée (défaut : celle en service)."""
    racine = racine or SOCLE_BAS
    osr = {}
    for l in (S.lire(f'{racine}/usr/lib/os-release', '') or '').splitlines():
        if '=' in l:
            k, v = l.split('=', 1)
            osr[k] = v.strip('"')
    try:
        noyaux = sorted(os.listdir(f'{racine}/usr/lib/modules'))
    except OSError:
        noyaux = []
    return {'version': osr.get('IMAGE_VERSION', ''), 'niveau': osr.get('SYSEXT_LEVEL', ''),
            'noyau': noyaux[-1] if noyaux else '', 'racine': racine,
            'arch': _conf(f'{racine}/usr/lib/socle-immuable/socle.conf').get('SOCLE_ARCHITECTURE') or 'x86-64'}       # absent : avant l'arm64


def actif_lire() -> str:
    v = (S.lire(esp('actif'), '') or '').strip()
    return v if VER_APPLI_RE.fullmatch(v) else ''


def essai_lire() -> dict | None:
    try:
        t = S.lire(esp('essai'))
    except ValueError:                                   # fichier abîmé : pas d'essai, comme l'initramfs
        return None
    if not t or len(t) > 256:
        return None
    d = dict(l.split('=', 1) for l in t.splitlines() if '=' in l)
    if not VER_APPLI_RE.fullmatch(d.get('VERSION', '')) or not re.fullmatch(r'\d', d.get('ESSAIS', '')):
        return None
    return {'version': d['VERSION'], 'restants': int(d['ESSAIS'])}


def _ecrire_esp(chemin: str, texte: str | bytes):
    os.makedirs(os.path.dirname(chemin), exist_ok=True)
    tmp = chemin + '.tmp'
    with open(tmp, 'wb') as f:
        f.write(texte.encode() if isinstance(texte, str) else texte)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, chemin)
    os.sync()


def essai_ecrire(version: str, restants: int = ESSAIS):
    _ecrire_esp(esp('essai'), f'VERSION={version}\nESSAIS={restants}\n')


def essai_reporter() -> list[str]:
    """Essai de l'appli reporté d'un démarrage (redémarrage « nettoyage » automatique) : la ligne REPORT=1 est retirée
    par l'initramfs, qui démarre la version en service sans décompter d'essai. Renvoie ce qui est reporté."""
    e = essai_lire()
    if not e or not e['restants'] or essai_chaud():
        return []
    _ecrire_esp(esp('essai'), f'VERSION={e["version"]}\nESSAIS={e["restants"]}\nREPORT=1\n')
    return [f'{produit() or "appli"} {e["version"]}']


def essai_non_reporte():
    """Report annulé : le redémarrage « nettoyage » n'a pas eu lieu, le prochain redémarrage essaiera bien l'image."""
    e = essai_lire()
    if e and re.search(r'(?m)^REPORT=1$', S.lire(esp('essai'), '') or ''):
        essai_ecrire(e['version'], e['restants'])


def _effacer(*chemins: str):
    for p in chemins:
        try:
            os.unlink(p)
        except OSError:
            pass
    os.sync()


def refus_lire() -> str | None:
    return (S.lire(esp('refus'), '') or '').strip()[:500] or None


def en_attente() -> list[str]:
    """Mises à jour qui attendent leur redémarrage ou leur validation : UKI du socle à l'essai, fichier d'essai de
    l'appli. Tant que cette liste n'est pas vide, aucune image ne s'écrit (une seule image à la fois)."""
    chaud = S._voies().a_chaud()             # socle en service, validé, que le chargeur n'a pas encore lancé : rien à attendre
    out = [f'socle {e["version"]}' for e in S.entrees()
           if not e['secours'] and e['essais_restants'] not in (None, 0) and e['version'] != chaud]
    e = essai_lire()
    if e and not essai_chaud():
        out.append(f'{produit() or "appli"} {e["version"]}')
    return out


# ============================================================================================== manifeste
# Clés répétables, une ligne par valeur acceptée : SYSEXT_LEVEL (niveau du socle), NOYAU (version exacte du noyau, si
# l'image porte des modules), REPRIS (fichier du socle remplacé par l'image, empreintes d'origine acceptées). Une image
# qui doit tourner sur le socle courant et sur le précédent porte les valeurs des deux.
def manifeste_analyser(texte: str) -> dict:
    if len(texte.encode()) > MAN_MAX:
        raise S.SocleErreur('manifeste trop grand')
    d, repris, niveaux, noyaux = {}, {}, [], []
    for l in texte.removesuffix('\n').split('\n'):           # comme l'initramfs : une ligne CRLF est refusée
        if not MAN_LIGNE_RE.fullmatch(l):
            raise S.SocleErreur('manifeste mal formé')
        k, v = l.split('=', 1)
        if k == 'REPRIS':
            m = re.fullmatch(r'(/[A-Za-z0-9._+/-]+):([0-9a-f]{64})', v)
            if not m or '..' in m.group(1):
                raise S.SocleErreur('manifeste : fichier repris invalide')
            repris.setdefault(m.group(1), []).append(m.group(2))
        elif k == 'NOYAU':
            noyaux.append(v)
        elif k == 'SYSEXT_LEVEL':
            niveaux.append(v)
        else:
            d.setdefault(k, v)
    return d | {'REPRIS': repris, 'NOYAU': noyaux, 'SYSEXT_LEVEL': niveaux}


def cles_socle() -> str:
    """Clés publiques lues dans l'image du socle elle-même, pas à travers l'image de l'appli posée dessus."""
    bas = f'{S.RUN}/lower/usr/lib/socle-immuable/cles'
    return bas if os.path.isdir(bas) else f'{S.LIB}/cles'


def signataire(chemin: str, sig: str, cles: str) -> str | None:
    """Nom dont la clé (dossier de clés du socle) a signé ce manifeste, ou None."""
    try:
        noms = sorted(os.listdir(cles))
    except OSError:
        return None
    for n in noms:
        if n.endswith('.gpg') and S.run(['gpgv', '--ignore-time-conflict', '--keyring', f'{cles}/{n}', sig, chemin], check=False).returncode == 0:
            return n[:-4]
    return None


def manifeste_verifie(chemin: str, sig: str, couche: str, attendu: str, version: str | None = None,
                      cles: str | None = None) -> dict:
    """Manifeste d'une image : signature de la clé de « attendu », type, nom, version, empreinte. Refus = SocleErreur
    (mêmes raisons, mêmes mots que l'initramfs)."""
    cles = cles or cles_socle()
    for p in (chemin, sig):
        try:
            st = os.lstat(p)
        except OSError:
            raise S.SocleErreur('manifeste ou signature absents') from None
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAN_MAX:
            raise S.SocleErreur('manifeste ou signature : fichier ordinaire de moins de 64 Kio attendu')
    cle = f'{cles}/{attendu}.gpg'
    if not attendu or not os.path.isfile(cle) or not os.path.getsize(cle):
        raise S.SocleErreur(f'« {attendu} » inconnu de ce socle (aucune clé de publication à ce nom)')
    if S.run(['gpgv', '--ignore-time-conflict', '--keyring', cle, sig, chemin], check=False).returncode != 0:
        autre = signataire(chemin, sig, cles)
        if autre:
            raise S.SocleErreur(f'image d\'une autre origine : manifeste signé par la clé de « {autre} », la clé de '
                                f'« {attendu} » est exigée ici')
        raise S.SocleErreur(f'signature refusée : le manifeste n\'est pas signé par la clé de publication de '
                            f'« {attendu} » (clé inconnue de ce socle, ou manifeste modifié)')
    m = manifeste_analyser(open(chemin, encoding='utf-8', errors='strict').read())
    if m.get('COUCHE') != couche:
        raise S.SocleErreur(f'image d\'un autre type : manifeste d\'une couche « {m.get("COUCHE") or "?"} », une couche '
                            f'« {couche} » est attendue à cet emplacement')
    if m.get('APP') != attendu:
        raise S.SocleErreur(f'image d\'une autre appli : manifeste de « {m.get("APP") or "?"} », cette machine attend '
                            f'« {attendu} »')
    if not FORMES[couche].fullmatch(m.get('VERSION', '')) or (version and m['VERSION'] != version):
        raise S.SocleErreur(f'manifeste de la version {m.get("VERSION") or "?"}' + (f', version {version} attendue' if version else ''))
    if not RH_RE.fullmatch(m.get('ROOTHASH', '')):
        raise S.SocleErreur('manifeste sans empreinte racine')
    return m


def compatible_versions(m: dict, socle: dict) -> str | None:
    """Règle de compatibilité sur ce qu'un socle déclare (version, niveau, noyau) : utilisable avant tout
    téléchargement, avec les lignes SOCLE de la liste des paires. Renvoie la raison du refus, ou None."""
    sv = socle.get('version', '')
    if not m['SYSEXT_LEVEL'] or '' in m['SYSEXT_LEVEL'] or socle.get('niveau') not in m['SYSEXT_LEVEL']:
        return (f'version incompatible : image faite pour un socle de niveau {" ou ".join(x or "?" for x in m["SYSEXT_LEVEL"]) or "?"}, ce socle '
                f'({sv}) est de niveau {socle.get("niveau") or "?"}')
    if m.get('ARCHITECTURE') != ARCH:
        return f'version incompatible : image pour l\'architecture {m.get("ARCHITECTURE") or "?"}, cette machine est {ARCH}'
    if socle.get('arch', ARCH) != ARCH:
        return f'version incompatible : socle pour l\'architecture {socle["arch"]}, cette machine est {ARCH}'
    smin, smax = m.get('SOCLE_MIN', ''), m.get('SOCLE_MAX', '')
    if not VER_RE.fullmatch(smin) or not VER_RE.fullmatch(smax) or not VER_RE.fullmatch(sv):
        return 'manifeste sans plage de versions du socle (SOCLE_MIN, SOCLE_MAX)'
    if not num(smin) <= num(sv) <= num(smax):
        return f'version incompatible : cette image accepte le socle de {smin} à {smax}, ce socle est en {sv}'
    if m['NOYAU'] and (not socle.get('noyau') or socle['noyau'] not in m['NOYAU']):
        return (f'version incompatible : modules de l\'image compilés pour le noyau {" ou ".join(m["NOYAU"])}, ce socle a le noyau '
                f'{socle.get("noyau") or "?"}')
    return None


def compatible(m: dict, socle: dict) -> str | None:
    """Règle de compatibilité complète avec une image de socle montée (socle_info) : versions, puis fichiers du socle
    repris par l'image. Mêmes contrôles, mêmes mots que couche_compatible de l'initramfs."""
    r = compatible_versions(m, socle)
    if r:
        return r
    for chemin, hs in sorted(m['REPRIS'].items()):
        p = socle['racine'] + chemin
        if not os.path.isfile(p) or S.sha256_fichier(p) not in hs:
            return f'version incompatible : le socle a changé {chemin}, que cette image remplace (image à reconstruire)'
    return None


def manifeste_en_service(version: str | None = None) -> dict:
    """Manifeste (vérifié) de la version en service de l'appli, ou d'une version installée, lu sur l'ESP."""
    n = produit()
    v = version or S.etat_initramfs().get('appli_version') or actif_lire()
    base = esp(f'{n}_{v}.manifeste')
    return manifeste_verifie(base, base + '.sig', 'appli', n, v)


# ============================================================================================== emplacements
def _numero(node: str) -> str:
    m = re.search(r'(\d+)$', node or '')
    if not m:
        raise S.SocleErreur(f'partition {node} : numéro illisible')
    return m.group(1)


def emplacements() -> list[dict]:
    """Les deux emplacements (image + arbre verity) de l'appli, reconnus au nom des partitions."""
    n = produit()
    try:
        parts = S.table_partitions()
    except Exception:
        return []
    rh = S.etat_initramfs().get('appli_roothash', '')
    servi = S.uuid_de(rh[:32]) if len(rh) == 64 else ''
    nom_re = re.compile(rf'{re.escape(n)}_(\d+\.\d+\.\d+(?:-(?:alpha|beta|rc))?)') if n else None
    verity: dict[str, list] = {}
    for p in parts:
        nm = p.get('name') or ''
        if (p.get('type') or '').upper() == T_USR_VERITY and nm.endswith('_verity'):
            verity.setdefault(nm[:-7], []).append(p)
    out = []
    for p in parts:
        nm = p.get('name') or ''
        m = nom_re.fullmatch(nm) if nom_re else None
        if (p.get('type') or '').upper() != T_USR or (nm != VIDE and not m):
            continue
        v = (verity.get(nm) or [None]).pop(0)
        out.append({'partition': p.get('node'), 'verity': v.get('node') if v else None, 'nom': nm,
                    'version': m.group(1) if m else None, 'vide': nm == VIDE,
                    'uuid': (p.get('uuid') or '').lower(), 'taille': p.get('size', 0) * 512,
                    'taille_verity': (v.get('size', 0) * 512) if v else 0,
                    'en_service': bool(servi) and (p.get('uuid') or '').lower() == servi})
    return out


def _entier(e: dict, cle: str) -> int | None:
    return int(e[cle]) if e.get(cle, '').isdigit() else None


def etat() -> dict:
    """État des deux images (page « Système immuable » : une ligne par image) et verdict de compatibilité."""
    e = S.etat_initramfs()
    osr = S.os_release()
    ent = [x for x in S.entrees() if not x['secours']]
    autres = sorted({x['version'] for x in ent if x['version'] != osr.get('IMAGE_VERSION') and x['essais_restants'] != 0},
                    key=S._cle_version)
    emp = emplacements()
    man = {}
    try:
        if e.get('appli_version'):
            man = manifeste_en_service()
    except S.SocleErreur:
        pass
    si = socle_info()
    lignes = [
        {'couche': 'socle', 'nom': 'socle', 'version': osr.get('IMAGE_VERSION'), 'roothash': e.get('roothash'),
         'partition': e.get('partition_systeme'), 'niveau': osr.get('SYSEXT_LEVEL'), 'noyau': si['noyau'] or None,
         'verification_s': _entier(e, 'verification_s'), 'essai': S.en_essai(),
         'autre_version': autres[-1] if autres else None},
        {'couche': 'appli', 'nom': produit() or None, 'version': e.get('appli_version') or None,
         'ksocle': man.get('KSOCLE') or None, 'roothash': e.get('appli_roothash') or None,
         'partition': e.get('appli_partition') or None, 'verification_s': _entier(e, 'appli_verification_s'),
         'origine': e.get('appli_origine') or None, 'actif': actif_lire() or None, 'essai': essai_lire(),
         'autre_version': next((x['version'] for x in emp if not x['en_service'] and x['version']), None),
         'refus': refus_lire(), 'refus_demarrage': e.get('appli_refus') or None, 'emplacements': emp,
         'socle_min': man.get('SOCLE_MIN'), 'socle_max': man.get('SOCLE_MAX'), 'noyaux': man.get('NOYAU', []),
         'repris': sorted(man.get('REPRIS', {}))}]
    liste = paires_installees()
    p = paire_en_service()
    return {'images': lignes, 'socle_seul': e.get('socle_seul') == '1', 'produit': produit() or None,
            'paire': ':'.join(p), 'paire_valide': bool(liste and p in liste['paires']),
            'support': support(p, liste),
            'paires': {'serie': liste['serie'], 'courante': ':'.join(liste['courante']),
                       'liste': [':'.join(t) for t in liste['paires']], 'publication': publication(liste)} if liste else None,
            'en_attente': en_attente(), 'compatibilite': compatibilite(),
            'regeneration_s': _entier(e, 'regeneration_s'), 'verrouillage_noyau': e.get('verrouillage') or None,
            'overlay_nfs_export': e.get('overlay_nfs_export') == '1'}


def compatibilite() -> dict:
    """Règle de compatibilité rejouée sur les images en service."""
    e = S.etat_initramfs()
    if e.get('socle_seul') == '1':
        return {'ok': False, 'detail': 'socle seul : aucune image d\'appli chargée'}
    si = socle_info()
    try:
        r = compatible(manifeste_en_service(), si)
    except S.SocleErreur as ex:
        r = str(ex)
    if r:
        return {'ok': False, 'detail': f'{produit()} : {r}'}
    return {'ok': True, 'detail': f'conforme (socle {si["version"]}, niveau {si["niveau"]} ; {produit()} {e.get("appli_version")})'}


# ============================================================================================== santé du démarrage
def sain_ok():
    """Démarrage déclaré sain : la version à l'essai de l'appli devient la version en service ; un essai qui n'a pas
    abouti (version refusée au démarrage, ou essais épuisés) est fermé et signalé."""
    es = essai_lire()
    if not es:
        _noter_versions()
        return
    n, servi = produit(), S.etat_initramfs().get('appli_version', '')
    if es['version'] != servi and S.etat_initramfs().get('appli_essai_reporte') == es['version']:
        S.journal(f'{n} {es["version"]} : essai reporté par un redémarrage « nettoyage », toujours en attente')
        return
    if es['version'] == servi:
        _ecrire_esp(esp('actif'), servi + '\n')
        _effacer(esp('essai'), esp('refus'))
        _noter_versions()
        S.journal(f'{n} {servi} validée (démarrage sain), version en service')
        S.alerte('socle-couche-appli', 'ok', f'{n} {servi} en service')
        return
    raison = refus_lire() or S.etat_initramfs().get('appli_refus')
    if not raison:
        raison = 'démarrage non sain' + S._voies().cause_panne(appli=es['version'])
        _ecrire_esp(esp('refus'), f'{time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())} {n} {es["version"]} : {raison}\n')
    _effacer(esp('essai'))
    S.journal(f'{n} {es["version"]} abandonnée, retour à {servi} — {raison}', 'err')
    S.alerte('socle-couche-appli', 'danger', f'{n} {es["version"]} refusée, retour à la version {servi} : {raison}')


def essai_fermer(raison: str):
    """Version à l'essai abandonnée sans redémarrage (remplacement à chaud raté) : l'ancienne reste en service."""
    es = essai_lire()
    if es:
        _ecrire_esp(esp('refus'), f'{time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())} {produit()} {es["version"]} : {raison}\n')
        _effacer(esp('essai'))


# Plus haute version validée de chaque image, gardée sur la partition de configuration : le démarrage accepte toute
# version bien signée, même ancienne ; revenir à une version plus basse sans l'avoir demandé (fichier « actif » ou UKI
# changés disque en main) se voit donc au contrôle d'intégrité.
def _versions() -> tuple[str, dict]:
    p, lus = f'{S.CONF}/versions.json', []
    for f in (p, f'{S.ETAT_SOCLE}/versions.json'):          # copie sur le disque de données : la plus haute version vaut
        try:
            d = json.loads(S._lire_ordinaire(f) or b'{}')
        except (ValueError, RecursionError):
            d = {}
        lus.append(d if isinstance(d, dict) else {})
    d, copie = lus
    haut = dict(d.get('max') or {}) if isinstance(d.get('max') or {}, dict) else {}
    for k, v in (copie.get('max') or {}).items() if isinstance(copie.get('max') or {}, dict) else ():
        if k in FORMES and FORMES[k].fullmatch(str(v)) and (not FORMES[k].fullmatch(str(haut.get(k, ''))) or num(v) > num(haut[k])):
            haut[k] = v
    return p, d | ({'max': haut} if haut else {})


def _noter_versions(retour: tuple | None = None):
    """Démarrage sain : versions en service notées si elles sont plus hautes. retour=(couche, version) : retour arrière
    demandé par un administrateur, noté avant le redémarrage."""
    if not os.path.ismount(S.CONF):
        return
    p, d = _versions()
    neuf = {k: v for k, v in d.items() if k in ('produit', 'max', 'retour')}
    neuf['produit'] = d.get('produit') or produit()
    haut = dict(d.get('max') or {})
    ret = dict(d.get('retour') or {})
    if retour:
        ret[retour[0]] = retour[1]
    else:
        for couche, v in zip(('socle', 'appli'), paire_en_service()):
            if couche == 'socle' and not S._voies().prouve():
                continue                                 # le chargeur peut encore ramener au précédent, sans écart
            if FORMES[couche].fullmatch(v) and (not FORMES[couche].fullmatch(str(haut.get(couche, ''))) or num(v) > num(haut[couche])):
                haut[couche] = v
            if v == haut.get(couche):
                ret.pop(couche, None)
    neuf |= {'max': haut, 'retour': ret}
    if neuf == d:
        return
    with S._verrou_config():
        try:
            S._remonter('rw')
            S.ecrire_atomique(p, json.dumps(neuf))
            os.sync()
        except (OSError, S.SocleErreur) as ex:
            S.journal(f'versions validées non notées : {ex}', 'warning')
        finally:
            S._remonter('ro')
    if os.path.ismount(S.DONNEES):
        try:
            S.ecrire_atomique(f'{S.ETAT_SOCLE}/versions.json', json.dumps(neuf), 0o600)
        except OSError as ex:
            S.journal(f'versions validées non notées : {ex}', 'warning')


def versions_ecart() -> str | None:
    """Image en service plus ancienne que la plus haute version validée, sans retour arrière demandé ; ou autre produit
    que celui installé. None si tout est normal."""
    _, d = _versions()
    if d.get('produit') and d['produit'] != produit():
        return f'produit « {produit()} » au lieu de « {d["produit"]} »'
    haut, ret = d.get('max') or {}, d.get('retour') or {}
    for couche, nom, v in zip(('socle', 'appli'), ('socle', produit()), paire_en_service()):
        h = str(haut.get(couche, ''))
        if FORMES[couche].fullmatch(h) and FORMES[couche].fullmatch(v) and num(v) < num(h) and ret.get(couche) != v:
            return f'{nom} {v} en service, plus ancien que la version {h} déjà validée, sans retour arrière demandé'
    return None


def essai_chaud() -> str | None:
    """Version de l'appli mise en service à chaud, saine, qu'aucun démarrage n'a encore prouvée : elle garde ses essais, et la
    version d'avant reste celle à laquelle un démarrage non sain revient."""
    es, e = essai_lire(), S.etat_initramfs()
    return es['version'] if es and e.get('appli_origine') == 'chaud' and es['version'] == e.get('appli_version') else None


def essai_en_cours() -> str | None:
    """Nom de l'appli si sa version à l'essai est celle qui tourne (démarrage non encore validé)."""
    es = essai_lire()
    return produit() if es and es['version'] == S.etat_initramfs().get('appli_version') and not essai_chaud() else None


# ============================================================================================== sources
def _conf(p: str) -> dict:
    out = {}
    for l in (S.lire(p, '') or '').splitlines():
        m = re.fullmatch(r'([A-Z_]+)=("?)([^"]*)\2', l.strip())
        if m:
            out[m.group(1)] = m.group(3)
    return out


def _depot(image: str) -> str:
    d = _conf(f'{S.LIB}/socle.conf').get('SOCLE_DEPOT', '') if image == 'socle' else S.app_conf().get('SOCLE_GITHUB', '')
    return d if re.fullmatch(r'[A-Za-z0-9._-]+/[A-Za-z0-9._-]+', d) else ''


def _base(image: str, source: str | None, version: str | None) -> str:
    """Dossier ou URL où prendre les fichiers d'une version (version=None : liste des paires, dernière publication).
    Un dossier local ou un miroir (SOCLE_MAJ_URL) est à plat : tous les fichiers des deux images ensemble."""
    src = source or S.app_conf().get('SOCLE_MAJ_URL')
    if src:
        if not src.startswith('/'):
            _url_ok(src)
        return src
    d = _depot(image)
    if not d:
        raise S.SocleErreur(f'source des mises à jour non réglée ({"socle" if image == "socle" else produit()})')
    return f'https://github.com/{d}/releases/' + (f'download/v{version}' if version else 'latest/download')


def _url_ok(src: str):
    if not re.fullmatch(r'https://[A-Za-z0-9.-]+(:\d+)?(/[A-Za-z0-9._~%/-]*)?', src):
        raise S.SocleErreur('source : URL https ou dossier local')


def publie(n: str) -> str:
    """Nom d'un fichier de mise à jour dans une source (release, miroir, fichiers envoyés) : les deux architectures y sont ensemble, celui
    d'arm64 porte « arm64_ » devant ; amd64 garde les noms d'avant. Sur la machine, un seul nom, sans préfixe."""
    return f'arm64_{n}' if ARCH == 'arm64' else n


DELAI_FICHIER = 3600                                   # durée maximale de copie d'un fichier (s)


def _prendre(src: str, n: str, dest: str, maxi: int) -> str:
    """Un fichier de la source (dossier local ou URL https) copié dans dest (dossier de root), taille bornée ; jamais
    un lien symbolique ni un fichier spécial."""
    cible, n = os.path.join(dest, n), publie(n)
    if src.startswith('/'):
        try:
            fd = os.open(os.path.join(src, n), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            raise S.SocleErreur(f'{n} : fichier absent de la source') from None
        f = os.fdopen(fd, 'rb')
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            f.close()
            raise S.SocleErreur(f'{n} : pas un fichier ordinaire')
    else:
        _url_ok(src)
        try:
            f = S.ouvrir_url(urllib.request.Request(f'{src}/{n}', headers={'User-Agent': 'socle-immuable'}), 60)
        except Exception as ex:
            raise S.SocleErreur(f'{n} : téléchargement impossible ({_court(ex)})') from None
    with f, open(cible, 'wb') as o:
        S._recopier(f, o, maxi, n, 60 if maxi <= MAN_MAX else DELAI_FICHIER)
        o.flush()
        os.fsync(o.fileno())
    return cible


def _court(ex) -> str:
    """Texte d'une erreur réseau : la raison HTTP est choisie par le serveur."""
    return re.sub(r'[^\x20-\x7e\xa0-\xff]', ' ', str(ex))[:200]


def _taille(src: str, n: str, maxi: int) -> int:
    """Taille annoncée d'un fichier de la source (place à prévoir), bornée ; à défaut la place maximale."""
    n = publie(n)
    try:
        if src.startswith('/'):
            t = os.lstat(os.path.join(src, n)).st_size
        else:
            req = urllib.request.Request(f'{src}/{n}', headers={'User-Agent': 'socle-immuable'}, method='HEAD')
            with S.ouvrir_url(req, 60) as r:
                t = int(r.headers.get('Content-Length') or maxi)
    except (OSError, ValueError):
        return maxi
    return min(max(t, 0), maxi)


# ============================================================================================== paires validées
# Fichier <produit>.paires (+ .paires.sig, clé de publication du produit), publié avec l'appli : la liste des paires
# (socle, appli) passées au banc automatique, de la plus ancienne à la plus récente. Une appliance n'est amenée qu'à la
# paire courante, une image par redémarrage ; un retour arrière manuel ne revient qu'à une paire de la liste. Chaque
# étape intermédiaire doit tenir la compatibilité DÉCLARÉE par le manifeste de l'appli : c'est ce que l'initramfs
# vérifie à chaque démarrage, la liste ne le remplace jamais.
#   PAIRES=1 / APP=<produit> / SERIE=<entier croissant> / COURANTE=<socle>:<appli>
#   DATE=<AAAA-MM-JJTHH:MM:SSZ>           date de la liste, donc signée avec elle : un miroir figé sert une liste valide mais
#                                         ancienne, que rien d'autre ne distingue de la dernière (revue A-4)
#   ARCHITECTURE=<x86-64|arm64>           absente : x86-64 ; une liste par architecture, chacune sa série
#   PAIRE=<socle>:<appli>                 une ligne par paire validée, dans l'ordre
#   SOCLE=<version>:<noyau>:<niveau>      une ligne par socle de la liste : chemin calculé sans télécharger le socle
ANCIEN_JOURS = 90            # liste plus vieille : signalée (l'éditeur redate la sienne au moins une fois par mois)
DATE_RE = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$')


def _date_liste(v: str) -> int:
    try:
        if DATE_RE.fullmatch(v):
            return calendar.timegm(time.strptime(v, '%Y-%m-%dT%H:%M:%SZ'))
    except ValueError:
        pass
    raise S.SocleErreur('liste des paires validées : date invalide')


def publication(liste: dict | None) -> dict | None:
    """Âge de la liste signée : « recente », « ancienne » (plus de ANCIEN_JOURS : « à jour » ne prouve plus rien, la source
    est peut-être figée), « sans_date », ou « future » (horloge de cette machine en retard, âge non mesurable)."""
    if not liste:
        return None
    d, jours = liste.get('date'), None
    if d is None:
        e, a = 'sans_date', 'liste des paires validées sans date : impossible de savoir si la source est à jour'
    elif d > time.time() + 86400:
        e, a = 'future', ('liste des paires validées datée dans le futur : horloge de la machine à vérifier, âge de la '
                          'source inconnu')
    else:
        jours = max(0, int((time.time() - d) // 86400))
        e, a = 'recente', None
        if jours > ANCIEN_JOURS:
            e, a = 'ancienne', (f'liste des paires validées datée d\'il y a {jours} jours : la source (miroir ?) est '
                                'peut-être figée, des mises à jour de sécurité peuvent manquer')
    return {'date': d, 'jours': jours, 'etat': e, 'avertissement': a}


def paires_analyser(texte: str, attendu: str) -> dict:
    d, paires, socles = {}, [], {}
    for l in texte.removesuffix('\n').split('\n'):
        if not MAN_LIGNE_RE.fullmatch(l):
            raise S.SocleErreur('liste des paires validées mal formée')
        k, v = l.split('=', 1)
        if k == 'PAIRE':
            paires.append(tuple(v.split(':')))
        elif k == 'SOCLE':
            c = v.split(':')
            if len(c) != 3 or not VER_RE.fullmatch(c[0]) or not c[1] or not c[2].isdigit():
                raise S.SocleErreur('liste des paires validées : ligne SOCLE invalide')
            socles[c[0]] = {'version': c[0], 'noyau': c[1], 'niveau': c[2]}
        else:
            d.setdefault(k, v)
    if d.get('PAIRES') != '1' or d.get('APP') != attendu or not re.fullmatch(r'\d{1,9}', d.get('SERIE', '')):
        raise S.SocleErreur(f'liste des paires validées : elle n\'est pas celle de « {attendu} »')
    if d.get('ARCHITECTURE', 'x86-64') != ARCH:
        raise S.SocleErreur(f'liste des paires validées : pour l\'architecture {d["ARCHITECTURE"] if "ARCHITECTURE" in d else "x86-64"}, cette machine est {ARCH}')
    courante = tuple(d.get('COURANTE', '').split(':'))
    for p in paires + [courante]:
        if len(p) != 2 or not VER_RE.fullmatch(p[0]) or not VER_APPLI_RE.fullmatch(p[1]):
            raise S.SocleErreur('liste des paires validées : paire invalide')
        if p[0] not in socles:
            raise S.SocleErreur(f'liste des paires validées : socle {p[0]} sans ligne SOCLE (noyau, niveau)')
    if courante not in paires:
        raise S.SocleErreur('liste des paires validées : la paire courante n\'y figure pas')
    return {'serie': int(d['SERIE']), 'date': _date_liste(d['DATE']) if 'DATE' in d else None, 'courante': courante,
            'paires': paires, 'socles': socles}


def paires_verifiees(chemin: str, sig: str) -> dict:
    n = produit()
    cle = f'{cles_socle()}/{n}.gpg'
    for p in (chemin, sig):
        if not os.path.isfile(p) or os.path.islink(p) or os.path.getsize(p) > MAN_MAX:
            raise S.SocleErreur('liste signée des paires validées absente')
    if not n or not os.path.isfile(cle) or S.run(['gpgv', '--ignore-time-conflict', '--keyring', cle, sig, chemin], check=False).returncode != 0:
        raise S.SocleErreur(f'liste des paires validées : signature de la clé de « {n} » refusée')
    return paires_analyser(open(chemin, encoding='utf-8').read(), n)


def paires_installees() -> dict | None:
    """Liste gardée sur l'ESP (installation, dernière mise à jour), revérifiée à chaque lecture."""
    n = produit()
    for suite in ('', '.avant'):               # « .avant » : écriture coupée entre la liste et sa signature
        try:
            return paires_verifiees(esp(f'{n}.paires{suite}'), esp(f'{n}.paires{suite}.sig'))
        except S.SocleErreur:
            continue
    return None


def paire_en_service() -> tuple:
    return (S.os_release().get('IMAGE_VERSION', ''), S.etat_initramfs().get('appli_version', ''))


def support(paire: tuple, liste: dict | None) -> str:
    """Fenêtre supportée : la paire courante et la précédente. « courante », « precedente », « ancienne » (à mettre à
    jour) ou « inconnue » (hors liste, ou pas de liste)."""
    if not liste or paire not in liste['paires']:
        return 'inconnue'
    if paire == liste['courante']:
        return 'courante'
    avant = liste['paires'][:liste['paires'].index(liste['courante'])]
    return 'precedente' if avant and paire == avant[-1] else 'ancienne'


def _paires_source(source: str | None, dest: str) -> dict:
    """Liste de la source, vérifiée ; jamais plus ancienne que celle déjà installée."""
    n = produit()
    src = _base('appli', source, None)
    try:
        _prendre(src, f'{n}.paires', dest, MAN_MAX)
        _prendre(src, f'{n}.paires.sig', dest, MAN_MAX)
    except S.SocleErreur as ex:
        raise S.SocleErreur(f'liste signée des paires validées absente de la source ({n}.paires, {n}.paires.sig) : '
                            f'aucune mise à jour sans elle ({ex})') from None
    t = paires_verifiees(f'{dest}/{n}.paires', f'{dest}/{n}.paires.sig')
    inst = paires_installees()
    if inst and t['serie'] < inst['serie']:
        raise S.SocleErreur(f'liste des paires validées plus ancienne (série {t["serie"]}) que celle installée '
                            f'(série {inst["serie"]}) — refusée')
    if inst and t['serie'] == inst['serie'] and t != inst:
        raise S.SocleErreur(f'liste des paires validées différente de celle installée, avec le même numéro de série '
                            f'({t["serie"]}) — refusée')
    return t


def _garder_liste(p: dict):
    """Liste signée de la source gardée dès qu'elle est plus récente, même sans image à écrire : une paire retirée de la
    liste ne doit plus être proposée au retour arrière. La liste et sa signature sont deux fichiers : l'ancienne reste à
    côté le temps de l'écriture, pour qu'une coupure ne laisse pas la machine sans liste."""
    inst = paires_installees()
    if inst and p['liste']['serie'] <= inst['serie']:
        return
    n = produit()
    avant = [esp(f'{n}.paires.avant'), esp(f'{n}.paires.avant.sig')]
    try:
        for src, dst in zip((esp(f'{n}.paires'), esp(f'{n}.paires.sig')), avant):
            with open(src, 'rb') as f:
                _ecrire_esp(dst, f.read())
    except OSError:
        pass
    for nom_f, octets in p['fichiers'].items():
        _ecrire_esp(esp(nom_f), octets)
    _effacer(*avant)


def chemin(depart: tuple, liste: dict, socle_service: dict, manifeste) -> list[dict]:
    """Étapes (une image, un redémarrage chacune) de la paire en service à la paire courante de la liste : le plus
    court chemin, socle d'abord quand c'est possible. Chaque état traversé tient la compatibilité déclarée par le
    manifeste de l'appli. Le passage direct est impossible pour une appli à modules noyau trop en retard : le chemin
    passe alors par des paires intermédiaires de la liste. Jamais de retour à une version plus ancienne.
    manifeste(version) → manifeste vérifié (SocleErreur s'il est absent ou refusé). SocleErreur sans chemin."""
    cible = liste['courante']
    if depart == cible:
        return []
    for i, c in enumerate(('socle', produit())):
        if S._cmp(cible[i], depart[i]) < 0:
            raise S.SocleErreur(f'{c} en service ({depart[i]}) plus récent que la paire validée ({cible[i]}) : pas de '
                                f'retour arrière par mise à jour')
    socles = liste['socles'] | {depart[0]: socle_service}
    versions = [[cible[i]] + sorted({p[i] for p in liste['paires']} - {cible[i]}, key=num, reverse=True) for i in (0, 1)]
    dernier = ''

    def refus(etat: tuple) -> str | None:
        try:
            return compatible_versions(manifeste(etat[1]), socles[etat[0]])
        except S.SocleErreur as ex:
            return str(ex)
    vus, file = {depart}, [(depart, [])]
    while file:
        etat, etapes = file.pop(0)
        for i in (0, 1):
            for v in versions[i]:
                if not num(etat[i]) < num(v) <= num(cible[i]):
                    continue
                suivant = (v, etat[1]) if i == 0 else (etat[0], v)
                if suivant in vus:
                    continue
                vus.add(suivant)
                r = refus(suivant)
                if r:
                    dernier = dernier or f'socle {suivant[0]} avec {produit()} {suivant[1]} : {r}'
                    continue
                e = etapes + [{'couche': ('socle', 'appli')[i], 'nom': ('socle', produit())[i], 'de': etat[i], 'vers': v,
                               'paire': ':'.join(suivant), 'valide_au_banc': suivant in liste['paires']}]
                if suivant == cible:
                    return e
                file.append((suivant, e))
    raise S.SocleErreur(f'aucun chemin de mise à jour ne tient la compatibilité jusqu\'à la paire {":".join(cible)} ({dernier})')


def _plan(source: str | None) -> dict:
    """Liste validée de la source, paire cible, chemin. Rien n'est écrit sur le disque système."""
    n = produit()
    t = tempfile.mkdtemp(dir=S.RUN, prefix='sums-')
    try:
        liste = _paires_source(source, t)
        depart = paire_en_service()
        mans: dict = {}

        def manifeste(v: str) -> dict:
            if v not in mans:
                try:
                    if v == depart[1]:
                        mans[v] = manifeste_en_service()
                    else:
                        d, src = tempfile.mkdtemp(dir=t), _base('appli', source, v)
                        mans[v] = manifeste_verifie(_prendre(src, f'{n}_{v}.manifeste', d, MAN_MAX),
                                                    _prendre(src, f'{n}_{v}.manifeste.sig', d, MAN_MAX), 'appli', n, v)
                except S.SocleErreur as ex:
                    mans[v] = ex
            if isinstance(mans[v], S.SocleErreur):
                raise mans[v]
            return mans[v]
        etapes = chemin(depart, liste, socle_info(), manifeste)
        return {'liste': liste, 'cible': liste['courante'], 'depart': depart, 'etapes': etapes,
                'fichiers': {x: open(f'{t}/{x}', 'rb').read() for x in (f'{n}.paires', f'{n}.paires.sig')}}
    finally:
        shutil.rmtree(t, ignore_errors=True)


def maj_verifier(source: str | None) -> dict:
    """Paire validée la plus récente de la source et chemin pour y arriver : « 2 étapes, 2 redémarrages »."""
    depart = paire_en_service()
    base = {'courante': ':'.join(depart), 'en_attente': en_attente(), 'code': 0, 'disponibles': [], 'nouvelle': None,
            'etapes': [], 'publication': None, 'erreur': None}
    try:
        p = _plan(source)
    except S.SocleErreur as ex:
        return base | {'code': 1, 'erreur': str(ex)}
    if S.etat_initramfs().get('media') == 'disque':
        with S._verrou_maj(attendre=False) as libre:
            if libre:
                _garder_liste(p)
    n = len(p['etapes'])
    s = 's' if n > 1 else ''
    pub = publication(p['liste'])
    if pub['etat'] == 'ancienne':
        S.alerte('socle-publication-ancienne', 'warning', pub['avertissement'])
    elif pub['etat'] == 'recente':
        S.alerte('socle-publication-ancienne', 'ok', 'liste des paires validées récente')
    return base | {'cible': ':'.join(p['cible']), 'serie': p['liste']['serie'], 'etapes': p['etapes'], 'publication': pub,
                   'support': support(depart, p['liste']),
                   'disponibles': [':'.join(t) for t in p['liste']['paires']],
                   'nouvelle': ':'.join(p['cible']) if n else None,
                   'chemin': f'{n} étape{s}, {n} redémarrage{s}' if n else 'à jour'}


def _refuser_si_attente():
    if essai_chaud():
        raise S.SocleErreur(f'{produit()} {essai_chaud()} : terminer d\'abord la mise en service (« socle maj-activer »)')
    att = en_attente()
    if att:
        raise S.SocleErreur(f'une seule image à la fois : {", ".join(att)} attend son redémarrage ou sa validation — '
                            f'redémarrer, vérifier, puis relancer la mise à jour')


def maj_appliquer(source: str | None, couche: str | None = None) -> dict:
    """Écrit UNE image : la première étape du chemin vers la paire validée courante de la source. Redémarrage requis
    avant l'étape suivante. « couche » (socle | appli) ne sert qu'à exiger que cette étape soit bien celle attendue."""
    if S.etat_initramfs().get('socle_seul') == '1':
        raise S.SocleErreur('socle seul : aucune appli chargée, mise à jour impossible (dépanner ou réinstaller depuis le support d\'installation)')
    if S.etat_initramfs().get('media') == 'cd':
        raise S.SocleErreur('support d\'installation : aucune mise à jour possible')
    with S._verrou_maj(attendre=False) as libre:
        if not libre:
            raise S.SocleErreur('une mise à jour est déjà en cours')
        _refuser_si_attente()
        S._purger_copies()
        p = _plan(source)
        if not p['etapes']:
            _garder_liste(p)
            return {'resultat': 'à jour', 'courante': ':'.join(p['depart'])}
        e = p['etapes'][0]
        if couche and couche != e['couche']:
            raise S.SocleErreur(f'l\'étape suivante du chemin est {e["nom"]} {e["vers"]}, pas « {couche} »')
        try:
            src = _base(e['couche'], source, e['vers'])
            r = _ecrire_socle(src, e['vers']) if e['couche'] == 'socle' else _ecrire_appli(src, e['vers'], p['liste'])
        except S.SocleErreur as ex:
            S.journal(f'mise à jour refusée — {e["nom"]} {e["vers"]} : {ex}', 'warning')
            raise S.SocleErreur(f'mise à jour refusée — {e["nom"]} {e["vers"]} : {ex}') from None
        _garder_liste(p)
    reste = p['etapes'][1:]
    return r | {'etape': e, 'cible': ':'.join(p['cible']), 'reste': reste,
                'chemin': f'étape 1 sur {len(p["etapes"])} écrite ; {len(reste)} après le redémarrage'}


def _verifier_image(data: str, hsh: str, rh: str):
    p = S.run(['veritysetup', 'verify', data, hsh, rh], check=False, timeout=3600)
    if p.returncode != 0:
        raise S.SocleErreur(f'image modifiée : au moins un bloc ne correspond pas à l\'empreinte racine signée ({rh[:16]}…)')


def _refuser_si_tenu(e: dict):
    """Après un remplacement à chaud, la racine du système lit encore l'image de départ : écrire dessus ferait échouer
    dm-verity, qui redémarre la machine (--restart-on-corruption)."""
    for p in (e['partition'], e['verity']):
        try:
            tenu = os.listdir(f'/sys/class/block/{os.path.basename(p)}/holders')
        except OSError:
            tenu = []
        if tenu or (S.etat_initramfs().get('appli_origine') == 'chaud'):
            raise S.SocleErreur(f'emplacement de {e["nom"]} encore lu par le système en service : terminer d\'abord la mise '
                                'en service précédente (« socle maj-activer »)')


def _refuser_sans_repli(cible: str, liste: dict | None = None):
    """Socle en service jamais lancé par le chargeur : un redémarrage complet peut encore ramener au socle précédent. Une appli
    que celui-ci refuserait laisserait alors la machine sans appli."""
    if not S._voies().a_chaud():
        return
    autres = [e['version'] for e in S.entrees() if not e['secours'] and e['version'] != S.os_release().get('IMAGE_VERSION')]
    liste = liste or paires_installees()
    if any((v, cible) not in (liste or {}).get('paires', ()) for v in autres):
        raise S.SocleErreur(f'{produit()} {cible} n\'est pas validée avec le socle précédent, encore utile : un redémarrage complet '
                            'd\'abord (« socle redemarrer-complet »)')


def _ecrire_appli(src: str, cible: str, liste: dict | None = None) -> dict:
    n = produit()
    emp = emplacements()
    libre = next((x for x in emp if not x['en_service']), None)
    if len(emp) != 2 or not libre or not libre['verity']:
        raise S.SocleErreur('emplacements de l\'appli introuvables sur le disque système')
    _refuser_si_tenu(libre)
    t0 = tempfile.mkdtemp(dir=S.RUN, prefix='sums-')
    t = None
    try:
        man = _prendre(src, f'{n}_{cible}.manifeste', t0, MAN_MAX)
        sig = _prendre(src, f'{n}_{cible}.manifeste.sig', t0, MAN_MAX)
        m = manifeste_verifie(man, sig, 'appli', n, cible)
        if S._cmp(cible, S.etat_initramfs().get('appli_version', '')) <= 0:
            raise S.SocleErreur(f'version {cible} pas plus récente que la version en service')
        raison = compatible(m, socle_info())
        if raison:
            raise S.SocleErreur(raison)
        _refuser_sans_repli(cible, liste)
        rh = m['ROOTHASH']
        u1, u2 = S.uuid_de(rh[:32]), S.uuid_de(rh[32:])
        f1, f2 = f'{n}_{cible}_{u1}.appli.raw', f'{n}_{cible}_{u2}.appli-verity.raw'
        t1, t2 = _taille(src, f1, libre['taille']), _taille(src, f2, libre['taille_verity'])     # place réservée = place tenue
        t = S._dossier_copie(t1 + t2)
        os.chmod(t, 0o700)
        data = _prendre(src, f1, t, t1)
        hsh = _prendre(src, f2, t, t2)
        _verifier_image(data, hsh, rh)
        S.journal(f'mise à jour : {n} {cible} conforme (manifeste signé, compatibilité, image relue) ; écriture dans '
                  f'l\'emplacement libre {libre["partition"]}')
        dev = f'/dev/{S.disque()}'
        n1, n2 = _numero(libre['partition']), _numero(libre['verity'])

        def partition(quoi: str, num_p: str, valeur: str):
            # disque en service : la table est écrite sans demander au noyau de tout relire, partx met à jour ensuite
            S.run(['sfdisk', '--quiet', '--no-reread', '--no-tell-kernel', quoi, dev, num_p, valeur])
        # 1. l'emplacement libre n'est plus une version : une coupure pendant l'écriture ne laisse rien de démarrable
        partition('--part-label', n1, VIDE)
        partition('--part-label', n2, VIDE + '_verity')
        _effacer(*(esp(f'{n}_{libre["version"]}.manifeste{x}') for x in ('', '.sig') if libre['version']))
        for srcf, part in ((data, libre['partition']), (hsh, libre['verity'])):
            with open(srcf, 'rb') as i, open(part, 'r+b') as o:
                shutil.copyfileobj(i, o, 4 << 20)
                o.flush()
                os.fsync(o.fileno())
        # 2. relecture de ce qui est écrit, depuis les partitions
        _verifier_image(libre['partition'], libre['verity'], rh)
        # 3. identité des partitions (UUID = moitiés de l'empreinte), manifeste, puis seulement l'essai
        partition('--part-uuid', n1, u1)
        partition('--part-uuid', n2, u2)
        partition('--part-label', n1, f'{n}_{cible}')
        partition('--part-label', n2, f'{n}_{cible}_verity')
        S.run(['partx', '-u', dev], check=False)
        _ecrire_esp(esp(f'{n}_{cible}.manifeste'), open(man, 'rb').read())
        _ecrire_esp(esp(f'{n}_{cible}.manifeste.sig'), open(sig, 'rb').read())
        _effacer(esp('refus'))
        essai_ecrire(cible)
    finally:
        for d in (t0, t):
            if d:
                shutil.rmtree(d, ignore_errors=True)
    S.journal(f'mise à jour : {n} {cible} écrite, essayée au prochain démarrage (retour automatique si échec)')
    return {'resultat': 'écrite', 'couche': 'appli', 'nom': n, 'version': cible, 'redemarrage_requis': True}


def _telecharger_socle(src: str, cible: str, noms: dict, sums: str, sig: str) -> str:
    """Fichiers du socle pris par URL dans un dossier de root, chacun comparé à son empreinte signée, avec les noms
    attendus par systemd-sysupdate. Renvoie le dossier, que l'appelant supprime."""
    voulus = [n for n in noms if re.fullmatch(rf'socle_{re.escape(cible)}(_[0-9a-f-]{{36}}\.(root|verity)\.raw|\.efi)', n)]
    if len(voulus) != 3:
        raise S.SocleErreur(f'version {cible} incomplète dans les empreintes signées')
    maxi = 2 << 30
    tailles = {n: _taille(src, n, maxi) for n in voulus}
    t = S._dossier_copie(sum(tailles.values()))
    try:
        os.chmod(t, 0o700)
        for n in voulus:
            if S.sha256_fichier(_prendre(src, n, t, tailles[n])) != noms[n]:
                raise S.SocleErreur(f'{n} : empreinte différente de l\'empreinte signée — refusé')
        shutil.copyfile(sums, f'{t}/SHA256SUMS')
        shutil.copyfile(sig, f'{t}/SHA256SUMS.gpg')
    except BaseException:
        shutil.rmtree(t, ignore_errors=True)
        raise
    return t


def _controler_socle(img: str, cible: str):
    """Image du socle candidate montée en lecture seule : version, clé du produit connue, appli en service acceptée."""
    n = produit()
    m = tempfile.mkdtemp(dir=S.RUN, prefix='compat-')
    try:
        S.run(['mount', '-t', 'squashfs', '-o', 'loop,ro,nodev,nosuid,noexec', img, m])
        try:
            si = socle_info(m)
            if si['version'] != cible:
                raise S.SocleErreur(f'image du socle : version {si["version"] or "?"} au lieu de {cible}')
            if not os.path.isfile(f'{m}/usr/lib/socle-immuable/cles/{n}.gpg'):
                raise S.SocleErreur(f'ce socle ne connaît pas « {n} » (aucune clé de publication à ce nom)')
            r = compatible(manifeste_en_service(), si)
            if r:
                raise S.SocleErreur(f'{n} {S.etat_initramfs().get("appli_version")} en service ne l\'accepte pas — {r}')
        finally:
            S.run(['umount', m], check=False)
    finally:
        try:
            os.rmdir(m)
        except OSError:
            pass


def _oublier_echec(version: str):
    """Version du socle déjà écrite puis abandonnée (plus aucun essai) : systemd-sysupdate la croirait installée et
    n'écrirait rien. Son UKI est retirée et son emplacement redevient libre, pour une vraie nouvelle écriture."""
    echec = [x for x in S.entrees() if x['version'] == version and not x['secours'] and x['essais_restants'] == 0]
    if not echec or version == S.os_release().get('IMAGE_VERSION'):
        return
    _effacer(*(f'{S.ESP}/EFI/Linux/{x["fichier"]}' for x in echec))
    dev = f'/dev/{S.disque()}'
    for p in S.table_partitions():
        if p.get('name') in (f'socle_{version}', f'socle_{version}_verity'):
            S.run(['sfdisk', '--quiet', '--no-reread', '--no-tell-kernel', '--part-label', dev, _numero(p.get('node')), '_empty'])
    S.run(['partx', '-u', dev], check=False)


def _ecrire_socle(src: str, cible: str) -> dict:
    """Nouvelle version du socle : fichiers vérifiés avec la clé du socle (copie de root), appli en service contrôlée
    contre l'image elle-même AVANT écriture, puis systemd-sysupdate (emplacement libre, UKI à 2 essais)."""
    v = S._voies().a_chaud()
    if v:       # l'autre emplacement porte la seule version que le microprogramme a déjà lancée : jamais réécrite
        raise S.SocleErreur(f'le socle {v} n\'a pas encore démarré par le chargeur : un redémarrage complet d\'abord '
                            '(« socle redemarrer-complet »)')
    try:
        sums, sig = S._sums_source(src)
    except OSError as ex:
        raise S.SocleErreur(f'SHA256SUMS du socle : téléchargement impossible ({ex})') from None
    verifie = None
    try:
        noms = S.parse_sums(S.lire(sums, ''))
        if f'socle_{cible}.efi' not in noms:
            raise S.SocleErreur(f'version {cible} du socle absente des empreintes signées de la source')
        verifie = S._copie_verifiee(src, 'socle', cible, noms, sums, sig) if src.startswith('/') \
            else _telecharger_socle(src, cible, noms, sums, sig)
        _controler_socle(next(f'{verifie}/{n}' for n in os.listdir(verifie) if n.endswith('.root.raw')), cible)
        _oublier_echec(cible)
        defs = S._definitions(verifie, 'socle')
        S.journal(f'mise à jour : écriture du socle {cible} dans l\'emplacement libre')
        p = S._sysupdate(defs, 'update', cible)
        if p.returncode != 0:
            raise S.SocleErreur(f'systemd-sysupdate : {p.stderr.strip()[-800:]}')
        _ecrire_esp(f'{S.ESP}/socle/socle_{cible}.SHA256SUMS', open(sums, 'rb').read())
        _ecrire_esp(f'{S.ESP}/socle/socle_{cible}.SHA256SUMS.gpg', open(sig, 'rb').read())
        garde = {x['version'] for x in S.entrees()}
        for n in os.listdir(f'{S.ESP}/socle'):
            mm = re.fullmatch(r'socle_(\d+\.\d+\.\d+)\.SHA256SUMS(\.gpg)?', n)
            if mm and mm.group(1) not in garde:
                os.unlink(f'{S.ESP}/socle/{n}')
        os.sync()
    finally:
        for d in (verifie, os.path.dirname(sums)):
            if d:
                shutil.rmtree(d, ignore_errors=True)
    S.journal(f'mise à jour : socle {cible} écrit, essayé au prochain démarrage (retour automatique si échec)')
    return {'resultat': 'écrite', 'couche': 'socle', 'nom': 'socle', 'version': cible, 'redemarrage_requis': True}


# ============================================================================================== retour arrière manuel
def controler_bascule(couche: str, version: str):
    """Retour (ou aller) manuel d'UNE image sur la version de son autre emplacement : aucune mise à jour en attente,
    paire d'arrivée dans la liste validée installée, compatibilité déclarée tenue. SocleErreur sinon."""
    if couche not in ('socle', 'appli'):
        raise S.SocleErreur('image : socle ou appli')
    if not FORMES[couche].fullmatch(version):
        raise S.SocleErreur('version invalide')
    _refuser_si_attente()
    p = paire_en_service()
    p = (version, p[1]) if couche == 'socle' else (p[0], version)
    liste = paires_installees()
    if liste is None:
        raise S.SocleErreur('bascule refusée : aucune liste signée de paires validées sur cette machine')
    if p not in liste['paires']:
        raise S.SocleErreur(f'bascule refusée : la paire {":".join(p)} n\'est pas dans la liste des paires validées')
    m = manifeste_en_service(p[1])
    raison = compatible_versions(m, liste['socles'][p[0]]) if couche == 'socle' else compatible(m, socle_info())
    if raison:
        raise S.SocleErreur(f'bascule refusée : {raison}')


def basculer_appli(version: str) -> dict:
    n = produit()
    if not any(not x['en_service'] and x['version'] == version for x in emplacements()):
        raise S.SocleErreur(f'aucun emplacement ne porte {n} {version}')
    controler_bascule('appli', version)
    _noter_versions(('appli', version))
    essai_ecrire(version)
    S.journal(f'démarrage suivant sur {n} {version} (à l\'essai)')
    if S.redemarrer_complet() != 0:
        raise S.SocleErreur(f'redémarrage refusé par systemd : {n} {version} sera prise au prochain redémarrage')
    return {'couche': 'appli', 'nom': n, 'version': version}


# ============================================================================================== intégrité, attestation
def integrite(c) -> None:
    """Contrôles d'intégrité de l'image de l'appli (c = fonction d'ajout d'un contrôle de socle.integrite)."""
    e = S.etat_initramfs()
    if e.get('socle_seul') == '1':
        c('image de l\'appli', False, 'socle seul : aucune image d\'appli chargée' + (f' — {e["appli_refus"]}' if e.get('appli_refus') else ''))
        return
    n, rh = produit(), e.get('appli_roothash', '')
    dm = e.get('dm_appli') or 'socle-appli'
    p = S.run(['dmsetup', 'table', dm], check=False)
    c('appli : dm-verity', p.returncode == 0 and ' verity ' in f' {p.stdout} ' and bool(rh) and rh in p.stdout,
      'servie par dm-verity, empreinte attendue' if rh and rh in p.stdout else f'table inattendue : {(p.stdout or p.stderr).strip()[:120]}')
    s = S.run(['veritysetup', 'status', dm], check=False)
    corrompu = 'corrupted' in s.stdout.lower()
    c('appli : blocs lus', s.returncode == 0 and not corrompu,
      'aucun bloc altéré lu depuis le démarrage' if not corrompu else 'bloc altéré détecté')
    t = time.time()
    v = S.run(['veritysetup', 'verify', e.get('appli_partition', ''), e.get('appli_verity', ''), rh], check=False, timeout=3600)
    c('appli : image', v.returncode == 0, f'{n} {e.get("appli_version")} relue bloc par bloc en {time.time() - t:.0f} s'
      if v.returncode == 0 else 'ÉCART : ' + (v.stderr.strip() or v.stdout.strip())[:200])
    if e.get('media') == 'disque':
        try:
            ok = manifeste_en_service()['ROOTHASH'] == rh
            c('appli : manifeste signé', ok, f'signé par la clé de {n}, empreinte identique à l\'empreinte servie'
              if ok else 'empreinte du manifeste DIFFÉRENTE de l\'empreinte servie')
        except S.SocleErreur as ex:
            c('appli : manifeste signé', False, str(ex))
        k = compatibilite()
        c('compatibilité socle / appli', k['ok'], k['detail'])
        ecart = versions_ecart()
        c('versions en service', not ecart, ecart or 'aucun retour à une version plus ancienne')
    att = en_attente()
    if att:
        c('mise à jour en attente', True, ', '.join(att) + ' : attend son redémarrage ou sa validation')


def attester(depuis: str | None, out: dict) -> None:
    """Empreinte de l'image de l'appli comparée à celle publiée (manifeste signé de la version)."""
    e = S.etat_initramfs()
    n, v, rh = produit(), e.get('appli_version', ''), e.get('appli_roothash', '')
    ligne = {'nom': n, 'version': v, 'roothash': rh, 'source': None}
    t = tempfile.mkdtemp(dir=S.RUN, prefix='sums-')
    try:
        ligne['source'] = base = _base('appli', depuis, v)
        m = manifeste_verifie(_prendre(base, f'{n}_{v}.manifeste', t, MAN_MAX),
                              _prendre(base, f'{n}_{v}.manifeste.sig', t, MAN_MAX), 'appli', n, v)
        ok = bool(rh) and m['ROOTHASH'] == rh
        ligne.update(ok=ok, roothash_publiee=m['ROOTHASH'], detail='identique' if ok else 'DIFFÉRENTE')
    except S.SocleErreur as ex:
        ligne.update(ok=False, detail=str(ex))
    finally:
        shutil.rmtree(t, ignore_errors=True)
    out['appli'] = ligne
    out['controles'].append({'controle': f'appli : empreinte racine publiée ({n} {v})', 'ok': ligne['ok'], 'detail': ligne['detail']})


def compat_cli(racine_socle: str, manifeste: str) -> dict:
    """« socle compat » : règle de compatibilité d'un manifeste contre une image de socle montée, sans vérifier de
    signature (outil de publication : une appli candidate contre un socle, ou l'inverse)."""
    m = manifeste_analyser(open(manifeste, encoding='utf-8').read())
    if m.get('COUCHE') != 'appli':
        raise S.SocleErreur('manifeste : COUCHE=appli attendu')
    si = socle_info(racine_socle)
    r = compatible(m, si)
    return {'ok': r is None, 'raison': r, 'nom': m.get('APP'), 'version': m.get('VERSION'), 'socle': si['version'],
            'niveau': si['niveau'], 'noyau': si['noyau']}
