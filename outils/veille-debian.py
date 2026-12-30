#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Veille Debian du socle : « Debian a-t-elle publié des mises à jour pour les paquets de l'image ? »

Part du SBOM du socle publié (`paquets-socle-<version>.txt`, écrit par construction/build-socle.sh : une ligne par
paquet, `<paquet binaire> <paquet source> <version>` ; un 4e champ facultatif `<version source>` est lu s'il est là)
et le compare, sans rien installer ni modifier :

1. aux dépôts Debian 13 `trixie`, `trixie-updates` (https://deb.debian.org/debian) et `trixie-security`
   (https://security.debian.org/debian-security), composants `main` et `non-free-firmware`, index `Packages` des
   architectures `amd64` (ou `arm64`, --arch) et `all` : une version plus récente d'un paquet de l'image = mise à jour disponible ;
2. au Debian Security Tracker (JSON complet) : quelles CVE la version disponible corrige, et avec quelle urgence ;
3. à la liste des annonces DSA (Debian Security Advisory) tenue par l'équipe de sécurité.

Le rapport sépare les « correctifs de sécurité disponibles » (au moins une CVE ou une DSA corrigée par la version
disponible, ou version publiée dans `trixie-security`) des « simples versions plus récentes » (aucune CVE connue).

Sources et formats, lus dans la documentation officielle Debian le 2026-12-28 :
- format d'un dépôt (InRelease signé en clair, champs Codename / Date / Valid-Until / SHA256 / Acquire-By-Hash,
  emplacements `by-hash`, index Packages, champs Package / Version / Source / Built-Using) :
  https://wiki.debian.org/DebianRepository/Format
- vérification de la signature de l'archive (gpgv et le trousseau du paquet debian-archive-keyring) :
  https://wiki.debian.org/SecureApt
- Debian Security Tracker, JSON complet : https://security-tracker.debian.org/tracker/data/json (lien « JSON list »
  de https://www.debian.org/security/) ; forme constatée sur le fichier du jour :
  `{paquet source: {CVE: {"description", "scope", "debianbug", "releases": {"trixie": {"status": resolved | open |
  undetermined, "repositories": {dépôt: version}, "fixed_version", "urgency": unimportant | low | medium | high |
  not yet assigned | end-of-life, "nodsa", "nodsa_reason"}}}}}` ; le JSON ne porte pas les numéros de DSA ;
- annonces DSA lisibles par une machine : fichier `data/DSA/list` du dépôt de l'équipe de sécurité, format décrit
  dans https://security-team.debian.org/security_tracker.html (« The DSA list (DSA/list) ») :
  https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/DSA/list
  (les annonces elles-mêmes partent sur la liste debian-security-announce ; fiche d'une DSA :
  https://security-tracker.debian.org/tracker/DSA-<n>-<r>) ;
- définitions OVAL officielles (non utilisées ici, 11 Mio par version) : https://www.debian.org/security/oval/

Gravité : mêmes mots que ksocle (`ksocle/cve.py`) : urgence Debian high -> haute, medium -> moyenne, low et
unimportant -> basse, « not yet assigned » -> inconnue (affichée « non évaluée »).

Code de retour : 0 = aucun correctif de sécurité disponible ; 1 = au moins un correctif de sécurité disponible
(avec --strict : ou une simple version plus récente) ; 2 = erreur (SBOM illisible, dépôt ou tracker injoignable,
signature ou empreinte refusée) : le rapport, partiel, est écrit quand même et dit ce qui manque.

    outils/veille-debian.py --sbom dist/socle-1.0.0/paquets-socle-1.0.0.txt --cache ~/.cache/veille-debian \\
        --json veille-debian.json

Bibliothèque standard seulement ; gpgv (ou sqv) et le trousseau debian-archive-keyring pour la signature.
"""
from __future__ import annotations

import argparse
import datetime
import email.utils
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

VERSION = "1.0.0"
AGENT = "veille-debian/" + VERSION          # rien d'autre ne part : ni nom d'hôte, ni liste de paquets

MIROIR = "https://deb.debian.org/debian"
MIROIR_SECURITE = "https://security.debian.org/debian-security"
URL_TRACKER = "https://security-tracker.debian.org/tracker/data/json"
URL_DSA = "https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/DSA/list"
FICHE = "https://security-tracker.debian.org/tracker/{id}"
COMPOSANTS = ("main", "non-free-firmware")
ARCHITECTURES = ("amd64", "arm64")      # du socle, une par relevé (--arch) ; les paquets « all » sont lus avec
TROUSSEAUX = ("/usr/share/keyrings/debian-archive-keyring.gpg", "/usr/share/keyrings/debian-archive-keyring.pgp")

# bornes : tailles (octets) et durées (secondes)
MAX_SBOM = 4 << 20
MAX_INRELEASE = 4 << 20
MAX_INDEX = 128 << 20              # un index Packages compressé (trixie main amd64 : 9 Mio en 2026)
MAX_INDEX_CLAIR = 1 << 30          # le même décompressé
MAX_TRACKER = 96 << 20             # JSON du tracker compressé (18 Mio en 2026)
MAX_TRACKER_CLAIR = 768 << 20      # décompressé (105 Mio en 2026)
MAX_OBJET = 256 << 20              # un paquet source du tracker (« linux » : 40 Mio)
MAX_DSA = 16 << 20                 # data/DSA/list (1,3 Mio en 2026)
DELAI = 30                         # une opération réseau (connexion, lecture)
DUREE = 300                        # un téléchargement complet

GRAVITES = ("haute", "moyenne", "basse", "inconnue")
RANG = {"haute": 3, "moyenne": 2, "basse": 1, "inconnue": 0}
LIBELLE = {"haute": "haute", "moyenne": "moyenne", "basse": "basse", "inconnue": "non évaluée"}
URGENCE = {"high": "haute", "medium": "moyenne", "low": "basse", "unimportant": "basse"}

_PAQUET = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,127}$")
_VERSION = re.compile(r"^[0-9A-Za-z.+~:-]{1,127}$")
_CVE = re.compile(r"^(CVE-\d{4}-\d{1,9}|TEMP-[0-9A-Fa-f-]{1,40})$")
_DSA = re.compile(r"^\[(\d{1,2} [A-Z][a-z]{2} \d{4})\] (DSA-\d{1,6}(?:-\d{1,3})?) (.{0,300})$")
_CODENOM = re.compile(r"^[a-z]{3,20}$")
_SIGNE = re.compile(r"-signed(-|$)")
# image du noyau : le nom porte la version d'ABI (linux-image-6.12.48+deb13-amd64) ; une mise à jour est un AUTRE
# paquet (linux-image-6.12.122+deb13-amd64), on compare donc par famille (même variante : amd64, cloud-amd64, arm64…)
_NOYAU = re.compile(r"^linux-image-\d[a-z0-9.+~]*-((?:[a-z0-9]+-)?(?:amd64|arm64))$")
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")


class Erreur(Exception):
    """Erreur dite telle quelle à l'opérateur."""


def propre(t, n: int = 300) -> str:
    """Texte venu d'une source externe : caractères de contrôle remplacés par une espace, longueur bornée."""
    return _CTRL.sub(" ", str(t if t is not None else ""))[:n]


# ====================================================================== versions Debian
# Algorithme de dpkg (lib/dpkg/version.c, `verrevcmp`), repris de ksocle/cve.py ; les essais le confrontent à
# `dpkg --compare-versions` quand dpkg est là.
_CHIFFRES = frozenset("0123456789")


def _ordre(c: str) -> int:
    if c in _CHIFFRES:
        return 0
    if c.isalpha() and c.isascii():
        return ord(c)
    if c == "~":
        return -1
    return ord(c) + 256


def _verrevcmp(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        premier = 0
        while (i < len(a) and a[i] not in _CHIFFRES) or (j < len(b) and b[j] not in _CHIFFRES):
            ac = _ordre(a[i]) if i < len(a) else 0
            bc = _ordre(b[j]) if j < len(b) else 0
            if ac != bc:
                return ac - bc
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i] in _CHIFFRES and j < len(b) and b[j] in _CHIFFRES:
            if not premier:
                premier = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i] in _CHIFFRES:
            return 1
        if j < len(b) and b[j] in _CHIFFRES:
            return -1
        if premier:
            return premier
    return 0


def _decouper(v: str) -> tuple[int, str, str]:
    v = str(v or "").strip()[:200]
    epoque = 0
    if ":" in v:
        e, v = v.split(":", 1)
        epoque = int(e) if e and len(e) < 10 and all(x in _CHIFFRES for x in e) else 0
    amont, rev = v.rsplit("-", 1) if "-" in v else (v, "")
    return epoque, amont, rev


def comparer(a: str, b: str) -> int:
    """-1, 0, 1 comme `dpkg --compare-versions a lt|eq|gt b` : époque, version amont, révision Debian."""
    ea, aa, ra = _decouper(a)
    eb, ab, rb = _decouper(b)
    if ea != eb:
        return -1 if ea < eb else 1
    r = _verrevcmp(aa, ab) or _verrevcmp(ra, rb)
    return (r > 0) - (r < 0)


def sans_binnmu(v: str) -> str:
    """Version binaire « 2.3.2-2+b1 » (reconstruction binNMU) -> version source « 2.3.2-2 »."""
    return re.sub(r"\+b\d+$", "", v or "")


# ====================================================================== SBOM
def trouver_sbom(chemin: Path, arch: str = "amd64") -> Path:
    """Fichier donné, ou dans un dossier le `paquets-socle-<version>.txt` de plus grande version (`arm64_` devant pour arm64, comme dans
    la release)."""
    prefixe = "" if arch == "amd64" else f"{arch}_"
    if chemin.is_dir():
        candidats = [f for f in chemin.iterdir() if f.is_file() and re.fullmatch(prefixe + r"paquets-socle-.+\.txt", f.name)]
        if not candidats:
            raise Erreur(f"SBOM : aucun fichier {prefixe}paquets-socle-<version>.txt dans {chemin}")
        meilleur = candidats[0]
        for f in candidats[1:]:
            if comparer(version_socle(f), version_socle(meilleur)) > 0:
                meilleur = f
        return meilleur
    if not chemin.is_file():
        raise Erreur(f"SBOM introuvable : {chemin}")
    return chemin


def version_socle(chemin: Path) -> str:
    m = re.fullmatch(r"(?:arm64_)?paquets-socle-(.+)\.txt", chemin.name)
    return propre(m.group(1), 60) if m else ""


def lire_sbom(chemin: Path) -> list[dict]:
    """Lignes `<binaire> <source> <version> [<version source>]` ; une ligne mal formée est une erreur (un SBOM
    abîmé ne doit pas passer pour « rien à signaler »)."""
    try:
        if chemin.stat().st_size > MAX_SBOM:
            raise Erreur(f"SBOM trop gros : {chemin}")
        texte = chemin.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise Erreur(f"SBOM illisible : {chemin} : {e}") from None
    paquets, vus = [], set()
    for n, ligne in enumerate(texte.splitlines(), 1):
        ligne = ligne.strip()
        if not ligne or ligne.startswith("#"):
            continue
        c = ligne.split()
        if len(c) not in (3, 4) or not _PAQUET.match(c[0].split(":")[0]) or not _PAQUET.match(c[1]) \
                or not all(_VERSION.match(x) for x in c[2:]):
            raise Erreur(f"SBOM : ligne {n} hors format « binaire source version » : {propre(ligne, 120)}")
        nom = c[0].split(":")[0]                       # « libc6:amd64 » -> libc6
        if (nom, c[2]) in vus:
            continue
        vus.add((nom, c[2]))
        paquets.append({"nom": nom, "source": c[1], "version": c[2], "version_source": c[3] if len(c) == 4 else ""})
    if not paquets:
        raise Erreur(f"SBOM vide : {chemin}")
    return paquets


# ====================================================================== téléchargements, cache
class _SansRedirection(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _contexte_tls():
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def valider_url(url: str, champ: str) -> str:
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("https", "http") or not u.hostname or u.username or u.password or u.fragment:
        raise Erreur(f"{champ} : adresse http(s) attendue, sans identifiants : {propre(url, 200)}")
    return url.rstrip("/") if champ.startswith("--miroir") else url


def _sha256(chemin: Path) -> str:
    h = hashlib.sha256()
    with open(chemin, "rb") as f:
        for bloc in iter(lambda: f.read(1 << 20), b""):
            h.update(bloc)
    return h.hexdigest()


class Cache:
    """Fichiers téléchargés, gardés dans `dossier` avec leurs en-têtes de validation (`<nom>.meta` : ETag,
    Last-Modified). Requête conditionnelle (If-None-Match / If-Modified-Since) quand une copie existe ; un index dont
    l'empreinte annoncée par InRelease est déjà celle de la copie n'est pas redemandé. `hors_ligne` : aucun accès
    réseau, la copie est rejouée telle quelle (essais)."""

    def __init__(self, dossier: Path, hors_ligne: bool = False, ouvrir=None):
        self.dossier, self.hors_ligne = dossier, hors_ligne
        self.dossier.mkdir(parents=True, exist_ok=True)
        self._ouvrir = ouvrir or urllib.request.build_opener(
            _SansRedirection, urllib.request.HTTPSHandler(context=_contexte_tls())).open

    def oublier(self, nom: str) -> None:
        """Copie reconnue abîmée : la prochaine exécution la retélécharge en entier."""
        (self.dossier / (nom + ".meta")).unlink(missing_ok=True)

    def obtenir(self, nom: str, url: str, maximum: int, sha256: str = "", taille: int | None = None,
                gzip_accepte: bool = False) -> tuple[Path, str]:
        """Rend (chemin, origine) ; origine : « téléchargé », « inchangé (304) », « cache »."""
        chemin, meta_f = self.dossier / nom, self.dossier / (nom + ".meta")
        present = chemin.is_file()
        if sha256 and present and _sha256(chemin) == sha256:
            return chemin, "cache (empreinte identique)"
        if self.hors_ligne:
            if not present:
                raise Erreur(f"hors ligne : {nom} absent du cache {self.dossier}")
            if sha256:
                raise Erreur(f"hors ligne : {nom} du cache n'a pas l'empreinte annoncée par InRelease")
            return chemin, "cache"
        entetes = {"User-Agent": AGENT}
        if gzip_accepte:
            entetes["Accept-Encoding"] = "gzip"
        meta = {}
        if present and not sha256:
            try:
                meta = json.loads(meta_f.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                meta = {}
            if isinstance(meta, dict) and meta.get("url") == url:
                if meta.get("etag"):
                    entetes["If-None-Match"] = str(meta["etag"])[:300]
                if meta.get("last_modified"):
                    entetes["If-Modified-Since"] = str(meta["last_modified"])[:100]
        tmp = chemin.with_name(f"{nom}.{os.urandom(6).hex()}.part")
        echeance = time.monotonic() + DUREE
        try:
            with self._ouvrir(urllib.request.Request(url, headers=entetes), timeout=DELAI) as r:
                attendu = r.headers.get("Content-Length")
                h, n = hashlib.sha256(), 0
                with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                    while True:
                        if time.monotonic() > echeance:
                            raise Erreur(f"{url} : téléchargement de plus de {DUREE} s, abandonné")
                        bloc = r.read(1 << 20)
                        if not bloc:
                            break
                        n += len(bloc)
                        if n > maximum:
                            raise Erreur(f"{url} : plus de {maximum >> 20} Mio, abandonné")
                        h.update(bloc)
                        f.write(bloc)
                if attendu and attendu.isdecimal() and int(attendu) != n:
                    raise Erreur(f"{url} : reçu {n} octets sur {attendu} (coupé)")
                if taille is not None and n != taille:
                    raise Erreur(f"{url} : {n} octets reçus, {taille} annoncés par InRelease")
                if sha256 and h.hexdigest() != sha256:
                    raise Erreur(f"{url} : empreinte SHA-256 différente de celle d'InRelease")
                os.replace(tmp, chemin)
                meta = {"url": url, "etag": r.headers.get("ETag") or "",
                        "last_modified": r.headers.get("Last-Modified") or "", "octets": n}
                meta_f.write_text(json.dumps(meta), encoding="utf-8")
                return chemin, "téléchargé"
        except urllib.error.HTTPError as e:
            if e.code == 304 and present:
                return chemin, "inchangé (304)"
            raise Erreur(f"{url} : HTTP {e.code}") from None
        except (urllib.error.URLError, OSError, TimeoutError, EOFError) as e:
            raise Erreur(f"{url} : injoignable : {propre(getattr(e, 'reason', e), 200)}") from None
        finally:
            tmp.unlink(missing_ok=True)


# ====================================================================== InRelease
DEBUT_SIGNE = "-----BEGIN PGP SIGNED MESSAGE-----"
DEBUT_SIGNATURE = "-----BEGIN PGP SIGNATURE-----"
FIN_SIGNATURE = "-----END PGP SIGNATURE-----"


def corps_signe(texte: str) -> str:
    """Texte signé d'un InRelease. La forme est stricte : un seul bloc signé, rien avant ni après, sinon ce que
    l'outil OpenPGP a vérifié et ce qui est lu ici pourraient différer (contenu glissé hors du bloc signé)."""
    lignes = texte.replace("\r\n", "\n").split("\n")
    if not lignes or lignes[0] != DEBUT_SIGNE:
        raise Erreur("InRelease : ne commence pas par un bloc signé en clair")
    try:
        vide = lignes.index("", 1)
        sig = lignes.index(DEBUT_SIGNATURE)
        fin = lignes.index(FIN_SIGNATURE)
    except ValueError:
        raise Erreur("InRelease : bloc signé incomplet") from None
    if not (vide < sig < fin) or any(not x.startswith("Hash:") for x in lignes[1:vide]) \
            or any(x.strip() for x in lignes[fin + 1:]) \
            or sum(x in (DEBUT_SIGNE, DEBUT_SIGNATURE, FIN_SIGNATURE) for x in lignes) != 3:
        raise Erreur("InRelease : structure inattendue (plusieurs blocs, ou texte hors du bloc signé)")
    corps = [x[2:] if x.startswith("- ") else x for x in lignes[vide + 1:sig]]
    return "\n".join(corps) + "\n"


def verifier_signature(chemin: Path, trousseaux: list[str]) -> str:
    """Signature OpenPGP de l'InRelease par une clé de l'archive Debian : gpgv, à défaut sqv. Une seule bonne
    signature suffit (comme apt) : InRelease en porte plusieurs, et un trousseau plus ancien n'a pas toutes les clés.
    Rend l'outil utilisé ; Erreur si rien ne peut vérifier ou si la signature est refusée."""
    cles = [t for t in trousseaux if os.path.isfile(t)]
    if not cles:
        raise Erreur("signature : aucun trousseau de l'archive Debian (" + ", ".join(trousseaux) + ") ; installer "
                     "debian-archive-keyring, donner --trousseau, ou accepter --sans-signature")
    gpgv, sqv = shutil.which("gpgv"), shutil.which("sqv")
    with tempfile.TemporaryDirectory() as tmp:
        try:
            if gpgv:
                cmd = [gpgv, "--homedir", tmp, "--status-fd", "1"]
                for k in cles:
                    cmd += ["--keyring", k]
                r = subprocess.run(cmd + [str(chemin)], capture_output=True, text=True, timeout=60,
                                   errors="replace")
                etats = [x.split()[1] for x in r.stdout.splitlines() if x.startswith("[GNUPG:] ") and len(x.split()) > 1]
                if "BADSIG" in etats:
                    raise Erreur(f"signature : {chemin.name} porte une signature FAUSSE")
                if "GOODSIG" not in etats or "VALIDSIG" not in etats:
                    raise Erreur(f"signature : {chemin.name} n'est signé par aucune clé du trousseau "
                                 f"({propre(r.stderr.strip().splitlines()[-1] if r.stderr.strip() else '', 200)})")
                return "gpgv"
            if sqv:
                cmd = [sqv]
                for k in cles:
                    cmd += ["--keyring", k]
                r = subprocess.run(cmd + ["--output", os.path.join(tmp, "texte"), "--cleartext", str(chemin)],
                                   capture_output=True, text=True, timeout=60, errors="replace")
                if r.returncode != 0:
                    raise Erreur(f"signature : {chemin.name} refusé par sqv "
                                 f"({propre(r.stderr.strip().splitlines()[-1] if r.stderr.strip() else '', 200)})")
                return "sqv"
        except (OSError, subprocess.SubprocessError) as e:
            raise Erreur(f"signature : outil de vérification en échec : {propre(e, 200)}") from None
    raise Erreur("signature : ni gpgv ni sqv sur cette machine ; installer gpgv ou accepter --sans-signature")


def lire_release(corps: str) -> dict:
    """Champs utiles du fichier Release : Codename, Suite, Date, Valid-Until, Acquire-By-Hash, table SHA256."""
    champs, sha, courant = {}, {}, ""
    for ligne in corps.split("\n"):
        if ligne[:1] in (" ", "\t"):
            if courant == "sha256":
                c = ligne.split()
                if len(c) == 3 and re.fullmatch(r"[0-9a-f]{64}", c[0]) and c[1].isdecimal():
                    sha[c[2]] = (c[0], int(c[1]))
            continue
        cle, sep, val = ligne.partition(":")
        if not sep:
            continue
        courant = cle.strip().lower()
        champs[courant] = val.strip()
    if not sha:
        raise Erreur("InRelease : table SHA256 absente")
    return {"codename": champs.get("codename", ""), "suite": champs.get("suite", ""), "date": champs.get("date", ""),
            "valid_until": champs.get("valid-until", ""),
            "by_hash": champs.get("acquire-by-hash", "").lower() == "yes", "sha256": sha}


def _date(texte: str) -> datetime.datetime | None:
    try:
        d = email.utils.parsedate_to_datetime(texte)
    except (TypeError, ValueError):
        return None
    return d if d.tzinfo else d.replace(tzinfo=datetime.timezone.utc)


# ====================================================================== index Packages
def _ouvrir_index(chemin: Path):
    with open(chemin, "rb") as f:
        tete = f.read(6)
    if tete.startswith(b"\xfd7zXZ\x00"):
        return lzma.open(chemin, "rb")
    if tete.startswith(b"\x1f\x8b"):
        return gzip.open(chemin, "rb")
    return open(chemin, "rb")


def lire_packages(flux, depot: str, garder: set, noyau: bool, index: dict) -> int:
    """Lit un index Packages (flux d'octets) ; range dans `index[nom]` les paragraphes des paquets de `garder` (et,
    si `noyau`, des images du noyau) : version, source, version source, Built-Using, dépôt. Rend le nombre gardé."""
    n, lu, p = 0, 0, {}

    def ranger():
        nonlocal n
        nom, version = p.get("package", ""), p.get("version", "")
        if not nom or not (nom in garder or (noyau and _NOYAU.match(nom))):
            return
        if not _PAQUET.match(nom) or not _VERSION.match(version):
            return
        src, vsrc = nom, ""
        m = re.fullmatch(r"(\S+)(?:\s+\((\S+)\))?", p.get("source", "").strip())
        if m and _PAQUET.match(m.group(1)):
            src = m.group(1)
            vsrc = m.group(2) if m.group(2) and _VERSION.match(m.group(2)) else ""
        bu = []
        for bloc in p.get("built-using", "").split(","):
            m = re.fullmatch(r"\s*(\S+)\s+\(=\s*(\S+)\)\s*", bloc)
            if m and _PAQUET.match(m.group(1)) and _VERSION.match(m.group(2)):
                bu.append((m.group(1), m.group(2)))
        index.setdefault(nom, []).append({"nom": nom, "version": version, "source": src,
                                          "version_source": vsrc or sans_binnmu(version), "explicite": bool(vsrc),
                                          "construit_avec": bu, "depot": depot})
        n += 1

    for brut in flux:
        lu += len(brut)
        if lu > MAX_INDEX_CLAIR:
            raise Erreur(f"index Packages de {depot} : plus de {MAX_INDEX_CLAIR >> 20} Mio décompressés")
        ligne = brut.decode("utf-8", "replace").rstrip("\n")
        if not ligne.strip():
            if p:
                ranger()
                p = {}
            continue
        if ligne[0] in " \t":
            continue
        cle, sep, val = ligne.partition(":")
        if sep and cle in ("Package", "Version", "Source", "Built-Using"):
            p[cle.lower()] = val.strip()
    if p:
        ranger()
    return n


def charger_depot(cache: Cache, depot: str, base: str, garder: set, noyau: bool, index: dict, trousseaux: list[str],
                  signature: bool, maintenant: datetime.datetime, architecture: str = "amd64") -> dict:
    """InRelease (signature, nom de code, validité) puis index Packages (empreinte SHA-256 d'InRelease)."""
    info = {"depot": depot, "url": f"{base}/dists/{depot}/", "date": "", "signature": "non vérifiée", "index": []}
    nom = f"{depot}_InRelease"
    chemin, origine = cache.obtenir(nom, f"{base}/dists/{depot}/InRelease", MAX_INRELEASE)
    try:
        texte = chemin.read_text(encoding="utf-8")
        if signature:
            info["signature"] = "vérifiée (" + verifier_signature(chemin, trousseaux) + ")"
        rel = lire_release(corps_signe(texte))
        if rel["codename"] != depot:
            raise Erreur(f"InRelease de {depot} : nom de code « {propre(rel['codename'], 40)} » inattendu")
        fin = _date(rel["valid_until"])
        if fin and fin < maintenant and not cache.hors_ligne:
            raise Erreur(f"InRelease de {depot} : périmé depuis le {propre(rel['valid_until'], 40)} (miroir en retard "
                         "ou rejeu)")
    except (OSError, UnicodeDecodeError) as e:
        cache.oublier(nom)
        raise Erreur(f"InRelease de {depot} illisible : {e}") from None
    except Erreur:
        cache.oublier(nom)
        raise
    info["date"] = propre(rel["date"], 40)
    info["inrelease"] = origine
    for comp in COMPOSANTS:
        for arch in (architecture, "all"):
            rel_chemin = next((c for c in (f"{comp}/binary-{arch}/Packages.xz", f"{comp}/binary-{arch}/Packages.gz")
                               if c in rel["sha256"]), None)
            if not rel_chemin:
                if arch != "all":
                    raise Erreur(f"InRelease de {depot} : aucun index {comp}/binary-{arch}/Packages")
                continue                                  # pas d'index « all » séparé : il est dans celui de l'architecture
            sha, taille = rel["sha256"][rel_chemin]
            if taille > MAX_INDEX:
                raise Erreur(f"{depot} {rel_chemin} : {taille >> 20} Mio annoncés, au-delà de la borne")
            dossier, _, fichier = rel_chemin.rpartition("/")
            url = f"{base}/dists/{depot}/{dossier}/by-hash/SHA256/{sha}" if rel["by_hash"] \
                else f"{base}/dists/{depot}/{rel_chemin}"
            f_index, o = cache.obtenir(f"{depot}_{comp}_binary-{arch}_{fichier}", url, MAX_INDEX, sha256=sha,
                                       taille=taille)
            try:
                with _ouvrir_index(f_index) as flux:
                    n = lire_packages(flux, depot, garder, noyau, index)
            except (OSError, EOFError, lzma.LZMAError) as e:
                raise Erreur(f"{depot} {rel_chemin} : index illisible : {propre(e, 200)}") from None
            info["index"].append({"chemin": rel_chemin, "origine": o, "paquets_du_socle": n})
    return info


# ====================================================================== tracker (JSON) et DSA
def _flux_objet(texte, garder: set):
    """Lecture en flux du JSON du tracker (repris de ksocle/cve.py) : rend (paquet source, objet) pour les paquets
    de `garder`, sans charger les 105 Mio d'un coup."""
    dec = json.JSONDecoder()
    buf, pos, fin, lu = "", 0, False, 0
    base = taille = 1 << 22

    def lire():
        nonlocal buf, pos, fin, lu
        if len(buf) - pos > MAX_OBJET:
            raise Erreur(f"tracker : un paquet de plus de {MAX_OBJET >> 20} Mio")
        m = texte.read(taille)
        if not m:
            fin = True
            return
        lu += len(m)
        if lu > MAX_TRACKER_CLAIR:
            raise Erreur(f"tracker : plus de {MAX_TRACKER_CLAIR >> 20} Mio décompressés")
        buf = buf[pos:] + m
        pos = 0

    def espaces():
        nonlocal pos
        while True:
            while pos < len(buf) and buf[pos] in " \t\r\n,":
                pos += 1
            if pos < len(buf) or fin:
                return
            lire()

    espaces()
    if pos >= len(buf) or buf[pos] != "{":
        raise Erreur("tracker : ce n'est pas le JSON attendu (objet {paquet source: …})")
    pos += 1
    while True:
        espaces()
        if pos >= len(buf):
            raise Erreur("tracker : JSON coupé")
        if buf[pos] == "}":
            return
        while True:
            try:
                cle, p2 = dec.raw_decode(buf, pos)
                while p2 < len(buf) and buf[p2] in " \t\r\n":
                    p2 += 1
                if p2 >= len(buf):
                    raise ValueError("coupé")
                if buf[p2] != ":":
                    raise Erreur("tracker : JSON inattendu")
                p2 += 1
                while p2 < len(buf) and buf[p2] in " \t\r\n":
                    p2 += 1
                valeur, p3 = dec.raw_decode(buf, p2)
                break
            except ValueError:
                if fin:
                    raise Erreur("tracker : JSON coupé ou invalide") from None
                lire()
                taille = min(taille * 2, 1 << 28)
        taille = base
        pos = p3
        if not isinstance(cle, str) or not isinstance(valeur, dict):
            raise Erreur("tracker : JSON inattendu")
        if cle in garder:
            yield cle, valeur


def lire_tracker(chemin: Path, sources: set, release: str) -> tuple[dict, int]:
    """{paquet source: {CVE: {"statut", "corrigee", "urgence", "titre"}}} pour `release` ; et le nombre de paquets
    source du SBOM connus du tracker. Erreur si le fichier n'a pas la forme du tracker ou ignore `release`."""
    out, connus, vu_release = {}, 0, False
    try:
        with open(chemin, "rb") as f:
            gz = f.read(2) == b"\x1f\x8b"
        brut = gzip.open(chemin, "rb") if gz else open(chemin, "rb")
        with io.TextIOWrapper(brut, encoding="utf-8") as texte:
            for src, cves in _flux_objet(texte, sources):
                connus += 1
                for cid, info in cves.items():
                    if not isinstance(cid, str) or not _CVE.match(cid) or not isinstance(info, dict):
                        continue
                    rels = info.get("releases")
                    r = rels.get(release) if isinstance(rels, dict) else None
                    if not isinstance(r, dict):
                        continue
                    vu_release = True
                    out.setdefault(src, {})[cid] = {
                        "statut": propre(r.get("status"), 20), "corrigee": propre(r.get("fixed_version") or "", 127),
                        "urgence": propre(r.get("urgency") or "", 40).rstrip("*").strip(),
                        "titre": propre(info.get("description") or "", 300)}
    except (OSError, EOFError, UnicodeDecodeError, RecursionError, gzip.BadGzipFile) as e:
        raise Erreur(f"tracker : fichier illisible : {propre(e, 200)}") from None
    except Exception as e:                                # zlib.error et consorts : même message, jamais de trace
        if isinstance(e, Erreur):
            raise
        raise Erreur(f"tracker : fichier illisible : {propre(e, 200)}") from None
    if connus and not vu_release:
        raise Erreur(f"tracker : la version Debian « {release} » n'y figure pas")
    return out, connus


def lire_dsa(texte: str, release: str) -> list[dict]:
    """data/DSA/list : `[21 Dec 2026] DSA-6727-1 sudo - security update`, puis lignes indentées `{CVE-…}` et
    `[trixie] - sudo 1.9.16p2-3+deb13u8`. Rend les DSA qui ont un correctif pour `release`."""
    out, courant = [], None
    for ligne in texte.splitlines():
        if not ligne.strip():
            continue
        if ligne[0] not in " \t":
            m = _DSA.match(ligne.rstrip())
            courant = {"id": m.group(2), "date": m.group(1), "titre": propre(m.group(3), 200), "cves": [],
                       "correctifs": []} if m else None
            if courant:
                out.append(courant)
            continue
        if courant is None:
            continue
        c = ligne.strip()
        if c.startswith("{") and c.endswith("}"):
            courant["cves"] += [x for x in c[1:-1].split() if _CVE.match(x)][:500]
            continue
        m = re.fullmatch(r"\[([a-z]+)\] - (\S+) (\S+)(?: .*)?", c)
        if m and m.group(1) == release and _PAQUET.match(m.group(2)) and _VERSION.match(m.group(3)):
            courant["correctifs"].append((m.group(2), m.group(3)))
    return [d for d in out if d["correctifs"]]


# ====================================================================== comparaison
def source_suivie(source: str, version_bin: str, version_source: str, construit_avec: list) -> tuple[str, str]:
    """Paquet source sous lequel le tracker range les CVE, et sa version. Les paquets signés pour Secure Boot ont un
    source à part (`linux-signed-amd64`, `grub-efi-amd64-signed`…) que le tracker ne connaît pas : le vrai source
    est celui de Built-Using (`linux (= 6.12.48-1)`), ou, pour le métapaquet du noyau, `linux` à la même version."""
    if _SIGNE.search(source):
        if len(construit_avec) == 1:
            return construit_avec[0]
        if source.startswith("linux-signed-"):
            return "linux", sans_binnmu(version_bin)
    return source, version_source


def _maximum(entrees: list[dict]) -> dict:
    m = entrees[0]
    for e in entrees[1:]:
        if comparer(e["version"], m["version"]) > 0:
            m = e
    return m


def comparer_depots(sbom: list[dict], index: dict) -> tuple[list[dict], list[str]]:
    """Paquets binaires du SBOM dont un dépôt porte une version plus récente, et ceux qu'aucun dépôt ne connaît."""
    plus_recents, absents = [], []
    for p in sbom:
        candidats, remplace = index.get(p["nom"], []), ""
        m = _NOYAU.match(p["nom"])
        if m:                                           # noyau : meilleure image de la même variante, tous noms
            famille = [e for nom, es in index.items() for e in es
                       if (k := _NOYAU.match(nom)) and k.group(1) == m.group(1)]
            if famille:
                candidats = famille
        if not candidats:
            absents.append(p["nom"])
            continue
        mieux = _maximum(candidats)
        if comparer(mieux["version"], p["version"]) <= 0:
            continue
        if mieux["nom"] != p["nom"]:
            remplace = mieux["nom"]
        depots = sorted({e["depot"] for e in candidats
                         if e["nom"] == mieux["nom"] and comparer(e["version"], mieux["version"]) == 0})
        # version source de l'image : 4e champ du SBOM, sinon le paragraphe du dépôt pour cette version exacte, sinon
        # la version binaire (sans +bN) quand ce paquet suit la version de son source ; sinon inconnue
        actuel = next((e for e in index.get(p["nom"], []) if comparer(e["version"], p["version"]) == 0), None)
        if p["version_source"]:
            src_i, vsrc_i = source_suivie(p["source"], p["version"], p["version_source"],
                                          actuel["construit_avec"] if actuel else [])
            if _SIGNE.search(p["source"]) and not actuel and not p["source"].startswith("linux-signed-"):
                vsrc_i = ""
        elif actuel:
            src_i, vsrc_i = source_suivie(actuel["source"], p["version"], actuel["version_source"],
                                          actuel["construit_avec"])
        elif p["source"].startswith("linux-signed-"):
            src_i, vsrc_i = "linux", sans_binnmu(p["version"])
        elif _SIGNE.search(p["source"]) or mieux["explicite"]:
            src_i, vsrc_i = p["source"], ""
        else:
            src_i, vsrc_i = p["source"], sans_binnmu(p["version"])
        src_d, vsrc_d = source_suivie(mieux["source"], mieux["version"], mieux["version_source"],
                                      mieux["construit_avec"])
        plus_recents.append({"nom": p["nom"], "installee": p["version"], "disponible": mieux["version"],
                             "depots": depots, "remplace_par": remplace, "source": src_d,
                             "source_installee": vsrc_i if src_i == src_d or not vsrc_i else "",
                             "source_disponible": vsrc_d})
    return plus_recents, sorted(set(absents))


def analyser(plus_recents: list[dict], tracker: dict | None, dsa: list[dict] | None, release: str) -> list[dict]:
    """Une entrée par paquet source : binaires touchés, CVE et DSA corrigées par la version disponible, type
    « securite » ou « mise_a_jour »."""
    par_source: dict[str, list[dict]] = {}
    for b in plus_recents:
        par_source.setdefault(b["source"], []).append(b)
    entrees = []
    for src, binaires in par_source.items():
        connues = [b["source_installee"] for b in binaires if b["source_installee"]]
        inst = ""
        if len(connues) == len(binaires):
            inst = connues[0]
            for v in connues[1:]:
                if comparer(v, inst) < 0:
                    inst = v                          # la plus ancienne version de l'image compte
        dispo = binaires[0]["source_disponible"]
        for b in binaires[1:]:
            if comparer(b["source_disponible"], dispo) > 0:
                dispo = b["source_disponible"]
        depots = sorted({d for b in binaires for d in b["depots"]})
        notes, cves, annonces = [], [], []

        def corrige(f: str) -> bool:
            return bool(f) and f != "0" and comparer(inst, f) < 0 and comparer(f, dispo) <= 0

        if not inst:
            notes.append("version source de l'image inconnue (paquet dont la version diffère de celle de son source ; "
                         "ajouter ${source:Version} en 4e champ du SBOM) : CVE et DSA non rattachées")
        else:
            for cid, c in sorted((tracker or {}).get(src, {}).items()):
                if c["statut"] == "resolved" and _VERSION.match(c["corrigee"]) and corrige(c["corrigee"]):
                    cves.append({"id": cid, "gravite": URGENCE.get(c["urgence"], "inconnue"),
                                 "urgence": c["urgence"] or None, "corrigee": c["corrigee"], "titre": c["titre"],
                                 "lien": FICHE.format(id=urllib.parse.quote(cid))})
            for d in dsa or []:
                f = next((v for s, v in d["correctifs"] if s == src and corrige(v)), "")
                if f:
                    annonces.append({"id": d["id"], "date": d["date"], "titre": d["titre"], "corrigee": f,
                                     "cves": d["cves"], "lien": FICHE.format(id=urllib.parse.quote(d["id"]))})
        cves.sort(key=lambda c: (-RANG[c["gravite"]], c["id"]))
        if cves:
            motif = "cve"
        elif annonces:
            motif = "dsa"
        elif f"{release}-security" in depots:
            motif = "depot_securite"
        else:
            motif = ""
        gravite = "inconnue"
        for c in cves:
            if RANG[c["gravite"]] > RANG[gravite]:
                gravite = c["gravite"]
        entrees.append({
            "source": src, "type": "securite" if motif else "mise_a_jour", "motif": motif or None,
            "installee": inst or None, "disponible": dispo, "depots": depots, "gravite": gravite if motif else None,
            "binaires": sorted(({"nom": b["nom"], "installee": b["installee"], "disponible": b["disponible"],
                                 "depots": b["depots"], **({"remplace_par": b["remplace_par"]} if b["remplace_par"]
                                                           else {})} for b in binaires), key=lambda b: b["nom"]),
            "cves": cves, "dsa": annonces, "notes": notes})
    entrees.sort(key=lambda e: (e["type"] != "securite", -RANG.get(e["gravite"] or "inconnue", 0), e["source"]))
    return entrees


def resumer(sbom: list[dict], entrees: list[dict]) -> dict:
    sec = [e for e in entrees if e["type"] == "securite"]
    cves = {c["id"]: c["gravite"] for e in sec for c in e["cves"]}
    r = {"paquets": len(sbom), "sources": len({p["source"] for p in sbom}), "securite": len(sec),
         "binaires_securite": sum(len(e["binaires"]) for e in sec),
         "mises_a_jour": len(entrees) - len(sec),
         "binaires_mises_a_jour": sum(len(e["binaires"]) for e in entrees if e["type"] != "securite"),
         "cves": len(cves), "dsa": len({d["id"] for e in sec for d in e["dsa"]})}
    for g in GRAVITES:
        r[g] = sum(1 for v in cves.values() if v == g)
    return r


# ====================================================================== rapport
MOTIF = {"cve": "", "dsa": "annonce DSA", "depot_securite": "publié dans le dépôt de sécurité, aucune CVE rattachée"}


def _lignes_entree(e: dict, max_cve: int) -> list[str]:
    versions = {(b["installee"], b["disponible"]) for b in e["binaires"]}
    tete = f"  {e['source']}"
    if len(versions) == 1:
        i, d = next(iter(versions))
        tete += f"  {i} -> {d}"
    tete += f"  [{', '.join(e['depots'])}]"
    if e["type"] == "securite":
        tete += f"  gravité : {LIBELLE[e['gravite']]}"
        if MOTIF.get(e["motif"]):
            tete += f" ({MOTIF[e['motif']]})"
    out = [tete]
    if len(versions) == 1:
        noms = [b["nom"] + (f" (remplacé par {b['remplace_par']})" if b.get("remplace_par") else "")
                for b in e["binaires"]]
        if noms != [e["source"]]:
            out.append("      paquets de l'image : " + ", ".join(noms))
    else:
        for b in e["binaires"]:
            out.append(f"      {b['nom']}  {b['installee']} -> {b['disponible']}"
                       + (f" (paquet {b['remplace_par']})" if b.get("remplace_par") else ""))
    for d in e["dsa"]:
        out.append(f"      {d['id']} du {d['date']} : {d['titre']} (corrigé en {d['corrigee']})")
    for c in e["cves"][:max_cve]:
        out.append(f"      {c['id']}  {LIBELLE[c['gravite']]}"
                   + (f" (urgence Debian : {c['urgence']})" if c["urgence"] else "") + f"  corrigée en {c['corrigee']}")
    if len(e["cves"]) > max_cve:
        out.append(f"      … et {len(e['cves']) - max_cve} autres CVE (liste complète dans le rapport JSON)")
    for n in e["notes"]:
        out.append(f"      note : {n}")
    return out


def texte_rapport(r: dict, max_cve: int = 20) -> str:
    s = r["resume"]
    out = [f"veille-debian {VERSION} — socle {r['socle'] or '(version inconnue)'} ({r['sbom']}) : {s['paquets']} "
           f"paquets, {s['sources']} paquets source ; Debian {r['release']} ; relevé du {r['verifie']}"]
    for d in r["sources"]:
        out.append(f"  source : {d['nom']} — {d['url']}" + (f" — {d['detail']}" if d.get("detail") else ""))
    sec = [e for e in r["correctifs"] if e["type"] == "securite"]
    maj = [e for e in r["correctifs"] if e["type"] != "securite"]
    out.append("")
    out.append(f"CORRECTIFS DE SÉCURITÉ DISPONIBLES : {len(sec)} paquets source ({s['binaires_securite']} paquets de "
               f"l'image), {s['cves']} CVE (haute {s['haute']}, moyenne {s['moyenne']}, basse {s['basse']}, non "
               f"évaluée {s['inconnue']}), {s['dsa']} DSA")
    for e in sec:
        out += _lignes_entree(e, max_cve)
    out.append("")
    out.append(f"VERSIONS PLUS RÉCENTES SANS CORRECTIF DE SÉCURITÉ CONNU : {len(maj)} paquets source "
               f"({s['binaires_mises_a_jour']} paquets de l'image)")
    for e in maj:
        out += _lignes_entree(e, max_cve)
    if r["absents"]:
        out.append("")
        out.append(f"Paquets de l'image absents des dépôts lus ({len(r['absents'])}) : " + ", ".join(r["absents"][:40])
                   + (" …" if len(r["absents"]) > 40 else ""))
    for a in r["avertissements"]:
        out.append(f"AVERTISSEMENT : {a}")
    for e in r["erreurs"]:
        out.append(f"ERREUR : {e}")
    out.append("")
    if r["erreurs"]:
        fin = "ERREUR : relevé incomplet, voir ci-dessus (code 2)"
    elif r["code"] == 1:
        fin = "CORRECTIFS DISPONIBLES : construire un socle candidat (docs/veille-debian.md) (code 1)"
    else:
        fin = "aucun correctif de sécurité disponible pour le socle (code 0)"
    out.append("Résultat : " + fin)
    return "\n".join(out) + "\n"


def ecrire_json(chemin: Path, rapport: dict) -> None:
    tmp = chemin.with_name(f"{chemin.name}.{os.urandom(6).hex()}.part")
    try:
        tmp.write_text(json.dumps(rapport, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        os.replace(tmp, chemin)
    finally:
        tmp.unlink(missing_ok=True)


# ====================================================================== programme
def executer(o, cache: Cache) -> dict:
    """Tout le relevé ; rend le rapport (clé `code` : 0, 1 ou 2). Lève Erreur si le SBOM est inutilisable."""
    f_sbom = trouver_sbom(o.sbom, o.arch)
    sbom = lire_sbom(f_sbom)
    release = o.release
    depots = [(release, o.miroir), (f"{release}-updates", o.miroir), (f"{release}-security", o.miroir_securite)]
    garder = {p["nom"] for p in sbom}
    noyau = any(_NOYAU.match(n) for n in garder)
    maintenant = datetime.datetime.now(datetime.timezone.utc)
    trousseaux = [str(t) for t in o.trousseau] or list(TROUSSEAUX)
    erreurs, avertissements, sources, index = [], [], [], {}
    for depot, base in depots:
        try:
            info = charger_depot(cache, depot, base, garder, noyau, index, trousseaux, not o.sans_signature,
                                 maintenant, o.arch)
            sources.append({"nom": f"dépôt {depot}", "url": info["url"],
                            "detail": f"InRelease du {info['date']}, signature {info['signature']}",
                            "index": info["index"]})
        except Erreur as e:
            erreurs.append(str(e))
    if o.sans_signature:
        avertissements.append("signature OpenPGP des InRelease non vérifiée (--sans-signature) : seuls TLS et les "
                              "empreintes SHA-256 protègent les index")
    plus_recents, absents = comparer_depots(sbom, index)
    # paquets source à lire dans le tracker : ceux du SBOM et les vrais sources des paquets signés
    suivis = {p["source"] for p in sbom} | {b["source"] for b in plus_recents}
    tracker = None
    try:
        chemin, origine = cache.obtenir("tracker.json.gz", o.tracker_url, MAX_TRACKER, gzip_accepte=True)
        try:
            tracker, connus = lire_tracker(chemin, suivis, release)
        except Erreur:
            cache.oublier("tracker.json.gz")
            raise
        sources.append({"nom": "Debian Security Tracker", "url": o.tracker_url,
                        "detail": f"{origine}, {connus} paquets source du socle connus"})
    except Erreur as e:
        erreurs.append(str(e))
    dsa = None
    try:
        chemin, origine = cache.obtenir("dsa-list.txt", o.dsa_url, MAX_DSA)
        try:
            dsa = lire_dsa(chemin.read_text(encoding="utf-8", errors="replace"), release)
        except OSError as e:
            raise Erreur(f"liste des DSA illisible : {e}") from None
        if not dsa:
            cache.oublier("dsa-list.txt")
            raise Erreur(f"liste des DSA : aucune annonce pour {release} (fichier inattendu)")
        sources.append({"nom": "annonces DSA (data/DSA/list)", "url": o.dsa_url,
                        "detail": f"{origine}, {len(dsa)} annonces pour {release}, la dernière : {dsa[0]['id']} du "
                                  f"{dsa[0]['date']}"})
    except Erreur as e:
        avertissements.append(f"annonces DSA non lues, numéros de DSA absents du rapport : {e}")
    entrees = analyser(plus_recents, tracker, dsa, release)
    resume = resumer(sbom, entrees)
    if erreurs:
        code = 2
    elif resume["securite"] or (o.strict and resume["mises_a_jour"]):
        code = 1
    else:
        code = 0
    return {"outil": "veille-debian", "version_outil": VERSION,
            "verifie": datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %z"),
            "sbom": f_sbom.name, "socle": version_socle(f_sbom), "architecture": o.arch, "release": release, "hors_ligne": cache.hors_ligne,
            "strict": bool(o.strict), "sources": sources, "resume": resume, "correctifs": entrees,
            "absents": absents, "avertissements": avertissements, "erreurs": erreurs, "code": code}


def main(argv=None) -> int:
    a = argparse.ArgumentParser(
        description="Veille Debian du socle : paquets de l'image pour lesquels Debian a publié une version plus "
                    "récente, correctifs de sécurité (CVE, DSA) à part. Code 0 = rien, 1 = correctifs, 2 = erreur.")
    a.add_argument("--sbom", type=Path, required=True,
                   help="paquets-socle-<version>.txt, ou un dossier (le fichier de plus grande version est pris)")
    a.add_argument("--arch", choices=ARCHITECTURES, default="amd64", help="architecture du socle relevé (défaut : amd64)")
    a.add_argument("--json", type=Path, help="écrit aussi le rapport en JSON dans ce fichier")
    a.add_argument("--cache", type=Path, help="dossier où garder les téléchargements (requêtes conditionnelles "
                                              "ensuite) ; sans lui, dossier temporaire jeté")
    a.add_argument("--hors-ligne", action="store_true", help="aucun accès réseau : rejoue le contenu de --cache")
    a.add_argument("--strict", action="store_true",
                   help="code 1 aussi pour une simple version plus récente, sans correctif de sécurité")
    a.add_argument("--sans-signature", action="store_true",
                   help="ne vérifie pas la signature OpenPGP des InRelease (machine sans gpgv ni trousseau Debian)")
    a.add_argument("--trousseau", type=Path, action="append", default=[],
                   help="trousseau OpenPGP de l'archive Debian (répétable ; défaut : debian-archive-keyring)")
    a.add_argument("--release", default="trixie", help="nom de code Debian (défaut : trixie)")
    a.add_argument("--miroir", default=MIROIR, help=f"dépôt principal (défaut : {MIROIR})")
    a.add_argument("--miroir-securite", default=MIROIR_SECURITE, help=f"dépôt de sécurité (défaut : {MIROIR_SECURITE})")
    a.add_argument("--tracker-url", default=URL_TRACKER, help="JSON du Debian Security Tracker")
    a.add_argument("--dsa-url", default=URL_DSA, help="fichier data/DSA/list de l'équipe de sécurité")
    a.add_argument("--max-cve", type=int, default=20, help="CVE affichées par paquet dans le texte (défaut : 20)")
    o = a.parse_args(argv)
    tmp = None
    try:
        if not _CODENOM.match(o.release):
            raise Erreur(f"--release : nom de code attendu : {propre(o.release, 40)}")
        o.miroir = valider_url(o.miroir, "--miroir")
        o.miroir_securite = valider_url(o.miroir_securite, "--miroir-securite")
        valider_url(o.tracker_url, "--tracker-url")
        valider_url(o.dsa_url, "--dsa-url")
        if o.hors_ligne and not o.cache:
            raise Erreur("--hors-ligne demande --cache")
        if not o.cache:
            tmp = tempfile.TemporaryDirectory(prefix="veille-debian-")
        try:
            cache = Cache(o.cache or Path(tmp.name), o.hors_ligne)
        except OSError as e:
            raise Erreur(f"cache inutilisable : {e}") from None
        rapport = executer(o, cache)
        if o.json:
            try:
                ecrire_json(o.json, rapport)
            except OSError as e:
                rapport["erreurs"].append(f"rapport JSON non écrit : {e}")
                rapport["code"] = 2
        sys.stdout.write(texte_rapport(rapport, max(1, o.max_cve)))
        return rapport["code"]
    except Erreur as e:
        print(f"veille-debian : ERREUR : {e}", file=sys.stderr)
        return 2
    finally:
        if tmp:
            tmp.cleanup()


if __name__ == "__main__":
    sys.exit(main())
