#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Répartition des paquets Debian entre le socle et une appli, calculée AVANT toute construction (rien n'est installé).

apt résout les paquets demandés par construction/build-socle.sh sur un système vide, puis ceux de l'appli par-dessus. Le
rapport dit ce que le garde-fou refuserait à la construction : paquet du socle retiré ou changé de version, paquet dont
le paquet source est déjà dans le socle.

    simuler-paquets.py --paquets "python3-httpx python3-jwt …" [--recommandes] [--build-socle FICHIER]
                       [--repris LISTE [--deb FICHIER.deb …]]

--repris : télécharge les paquets ajoutés (sans les installer) et compare leurs fichiers sensibles (règles sudo, PAM et
udev, générateurs d'unités, setuid…) à la liste « repris » du produit. --deb : paquet à lire en plus (paquet du produit,
section contrib). Un droit posé par un script d'installation (setgid de ssh-agent) ou une configuration de la chaîne du
produit n'est pas vu : le garde-fou, à la construction, reste la référence.

À lancer sur une machine Debian 13 dont les index apt sont à jour (sections main et non-free-firmware). Un paquet de
« contrib » (ZFS) n'est vu que si la machine a cette section.
Code de retour : 0 = répartition acceptable, 1 = refus, 2 = erreur d'usage ou d'apt.
"""
from __future__ import annotations

import argparse
import importlib.util
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ICI = Path(__file__).resolve().parents[1]
ENV = dict(os.environ, LC_ALL='C')


class Erreur(Exception):
    pass


def paquets_du_socle(texte: str) -> list[str]:
    """Liste PAQUETS="…" de build-socle.sh (sans les micrologiciels, qui n'ont aucune bibliothèque)."""
    m = re.search(r'^PAQUETS="(linux-image.*?)"', texte, re.S | re.M)
    if not m:
        raise Erreur('liste PAQUETS introuvable dans build-socle.sh')
    # les noms et les dépendances ne diffèrent d'une architecture à l'autre que par le noyau : la simulation lit l'index amd64
    return [p for p in m.group(1).replace('\\\n', '').replace('$ARCH', 'amd64').split(',') if p]


def paquets_refaits(texte: str) -> dict:
    """PAQUETS_REFAITS="paquet dépendance…" de build-socle.sh → {paquet: dépendance retirée}"""
    m = re.search(r'^PAQUETS_REFAITS="(.*?)"', texte, re.S | re.M)
    return dict(l.split() for l in m.group(1).splitlines()) if m else {}


def refaire(fiche: str, dependance: str) -> str:
    """Fiche apt du paquet tel que construction/refaire-paquet.sh le refait : dépendance retirée, version « +0socle1 »."""
    v = re.search(r'^Version: (\S+)', fiche, re.M).group(1)
    deps = [d.strip() for d in re.search(r'^Depends: (.*)$', fiche, re.M).group(1).split(',')]
    if dependance not in deps:
        raise Erreur(f'dépendance {dependance} absente du paquet à refaire')
    fiche = re.sub(r'^Depends: .*$', 'Depends: ' + ', '.join(d for d in deps if d != dependance), fiche, flags=re.M)
    return re.sub(r'^Version: .*$', f'Version: {v}+0socle1', fiche, flags=re.M)


def analyser(sortie: str) -> tuple[list[str], list[str]]:
    """Sortie de « apt-get -s install » → (installés ou mis à jour, retirés)"""
    return re.findall(r'^Inst (\S+) ', sortie, re.M), re.findall(r'^(?:Remv|Purg) (\S+)', sortie, re.M)


def source(fiche: str) -> str:
    return (re.search(r'^Source: (\S+)', fiche, re.M) or re.search(r'^Package: (\S+)', fiche, re.M)).group(1)


def verdict(socle: dict, ajoutes: dict, vus: list[str], retires: list[str]) -> list[str]:
    """socle et ajoutes : {paquet: fiche apt}"""
    sources = {source(f) for f in socle.values()}
    refus = [f'{p} : paquet du socle retiré' for p in retires if p in socle]
    refus += [f'{p} : paquet du socle changé de version' for p in vus if p in socle]
    refus += [f'{p} : paquet source « {source(f)} » déjà dans le socle (le mettre dans le socle)'
              for p, f in sorted(ajoutes.items()) if p not in socle and source(f) in sources]
    return refus


def resoudre(statut: str, paquets: list[str], recommandes: bool = False) -> str:
    r = subprocess.run(['apt-get', '-s', '-o', f'Dir::State::status={statut}', '-o', 'Debug::NoLocking=1', '-o',
                        f'APT::Install-Recommends={int(recommandes)}', 'install', *paquets], capture_output=True, text=True, env=ENV)
    if r.returncode:
        raise Erreur(f'apt : {(r.stderr or r.stdout).strip()[-800:]}')
    return r.stdout


def fiches(noms: list[str]) -> dict:
    if not noms:
        return {}
    r = subprocess.run(['apt-cache', 'show', '--no-all-versions', *noms], capture_output=True, text=True, env=ENV)
    out = {}
    for f in r.stdout.split('\n\n'):
        m = re.search(r'^Package: (\S+)', f, re.M)
        if m:
            out[m.group(1)] = f.strip()
    return out


def garde_fou():
    s = importlib.util.spec_from_file_location('garde_fou_couche', ICI / 'construction/garde_fou_couche.py')
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


def fichiers_sensibles(liste: str) -> dict:
    """Sortie de « dpkg-deb -c » → {chemin: « setuid » ou « ajout sensible »}, selon les règles du garde-fou."""
    g, out = garde_fou(), {}
    for l in liste.splitlines():
        c = l.split(None, 5)
        if len(c) != 6 or c[0][0] == 'd':
            continue
        p = re.sub(r'^(bin|sbin|lib|lib64)/', r'usr/\1/', c[5].split(' -> ')[0].removeprefix('./'))
        if c[0][0] == '-' and re.search(r'[sS]', c[0]):
            out[p] = 'setuid'
        elif g.INTERDITS_RE.match(p):
            out[p] = 'interdit'
        elif g.SENSIBLES_RE.fullmatch(p):
            out[p] = 'ajout sensible'
    return out


def verdict_repris(repris: str, vus: dict) -> tuple[list[str], list[str]]:
    """(refus, à vérifier) ; vus : {chemin: (nature, paquet)}"""
    declares = {l[2:].strip() for l in repris.splitlines() if l.startswith('+/')}
    refus = [f'/{p} ({q}) : ' + {'interdit': 'refusé par le garde-fou', 'setuid': 'setuid ou setgid : le retirer (chmod) '
             'dans la chaîne du produit, sinon « + » dans « repris »'}.get(n, 'à déclarer « + » dans « repris »')
             for p, (n, q) in sorted(vus.items()) if p not in declares]
    return refus, [f'+/{p} : dans aucun paquet lu (écrit par la chaîne du produit ?)' for p in sorted(declares - set(vus))]


def lire_paquets(noms: list[str], debs: list[Path], dossier: str) -> dict:
    if noms:
        r = subprocess.run(['apt-get', 'download', *noms], capture_output=True, text=True, env=ENV, cwd=dossier)
        if r.returncode:
            raise Erreur(f'téléchargement : {r.stderr.strip()[-500:]}')
    vus = {}
    for d in [*sorted(Path(dossier).glob('*.deb')), *debs]:
        r = subprocess.run(['dpkg-deb', '-c', str(d)], capture_output=True, text=True, env=ENV)
        if r.returncode:
            raise Erreur(f'{d} : {r.stderr.strip()[-300:]}')
        for p, n in fichiers_sensibles(r.stdout).items():
            vus[p] = (n, d.name.split('_')[0])
    return vus


def essentiels() -> list[str]:
    r = subprocess.run(['apt-cache', 'dumpavail'], capture_output=True, text=True, env=ENV)
    return sorted({re.search(r'^Package: (\S+)', f, re.M).group(1) for f in r.stdout.split('\n\n')
                   if re.search(r'^Essential: yes', f, re.M)})


def main(argv=None) -> int:
    a = argparse.ArgumentParser(description='Répartition des paquets entre le socle et une appli, avant construction.')
    a.add_argument('--paquets', required=True)
    a.add_argument('--recommandes', action='store_true')
    a.add_argument('--build-socle', type=Path, default=ICI / 'construction/build-socle.sh')
    a.add_argument('--repris', type=Path)
    a.add_argument('--deb', type=Path, action='append', default=[])
    o = a.parse_args(argv)
    try:
        with tempfile.TemporaryDirectory() as t:
            vide, statut = f'{t}/vide', f'{t}/statut'
            Path(vide).touch()
            build = o.build_socle.read_text(encoding='utf-8')
            base, _ = analyser(resoudre(vide, ['apt', *essentiels(), *paquets_du_socle(build)]))
            socle, refaits = fiches(base), paquets_refaits(build)
            socle |= {p: refaire(f, refaits[p]) for p, f in fiches(sorted(refaits)).items()}
            Path(statut).write_text(''.join(re.sub(r'^(Package: .*)$', r'\1\nStatus: install ok installed', f, count=1, flags=re.M)
                                            + '\n\n' for f in socle.values()), encoding='utf-8')
            vus, retires = analyser(resoudre(statut, o.paquets.split(), o.recommandes))
            ajoutes = fiches([p for p in vus if p not in socle])
            sensibles = {}
            if o.repris:
                liste = o.repris.read_text(encoding='utf-8')
                Path(t, 'debs').mkdir()
                sensibles = lire_paquets(sorted(ajoutes), o.deb, f'{t}/debs')
    except (Erreur, OSError) as ex:
        print(f'simulation : {ex}', file=sys.stderr)
        return 2
    refus, avis = verdict(socle, ajoutes, vus, retires), []
    if o.repris:
        r, avis = verdict_repris(liste, sensibles)
        refus += r
    print(f'socle : {len(socle)} paquets ; appli : {len(ajoutes)} paquets ajoutés')
    print(' '.join(sorted(ajoutes)))
    for r in refus:
        print(f'REFUS  {r}')
    for r in avis:
        print(f'AVIS   {r}')
    return 1 if refus else 0


if __name__ == '__main__':
    sys.exit(main())
