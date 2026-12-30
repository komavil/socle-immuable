#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Liste des paires validées (socle, appli) d'un produit : `<app>.paires`, publiée avec chaque version de l'appli.

Une paire n'entre dans la liste qu'APRÈS les essais au banc (outils/banc-deux-images.py) des deux images ensemble.
La liste est ensuite signée par la clé du produit ; une appliance ne propose de mise à jour que vers la dernière paire
de cette liste, et n'accepte jamais une liste de série plus basse que celle qu'elle a déjà.

    paires.py ajouter --liste kyslog.paires --socle dist/socle-0.0.2 --appli dist/kyslog-1.7.1
        ajoute la paire (dernière = courante) ; refus si le manifeste de l'appli n'accepte pas ce socle, ou si une
        ligne du même socle portait un autre noyau
    paires.py retirer --liste kyslog.paires --paire 0.0.2:1.7.1
        retire une paire dont un défaut a été trouvé ; la précédente redevient courante
    paires.py redater --liste kyslog.paires
        même liste, date du jour : à faire (et à signer, publier) au moins une fois par mois sans nouvelle version ; une
        appliance signale une liste de plus de 90 jours, signe d'un miroir figé
    paires.py lire --liste kyslog.paires

Une liste par architecture (ligne ARCHITECTURE, absente pour amd64) : celle du socle et de l'appli donnés.

Chaque écriture augmente SERIE et rend l'ancienne signature fausse : le script efface `<liste>.sig`. Signature :
    gpg --homedir <trousseau du produit> --detach-sign --output kyslog.paires.sig kyslog.paires
"""
from __future__ import annotations

import argparse
import importlib.util
import os
import sys
import time
import types
from pathlib import Path

ICI = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('socle_couches', ICI / 'bin/socle_couches.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)


class SocleErreur(Exception):
    pass


ARCHITECTURES = {'amd64': 'x86-64', 'arm64': 'arm64'}      # nom Debian (socle.env) : nom systemd (manifeste, liste)
C.S = types.SimpleNamespace(SocleErreur=SocleErreur)       # analyse seule : rien du système n'est appelé


def valeurs(f: Path) -> dict:
    if not f.is_file():
        raise SocleErreur(f'{f} absent')
    return dict(l.split('=', 1) for l in f.read_text(encoding='utf-8').splitlines() if '=' in l)


def ecrire(f: Path, app: str, serie: int, paires: list, socles: dict):
    arch = '' if C.ARCH == 'x86-64' else f'ARCHITECTURE={C.ARCH}\n'
    utiles = [v for v in sorted(socles, key=C.num) if any(p[0] == v for p in paires)]
    texte = (f'PAIRES=1\nAPP={app}\nSERIE={serie}\nDATE={time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}\nCOURANTE={":".join(paires[-1])}\n{arch}'
             + ''.join(f'SOCLE={v}:{socles[v]["noyau"]}:{socles[v]["niveau"]}\n' for v in utiles)
             + ''.join(f'PAIRE={":".join(p)}\n' for p in paires))
    C.paires_analyser(texte, app)                           # relue par la règle même des appliances
    tmp = f.with_name(f.name + '.part')
    tmp.write_text(texte, encoding='utf-8')
    os.replace(tmp, f)
    Path(str(f) + '.sig').unlink(missing_ok=True)


def lire(f: Path) -> tuple[str, dict]:
    texte = f.read_text(encoding='utf-8')
    app = next((l[4:] for l in texte.splitlines() if l.startswith('APP=')), '')
    C.ARCH = next((l[13:] for l in texte.splitlines() if l.startswith('ARCHITECTURE=')), 'x86-64')
    return app, C.paires_analyser(texte, app)


def ajouter(liste: Path, dsocle: Path, dappli: Path) -> str:
    s, e = valeurs(dsocle / 'socle.env'), valeurs(dappli / 'couche.env')
    socle = {'version': s['VERSION'], 'noyau': s['NOYAU'], 'niveau': s['NIVEAU']}
    man = C.manifeste_analyser((dappli / f'{e["APP"]}_{e["VERSION"]}.manifeste').read_text(encoding='utf-8'))
    C.ARCH = ARCHITECTURES[s.get('ARCH', 'amd64')]            # celle du socle, pas de cette machine
    refus = C.compatible_versions(man, socle)
    if refus:
        raise SocleErreur(f'{e["APP"]} {e["VERSION"]} et socle {socle["version"]} : {refus}')
    serie, paires, socles = 0, [], {}
    if liste.exists():
        arch = C.ARCH
        app, l = lire(liste)
        if C.ARCH != arch:
            raise SocleErreur(f'{liste} est la liste de l\'architecture {C.ARCH}, ce socle est {arch} : une liste par architecture')
        if app != e['APP']:
            raise SocleErreur(f'{liste} est la liste de « {app} », pas de « {e["APP"]} »')
        serie, paires, socles = l['serie'], l['paires'], l['socles']
    connu = socles.get(socle['version'])
    if connu and connu != socle:
        raise SocleErreur(f'socle {socle["version"]} déjà dans la liste avec un autre noyau ou niveau '
                          f'({connu["noyau"]}, {connu["niveau"]}) : une version publiée ne change pas')
    p = (socle['version'], e['VERSION'])
    if p in paires:
        raise SocleErreur(f'paire {":".join(p)} déjà dans la liste')
    if paires and (C.num(p[0]) < C.num(paires[-1][0]) or C.num(p[1]) < C.num(paires[-1][1])):
        raise SocleErreur(f'paire {":".join(p)} plus ancienne que la paire courante {":".join(paires[-1])}')
    ecrire(liste, e['APP'], serie + 1, paires + [p], socles | {socle['version']: socle})
    return f'paire {":".join(p)} ajoutée (série {serie + 1}) : à signer avec la clé de {e["APP"]}'


def retirer(liste: Path, paire: str) -> str:
    app, l = lire(liste)
    p = tuple(paire.split(':'))
    if p not in l['paires']:
        raise SocleErreur(f'paire {paire} absente de la liste')
    reste = [x for x in l['paires'] if x != p]
    if not reste:
        raise SocleErreur('dernière paire de la liste : une liste vide n\'est pas publiable')
    ecrire(liste, app, l['serie'] + 1, reste, l['socles'])
    return f'paire {paire} retirée (série {l["serie"] + 1}, courante {":".join(reste[-1])}) : à signer avec la clé de {app}'


def redater(liste: Path) -> str:
    app, l = lire(liste)
    ecrire(liste, app, l['serie'] + 1, l['paires'], l['socles'])
    return f'liste redatée (série {l["serie"] + 1}, courante {":".join(l["courante"])}) : à signer avec la clé de {app}'


def main(argv=None) -> int:
    a = argparse.ArgumentParser(description='Liste des paires validées (socle, appli) d\'un produit.')
    a.add_argument('action', choices=('ajouter', 'retirer', 'redater', 'lire'))
    a.add_argument('--liste', type=Path, required=True)
    a.add_argument('--socle', type=Path, help='dossier des fichiers du socle (socle.env)')
    a.add_argument('--appli', type=Path, help='dossier des fichiers de l\'appli (couche.env, manifeste)')
    a.add_argument('--paire', help='<socle>:<appli>')
    o = a.parse_args(argv)
    try:
        if o.action == 'ajouter':
            if not o.socle or not o.appli:
                raise SocleErreur('ajouter : --socle et --appli requis')
            print(ajouter(o.liste, o.socle, o.appli))
        elif o.action == 'retirer':
            print(retirer(o.liste, o.paire or ''))
        elif o.action == 'redater':
            print(redater(o.liste))
        else:
            app, l = lire(o.liste)
            print(f'{app} : série {l["serie"]}, date {C.publication(l)["etat"]}, courante {":".join(l["courante"])}')
            for p in l['paires']:
                print(f'  {":".join(p)}  {C.support(p, l)}  noyau {l["socles"][p[0]]["noyau"]}')
        return 0
    except (SocleErreur, OSError, KeyError, UnicodeDecodeError) as ex:
        print(f'paires : {ex}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
