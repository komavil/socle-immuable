#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fabrique les images d'écran d'une appli : elles vont dans son image, à côté du thème de démarrage du socle.

Usage : ecran-appli.py NOM COULEUR LOGO.png DOSSIER_INTER SORTIE [--decalage DEMARRAGE ACCUEIL]      (Pillow requis, sur le poste seulement)
  NOM, COULEUR : SOCLE_APP et SOCLE_COULEUR de app.conf          LOGO.png : signe seul, carré, fond transparent, 900 points au moins
  --decalage   : déplace le logo vers la gauche (négatif) quand le bord de l'écran couperait un détail
Écrit : demarrage.png (thème de démarrage), accueil.png (accueil et menus), nom.png, couleur.png. accueil.png a des lignes sans
filtre : le peintre du socle (socle_ecran.py) le lit avec zlib seul et ne lit que cette forme.
Mêmes images pour toutes les définitions d'écran : le logo est collé au bord droit et coupé par lui.
"""
import argparse
import os
import struct
import zlib

from PIL import Image, ImageDraw, ImageFont

FOND, LOGO, VU = (0x0e, 0x16, 0x1b), 900, {'demarrage': 594, 'accueil': 464}


def ecrire(im: Image.Image, sortie: str):
    if not sortie.endswith('/accueil.png'):         # lues par plymouth (libpng) : PNG ordinaire
        im.save(sortie, optimize=True)
        print(sortie, os.path.getsize(sortie), 'octets')
        return
    l, h = im.size
    b = im.convert('RGB').tobytes()

    def bloc(nom, d):
        return struct.pack('>I', len(d)) + nom + d + struct.pack('>I', zlib.crc32(nom + d))
    lignes = b''.join(b'\0' + b[y * l * 3:(y + 1) * l * 3] for y in range(h))
    with open(sortie, 'wb') as o:
        o.write(b'\x89PNG\r\n\x1a\n' + bloc(b'IHDR', struct.pack('>IIBBBBB', l, h, 8, 2, 0, 0, 0)) + bloc(b'IDAT', zlib.compress(lignes, 9)) +
                bloc(b'IEND', b''))
    print(sortie, os.path.getsize(sortie), 'octets')


def main():
    p = argparse.ArgumentParser()
    for x in ('nom', 'couleur', 'logo', 'inter', 'sortie'):
        p.add_argument(x)
    p.add_argument('--decalage', nargs=2, type=int, default=(0, 0))
    a = p.parse_args()
    os.makedirs(a.sortie, exist_ok=True)
    f = Image.new('RGBA', (LOGO, LOGO), FOND + (255,))
    f.alpha_composite(Image.open(a.logo).convert('RGBA').resize((LOGO, LOGO), Image.LANCZOS))
    for (page, vu), dec in zip(VU.items(), a.decalage):
        ecrire(f.crop((0, 0, min(LOGO, vu - dec), LOGO)), f'{a.sortie}/{page}.png')
    for t in (84, 60):                          # nom long : plus petit, il ne recouvre pas le logo
        police = ImageFont.truetype(f'{a.inter}/Inter-Bold.ttf', t)
        larg = sum(police.getlength(c) - 2 for c in a.nom)
        if larg < 440:
            break
    im = Image.new('RGB', (round(larg) + 8, 112), FOND)
    d, x = ImageDraw.Draw(im), 0.0
    for c in a.nom:
        d.text((x, 90), c, font=police, fill=(255, 255, 255), anchor='ls')
        x += police.getlength(c) - 2
    ecrire(im, f'{a.sortie}/nom.png')
    ecrire(Image.new('RGB', (1, 1), a.couleur), f'{a.sortie}/couleur.png')


if __name__ == '__main__':
    main()
