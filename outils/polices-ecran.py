#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fabrique ecran/polices.bin : les caractères de l'écran du socle, dessinés d'avance (l'image n'embarque ni police ni moteur de rendu).

Usage : polices-ecran.py DOSSIER_INTER DEJAVU_MONO.ttf ecran        (Pillow requis, sur le poste seulement)
Écrit aussi les images du thème de démarrage : ecran/theme/etape-<langue><code>.png (textes de socle_etapes.ETAPES), rail.png.
Format : zlib( longueur de l'index sur 4 octets, index JSON, opacités sur 8 bits ligne par ligne ).
  index = {police: {"h": hauteur, "c": {caractère: [position, largeur dessinée, avance, décalage x]}}}
"""
import json
import os
import struct
import sys
import zlib

from PIL import Image, ImageDraw, ImageFont

FOND = (0x0e, 0x16, 0x1b)
ASCII = ''.join(chr(c) for c in range(32, 127))
LATIN = ASCII + ''.join(chr(c) for c in range(0xa0, 0x100)) + 'œŒŸ–—‘’“”•…‹›€→←≤≥\u202f\u2011'
TAILLES = {'nom': ('Inter-Bold.ttf', 84, ASCII, -2), 'nom2': ('Inter-Bold.ttf', 60, ASCII, -2),
           'gros': ('Inter-Bold.ttf', 38, LATIN, 0), 'moyen': ('Inter-Bold.ttf', 24, LATIN, 0),
           'texte': ('Inter-Regular.ttf', 22, LATIN, 0), 'mono': (None, 17, LATIN + '█', 0)}


def etapes(inter: str, dossier: str):
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'bin'))
    sys.dont_write_bytecode = True
    import socle_etapes
    p = ImageFont.truetype(os.path.join(inter, 'Inter-Regular.ttf'), 24)
    for code, textes in socle_etapes.ETAPES.items():
        for lg, t in zip(('fr', 'en'), textes):
            im = Image.new('RGB', (round(p.getlength(t)) + 4, 36), FOND)
            ImageDraw.Draw(im).text((0, 26), t, font=p, fill=(0xe9, 0xec, 0xef), anchor='ls')
            im.save(f'{dossier}/etape-{lg}{code}.png', optimize=True)
    Image.new('RGB', (1, 1), (0x1b, 0x2a, 0x32)).save(f'{dossier}/rail.png')
    Image.new('RGB', (1, 1), (0x49, 0xaf, 0xd9)).save(f'{dossier}/couleur-defaut.png')


def main(inter: str, mono: str, dossier: str):
    sortie = os.path.join(dossier, 'polices.bin')
    etapes(inter, os.path.join(dossier, 'theme'))
    index, brut = {}, bytearray()
    for nom, (f, taille, jeu, serre) in TAILLES.items():
        p = ImageFont.truetype(os.path.join(inter, f) if f else mono, taille)
        haut, bas = p.getmetrics()
        cs = {}
        for c in dict.fromkeys(jeu):
            g, _, d, _ = p.getbbox(c)
            g, larg = min(0, g), max(1, d - min(0, g))
            im = Image.new('L', (larg, haut + bas), 0)
            ImageDraw.Draw(im).text((-g, 0), c, font=p, fill=255)
            cs[c] = [len(brut), larg, round(p.getlength(c)) + serre, g]
            brut += im.tobytes()
        index[nom] = {'h': haut + bas, 'c': cs}
    i = json.dumps(index, ensure_ascii=False, separators=(',', ':')).encode()
    with open(sortie, 'wb') as o:
        o.write(zlib.compress(struct.pack('>I', len(i)) + i + brut, 9))
    print(sortie, os.path.getsize(sortie), 'octets')


if __name__ == '__main__':
    main(*sys.argv[1:4])
