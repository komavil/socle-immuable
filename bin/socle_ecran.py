# SPDX-License-Identifier: AGPL-3.0-or-later
"""Écran graphique de la console : accueil, menus, erreurs, mise en service, au logo et à la couleur de l'appli.

Le démarrage et l'arrêt sont affichés par plymouth (thème ecran/theme, même dessin) ; ce module dessine ce qu'il n'a pas : l'accueil
permanent, les menus, la connexion, le choix de configuration et la page d'erreur. Bibliothèque standard seulement : le tampon d'image du
noyau (/dev/fb0, 32 bits) est peint directement et la console virtuelle mise en mode graphique (KDSETMODE), le noyau n'y écrit donc plus.
Les images viennent de l'image de l'appli, déjà vérifiée ; aucun fichier d'une autre origine n'est affiché.

Sans tampon d'image utilisable (port série, 16 couleurs, carte inconnue) : ouvrir() rend None, l'appelant garde l'écran texte.
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import mmap
import os
import re
import select
import struct
import subprocess
import termios
import textwrap
import time
import tty
import zlib

ICI = os.path.dirname(os.path.realpath(__file__))
THEME = '/usr/share/plymouth/themes/socle'
FB, TTY = '/dev/fb0', '/dev/tty1'
FOND, TEXTE, PALE, BLANC, RAIL, NUIT = (0x0e, 0x16, 0x1b), (0xe9, 0xec, 0xef), (0xa6, 0xb5, 0xbe), (255, 255, 255), (0x1b, 0x2a, 0x32), (0x0e, 0x16, 0x1b)
VERT, ORANGE, ROUGE = (0x7c, 0xc1, 0x42), (0xf5, 0xa6, 0x23), (0xff, 0x7b, 0x6b)
DEFAUT = (0x49, 0xaf, 0xd9)
KDSETMODE, KD_TEXT, KD_GRAPHICS = 0x4B3A, 0, 1
ACTIVE = '/sys/class/tty/tty0/active'      # console affichée
FBIOGET_VSCREENINFO, FBIOPUT_VSCREENINFO, FBIOGET_FSCREENINFO = 0x4600, 0x4601, 0x4602
FB_ACTIVATE_NOW, FB_ACTIVATE_FORCE = 0, 128      # linux/fb.h ; champ « activate » de fb_var_screeninfo : octet 84
MARGE, BARRE = 66, 16


def couleur(t: str) -> tuple:
    m = re.fullmatch(r'#([0-9a-fA-F]{6})', str(t or '').strip())
    return tuple(bytes.fromhex(m[1])) if m else DEFAUT


def _luminance(c) -> float:
    v = [x / 255 / 12.92 if x / 255 <= .03928 else ((x / 255 + .055) / 1.055) ** 2.4 for x in c]
    return .2126 * v[0] + .7152 * v[1] + .0722 * v[2]


def contraste(a, b) -> float:
    h, l = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (h + .05) / (l + .05)


def lisible(c) -> tuple:
    """Couleur du texte posé sur un aplat : la plus contrastée du fond de l'écran et du blanc."""
    return max((NUIT, BLANC), key=lambda t: contraste(t, c))


class Polices:
    def __init__(self, chemin: str):
        with open(chemin, 'rb') as f:
            b = zlib.decompressobj().decompress(f.read(4 << 20), 16 << 20)
        n = struct.unpack('>I', b[:4])[0]
        self.index, self.brut = json.loads(b[4:4 + n]), b[4 + n:]

    def glyphe(self, police: str, c: str):
        p = self.index[police]
        g = p['c'].get(c) or p['c'].get({'—': '-', '–': '-', '’': "'", '\xa0': ' ', '\u202f': ' '}.get(c, '?')) or p['c']['?']
        return g, p['h']

    def largeur(self, police: str, t: str) -> int:
        return sum(self.glyphe(police, c)[0][2] for c in t)


def lire_logo(chemin: str) -> tuple[int, int, bytes] | None:
    """(largeur, hauteur, pixels BGRX). Seule forme lue : celle qu'écrit outils/ecran-appli.py (RVB, lignes sans filtre)."""
    try:
        with open(chemin, 'rb') as f:
            b = f.read(4 << 20)
        if b[:8] != b'\x89PNG\r\n\x1a\n' or b[12:16] != b'IHDR':
            return None
        l, h, prof, genre, _, _, entrelace = struct.unpack('>IIBBBBB', b[16:29])
        if (prof, genre, entrelace) != (8, 2, 0) or not 0 < l <= 2000 or not 0 < h <= 2000:
            return None
        i, idat = 8, b''
        while i + 8 <= len(b):
            n, nom = struct.unpack('>I4s', b[i:i + 8])
            if nom == b'IDAT':
                idat += b[i + 8:i + 8 + n]
            i += 12 + n
        pas = l * 3 + 1
        r = zlib.decompressobj().decompress(idat, pas * h)
        if len(r) != pas * h or any(r[y * pas] for y in range(h)):
            return None
        rvb = b''.join(r[y * pas + 1:(y + 1) * pas] for y in range(h))
        out = bytearray(l * h * 4)
        out[0::4], out[1::4], out[2::4] = rvb[2::3], rvb[1::3], rvb[0::3]
        return l, h, bytes(out)
    except (OSError, struct.error, zlib.error):
        return None


class Toile:
    """Image BGRX en mémoire. k : agrandissement entier (écrans de 1536 lignes et plus) ; les mesures reçues sont celles d'avant."""

    def __init__(self, l: int, h: int, polices: Polices, k: int = 1):
        self.k, self.L, self.H, self.p = k, l, h, polices
        self.l, self.h, self.pas = l // k, h // k, l * 4
        self.b = bytearray(self.pas * h)

    def rect(self, x, y, l, h, c):
        k = self.k
        x, y, l, h = max(0, int(x)) * k, max(0, int(y)) * k, int(l) * k, int(h) * k
        l, h = min(l, self.L - x), min(h, self.H - y)
        if l <= 0 or h <= 0:
            return
        ligne = bytes((c[2], c[1], c[0], 0)) * l
        for j in range(y, y + h):
            d = j * self.pas + x * 4
            self.b[d:d + l * 4] = ligne

    def pastille(self, x, y, l, h, c):
        """Rectangle à bouts ronds."""
        r = h / 2
        for j in range(h):
            e = r - (max(0, r * r - (j + .5 - r) ** 2)) ** .5
            self.rect(round(x + e), y + j, round(l - 2 * e), 1, c)

    def image(self, im, x, y, force: float = 1.0):
        """force < 1 : image fondue vers le fond de l'écran."""
        il, ih, px = im
        k = self.k
        if force < 1:
            q = bytearray(px)
            for i, f in ((0, FOND[2]), (1, FOND[1]), (2, FOND[0])):
                q[i::4] = px[i::4].translate(bytes(round(f + (v - f) * force) for v in range(256)))
            px = bytes(q)
        g, d = max(0, -x), min(il, self.l - x)
        if d <= g:
            return
        for j in range(max(0, -y), min(ih, self.h - y)):
            r = px[(j * il + g) * 4:(j * il + d) * 4]
            if k > 1:
                m = memoryview(r).cast('I')
                r = b''.join(m[i:i + 1].tobytes() * k for i in range(len(m)))
            for z in range(k):
                o = ((y + j) * k + z) * self.pas + (x + g) * k * 4
                self.b[o:o + len(r)] = r

    def texte(self, x, y, t: str, police: str = 'texte', c=TEXTE, large: int | None = None) -> int:
        """Écrit une ligne, coupée à « large » ; rend l'abscisse de fin."""
        k, b, pas, brut = self.k, self.b, self.pas, self.p.brut
        limite = min(self.l, x + large if large else self.l)
        B, V, R = c[2], c[1], c[0]
        for car in t:
            (pos, larg, av, dx), haut = self.p.glyphe(police, car)
            if x + av > limite:
                break
            for j in range(haut):
                ligne = brut[pos + j * larg:pos + (j + 1) * larg]
                if y + j < 0 or y + j >= self.h or not any(ligne):
                    continue
                for i, a in enumerate(ligne):
                    if not a or not 0 <= x + dx + i < self.l:
                        continue
                    for z in range(k):
                        o = ((y + j) * k + z) * pas + (x + dx + i) * k * 4
                        for _ in range(k):
                            if a == 255:
                                b[o], b[o + 1], b[o + 2] = B, V, R
                            else:
                                n = 255 - a
                                b[o] = (b[o] * n + B * a) // 255
                                b[o + 1] = (b[o + 1] * n + V * a) // 255
                                b[o + 2] = (b[o + 2] * n + R * a) // 255
                            o += 4
            x += av
        return x


class Dessin:
    """Les pages, sur une Toile : aucune entrée ni sortie. marque = {'app', 'couleur', 'image'}."""

    def __init__(self, l: int, h: int, marque: dict, polices: Polices):
        k = max(1, min(l // 1280, h // 1024)) if h >= 1536 else 1
        self.t = Toile(l, h, polices, k)
        self.m, self.c, self.fonds = marque, marque['couleur'], {}
        self.l, self.h = self.t.l, self.t.h

    def _fond(self, force: float):
        """Fond et logo coupé par le bord droit ; une seule fois par force."""
        cle = force
        if cle not in self.fonds:
            self.t.rect(0, 0, self.l, self.h, FOND)
            im = self.m.get('image')          # déjà coupée au bord droit (outils/ecran-appli.py)
            if im:
                self.t.image(im, max(self.l - im[0], 470 if self.l < 1024 else 0), (self.h - im[1]) // 2, force)
            self.fonds[cle] = bytes(self.t.b)
        self.t.b[:] = self.fonds[cle]

    def _y(self, y: int) -> int:
        """Hauteurs données pour 768 lignes, resserrées sur un écran plus petit."""
        return y * self.h // 768 if self.h < 768 else y

    def _police_nom(self, nom: str) -> str:
        return 'nom' if self.t.p.largeur('nom', nom) < 440 else 'nom2'

    def _barre(self, part: float | None = None, c=None):
        t, y = self.t, self.h - BARRE
        t.rect(0, y, self.l, BARRE, RAIL)
        t.rect(0, y, self.l if part is None else round(self.l * max(0.0, min(1.0, part))), BARRE, c or self.c)

    def _replier(self, lignes, police: str, large: int) -> list[str]:
        n = max(20, large // self.t.p.largeur(police, 'n'))
        out = []
        for l in lignes:
            avert, l = l.startswith('!'), l[1:] if l.startswith('!') else l
            r = len(l) - len(l.lstrip(' '))
            for m in textwrap.wrap(l, n, subsequent_indent=' ' * (r + 2), drop_whitespace=False) or ['']:
                out.append('!' + m if avert else m)
        return out

    def _tete(self, app: str, version: str, nb: int) -> bool:
        """Fond, nom et version de l'accueil ; nb : lignes attendues sous le nom. Rend True quand la place manque (nom plus petit)."""
        t, serre = self.t, self.h < 700 or nb > (5 if self.h < 800 else 7)
        self._fond(1.0)
        p = 'gros' if serre else self._police_nom(app)
        t.texte(MARGE - 4, self._y(48) + (22 if p == 'nom2' else 0), app, p, BLANC)
        t.texte(MARGE, self._y(48) + (46 if serre else 100), version, 'texte', PALE)
        return serre

    def attente(self, version: str = '', lignes: int = 0):
        """Haut de l'accueil, tout de suite après plymouth : le reste s'y ajoute dès que l'état de la machine est lu."""
        self._tete(self.m['app'], version, lignes + 2)
        self._barre()

    def progression(self, p: dict):
        """p : app, version, titre (étape en cours, ou phrase claire de l'erreur), part (0 à 1), erreur (bool), lignes (détail), aide."""
        t = self.t
        self._fond(.16 if p.get('lignes') else 1.0)
        x = t.texte(MARGE - 2, self._y(56), p['app'], 'gros', BLANC)
        t.texte(x + 16, self._y(56) + 15, p.get('version', ''), 'texte', PALE)
        y = self._y(150)
        for m in textwrap.wrap(p['titre'], max(20, (self.l - 2 * MARGE) // 13)):
            t.texte(MARGE, y, m, 'moyen', ROUGE if p.get('erreur') else TEXTE)
            y += 34
        y += 24
        for l in self._replier(p.get('lignes') or [], 'mono', self.l - 2 * MARGE):
            if y > self.h - 96:
                break
            t.texte(MARGE, y, l.lstrip('!'), 'mono', PALE)
            y += 24
        if p.get('aide'):
            t.texte(MARGE, self.h - 60, p['aide'], 'texte', TEXTE, self.l - 2 * MARGE)
        self._barre(p.get('part', 0), ROUGE if p.get('erreur') else None)

    def accueil(self, a: dict):
        """a : app, version, invite, urls, machine (titre, nom), etat [(niveau, texte)], lignes [(libellé, valeur)], bouton, autre."""
        t, lignes = self.t, a.get('lignes') or []
        bas = self.h - 128
        serre = self._tete(a['app'], a['version'], len(lignes) + 2 * len(a['etat']) + (9 if len(a['urls']) > 2 else 0))
        im = self.m.get('image')
        libre = max(430, self.l - im[0] - MARGE - 16) if im else self.l - 2 * MARGE      # rien ne passe sur le logo
        y = self._y(48) + (90 if serre else 192)
        t.texte(MARGE, y, a['invite'], 'texte', PALE)
        y += 30
        for u in a['urls'][:4]:
            gros = not serre and t.p.largeur('gros', u) < libre
            t.texte(MARGE, y, u, 'gros' if gros else 'moyen', BLANC, libre)
            y += 48 if gros else 32
        y += 6 if serre else 20
        x = t.texte(MARGE, y, a['machine'][0], 'texte', PALE)
        if serre:
            t.texte(x + 12, y - 1, a['machine'][1], 'moyen', TEXTE, libre - x + MARGE)
            y += 36
        else:
            t.texte(MARGE, y + 28, a['machine'][1], 'moyen', TEXTE, libre)
            y += 76
        for niveau, texte in a['etat']:
            t.pastille(MARGE, y + 8, 12, 12, {'ok': VERT, 'attention': ORANGE}.get(niveau, ROUGE))
            for m in textwrap.wrap(texte, max(20, (libre - 26) // 11))[:3]:
                t.texte(MARGE + 26, y, m, 'texte', TEXTE)
                y += 28
            y += 4
        y += 8
        col = min(max((t.p.largeur('texte', l) for l, _ in lignes), default=0) + 24, libre * 3 // 5)
        n = (libre - col) // t.p.largeur('mono', 'n')
        for libelle, valeur in lignes:
            # valeur à chasse fixe (code, empreinte, mot de passe) ; une empreinte est coupée entre deux octets
            pas = n // 3 * 3 if re.fullmatch(r'[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2})+', valeur) else n
            morceaux = [valeur[i:i + pas] for i in range(0, len(valeur), pas)] if ' ' not in valeur else textwrap.wrap(valeur, n)
            if y + 23 * len(morceaux) > bas - 8:
                break
            t.texte(MARGE, y, libelle, 'texte', PALE, col - 12)
            for m in morceaux:
                t.texte(MARGE + col, y + 3, m, 'mono', TEXTE)
                y += 23
            y += 7
        larg = t.p.largeur('moyen', a['bouton']) + 64
        t.pastille(MARGE, bas, larg, 56, self.c)
        t.texte(MARGE + 32, bas + 13, a['bouton'], 'moyen', lisible(self.c))
        cote = MARGE + larg + 28 + t.p.largeur('texte', a['autre']) <= self.l - 16           # sinon sous le bouton (petit écran)
        t.texte(MARGE + larg + 28 if cote else MARGE, bas + (14 if cote else 68), a['autre'], 'texte', TEXTE)
        self._barre()

    def page(self, titre: str, lignes: list[str], pied: str = '', choix: int | None = None, saisie: str | None = None,
             part: float | None = None):
        """part : avancement du démarrage (menu de configuration). choix : rang de l'entrée choisie ; les entrées de menu (« [1] … ») sont alors en grand, sauf si elles ne tiennent pas."""
        t, large = self.t, self.l - 2 * MARGE
        self._fond(.16)
        t.texte(MARGE - 2, self._y(40), titre, 'gros' if t.p.largeur('gros', titre) < large else 'moyen', BLANC, self.l - MARGE)
        y, bas = self._y(116), self.h - 112
        colonnes = any(re.search(r'\S {2,}\S', l) for l in lignes)              # tableau aligné : chasse fixe
        grand = choix is not None and not colonnes and all(t.p.largeur('texte', l) < large for l in lignes)
        gros = grand and self.h >= 1000 and len(lignes) * 52 <= bas - y        # grand écran : entrées agrandies d'autant
        pas = min(52 if gros else 40, (bas - y) // max(1, len(lignes))) if grand else 26
        grand = grand and pas >= 30
        police, pas = ('moyen' if gros else 'texte', pas) if grand else ('mono', 26)
        for i, l in enumerate(lignes):
            pris = choix is not None and i == choix
            m = re.fullmatch(r'\[(.)\] (.*)', l) if grand else None
            for r in ([l] if grand else self._replier([l], 'mono', large)):
                if y > bas - 24:
                    break
                if pris:
                    (t.pastille if grand else t.rect)(MARGE - 16, y - 4, large + 32, 36 if grand else 26, self.c)
                c = lisible(self.c) if pris else ORANGE if r.startswith('!') else TEXTE
                if m:
                    t.texte(MARGE, y, m[1], police, c if pris else self.c)
                    t.texte(MARGE + 34, y, m[2], police, c)
                else:
                    t.texte(MARGE, y, r.lstrip('!'), police, c)
                y += pas
        if saisie is not None:
            t.rect(MARGE - 14, self.h - 104, large + 28, 38, RAIL)
            while saisie and t.p.largeur('texte', saisie) > large - 14:
                saisie = saisie[1:]
            f = t.texte(MARGE, self.h - 99, saisie, 'texte', BLANC)
            t.rect(f + 2, self.h - 98, 10, 25, self.c)
        if pied:
            t.texte(MARGE, self.h - 54, pied, 'texte', PALE, self.l - MARGE)
        self._barre(part)


class Tampon:
    """/dev/fb0. OSError si le format n'est pas du 32 bits RVB : l'appelant garde l'écran texte."""

    def __init__(self, chemin: str | None = None):
        self.fd = os.open(chemin or FB, os.O_RDWR | os.O_CLOEXEC)
        try:
            v = bytearray(160)
            fcntl.ioctl(self.fd, FBIOGET_VSCREENINFO, v)
            self.l, self.h, _, _, ox, oy, self.bpp = struct.unpack_from('=7I', v)
            rouge, vert, bleu = (struct.unpack_from('=2I', v, 32 + 12 * i) for i in range(3))
            f = bytearray(80)
            fcntl.ioctl(self.fd, FBIOGET_FSCREENINFO, f)
            adr = struct.calcsize('@L')
            self.pas = struct.unpack_from('@I', f, 16 + adr + 4 * 4 + 3 * 2 + 2)[0]
            if self.bpp != 32 or (rouge, vert, bleu) != ((16, 8), (8, 8), (0, 8)) or self.l < 640 or self.h < 400 or self.pas < self.l * 4:
                raise OSError(f'tampon d\'image {self.l}x{self.h}, {self.bpp} bits : non pris en charge')
            self.debut = oy * self.pas + ox * 4
            self.m = mmap.mmap(self.fd, self.debut + self.pas * self.h)
            struct.pack_into('=I', v, 84, FB_ACTIVATE_NOW | FB_ACTIVATE_FORCE)
            self.reprise = v
        except (OSError, ValueError, struct.error) as x:
            os.close(self.fd)
            raise OSError(str(x)) from None

    def montrer(self, b):
        n = self.l * 4
        if self.pas == n:
            self.m[self.debut:self.debut + n * self.h] = bytes(b)
        else:
            for y in range(self.h):
                o = self.debut + y * self.pas
                self.m[o:o + n] = bytes(b[y * n:(y + 1) * n])
        self.reprendre()

    def reprendre(self):
        """plymouth rend la carte sans remettre ce tampon à l'écran (pilote DRM) : réglage identique forcé une fois, après la première
        image. Refusé ou sans effet avec un tampon EFI, qui est toujours affiché."""
        if self.reprise:
            with contextlib.suppress(OSError):
                fcntl.ioctl(self.fd, FBIOPUT_VSCREENINFO, self.reprise)
            self.reprise = None

    def fermer(self):
        self.m.close()
        os.close(self.fd)


class Clavier:
    """Touches de la console, sans écho. Mêmes noms que l'écran texte : ENTREE, ECHAP, HAUT, BAS, RETOUR, un caractère, '' (ignorée), None."""

    def __init__(self, fd: int):
        self.fd, self.file = fd, b''
        self.avant = termios.tcgetattr(fd)
        tty.setraw(fd)

    def touche(self, attente: float) -> str | None:
        if not self.file:
            if not select.select([self.fd], [], [], max(0, attente))[0]:
                return None
            self.file = os.read(self.fd, 256)
            if not self.file:
                raise OSError('console fermée')
        b = self.file
        if b[0] == 0x1b:
            if len(b) == 1 and select.select([self.fd], [], [], 0.03)[0]:
                b = self.file = b + os.read(self.fd, 256)
            m = re.match(rb'\x1b(?:\[\[[A-E]|\[[0-9;]*[@-~]|O[ -~])', b)
            if m:
                self.file = b[m.end():]
                return {b'A': 'HAUT', b'B': 'BAS'}.get(m[0][-1:] if len(m[0]) == 3 else b'', '')
            self.file = b[1:]
            return 'ECHAP'
        n = 1 if b[0] < 0xc0 else 2 if b[0] < 0xe0 else 3 if b[0] < 0xf0 else 4
        c, self.file = b[:n].decode('utf-8', 'ignore'), b[n:]
        if c in ('\r', '\n'):
            return 'ENTREE'
        if c in ('\x7f', '\b'):
            return 'RETOUR'
        return c if c and c.isprintable() else ''

    def rendre(self):
        with contextlib.suppress(termios.error, OSError):
            termios.tcsetattr(self.fd, termios.TCSANOW, self.avant)


class EcranGraphique:
    """Même interface que l'écran texte de socle_console, plus accueil() et progression()."""

    def __init__(self, marque: dict, polices: Polices, tampon=None, fd: int | None = None):
        self.marque, self.polices, self.dernier = marque, polices, None
        self.fb = tampon or Tampon()
        self.fd = fd if fd is not None else os.open(TTY, os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC)
        self.d = Dessin(self.fb.l, self.fb.h, marque, polices)
        self.clavier = Clavier(self.fd)
        self.vu, self.console = True, os.path.basename(TTY)
        self.affichee = self._suivre()
        self._mode(KD_GRAPHICS)

    def _mode(self, m: int):
        with contextlib.suppress(OSError):
            fcntl.ioctl(self.fd, KDSETMODE, m)

    def _devant(self) -> bool:
        """Notre console est-elle celle affichée ? (Alt+F2 : on ne peint pas par-dessus une autre.)"""
        try:
            with open(ACTIVE) as f:
                return f.read().strip() == self.console
        except OSError:
            return True

    def _peindre(self, *quoi):
        """Rien n'est repeint si rien n'a changé ; une carte graphique qui change de pilote refait le tampon."""
        devant = self._devant()
        try:
            if os.stat(FB).st_rdev != os.fstat(self.fb.fd).st_rdev or self._taille_changee():
                raise OSError
        except (OSError, AttributeError):
            self._rouvrir()
        if devant and (quoi != self.dernier or not self.vu):
            getattr(self.d, quoi[0])(*quoi[1:])
            self.fb.montrer(self.d.t.b)
            self.dernier = quoi
        self.vu = devant

    def _taille_changee(self) -> bool:
        v = bytearray(160)
        fcntl.ioctl(self.fb.fd, FBIOGET_VSCREENINFO, v)
        return struct.unpack_from('=2I', v) != (self.fb.l, self.fb.h)

    def _rouvrir(self):
        try:
            neuf = Tampon()
        except OSError:
            return                     # pilote en cours de remplacement : prochain passage
        with contextlib.suppress(Exception):
            self.fb.fermer()
        self.fb, self.d, self.dernier = neuf, Dessin(neuf.l, neuf.h, self.marque, self.polices), None

    def page(self, titre, lignes, pied='', choix=None, part=None):
        self.courante = (titre, list(lignes), pied, choix)
        self._peindre('page', *self.courante, None, part)

    def accueil(self, a: dict):
        self._peindre('accueil', a)

    def attente(self, version: str = '', lignes: int = 0):
        self._peindre('attente', version, lignes)

    def progression(self, p: dict):
        self._peindre('progression', p)

    def _suivre(self) -> int | None:
        """Le noyau signale chaque changement de console sur ce fichier (POLLPRI), une fois qu'il a été lu."""
        try:
            fd = os.open(ACTIVE, os.O_RDONLY | os.O_CLOEXEC)
            os.read(fd, 64)
            return fd
        except OSError:
            return None

    def _console_changee(self):
        """Retour par Alt+F1 : plymouth a laissé la console en mode texte, le noyau y remet donc son texte ; image remise aussitôt."""
        os.lseek(self.affichee, 0, os.SEEK_SET)
        self.vu = False
        if os.read(self.affichee, 64).decode('ascii', 'ignore').strip() == self.console and self.dernier:
            self._mode(KD_GRAPHICS)
            self._peindre(*self.dernier)

    def touche(self, attente):
        fin = time.monotonic() + max(0, attente)
        while self.affichee is not None and not self.clavier.file:
            reste = max(0, fin - time.monotonic())
            pret, _, change = select.select([self.fd], [], [self.affichee], reste)
            if change:
                self._console_changee()
            if pret:
                break
            if not change or not reste:
                return None
        return self.clavier.touche(max(0, fin - time.monotonic()))

    def saisir(self, invite, defaut='', masque=False, attente=600):
        texte, fin = '' if masque else defaut, time.monotonic() + attente
        titre, lignes, pied, _ = getattr(self, 'courante', ('', [], '', None))
        while True:
            self._peindre('page', titre, lignes, pied, None, invite + ('•' * len(texte) if masque else texte))
            reste = fin - time.monotonic()
            if reste <= 0:
                return None
            k = self.touche(min(reste, 1.0))
            if k is None:
                continue
            fin = time.monotonic() + attente
            if k == 'ENTREE':
                return texte
            if k == 'ECHAP':
                return None
            if k == 'RETOUR':
                texte = texte[:-1]
            elif len(k) == 1 and len(texte) < 256:
                texte += k

    def en_texte(self):
        """Console rendue au mode texte, vide (messages du démarrage, shell)."""
        self.clavier.rendre()
        self._mode(KD_TEXT)
        with contextlib.suppress(OSError):
            os.write(self.fd, b'\x1b[0m\x1b[H\x1b[2J\x1b[3J\x1b[?25h')
        self.dernier = None

    def en_image(self):
        with contextlib.suppress(OSError):
            os.write(self.fd, b'\x1b[H\x1b[2J\x1b[3J')
        self._mode(KD_GRAPHICS)
        self.clavier = Clavier(self.fd)
        self.dernier = None

    def messages(self):
        """Journal du démarrage, en texte, jusqu'à la prochaine touche."""
        self.en_texte()
        p = None
        try:
            p = subprocess.Popen(['journalctl', '-b', '-n', '60', '-f', '-o', 'short-monotonic', '--no-pager'], stdin=subprocess.DEVNULL, stdout=self.fd,
                                 stderr=subprocess.DEVNULL)
            select.select([self.fd], [], [], 300)
        except OSError:
            pass
        finally:
            if p:
                p.kill()
                p.wait()
            with contextlib.suppress(termios.error):
                termios.tcflush(self.fd, termios.TCIFLUSH)
            self.en_image()

    def fin(self, texte: bool = False):
        """Fin du processus : l'image reste (l'écran suivant la remplace) et le clavier est rendu. texte : console rendue vide, en mode texte."""
        self.en_texte() if texte else self.clavier.rendre()


def marque(conf: dict, dossier: str | None = None) -> dict:
    """Nom et couleur déclarés dans app.conf (SOCLE_APP, SOCLE_COULEUR) ; accueil.png à côté du thème de démarrage, dans l'image de l'appli."""
    return {'app': conf.get('SOCLE_APP', ''), 'couleur': couleur(conf.get('SOCLE_COULEUR', '')),
            'image': lire_logo(os.path.join(dossier or THEME, 'accueil.png'))}


def charger(conf: dict) -> tuple[dict, Polices]:
    """Marque et polices, lues une fois ; la console les charge pendant que plymouth tient encore l'écran."""
    if not _CHARGE:
        _CHARGE.append((marque(conf), Polices(os.path.join(ICI, 'polices.bin'))))
    return _CHARGE[0]


_CHARGE: list = []


def preparer(conf: dict, version: str, lignes: int):
    """Haut de l'accueil écrit dans le tampon du noyau pendant que plymouth tient la carte. Tampon gardé ouvert et prêt pour reprendre()."""
    m, polices = charger(conf)
    fb = Tampon()
    try:
        d = Dessin(fb.l, fb.h, m, polices)
        d.attente(version, lignes)
        reprise, fb.reprise = fb.reprise, None                     # plymouth garde l'écran : rien à forcer encore
        fb.montrer(d.t.b)
        fb.reprise = reprise
    except BaseException:
        fb.fermer()
        raise
    _PRETE[:] = [(fb, d.t.b, _plymouth_pid())]
    _mode_image()


def reprendre():
    """Dès que plymouth a lâché la carte : elle est éteinte, et l'écran d'une VM montre alors des rayures. Elle est rallumée d'abord, sur
    l'image déjà prête. plymouth met encore un instant à finir et remet alors la console de texte, noire : image réécrite ensuite."""
    if not _PRETE:
        return
    fb, image, pid = _PRETE.pop()
    try:
        fb.reprendre()
        fin = time.monotonic() + 2
        while pid and os.path.exists(f'/proc/{pid}') and time.monotonic() < fin:
            time.sleep(0.01)
        _mode_image()
        fb.montrer(image)
    finally:
        fb.fermer()


def _plymouth_pid() -> int | None:
    """Lu pendant qu'il tourne : il efface ce fichier avant d'avoir fini."""
    try:
        with open('/run/plymouth/pid') as f:
            return int(f.read())
    except (OSError, ValueError):
        return None


_PRETE: list = []


def _mode_image():
    fd = os.open(TTY, os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC)
    try:
        fcntl.ioctl(fd, KDSETMODE, KD_GRAPHICS)                    # le noyau ne redessine pas sa console de texte par-dessus
    finally:
        os.close(fd)


def ouvrir(conf: dict) -> EcranGraphique | None:
    """L'écran graphique, ou None : l'appelant garde alors l'écran texte."""
    try:
        return EcranGraphique(*charger(conf))
    except (OSError, ValueError, KeyError, zlib.error, struct.error, termios.error):
        return None
