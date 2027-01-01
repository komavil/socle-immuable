"""Disposition du clavier de la console (français ou US), la même dans l'installateur, à l'écran du mot de passe et dans le shell.

Tables ecran/claviers/*.bmap, au format binaire de « loadkeys -b » (recette : docs/technique.md, « Clavier de la console ») : posées dans le
noyau par KDSKBENT (ioctl_console(2)), sans le paquet kbd. Le choix est un mot, « fr » ou « us », sur la partition de configuration ; toute
autre valeur est ignorée. Sans choix : disposition de la langue de l'appliance."""
import fcntl
import os
import struct

CLAVIERS = ('us', 'fr')
FICHIER = 'clavier'
KDSKBENT = 0x4B47
DOSSIER = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'claviers')
CARTES, TOUCHES = 256, 128


def table(nom: str, dossier: str | None = None) -> list[tuple[int, int, int]]:
    """(modificateurs, touche, valeur) de chaque touche."""
    if nom not in CLAVIERS:
        raise ValueError('clavier : fr ou us')
    with open(os.path.join(dossier or DOSSIER, nom + '.bmap'), 'rb') as f:
        b = f.read(1 << 20)
    cartes = [i for i in range(CARTES) if b[7:7 + CARTES][i]]
    if b[:7] != b'bkeymap' or len(b) != 7 + CARTES + 2 * TOUCHES * len(cartes):
        raise ValueError(f'clavier {nom} : table illisible')
    v = struct.unpack_from(f'<{TOUCHES * len(cartes)}H', b, 7 + CARTES)
    return [(c, t, v[r * TOUCHES + t]) for r, c in enumerate(cartes) for t in range(TOUCHES)]


def poser(nom: str, tty: str = '/dev/tty1') -> bool:
    """Table posée dans le noyau, pour toutes les consoles. False : console absente (port série) ou table refusée."""
    try:
        lignes = table(nom)
        fd = os.open(tty, os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC)
    except (OSError, ValueError):
        return False
    try:
        refus = 0
        for c, t, v in lignes:
            if t:                                                   # touche 0 : réservée au noyau
                try:
                    fcntl.ioctl(fd, KDSKBENT, struct.pack('=BBH', c, t, v))
                except OSError:                                     # une touche refusée n'arrête pas les autres
                    refus += 1
        return not refus
    finally:
        os.close(fd)


def de_langue(langue: str) -> str:
    return 'fr' if langue == 'fr' else 'us'


def lire(conf: str) -> str:
    """Disposition choisie ; vide : personne n'a encore choisi."""
    try:
        with open(os.open(os.path.join(conf, FICHIER), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), encoding='ascii') as f:
            v = f.read(8).strip()
        return v if v in CLAVIERS else ''
    except (OSError, ValueError):
        return ''


def ecrire(conf: str, nom: str) -> None:
    """Partition de configuration déjà montée en écriture."""
    if nom not in CLAVIERS:
        raise ValueError('clavier : fr ou us')
    tmp = os.path.join(conf, f'.{FICHIER}.tmp')
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644), 'w', encoding='ascii') as f:
        f.write(nom + '\n')
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, os.path.join(conf, FICHIER))
