# SPDX-License-Identifier: AGPL-3.0-or-later
"""Vider un dossier sans jamais sortir de son montage : un volume monté dessous garde tout, même monté pendant l'effacement.

Chaque dossier est ouvert sans suivre de lien, puis comparé à celui de départ par son numéro de montage (« mnt_id » de
/proc/self/fdinfo, proc_pid_fdinfo(5)) : os.path.ismount et st_dev ne voient pas un montage lié du même système de fichiers. Tout se fait
ensuite par ce descripteur, jamais par le chemin : ce qu'on monte par-dessus entre-temps n'est pas atteint."""
from __future__ import annotations

import contextlib
import errno
import os

SUIVRE = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _montage(fd: int) -> tuple[str, int]:
    with open(f'/proc/self/fdinfo/{fd}', encoding='ascii') as f:
        return next(l.split()[1] for l in f if l.startswith('mnt_id:')), os.fstat(fd).st_dev      # st_dev : sous-volume btrfs


@contextlib.contextmanager
def _ouvert(nom: str, parent: int | None = None):
    fd = os.open(nom, os.O_PATH | SUIVRE, dir_fd=parent)          # O_PATH : rien n'est demandé à un volume réseau qui ne répond plus
    try:
        yield fd
    finally:
        os.close(fd)


def _retirer(geste, nom: str, parent: int, *permis: int) -> None:
    try:
        geste(nom, dir_fd=parent)
    except FileNotFoundError:
        pass
    except OSError as e:
        if e.errno not in permis:
            raise


def _contenu(ici: int, chemin: str, montage: tuple, gardes: frozenset) -> None:
    fd = os.open('.', os.O_RDONLY | SUIVRE, dir_fd=ici)
    try:
        with os.scandir(fd) as it:
            entrees = [(e.name, e.is_dir(follow_symlinks=False)) for e in it]
        for nom, dossier in entrees:
            c = os.path.join(chemin, nom)
            if c in gardes:
                continue
            if not dossier:
                _retirer(os.unlink, nom, fd, errno.EBUSY)         # fichier monté : gardé
                continue
            with _ouvert(nom, fd) as sous:
                if _montage(sous) != montage:
                    continue
                _contenu(sous, c, montage, gardes)
            _retirer(os.rmdir, nom, fd, errno.EBUSY, errno.ENOTEMPTY)      # montage apparu, ou gardé plus bas
    finally:
        os.close(fd)


def vider(dossier: str, gardes=()) -> None:
    """Efface le contenu de `dossier`, pas le dossier. Ni lien suivi, ni montage traversé ; `gardes` : chemins laissés en place.
    Dossier absent, ou remplacé par un lien : rien. Toute autre erreur remonte."""
    try:
        with _ouvert(dossier) as fd:
            _contenu(fd, dossier, _montage(fd), frozenset(gardes))
    except OSError as e:
        if e.filename != dossier or e.errno not in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
            raise


def retirer(chemin: str, ignorer: bool = False) -> None:
    """`vider`, puis le dossier lui-même ; il reste s'il contient encore un montage, ou s'il en est un. Lien ou fichier : retiré.
    Absent : rien. `ignorer` : toute erreur est passée sous silence (dossier de travail)."""
    try:
        if os.path.islink(chemin) or not os.path.isdir(chemin):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(chemin)
            return
        vider(chemin)
        try:
            os.rmdir(chemin)
        except OSError as e:
            if e.errno not in (errno.ENOENT, errno.EBUSY, errno.ENOTEMPTY):
                raise
    except OSError:
        if not ignorer:
            raise
