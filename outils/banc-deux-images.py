#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Banc d'essais des appliances à deux images (socle, appli) : déroule toute la matrice sur une VM de test QEMU.

Les images essayées sont celles qui seront publiées, sans aucune modification : la console et l'accès root du banc
passent par des chaînes SMBIOS de type 11 données à la VM (smbios-type-11(7)) :
  - io.systemd.stub.kernel-cmdline-extra  → console série (et installation automatique) ;
  - io.systemd.credential.binary:systemd.extra-unit.* → une unité qui ouvre un shell root sur le second port série
    (systemd-debug-generator(8), systemd 256 et plus).

    banc-deux-images.py lancer --jeu DIR --sortie DIR [--cas a,b] [--cles DIR] [--ram 4096] [--delai 900]
    banc-deux-images.py lister
    banc-deux-images.py cles --dossier DIR --app kyslog

Jeu d'essai (--jeu) : deux paires qui se suivent, N-1 et N, construites par construction/ :
    DIR/jeu.json                      {"app": "kyslog", "avant": ["0.0.1", "1.7.0"], "apres": ["0.0.2", "1.7.1"]}
                                      (« service » : unité qui sert l'interface, si elle n'est pas <app>.service ;
                                      « suivant » : une paire N+1 dont l'appli n'accepte pas le socle N-1, pour le cas
                                      d'une machine en retard). outils/jeu-essai.sh fabrique le tout.
    DIR/socle-<v>/                    fichiers publiés de chaque socle (socle.env, SHA256SUMS(.gpg), images, UKI)
    DIR/<app>-<v>/                    fichiers publiés de chaque appli (couche.env, manifeste(.sig), images)
    DIR/<app>.paires(.sig)            liste signée : N-1 puis N (courante)
    DIR/livrables-avant/              sortie de « construire.sh assembler » pour la paire N-1
                                      (--formats iso,usb,ova,bruts)

Clés : les cas « incompatible » et « autre appli » demandent des manifestes bien signés mais refusables ; ils ne se
fabriquent qu'avec une clé que le socle connaît. Le banc de préversion se fait donc sur un socle construit avec des
clés d'essai (action « cles » : trousseaux jetables, à ne jamais publier), passées par --cles. Sans --cles, ces cas
sont rendus « NON ESSAYÉ », jamais « OK ».

Chaque démarrage est lancé avec -no-reboot : un redémarrage demandé par la machine arrête QEMU, le banc le voit, le
compte et relance. Une coupure de courant est un arrêt brutal de QEMU (SIGKILL).

Code de retour : 0 tout est OK ; 1 au moins un échec ; 3 aucun échec mais des cas non essayés ; 2 erreur d'usage.
Outils : qemu-system-x86_64, OVMF (paquet ovmf), sfdisk, mtools, xz, qemu-img, gpg. /dev/kvm conseillé (sinon
émulation, plusieurs fois plus lente : augmenter --delai).
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import hashlib
import json
import os
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import time
import traceback
from pathlib import Path

SFDISK = shutil.which('sfdisk') or '/usr/sbin/sfdisk'
OVMF_CODE = '/usr/share/OVMF/OVMF_CODE_4M.fd'
OVMF_VARS = '/usr/share/OVMF/OVMF_VARS_4M.fd'
UNITE = '''[Unit]
Description=Banc d'essais : shell root sur le second port serie
DefaultDependencies=no
After=basic.target
ConditionPathExists=!/etc/initrd-release

[Service]
ExecStart=/bin/sh -c 'exec 3<>/dev/ttyS1; stty raw -echo <&3 2>/dev/null; echo @@shell@@ >&3; exec /bin/bash --noprofile --norc <&3 >&3 2>&1'
Restart=always
RestartSec=1
'''


class Echec(Exception):
    """Le comportement observé n'est pas celui attendu."""


class NonEssaye(Exception):
    """Le cas ne peut pas être joué avec ce jeu d'essai : jamais compté comme réussi."""


def mourir_avec_le_banc():
    """prctl(PR_SET_PDEATHSIG, SIGKILL) : QEMU s'arrête si le banc est tué."""
    ctypes.CDLL(None).prctl(1, signal.SIGKILL)


def exiger(cond, texte: str):
    if not cond:
        raise Echec(texte)


ESP = 'C12A7328-F81F-11D2-BA4B-00A0C93EC93B'


def empreinte(f: Path) -> str:
    with open(f, 'rb') as x:
        return hashlib.file_digest(x, 'sha256').hexdigest()


def outil(argv: list, **k) -> str:
    r = subprocess.run([str(x) for x in argv], capture_output=True, text=True, **k)
    if r.returncode:
        raise Echec(f'{" ".join(str(x) for x in argv[:3])}… : {(r.stderr or r.stdout).strip()[-300:]}')
    return r.stdout


# ============================================================================================= jeu d'essai
class Jeu:
    def __init__(self, dossier: Path):
        self.d = dossier
        j = json.loads((dossier / 'jeu.json').read_text(encoding='utf-8'))
        self.app = j['app']
        self.service = j.get('service', f'{self.app}.service')
        self.avant, self.apres = tuple(j['avant']), tuple(j['apres'])
        self.suivant = tuple(j['suivant']) if 'suivant' in j else None
        for s, a in (self.avant, self.apres):
            for f in (self.socle(s) / 'socle.env', self.appli(a) / 'couche.env', self.manifeste(a), Path(str(self.manifeste(a)) + '.sig')):
                if not f.is_file():
                    raise FileNotFoundError(f'jeu d\'essai incomplet : {f}')
        self.livrables = dossier / 'livrables-avant'

    def socle(self, v: str) -> Path:
        return self.d / f'socle-{v}'

    def appli(self, v: str) -> Path:
        return self.d / f'{self.app}-{v}'

    def manifeste(self, v: str) -> Path:
        return self.appli(v) / f'{self.app}_{v}.manifeste'

    def livrable(self, fin: str) -> Path:
        f = self.livrables / f'{self.app}-{self.avant[1]}{fin}'
        if not f.is_file():
            raise NonEssaye(f'livrable absent du jeu : {f.name}')
        return f

    def source(self, dest: Path, socle: str, appli: str) -> Path:
        """Dossier plat de fichiers publiés, comme le miroir ou les fichiers envoyés par l'interface."""
        dest.mkdir(parents=True, exist_ok=True)
        for f in list(self.socle(socle).iterdir()) + list(self.appli(appli).iterdir()):
            if f.is_file() and not f.name.startswith(('apt-listes', 'paquets-', 'garde-fou')):
                shutil.copy(f, dest / f.name)
        for n in (f'{self.app}.paires', f'{self.app}.paires.sig'):
            shutil.copy(self.d / n, dest / n)
        return dest


# ============================================================================================= machine
class Machine:
    """Une VM : disques bruts (fichiers creux), console série dans un fichier, shell root sur une prise Unix."""

    def __init__(self, dossier: Path, disques: list[Path], ram: int = 4096, delai: int = 900):
        self.d, self.disques, self.ram, self.delai = dossier, disques, ram, delai
        self.p = None
        self.sock = None
        self.demarrages = 0
        self.n = 0
        self.d.mkdir(parents=True, exist_ok=True)
        self.vars = self.d / 'vars.fd'
        if not self.vars.exists():
            shutil.copy(OVMF_VARS, self.vars)

    # ---------------------------------------------------------------- QEMU
    def argv(self, extra: str = '', unites: dict | None = None, cdrom: Path | None = None, source: Path | None = None,
             usb: Path | None = None) -> list[str]:
        a = ['qemu-system-x86_64', '-machine', 'q35', '-m', str(self.ram), '-smp', '2', '-display', 'none', '-no-reboot',
             '-drive', f'if=pflash,format=raw,readonly=on,file={OVMF_CODE}', '-drive', f'if=pflash,format=raw,file={self.vars}',
             '-chardev', f'socket,id=console,path={self.clavier},server=on,wait=off,logfile={self.console}', '-serial', 'chardev:console',
             '-chardev', f'socket,id=banc,path={self.prise},server=on,wait=off', '-serial', 'chardev:banc',
             # réseau isolé (restrict=on) : la machine essayée n'a aucun accès au réseau du poste de banc
             '-netdev', 'user,id=n0,restrict=on', '-device', 'virtio-net-pci,netdev=n0',
             '-device', 'virtio-scsi-pci,id=scsi0']
        a += ['-accel', 'kvm', '-cpu', 'host'] if os.access('/dev/kvm', os.W_OK) else ['-accel', 'tcg', '-cpu', 'max']
        rang = 1
        if usb:
            a += ['-device', 'qemu-xhci', '-drive', f'if=none,id=usb0,format=raw,file={usb}', '-device', f'usb-storage,drive=usb0,bootindex={rang}']
            rang += 1
        if cdrom:
            a += ['-drive', f'if=none,id=cd0,media=cdrom,readonly=on,format=raw,file={cdrom}', '-device', f'scsi-cd,bus=scsi0.0,drive=cd0,bootindex={rang}']
            rang += 1
        for i, f in enumerate(self.disques):
            a += ['-drive', f'if=none,id=d{i},format=raw,file={f},discard=unmap', '-device', f'scsi-hd,bus=scsi0.0,drive=d{i},serial=banc{i},bootindex={rang + i}']
        if source:
            a += ['-drive', f'if=none,id=src,format=raw,readonly=on,file={source}', '-device', 'scsi-hd,bus=scsi0.0,drive=src,serial=bancsource']
        creds = {'systemd.extra-unit.banc.service': UNITE,
                 'systemd.unit-dropin.multi-user.target~banc': '[Unit]\nWants=banc.service\n'} | (unites or {})
        for nom, texte in creds.items():
            f = self.d / ('smbios-' + re.sub(r'[^a-z0-9.]', '_', nom))
            f.write_text(f'io.systemd.credential.binary:{nom}={base64.b64encode(texte.encode()).decode()}', encoding='utf-8')
            a += ['-smbios', f'type=11,path={f}']
        return a + ['-smbios', f'type=11,value=io.systemd.stub.kernel-cmdline-extra=console=tty0 console=ttyS0 {extra}'.rstrip()]

    def demarrer(self, **k):
        exiger(self.p is None, 'banc : machine déjà démarrée')
        self.demarrages += 1
        self.console = self.d / f'console-{self.demarrages}.log'
        self.prise = self.d / 'shell.sock'
        self.clavier = self.d / 'console.sock'
        self.prise.unlink(missing_ok=True)
        self.clavier.unlink(missing_ok=True)
        with open(self.d / 'qemu.log', 'ab') as j:
            self.p = subprocess.Popen(self.argv(**k), stdin=subprocess.DEVNULL, stdout=j, stderr=j, preexec_fn=mourir_avec_le_banc)

    def attendre_arret(self, delai: int | None = None) -> None:
        """Fin de QEMU : arrêt ou redémarrage demandé par la machine (-no-reboot)."""
        try:
            self.p.wait(delai or self.delai)
        except subprocess.TimeoutExpired:
            raise Echec(f'la machine n\'a pas redémarré en {delai or self.delai} s ; console : {self.fin_console()}') from None
        self._fermer()

    def _fermer(self):
        if self.sock:
            self.sock.close()
        self.sock = self.p = None

    def couper(self):
        """Coupure de courant."""
        if self.p:
            self.p.send_signal(signal.SIGKILL)
            self.p.wait()
            self._fermer()

    def eteindre(self):
        self.commande('systemctl poweroff', attendre=False)
        self.attendre_arret()

    def repondre(self, attendu: str, texte: str):
        """Texte tapé à la console principale, quand la question « attendu » y est affichée."""
        fin = time.monotonic() + self.delai
        while attendu not in self.texte_console():
            exiger(self.p.poll() is None and time.monotonic() < fin, f'« {attendu} » jamais affiché ; console : {self.fin_console()}')
            select.select([], [], [], 0.5)
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(str(self.clavier))
            s.sendall(texte.encode() + b'\r')

    # ---------------------------------------------------------------- shell
    def attendre_shell(self, delai: int | None = None) -> bool:
        """True quand le shell répond ; False si la machine s'est arrêtée ou a redémarré avant."""
        fin = time.monotonic() + (delai or self.delai)
        # rien n'est écrit avant que le shell s'annonce : le micrologiciel et systemd-boot lisent aussi ce port, et y
        # prendraient des lettres pour des touches (O : arrêter, B : redémarrer)
        annonce = b''
        while time.monotonic() < fin:
            if self.p.poll() is not None:
                self._fermer()
                return False
            if self.sock is None and self.prise.exists():
                s = socket.socket(socket.AF_UNIX)
                try:
                    s.connect(str(self.prise))
                    self.sock = s
                except OSError:
                    s.close()
            if self.sock and b'@@shell@@' not in annonce:
                if select.select([self.sock], [], [], 0.5)[0]:
                    annonce = annonce[-64:] + self.sock.recv(65536)
            elif self.sock:
                try:
                    if self.commande('echo pret', delai=5).strip() == 'pret':
                        return True
                except Echec:
                    continue
            else:
                select.select([], [], [], 0.5)
        raise Echec(f'pas de shell en {delai or self.delai} s ; console : {self.fin_console()}')

    def commande(self, c: str, delai: int = 120, attendre: bool = True, code: list | None = None) -> str:
        """Commande root ; sortie en base64 entre deux marques, à l'abri de tout ce qui s'écrirait sur le port."""
        self.n += 1
        m = f'@@{os.getpid()}-{self.n}@@'
        try:
            if not attendre:
                self.sock.sendall(f'{{ {c}\n}} >/dev/null 2>&1 &\n'.encode())
                return ''
            # sous « timeout », qui tue tout le groupe de la commande : un dépassement ne laisse rien tourner dans la machine
            b64 = base64.b64encode(c.encode()).decode()
            self.sock.sendall(f'S="$(timeout -k 2 {delai} bash -c "$(echo {b64} | base64 -d)" 2>&1 </dev/null)"; R=$?; '
                              f'echo; echo "{m} $R $(printf %s "$S" | base64 -w0) {m}"\n'.encode())
        except OSError as ex:
            raise Echec(f'shell coupé : {ex}') from None
        vu, fin = b'', time.monotonic() + delai
        motif = re.compile(re.escape(m.encode()) + rb' (\d+) ([A-Za-z0-9+/=]*) ' + re.escape(m.encode()))
        while time.monotonic() < fin:
            pret, _, _ = select.select([self.sock], [], [], max(0.0, min(1.0, fin - time.monotonic())))
            if not pret:
                continue
            bloc = self.sock.recv(65536)
            if not bloc:
                raise Echec(f'shell fermé pendant « {c[:60]} »')
            vu += bloc
            t = motif.search(vu)
            if t:
                if code is not None:
                    code.append(int(t.group(1)))
                return base64.b64decode(t.group(2)).decode('utf-8', 'replace')
        raise Echec(f'sans réponse en {delai} s : {c[:80]}')

    def json(self, c: str, delai: int = 900) -> dict:
        s = self.commande(f'{c} 2>/tmp/banc.err', delai)          # alertes et messages : sur l'autre sortie
        try:
            return json.loads(s)
        except ValueError:
            raise Echec(f'{c} : sortie illisible : {s[-300:]}') from None

    def etat(self) -> dict:
        """Clés de /run/socle/etat, écrites par l'initramfs."""
        return dict(l.split('=', 1) for l in self.commande('cat /run/socle/etat').splitlines() if '=' in l)

    def attendre_sain(self):
        c = []
        self.commande('systemctl is-active --quiet socle-sain.service || systemctl start socle-sain.service', self.delai, code=c)
        exiger(c == [0], f'démarrage non déclaré sain : {self.commande("journalctl -b -u socle-sain -n 20 --no-pager")[-600:]}')

    def fin_console(self, n: int = 600) -> str:
        return self.texte_console()[-n:]

    def texte_console(self) -> str:
        return self.console.read_text(encoding='utf-8', errors='replace') if self.console.exists() else ''

    # ---------------------------------------------------------------- disque système, machine éteinte
    def partitions(self) -> list[dict]:
        t = json.loads(outil([SFDISK, '--json', self.disques[0]]))['partitiontable']
        return [{'nom': p.get('name', ''), 'debut': p['start'] * t.get('sectorsize', 512), 'octets': p['size'] * t.get('sectorsize', 512)}
                for p in t['partitions']]

    def partition(self, nom: str) -> dict:
        p = next((p for p in self.partitions() if p['nom'] == nom), None)
        exiger(p, f'partition {nom} absente du disque : {[p["nom"] for p in self.partitions()]}')
        return p

    def alterer(self, nom: str, position: int = 8192):
        """Un octet changé dans une partition, comme une image modifiée sur le disque."""
        exiger(self.p is None, 'banc : disque modifié machine allumée')
        o = self.partition(nom)['debut'] + position
        with open(self.disques[0], 'r+b') as f:
            f.seek(o)
            b = f.read(1)
            f.seek(o)
            f.write(bytes([b[0] ^ 0xff]))

    def esp(self) -> str:
        return f'{self.disques[0]}@@{self.partitions()[0]["debut"]}'

    def esp_ecrire(self, chemin: str, contenu: bytes):
        f = self.d / 'esp.tmp'
        f.write_bytes(contenu)
        outil(['mcopy', '-o', '-i', self.esp(), f, f'::{chemin}'])

    def esp_lister(self, dossier: str) -> str:
        return outil(['mdir', '-b', '-i', self.esp(), f'::{dossier}'])


# ============================================================================================= banc
class Banc:
    def __init__(self, jeu: Jeu, sortie: Path, ram: int, delai: int, cles: Path | None):
        self.jeu, self.sortie, self.ram, self.delai, self.cles = jeu, sortie, ram, delai, cles
        self.mesures: dict = {}
        self.machines: list[Machine] = []
        self.cas = ''

    def dossier(self) -> Path:
        d = self.sortie / self.cas
        d.mkdir(parents=True, exist_ok=True)
        return d

    def machine(self, disques: list[Path]) -> Machine:
        m = Machine(self.dossier(), disques, self.ram, self.delai)
        self.machines.append(m)
        return m

    def fermer(self):
        for m in self.machines:
            m.couper()
        self.machines = []

    def disque_vide(self, nom: str, go: int) -> Path:
        f = self.dossier() / nom
        with open(f, 'wb') as h:
            h.truncate(go << 30)
        return f

    def decompresser(self, xz: Path, nom: str) -> Path:
        f = self.dossier() / nom
        brut = self.sortie / 'bruts' / xz.name.removesuffix('.xz')
        if not brut.exists():
            brut.parent.mkdir(parents=True, exist_ok=True)
            with open(str(brut) + '.part', 'wb') as h:
                subprocess.run(['xz', '-dc', str(xz)], stdout=h, check=True)
            os.replace(str(brut) + '.part', brut)
        outil(['cp', '--sparse=always', brut, f])
        return f

    def neuve(self) -> Machine:
        """Appliance N-1 neuve, disques bruts livrés."""
        return self.machine([self.decompresser(self.jeu.livrable('-systeme.img.xz'), 'systeme.img'),
                             self.decompresser(self.jeu.livrable('-donnees.img.xz'), 'donnees.img')])

    def demarree(self) -> Machine:
        m = self.neuve()
        m.demarrer()
        self.verifier(m, self.jeu.avant)
        return m

    def disque_source(self, socle: str, appli: str, modifier=None) -> Path:
        """Fichiers publiés sur un disque ext4 en lecture seule branché à la machine (mise à jour par fichier)."""
        d = self.jeu.source(self.dossier() / f'source-{socle}-{appli}', socle, appli)
        if modifier:
            modifier(d)
        f = self.dossier() / f'source-{socle}-{appli}.img'
        octets = sum(x.stat().st_size for x in d.iterdir())
        with open(f, 'wb') as h:
            h.truncate(int(octets * 1.1) + (64 << 20))
        outil(['/usr/sbin/mkfs.ext4', '-q', '-F', '-d', d, f])
        return f

    MONTER = 'mkdir -p /run/banc && { mountpoint -q /run/banc || mount -o ro /dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_bancsource /run/banc; }'

    def verifier(self, m: Machine, paire: tuple):
        """Machine démarrée sur cette paire, les deux images superposées, saine, intègre."""
        exiger(m.attendre_shell(), f'redémarrage inattendu ; console : {m.fin_console()}')
        e = m.etat()
        vu = (e.get('socle_version'), e.get('appli_version'))
        exiger(e.get('couches') == '2' and vu == tuple(paire), f'paire en service {vu}, {tuple(paire)} attendue ; {e.get("appli_refus", "")}')
        m.attendre_sain()
        i = m.json('socle integrite')
        exiger(i.get('ok') is True, f'intégrité : {[c for c in i.get("controles", []) if not c.get("ok")]}')
        t = m.commande('systemctl show socle-integrite.timer -p NextElapseUSecMonotonic --value').strip()
        exiger(t not in ('', 'infinity'), f'contrôle d\'intégrité périodique sans échéance ({t})')
        return e

    def ecrire(self, m: Machine, couche: str, code: list | None = None) -> dict:
        """Une étape de mise à jour, depuis le disque source."""
        m.commande(self.MONTER)
        r = m.json(f'socle maj-appliquer --source /run/banc --couche {couche}')
        exiger('erreur' not in r, f'écriture de {couche} refusée : {r.get("erreur")}')
        return r

    def refusee(self, m: Machine, couche: str, *mots: str):
        m.commande(self.MONTER)
        r = m.json(f'socle maj-appliquer --source /run/banc --couche {couche}')
        exiger('erreur' in r, f'mise à jour ACCEPTÉE alors qu\'elle devait être refusée : {r}')
        exiger(any(x in r['erreur'] for x in mots), f'refus pour une autre raison : {r["erreur"]}')
        self.mesures['refus'] = r['erreur']

    def noter_refus(self, m: Machine):
        """Message exact de la console, gardé dans le rapport."""
        self.mesures['console'] = [x.strip() for x in m.texte_console().replace('\r', '').splitlines() if 'REFUSÉE' in x][-2:]

    def redemarrer(self, m: Machine, **k):
        m.commande('systemctl reboot', attendre=False)
        m.attendre_arret()
        m.demarrer(**k)

    def liste(self, d: Path, serie: int, *paires: tuple):
        """Remplace la liste des paires d'une source par une autre, signée par la clé d'essai du produit."""
        def env(v):
            e = dict(x.split('=', 1) for x in (self.jeu.socle(v) / 'socle.env').read_text().splitlines() if '=' in x)
            return f'SOCLE={v}:{e["NOYAU"]}:{e["NIVEAU"]}\n'
        f = d / f'{self.jeu.app}.paires'
        f.write_text(f'PAIRES=1\nAPP={self.jeu.app}\nSERIE={serie}\nCOURANTE={":".join(paires[-1])}\n'
                     + ''.join(env(v) for v in sorted({p[0] for p in paires}))
                     + ''.join(f'PAIRE={":".join(p)}\n' for p in paires), encoding='utf-8')
        self.signer(self.jeu.app, f)

    def signer(self, qui: str, f: Path):
        if not self.cles or not (self.cles / qui).is_dir():
            raise NonEssaye(f'trousseau d\'essai de « {qui} » absent (--cles)')
        outil(['gpg', '--homedir', self.cles / qui, '--batch', '--yes', '--detach-sign', '--output', f'{f}.sig', f])

    def poser_essai(self, m: Machine, manifeste: str, qui: str):
        """Écrit directement sur l'ESP, machine éteinte, une version de l'appli à l'essai (attaque du disque)."""
        v = self.jeu.apres[1]
        f = m.d / f'{self.jeu.app}_{v}.manifeste'
        f.write_text(manifeste, encoding='utf-8')
        self.signer(qui, f)
        d = '/socle/couches/appli'
        m.esp_ecrire(f'{d}/{f.name}', f.read_bytes())
        m.esp_ecrire(f'{d}/{f.name}.sig', Path(f'{f}.sig').read_bytes())
        m.esp_ecrire(f'{d}/essai', f'VERSION={v}\nESSAIS=2\n'.encode())

    def panne(self) -> dict:
        """Drop-in qui empêche le service de l'appli de démarrer : la version à l'essai n'est jamais saine."""
        return {f'systemd.unit-dropin.{self.jeu.service}~banc': '[Service]\nExecStart=\nExecStart=/bin/false\n'}


# ============================================================================================= matrice
CAS: list = []


def cas(nom: str, texte: str):
    def poser(f):
        CAS.append((nom, texte, f))
        return f
    return poser


def memoire(m: Machine) -> dict:
    """Mémoire de la machine au repos, en Mio (/proc/meminfo ; « utilisee » = totale moins disponible)."""
    v = {x.split(':')[0]: int(x.split()[1]) // 1024 for x in m.commande('cat /proc/meminfo').splitlines() if len(x.split()) > 1}
    return {'totale': v.get('MemTotal'), 'disponible': v.get('MemAvailable'), 'utilisee': v.get('MemTotal', 0) - v.get('MemAvailable', 0)}


@cas('neuve', 'appliance neuve (disques bruts) : deux images vérifiées, saine, intègre ; mesures')
def c_neuve(b: Banc):
    m = b.neuve()
    t0 = time.monotonic()
    m.demarrer()
    e = b.verifier(m, b.jeu.avant)
    b.mesures.update(demarrage_s=round(time.monotonic() - t0, 1), verification_appli_s=e.get('appli_verification_s'),
                     regeneration_s=e.get('regeneration_s'), overlay_nfs_export=e.get('overlay_nfs_export'),
                     memoire_mio=memoire(m),
                     analyse=m.commande('systemd-analyze time').strip().splitlines()[:1])
    d = m.json('socle etat').get('deux_images', {})
    exiger([i.get('couche') for i in d.get('images', [])] == ['socle', 'appli'], f'deux lignes attendues : {d.get("images")}')
    exiger(d.get('support') == 'courante' or d.get('paire_valide') is not False, f'paire non validée : {d}')
    ko = m.commande('systemctl --failed --no-legend --plain').strip()
    exiger(not ko, f'unités en échec : {ko}')
    # dossiers de l'appli : rien d'inscriptible dans l'image, données sur le disque de données
    exiger(m.commande('touch /usr/lib/socle-immuable/x 2>&1; findmnt -no FSTYPE /').strip().endswith('overlay'), 'racine : overlay attendu')
    m.eteindre()


@cas('ova', 'OVA : structure DSP0243, empreintes du manifeste, disques convertis et démarrés')
def c_ova(b: Banc):
    f = b.jeu.livrable('.ova')
    d = b.dossier()
    with tarfile.open(f, 'r:') as t:
        noms = t.getnames()
        exiger(noms[0].endswith('.ovf') and noms[1].endswith('.mf') and all(re.fullmatch(r'[\w.-]+', n) for n in noms),
               f'ordre des fichiers de l\'OVA : {noms}')
        t.extractall(d, filter='data')
    import hashlib
    for l in (d / noms[1]).read_text().splitlines():
        x = re.fullmatch(r'SHA256\((.+)\)= ([0-9a-f]{64})', l)
        exiger(x, f'ligne de manifeste : {l}')
        with open(d / x.group(1), 'rb') as h:
            exiger(hashlib.file_digest(h, 'sha256').hexdigest() == x.group(2), f'empreinte de {x.group(1)}')
    disques = [n for n in noms if n.endswith('.vmdk')]
    exiger(len(disques) == 2, f'deux disques attendus : {disques}')
    bruts = []
    for n in disques:
        exiger('streamOptimized' in outil(['qemu-img', 'info', '--output=json', d / n]), f'{n} : streamOptimized attendu')
        outil(['qemu-img', 'convert', '-O', 'raw', d / n, d / (n + '.raw')])
        bruts.append(d / (n + '.raw'))
    m = b.machine(bruts)
    m.demarrer()
    b.verifier(m, b.jeu.avant)


@cas('iso', 'installation par l\'ISO sans question, puis premier démarrage sur le disque')
def c_iso(b: Banc):
    iso = b.jeu.livrable('-amd64.iso')
    m = b.machine([b.disque_vide('systeme.img', 16), b.disque_vide('donnees.img', 8)])
    m.demarrer(cdrom=iso, extra='socle.auto=1')
    m.attendre_arret()
    m.demarrer()
    b.verifier(m, b.jeu.avant)


@cas('usb', 'appliance complète sur clé USB')
def c_usb(b: Banc):
    cle = b.decompresser(b.jeu.livrable('-usb-amd64.img.xz'), 'usb.img')
    m = b.machine([])
    m.demarrer(usb=cle)
    b.verifier(m, b.jeu.avant)


@cas('maj_fichier', 'mise à jour par fichier N-1 → N : socle, redémarrage, appli, redémarrage')
def c_maj(b: Banc):
    j = b.jeu
    src = b.disque_source(*j.apres)
    m = b.neuve()
    m.demarrer(source=src)
    b.verifier(m, j.avant)
    m.commande(b.MONTER)
    plan = m.json('socle maj-verifier --source /run/banc')
    exiger(plan.get('erreur') is None and plan['cible'] == ':'.join(j.apres), f'chemin : {plan}')
    exiger(sorted(e['couche'] for e in plan['etapes']) == ['appli', 'socle'], f'deux étapes attendues : {plan["etapes"]}')
    paire = list(j.avant)
    for e in plan['etapes']:
        autre = 'appli' if e['couche'] == 'socle' else 'socle'
        t0 = time.monotonic()
        b.ecrire(m, e['couche'])
        b.mesures[f'ecriture_{e["couche"]}_s'] = round(time.monotonic() - t0, 1)
        r = m.json(f'socle maj-appliquer --source /run/banc --couche {autre}')
        exiger('une seule image à la fois' in r.get('erreur', ''), f'seconde écriture sans redémarrage non refusée : {r}')
        t0 = time.monotonic()
        b.redemarrer(m, source=src)
        paire[0 if e['couche'] == 'socle' else 1] = e['vers']
        b.verifier(m, tuple(paire))                     # état intermédiaire compris
        b.mesures[f'redemarrage_{e["couche"]}_s'] = round(time.monotonic() - t0, 1)
        m.commande(b.MONTER)
    fin = m.json('socle maj-verifier --source /run/banc')
    exiger(fin.get('support') == 'courante' and fin.get('etapes') == [], f'à jour attendu : {fin}')
    # retour arrière à la main, chaque image de son côté, tant que la paire reste validée et compatible
    b.redemarrer(m, source=src)
    b.verifier(m, j.apres)


@cas('bascule_manuelle', 'retour à la main sur la version précédente de l\'image mise à jour')
def c_bascule(b: Banc):
    j = b.jeu
    src = b.disque_source(*j.apres)
    m = b.neuve()
    m.demarrer(source=src)
    b.verifier(m, j.avant)
    m.commande(b.MONTER)
    e = m.json('socle maj-verifier --source /run/banc')['etapes'][0]
    b.ecrire(m, e['couche'])
    b.redemarrer(m, source=src)
    exiger(m.attendre_shell(), 'redémarrage inattendu')
    m.attendre_sain()
    ancien = j.avant[0 if e['couche'] == 'socle' else 1]
    m.commande(f'socle basculer {ancien} --couche {e["couche"]} > /run/bascule.json 2>&1', attendre=False)
    m.attendre_arret()
    m.demarrer(source=src)
    b.verifier(m, j.avant)


def maj_seule(b: Banc, couche: str):
    """Une seule image publiée : une étape, un redémarrage, l'autre image inchangée ; puis retour à la main."""
    j = b.jeu
    cible = (j.apres[0], j.avant[1]) if couche == 'socle' else (j.avant[0], j.apres[1])
    src = b.disque_source(*cible, modifier=lambda d: b.liste(d, 2, j.avant, cible))
    m = b.neuve()
    m.demarrer(source=src)
    b.verifier(m, j.avant)
    m.commande(b.MONTER)
    plan = m.json('socle maj-verifier --source /run/banc')
    exiger(plan.get('erreur') is None and [x['couche'] for x in plan['etapes']] == [couche], f'une étape « {couche} » attendue : {plan}')
    b.ecrire(m, couche)
    b.redemarrer(m)
    b.verifier(m, cible)
    m.commande(f'socle basculer {j.avant[0 if couche == "socle" else 1]} --couche {couche} > /run/bascule.json 2>&1', attendre=False)
    m.attendre_arret()
    m.demarrer()
    b.verifier(m, j.avant)


@cas('maj_socle_seul', 'nouveau socle seul, puis retour à la main')
def c_maj_socle(b: Banc):
    maj_seule(b, 'socle')


@cas('maj_appli_seule', 'nouvelle appli seule, puis retour à la main')
def c_maj_appli(b: Banc):
    maj_seule(b, 'appli')


@cas('en_retard', 'machine en retard de plusieurs versions : étapes intermédiaires, une image par redémarrage')
def c_en_retard(b: Banc):
    j = b.jeu
    if not j.suivant:
        raise NonEssaye('paire « suivant » absente du jeu')

    def modifier(d: Path):
        for f in j.appli(j.apres[1]).glob(f'{j.app}_*'):  # l'appli traversée ; un dossier à plat n'a qu'un SHA256SUMS,
            shutil.copy(f, d / f.name)                   # donc qu'un socle
        b.liste(d, 3, j.avant, j.apres, j.suivant)
    src = b.disque_source(*j.suivant, modifier=modifier)
    m = b.neuve()
    m.demarrer(source=src)
    b.verifier(m, j.avant)
    m.commande(b.MONTER)
    paire, etapes = list(j.avant), []
    while True:
        plan = m.json('socle maj-verifier --source /run/banc')
        exiger(plan.get('erreur') is None, f'chemin : {plan}')
        if not plan['etapes']:
            break
        e = plan['etapes'][0]
        etapes.append(f'{e["couche"]} {e["vers"]}')
        exiger(len(etapes) <= 4, f'trop d\'étapes : {etapes}')
        b.ecrire(m, e['couche'])
        b.redemarrer(m, source=src)
        paire[0 if e['couche'] == 'socle' else 1] = e['vers']
        b.verifier(m, tuple(paire))
        m.commande(b.MONTER)
    b.mesures['etapes'] = etapes
    exiger(tuple(paire) == j.suivant and len(etapes) >= 3, f'au moins trois étapes attendues : {etapes}')


@cas('nettoyage_en_attente', 'redémarrage de nettoyage automatique avec une image en attente : elle attend toujours')
def c_nettoyage(b: Banc):
    j = b.jeu
    src = b.disque_source(*j.apres)
    m = b.neuve()
    m.demarrer(source=src)
    b.verifier(m, j.avant)
    m.commande(b.MONTER)
    e = m.json('socle maj-verifier --source /run/banc')['etapes'][0]
    b.ecrire(m, e['couche'])
    m.commande('socle nettoyage --motif planifie > /run/nettoyage.txt 2>&1', attendre=False)
    m.attendre_arret()
    m.demarrer(source=src)
    b.verifier(m, j.avant)
    b.redemarrer(m)                                      # redémarrage demandé : l'image en attente est essayée
    paire = list(j.avant)
    paire[0 if e['couche'] == 'socle' else 1] = e['vers']
    b.verifier(m, tuple(paire))


@cas('demarrage_detourne', 'module ajouté sur la partition de démarrage : vu par le contrôle d\'intégrité')
def c_detourne(b: Banc):
    m = b.demarree()
    m.eteindre()
    v = b.jeu.avant[0]
    outil(['mmd', '-i', m.esp(), f'::/EFI/Linux/socle_{v}.efi.extra.d'])
    m.esp_ecrire(f'/EFI/Linux/socle_{v}.efi.extra.d/x.addon.efi', b'MZ')
    m.demarrer()
    exiger(m.attendre_shell(), 'redémarrage inattendu')
    i = m.json('socle integrite')
    ko = [c for c in i.get('controles', []) if not c.get('ok')]
    exiger(i.get('ok') is False and '.efi.extra.d' in json.dumps(ko, ensure_ascii=False), f'ajout non vu : {ko}')
    b.mesures['controle'] = ko


def retour_automatique(b: Banc, couche: str):
    j = b.jeu
    i = 0 if couche == 'socle' else 1
    src = b.disque_source(*j.apres)
    m = b.neuve()
    m.demarrer(source=src)
    b.verifier(m, j.avant)
    m.commande(b.MONTER)
    paire = list(j.avant)
    for e in m.json('socle maj-verifier --source /run/banc')['etapes']:
        b.ecrire(m, e['couche'])
        if e['couche'] == couche:
            break
        b.redemarrer(m, source=src)
        paire[0 if e['couche'] == 'socle' else 1] = e['vers']
        b.verifier(m, tuple(paire))
        m.commande(b.MONTER)
    m.commande('systemctl reboot', attendre=False)
    m.attendre_arret()
    for essai in (1, 2):
        m.demarrer(unites=b.panne())
        if m.attendre_shell():
            v = m.etat().get(f'{couche}_version')
            exiger(v == j.apres[i], f'essai {essai} : {couche} {v} en service, {j.apres[i]} attendu')
            m.attendre_arret(m.delai + 900)              # non saine : elle redémarre seule (SOCLE_SAIN_ATTENTE : 900 s)
    m.demarrer()
    b.verifier(m, tuple(paire))


@cas('retour_auto_appli', 'nouvelle appli jamais saine : retour automatique après deux essais')
def c_retour_appli(b: Banc):
    retour_automatique(b, 'appli')


@cas('retour_auto_socle', 'nouveau socle jamais sain : retour automatique après deux essais')
def c_retour_socle(b: Banc):
    retour_automatique(b, 'socle')


@cas('appli_alteree_en_service', 'un octet changé dans l\'appli en service, aucune autre version : socle seul, message')
def c_alteree(b: Banc):
    m = b.demarree()
    m.eteindre()
    m.alterer(f'{b.jeu.app}_{b.jeu.avant[1]}')
    m.demarrer()
    exiger(m.attendre_shell(), 'redémarrage inattendu')
    exiger(m.etat().get('socle_seul') == '1', 'socle seul attendu')
    exiger('IMAGE DE L\'APPLI REFUSÉE' in m.texte_console() and 'image modifiée' in m.texte_console(), f'message absent : {m.fin_console()}')
    b.noter_refus(m)


@cas('appli_alteree_a_lessai', 'un octet changé dans la nouvelle appli avant son premier démarrage : version précédente')
def c_alteree_essai(b: Banc):
    j = b.jeu
    src = b.disque_source(*j.apres)
    m = b.neuve()
    m.demarrer(source=src)
    b.verifier(m, j.avant)
    m.commande(b.MONTER)
    paire = list(j.avant)
    for e in m.json('socle maj-verifier --source /run/banc')['etapes']:
        b.ecrire(m, e['couche'])
        if e['couche'] == 'appli':
            break
        b.redemarrer(m, source=src)
        paire[0] = e['vers']
        b.verifier(m, tuple(paire))
        m.commande(b.MONTER)
    m.eteindre()
    m.alterer(f'{j.app}_{j.apres[1]}')
    m.demarrer()
    b.verifier(m, tuple(paire))
    exiger('image modifiée' in m.texte_console(), 'message absent de la console')
    b.noter_refus(m)


@cas('socle_altere', 'un octet changé dans le nouveau socle : la machine redémarre sur le socle précédent')
def c_socle_altere(b: Banc):
    j = b.jeu
    src = b.disque_source(*j.apres)
    m = b.neuve()
    m.demarrer(source=src)
    b.verifier(m, j.avant)
    m.commande(b.MONTER)
    paire = list(j.avant)
    for e in m.json('socle maj-verifier --source /run/banc')['etapes']:
        b.ecrire(m, e['couche'])
        if e['couche'] == 'socle':
            break
        b.redemarrer(m, source=src)
        paire[1] = e['vers']
        b.verifier(m, tuple(paire))
        m.commande(b.MONTER)
    m.eteindre()
    m.alterer(f'socle_{j.apres[0]}')
    m.demarrer()
    m.attendre_arret()
    m.demarrer()
    b.verifier(m, tuple(paire))


@cas('fichier_altere', 'fichiers de mise à jour modifiés : refus avant toute écriture')
def c_fichier_altere(b: Banc):
    j = b.jeu

    def modifier(d: Path):
        for f in list(d.glob('*.root.raw')) + list(d.glob('*.appli.raw')):
            with open(f, 'r+b') as h:
                h.seek(8192)
                x = h.read(1)
                h.seek(8192)
                h.write(bytes([x[0] ^ 0xff]))
    src = b.disque_source(*j.apres, modifier=modifier)
    m = b.neuve()
    m.demarrer(source=src)
    b.verifier(m, j.avant)
    m.commande(b.MONTER)
    e = m.json('socle maj-verifier --source /run/banc')['etapes'][0]
    b.refusee(m, e['couche'], 'empreinte', 'modifiée', 'altérée', 'différente')
    b.redemarrer(m)
    b.verifier(m, j.avant)


def manifeste_de(b: Banc, **change) -> str:
    """Manifeste de la version N, une ligne changée."""
    t = b.jeu.manifeste(b.jeu.apres[1]).read_text(encoding='utf-8')
    for k, v in change.items():
        exiger(re.search(rf'^{k}=', t, re.M), f'banc : {k} absent du manifeste')
        t = re.sub(rf'^{k}=.*$', f'{k}={v}', t, flags=re.M)
    return t


def refus_au_demarrage(b: Banc, manifeste: str, qui: str, *mots: str):
    m = b.demarree()
    m.eteindre()
    b.poser_essai(m, manifeste, qui)
    m.demarrer()
    b.verifier(m, b.jeu.avant)                           # version en service reprise au même démarrage
    c = m.texte_console()
    exiger('IMAGE DE L\'APPLI REFUSÉE' in c and all(x in c for x in mots), f'message attendu {mots} absent : {m.fin_console(1500)}')
    b.noter_refus(m)


@cas('autre_cle', 'appli signée par une clé inconnue du socle : refusée au démarrage')
def c_autre_cle(b: Banc):
    refus_au_demarrage(b, manifeste_de(b), 'intrus', 'signature refusée')


@cas('autre_appli', 'image d\'un autre produit connu du socle : refusée au démarrage')
def c_autre_appli(b: Banc):
    refus_au_demarrage(b, manifeste_de(b, APP='autre'), 'autre', 'autre origine')


@cas('incompatible', 'appli bien signée qui n\'accepte pas ce socle : refusée au démarrage')
def c_incompatible(b: Banc):
    refus_au_demarrage(b, manifeste_de(b, SOCLE_MIN='9.0.0', SOCLE_MAX='9.0.9'), b.jeu.app, 'version incompatible')


@cas('autre_noyau', 'appli à modules d\'un autre noyau : refusée au démarrage')
def c_autre_noyau(b: Banc):
    t = re.sub(r'^NOYAU=.*\n', '', manifeste_de(b), flags=re.M) + 'NOYAU=0.0.0-banc\n'
    t = re.sub(r'^SOCLE_MIN=.*$', f'SOCLE_MIN={b.jeu.avant[0]}', t, flags=re.M)
    refus_au_demarrage(b, t, b.jeu.app, 'compilés pour le noyau')


@cas('coupure', 'courant coupé pendant l\'écriture : la paire en service démarre, la mise à jour se refait')
def c_coupure(b: Banc):
    j = b.jeu
    src = b.disque_source(*j.apres)
    m = b.neuve()
    m.demarrer(source=src)
    b.verifier(m, j.avant)
    m.commande(b.MONTER)
    e = m.json('socle maj-verifier --source /run/banc')['etapes'][0]
    m.commande(f'socle maj-appliquer --source /run/banc --couche {e["couche"]}', attendre=False)
    # l'emplacement libre change de nom au moment où son écriture commence
    libre = '_appli_vide' if e['couche'] == 'appli' else '_empty'
    fin = time.monotonic() + b.delai
    disque = '/dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_banc0'
    avant = m.commande(f'blkid -c /dev/null -o value -s PARTUUID {disque}-part*')
    lus = lambda: int(m.commande("awk '{print $7}' /sys/block/$(basename $(readlink -f " + disque + '))/stat') or 0)
    debut = lus()
    while lus() - debut < 200000:                        # 100 Mio écrits (secteurs de 512 octets)
        exiger(time.monotonic() < fin, f'écriture jamais commencée ({libre}, {avant[:80]})')
    m.couper()
    m.demarrer(source=src)
    b.verifier(m, j.avant)
    b.ecrire(m, e['couche'])
    paire = list(j.avant)
    paire[0 if e['couche'] == 'socle' else 1] = e['vers']
    b.redemarrer(m, source=src)
    b.verifier(m, tuple(paire))


@cas('secours', 'ISO écrite sur une clé USB, « Dépanner » : rien d\'ouvert avant l\'accord ; appli altérée réinstallée, données gardées')
def c_secours(b: Banc):
    j = b.jeu
    travail = b.dossier()
    cle = travail / 'cle.iso'
    cle.unlink(missing_ok=True)
    shutil.copy(j.livrable('-amd64.iso'), cle)
    # entrée du menu choisie d'avance dans l'ESP de la clé : le reste est l'ISO publiée, à l'octet près
    debut = next(p['start'] * 512 for p in json.loads(outil([SFDISK, '--json', cle]))['partitiontable']['partitions'] if p['type'].upper() == ESP)
    menu = travail / 'loader.conf'
    menu.write_text('timeout 1\neditor no\nauto-entries no\nauto-firmware no\ndefault secours-*\n', encoding='utf-8')
    outil(['mcopy', '-o', '-i', f'{cle}@@{debut}', menu, '::/loader/loader.conf'])
    m = b.demarree()
    m.commande('install -d /var/lib/socle/donnees/banc && echo temoin > /var/lib/socle/donnees/banc/temoin && sync')
    conf = m.commande('ls /run/socle/conf/gen 2>/dev/null')
    m.eteindre()
    m.alterer(f'{j.app}_{j.avant[1]}')
    avant = empreinte(m.disques[0])
    m.demarrer(usb=cle)
    m.repondre('REPAIR AN INSTALLED MACHINE', '0')
    exiger(m.attendre_shell() and m.etat().get('secours') == '1' and not m.etat().get('conf'), 'console de dépannage sans disque ouvert attendue')
    m.couper()
    exiger(empreinte(m.disques[0]) == avant, 'disque modifié sans accord')
    m.demarrer(usb=cle)
    m.repondre('REPAIR AN INSTALLED MACHINE', '1')
    exiger(m.attendre_shell() and m.etat().get('secours') == '1' and m.etat().get('conf'), 'machine ouverte depuis le support attendue')
    exiger(m.commande('cat /var/lib/socle/donnees/banc/temoin').strip() == 'temoin', 'données de la machine non ouvertes')
    r = m.json('socle reinstaller $(readlink -f /dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_banc0)')
    exiger('erreur' not in r, f'réinstallation : {r}')
    m.eteindre()
    m.demarrer()
    b.verifier(m, j.avant)
    exiger(m.commande('cat /var/lib/socle/donnees/banc/temoin').strip() == 'temoin', 'données perdues')
    exiger(set(conf.split()) <= set(m.commande('ls /run/socle/conf/gen 2>/dev/null').split()), 'configuration perdue')


ESSAI_RESEAU = """
import importlib.util, json, sys
s = importlib.util.spec_from_file_location('s', '/usr/lib/socle-immuable/socle.py')
S = importlib.util.module_from_spec(s); s.loader.exec_module(S)
r = S.reglages(); r['console']['delai_confirmation_s'] = 15; S.reglages = lambda: r
i = S.identite_lire()['identite']
i['interfaces'][0].update(mode='statique', adresse='10.0.2.40/24'); i['passerelle'] = '10.0.2.2'
print(json.dumps(S.console_appliquer(i, 'banc')))
"""


@cas('essai_reseau', 'réseau changé à la console sans confirmation : console intacte, retour automatique')
def c_essai_reseau(b: Banc):
    m = b.neuve()
    m.demarrer()
    b.verifier(m, b.jeu.avant)
    adresses = "ip -4 -o addr show scope global | awk '{print $4}'"
    console = 'systemctl show -P MainPID getty@tty1.service'
    fin = time.monotonic() + 90                          # la console ne démarre qu'après le menu de démarrage (30 s)
    while m.commande(console).strip() in ('', '0'):
        exiger(time.monotonic() < fin, 'console tty1 inactive')
        m.commande('sleep 1')
    m.commande('sleep 5')                                # console installée
    avant, pid = m.commande(adresses).split(), m.commande(console).strip()
    m.commande("cat > /run/essai-reseau.py <<'FIN'" + ESSAI_RESEAU + 'FIN')
    s = m.commande('python3 /run/essai-reseau.py 2>&1')
    exiger('"essai": true' in s, f'essai non lancé : {s[-300:]}')
    exiger(m.commande(adresses).split() == ['10.0.2.40/24'], f'adresse à l\'essai absente : {m.commande(adresses)}')
    # la console tourne dans getty@tty1 : l'appli qui relance cette unité tuerait l'essai avant sa minuterie de retour
    m.commande('sleep 3')                                # relance éventuelle demandée sans attendre (--no-block)
    exiger(m.commande(console).strip() == pid, 'l\'appli a relancé getty@tty1 pendant l\'application')
    fin = time.monotonic() + 90
    while m.commande(adresses).split() == ['10.0.2.40/24']:
        exiger(time.monotonic() < fin, 'pas de retour automatique après le délai')
        m.commande('sleep 1')
    m.commande('sleep 5')                                # bail DHCP
    exiger(m.commande(adresses).split() == avant, f'adresse d\'avant non reprise : {m.commande(adresses)} (attendu {avant})')
    exiger(m.commande(console).strip() == pid, 'l\'appli a relancé getty@tty1 pendant le retour')
    exiger('"essai_reseau": null' in m.commande('socle etat'), 'marque de l\'essai non effacée')
    m.eteindre()


@cas('attestation', 'attestation des deux images contre les fichiers publiés')
def c_attestation(b: Banc):
    j = b.jeu
    src = b.disque_source(*j.avant)
    m = b.neuve()
    m.demarrer(source=src)
    b.verifier(m, j.avant)
    m.commande(b.MONTER)
    r = m.json('socle attester --depuis /run/banc')
    exiger(r.get('ok') is True and r.get('appli', {}).get('ok') is True, f'attestation : {r}')


# ============================================================================================= programme
def derouler(b: Banc, choisis: list[str]) -> dict:
    res = []
    for nom, texte, f in CAS:
        if choisis and nom not in choisis:
            continue
        b.cas, b.mesures = nom, {}
        t0 = time.monotonic()
        try:
            f(b)
            etat, detail = 'OK', ''
        except NonEssaye as ex:
            etat, detail = 'NON ESSAYÉ', str(ex)
        except Echec as ex:
            etat, detail = 'ÉCHEC', str(ex)
        except Exception as ex:                          # défaut du banc : jamais pris pour un succès
            etat, detail = 'ÉCHEC', f'banc : {ex.__class__.__name__} : {ex} ; {traceback.format_exc().splitlines()[-3].strip()}'
        finally:
            b.fermer()
        d = round(time.monotonic() - t0, 1)
        res.append({'cas': nom, 'texte': texte, 'etat': etat, 'detail': detail, 'duree_s': d, 'mesures': b.mesures})
        print(f'{etat:<11} {nom:<26} {d:>7} s  {detail[:300]}', flush=True)
        if etat == 'OK':                                 # consoles gardées, disques effacés
            for x in b.dossier().iterdir():
                if x.suffix in ('.img', '.raw', '.vmdk', '.fd') or x.is_dir():
                    shutil.rmtree(x) if x.is_dir() else x.unlink()
    etats = [r['etat'] for r in res]
    code = 1 if 'ÉCHEC' in etats else 3 if 'NON ESSAYÉ' in etats or len(res) < len(CAS) else 0
    return {'app': b.jeu.app, 'avant': b.jeu.avant, 'apres': b.jeu.apres, 'cas': res, 'code': code}


def creer_cles(d: Path, app: str) -> None:
    """Trousseaux d'essai jetables : socle, le produit, un autre produit connu du socle, un intrus. Les clés publiques
    vont dans <DIR>/publiques, à donner à build-socle.sh --cles (sauf celle de l'intrus)."""
    if d.exists() and any(d.iterdir()):
        raise SystemExit(f'{d} n\'est pas vide')
    (d / 'publiques').mkdir(parents=True)
    for n in ('socle', app, 'autre', 'intrus'):
        h = d / n
        h.mkdir(mode=0o700)
        outil(['gpg', '--homedir', h, '--batch', '--passphrase', '', '--quick-gen-key', f'ESSAI {n} (jetable, ne jamais publier)', 'ed25519', 'sign', '30d'])
        if n != 'intrus':
            outil(['gpg', '--homedir', h, '--batch', '--output', d / 'publiques' / f'{n}.gpg', '--export'])
        subprocess.run(['gpgconf', '--homedir', str(h), '--kill', 'all'], capture_output=True)


def main(argv=None) -> int:
    a = argparse.ArgumentParser(description='Matrice d\'essais des appliances à deux images, sur une VM QEMU.')
    s = a.add_subparsers(dest='action', required=True)
    s.add_parser('lister')
    k = s.add_parser('cles')
    k.add_argument('--dossier', type=Path, required=True)
    k.add_argument('--app', required=True)
    p = s.add_parser('lancer')
    p.add_argument('--jeu', type=Path, required=True)
    p.add_argument('--sortie', type=Path, required=True)
    p.add_argument('--cas', default='')
    p.add_argument('--cles', type=Path)
    p.add_argument('--ram', type=int, default=4096)
    p.add_argument('--delai', type=int, default=900)
    o = a.parse_args(argv)
    if o.action == 'lister':
        for nom, texte, _ in CAS:
            print(f'{nom:<26} {texte}')
        return 0
    if o.action == 'cles':
        creer_cles(o.dossier, o.app)
        print(f'clés publiques : {o.dossier / "publiques"}')
        return 0
    choisis = [c for c in o.cas.split(',') if c]
    inconnus = set(choisis) - {n for n, _, _ in CAS}
    absents = [x for x in ('qemu-system-x86_64', 'qemu-img', 'mcopy', 'xz') if not shutil.which(x)] \
        + [x for x in (OVMF_CODE, OVMF_VARS, SFDISK) if not os.path.exists(x)]
    if inconnus or absents:
        print(f'cas inconnus : {sorted(inconnus)}' if inconnus else f'outils absents : {absents}', file=sys.stderr)
        return 2
    try:
        jeu = Jeu(o.jeu)
    except (OSError, KeyError, ValueError) as ex:
        print(f'jeu d\'essai : {ex}', file=sys.stderr)
        return 2
    o.sortie.mkdir(parents=True, exist_ok=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))     # passe par « finally » : machines arrêtées
    r = derouler(Banc(jeu, o.sortie.resolve(), o.ram, o.delai, o.cles), choisis)
    (o.sortie / 'rapport.json').write_text(json.dumps(r, ensure_ascii=False, indent=1) + '\n', encoding='utf-8')
    n = {e: sum(c['etat'] == e for c in r['cas']) for e in ('OK', 'ÉCHEC', 'NON ESSAYÉ')}
    print(f'\n{n["OK"]} OK, {n["ÉCHEC"]} en échec, {n["NON ESSAYÉ"]} non essayés, sur {len(CAS)} cas ; rapport : {o.sortie / "rapport.json"}')
    return r['code']


if __name__ == '__main__':
    sys.exit(main())
