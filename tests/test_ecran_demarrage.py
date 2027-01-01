# SPDX-License-Identifier: AGPL-3.0-or-later
"""Écran de démarrage dès l'initramfs, marque lue dans l'image vérifiée, tampon du noyau remis à l'écran (D3 des essais du 2027-01-01)."""
import importlib.util
import struct
import subprocess
from pathlib import Path

import pytest

ICI = Path(__file__).resolve().parents[1]


def fonction(nom):
    t = (ICI / 'initramfs/socle').read_text()
    d = t.index(f'\n{nom}()\n') + 1
    return t[d:t.index('\n}\n', d) + 3]


def lancer(tmp_path, corps, ligne='boot=socle quiet splash', suite=''):
    th = tmp_path / 'theme'
    th.mkdir(exist_ok=True)
    f = ((fonction('socle_marque') + fonction('socle_ecran')).replace('/proc/cmdline', f'{tmp_path}/cmdline').replace('/run/plymouth', f'{tmp_path}/run')
         .replace('/usr/share/plymouth/themes/socle/', f'{th}/').replace('/usr/sbin/plymouthd', f'{tmp_path}/plymouthd')
         .replace('/usr/bin/plymouth', f'{tmp_path}/plymouth'))
    (tmp_path / 'cmdline').write_text(ligne + '\n')
    (tmp_path / 'plymouthd').write_text(f'#!/bin/sh\necho demon >> {tmp_path}/vu; : > {tmp_path}/run/pid\n')
    (tmp_path / 'plymouth').write_text(f'#!/bin/sh\necho "$@" >> {tmp_path}/vu\n')
    for n in ('plymouthd', 'plymouth'):
        (tmp_path / n).chmod(0o755)
    p = subprocess.run(['sh', '-euc', f'SOCLE_SUITE="{suite}"\n{f}\n{corps}'], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    return (tmp_path / 'vu').read_text().splitlines() if (tmp_path / 'vu').exists() else []


def test_ecran_suit_le_demarrage(tmp_path):
    m = tmp_path / 'appli'
    m.mkdir()
    (m / 'demarrage.png').write_text('logo')
    vu = lancer(tmp_path, f'socle_ecran debut; socle_ecran avance 6; socle_ecran marque {m}; socle_ecran fin; socle_ecran avance 8')
    assert vu == ['demon', 'show-splash', 'update --status=#--01006', 'update --status=#marque', 'quit']
    assert (tmp_path / 'theme/demarrage.png').read_text() == 'logo'


@pytest.mark.parametrize('ligne,suite', [('boot=socle nosplash socle.installateur=1', ''), ('boot=socle splash', '/run/socle-suite')])
def test_ni_installateur_ni_machine_en_service(tmp_path, ligne, suite):
    assert lancer(tmp_path, 'socle_ecran debut; socle_ecran avance 6; socle_ecran fin', ligne, suite) == []


def test_marque_deja_lue_par_l_apercu(tmp_path):
    (tmp_path / 'theme').mkdir()
    (tmp_path / 'theme/demarrage.png').write_text('aperçu')
    assert lancer(tmp_path, f'socle_ecran debut; socle_ecran marque {tmp_path}/absent') == ['demon', 'show-splash']


def test_apercu_ne_lit_que_sous_dm_verity_et_referme_tout(tmp_path):
    """Aucune relecture complète, aucun redémarrage sur bloc altéré, et rien ne reste ouvert ; les ouvertures qui comptent sont partagées."""
    vu = tmp_path / 'vu'
    (tmp_path / 'cmdline').write_text('boot=socle splash')
    (tmp_path / 'scripts').mkdir()
    (tmp_path / 'scripts/socle-couches').write_text(
        'couche_produit() { echo kyslog; }\ncouche_actif() { echo 1.0.0; }\n'
        f'couche_verifier() {{ echo "verifier $* aperçu=$COUCHE_APERCU $COUCHE_ESP" >> {vu}; }}\ncouche_fermer() {{ echo "fermer $1" >> {vu}; }}\n')
    f = (fonction('socle_marque') + fonction('socle_apercu')).replace('/proc/cmdline', f'{tmp_path}/cmdline').replace('[ -x /usr/sbin/plymouthd ]', 'true')
    faux = ''.join(f'{c}() {{ echo "{c} $*" >> {vu}; }}\n' for c in ('veritysetup', 'mount', 'umount'))
    p = subprocess.run(['sh', '-euc', f'{faux}{f}\nSOCLE_SUITE=""; SOCLE={tmp_path}/s; SOCLE_SCRIPTS={tmp_path}/scripts; media=disque; esp=/dev/e; data=/dev/d; '
                        'hash=/dev/h; rh=abc; SOCLE_PARTAGE=""; socle_apercu; echo "$SOCLE_PARTAGE $SOCLE"'], capture_output=True, text=True)
    assert p.stdout == f'--shared {tmp_path}/s\n', p.stderr
    a = f'{tmp_path}/s/apercu'
    assert vu.read_text().splitlines() == [
        'veritysetup open /dev/d socle-root-apercu /dev/h abc --shared', f'mount -t squashfs -o ro /dev/mapper/socle-root-apercu {a}/lower',
        f'mount -t vfat -o rw,noexec,nosuid,nodev /dev/e {a}/esp', f'verifier appli kyslog 1.0.0 aperçu=1 {a}/esp', 'fermer appli',
        f'umount {a}/esp', f'umount {a}/lower', 'veritysetup close socle-root-apercu']


def test_panne_rend_l_ecran_au_texte():
    assert fonction('socle_dire').splitlines()[2].strip() == 'socle_ecran fin'
    for d in ('init-bottom', 'panic'):
        f = ICI / 'initramfs' / d / 'socle-ecran'
        assert f.stat().st_mode & 0o111 and subprocess.run(['sh', '-n', f]).returncode == 0


def test_tampon_remis_a_l_ecran_apres_la_premiere_image(monkeypatch):
    spec = importlib.util.spec_from_file_location('socle_ecran', ICI / 'bin/socle_ecran.py')
    e = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(e)
    t = object.__new__(e.Tampon)
    v = bytearray(160)
    struct.pack_into('=I', v, 84, e.FB_ACTIVATE_NOW | e.FB_ACTIVATE_FORCE)
    t.fd, t.l, t.h, t.pas, t.debut, t.m, t.reprise = 9, 2, 1, 8, 0, bytearray(8), v
    vu = []
    monkeypatch.setattr(e.fcntl, 'ioctl', lambda fd, op, arg: vu.append((op, bytes(t.m), struct.unpack_from('=I', arg, 84)[0])))
    t.montrer(b'12345678')
    t.montrer(b'abcdefgh')
    assert vu == [(0x4601, b'12345678', 128)]              # après l'image, une seule fois, forcé
