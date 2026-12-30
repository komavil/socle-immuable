# SPDX-License-Identifier: AGPL-3.0-or-later
"""amd64 et arm64 : chaque machine ne lit, n'accepte et n'écrit que son architecture ; les noms d'amd64 ne changent pas."""
import importlib.util
import os
import re
import shutil
import subprocess
import types
from pathlib import Path

import pytest

ICI = Path(__file__).resolve().parents[1]
MACHINES = {'x86-64': 'x86_64', 'arm64': 'aarch64'}
DEBIAN = {'x86-64': 'amd64', 'arm64': 'arm64'}
NOYAU = {'x86-64': '6.12.0-amd64', 'arm64': '6.12.0-arm64'}


class SocleErreur(Exception):
    pass


def charger(nom, arch, monkeypatch):
    vrai = os.uname()
    monkeypatch.setattr(os, 'uname', lambda: types.SimpleNamespace(machine=MACHINES[arch], release=vrai.release))
    spec = importlib.util.spec_from_file_location(f'{nom}_{DEBIAN[arch]}', ICI / 'bin' / f'{nom}.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


@pytest.fixture(params=['x86-64', 'arm64'])
def arch(request):
    return request.param


@pytest.fixture
def couches(arch, monkeypatch):
    m = charger('socle_couches', arch, monkeypatch)

    def recopier(f, o, *a):
        shutil.copyfileobj(f, o)
    m.S = types.SimpleNamespace(SocleErreur=SocleErreur, _recopier=recopier, lire=lambda p, d=None: Path(p).read_text() if os.path.isfile(p) else d)
    return m


def liste(arch_ligne, noyau):
    return (f'PAIRES=1\nAPP=kisk\nSERIE=1\nDATE=2026-12-30T00:00:00Z\nCOURANTE=0.0.3:0.0.1-alpha\n{arch_ligne}'
            f'SOCLE=0.0.3:{noyau}:1\nPAIRE=0.0.3:0.0.1-alpha\n')


# ------------------------------------------------------------------------------------------------ machine
def test_types_de_partition_de_la_specification(arch, couches, monkeypatch):
    """Comparés à ceux que systemd connaît lui-même ; mêmes valeurs dans socle.py, socle_couches.py et socle-disque."""
    r = subprocess.run(['systemd-id128', 'show', '-u', f'root-{arch}'], capture_output=True, text=True) if shutil.which('systemd-id128') else None
    if r is None or r.returncode:
        pytest.skip('systemd-id128 show absent')

    def type_(n):
        return subprocess.run(['systemd-id128', 'show', '-u', n], capture_output=True, text=True, check=True).stdout.split()[-1].upper()
    attendu = {k: type_(f'{n}-{arch}{v}') for k, n, v in (('T_ROOT', 'root', ''), ('T_VERITY', 'root', '-verity'), ('T_USR', 'usr', ''),
                                                         ('T_USR_VERITY', 'usr', '-verity'))}
    assert (couches.T_USR, couches.T_USR_VERITY) == (attendu['T_USR'], attendu['T_USR_VERITY'])
    assert charger('socle', arch, monkeypatch).T_ROOT == attendu['T_ROOT']
    t = (ICI / 'bin/socle-disque').read_text()
    bloc = t[t.index('case "$(uname -m)" in'):t.index('\nACTION=')]
    p = subprocess.run(['bash', '-euc', f'uname() {{ echo {MACHINES[arch]}; }}\n{bloc}\necho "$T_ROOT $T_VERITY $T_USR $T_USR_VERITY $CHARGEUR"'],
                       capture_output=True, text=True, check=True).stdout.split()
    assert p == [*attendu.values(), {'x86-64': 'systemd-bootx64.efi', 'arm64': 'systemd-bootaa64.efi'}[arch]]


def test_chargeur_et_port_serie(arch, monkeypatch):
    s = charger('socle', arch, monkeypatch)
    assert (s.EFI_ARCH, s.CHARGEUR) == {'x86-64': ('x64', 'systemd-bootx64.efi'), 'arm64': ('aa64', 'systemd-bootaa64.efi')}[arch]
    d = {'/sys/class/tty/console/active': 'tty0', '/sys/class/tty/ttyAMA0/type': '32'}
    monkeypatch.setattr(s, 'lire', lambda p, defaut=None: d.get(p, defaut))
    assert s._ports_serie() == ['/dev/ttyAMA0']


def test_initramfs_lit_l_architecture_de_la_machine(arch):
    t = (ICI / 'initramfs/socle-couches').read_text()
    ligne = next(l for l in t.splitlines() if 'uname -m' in l)
    r = subprocess.run(['sh', '-euc', f'uname() {{ echo {MACHINES[arch]}; }}\n{ligne}\necho "$COUCHE_ARCH"'], capture_output=True, text=True, check=True)
    assert r.stdout.strip() == arch


# ------------------------------------------------------------------------------------------------ source commune aux deux
def test_chaque_machine_ne_lit_que_ses_fichiers(arch, couches, tmp_path):
    src, dest = tmp_path / 'src', tmp_path / 'dest'
    src.mkdir(), dest.mkdir()
    (src / 'kisk.paires').write_text('x86-64')
    (src / 'arm64_kisk.paires').write_text('arm64')
    p = couches._prendre(str(src), 'kisk.paires', str(dest), 100)
    assert p == str(dest / 'kisk.paires') and Path(p).read_text() == arch
    (src / couches.publie('kisk.paires')).unlink()                       # le sien manque : celui de l'autre n'est jamais pris
    with pytest.raises(SocleErreur, match='absent'):
        couches._prendre(str(src), 'kisk.paires', str(dest), 100)


def test_empreintes_du_socle_de_la_bonne_architecture(arch, couches, tmp_path, monkeypatch):
    s = charger('socle', arch, monkeypatch)
    monkeypatch.setattr(s, '_couches', lambda: couches)
    monkeypatch.setattr(s, 'verifier_signature', lambda *a: (True, ''))
    src, t = tmp_path / 'src', tmp_path / 't'
    src.mkdir(), t.mkdir()
    for prefixe, a in (('', 'x86-64'), ('arm64_', 'arm64')):
        for n in ('SHA256SUMS', 'SHA256SUMS.gpg'):
            (src / f'{prefixe}{n}').write_text(a)
    f, g = s._sums_source_dans(str(src), str(t))
    assert Path(f).read_text() == Path(g).read_text() == arch and Path(f).name == 'SHA256SUMS'


# ------------------------------------------------------------------------------------------------ fichiers signés
def test_liste_des_paires_d_une_autre_architecture_refusee(arch, couches):
    lignes = {'x86-64': '', 'arm64': 'ARCHITECTURE=arm64\n'}
    assert couches.paires_analyser(liste(lignes[arch], NOYAU[arch]), 'kisk')['courante'] == ('0.0.3', '0.0.1-alpha')
    autre = next(a for a in lignes if a != arch)
    with pytest.raises(SocleErreur, match='architecture'):
        couches.paires_analyser(liste(lignes[autre], NOYAU[autre]), 'kisk')


def test_images_d_une_autre_architecture_refusees(arch, couches, tmp_path):
    m = {'SYSEXT_LEVEL': ['1'], 'SOCLE_MIN': '0.0.1', 'SOCLE_MAX': '0.0.9', 'NOYAU': [], 'ARCHITECTURE': arch}
    r = tmp_path / 'racine'
    (r / 'usr/lib/socle-immuable').mkdir(parents=True)
    (r / 'usr/lib/os-release').write_text('IMAGE_VERSION=0.0.3\nSYSEXT_LEVEL=1\n')
    conf = r / 'usr/lib/socle-immuable/socle.conf'
    autre = next(a for a in MACHINES if a != arch)
    conf.write_text(f'SOCLE_ARCHITECTURE={arch}\n')
    assert couches.compatible_versions(m, couches.socle_info(str(r))) is None
    assert f'architecture {autre}' in couches.compatible_versions(m | {'ARCHITECTURE': autre}, couches.socle_info(str(r)))
    conf.write_text(f'SOCLE_ARCHITECTURE={autre}\n')
    assert f'socle pour l\'architecture {autre}' in couches.compatible_versions(m, couches.socle_info(str(r)))
    conf.write_text('SOCLE_NIVEAU=1\n')                                   # socle d'avant l'arm64 : amd64
    assert (couches.compatible_versions(m, couches.socle_info(str(r))) is None) is (arch == 'x86-64')


def test_outil_des_paires_une_liste_par_architecture(tmp_path):
    def outil(*a):
        return subprocess.run(['python3', '-I', str(ICI / 'outils/paires.py'), *map(str, a)], capture_output=True, text=True)
    for a, deb in DEBIAN.items():
        s, k = tmp_path / f'socle-{deb}', tmp_path / f'kisk-{deb}'
        s.mkdir(), k.mkdir()
        (s / 'socle.env').write_text(f'VERSION=0.0.3\nARCH={deb}\nNIVEAU=1\nNOYAU={NOYAU[a]}\n')
        (k / 'couche.env').write_text(f'APP=kisk\nARCH={deb}\nVERSION=0.0.1-alpha\n')
        (k / 'kisk_0.0.1-alpha.manifeste').write_text(
            f'MANIFESTE=1\nCOUCHE=appli\nAPP=kisk\nVERSION=0.0.1-alpha\nROOTHASH={"a" * 64}\nARCHITECTURE={a}\nSYSEXT_LEVEL=1\nSOCLE_MIN=0.0.3\nSOCLE_MAX=0.0.3\n')
        p = outil('ajouter', '--liste', k / 'kisk.paires', '--socle', s, '--appli', k)
        assert p.returncode == 0, p.stderr
        assert ('ARCHITECTURE=arm64' in (k / 'kisk.paires').read_text()) is (a == 'arm64')
        assert outil('redater', '--liste', k / 'kisk.paires').returncode == 0
        assert ('ARCHITECTURE=arm64' in (k / 'kisk.paires').read_text()) is (a == 'arm64')
    p = outil('ajouter', '--liste', tmp_path / 'kisk-amd64/kisk.paires', '--socle', tmp_path / 'socle-arm64', '--appli', tmp_path / 'kisk-arm64')
    assert p.returncode == 1 and 'une liste par architecture' in p.stderr
    p = outil('ajouter', '--liste', tmp_path / 'neuve', '--socle', tmp_path / 'socle-arm64', '--appli', tmp_path / 'kisk-amd64')
    assert p.returncode == 1 and 'architecture' in p.stderr


# ------------------------------------------------------------------------------------------------ construction, publication
def test_noms_publies(tmp_path):
    s = ICI / 'construction/noms-publies.sh'
    noms = ['SHA256SUMS', 'SHA256SUMS.gpg', 'socle_0.0.3.efi', 'kisk.paires', 'systemd-bootaa64.efi', 'kisk-0.0.1-alpha-arm64.iso',
            'kisk-0.0.1-alpha-usb-arm64.img.xz', 'kisk-0.0.1-alpha-arm64.ova']
    for n in noms:
        (tmp_path / n).touch()
    subprocess.run([s, 'amd64', tmp_path], check=True)
    assert sorted(os.listdir(tmp_path)) == sorted(noms)
    for _ in range(2):
        subprocess.run([s, 'arm64', tmp_path], check=True)
        assert sorted(os.listdir(tmp_path)) == sorted(n if '-arm64.' in n else f'arm64_{n}' for n in noms)
    assert subprocess.run([s, 'riscv64', tmp_path], capture_output=True).returncode == 2


@pytest.mark.parametrize('script,debut,sortie', [('build-socle.sh', '# nom Debian de l\'architecture', ''),
                                                 ('construire.sh', 'case "$(uname -m)" in', 'ETAPE=assembler')])
def test_construction_native_seulement(script, debut, sortie):
    """Contrôle joué à part, machine simulée : le script entier, lancé en root, construirait vraiment."""
    t = (ICI / 'construction' / script).read_text()
    avant = t[:t.index(debut)]
    f = t[t.index(debut):t.index('[ "$(id -u)" = 0 ] ||')]
    if script == 'construire.sh':
        for a, formats, code in (('arm64', '', 0), ('arm64', 'usb', 0), ('arm64', 'iso,usb', 2), ('arm64', 'ova', 2), ('amd64', '', 0)):
            m = 'aarch64' if a == 'arm64' else 'x86_64'
            r = subprocess.run(['bash', '-euc', f'uname() {{ echo {m}; }}\nARCH={a}\nFORMATS={formats}\n{sortie}\n{f}\necho "$FORMATS"'], capture_output=True, text=True)
            assert r.returncode == code and (code or r.stdout.strip() == (formats or {'arm64': 'usb', 'amd64': 'iso,usb,ova'}[a])), (a, formats, r)
    assert 'install -d' not in avant and 'mkdir' not in avant          # rien d'écrit avant ce contrôle
    for machine, a, code in (('x86_64', 'amd64', 0), ('aarch64', 'arm64', 0), ('x86_64', 'arm64', 2), ('aarch64', 'amd64', 2), ('x86_64', 'riscv64', 2)):
        r = subprocess.run(['bash', '-euc', f'uname() {{ echo {machine}; }}\nARCH={a}\nFORMATS=\n{sortie}\n{f}'], capture_output=True, text=True)
        assert r.returncode == code, (machine, a, r.stderr)
        assert code == 0 or a == 'riscv64' or f'--arch {a} : à construire sur une machine' in r.stderr


def test_couche_d_un_socle_d_une_autre_architecture_refusee(tmp_path):
    t = (ICI / 'construction/construire-couche.sh').read_text()
    f = t[t.index('arch_socle() {'):t.index('\nimage_socle() {')]
    val = next(l for l in t.splitlines() if l.startswith('val() {'))

    def essai(env, machine, demande=''):
        (tmp_path / 'socle.env').write_text(env)
        return subprocess.run(['bash', '-euc', f'uname() {{ echo {machine}; }}\nARCH={demande}\n{val}\n{f}\narch_socle "{tmp_path}"\necho "$ARCH_SYSTEMD"'],
                              capture_output=True, text=True)
    assert essai('VERSION=0.0.2\n', 'x86_64').stdout.strip() == 'x86-64'              # socle d'avant l'arm64
    assert essai('ARCH=arm64\n', 'aarch64', 'arm64').stdout.strip() == 'arm64'
    for a in (('ARCH=arm64\n', 'x86_64'), ('ARCH=amd64\n', 'aarch64'), ('ARCH=arm64\n', 'aarch64', 'amd64')):
        assert essai(*a).returncode == 2, a


def test_flux_deux_machines_sans_emulation():
    t = (ICI / '.github/workflows/construire-socle.yml').read_text()
    assert re.search(r'arch: amd64, machine: ubuntu-24\.04,', t) and re.search(r'arch: arm64, machine: ubuntu-24\.04-arm,', t)
    assert 'qemu' not in t and '--arch "$ARCH"' in t


# ------------------------------------------------------------------------------------------------ Raspberry Pi
def empreintes_pi():
    return [l.split() for l in (ICI / 'construction/raspberry-pi/empreintes').read_text().splitlines() if l and not l.startswith('#')]


def test_partition_de_demarrage_du_raspberry_pi_liste_fermee(tmp_path, monkeypatch):
    s = charger('socle', 'arm64', monkeypatch)
    monkeypatch.setattr(s, 'ESP', str(tmp_path))
    monkeypatch.setattr(s, 'PI_EMPREINTES', str(ICI / 'construction/raspberry-pi/empreintes'))
    vraies = {str(tmp_path / n): h for h, n in empreintes_pi()}
    monkeypatch.setattr(s, 'sha256_fichier', lambda p: vraies.get(p) if Path(p).read_bytes() == b'livre' else 'autre')
    for p in vraies:
        Path(p).parent.mkdir(exist_ok=True)
        Path(p).write_bytes(b'livre')
    for d in ('EFI', 'loader', 'socle'):
        (tmp_path / d).mkdir()
    assert s._pi_ecarts() == []
    (tmp_path / 'RPI_EFI.fd').write_bytes(b'reglages gardes')              # le micrologiciel y écrit ses variables
    assert s._pi_ecarts() == []
    for n in ('recovery.bin', 'autoboot.txt', 'overlays/x.dtbo'):          # lus avant le chargeur
        (tmp_path / n).touch()
        assert s._pi_ecarts() == [n]
        (tmp_path / n).unlink()
    (tmp_path / 'config.txt').write_text('kernel=autre.img\n')
    assert s._pi_ecarts() == ['config.txt (différent du fichier livré)']
    monkeypatch.setattr(s, 'PI_EMPREINTES', str(tmp_path / 'absent'))      # amd64
    assert s._pi_ecarts() == []


def test_fichiers_du_raspberry_pi_empreinte_refusee(tmp_path):
    (tmp_path / 'x.zip').write_bytes(b'autre')
    r = subprocess.run([ICI / 'construction/raspberry-pi.sh', 'preparer', tmp_path / 'x.zip', tmp_path / 'x.tar'], capture_output=True, text=True)
    assert r.returncode == 1 and 'empreinte inattendue' in r.stderr and not (tmp_path / 'x.tar').exists()
    assert {'RPI_EFI.fd', 'start4.elf', 'config.txt', 'LICENCE.broadcom'} <= {n for _, n in empreintes_pi()}


def test_raspberry_pi_signe_et_exige_en_arm64():
    t = (ICI / 'construction/construire.sh').read_text()
    assert re.search(r'for f in socle\.env .*raspberry-pi\.tar; do', t) and '[ "$ARCH" != arm64 ] || echo raspberry-pi.tar' in t
    d = (ICI / 'bin/socle-disque').read_text()
    assert '[ -z "$PI" ] || tar --no-same-owner' in d and '[ -f "$PI" ] ||' in d


@pytest.mark.parametrize('machine,ecart,attendu', [('aarch64', 3600, True), ('aarch64', -3600, False), ('x86_64', 3600, False)])
def test_heure_remise_jamais_en_arriere(tmp_path, machine, ecart, attendu):
    t = (ICI / 'initramfs/socle').read_text()
    f = t[t.index('socle_heure()'):t.index('socle_choisir_donnees()')]
    h = tmp_path / 'heure'
    h.touch()
    os.utime(h, (1_800_000_000 + ecart,) * 2)
    r = subprocess.run(['sh', '-euc', f'uname() {{ echo {machine}; }}\ndate() {{ if [ "$1" = +%s ]; then echo 1800000000; else echo "$2" > {tmp_path}/mise; fi; }}\n'
                        f'{f}\nsocle_heure {h}\nsocle_heure {tmp_path}/absent'], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert (tmp_path / 'mise').exists() is attendu


@pytest.mark.skipif(not shutil.which('gpgv') or not shutil.which('gpg'), reason='gpg absent')
def test_signature_acceptee_avec_une_horloge_en_retard(tmp_path):
    """Au premier démarrage, l'horloge du Raspberry Pi est plus ancienne que la clé et la signature."""
    d = tmp_path / 'g'
    d.mkdir(mode=0o700)
    g = ['gpg', '--homedir', str(d), '--batch', '--passphrase', '', '--faked-system-time', '20400101T000000!']
    (tmp_path / 'f').write_text('x')
    for a in (['--quick-gen-key', 'essai', 'ed25519', 'sign', 'never'], ['-o', str(tmp_path / 'f.sig'), '-b', str(tmp_path / 'f')],
              ['-o', str(tmp_path / 'cle.gpg'), '--export']):
        subprocess.run([*g, *a], check=True, capture_output=True)
    subprocess.run(['gpgconf', '--homedir', str(d), '--kill', 'all'], capture_output=True)
    v = ['gpgv', '--keyring', str(tmp_path / 'cle.gpg'), str(tmp_path / 'f.sig'), str(tmp_path / 'f')]
    assert subprocess.run(v, capture_output=True).returncode != 0
    assert subprocess.run([v[0], '--ignore-time-conflict', *v[1:]], capture_output=True).returncode == 0
    for f in ('bin/socle.py', 'bin/socle_couches.py', 'initramfs/socle-couches'):
        t = (ICI / f).read_text()
        assert '--ignore-time-conflict' in t and "'gpgv', '--keyring'" not in t
