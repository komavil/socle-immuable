# SPDX-License-Identifier: AGPL-3.0-or-later
"""Scripts de construction : syntaxe, refus avant tout travail. Rien n'est construit."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ICI = Path(__file__).resolve().parents[1]
CHEMIN = os.environ.get('PATH', '') + ':/usr/sbin:/sbin'


@pytest.mark.parametrize('s', ['construction/construire.sh', 'construction/build-socle.sh', 'construction/construire-couche.sh',
                               'construction/integrer.sh', 'construction/compiler-modules.sh', 'bin/socle-disque'])
def test_syntaxe_bash(s):
    r = subprocess.run(['bash', '-n', str(ICI / s)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def lancer(s, *a):
    return subprocess.run(['bash', str(ICI / s), *map(str, a)], capture_output=True, text=True)


def test_version_invalide_ou_sans_root_refusee(tmp_path):
    r = lancer('construction/build-socle.sh', '1.0')
    assert r.returncode == 2 and 'x.y.z' in r.stderr
    # `id` factice : le refus est essayé même en root, sans jamais lancer une vraie construction
    (tmp_path / 'id').write_text('#!/bin/sh\necho 1000\n')
    (tmp_path / 'id').chmod(0o755)
    r = subprocess.run(['bash', str(ICI / 'construction/build-socle.sh'), '0.0.1', '--sans-signature'], capture_output=True, text=True,
                       env=os.environ | {'PATH': f'{tmp_path}:{os.environ["PATH"]}'})
    assert r.returncode == 1 and 'root' in r.stderr


def test_assembler_factorise_et_controle_avant_dassembler():
    """La paire est contrôlée (signatures, blocs, compatibilité) avant la première écriture d'un livrable."""
    t = (ICI / 'construction/construire.sh').read_text()
    e = t[t.index('if [ "$ETAPE" = assembler ]'):t.index('if [ "$ETAPE" = artefacts ]')]
    assert e.index('controle_paire || exit 1') < e.index('if veut iso') < e.index('if veut usb')
    c = t[t.index('controle_paire()'):t.index('if [ "$ETAPE" = assembler ]')]
    for attendu in ('gpgv', 'veritysetup verify', 'socle.py" compat', 'SHA256SUMS'):
        assert attendu in c
    assert 'ovftool' not in e                      # OVA par le script du produit (qemu-img et tar)


def test_trois_uki_du_socle_sans_etiquette_de_produit():
    t = (ICI / 'construction/construire.sh').read_text()
    e = t[t.index('UKI communes'):]
    e = e[:e.index('SHA256SUMS')]
    for n in ('"socle_${VER}.efi"', '"secours-socle_${VER}.efi"', '"installateur-socle_${VER}.efi"'):
        assert n in e
    assert 'socle.label' not in e


def test_compiler_modules_refuse_avant_tout_travail(tmp_path):
    s = 'construction/compiler-modules.sh'
    assert lancer(s).returncode == 2 and '--socle' in lancer(s).stderr
    (tmp_path / 'socle.env').write_text('VERSION=0.0.1\nNOYAU=6.12.0-test\n')
    assert '--recette' in lancer(s, '--socle', tmp_path).stderr
    t = (ICI / s).read_text()
    # en-têtes contrôlés avant installation, module contrôlé (noyau exact) après compilation
    assert t.index('sha256sum --quiet -c') < t.index('apt-get install') < t.index('vermagic')


def test_fichiers_de_construction_des_applis_signes():
    t = (ICI / 'construction/construire.sh').read_text()
    for f in ('apt-listes-socle-', 'paquets-socle-', 'entetes-noyau-'):
        assert f in t[t.index('"$CHARGEUR" > SHA256SUMS'):][:500]
    b = (ICI / 'construction/build-socle.sh').read_text()
    assert b.index('entetes-noyau-$V.sha256"') < b.index('artefacts-socle --racine')
    assert b.index('> "$OUT/paquets-socle-$V.txt"') < b.index('artefacts-socle --racine')


def test_microcode_precoce_des_deux_fabricants():
    """Mode « early » imposé avant l'initramfs, et présence contrôlée : la machine de construction ne décide pas."""
    t = (ICI / 'construction/build-socle.sh').read_text()
    i = t.index('update-initramfs -u')
    for reglage, binaire in (('AMD64UCODE_INITRAMFS=early', 'AuthenticAMD.bin'), ('IUCODE_TOOL_INITRAMFS=early', 'GenuineIntel.bin')):
        assert t.index(reglage) < i < t.index('kernel/x86/microcode/' + binaire)


def test_empreintes_des_livrables_sans_leur_propre_fichier(tmp_path):
    """Essai réel du 2026-12-29 : le fichier créé par la redirection se citait lui-même, « sha256sum -c » échouait."""
    import re
    import subprocess
    from pathlib import Path
    src = (Path(__file__).resolve().parents[1] / 'construction/construire.sh').read_text(encoding='utf-8')
    ligne = re.search(r'^  (\(cd "\$OUT" && find .*SHA256SUMS"\))$', src, re.M).group(1)
    for n in ('kyslog-1.7.1.ova', 'kyslog-1.7.1-amd64.iso'):
        (tmp_path / n).write_bytes(n.encode())
    subprocess.run(['bash', '-ec', f'OUT={tmp_path} APP=kyslog AV=1.7.1\n{ligne}'], check=True)
    r = subprocess.run(['sha256sum', '-c', 'kyslog-1.7.1.SHA256SUMS'], cwd=tmp_path, capture_output=True, text=True)
    assert r.returncode == 0 and len(r.stdout.splitlines()) == 2, r.stderr


def test_installateur_seul_sur_sa_cible():
    """Essai réel du 2026-12-29 (ISO sur VMware) : les services de l'appli échouaient en boucle par-dessus les questions."""
    from pathlib import Path
    ici = Path(__file__).resolve().parents[1]
    t = (ici / 'construction/construire.sh').read_text(encoding='utf-8')
    assert t.count('socle.installateur=1 systemd.unit=socle-installation.target') == 2 and 'systemd.wants=' not in t
    cible = (ici / 'systemd/socle-installation.target').read_text(encoding='utf-8')
    assert 'Wants=socle-installateur.service' in cible and 'AllowIsolate=yes' in cible
    assert 'multi-user' not in ''.join(x for x in cible.splitlines() if not x.startswith('#'))
    assert '"$ICI"/systemd/*.target' in (ici / 'construction/integrer.sh').read_text(encoding='utf-8')


def test_atelier_des_modules_relit_les_listes_apt_avant_la_recette():
    """Construction de kstore du 2026-12-29 : « Unable to locate package zfs-dkms » (listes vidées par mmdebstrap)."""
    from pathlib import Path
    s = (Path(__file__).resolve().parent.parent / 'construction' / 'compiler-modules.sh').read_text(encoding='utf-8')
    assert s.index('mmdebstrap --mode=root') < s.index('apt-get update') < s.index('bash /recette preparer')


def test_couche_run_lock_present_avant_les_paquets():
    """Construction de kstore du 2026-12-29 : dpkg « trying to overwrite '/var/lock' » (lien vers /run/lock absent)."""
    from pathlib import Path
    s = (Path(__file__).resolve().parent.parent / 'construction' / 'construire-couche.sh').read_text(encoding='utf-8')
    assert s.index('mount -t tmpfs tmpfs "$W/racine/run"') < s.index('install -d -m 1777 "$W/racine/run/lock"')


def test_socle_reproductible():
    """Deux constructions du même commit donnent les mêmes octets (constaté le 2026-12-29 : deux écarts, tous deux ici)."""
    t = (ICI / 'construction/build-socle.sh').read_text(encoding='utf-8')
    # cache de ldconfig : numéros d'inode et dates du disque de construction, recréé par l'installation d'une bibliothèque
    assert '/var/cache/ldconfig/aux-cache' in t[t.index('apt-get clean\n'):]
    ligne = next(l for l in t.splitlines() if l.startswith('tar -C "$R/var/lib/apt"'))
    assert all(o in ligne for o in ('--sort=name', '--mtime="@$SOURCE_DATE_EPOCH"', '--clamp-mtime'))


@pytest.mark.skipif(not all(shutil.which(o, path=CHEMIN) for o in ('xorriso', 'mkfs.vfat', 'mmd', 'mcopy')),
                    reason='xorriso, dosfstools ou mtools absent')
def test_iso_demarrable_en_cd_et_en_cle_usb(tmp_path):
    """Image EFI dans le volume ISO (lecteur CD) et dans la table des partitions (clé USB) ; ajoutée après le volume : refusée."""
    s = (ICI / 'construction/construire.sh').read_text()
    fonctions = s[s.index('iso() {'):s.index('controle_paire() {')]
    arbre = tmp_path / 'arbre'
    (arbre / 'socle').mkdir(parents=True)
    (arbre / 'socle/boot.efi').write_bytes(b'MZ' + bytes(4096))
    (arbre / 'socle/image.raw').write_bytes(os.urandom(3 << 20))
    uki = tmp_path / 'installateur.efi'
    uki.write_bytes(b'MZ' + bytes(1 << 20))
    env = {**os.environ, 'PATH': CHEMIN, 'CHARGEUR': 'boot.efi', 'EFI_ARCH': 'x64'}

    def sh(cmd, *a):
        return subprocess.run(['bash', '-euc', fonctions + cmd, 'essai', *map(str, a)], env=env, capture_output=True, text=True)
    bonne = tmp_path / 'bonne.iso'
    r = sh('iso "$1" ESSAI ESSAI "$2" "$3"', arbre, bonne, uki)
    assert r.returncode == 0, r.stderr
    hors = tmp_path / 'hors.iso'
    efi = tmp_path / 'efi.img'
    (arbre / 'boot/efiboot.img').rename(efi)
    subprocess.run(['xorriso', '-as', 'mkisofs', '-quiet', '-append_partition', '2', '0xef', str(efi), '-appended_part_as_gpt', '-e',
                    '--interval:appended_partition_2:all::', '-no-emul-boot', '-o', str(hors), str(arbre)], check=True, capture_output=True)
    r = sh('controle_iso "$1"', hors)
    assert r.returncode == 1 and 'hors du volume ISO' in r.stderr


def test_menu_du_chargeur_cache_et_ssh_vsock_ferme():
    d, i = (ICI / 'bin/socle-disque').read_text(), (ICI / 'construction/integrer.sh').read_text()
    assert d.count("'timeout 0\\n") == 2 and 'timeout 3' not in d
    assert 'ln -sf /dev/null "$R/etc/systemd/system-generators/systemd-ssh-generator"' in i and 'blacklist cfg80211' in i
    assert '"$L/claviers/"' in i and {f.name for f in (ICI / 'ecran/claviers').iterdir()} == {'fr.bmap', 'us.bmap'}
