# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mise en service par la voie la plus courte (bin/socle_voies.py, bin/socle-suite, initramfs/socle) : décision et raisons,
contrôles avant bascule, retour arrière de chaque voie, coupure de courant à chaque étape, attaques.
Aucun kexec ni soft-reboot n'est lancé : systemctl, dm-verity et l'appel système sont simulés. Les montages de la nouvelle
racine sont réels, dans un espace de noms à part (tests/outils/racine-isolee.sh)."""
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import time

import pytest

from test_couches import (CHARGER, ICI, N1, RH_A1, RH_A2, cles, initramfs, machine,          # noqa: F401
                          signer)

RH_S1, RH_S2 = 'e' * 64, 'f' * 64
ID = '1700000000-abc123'


# ---------------------------------------------------------------------------------------------- UKI factice (PE)
def uki(linux=b'NOYAU-1', initrd=b'INITRD', ligne='boot=socle quiet', rh=RH_S1):
    sections = [(b'.linux', linux), (b'.initrd', initrd), (b'.cmdline', f'{ligne} socle.roothash={rh}'.encode() + b'\0')]
    tete = bytearray(1024)
    tete[:2] = b'MZ'
    struct.pack_into('<I', tete, 0x3c, 128)
    tete[128:132] = b'PE\0\0'
    struct.pack_into('<H', tete, 134, len(sections))
    struct.pack_into('<H', tete, 148, 0)
    pos, corps = 1024, b''
    for i, (n, d) in enumerate(sections):
        plein = d + b'\0' * (-len(d) % 512)
        struct.pack_into('<8sIIII', tete, 128 + 24 + 40 * i, n, len(d), 0, len(plein), pos)
        corps += plein
        pos += len(plein)
    return bytes(tete) + corps


class Banc:
    """Machine à deux images avec une mise à jour en attente ; gestes relevés, pannes au choix."""

    def __init__(self, m, monkeypatch, tmp):
        self.m, self.S, self.C, self.V, self.mp = m, m.S, m.C, m.S._voies(), monkeypatch
        self.gestes, self.alertes, self.crochets, self.pannes = [], [], [], set()
        self.crochet_rc, self.inactifs, self.verity_ko = {}, set(), False
        self.saine = [True]
        S, V, C = self.S, self.V, self.C
        self.donnees = tmp / 'donnees'
        (self.donnees / 'socle').mkdir(parents=True)
        self.noyau = tmp / 'proc'
        self.noyau.mkdir()
        self.run_ = tmp / 'runsys'
        self.run_.mkdir()
        self.images = tmp / 'images'
        self.montes = {str(self.donnees)}
        self.conf = ('SOCLE_APP=kyslog\nSOCLE_VERSION={v}\nSOCLE_VOIES="services soft-reboot kexec"\nSOCLE_VOIE_PRETE="pret"\n'
                     'SOCLE_SERVICES="kyslog.service kyslog-moteur.service"\nSOCLE_SAIN="sain"\n')
        for v, rh in (('1.7.0', RH_A1), ('1.7.1', RH_A2)):
            self.arbre(rh, {'usr/lib/kyslog/VERSION': v, 'usr/lib/socle-immuable/app.conf': self.conf.format(v=v),
                            'etc/systemd/system/kyslog.service': '[Service]\n'})
        for rh in (RH_S1, RH_S2):
            shutil.copytree(m.bas, self.images / rh)
            self.arbre(rh, {'usr/share/initramfs-tools/scripts/socle': (ICI / 'initramfs/socle').read_text(),
                            'usr/lib/socle-immuable/socle-suite': '#!/bin/sh\n'})
        shutil.copytree(self.images / RH_S1, m.bas, dirs_exist_ok=True)
        m.lib.joinpath('app.conf').write_text(self.conf.format(v='1.7.0'))
        shutil.copytree(self.images / RH_A1, tmp / 'run/appli')
        m.etat |= {'roothash': RH_S1, 'voie': 'complet', 'disque': 'sda', 'conf': '/dev/sda5', 'donnees': '/dev/sdb1',
                   'appli_origine': 'actif', 'appli_partition': '/dev/sda6', 'appli_verity': '/dev/sda7'}
        self.ecrire_etat()
        m.paires(m.d, ['0.0.1:1.7.0', '0.0.1:1.7.1', '0.0.2:1.7.0'])
        self.fichiers = {'/sys/kernel/kexec_loaded': '0\n', '/proc/sys/kernel/kexec_load_disabled': '0\n',
                         '/sys/kernel/security/lockdown': '[none] integrity confidentiality\n', '/proc/keys': '',
                         '/proc/meminfo': 'MemAvailable: 8000000 kB\n', '/proc/sys/kernel/random/boot_id': 'boot-1\n',
                         '/sys/class/dmi/id/product_name': 'VMware7,1\n'}
        vrai_lire = S.lire
        for nom, val in (('PUBRING', str(m.lib / 'cles/socle.gpg')), ('DONNEES', str(self.donnees)),
                         ('ETAT_SOCLE', str(self.donnees / 'socle')), ('INTEGRITE', str(tmp / 'run/integrite.json')),
                         ('REGLAGES', str(self.donnees / 'socle/reglages.json')), ('CONF', str(tmp / 'conf'))):
            monkeypatch.setattr(S, nom, val)
        monkeypatch.setattr(S, 'etat_initramfs', lambda: dict(m.etat))
        monkeypatch.setattr(S, 'lire', lambda p, d=None: self.fichiers.get(p, vrai_lire(p, d)))
        monkeypatch.setattr(S, 'alerte', lambda c, n, t, *a, **k: self.alertes.append((c, n, t)))
        monkeypatch.setattr(S, 'journal', lambda *a, **k: None)
        monkeypatch.setattr(S, 'efivar', lambda n: self.efi.get(n))
        monkeypatch.setattr(S, 'table_partitions', lambda: self.parts)
        monkeypatch.setattr(S, 'run', self.faux_run)
        monkeypatch.setattr(S, 'integrite', lambda *a, **k: {'ok': self.integre})
        monkeypatch.setattr(S, 'fichiers_sauver', lambda: self.gestes.append('fichiers'))
        monkeypatch.setattr(S, 'config_sauver', lambda motif: self.gestes.append('config'))
        monkeypatch.setattr(S, 'redemarrer_complet', self.complet)
        monkeypatch.setattr(V, 'NEXTROOT', str(self.run_ / 'nextroot'))
        monkeypatch.setattr(V, 'crochet', self.crochet)
        monkeypatch.setattr(V, '_sante', lambda *a: '' if (self.saine.pop(0) if len(self.saine) > 1 else self.saine[0]) else 'muette')
        monkeypatch.setattr(V, '_kexec_file_load', self.charger)
        monkeypatch.setattr(V, 'ATTENTE_CARTES', 0)
        monkeypatch.setattr(V.os.path, 'ismount', lambda p: str(p) in self.montes)
        reecrire = V._reecrire_etat
        monkeypatch.setattr(V, '_reecrire_etat', lambda *x: (reecrire(*x), self.relire_etat()))
        self.efi = {'LoaderEntrySelected': 'socle_0.0.1.efi'}
        self.props = {'Type': 'simple', 'RemainAfterExit': 'no'}
        self.etats, self.charges, self.cartes = {}, {}, ['00:50:56:00:00:01']
        monkeypatch.setattr(S, 'cartes_reseau', lambda: [{'carte': 'x', 'mac': x, 'etat': 'UP', 'adresses': []} for x in self.cartes])
        self.pci = tmp / 'pci'
        monkeypatch.setattr(V, 'PCI', str(self.pci))
        self.integre, self.charge, self.virt = True, None, 'vmware'
        self.parts = [{'node': f'/dev/{n}', 'uuid': S.uuid_de(h), 'name': 'x', 'type': 'x'} for n, h in (
            ('sda2', RH_S1[:32]), ('sda4', RH_S2[:32]), ('sda6', RH_A1[:32]), ('sda8', RH_A2[:32]))]
        self.poser_uki('0.0.1', uki(rh=RH_S1), RH_S1)

    # --- machine
    def arbre(self, rh, fichiers):
        for p, t in fichiers.items():
            f = self.images / rh / p
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(t)

    def ecrire_etat(self):
        (self.m.tmp / 'run/etat').write_text(''.join(f'{k}={v}\n' for k, v in self.m.etat.items()))

    def relire_etat(self):
        self.m.etat.clear()
        self.m.etat.update(l.split('=', 1) for l in (self.m.tmp / 'run/etat').read_text().splitlines())

    def poser_uki(self, v, octets, rh, essais='', signataire='socle'):
        (self.m.esp / f'EFI/Linux/socle_{v}{essais}.efi').write_bytes(octets)
        f = self.m.esp / f'socle/socle_{v}.SHA256SUMS'
        f.write_text(f'{hashlib.sha256(octets).hexdigest()}  socle_{v}.efi\n'
                     f'{"0" * 64}  socle_{v}_{self.S.uuid_de(rh[:32])}.root.raw\n{"0" * 64}  socle_{v}_{self.S.uuid_de(rh[32:])}.verity.raw\n')
        signer(self.m.cles, signataire, f)
        os.replace(str(f) + '.sig', str(f) + '.gpg')

    def attend_appli(self, **k):
        self.m.poser('kyslog', '1.7.1', RH_A2, **k)
        self.C.essai_ecrire('1.7.1')

    def attend_socle(self, **k):
        self.poser_uki('0.0.2', uki(rh=RH_S2, **k), RH_S2, '+2')
        (self.images / RH_S2 / 'usr/lib/os-release').write_text('IMAGE_ID=socle\nIMAGE_VERSION=0.0.2\nSYSEXT_LEVEL=1\n')

    def ukis(self):
        return sorted(p.name for p in (self.m.esp / 'EFI/Linux').iterdir())

    # --- doublures
    def faux_run(self, argv, check=True, **k):
        if argv[0] == 'gpgv':
            return subprocess.run(argv, capture_output=True, text=True)
        g = ' '.join(argv)
        self.gestes.append(g)
        rc, out = 0, ''
        if argv[:2] == ['veritysetup', 'open']:
            # partition déjà tenue par un autre dm-verity (toujours le cas ici) : EBUSY sans --shared
            assert argv[-1] == '--shared', 'EBUSY'
            self.dms = getattr(self, 'dms', {}) | {argv[3]: argv[5]}
        if argv[:2] == ['veritysetup', 'verify'] and self.verity_ko:
            rc = 1
        if argv[0] == 'mount' and 'squashfs' in argv:
            shutil.copytree(self.images / self.dms[argv[-2].rsplit('/', 1)[1]], argv[-1], dirs_exist_ok=True)
        if argv[0] == 'umount' and 'examen-' in argv[-1]:
            shutil.rmtree(argv[-1], ignore_errors=True)
            os.mkdir(argv[-1])
        if argv[:2] == ['systemctl', 'is-active']:
            rc = 3 if argv[-1] in self.inactifs or argv[-1] == 'socle-voie.service' else 0
        if argv[:4] == ['systemctl', 'show', '-P', 'ActiveState']:
            out = self.etats.get(argv[-1], 'active') + '\n'
        if argv[:4] == ['systemctl', 'show', '-P', 'LoadState']:
            out = self.charges.get(argv[-1], 'loaded') + '\n'
        if argv[:3] == ['systemctl', 'show', '-P'] and argv[3] in ('Type', 'RemainAfterExit'):
            out = (self.props if argv[-1] != 'kyslog.service' else {'Type': 'simple', 'RemainAfterExit': 'no'})[argv[3]] + '\n'
        if argv in (['systemctl', 'start'], ['systemctl', 'stop']):
            rc = 1                                       # systemctl : « Too few arguments »
        if argv[0] == 'systemd-detect-virt':
            out = self.virt + '\n'
        if any(re.search(p, g) for p in self.pannes):
            rc = 1
        if rc and check:
            raise self.S.SocleErreur(f'{g} : panne')
        return subprocess.CompletedProcess(argv, rc, out, '')

    def complet(self):
        self.gestes.append('REDEMARRAGE COMPLET')
        return 0

    def crochet(self, quoi, voie, resultat='', delai=0):
        self.crochets.append((quoi, voie, resultat) if resultat else (quoi, voie))
        return self.crochet_rc.get((quoi, voie), self.crochet_rc.get(quoi, (0, '')))

    def charger(self, a, b, ligne, drapeaux=0):
        if drapeaux:
            self.charge = None
            self.gestes.append('kexec oublié')
            return
        if 'kexec_file_load' in self.pannes:
            raise OSError(1, 'Operation not permitted')
        self.charge = (os.read(a, 1 << 20), os.read(b, 1 << 20), ligne.decode())

    # --- gestes
    def voie(self, demandee=None):
        r = self.V.decision(demandee)
        return r['voie']

    def raisons(self, demandee=None):
        return {x['voie']: str(x['raison']) for x in self.V.decision(demandee)['ecartees']}

    def lancer(self, demandee=None):
        s = self.V.activer(demandee, 'admin')
        return self.V.executer(s['id'])


@pytest.fixture
def banc(machine, monkeypatch, tmp_path):                                                     # noqa: F811
    (tmp_path / 'conf').mkdir()
    return Banc(machine, monkeypatch, tmp_path)


# ---------------------------------------------------------------------------------------------- décision
def test_appli_seule_changee_services(banc):
    banc.attend_appli()
    d = banc.V.decision()
    assert d['voie'] == 'services' and d['raison'] == 'seuls des fichiers de l\'appli changent' and d['ecartees'] == []
    assert not any('REDEMARRAGE' in g or 'stop' in g for g in banc.gestes)                 # une décision ne change rien
    assert banc.C.essai_lire() == {'version': '1.7.1', 'restants': 2}


@pytest.mark.parametrize('chemin, texte', [
    ('etc/systemd/system/kyslog.service', '[Service]\nUser=x\n'), ('usr/lib/sysusers.d/kyslog.conf', 'u x 900\n'),
    ('usr/lib/x86_64-linux-gnu/libx.so', 'x'), ('usr/lib/udev/rules.d/60-x.rules', 'x'),
    ('usr/lib/python3/dist-packages/x.pth', 'import os'), ('usr/lib/systemd/system-generators/x', 'x')])
def test_appli_qui_touche_au_systeme_soft_reboot(banc, chemin, texte):
    banc.attend_appli()
    banc.arbre(RH_A2, {chemin: texte})
    assert banc.voie() == 'soft-reboot' and '/' + chemin.split('/')[0] in banc.raisons()['services']


def test_appli_droits_eleves_pas_a_chaud(banc):
    banc.attend_appli()
    banc.arbre(RH_A2, {'usr/lib/kyslog/outil': 'x'})
    (banc.images / RH_A2 / 'usr/lib/kyslog/outil').chmod(0o4755)
    assert '/usr/lib/kyslog/outil' in banc.raisons()['services']


def test_appli_integration_changee_soft_reboot(banc):
    banc.attend_appli()
    banc.arbre(RH_A2, {'usr/lib/socle-immuable/app.conf': banc.conf.format(v='1.7.1') + 'SOCLE_PERSISTE="/var/lib/x"\n'})
    assert banc.voie() == 'soft-reboot' and 'app.conf' in banc.raisons()['services']


def test_modules_changes_kexec(banc):
    banc.attend_appli(noyaux=[N1])
    banc.arbre(RH_A2, {f'usr/lib/modules/{N1}/zfs.ko': 'x'})
    assert banc.voie() == 'kexec' and 'modules noyau' in banc.raisons()['soft-reboot']


def test_debian_sans_noyau_soft_reboot_noyau_kexec(banc):
    banc.attend_socle(initrd=b'AUTRE INITRD')
    assert banc.voie() == 'soft-reboot' and banc.raisons() == {'services': 'le système (socle) change'}
    banc.attend_socle(linux=b'NOYAU-2')
    assert banc.voie() == 'kexec' and banc.raisons()['soft-reboot'] == 'le noyau change'
    banc.attend_socle(ligne='boot=socle quiet mitigations=off')
    assert banc.voie() == 'kexec' and banc.raisons()['soft-reboot'] == 'la ligne de commande du noyau change'


PAQUETS = 'kyslog kyslog 1.7.0 1.7.0\nlsof lsof 4.99.4+dfsg-2 4.99.4+dfsg-2\nkyslog-modules kyslog-modules 2.3 2.3\n'


def _paquets(b, avant=PAQUETS, apres=PAQUETS.replace('1.7.0', '1.7.1'), nom='kyslog'):
    f = f'usr/lib/socle-immuable/couches/{nom}.paquets'
    b.arbre(RH_A2, {f: apres})
    ici = b.m.tmp / 'run/appli' / f
    ici.parent.mkdir(parents=True, exist_ok=True)
    ici.write_text(avant)
    b.attend_appli()
    for x in (b.images / RH_A2 / f, ici):
        x.chmod(0o644)
    return b.images / RH_A2 / f, ici


def test_appli_en_paquet_debian_change_de_version_a_chaud(banc):
    """Le seul changement de version d'une appli livrée en .deb écartait toujours la voie « services »."""
    _paquets(banc)
    assert banc.voie() == 'services'


@pytest.mark.parametrize('apres, dit', [
    (PAQUETS.replace('lsof 4.99.4+dfsg-2 4', 'lsof 4.99.5-1 4'), 'lsof'),                              # paquet de Debian remplacé
    (PAQUETS + 'libpq5 postgresql-17 17.6-0 17.6-0\n', 'libpq5'),                                      # ajouté
    (PAQUETS.replace('lsof lsof 4.99.4+dfsg-2 4.99.4+dfsg-2\n', ''), 'lsof'),                          # retiré
    (PAQUETS.replace('kyslog-modules 2.3 2.3', 'kyslog-modules 2.4 2.4'), 'kyslog-modules'),            # autre paquet source : modules noyau
    (PAQUETS.replace('kyslog kyslog', 'kyslog autre'), 'kyslog'),                                       # même nom, autre source
    (PAQUETS + 'kyslog-plus kyslog 1.7.1 1.7.1\n', 'kyslog-plus')])                                    # paquet de plus, même de l'appli
def test_autre_paquet_change_pas_a_chaud(banc, apres, dit):
    _paquets(banc, apres=apres)
    assert banc.voie() != 'services' and banc.raisons()['services'] == f'paquets Debian changés : {dit}'


@pytest.mark.parametrize('apres', ['kyslog 1.7.1\n', PAQUETS + '\n', PAQUETS + PAQUETS, PAQUETS.replace('\n', '\r\n'), 'kyslog kyslog 1.7.1 é\n',
                                   'kyslog kyslog 1.7.1 1.7.1 $(id)\n', '../x x 1 1\n', '', None])
def test_liste_des_paquets_douteuse_pas_a_chaud(banc, apres):
    f, _ = _paquets(banc, apres=apres or '')
    if apres is None:
        f.unlink()
        f.symlink_to('/etc/passwd')
    assert banc.voie() != 'services' and 'paquets' in banc.raisons()['services']


def test_droits_de_la_liste_des_paquets_changes(banc):
    f, ici = _paquets(banc)
    f.chmod(0o755)
    assert 'illisible' in banc.raisons()['services']
    f.chmod(0o600)
    assert 'illisible' in banc.raisons()['services']
    ici.chmod(0o600)
    assert banc.voie() == 'services'


@pytest.mark.parametrize('f', ['usr/lib/socle-immuable/couches/autre.paquets', 'usr/lib/socle-immuable/couches/kyslog.paquets.py',
                               'usr/lib/socle-immuable/couches/porte', 'usr/lib/socle-immuable/socle.py', 'usr/lib/socle-immuable/cles/kyslog.gpg',
                               'usr/lib/socle-immuable/voies-permises', 'usr/lib/socle-immuable/__pycache__/socle.cpython-313.pyc'])
def test_dossier_du_socle_ferme_a_chaud(banc, f):
    """Seule la liste des paquets de l'appli elle-même est permise, même si l'appli déclare le dossier."""
    _paquets(banc)
    banc.arbre(RH_A2, {f: 'x'})
    assert '/' + f in banc.raisons()['services'] and banc.voie() != 'services'
    assert banc.V._plus_a_chaud({'SOCLE_A_CHAUD': '/usr/lib/socle-immuable /usr/lib/socle-immuable/couches/'}) == []


def test_paquet_de_lappli_qui_change_aussi_le_systeme(banc):
    """Changer de version n'ouvre rien d'autre : unité, sudo, bibliothèque du système restent lus au démarrage."""
    _paquets(banc)
    for f in ('usr/lib/systemd/system/kyslog.service', 'etc/sudoers.d/kyslog', 'usr/lib/x86_64-linux-gnu/libx.so.1', 'usr/bin/kyslog-outil'):
        banc.arbre(RH_A2, {f: 'x'})
        assert '/' + f in banc.raisons()['services'], f
        (banc.images / RH_A2 / f).unlink()
        for d in (banc.images / RH_A2 / f).parents:
            if not any(d.iterdir()):
                d.rmdir()
    assert banc.voie() == 'services'


@pytest.mark.parametrize('depuis, permis', [('1.7.0', True), ('1.7.1', False), ('1.6.9', True), ('n\'importe', False), ('', False)])
def test_exigence_complet_tenue_version_sautee(banc, depuis, permis):
    """Machine en 1.7.0, image visée 1.7.1 ; « complet depuis X » : toute machine plus ancienne que X redémarre en entier."""
    c = banc.conf.format(v='1.7.1') + f'SOCLE_COMPLET_DEPUIS={depuis}\n'
    banc.arbre(RH_A2, {'usr/lib/socle-immuable/app.conf': c})
    banc.attend_appli()
    banc.m.lib.joinpath('app.conf').write_text(c.replace('1.7.1\n', '1.7.0\n', 1))
    assert (banc.voie() == 'services') is permis
    assert permis or set(banc.raisons().values()) == {'une version depuis 1.7.0 exige un redémarrage complet'}


@pytest.mark.parametrize('depuis, voie', [('0.0.1\n', 'soft-reboot'), ('0.0.2\n', 'complet'), ('\n', 'complet')])
def test_exigence_complet_du_socle(banc, depuis, voie):
    banc.attend_socle()
    banc.arbre(RH_S2, {'usr/lib/socle-immuable/complet-depuis': depuis})
    assert banc.voie() == voie


def test_mise_en_service_dite_engagee_seulement_apres_avoir_ferme_lappli(banc):
    """Annulée avant « avant », elle n'enverra aucun « apres » : un « nettoyage » abandonné doit alors rouvrir l'appli lui-même."""
    vus, vrai = [], banc.V.crochet
    banc.mp.setattr(banc.V, 'crochet', lambda q, *a, **k: vus.append((q, banc.V.engagee())) or vrai(q, *a, **k))
    banc.attend_appli()
    banc.lancer()
    assert ('avant', True) in vus and all(not e for q, e in vus if q == 'verifier')
    assert banc.V.engagee() is False


def test_unite_declaree_mais_absente_de_la_machine(banc):
    """« systemctl stop » rend 5 pour une unité inconnue : la voie « services » finissait en redémarrage complet. Ignorée, et dite."""
    dits = []
    banc.mp.setattr(banc.S, 'journal', lambda t, *a, **k: dits.append(t))
    banc.etats['kyslog-moteur.service'], banc.charges['kyslog-moteur.service'] = 'inactive', 'not-found'
    banc.pannes.add(r'^systemctl stop .*kyslog-moteur')
    banc.attend_appli()
    assert banc.voie() == 'services' and dits == []      # consulter ne dit rien
    banc.lancer()
    assert 'systemctl stop kyslog.service' in banc.gestes and 'REDEMARRAGE COMPLET' not in banc.gestes
    assert banc.V.historique()[-1]['resultat'] == 'reussie'
    assert len([t for t in dits if 'kyslog-moteur.service' in t and 'n\'existe pas' in t]) == 1


@pytest.mark.parametrize('saine', [True, False])
def test_unite_arretee_au_releve_quand_meme_arretee(banc, saine):
    """Lancée entre-temps par une prise ou une minuterie, elle garderait l'ancien code : arrêtée à l'aller comme au retour, jamais relancée."""
    banc.etats['kyslog-moteur.service'] = 'inactive'
    banc.saine = [saine, True]
    banc.attend_appli()
    banc.lancer()
    assert banc.gestes.count('systemctl stop kyslog.service kyslog-moteur.service') == (1 if saine else 2)
    assert [g for g in banc.gestes if g.startswith('systemctl start')] == ['systemctl start kyslog.service'] * (1 if saine else 2)


@pytest.mark.parametrize('actif, charge, arretee, relancee, raison', [
    ('active', 'loaded', True, True, ''), ('activating', 'loaded', True, True, ''), ('reloading', 'loaded', True, True, ''),
    ('active', 'not-found', True, True, ''),                                      # fichier retiré, processus toujours là
    ('inactive', 'loaded', True, False, ''), ('inactive', 'masked', True, False, ''),
    ('', '', True, False, 'x.service'), ('maintenance', 'loaded', True, False, 'x.service'),      # systemctl muet, état inattendu
    ('inactive', 'not-found', False, False, ''), ('failed', 'not-found', False, False, ''),
    ('failed', 'loaded', True, False, 'x.service'), ('deactivating', 'loaded', True, False, 'x.service'),
    ('deactivating', 'not-found', True, False, 'x.service'),                      # son processus tourne encore
    ('inactive', 'error', True, False, 'x.service'), ('inactive', 'bad-setting', True, False, 'x.service')])
def test_releve_des_unites(banc, actif, charge, arretee, relancee, raison):
    banc.etats['x.service'], banc.charges['x.service'] = actif, charge
    a, b, r = banc.V._releve(['kyslog.service', 'x.service'])
    assert a == ['kyslog.service'] + ['x.service'] * arretee and b == ['kyslog.service'] + ['x.service'] * relancee
    assert (raison in r) if raison else r is None


@pytest.mark.parametrize('genre, reste, voie', [('oneshot', 'no', 'services'), ('oneshot', 'yes', 'soft-reboot'), ('simple', 'no', 'soft-reboot')])
def test_travail_planifie_en_echec_n_ecarte_pas_la_voie(banc, genre, reste, voie):
    """Sauvegarde de la nuit en échec : sa minuterie la rejouera. Un réglage posé au démarrage (RemainAfterExit) ou un service, non."""
    banc.etats['kyslog-moteur.service'] = 'failed'
    banc.props = {'Type': genre, 'RemainAfterExit': reste}
    banc.attend_appli()
    assert banc.voie() == voie


@pytest.mark.parametrize('saine', [True, False])
def test_travail_planifie_en_cours_ne_juge_pas_la_version(banc, saine):
    """Arrêté en route, relancé sans attendre : « systemctl start » attend la fin d'un travail ponctuel et rend son échec ; une sauvegarde
    de plus de 5 min, ou vers un NAS éteint, faisait rejeter une bonne version."""
    banc.etats['kyslog-moteur.service'] = 'activating'
    banc.props = {'Type': 'oneshot', 'RemainAfterExit': 'no'}
    banc.pannes.add(r'^systemctl start (?!--no-block).*kyslog-moteur')
    banc.saine = [saine, True]
    banc.attend_appli()
    assert banc.voie() == 'services'
    banc.lancer()
    assert banc.V.historique()[-1]['resultat'] == ('reussie' if saine else 'retour')
    assert [g for g in banc.gestes if g.startswith('systemctl start')] == [
        'systemctl start kyslog.service', 'systemctl start --no-block kyslog-moteur.service'] * (1 if saine else 2)


def test_travail_planifie_seul_en_cours_ecarte_la_voie(banc):
    """Aucun service durable en marche : rien ne prouverait la nouvelle version."""
    banc.etats |= {'kyslog.service': 'inactive', 'kyslog-moteur.service': 'activating'}
    banc.props = {'Type': 'oneshot', 'RemainAfterExit': 'no'}
    banc.attend_appli()
    assert banc.voie() == 'soft-reboot' and banc.raisons()['services'] == 'aucun service de l\'appli en marche'


@pytest.mark.parametrize('moteur, charge, raison', [
    ('inactive', 'not-found', 'aucun service de l\'appli en marche'), ('inactive', 'loaded', 'aucun service de l\'appli en marche'),
    ('failed', 'loaded', 'services en échec, en cours d\'arrêt ou d\'état inconnu : kyslog-moteur.service')])
def test_services_arretes_ou_en_echec_version_gardee(banc, moteur, charge, raison):
    """« systemctl start » sans nom rend 1 : la bonne version était rejetée. Service en échec : jamais relancé, et dit réussi."""
    banc.etats |= {'kyslog.service': 'active' if moteur == 'failed' else 'inactive', 'kyslog-moteur.service': moteur}
    banc.charges['kyslog-moteur.service'] = charge
    banc.attend_appli()
    assert banc.voie() == 'soft-reboot' and banc.raisons()['services'] == raison
    # même état apparu après la décision : redémarrage complet, rien d'arrêté, essais gardés
    etats, banc.etats = banc.etats, {}
    s = banc.V.activer(None, 'admin')
    banc.crochet = lambda *a, **k: banc.etats.update(etats) if a[0] == 'avant' else None
    banc.mp.setattr(banc.V, 'crochet', lambda *a, **k: (banc.crochet(*a, **k), (0, ''))[1])
    banc.V.executer(s['id'])
    assert 'REDEMARRAGE COMPLET' in banc.gestes and not [g for g in banc.gestes if g.startswith('systemctl stop')]
    assert banc.C.essai_lire() == {'version': '1.7.1', 'restants': 2} and not banc.C.refus_lire()


def test_noyau_verrouille_sans_cle_debian_complet(banc):
    """Preuve : kexec_file.c v6.12, kimage_validate_signature → -EPERM ; le noyau Debian n'embarque pas sa clé Secure Boot."""
    banc.attend_socle(linux=b'NOYAU-2')
    banc.fichiers['/sys/kernel/security/lockdown'] = 'none [integrity] confidentiality\n'
    assert banc.voie() == 'complet' and 'noyau verrouillé' in banc.raisons()['kexec']
    banc.fichiers['/proc/keys'] = '1 I--- 1 perm 1f010000 0 0 asymmetri Debian Secure Boot CA: 6ccece7e: X509.rsa []\n'
    assert banc.voie() == 'kexec'


def test_materiel_physique_premiere_fois_demandee(banc):
    banc.attend_socle(linux=b'NOYAU-2')
    banc.virt = 'none'
    assert banc.voie() == 'complet' and 'jamais essayée' in banc.raisons()['kexec']
    assert banc.voie('kexec') == 'kexec'
    banc.V._noter_kexec('ok')
    assert banc.voie() == 'kexec'
    banc.V._noter_kexec('echec')
    assert banc.voie() == 'complet' and 'n\'a pas abouti' in banc.raisons()['kexec']
    banc.V.oublier_kexec()
    assert 'jamais essayée' in banc.raisons()['kexec']


@pytest.mark.parametrize('geste, attendu', [
    (lambda b: b.fichiers.__setitem__('/proc/sys/kernel/kexec_load_disabled', '1\n'), 'kexec_load_disabled'),
    (lambda b: b.fichiers.__setitem__('/proc/meminfo', 'MemAvailable: 1000 kB\n'), 'mémoire'),
    (lambda b: setattr(b, 'virt', 'xen'), 'jamais essayée')])
def test_kexec_ecarte(banc, geste, attendu):
    banc.attend_socle(linux=b'NOYAU-2')
    geste(banc)
    assert banc.voie() == 'complet' and attendu in banc.raisons()['kexec']


@pytest.mark.parametrize('geste, attendu', [
    (lambda b: b.inactifs.add('socle-sain.service'), 'pas encore déclaré sain'),
    (lambda b: open(f'{b.S.RUN}/acces.json', 'w').write('{"ouvert": false, "vu": true}'), 'accès système'),
    (lambda b: setattr(b, 'integre', False), 'intégrité'),
    (lambda b: b.m.paires(b.m.d, ['0.0.1:1.7.0', '0.0.2:1.7.1']), 'liste signée'),
    (lambda b: b.m.etat.__setitem__('media', 'cd'), 'support'),
    (lambda b: b.m.lib.joinpath('app.conf').write_text(b.conf.format(v='1.7.0').replace('SOCLE_VOIE_PRETE="pret"\n', '')),
     'SOCLE_VOIE_PRETE')])
def test_raisons_communes_redemarrage_complet(banc, geste, attendu):
    banc.attend_appli()
    geste(banc)
    r = banc.raisons()
    assert banc.voie() == 'complet' and set(r) == {'services', 'soft-reboot', 'kexec'} and all(attendu in x for x in r.values())


def test_appli_sans_declaration_comme_avant(banc):
    banc.attend_appli()
    banc.m.lib.joinpath('app.conf').write_text('SOCLE_APP=kyslog\nSOCLE_VOIE_PRETE=x\n')
    assert banc.voie() == 'complet' and all('SOCLE_VOIES' in x for x in banc.raisons().values())


def test_reglages_et_appli_interdisent(banc):
    banc.attend_appli()
    (banc.donnees / 'socle/reglages.json').write_text(json.dumps({'voies': {'services': False}}))
    assert banc.voie() == 'soft-reboot' and 'réglages' in banc.raisons()['services']
    banc.crochet_rc[('verifier', 'soft-reboot')] = (1, 'réplication active')
    assert banc.voie() == 'kexec' and 'réplication active' in banc.raisons()['soft-reboot']
    with pytest.raises(banc.S.SocleErreur, match='booléens'):
        banc.S.valider_reglages({'voies': {'kexec': 'oui'}})


def test_appli_occupee_rien_nest_fait(banc):
    """Nœud de cluster pas en maintenance, sauvegarde en cours : ni voie courte, ni redémarrage complet."""
    banc.attend_appli()
    banc.crochet_rc['verifier'] = (75, 'sauvegarde en cours')
    d = banc.V.decision()
    assert d['voie'] is None and 'sauvegarde en cours' in d['raison']
    with pytest.raises(banc.S.SocleErreur, match='sauvegarde en cours'):
        banc.V.activer()
    banc.crochet_rc['verifier'] = (0, '')
    s = banc.V.activer()
    banc.crochet_rc['verifier'] = (75, 'sauvegarde lancée entre-temps')
    assert banc.V.executer(s['id'])['resultat'] == 'annulee' and 'REDEMARRAGE COMPLET' not in banc.gestes


def test_voie_demandee(banc):
    banc.attend_appli()
    assert banc.voie('complet') == 'complet' and banc.voie('kexec') == 'kexec'
    banc.attend_appli()
    banc.fichiers['/proc/sys/kernel/kexec_load_disabled'] = '1\n'
    with pytest.raises(banc.S.SocleErreur, match='kexec_load_disabled'):
        banc.V.activer('kexec')                                  # voie demandée impossible : jamais remplacée en silence
    with pytest.raises(banc.S.SocleErreur, match='services, soft-reboot'):
        banc.voie('livepatch')


def test_rien_en_attente(banc):
    with pytest.raises(banc.S.SocleErreur, match='aucune mise à jour en attente'):
        banc.V.activer()


# ---------------------------------------------------------------------------------------------- voie services
def test_services_reussie(banc):
    banc.attend_appli()
    r = banc.lancer()
    assert r['resultat'] == 'reussie' and r['voie'] == 'services' and r['coupure_s'] >= 0
    g = [x for x in banc.gestes if x.startswith(('systemctl stop', 'systemctl start', 'systemctl daemon', 'mount -t overlay'))]
    assert [x.split()[1] for x in g] == ['stop', '-t', 'daemon-reload', 'start', 'daemon-reload']
    assert f'lowerdir={banc.S.RUN}/appli-chaud-dddddddd/usr:{banc.C.SOCLE_BAS}/usr' in g[1]
    # jamais démarrée : elle garde ses essais, l'ancienne reste celle à laquelle un démarrage non sain revient
    assert banc.C.actif_lire() == '1.7.0' and banc.C.essai_lire() == {'version': '1.7.1', 'restants': 2}
    assert banc.C.en_attente() == [] and banc.C.essai_en_cours() is None and banc.C.essai_reporter() == []
    with pytest.raises(banc.S.SocleErreur, match='maj-activer'):
        banc.C._refuser_si_attente()
    e = banc.m.etat
    assert e['appli_version'] == '1.7.1' and e['appli_roothash'] == RH_A2 and e['appli_origine'] == 'chaud'
    assert e['dm_appli'] == 'socle-appli-dddddddd' and e['conf'] == '/dev/sda5'
    assert ('apres', 'services', 'reussie') in banc.crochets and 'REDEMARRAGE COMPLET' not in banc.gestes
    # l'ancienne image est toujours lue par la racine : réécriture refusée, puis libération par la voie suivante
    with pytest.raises(banc.S.SocleErreur, match='encore lu par le système'):
        banc.C._refuser_si_tenu({'partition': '/dev/sda6', 'verity': '/dev/sda7', 'nom': 'kyslog_1.7.0'})
    shutil.copytree(banc.images / RH_A2, banc.m.tmp / 'run/appli-chaud-dddddddd', dirs_exist_ok=True)
    d = banc.V.decision()
    assert d['cible']['couche'] == 'liberer' and d['voie'] == 'soft-reboot'


@pytest.mark.parametrize('panne', ['systemctl start', None])
def test_services_retour_arriere(banc, panne):
    banc.attend_appli()
    if panne:
        banc.pannes.add(panne)
        if panne == 'systemctl start':                            # seulement le premier démarrage
            vrai = banc.faux_run

            def une_fois(argv, **k):
                r = vrai(argv, **k)
                if argv[:2] == ['systemctl', 'start']:
                    banc.pannes.clear()
                return r
            banc.mp.setattr(banc.S, 'run', une_fois)
    else:
        banc.saine = [False, True]
    r = banc.lancer()
    assert r['resultat'] == 'retour' and banc.C.actif_lire() == '1.7.0' and banc.C.essai_lire() is None
    assert '1.7.1' in banc.C.refus_lire() and 'REDEMARRAGE COMPLET' not in banc.gestes
    assert any(g == 'umount -l /usr' for g in banc.gestes)
    assert banc.gestes[-1].startswith('systemctl start') or 'systemctl start kyslog' in ' '.join(banc.gestes[-6:])
    assert (banc.m.tmp / 'run/etat').read_text().count('appli_version=1.7.0') == 1
    assert ('socle-voie', 'danger') in [a[:2] for a in banc.alertes]


@pytest.mark.parametrize('panne', ['^systemctl stop', 'mount -t overlay'])
def test_services_voie_en_panne_version_non_accusee(banc, panne):
    banc.attend_appli()
    banc.pannes.add(panne)
    r = banc.lancer()
    assert r['voie'] == 'complet' and r['repli'] and banc.gestes.count('REDEMARRAGE COMPLET') == 1
    assert banc.C.essai_lire()['version'] == '1.7.1' and not banc.C.refus_lire()          # le redémarrage l'essaiera


def test_erreur_imprevue_services_arretes_redemarrage_complet(banc):
    banc.attend_appli()
    banc.mp.setattr(banc.V, '_sante', lambda *a: 1 / 0)
    r = banc.lancer()
    assert r['voie'] == 'complet' and 'umount -l /usr' in banc.gestes and banc.gestes.count('REDEMARRAGE COMPLET') == 1


def test_travail_tue_services_arretes_redemarrage_complet(banc):
    banc.attend_appli()
    banc.V.activer()
    assert 'ExecStopPost=' in next(g for g in banc.gestes if g.startswith('systemd-run'))
    d = banc.V.suivi()
    banc.V.etape(d, 'arrêt des services', coupure_debut=1.0)
    d['unites'] = ['kyslog.service']
    banc.V._ecrire_suivi(d)
    assert banc.V.secours() == {'redemarrage': True} and banc.gestes.count('REDEMARRAGE COMPLET') == 1
    assert banc.V.secours() == {'redemarrage': False}                                      # demande acceptée : jamais remplacée
    d = banc.V.suivi() | {'demandee_ts': None}
    banc.V._ecrire_suivi(d)
    # tué juste avant que la demande parte (étape « redémarrage » déjà notée) : refaite
    assert banc.V.secours() == {'redemarrage': True} and banc.gestes.count('REDEMARRAGE COMPLET') == 2
    banc.V._ecrire_suivi(d)
    banc.mp.setattr(banc.S, 'redemarrer_complet', lambda: 1)                                 # refusé : services rendus
    assert banc.V.secours() == {'redemarrage': False} and 'systemctl start kyslog.service' in banc.gestes
    assert banc.V.suivi()['resultat'] == 'annulee'


def test_travail_tue_machine_deja_en_arret(banc):
    banc.attend_appli()
    banc.V.activer()
    banc.V.etape(banc.V.suivi(), 'bascule', coupure_debut=1.0)
    vrai = banc.S.run
    banc.mp.setattr(banc.S, 'run', lambda a, **k: subprocess.CompletedProcess(a, 1, 'stopping\n', '') if a[1] == 'is-system-running' else vrai(a, **k))
    assert banc.V.secours() == {'redemarrage': False} and banc.V.suivi()['resultat'] == 'en_cours'


def test_travail_tue_apres_le_decompte_essai_rendu(banc):
    banc.attend_socle(linux=b'NOYAU-2')
    os.rename(banc.m.esp / 'EFI/Linux/socle_0.0.2+2.efi', banc.m.esp / 'EFI/Linux/socle_0.0.2+1-1.efi')
    banc.V.activer()
    d = banc.V.suivi()
    banc.V._decompter_note(d, 'socle_0.0.2+1-1.efi')
    assert banc.ukis()[1] == 'socle_0.0.2+0-2.efi'
    banc.V.secours()
    assert banc.ukis()[1] == 'socle_0.0.2+1-1.efi'


@pytest.mark.parametrize('rendre', [{'fichier': '../x+1.efi', 'neuf': 'socle_0.0.2+2.efi'}, {'fichier': 'socle_0.0.1+2.efi', 'neuf': 'socle_0.0.2+2.efi'},
                                    {'essai': '1.7.1', 'restants': 99}])
def test_essai_rendu_jamais_au_dela(banc, rendre):
    banc.attend_socle(linux=b'NOYAU-2')
    banc.C.essai_ecrire('1.7.1', 1)
    banc.V._rendre_essai({'rendre': rendre})
    assert banc.ukis() == ['socle_0.0.1.efi', 'socle_0.0.2+2.efi'] and banc.C.essai_lire()['restants'] == 1


def test_preparation_ratee_essai_de_l_appli_rendu(banc, monkeypatch):
    _soft_appli(banc)
    banc.C.essai_ecrire('1.7.1', 1)
    _suite(banc, monkeypatch, rc=1)
    vrai = banc.V.subprocess.run

    def decompte(argv, *a, **k):
        r = vrai(argv, *a, **k)
        if argv[0] == '/bin/sh':
            banc.C.essai_ecrire('1.7.1', 0)                   # ce que fait l'initramfs de l'image visée
        return r
    monkeypatch.setattr(banc.V.subprocess, 'run', decompte)
    assert banc.lancer()['voie'] == 'complet' and banc.C.essai_lire()['restants'] == 1


def test_appli_a_chaud_echoue_au_demarrage_suivant_revient(banc):
    """Validée à chaud mais jamais démarrée : le vrai initramfs l'essaie, puis reprend l'ancienne."""
    banc.attend_appli()
    banc.lancer()
    vus = [initramfs(banc.m, CHARGER).stdout for _ in range(3)]
    assert 'APPLI 1.7.1 (essai)' in vus[0] and 'APPLI 1.7.0 (actif)' in vus[2]


def test_integrite_sous_verrou_controle_l_esp(banc):
    vu = []
    banc.mp.setattr(banc.S, 'integrite', lambda *a, **k: vu.append(k) or {'ok': False})
    banc.attend_appli()
    with banc.V._tenu():
        assert banc.voie() == 'complet'
    banc.voie()
    assert vu[0] == {'verrou_tenu': True} and vu[-1] == {'verrou_tenu': False}


def test_redemarrage_refuse_par_logind_demande_a_systemd(machine, monkeypatch, tmp_path):                       # noqa: F811
    S, faits = machine.S, []
    monkeypatch.setattr(S._voies(), 'degager', lambda: None)
    monkeypatch.setattr(S.subprocess, 'run', lambda a, **k: faits.append(a) or subprocess.CompletedProcess(a, a[1] == 'reboot', '', ''))
    assert S.redemarrer_complet() == 0 and faits[-1][-1] == 'reboot.target'


def test_soft_reboot_a_la_main_disque_de_donnees_perdu(banc):
    banc.montes.clear()
    banc.mp.setattr(banc.S, 'app_conf', lambda *a: {})
    assert banc.S.sain() == 1 and banc.gestes[-1] == 'REDEMARRAGE COMPLET'


def test_versions_piegees_ne_bloquent_pas_la_sante(banc):
    os.mkfifo(banc.donnees / 'socle/versions.json')
    assert banc.C._versions()[1] == {}


def test_services_ancienne_version_non_repartie_redemarrage_complet(banc):
    banc.attend_appli()
    banc.saine = [False]
    r = banc.lancer()
    assert r['voie'] == 'complet' and 'non repartie' in r['repli'] and banc.gestes.count('REDEMARRAGE COMPLET') == 1
    assert banc.C.essai_lire() is None                             # le redémarrage revient à la version en service


# ---------------------------------------------------------------------------------------------- voie kexec
def test_kexec_charge_les_octets_verifies(banc):
    banc.attend_socle(linux=b'NOYAU-2')
    r = banc.lancer()
    assert banc.charge == (b'NOYAU-2', b'INITRD', f'boot=socle quiet socle.roothash={RH_S2} socle.voie=kexec socle.entree=socle_0.0.2+1-1.efi')
    assert banc.ukis() == ['socle_0.0.1.efi', 'socle_0.0.2+1-1.efi'] and r['etape'] == 'bascule' and r['resultat'] == 'en_cours'
    i = banc.gestes.index
    assert i('config') < i('systemctl kexec') and banc.V._memoire()                     # noté « échec » avant : une machine figée ne recommence pas
    assert list(banc.V._memoire().values()) == ['echec']


@pytest.mark.parametrize('panne', ['kexec_file_load', '^systemctl kexec'])
def test_kexec_refuse_redemarrage_complet(banc, panne):
    banc.attend_socle(linux=b'NOYAU-2')
    banc.pannes.add(panne)
    r = banc.lancer()
    assert r['voie'] == 'complet' and r['repli'] and banc.gestes.count('REDEMARRAGE COMPLET') == 1 and banc.charge is None
    assert banc.ukis() == ['socle_0.0.1.efi', 'socle_0.0.2+2.efi']           # essai pas eu lieu : le chargeur décomptera
    assert list(banc.V._memoire().values()) == ['echec']


def test_kexec_refuse_au_dernier_essai_la_version_est_quand_meme_essayee(banc):
    banc.attend_socle(linux=b'NOYAU-2')
    os.rename(banc.m.esp / 'EFI/Linux/socle_0.0.2+2.efi', banc.m.esp / 'EFI/Linux/socle_0.0.2+1-1.efi')
    banc.pannes.add('kexec_file_load')
    banc.lancer()
    assert banc.ukis()[1] == 'socle_0.0.2+1-1.efi'


def test_panne_avant_le_chargement_ne_condamne_pas_le_materiel(banc):
    banc.attend_socle(linux=b'NOYAU-2')
    banc.mp.setattr(banc.S, 'config_sauver', lambda m: (_ for _ in ()).throw(OSError(28, 'plein')))
    assert banc.lancer()['voie'] == 'complet' and banc.V._memoire() == {}


def _demarrer(banc, version, voie, entree='', boot='boot-2', appli='1.7.0'):
    """Démarrage suivant : ce que l'initramfs écrit."""
    banc.m.etat |= {'voie': voie, 'entree': entree, 'appli_version': appli}
    banc.fichiers['/proc/sys/kernel/random/boot_id'] = boot + '\n'
    (banc.m.bas / 'usr/lib/os-release').write_text(f'IMAGE_ID=socle\nIMAGE_VERSION={version}\nSYSEXT_LEVEL=1\n')
    banc.mp.setattr(banc.S, 'os_release', lambda: {'IMAGE_VERSION': version, 'SYSEXT_LEVEL': '1'})
    for f in ('voie.json',):
        (banc.m.tmp / 'run' / f).unlink(missing_ok=True)


def test_kexec_demarrage_suivant_sain(banc):
    banc.attend_socle(linux=b'NOYAU-2')
    banc.lancer()
    _demarrer(banc, '0.0.2', 'kexec', 'socle_0.0.2+1-1.efi')
    # les variables du chargeur décrivent encore l'entrée d'avant
    assert banc.S.en_essai() and not banc.S.essais_epuises()
    assert [e['version'] for e in banc.S.entrees() if e['demarree']] == ['0.0.2']
    banc.mp.setattr(banc.S, 'app_conf', lambda *a: {})
    assert banc.S.sain() == 0
    s = banc.V.suivi()
    assert s['resultat'] == 'reussie' and s['voie_prise'] == 'kexec' and list(banc.V._memoire().values()) == ['ok']
    # jamais lancé par le microprogramme : deux essais gardés, l'ancien emplacement protégé, mais l'appli reste modifiable
    assert banc.ukis() == ['socle_0.0.1.efi', 'socle_0.0.2+2.efi'] and banc.V.a_chaud() == '0.0.2'
    assert banc.C.en_attente() == [] and not banc.S.en_essai()
    with pytest.raises(banc.S.SocleErreur, match='pas encore démarré par le chargeur'):
        banc.C._ecrire_socle('/x', '0.0.3')
    d = banc.V.decision()
    assert d['cible']['couche'] == 'preuve' and d['voie'] == 'complet'
    # redémarrage complet sain : systemd-bless-boot retire le compteur, la marque part
    os.rename(banc.m.esp / 'EFI/Linux/socle_0.0.2+2.efi', banc.m.esp / 'EFI/Linux/socle_0.0.2.efi')
    _demarrer(banc, '0.0.2', 'complet', boot='boot-3')
    banc.V.valider()
    assert banc.V.a_chaud() == '' and not (banc.m.esp / 'socle/a-chaud').exists()


def test_kexec_demarrage_non_sain_revient_par_le_chargeur(banc):
    banc.attend_socle(linux=b'NOYAU-2')
    banc.lancer()
    banc.gestes.clear()
    _demarrer(banc, '0.0.2', 'kexec', 'socle_0.0.2+1-1.efi')
    banc.mp.setattr(banc.S, 'app_conf', lambda *a: {'SOCLE_SAIN': 'false'})
    assert banc.S.sain() == 1 and banc.gestes.count('REDEMARRAGE COMPLET') == 1
    assert banc.ukis() == ['socle_0.0.1.efi', 'socle_0.0.2+1-1.efi']


def test_ligne_de_commande_de_kexec_reconnue_exactement(banc, monkeypatch):
    f = str(banc.m.esp / 'EFI/Linux/socle_0.0.1.efi')
    base = banc.S.uki_ligne(f)
    banc.m.etat |= {'voie': 'kexec', 'entree': 'socle_0.0.1.efi'}
    banc.fichiers['/proc/cmdline'] = base + ' socle.voie=kexec socle.entree=socle_0.0.1.efi\n'
    assert banc.S.controle_ligne(f)[0]
    banc.fichiers['/proc/cmdline'] = base + ' socle.voie=kexec socle.entree=socle_0.0.1.efi init=/bin/sh\n'
    assert not banc.S.controle_ligne(f)[0]
    banc.m.etat['voie'] = 'complet'
    banc.fichiers['/proc/cmdline'] = base + ' socle.voie=kexec socle.entree=socle_0.0.1.efi\n'
    assert not banc.S.controle_ligne(f)[0]


# ---------------------------------------------------------------------------------------------- voie soft-reboot
def _suite(banc, monkeypatch, rc=0, version='1.7.1', bas=None, plus=(), dm_ok=True):
    """socle-suite simulé : racine « préparée » telle que /proc/self/mountinfo la montrerait."""
    vrai = subprocess.run
    n = banc.V.NEXTROOT

    def lancer(argv, *a, **k):
        if argv[0] != '/bin/sh':
            return vrai(argv, *a, **k)
        suite, dm = argv[3], argv[4]
        banc.env, banc.suite = k['env'], suite
        banc.gestes.append('socle-suite')
        if rc:
            return subprocess.CompletedProcess(argv, rc, '', 'image modifiée')
        os.makedirs(f'{n}/usr/lib/socle-immuable', exist_ok=True)
        with open(f'{suite}/etat', 'w') as f:
            f.write(f'appli_version={version}\nappli_roothash={banc.attendu[1]}\nroothash={banc.attendu[0]}\nsuite={os.path.basename(suite)}\n')
        l = [(n, 'overlay', 'overlay', f'rw,lowerdir={bas or f"{suite}/appli:{suite}/lower"},upperdir=x'), (f'{n}/run', 'tmpfs', 'tmpfs', 'rw'),
             (f'{n}/run/socle', 'tmpfs', 'tmpfs', 'rw'), (f'{n}/run/socle/lower', 'squashfs', f'/dev/mapper/socle-root{dm}', 'ro'),
             (f'{n}/run/socle/appli', 'squashfs', f'/dev/mapper/socle-appli{dm}', 'ro')] + [(f'{n}{p}', 'ext4', '/dev/x', 'rw') for p in plus]
        banc.fichiers['/proc/self/mountinfo'] = ''.join(f'1 1 0:1 / {p} rw - {t} {s} {o}\n' for p, t, s, o in l)
        banc.montes.add(n)
        return subprocess.CompletedProcess(argv, 0, '', '')
    monkeypatch.setattr(banc.V.subprocess, 'run', lancer)
    faux = banc.faux_run

    def run(argv, **k):
        r = faux(argv, **k)
        if argv[:2] == ['dmsetup', 'table'] and dm_ok:
            r.stdout = f'0 1 verity 1 x {banc.attendu[0] if "root" in argv[2] else banc.attendu[1]} sel\n'
        if argv[:3] == ['umount', '-R', '-l']:
            banc.montes.discard(argv[3])
            shutil.rmtree(argv[3])
            os.mkdir(argv[3])
            banc.fichiers['/proc/self/mountinfo'] = ''
        return r
    monkeypatch.setattr(banc.S, 'run', run)


def _soft_appli(banc):
    banc.attend_appli()
    banc.arbre(RH_A2, {'etc/kyslog.conf': 'x'})
    banc.attendu = (RH_S1, RH_A2)


def test_soft_reboot_prepare_puis_bascule(banc, monkeypatch):
    _soft_appli(banc)
    _suite(banc, monkeypatch)
    r = banc.lancer()
    assert r['voie'] == 'soft-reboot' and r['etape'] == 'bascule' and r['resultat'] == 'en_cours'
    i = banc.gestes.index
    assert i('config') < i('socle-suite') < i('systemctl soft-reboot')
    assert banc.env['SOCLE_ENTREE'] == banc.env['SOCLE_ENTREE_NOYAU'] == 'socle_0.0.1.efi' and banc.env['SOCLE_SUITE_DONNEES'] == '/dev/sdb1'
    assert json.load(open(f'{banc.suite}/voie.json'))['id'] == r['id']
    assert banc.V.config_deja_sauvee()
    # systemd garde l'ancienne racine (switch_root en échec) : vu au contrôle de santé, redémarrage complet
    assert banc.V.bascule_manquee() and banc.S.sain() == 1 and banc.gestes.count('REDEMARRAGE COMPLET') == 1
    # bascule réussie : la nouvelle racine porte le même identifiant
    banc.m.etat['suite'] = r['suite']
    assert not banc.V.bascule_manquee()


def test_soft_reboot_du_socle_un_essai_consomme(banc, monkeypatch):
    banc.attend_socle(initrd=b'2')
    banc.attendu = (RH_S2, RH_A1)
    _suite(banc, monkeypatch, version='1.7.0')
    banc.lancer()
    assert banc.ukis() == ['socle_0.0.1.efi', 'socle_0.0.2+1-1.efi'] and banc.env['SOCLE_ENTREE'] == 'socle_0.0.2+1-1.efi'
    banc.m.etat['suite'] = os.path.basename(banc.suite)
    _demarrer(banc, '0.0.2', 'soft-reboot', 'socle_0.0.2+1-1.efi', boot='boot-1')
    banc.m.etat['entree_noyau'] = 'socle_0.0.1.efi'
    assert banc.V._entree_noyau() == 'socle_0.0.1.efi'
    banc.V.valider()
    assert banc.V.a_chaud() == '0.0.2' and banc.V.suivi()['resultat'] == 'reussie'


@pytest.mark.parametrize('k', [{'rc': 1}, {'bas': '/tmp/pirate:/x'}, {'plus': ('/usr/bin',)}, {'dm_ok': False}, {'version': '1.6.0'}])
def test_soft_reboot_racine_douteuse_demontee_puis_complet(banc, monkeypatch, k):
    _soft_appli(banc)
    _suite(banc, monkeypatch, **k)
    r = banc.lancer()
    assert r['voie'] == 'complet' and r['repli'] and 'systemctl soft-reboot' not in banc.gestes
    assert not os.path.exists(banc.V.NEXTROOT) and not os.path.exists(banc.suite) and banc.gestes.count('REDEMARRAGE COMPLET') == 1


def _essai_conf(banc):
    return banc.run_ / 'systemd/system/kyslog.service.d/socle-essai.conf'


def test_relance_rapide_pendant_l_essai_seulement(banc, monkeypatch):
    """Deux arrêts pour condamner une version : le délai entre les deux ne doit pas se passer machine injoignable."""
    _soft_appli(banc)
    _suite(banc, monkeypatch)
    assert banc.lancer()['voie'] == 'soft-reboot'
    assert _essai_conf(banc).read_text() == '[Service]\nRestartSec=100ms\n'
    banc.gestes.clear()
    banc.V.valider()                                        # /run a survécu ; version validée
    assert not _essai_conf(banc).parent.exists() and 'systemctl daemon-reload' in banc.gestes
    banc.gestes.clear()
    banc.V.valider()
    assert 'systemctl daemon-reload' not in banc.gestes


@pytest.mark.parametrize('issue', ['reussie', 'retour', 'panne'])
def test_relance_rapide_voie_services(banc, issue):
    banc.attend_appli()
    vus = []
    banc.mp.setattr(banc.V, '_sante', lambda *a: vus.append(_essai_conf(banc).exists()) or
                    (1 / 0 if issue == 'panne' else 'malade' if issue == 'retour' and len(vus) == 1 else ''))
    banc.lancer()
    assert vus[0] and vus[1:] == [False] * (issue == 'retour') and not _essai_conf(banc).exists()
    if issue != 'panne':
        assert 'systemctl daemon-reload' in banc.gestes[max(i for i, g in enumerate(banc.gestes) if g.startswith('systemctl start') and 'no-block' not in g) - (issue == 'retour') * 9:]


def test_soft_reboot_refuse_par_systemd(banc, monkeypatch):
    _soft_appli(banc)
    _suite(banc, monkeypatch)
    banc.pannes.add('systemctl soft-reboot')
    r = banc.lancer()
    assert r['voie'] == 'complet' and not os.path.exists(banc.V.NEXTROOT) and not _essai_conf(banc).exists()


def test_soft_reboot_non_sain_redemarrage_complet_une_fois(banc):
    banc.mp.setattr(banc.S, 'app_conf', lambda *a: {'SOCLE_SAIN': 'false'})
    banc.m.etat |= {'voie': 'soft-reboot', 'entree': 'socle_0.0.1.efi'}
    assert banc.S.sain() == 1 and banc.gestes.count('REDEMARRAGE COMPLET') == 1
    banc.gestes.clear()
    banc.m.etat['voie'] = 'complet'
    assert banc.S.sain() == 1 and 'REDEMARRAGE COMPLET' not in banc.gestes          # pas de boucle


def _malade(banc, monkeypatch, couche):
    """Version malade arrivée par soft-reboot, contrôle de santé en échec."""
    (banc.attend_socle(initrd=b'2') if couche == 'socle' else _soft_appli(banc))
    if couche == 'socle':
        banc.attendu = (RH_S2, RH_A1)
    _suite(banc, monkeypatch, **({'version': '1.7.0'} if couche == 'socle' else {}))
    if couche == 'appli':
        banc.C.essai_ecrire('1.7.1', 1)                 # décompté par la bascule (initramfs)
    else:
        banc.lancer()
    banc.gestes.clear()
    banc.mp.setattr(banc.S, 'app_conf', lambda *a: {'SOCLE_SAIN': 'false', 'SOCLE_SERVICES': 'kyslog.service kyslog-moteur.service'})
    v, f, a = ('0.0.2', 'socle_0.0.2+1-1.efi', '1.7.0') if couche == 'socle' else ('0.0.1', 'socle_0.0.1.efi', '1.7.1')
    _demarrer(banc, v, 'soft-reboot', f, boot='boot-1', appli=a)
    banc.mp.setattr(banc.V, 'bascule_manquee', lambda: False)


def test_appli_malade_apres_soft_reboot_un_seul_essai(banc, monkeypatch):
    _malade(banc, monkeypatch, 'appli')
    assert banc.S.sain() == 1 and banc.gestes.count('REDEMARRAGE COMPLET') == 1
    assert banc.C.essai_lire() == {'version': '1.7.1', 'restants': 0}      # l'initramfs reprend la version en service


def test_socle_malade_apres_soft_reboot_un_seul_essai(banc, monkeypatch):
    _malade(banc, monkeypatch, 'socle')
    assert banc.S.sain() == 1 and banc.gestes.count('REDEMARRAGE COMPLET') == 1
    assert banc.ukis() == ['socle_0.0.1.efi', 'socle_0.0.2+0-1.efi']


def test_socle_malade_seul_sur_la_machine_garde_son_essai(banc, monkeypatch):
    _malade(banc, monkeypatch, 'socle')
    (banc.m.esp / 'EFI/Linux/socle_0.0.1.efi').unlink()
    assert banc.S.sain() == 1 and banc.ukis() == ['socle_0.0.2+1-1.efi']


@pytest.mark.parametrize('voie', ['complet', 'kexec'])
def test_appli_malade_autre_voie_garde_son_second_essai(banc, monkeypatch, voie):
    _malade(banc, monkeypatch, 'appli')
    banc.m.etat['voie'] = voie
    assert banc.S.sain() == 1 and banc.C.essai_lire()['restants'] == 1


def test_carte_perdue_apres_soft_reboot_garde_le_second_essai(banc, monkeypatch):
    _malade(banc, monkeypatch, 'appli')
    banc.mp.setattr(banc.S, 'app_conf', lambda *a: {'SOCLE_SAIN': 'true'})
    banc.mp.setattr(banc.V, 'cartes_perdues', lambda: ['00:50:56:00:00:01'])
    assert banc.S.sain() == 1 and banc.C.essai_lire()['restants'] == 1       # la voie est en cause, pas la version


def _sonde(banc, monkeypatch, cmd, lignes=(), **etat):
    """Service principal kyslog.service dans l'état donné ; `lignes` : journal, (unité, champs)."""
    monkeypatch.setattr(banc.S, 'SONDE_SANTE', 0.05)
    monkeypatch.setattr(banc.S, 'SAIN_COURT', (0, 1, 2))
    monkeypatch.setattr(banc.S, 'app_conf', lambda *a: {'SOCLE_APP': 'kyslog', 'SOCLE_SAIN': cmd, 'SOCLE_SAIN_ATTENTE': '1'})
    e = {'ActiveState': 'active', 'SubState': 'running', 'Result': 'success', 'ExecMainStatus': '0', 'NRestarts': '0',
         'Restart': 'on-failure', 'Type': 'simple'} | etat
    vus = []

    def run(argv, **k):
        vus.append(argv)
        out = ''
        if argv[0] == 'systemctl':
            out = ''.join(f'{a}={b}\n' for a, b in e.items())
        elif argv[0] == 'journalctl':                    # mêmes filtres que journalctl : champs exacts, tous exigés
            f = dict(x.split('=', 1) for x in argv if re.match('[A-Z_]+=', x))
            err = '-p' in argv
            out = ''.join(json.dumps(d) + '\n' for u, d in lignes
                          if all((d | {'_SYSTEMD_UNIT': u}).get(a) == b for a, b in f.items()) and (not err or int(d.get('PRIORITY', 6)) <= 3))
        return subprocess.CompletedProcess(argv, 0, out, '')
    monkeypatch.setattr(banc.S, 'run', run)
    return vus


PLANTE = {'ActiveState': 'activating', 'SubState': 'auto-restart', 'Result': 'exit-code', 'ExecMainStatus': '3'}


@pytest.mark.parametrize('court', [True, False])
@pytest.mark.parametrize('etat,certain', [
    ({'ActiveState': 'failed', 'Result': 'exit-code'}, True), (PLANTE | {'NRestarts': '1'}, True), ({'NRestarts': '2'}, True),
    (PLANTE, False),                                        # un seul arrêt : systemd relance, la version peut encore repartir
    ({'NRestarts': '1'}, False), ({'NRestarts': '5', 'Restart': 'always'}, False), ({}, False)])
def test_panne_certaine_du_service_principal(banc, monkeypatch, etat, certain, court):
    vus = _sonde(banc, monkeypatch, 'sleep 30', [('kyslog.service', {'MESSAGE': 'sqlite3.DatabaseError: malformed', 'PRIORITY': '3'})], **etat)
    t = time.monotonic()
    cause = banc.S.controle_sante(court, guet=1000.0)
    assert (time.monotonic() - t < 0.9) is certain and 'malformed' in cause
    assert ("s'arrête en erreur" in cause) is certain and ('ne répond pas' in cause) is not certain
    assert all('kyslog.service' in ' '.join(a) for a in vus)
    vus.clear()
    assert banc.S.controle_sante(court) and vus == []        # aucune version à l'essai : rien n'est écourté


def test_erreur_fatale_declaree_par_l_appli(banc, monkeypatch):
    f = {'MESSAGE_ID': banc.V.ERREUR_FATALE, 'MESSAGE': 'base illisible\x1b[31m', 'PRIORITY': '2'}
    _sonde(banc, monkeypatch, 'sleep 30', [('kyslog.service', f)])
    t = time.monotonic()
    assert banc.S.controle_sante(True, guet=1000.0) == 'erreur fatale au démarrage : base illisible [31m' and time.monotonic() - t < 0.9
    # la même ligne écrite par une autre unité ne condamne rien
    _sonde(banc, monkeypatch, 'sleep 0.4', [('intrus.service', f)])
    assert banc.S.controle_sante(True, guet=1000.0) == ''


def test_bonne_version_bavarde_gardee(banc, monkeypatch):
    """Avertissements, erreurs non fatales, traces : jamais interprétés."""
    bruit = [('kyslog.service', {'MESSAGE': m, 'PRIORITY': p}) for m, p in (
        ('ERROR: fatal error, database corrupt, crash', '3'), ('Traceback (most recent call last):', '6'), ('panic!', '0'),
        ('erreur fatale au démarrage', '2'), (json.dumps({'MESSAGE_ID': banc.V.ERREUR_FATALE}), '2'))]
    _sonde(banc, monkeypatch, 'sleep 0.6', bruit, NRestarts='1')
    assert banc.S.controle_sante(True, guet=1000.0) == ''


def test_journal_de_l_unite_depuis_l_essai_seulement(banc, monkeypatch):
    vus = _sonde(banc, monkeypatch, 'true')
    banc.V.panne(1700000000.4)
    j = next(a for a in vus if a[0] == 'journalctl')
    assert '--since=@1700000000' in j and '_SYSTEMD_UNIT=kyslog.service' in j and f'MESSAGE_ID={banc.V.ERREUR_FATALE}' in j


@pytest.mark.parametrize('couche', ['appli', 'socle'])
def test_cause_montree_apres_le_retour(banc, monkeypatch, couche):
    """La version refusée note pourquoi ; la version reprise le dit dans son alerte, puis l'oublie."""
    _malade(banc, monkeypatch, couche)
    monkeypatch.setattr(banc.S, 'controle_sante', lambda *a, **k: 'erreur fatale au démarrage : port 443 déjà pris')
    assert banc.S.sain() == 1
    f = banc.donnees / 'socle/panne.json'
    assert json.loads(f.read_text())['cause'].endswith('port 443 déjà pris')
    _demarrer(banc, '0.0.1', 'complet', '', appli='1.7.0')
    monkeypatch.setattr(banc.S, 'controle_sante', lambda *a, **k: '')
    assert banc.S.sain() == 0 and not f.exists()
    dits = [t for c, n, t in banc.alertes if n == 'danger']
    assert dits and all('port 443 déjà pris' in t for t in dits), banc.alertes


def test_cause_d_une_autre_version_ignoree(banc):
    f = banc.donnees / 'socle/panne.json'
    for d in ({'paire': '0.0.1:1.7.2', 'cause': 'x'}, {'paire': '0.0.1:1.7.1'}, {'paire': 3, 'cause': 'x'}, ['x']):
        f.write_text(json.dumps(d))
        assert banc.V.cause_panne(appli='1.7.1') == ''


def test_delais_du_controle_de_sante(banc, monkeypatch):
    for v, attendu in (('', 120), ('100', 100), ('5', 90), ('9999', 180), ('x', 120), ('-1', 120)):
        monkeypatch.setattr(banc.S, 'app_conf', lambda *a, v=v: {'SOCLE_SAIN_ATTENTE_COURTE': v})
        assert banc.S.attente_sante(True) == attendu and banc.S.attente_sante(False) == 900


@pytest.mark.parametrize('voie,court', [('complet', False), ('kexec', False), ('soft-reboot', True)])
def test_delai_court_seulement_apres_un_soft_reboot(banc, monkeypatch, voie, court):
    vus = []
    banc.m.etat |= {'voie': voie, 'entree': 'socle_0.0.1.efi'}
    monkeypatch.setattr(banc.S, 'controle_sante', lambda c, guet=None: vus.append(c) or '')
    monkeypatch.setattr(banc.S, 'app_conf', lambda *a: {})
    assert banc.S.sain() == 0 and vus == [court]


@pytest.mark.parametrize('court', [True, False])
def test_version_lente_mais_saine_prolongee_tant_quelle_avance(banc, monkeypatch, court):
    """Migration de base plus longue que le délai : chaque pas signalé le relance ; immobile, elle est abandonnée."""
    f = banc.m.tmp / 'progres'
    monkeypatch.setattr(banc.S, '_progres', lambda: f.read_text() if f.exists() else '')
    _sonde(banc, monkeypatch, f"sh -c 'for i in 1 2 3 4 5 6; do echo $i > {f}; sleep 0.4; done'")
    assert banc.S.controle_sante(court) == ''                              # 2,4 s pour un délai de 1 s
    _sonde(banc, monkeypatch, f"sh -c 'echo fige > {f}; sleep 30'")
    t = time.monotonic()
    assert banc.S.controle_sante(court) and time.monotonic() - t < 4


def test_prolongation_bornee(banc, monkeypatch):
    n = iter(range(10 ** 6))
    monkeypatch.setattr(banc.S, '_progres', lambda: str(next(n)))
    monkeypatch.setattr(banc.S, 'PROGRES_MAX', 1.5)
    _sonde(banc, monkeypatch, 'sleep 30')
    t = time.monotonic()
    assert banc.S.controle_sante(True) and time.monotonic() - t < 4


def test_fichier_davancement_non_cru(banc, monkeypatch, tmp_path):
    lus = []
    monkeypatch.setattr(banc.S.os, 'open', lambda p, *a: lus.append(p) or (_ for _ in ()).throw(OSError()))
    for f in ('/etc/shadow', '/run/../etc/shadow', '/run/x/../../etc/shadow', 'run/x', '/run/kyslog/a b', ''):
        monkeypatch.setattr(banc.S, 'app_conf', lambda *a, f=f: {'SOCLE_PROGRES': f})
        assert banc.S._progres() == ''
    assert lus == []
    monkeypatch.setattr(banc.S, 'app_conf', lambda *a: {'SOCLE_PROGRES': '/run/kyslog/demarrage'})
    assert banc.S._progres() == '' and lus == ['/run/kyslog/demarrage']
    monkeypatch.undo()
    vrai = os.open
    (tmp_path / 'ok').write_text('x' * 5000)
    (tmp_path / 'lien').symlink_to(tmp_path / 'ok')
    os.mkfifo(tmp_path / 'tube')
    for nom, attendu in (('ok', 'x' * 200), ('lien', ''), ('tube', '')):
        with monkeypatch.context() as m:
            m.setattr(banc.S, 'app_conf', lambda *a: {'SOCLE_PROGRES': '/run/kyslog/demarrage'})
            m.setattr(banc.S.os, 'open', lambda p, *a, nom=nom: vrai(tmp_path / nom, *a))
            assert banc.S._progres() == attendu


def test_services_demarrage_lent_juge_par_le_controle_de_sante(banc, monkeypatch):
    """« systemctl start » pas encore revenu : la version n'est pas condamnée avant le contrôle de santé."""
    banc.attend_appli()
    vrai = banc.V._relancer
    monkeypatch.setattr(banc.V, '_relancer', lambda d, p, delai=300: vrai(d, p) or (124 if delai < 300 else 0))
    assert banc.lancer()['resultat'] == 'reussie'


def test_effacement_jamais_a_travers_un_montage(banc):
    suite = banc.m.tmp / 'suite'
    (suite / 'conf').mkdir(parents=True)
    (suite / 'conf/secret').write_text('x')
    banc.fichiers['/proc/self/mountinfo'] = f'1 1 0:1 / {suite}/conf rw - ext4 /dev/x rw\n'
    banc.V._demonter_suite(str(suite), '-x')
    assert (suite / 'conf/secret').exists()


# ---------------------------------------------------------------------------------------------- coupure de courant
class Coupure(BaseException):
    pass


ETAPES = {'services': ['demandée', 'vérification', 'préparation', 'arrêt des services', 'démarrage des services'],
          'soft-reboot': ['vérification', 'sauvegarde', 'préparation de la nouvelle racine', 'bascule'],
          'kexec': ['vérification', 'sauvegarde', 'chargement du nouveau noyau', 'bascule']}


@pytest.mark.parametrize('voie, etape', [(v, e) for v, l in ETAPES.items() for e in l])
def test_coupure_a_chaque_etape(banc, monkeypatch, voie, etape):
    """Courant coupé à l'étape donnée : l'ESP laissée est rejouée par le vrai script d'initramfs et par les règles de
    systemd-boot. Toujours un démarrage possible, jamais plus de deux essais, l'ancienne version toujours là."""
    socle = voie == 'kexec'
    if socle:
        banc.attend_socle(linux=b'NOYAU-2')
    else:
        _soft_appli(banc) if voie == 'soft-reboot' else banc.attend_appli()
        banc.attendu = (RH_S1, RH_A2)
    if voie == 'soft-reboot':
        _suite(banc, monkeypatch)
    vrai = banc.V.etape

    def coupe(d, nom, **k):
        vrai(d, nom, **k)
        if nom == etape:
            raise Coupure
    monkeypatch.setattr(banc.V, 'etape', coupe)
    monkeypatch.setattr(banc.V, '_demonter_suite', lambda *a: None)
    vraie = banc.V._renommer
    monkeypatch.setattr(banc.V, '_renommer', lambda a, b: b if a.count('-') > b.count('-') else vraie(a, b))     # courant coupé : rien n'est remis
    with pytest.raises(Coupure):
        banc.lancer()
    if socle:
        u = banc.ukis()
        assert u[0] == 'socle_0.0.1.efi' and u[1] in ('socle_0.0.2+2.efi', 'socle_0.0.2+1-1.efi')
        version, appli = '0.0.2', '1.7.0'
    else:
        assert banc.C.actif_lire() == '1.7.0' and banc.C.essai_lire()['restants'] >= 1
        vus = [initramfs(banc.m, CHARGER).stdout for _ in range(3)]          # démarrages jamais déclarés sains
        assert 'APPLI 1.7.1 (essai)' in vus[0] and 'APPLI 1.7.0 (actif)' in vus[2]
        banc.C.essai_ecrire('1.7.1', 1)
        version, appli = '0.0.1', '1.7.1'
    # premier démarrage après la coupure, sain, par le chargeur
    _demarrer(banc, version, 'complet', appli=appli)
    banc.V.valider()
    s = banc.V.suivi()
    assert s['resultat'] in ('repli', 'reussie') and s['resultat'] != 'en_cours' and s['fin']
    if voie == 'kexec' and etape == 'bascule':
        assert list(banc.V._memoire().values()) == ['echec']                 # pas reprise d'elle-même


def test_coupure_puis_ancienne_version_signalee(banc):
    banc.attend_appli()
    s = banc.V.activer()
    d = banc.V.suivi()
    banc.V.etape(d, 'bascule')
    _demarrer(banc, '0.0.1', 'complet', appli='1.7.0')
    banc.V.finir()
    assert banc.V.suivi()['resultat'] == 'retour' and banc.V.historique()[-1]['id'] == s['id']


# ---------------------------------------------------------------------------------------------- attaques
def test_uki_modifiee_refusee_aucun_redemarrage(banc):
    banc.attend_socle(linux=b'NOYAU-2')
    s = banc.V.activer()
    f = banc.m.esp / 'EFI/Linux/socle_0.0.2+2.efi'
    f.write_bytes(uki(linux=b'PIRATE', rh=RH_S2))                             # changée entre la demande et l'exécution
    r = banc.V.executer(s['id'])
    assert r['resultat'] == 'annulee' and 'différente de l\'empreinte signée' in r['raison']
    assert banc.charge is None and 'REDEMARRAGE COMPLET' not in banc.gestes


def test_empreintes_signees_par_un_autre(banc):
    banc.attend_socle(linux=b'NOYAU-2')
    banc.poser_uki('0.0.2', uki(linux=b'NOYAU-2', rh=RH_S2), RH_S2, '+2', signataire='intrus')
    with pytest.raises(banc.S.SocleErreur, match='empreintes signées refusées'):
        banc.V.activer()


def test_appli_non_signee_ou_modifiee(banc):
    banc.attend_appli(signataire='intrus')
    with pytest.raises(banc.S.SocleErreur, match='signature refusée'):
        banc.V.activer()
    banc.attend_appli()
    banc.verity_ko = True
    with pytest.raises(banc.S.SocleErreur, match='image modifiée'):
        banc.V.activer()


def test_ancienne_version_jamais_par_une_voie_courte(banc):
    banc.m.poser('kyslog', '1.6.0', RH_A2)
    banc.m.paires(banc.m.d, ['0.0.1:1.6.0', '0.0.1:1.7.0'])
    banc.C.essai_ecrire('1.6.0')
    assert banc.voie() == 'complet' and set(banc.raisons().values()) == {'retour à une version plus ancienne'}


@pytest.mark.parametrize('comment', ['fichier', 'lien', 'montage'])
def test_racine_posee_par_un_autre(banc, comment):
    banc.attend_appli()
    n = banc.V.NEXTROOT
    if comment == 'lien':
        os.symlink('/tmp', n)
    else:
        os.mkdir(n)
        banc.montes.add(n) if comment == 'montage' else open(n + '/x', 'w').close()
    r = banc.lancer()
    assert r['resultat'] == 'annulee' and ('socle-voie-nextroot', 'danger') in [a[:2] for a in banc.alertes]
    assert not any(g.startswith(('systemctl stop', 'REDEMARRAGE')) for g in banc.gestes)
    vus = {}
    banc.V.integrite(lambda nom, ok, d: vus.__setitem__(nom, ok))
    assert vus == {'bascule préparée': False}


def test_redemarrage_complet_ne_suit_ni_nextroot_ni_noyau_charge(machine, monkeypatch, tmp_path):            # noqa: F811
    """systemctl reboot deviendrait un soft-reboot ou un kexec (systemctl(1)) : le « nettoyage » ne nettoierait rien."""
    S, V = machine.S, machine.S._voies()
    n = tmp_path / 'nextroot'
    n.symlink_to('/tmp')
    faits = []
    vrai = S.lire
    monkeypatch.setattr(V, 'NEXTROOT', str(n))
    monkeypatch.setattr(S, 'lire', lambda p, d=None: '1\n' if p == '/sys/kernel/kexec_loaded' else vrai(p, d))
    monkeypatch.setattr(V, '_kexec_file_load', lambda a, b, l, f=0: faits.append(('oublier', f)))
    monkeypatch.setattr(S.subprocess, 'run', lambda a, env=None, **k: faits.append((
        a, env['SYSTEMCTL_SKIP_AUTO_KEXEC'], env['SYSTEMCTL_SKIP_AUTO_SOFT_REBOOT'])) or subprocess.CompletedProcess(a, 0, '', ''))
    S.redemarrer_complet()
    assert faits == [('oublier', 1), (['systemctl', 'reboot', '-i'], '1', '1')] and not n.is_symlink()


def test_aucun_redemarrage_ordinaire_hors_du_socle_voies():
    """Tout « systemctl reboot » du socle passe par redemarrer_complet (ou dégage d'abord : console)."""
    for f in ('socle.py', 'socle_couches.py', 'socle_console.py', 'socle_voies.py'):
        for i, l in enumerate((ICI / 'bin' / f).read_text().splitlines(), 1):
            if re.search(r"\['systemctl', 'reboot'", l):
                assert f == 'socle.py' and 'env=env' in l, f'{f}:{i}'


def test_unites_posees_dans_run_empechent_soft_reboot(banc):
    _soft_appli(banc)
    (banc.run_ / 'systemd/system/socle-nettoyage.timer.d').mkdir(parents=True)
    (banc.run_ / 'tmpfiles.d').mkdir()
    (banc.run_ / 'tmpfiles.d/static-nodes.conf').write_text('x')              # écrit par systemd à chaque démarrage
    assert banc.voie() == 'soft-reboot'
    for f in ('systemd/system/socle-porte.service', 'systemd/system/netplan-x.service', 'systemd/system/netplan-ovs-porte.service', 'systemd/system/socle-sain.service.d/x.conf',
              'systemd/system/socle-nettoyage.timer.d/x.conf', 'systemd/system/multi-user.target.wants/x.service', 'systemd/system.conf.d/x.conf',
              'systemd/system-environment-generators/x', 'extensions/x.raw', 'udev/rules.d/60-x.rules', 'tmpfiles.d/x.conf'):
        p = banc.run_ / f
        neuf = not p.parent.exists()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text('x')
        assert banc.voie() == 'kexec', f
        shutil.rmtree(p.parent) if neuf else p.unlink()
    assert banc.voie() == 'soft-reboot'
    # unité transitoire : seule celle qui remplacerait une unité installée compte
    (banc.run_ / 'systemd/transient').mkdir()
    (banc.run_ / 'systemd/transient/run-u12.service').write_text('x')
    assert banc.voie() == 'soft-reboot'
    installee = banc.m.bas / 'usr/lib/systemd/system'
    installee.mkdir(parents=True)
    (installee / 'cron.service').write_text('[Unit]\n')
    (banc.run_ / 'systemd/transient/cron.service').write_text('x')
    assert banc.voie() == 'kexec'


def test_deux_mises_en_service_a_la_fois(banc):
    banc.attend_appli()
    s = banc.V.activer()
    banc.mp.setattr(banc.V, '_systemctl', lambda *a, **k: 0)
    with pytest.raises(banc.S.SocleErreur, match='déjà en cours'):
        banc.V.activer()
    with pytest.raises(banc.S.SocleErreur, match='inconnue'):
        banc.V.executer('autre')
    assert banc.V.suivi()['id'] == s['id']


def test_confirmation_exigee(banc):
    banc.attend_appli()
    for f in (banc.S.maj_activer, banc.S.redemarrage_complet):
        with pytest.raises(banc.S.SocleErreur, match='confirmation exigée'):
            f()
    assert not any('systemd-run' in g or 'REDEMARRAGE' in g for g in banc.gestes)


def test_etat_pour_la_page(banc):
    banc.attend_appli()
    e = banc.V.etat()
    assert e['attente']['version'] == '1.7.1' and e['permises'] == ['services', 'soft-reboot', 'kexec', 'complet']
    banc.lancer()
    e = banc.V.etat()
    assert e['suivi']['resultat'] == 'reussie' and [x['nom'] for x in e['suivi']['etapes']][0] == 'demandée' and len(e['historique']) == 1
    json.dumps(e)


# ---------------------------------------------------------------------------------------------- initramfs
FONCTIONS = r'''
SOCLE="$T/run-init"; SOCLE_LIGNE="$T/ligne"; mkdir -p "$SOCLE"; . "$SCRIPT"
esp=/dev/x; COUCHE_ESP="$T/efi"
mount() { case "$*" in *esp-init*) rm -rf "$SOCLE/esp-init"; ln -s "$T/efi" "$SOCLE/esp-init" ;; esac; }
umount() { :; }
'''


def fonctions(tmp, ligne, corps):
    (tmp / 'ligne').write_text(ligne + '\n')
    sh = ['busybox', 'sh'] if shutil.which('busybox') else ['sh']
    return subprocess.run(sh + ['-c', FONCTIONS + corps], capture_output=True, text=True,
                          env={'T': str(tmp), 'SCRIPT': str(ICI / 'initramfs/socle'), 'PATH': os.environ['PATH']})


def test_initramfs_kexec_marque_la_bonne_entree(tmp_path):
    """Image altérée après un kexec : c'est l'entrée relancée qui perd ses essais, pas celle du démarrage précédent (que
    LoaderBootCountPath décrit encore)."""
    d = tmp_path / 'efi/EFI/Linux'
    d.mkdir(parents=True)
    for n in ('socle_0.0.1.efi', 'socle_0.0.2+1-1.efi'):
        (d / n).write_text('x')
    p = fonctions(tmp_path, 'boot=socle socle.voie=kexec socle.entree=socle_0.0.2+1-1.efi', 'socle_marquer_echec; echo "R=$?"')
    assert 'R=0' in p.stdout, p.stdout + p.stderr
    assert sorted(x.name for x in d.iterdir()) == ['socle_0.0.1.efi', 'socle_0.0.2+0-1.efi']


@pytest.mark.parametrize('nom', ['../../x.efi', 'a/b.efi', 'x', ''])
def test_initramfs_entree_invalide_ignoree(tmp_path, nom):
    p = fonctions(tmp_path, f'boot=socle socle.voie=kexec socle.entree={nom}', 'echo "[$(socle_entree_essai)]"')
    assert p.stdout.strip() == '[]'


def test_initramfs_retour_du_socle_apres_kexec(tmp_path):
    d = tmp_path / 'efi/EFI/Linux'
    d.mkdir(parents=True)
    for n in ('socle_0.0.1.efi', 'socle_0.0.2+1-1.efi'):
        (d / n).write_text('x')
    p = fonctions(tmp_path, 'socle.voie=kexec socle.entree=socle_0.0.2+1-1.efi', 'socle_retour_socle; echo "R=$?"')
    assert 'R=0' in p.stdout and (d / 'socle_0.0.2+0-1.efi').exists(), p.stdout + p.stderr


# ---------------------------------------------------------------------------------------------- vrais montages
def isole(tmp_path, **env):
    t = tmp_path / 'isole'
    t.mkdir()
    return subprocess.run(['unshare', '-Urm', 'sh', str(ICI / 'tests/outils/racine-isolee.sh'), str(t), str(ICI)],
                          capture_output=True, text=True, env=dict(os.environ, **env), timeout=120)


sans_espace_de_noms = subprocess.run(['unshare', '-Urm', 'true'], capture_output=True).returncode != 0


@pytest.mark.skipif(sans_espace_de_noms, reason='espaces de noms utilisateur interdits')
def test_nouvelle_racine_reelle_et_bascule_rejouee(tmp_path):
    p = isole(tmp_path)
    s = p.stdout
    assert 'SUITE=0' in s, s + p.stderr
    assert 'INTACT' in s
    # rien n'a changé pour la machine en service pendant la préparation
    assert 'AVANT etat=ancien acces=ouvert conf=lien' in s
    assert 'BAS=lowerdir=/run/socle-suite-ab/appli:/run/socle-suite-ab/lower' in s
    m = {l[8:] for l in s.splitlines() if l.startswith('MONTAGE=')}
    assert m == {'/run/nextroot' + x for x in ('', '/efi', '/run', '/run/socle', '/run/socle/lower', '/run/socle/appli', '/run/socle/rw',
                                              '/run/socle/conf', '/var/lib/socle/donnees', '/var/lib/kyslog')}
    # après la bascule : nouvelle image, configuration, données et identité reprises, restes de l'ancien /run/socle disparus
    for l in ('APRES marque=socle 2', '/run/socle/lower/etc/marque=socle 2', '/run/socle/conf/temoin=lien', '/run/temoin=survit',
              '/var/lib/kyslog/base=donnees', '/etc/machine-id=0123456789abcdef', '/efi/socle/produit=kyslog', 'ECRITURE persiste=True'):
        assert l in s, s
    assert '/run/socle/acces.json=ABSENT' in s and s.rstrip().endswith('RESTE')
    assert 'voie=soft-reboot suite=socle-suite-ab entree=socle_0.0.2+1-1.efi entree_noyau=socle_0.0.1.efi' in s


@pytest.mark.skipif(sans_espace_de_noms, reason='espaces de noms utilisateur interdits')
def test_nouvelle_racine_image_alteree_rien_ne_bouge(tmp_path):
    p = isole(tmp_path, KO='1')
    assert 'SUITE=1' in p.stdout and 'image système altérée' in p.stdout, p.stdout + p.stderr
    assert 'AVANT etat=ancien acces=ouvert conf=lien' in p.stdout and 'marquée en échec' not in p.stdout


@pytest.mark.parametrize('f', ['bin/socle-suite', 'tests/outils/racine-isolee.sh', 'tests/outils/scenario-suite.sh'])
def test_syntaxe_sh(f):
    assert subprocess.run(['sh', '-n', str(ICI / f)]).returncode == 0


@pytest.mark.skipif(sans_espace_de_noms, reason='espaces de noms utilisateur interdits')
@pytest.mark.parametrize('piege', ['lien', 'absent'])
def test_preparation_jamais_d_ecriture_dans_un_dossier_de_l_appli(tmp_path, piege):
    """L'appli tourne : un lien posé à la place de .socle-init ferait écrire root ailleurs (revue ATK-1)."""
    p = isole(tmp_path, PIEGE=piege)
    assert 'SUITE=1' in p.stdout and 'INTACT' in p.stdout, p.stdout + p.stderr


# ---------------------------------------------------------------------------------------------- revue du 2026-12-29
def test_nouveau_socle_pas_prouve_appli_refusee_par_l_ancien(banc):
    """Le chargeur peut ramener à 0.0.1 : une appli qu'il refuserait laisserait la machine sans appli."""
    banc.attend_socle(linux=b'NOYAU-2')
    banc.lancer()
    _demarrer(banc, '0.0.2', 'kexec', 'socle_0.0.2+1-1.efi')
    banc.V.valider()
    banc.m.paires(banc.m.d, ['0.0.1:1.7.0', '0.0.2:1.7.0', '0.0.2:1.7.1'])
    with pytest.raises(banc.S.SocleErreur, match='socle précédent'):
        banc.C._refuser_sans_repli('1.7.1')
    banc.m.paires(banc.m.d, ['0.0.1:1.7.1', '0.0.2:1.7.1'])
    banc.C._refuser_sans_repli('1.7.1')


def test_socle_non_prouve_pas_note_plus_haute_version(banc):
    banc.m.etat |= {'voie': 'kexec', 'entree': 'socle_0.0.2+1-1.efi'}
    assert not banc.V.prouve()
    banc.m.etat |= {'voie': 'soft-reboot', 'entree': 'socle_0.0.1.efi'}
    assert banc.V.prouve()
    banc.m.etat['voie'] = 'complet'
    assert banc.V.prouve()


def cpio(*fichiers):
    out = b''
    for n, d in (*fichiers, ('TRAILER!!!', b'')):
        nom = n.encode() + b'\0'
        out += b'070701' + b'%08x' * 13 % (1, 0o100644, 0, 0, 1, 0, len(d), 0, 0, 0, 0, len(nom), 0) + nom
        out += b'\0' * (-len(out) % 4) + d
        out += b'\0' * (-len(out) % 4)
    return out


def test_microcode_ou_micrologiciel_change_pas_de_soft_reboot(banc):
    m = 'kernel/x86/microcode/GenuineIntel.bin'
    banc.poser_uki('0.0.1', uki(rh=RH_S1, initrd=cpio((m, b'ancien')) + b'reste'), RH_S1)
    banc.attend_socle(initrd=cpio((m, b'ancien')) + b'autre reste')
    assert banc.voie() == 'soft-reboot'
    a = 'kernel/x86/microcode/AuthenticAMD.bin'                              # une archive par fabricant
    banc.poser_uki('0.0.1', uki(rh=RH_S1, initrd=cpio((a, b'amd')) + b'\0' * 512 + cpio((m, b'ancien')) + b'reste'), RH_S1)
    banc.attend_socle(initrd=cpio((a, b'amd')) + b'\0' * 512 + cpio((m, b'neuf')) + b'reste')
    assert 'microcode' in banc.raisons()['soft-reboot']
    banc.poser_uki('0.0.1', uki(rh=RH_S1, initrd=cpio((m, b'ancien')) + b'reste'), RH_S1)
    banc.attend_socle(initrd=cpio((m, b'neuf12')) + b'reste')
    assert banc.voie() == 'kexec' and 'microcode' in banc.raisons()['soft-reboot']
    banc.attend_socle(initrd=cpio((m, b'ancien')) + b'reste')
    banc.arbre(RH_S2, {'usr/lib/firmware/x.bin': 'x'})
    assert 'micrologiciels' in banc.raisons()['soft-reboot']


def test_unite_non_rejouee_pas_de_soft_reboot(banc):
    """kyslog-socle-config.service : sans conflit avec shutdown.target, la machine repartirait sans sa configuration réseau."""
    _soft_appli(banc)
    f = banc.m.tmp / 'run/appli/usr/lib/systemd/system/kyslog-socle-config.service'
    f.parent.mkdir(parents=True)
    f.write_text('[Unit]\nDefaultDependencies=no\nBefore=network-pre.target\n[Service]\nType=oneshot\nRemainAfterExit=yes\n')
    assert 'kyslog-socle-config.service' in banc.raisons()['soft-reboot']
    f.write_text(f.read_text().replace('Before=', 'Conflicts=shutdown.target\nBefore=shutdown.target '))
    assert banc.voie() == 'soft-reboot'


def test_unites_du_socle_rejouees_apres_un_soft_reboot():
    for f in (ICI / 'systemd').glob('*.service'):
        t = f.read_text()
        if f.name == 'socle-etapes-arret.service':              # écran de l'arrêt : jamais lancé par un soft-reboot, vit jusqu'au bout
            assert re.search(r'(?m)^WantedBy=(.*)$', t)[1].split() == ['poweroff.target', 'reboot.target', 'halt.target', 'kexec.target']
            continue
        assert 'DefaultDependencies=no' not in t or re.search(r'(?m)^Conflicts=.*shutdown\.target', t), f.name


def test_version_corrective_exige_un_redemarrage_complet(banc):
    banc.attend_socle(initrd=b'2')
    banc.arbre(RH_S2, {'usr/lib/socle-immuable/voies-permises': 'kexec\n'})
    assert banc.voie() == 'kexec' and 'interdit' in banc.raisons()['soft-reboot']
    banc.arbre(RH_S2, {'usr/lib/socle-immuable/voies-permises': '\n'})
    assert banc.voie() == 'complet'


def test_cartes_reseau_non_revenues_demarrage_non_sain(banc):
    banc.attend_socle(linux=b'NOYAU-2')
    banc.lancer()
    _demarrer(banc, '0.0.2', 'kexec', 'socle_0.0.2+1-1.efi')
    banc.gestes.clear()
    banc.cartes = []
    banc.mp.setattr(banc.S, 'app_conf', lambda *a: {})
    assert banc.S.sain() == 1 and banc.gestes[-1] == 'REDEMARRAGE COMPLET' and list(banc.V._memoire().values()) == ['echec']


def test_carte_attribuee_a_la_vm_comme_un_serveur_physique(banc):
    banc.attend_socle(linux=b'NOYAU-2')

    def carte(n, c, v, d, s):
        for k, x in (('class', c), ('vendor', v), ('device', d), ('subsystem_vendor', s)):
            (banc.pci / n).mkdir(parents=True, exist_ok=True)
            (banc.pci / n / k).write_text(x + '\n')
    carte('a', '0x020000', '0x15ad', '0x07b0', '0x15ad')
    carte('b', '0x01018a', '0x8086', '0x7111', '0x15ad')
    assert banc.voie() == 'kexec'
    banc.V._noter_kexec('ok')
    carte('c', '0x010700', '0x1000', '0x0097', '0x1000')
    assert 'jamais essayée' in banc.raisons()['kexec']                          # le « ok » d'avant ne vaut plus


def test_ligne_trop_longue_vue_avant_tout_decompte(banc):
    banc.attend_socle(linux=b'NOYAU-2', ligne='boot=socle ' + 'x' * 1900)
    assert 'trop longue' in banc.raisons()['kexec']


@pytest.mark.parametrize('contenu', ['fifo', '[' * 100000, '[]', '{"cible": 3}', '{"id": "x", "cible": {}, "etapes": 5, "ecartees": [3]}'])
def test_disque_de_donnees_piege(banc, contenu):
    for n in ('voie.json', 'voies-kexec.json', 'voies-historique.json'):
        p = banc.donnees / 'socle' / n
        os.mkfifo(p) if contenu == 'fifo' else p.write_text(contenu)
    json.dumps(banc.V.etat())
    banc.V.finir()
    assert banc.V.cartes_perdues() == [] and banc.V._memoire() == {}


def test_suivi_relu_nettoye(banc):
    (banc.donnees / 'socle/voie.json').write_text(json.dumps({'id': 'a\x1b[2J', 'cible': {'nom': 'x' * 999}, 'inconnu': 1, 'debut': 'x', 'raison': [1],
                                                              'unites': ['a.service', '--now']}))
    s = banc.V.suivi()
    assert s['id'] == 'a[2J' and len(s['cible']['nom']) == 80 and 'inconnu' not in s and s['debut'] is None and s['raison'] is None
    assert s['unites'] == ['a.service']


def test_ecriture_en_cours_pas_de_mise_en_service(banc):
    banc.attend_appli()
    with banc.S._verrou_maj():
        with pytest.raises(banc.S.SocleErreur, match='déjà en cours'):
            banc.V.activer()


def test_travail_tue_pendant_la_preparation_rien_ne_reste(banc):
    _soft_appli(banc)
    s = banc.V.activer()
    os.mkdir(banc.V.NEXTROOT)
    vus = {}
    banc.V.integrite(lambda nom, ok, d: vus.__setitem__(nom, ok))
    assert vus == {'bascule préparée': True}                                       # dossier vide
    (banc.m.tmp / f'run-suite-{s["id"][-6:]}').mkdir()
    assert banc.V.secours() == {'redemarrage': False} and banc.V.suivi()['resultat'] == 'annulee'
    assert not os.path.exists(banc.V.NEXTROOT) and not (banc.m.tmp / f'run-suite-{s["id"][-6:]}').exists()


def test_redemarrage_refuse_services_rendus(banc):
    banc.attend_appli()
    banc.pannes.add('mount -t overlay')
    banc.etats['kyslog-moteur.service'] = 'activating'
    banc.mp.setattr(banc.S, 'redemarrer_complet', lambda: 1)
    r = banc.lancer()
    assert r['resultat'] == 'annulee' and banc.gestes[-1] == 'systemctl start kyslog.service kyslog-moteur.service' or \
        'systemctl start kyslog.service kyslog-moteur.service' in banc.gestes


def test_acces_systeme_ouvert_pendant_la_preparation(banc, monkeypatch):
    _soft_appli(banc)
    _suite(banc, monkeypatch)
    vrai = banc.V.etape

    def ouvre(d, nom, **k):
        vrai(d, nom, **k)
        if nom == 'bascule':
            open(f'{banc.S.RUN}/acces.json', 'w').write('{"ouvert": true, "vu": true}')
    monkeypatch.setattr(banc.V, 'etape', ouvre)
    assert banc.lancer()['voie'] == 'complet' and 'systemctl soft-reboot' not in banc.gestes


def test_fichier_d_identite_change_pendant_l_arret(banc, monkeypatch, tmp_path):
    _soft_appli(banc)
    _suite(banc, monkeypatch)
    cle = tmp_path / 'krb5.keytab'
    cle.write_text('neuve')
    banc.lancer()
    banc.mp.setattr(banc.S, 'app_conf', lambda *a: {'SOCLE_FICHIERS': str(cle)})
    banc.gestes.clear()
    banc.V.resynchroniser()
    assert banc.gestes == ['fichiers', f'cp -a -- {cle} {banc.V.NEXTROOT}{cle}']
