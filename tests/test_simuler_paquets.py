# SPDX-License-Identifier: AGPL-3.0-or-later
"""Répartition des paquets entre socle et appli : analyse et verdict (apt n'est pas appelé)."""
import importlib.util
from pathlib import Path

ICI = Path(__file__).resolve().parents[1]
s = importlib.util.spec_from_file_location('simuler', ICI / 'outils/simuler-paquets.py')
M = importlib.util.module_from_spec(s)
s.loader.exec_module(M)


def test_liste_du_socle_lue_dans_la_construction():
    p = M.paquets_du_socle((ICI / 'construction/build-socle.sh').read_text())
    assert {'linux-image-amd64', 'systemd-timesyncd', 'gpgv', 'lvm2', 'krb5-user', 'rsyslog-gnutls', 'gir1.2-glib-2.0'} <= set(p)
    assert 'chrony' not in p and not [x for x in p if not x.strip() or ' ' in x or '\\' in x]


def test_verdict():
    socle = {'libdevmapper1.02.1': 'Package: libdevmapper1.02.1\nSource: lvm2 (2.03)', 'systemd-timesyncd': 'Package: systemd-timesyncd\nSource: systemd',
             'openssl': 'Package: openssl'}
    ajoutes = {'lvm2': 'Package: lvm2', 'chrony': 'Package: chrony'}
    vus, retires = M.analyser('Remv systemd-timesyncd [257]\nInst openssl [3.5.1] (3.5.2 Debian)\nInst lvm2 (2.03 Debian)\n'
                              'Inst chrony (4.6 Debian)\nConf lvm2 (2.03)\n')
    assert vus == ['openssl', 'lvm2', 'chrony'] and retires == ['systemd-timesyncd']
    r = M.verdict(socle, ajoutes, vus, retires)
    assert len(r) == 3 and 'systemd-timesyncd : paquet du socle retiré' in r and any(x.startswith('lvm2 :') for x in r)
    assert M.verdict(socle, {'chrony': 'Package: chrony'}, ['chrony'], []) == []


def test_fichiers_sensibles_compares_a_la_liste_repris():
    """Ce que le garde-fou refuserait à la construction, lu dans les paquets avant toute construction."""
    vus = M.fichiers_sensibles('drwxr-xr-x root/root 0 2026-01-01 00:00 ./etc/pam.d/\n'
                               '-rw-r--r-- root/root 9 2026-01-01 00:00 ./etc/pam.d/samba\n'
                               '-rwsr-xr-x root/root 9 2026-01-01 00:00 ./usr/sbin/mount.nfs\n'
                               '-rwxr-xr-x root/root 9 2026-01-01 00:00 ./lib/systemd/system-generators/nfs-server-generator\n'
                               '-rw-r--r-- root/root 9 2026-01-01 00:00 ./usr/local/bin/x\n'
                               'lrwxrwxrwx root/root 0 2026-01-01 00:00 ./usr/bin/a -> b\n')
    assert vus == {'etc/pam.d/samba': 'ajout sensible', 'usr/sbin/mount.nfs': 'setuid', 'usr/local/bin/x': 'interdit',
                   'usr/lib/systemd/system-generators/nfs-server-generator': 'ajout sensible'}
    v = {p: (n, 'paquet') for p, n in vus.items()}
    refus, avis = M.verdict_repris('# liste\n/etc/issue\n+/etc/pam.d/samba\n+/etc/sudoers.d/a\n', v)
    assert [r.split()[0] for r in refus] == ['/usr/lib/systemd/system-generators/nfs-server-generator', '/usr/local/bin/x',
                                             '/usr/sbin/mount.nfs']
    assert len(avis) == 1 and '/etc/sudoers.d/a' in avis[0]
