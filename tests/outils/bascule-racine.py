"""switch_root() de systemd v257 pour un soft-reboot, appel pour appel : / privé, liaison de /dev, /sys, /proc (avec leurs
sous-montages) et de /run (SANS), sauf point déjà monté, puis pivot_root(".", ".") et démontage de l'ancienne racine."""
import ctypes
import os

libc = ctypes.CDLL(None, use_errno=True)
MS_BIND, MS_REC, MS_PRIVATE, MNT_DETACH = 4096, 16384, 1 << 18, 2


def ok(r, quoi):
    if r != 0:
        raise SystemExit(f'{quoi} : {os.strerror(ctypes.get_errno())}')


N = '/run/nextroot'
ok(libc.mount(None, b'/', None, ctypes.c_ulong(MS_REC | MS_PRIVATE), None), 'privé')
for p, rec in (('/dev', True), ('/sys', True), ('/proc', True), ('/run', False)):
    if not os.path.ismount(N + p):
        os.makedirs(N + p, exist_ok=True)
        ok(libc.mount(p.encode(), (N + p).encode(), None, ctypes.c_ulong(MS_BIND | (MS_REC if rec else 0)), None), p)
os.chdir(N)
ok(libc.syscall(155, b'.', b'.'), 'pivot_root')
ok(libc.umount2(b'.', MNT_DETACH), 'ancienne racine')
os.chdir('/')


def lire(p):
    try:
        return open(p).read().strip()
    except OSError as e:
        return f'ABSENT ({e.strerror})'


print('APRES marque=' + lire('/etc/marque'))
for p in ('/run/socle/lower/etc/marque', '/run/socle/appli/usr/lib/socle-immuable/app.conf', '/run/socle/conf/temoin', '/run/temoin',
          '/var/lib/kyslog/base', '/etc/machine-id', '/efi/socle/produit', '/run/socle/acces.json'):
    print(f'{p}={lire(p).splitlines()[0]}')
print('ETAT ' + ' '.join(lire('/run/socle/etat').split()))
open('/etc/ecrit', 'w').write('x')
open('/var/lib/kyslog/neuf', 'w').write('x')
print('ECRITURE persiste=' + str(os.path.exists('/var/lib/socle/donnees/persiste/var/lib/kyslog/neuf')))
print('RESTE ' + ' '.join(sorted({l.split()[4] for l in open('/proc/self/mountinfo') if 'nextroot' in l.split()[4] or 'suite' in l.split()[4]})))
