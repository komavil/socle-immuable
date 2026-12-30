#!/bin/sh
# Essai réel des montages d'une mise en service, dans un espace de noms à part (unshare -Urm, sans root) : le script de
# démarrage de l'image visée assemble la nouvelle racine depuis une machine « en service » factice, puis la bascule de
# systemd v257 (src/shared/switch-root.c) est rejouée appel pour appel. La machine hôte n'est pas touchée ; ni noyau ni
# systemd n'interviennent. dm-verity et squashfs sont remplacés par des dossiers (faux veritysetup, faux mount).
# Usage : unshare -Urm racine-isolee.sh DOSSIER DEPOT
set -eu
T="$1" DEPOT="$2"
mount -t tmpfs tmpfs "$T"
r="$T/r"
mkdir -p "$r/usr" "$r/etc" "$r/dev" "$r/proc" "$r/sys" "$r/run" "$r/tmp" "$r/efi" "$r/var/lib/socle/donnees"
mount -t tmpfs tmpfs "$r/etc" && cp /etc/ld.so.cache "$r/etc/"
for d in bin sbin lib lib64; do ln -s "usr/$d" "$r/$d"; done
mount --rbind "$r" "$r"
mount --rbind /usr "$r/usr"
mount --rbind /dev "$T/r/dev"
mount --rbind /proc "$T/r/proc"
mount --rbind /sys "$T/r/sys"
mount -t tmpfs tmpfs "$T/r/run"
mount -t tmpfs tmpfs "$T/r/tmp"
mount --make-rshared "$T/r"
cp -r "$DEPOT/bin" "$DEPOT/initramfs" "$DEPOT/tests/outils" "$T/r/tmp/"
exec /usr/sbin/chroot "$T/r" /bin/sh /tmp/outils/scenario-suite.sh
