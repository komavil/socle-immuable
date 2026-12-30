# Machine factice déjà démarrée (socle 0.0.1, kyslog 1.7.0) ; nouvelle racine : socle 0.0.2, même appli.
set -eu
export PATH=/tmp/faux:/usr/sbin:/usr/bin
R1=$(printf 'e%.0s' $(seq 64)); R2=$(printf 'f%.0s' $(seq 64)); RA=$(printf 'c%.0s' $(seq 64))
mkdir -p /tmp/faux /tmp/images /run/socle/conf /run/socle/lower /efi /var/lib/socle/donnees /tmp/disque /tmp/esp
# images : un dossier par empreinte
for v in 1 2; do
	d=/tmp/images/socle$v; mkdir -p $d/sbin $d/usr/lib/socle-immuable/cles $d/usr/share/initramfs-tools/scripts $d/etc $d/usr/lib/modules
	ln -s ../usr/bin/true $d/sbin/init
	printf 'IMAGE_ID=socle\nIMAGE_VERSION=0.0.%s\nSYSEXT_LEVEL=1\n' $v > $d/usr/lib/os-release
	cp /tmp/initramfs/socle /tmp/initramfs/socle-couches $d/usr/share/initramfs-tools/scripts/
	echo cle > $d/usr/lib/socle-immuable/cles/kyslog.gpg
	echo "socle $v" > $d/etc/marque
done
a=/tmp/images/appli
mkdir -p $a/usr/lib/extension-release.d $a/usr/lib/socle-immuable $a/usr/lib/kyslog $a/var/lib/kyslog $a/etc
echo 'SYSEXT_ID=kyslog' > $a/usr/lib/extension-release.d/extension-release.kyslog
printf 'SOCLE_APP=kyslog\nSOCLE_LABEL=KYSLOG\nSOCLE_PERSISTE="/var/lib/kyslog"\nSOCLE_FICHIERS="/etc/machine-id"\n' > $a/usr/lib/socle-immuable/app.conf
echo initial > $a/var/lib/kyslog/base
# ESP, disque de données, configuration de la machine en service
mount --bind /tmp/esp /efi
mount --bind /tmp/disque /var/lib/socle/donnees
mkdir -p /tmp/conf /efi/socle/couches/appli /var/lib/socle/donnees/persiste/var/lib/kyslog /var/lib/socle/donnees/fichiers/etc
mount --bind /tmp/conf /run/socle/conf
echo lien > /tmp/conf/temoin
echo donnees > /var/lib/socle/donnees/persiste/var/lib/kyslog/base
: > /var/lib/socle/donnees/persiste/var/lib/kyslog/.socle-init
case "${PIEGE:-}" in
lien) rm /var/lib/socle/donnees/persiste/var/lib/kyslog/.socle-init; ln -s /tmp/victime /var/lib/socle/donnees/persiste/var/lib/kyslog/.socle-init ;;
absent) rm /var/lib/socle/donnees/persiste/var/lib/kyslog/.socle-init ;;
esac
echo 0123456789abcdef > /var/lib/socle/donnees/fichiers/etc/machine-id
echo kyslog > /efi/socle/produit
echo 1.7.0 > /efi/socle/couches/appli/actif
printf 'COUCHE=appli\nAPP=kyslog\nVERSION=1.7.0\nROOTHASH=%s\nARCHITECTURE=x86-64\nSOCLE_MIN=0.0.1\nSOCLE_MAX=0.0.9\nSYSEXT_LEVEL=1\n' $RA > /efi/socle/couches/appli/kyslog_1.7.0.manifeste
cp /efi/socle/couches/appli/kyslog_1.7.0.manifeste /efi/socle/couches/appli/kyslog_1.7.0.manifeste.sig
mount --bind /tmp/images/socle1 /run/socle/lower
echo ancien > /run/socle/etat; echo ouvert > /run/socle/acces.json; echo survit > /run/temoin

cat > /tmp/faux/veritysetup <<'F'
#!/bin/sh
case "$1" in
verify) [ -z "${KO:-}" ] || exit 1 ;;
open) case "$*" in *--shared*) echo "$5" > "/tmp/dm-$3" ;; *) echo "Device or resource busy" >&2; exit 5 ;; esac ;;
close) rm -f "/tmp/dm-$2" ;;
esac
F
cat > /tmp/faux/mount <<'F'
#!/bin/sh
# squashfs sur /dev/mapper/<nom> : dossier de l'image, en lecture seule
if [ "$1" = -t ] && [ "$2" = squashfs ]; then
	rh="$(cat "/tmp/dm-${5##*/}")"
	case "$rh" in f*) s=socle2 ;; e*) s=socle1 ;; c*) s=appli ;; esac
	/usr/bin/mount --bind "/tmp/images/$s" "$6" && exec /usr/bin/mount -o remount,bind,ro "$6"
fi
if [ "$1" = -t ] && [ "$2" = overlay ]; then
	shift 2; [ "$1" = -o ] && o="$(echo "$2" | sed 's/redirect_dir=off,metacopy=off,//; s/index=on,nfs_export=on,//'),userxattr"; shift 2
	exec /usr/bin/mount -t overlay -o "$o" "$@"
fi
exec /usr/bin/mount "$@"
F
for n in gpgv chroot modprobe udevadm; do printf '#!/bin/sh\nexit 0\n' > /tmp/faux/$n; done
cat > /tmp/faux/blkid <<'F'
#!/bin/sh
exit 1
F
cat > /tmp/faux/readlink <<'F'
#!/bin/sh
case "$2" in /dev/disk/*) echo /dev/sdz2 ;; *) exec /usr/bin/readlink "$@" ;; esac
F
chmod 755 /tmp/faux/*
echo "boot=socle socle.roothash=$R2 quiet" > /tmp/ligne
echo donnees_candidats=1 > /tmp/liaison
# périphériques et partitions : simulés par des fonctions ajoutées au script de démarrage de l'image visée
cat >> /tmp/images/socle2/usr/share/initramfs-tools/scripts/socle <<'F'
socle_attendre() { return 0; }
socle_disque_de() { echo sdz; }
socle_disque_demarrage() { :; }
socle_partitions() { echo /dev/sdz1; }
blkid() { [ "${8:-}" = /dev/sdz1 ] && echo "$ESP_TYPE"; }
F
cat >> /tmp/images/socle2/usr/share/initramfs-tools/scripts/socle-couches <<'F'
couche_partition() { echo "/dev/faux-$2"; }
F
rc=0
SOCLE_RACINE=/run/nextroot SOCLE_ENTREE='socle_0.0.2+1-1.efi' SOCLE_ENTREE_NOYAU=socle_0.0.1.efi SOCLE_SUITE_CONF=/dev/sdz5 \
	SOCLE_SUITE_DONNEES=/dev/sdz6 sh /tmp/bin/socle-suite /tmp/images/socle2/usr/share/initramfs-tools/scripts \
	/run/socle-suite-ab -ab /tmp/ligne /tmp/liaison > /tmp/journal 2>&1 || rc=$?
echo "SUITE=$rc"
[ "$rc" = 0 ] || cat /tmp/journal
[ ! -e /tmp/victime ] && [ "$(ls -A /var/lib/socle/donnees/persiste/var/lib/kyslog | grep -c socle-init)" = "$([ "${PIEGE:-}" = absent ] && echo 0 || echo 1)" ] && echo "INTACT"
echo "AVANT etat=$(cat /run/socle/etat) acces=$(cat /run/socle/acces.json) conf=$(cat /run/socle/conf/temoin)"
if [ "$rc" = 0 ]; then
	echo "BAS=$(sed -n 's/^[^-]* \/run\/nextroot .* - overlay .*\(lowerdir=[^,]*\).*/\1/p' /proc/self/mountinfo)"
	cut -d' ' -f5 /proc/self/mountinfo | grep '^/run/nextroot' | sort -u | sed 's/^/MONTAGE=/'
	# à l'arrêt, systemd démonte les anciens montages sous /run et l'ancien disque de données
	umount -l /run/socle-suite-ab/lower /run/socle-suite-ab/appli /run/socle-suite-ab/conf /run/socle/lower /run/socle/conf
	umount -l /var/lib/socle/donnees
	umount -l /efi
	exec python3 -I /tmp/outils/bascule-racine.py
fi
