#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Socle « OS immuable » — construction de l'image du socle SEUL, commune à tous les produits : Debian 13, noyau,
# micrologiciels, initramfs, UKI, systemd, Python et ses paquets communs, outils du socle. Aucun produit dedans :
# l'appli (ksocle, code et paquets d'un produit) est une seconde image, construite par construire-couche.sh et
# superposée au socle par l'initramfs (voir docs/technique.md, « Deux images : socle et appli »).
#
# Livrables (dans --out, défaut dist/socle-<v>) — ce sont les fichiers d'une mise à jour, publiés tels quels :
#   socle_<v>_<uuid>.root.raw     image du socle (squashfs), UUID = 128 premiers bits de l'empreinte racine
#   socle_<v>_<uuid>.verity.raw   arbre dm-verity, UUID = 128 derniers bits
#   socle_<v>.efi                 UKI commune (noyau + initramfs + ligne de commande avec l'empreinte du socle)
#   secours-socle_<v>.efi         installateur-socle_<v>.efi : les deux entrées du menu de l'ISO (dépanner, installer)
#   systemd-bootx64.efi           chargeur (systemd-bootaa64.efi pour arm64)
#   SHA256SUMS, SHA256SUMS.gpg    empreintes signées par la clé du socle
# et, pour la construction des applis :
#   socle.env                     version, niveau de compatibilité, empreinte racine, noyau
#   paquets-socle-<v>.txt         paquets Debian du socle (binaire, source, version, version du source)
#   apt-listes-socle-<v>.tar.zst  index apt du moment de la construction : une appli s'installe avec
#                                 exactement les versions de paquets que ce socle connaît
#   raspberry-pi.tar              arm64 : fichiers de la partition de démarrage du Raspberry Pi 4
#   entetes-noyau-<v>.sha256      empreintes des en-têtes (lui-même dans SHA256SUMS)
#   entetes-noyau-<v>/            en-têtes du noyau exact de ce socle (.deb), pour les applis qui compilent un module :
#                                 un noyau remplacé par une mise à jour Debian quitte les dépôts, ses en-têtes aussi
#
# Usage (root, via sudo : la signature se fait sous le compte appelant) :
#   sudo construction/build-socle.sh <version> --signature <GNUPGHOME> [--cles <dossier>] [--niveau N] [--arch amd64|arm64] [--out <dossier>]
#   sudo construction/build-socle.sh <version> --sans-signature …
#     --signature       trousseau gpg qui porte la clé privée du socle (hors dépôt) ; phrase de passe demandée au clavier
#     --phrase-fd N     phrase de passe lue (une ligne) sur le descripteur N au lieu du clavier ; 0 avec sudo, qui ferme les
#                       autres : elle n'est ni argument, ni variable d'environnement, ni fichier
#     --sans-signature  s'arrête avant la signature de SHA256SUMS : candidat de la veille Debian, ou construction dont la
#                       signature est faite par un autre travail (environnement protégé du dépôt public)
#     --cles            clés publiques (défaut : cles/) : socle.gpg et <produit>.gpg de chaque produit accepté par ce socle
#     --arch       amd64 (défaut) ou arm64, sur une machine de cette architecture ; dossier par défaut dist/socle-<v>-arm64 pour arm64.
#                  Dans une release, les fichiers d'arm64 portent « arm64_ » devant (construction/noms-publies.sh)
#     --niveau     niveau de compatibilité socle ↔ appli (défaut : celui de construction/niveau)
# Paquets hôtes : mmdebstrap squashfs-tools gnupg zstd
set -euo pipefail
umask 022
ICI="$(cd "$(dirname "$0")" && pwd)"
RACINE="$(cd "$ICI/.." && pwd)"
V="${1:?version attendue (ex. 0.0.1)}"; shift
[[ "$V" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version x.y.z attendue" >&2; exit 2; }
SIGN="" ARCH=amd64 SANS=0 PHRASE_FD="" OUT="" CLES="$RACINE/cles" NIVEAU="$(tr -dc '0-9' < "$ICI/niveau")"
while [ $# -gt 0 ]; do
  case "$1" in
    --signature) SIGN="$2"; shift 2 ;;
    --sans-signature) SANS=1; shift ;;
    --phrase-fd) PHRASE_FD="$2"; shift 2 ;;
    --cles) CLES="$2"; shift 2 ;;
    --niveau) NIVEAU="$2"; shift 2 ;;
    --arch) ARCH="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    *) echo "option inconnue : $1" >&2; exit 2 ;;
  esac
done
# nom Debian de l'architecture (--arch) ; la construction est native : chroot, ukify et initramfs exécutent les programmes de l'image
case "$ARCH" in
  amd64) MACHINE=x86_64; ARCH_SYSTEMD=x86-64; EFI_ARCH=x64 ;;
  arm64) MACHINE=aarch64; ARCH_SYSTEMD=arm64; EFI_ARCH=aa64 ;;
  *) echo "--arch amd64 | arm64 attendu" >&2; exit 2 ;;
esac
[ "$(uname -m)" = "$MACHINE" ] || { echo "--arch $ARCH : à construire sur une machine $MACHINE (celle-ci : $(uname -m))" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "à lancer en root (sudo)" >&2; exit 1; }
[ -n "${SUDO_USER:-}" ] || { echo "lancer par sudo (signature sous le compte appelant)" >&2; exit 1; }
[ "$SANS" = 1 ] || [ -d "$SIGN" ] || { echo "--signature <GNUPGHOME> requis (clé du socle, hors dépôt)" >&2; exit 2; }
PHRASE=""
if [ -n "$PHRASE_FD" ]; then
  [[ "$PHRASE_FD" =~ ^[0-9]$ ]] || { echo "--phrase-fd : descripteur 0 à 9 attendu" >&2; exit 2; }
  IFS= read -r PHRASE <&"$PHRASE_FD" || true
  [ -n "$PHRASE" ] || { echo "--phrase-fd $PHRASE_FD : aucune phrase de passe lue" >&2; exit 2; }
  exec </dev/null
fi
gpg_signer() {   # $1 = fichier, $2 = signature ; phrase de passe au clavier, ou par un tube (--phrase-fd)
  if [ -n "$PHRASE" ]; then
    runuser -u "$SUDO_USER" -- gpg --homedir "$SIGN" --batch --yes --pinentry-mode loopback --passphrase-fd 3 \
      --detach-sign --output "$2" "$1" 3< <(printf '%s\n' "$PHRASE")
  else
    runuser -u "$SUDO_USER" -- gpg --homedir "$SIGN" --yes --pinentry-mode loopback --detach-sign --output "$2" "$1"
  fi
}
# empreinte de la clé d'un fichier ; rien s'il en contient plusieurs : gpgv les accepterait toutes, une seule serait relue
empreinte_cle() {   # $1 = trousseau vide, $2 = fichier
  gpg --homedir "$1" --batch --no-options --show-keys --with-colons "$2" 2>/dev/null \
    | awk -F: '$1 == "pub" || $1 == "sec" { n++ } $1 == "fpr" && !e { e = $10 } END { if (n == 1) print e }' || true
}
# empreintes des clés acceptées, en texte : un changement de clé se lit dans une relecture (cles/EMPREINTES)
if [ "$CLES" = "$RACINE/cles" ]; then
  GH="$(mktemp -d)"      # trousseau vide : gpg échoue sinon quand root n'a pas de dossier ~/.gnupg
  for k in "$CLES"/*.gpg; do
    e="$(empreinte_cle "$GH" "$k")"
    [ -n "$e" ] && grep -qx "$e $(basename "$k")" "$CLES/EMPREINTES" || { rm -rf "$GH"; echo "$(basename "$k") : empreinte « $e » absente de cles/EMPREINTES, ou plusieurs clés dans le fichier" >&2; exit 2; }
  done
  rm -rf "$GH"
  # une appli convertie sans clé ici : son image sera refusée par ce socle, il faudra le reconstruire
  while read -r p _; do
    [ -f "$CLES/$p.gpg" ] || echo "ATTENTION : aucune clé publique pour « $p » dans cles/ : ce socle refusera son image" >&2
  done < <(grep -E '^[a-z][a-z0-9-]* convertie ' "$CLES/PRODUITS")
fi
[ -s "$CLES/socle.gpg" ] || { echo "--cles <dossier> requis, avec socle.gpg (clé publique du socle, créée par le responsable des publications)" >&2; exit 2; }
[[ "$NIVEAU" =~ ^[0-9]+$ ]] || { echo "niveau de compatibilité invalide" >&2; exit 2; }
for c in mmdebstrap mksquashfs gpg gpgv zstd; do
  command -v "$c" >/dev/null || { echo "$c absent (voir les paquets hôtes en tête du script)" >&2; exit 1; }
done
[ "$SANS" = 1 ] || grep -q "^## socle $V" "$RACINE/CHANGELOG.md" || { echo "CHANGELOG.md : section « ## socle $V » absente" >&2; exit 2; }
[ "$ARCH" = amd64 ] && SUFFIXE="" || SUFFIXE="-$ARCH"
OUT="${OUT:-$RACINE/dist/socle-$V$SUFFIXE}"
BUILD="${SOCLE_BUILD_DIR:-/var/tmp/socle-build}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$RACINE" log -1 --format=%ct 2>/dev/null || date +%s)}"
COMMIT="$(git -C "$RACINE" rev-parse --short=12 HEAD 2>/dev/null)" || { echo "dépôt git requis (provenance de l'image)" >&2; exit 2; }
SALE="$(git -C "$RACINE" status --porcelain --untracked-files=all -- bin cles construction initramfs systemd sysupdate.d)"
[ -z "$SALE" ] || { printf 'modifications non commitées (commiter ou retirer avant de construire) :\n%s\n' "$SALE" >&2; exit 2; }

[ ! -L "$BUILD" ] || { echo "$BUILD : lien symbolique refusé" >&2; exit 1; }
[ ! -e "$BUILD" ] || [ "$(stat -c %u "$BUILD")" = 0 ] || { echo "$BUILD : appartient à un autre compte, refusé" >&2; exit 1; }
install -d -m 0700 -o root -g root "$BUILD"
install -d "$OUT"
OUT="$(cd "$OUT" && pwd)"
W="$(mktemp -d "$BUILD/socle.XXXXXX")"
R="$W/racine"
FINI=""
demonter() {
  for p in /proc/[0-9]*; do
    [ "$(readlink "$p/root" 2>/dev/null)" = "$R" ] && kill -9 "${p#/proc/}" 2>/dev/null
  done
  for m in run/socle-build dev/pts dev proc sys run; do mountpoint -q "$R/$m" && umount -R "$R/$m"; done
  return 0
}
nettoyer() {
  set +e
  demonter
  if [ -n "$FINI" ] && [ -z "${SOCLE_GARDER_RACINE:-}" ]; then rm -rf --one-file-system "$W"
  elif [ -n "$FINI" ]; then echo "racine gardée (SOCLE_GARDER_RACINE) : $R"
  else echo "échec : dossier de travail conservé pour diagnostic dans $W" >&2; fi
}
trap nettoyer EXIT
T0=$(date +%s)

echo "== libexpat1 refait (correctifs amont que Debian n'a pas encore publiés)"
install -d "$W/refaits"
EXPAT="$("$ICI/refaire-expat.sh" "$W/refaits")"      # vide : Debian a publié une autre version, prise telle quelle

echo "== système (mmdebstrap, Debian 13)"
# Ce qui est commun à tous les produits. Règle : un paquet source Debian vit entièrement dans une seule couche ; ce
# qu'un seul produit utilise (samba, postgresql, ansible…) va dans la couche de ce produit, pas ici.
#   démarrage et image : noyau, initramfs (busybox), dm-verity (cryptsetup-bin), systemd-boot + UKI (systemd-ukify),
#     mises à jour par image (systemd-container : systemd-sysupdate), gpgv et gpg (signatures)
#   système : systemd, udev, dbus, résolution de noms, heure, réseau (networkd, iproute2, nftables), rsyslog, sudo,
#     login, auditd (sessions de l'accès système), open-vm-tools
#   plymouth : écran de démarrage et d'arrêt (libpng16 vient avec lui ; il ne lit que les images de l'image vérifiée) ;
#     openssh-server : accès SSH de root, fermé d'usine, ouvert pour une durée par l'administrateur (bin/socle_acces.py)
#   Python commun des applis : fastapi, uvicorn (+ httptools, uvloop, websockets), pydantic, cryptography,
#     PyYAML, qrcode (refait sans Pillow, plus bas) ; sqlite3 (même paquet source que libsqlite3-0, dont Python
#     dépend : il ne peut donc pas être dans une image d'appli)
#   même règle du paquet source, pour des paquets que quelques produits demandent et dont une bibliothèque est déjà ici
#     (environ 8 Mio installés) : rsyslog-gnutls, lvm2, krb5-user, keyutils, libncurses6, uuid-runtime, acl, attr, fuse3,
#     iputils-arping, gir1.2-glib-2.0 ; services de lvm2 désactivés, un produit qui s'en sert les active
#   libgomp1 : son paquet source (gcc-14) est déjà ici par libstdc++6, une image d'appli ne pourrait pas l'apporter
#   systemd-timesyncd et chrony s'excluent : l'heure est réglée par systemd-timesyncd dans tous les produits
PAQUETS="linux-image-$ARCH,systemd-sysv,systemd-resolved,udev,dbus,open-vm-tools,python3,python3-fastapi,\
python3-uvicorn,python3-httptools,python3-uvloop,python3-websockets,python3-pydantic,python3-cryptography,\
python3-yaml,ca-certificates,nftables,iproute2,iputils-ping,less,nano,util-linux,e2fsprogs,\
initramfs-tools,zstd,passwd,systemd-timesyncd,sqlite3,openssl,curl,sudo,login,rsyslog,kmod,cryptsetup-bin,\
systemd-boot,systemd-boot-efi,systemd-ukify,systemd-container,dosfstools,fdisk,gpgv,gpg,auditd,audispd-plugins,\
busybox,eject,rsyslog-gnutls,lvm2,krb5-user,keyutils,libncurses6,uuid-runtime,acl,attr,fuse3,iputils-arping,\
gir1.2-glib-2.0,libgomp1,plymouth,openssh-server"
# micrologiciels non libres Debian (section non-free-firmware) pour le matériel physique, et microcode CPU ; licences
# gardées dans /usr/share/doc/<paquet>/copyright (contrôlées en fin de construction)
FW_PAQUETS="firmware-linux-free firmware-realtek firmware-bnx2 firmware-bnx2x firmware-qlogic firmware-misc-nonfree \
firmware-intel-misc"
# microcode précoce : processeurs x86 seulement (sur arm64, il est livré par le microprogramme de la machine)
[ "$ARCH" != amd64 ] || FW_PAQUETS="$FW_PAQUETS intel-microcode amd64-microcode"
PAQUETS="$PAQUETS,$(echo $FW_PAQUETS | tr ' ' ',')"
# paquets Debian refaits sans une dépendance inutile : python3-qrcode tire Pillow (et 21 bibliothèques d'images) pour ses seules
# sorties PNG ; le socle et les applis ne produisent que des QR codes SVG. Une appli qui traite des images apporte Pillow
# (« paquet dépendance », un par ligne)
PAQUETS_REFAITS="python3-qrcode python3-pillow"
mmdebstrap --mode=root --variant=apt --skip=cleanup/apt/lists --components=main,non-free-firmware --include="$PAQUETS" trixie "$R" \
  "deb http://deb.debian.org/debian trixie main non-free-firmware" \
  "deb http://deb.debian.org/debian trixie-updates main non-free-firmware" \
  "deb http://security.debian.org/debian-security trixie-security main non-free-firmware"
# index apt gardés à part : les applis s'installent avec les mêmes versions de paquets
tar -C "$R/var/lib/apt" --sort=name --mtime="@$SOURCE_DATE_EPOCH" --clamp-mtime -cf - lists | zstd -q -T0 -o "$OUT/apt-listes-socle-$V.tar.zst" --force
T1=$(date +%s)

echo "== réglages communs"
for m in dev dev/pts proc sys; do install -d "$R/$m"; mountpoint -q "$R/$m" || mount --bind "/$m" "$R/$m"; done
install -d "$R/run"; mountpoint -q "$R/run" || mount -t tmpfs tmpfs "$R/run"
install -d "$R/run/systemd/resolve"      # résolution de noms du chroot (resolv.conf → stub de systemd-resolved)
cp /etc/resolv.conf "$R/run/systemd/resolve/stub-resolv.conf"
install -d "$R/tmp/refaits"; chroot "$R" chown _apt /tmp/refaits
while read -r p d; do
  chroot "$R" /bin/sh -ec 'cd /tmp/refaits && apt-get download "$1"' sh "$p"
  mv "$R/tmp/refaits/${p}_"*.deb "$W/"
  F="$("$ICI/refaire-paquet.sh" "$W/${p}_"*.deb "$d" "$R/tmp/refaits")"
  chroot "$R" dpkg -i "/tmp/refaits/$(basename "$F")"
  chroot "$R" dpkg-query -W -f '${db:Status-Abbrev} ${Version}\n' "$p" | grep -Eq '^ii .*\+0socle1$' || { echo "$p : paquet refait non installé" >&2; exit 1; }
done <<< "$PAQUETS_REFAITS"
if [ -n "$EXPAT" ]; then
  cp "$EXPAT" "$R/tmp/refaits/"
  chroot "$R" dpkg -i "/tmp/refaits/$(basename "$EXPAT")"
fi
chroot "$R" apt-get check
rm -rf "$R/tmp/refaits"
# Raspberry Pi 4 (docs/raspberry-pi.md) : fichiers de sa partition de démarrage, signés avec le socle ; l'image garde la liste de leurs empreintes
rm -f "$OUT/raspberry-pi.tar"
if [ "$ARCH" = arm64 ]; then
  "$ICI/raspberry-pi.sh" telecharger "$R" "$W/raspberry-pi.zip"
  "$ICI/raspberry-pi.sh" preparer "$W/raspberry-pi.zip" "$OUT/raspberry-pi.tar"
  install -d "$R/usr/lib/socle-immuable"
  install -m 0644 "$ICI/raspberry-pi/empreintes" "$R/usr/lib/socle-immuable/raspberry-pi.sha256"
fi
# en-têtes du noyau de cette image, téléchargés sans être installés
NOYAU_IMAGE="$(ls "$R/lib/modules" | sort -V | tail -1)"
rm -rf "$OUT/entetes-noyau-$V"; install -d "$OUT/entetes-noyau-$V"
install -d "$R/tmp/entetes"; chown _apt "$R/tmp/entetes" 2>/dev/null || chroot "$R" chown _apt /tmp/entetes
chroot "$R" /bin/sh -ec 'cd /tmp/entetes && k="$1" && p="$(apt-cache depends "linux-headers-$k" | sed -n "s/^ *Depends: \(linux-[a-z0-9.+-]*\)$/\1/p")" \
  && apt-get download "linux-headers-$k" $p' sh "$NOYAU_IMAGE"
mv "$R/tmp/entetes"/*.deb "$OUT/entetes-noyau-$V/"; rmdir "$R/tmp/entetes"
(cd "$OUT/entetes-noyau-$V" && sha256sum *.deb) > "$OUT/entetes-noyau-$V.sha256"      # inscrit dans SHA256SUMS, donc signé
chroot "$R" /bin/sh -e <<'CHROOT'
# services communs ; le pare-feu (nftables) est activé par l'appli, qui livre son jeu de règles
systemctl enable systemd-networkd.service systemd-resolved.service open-vm-tools.service systemd-timesyncd.service \
  rsyslog.service
systemctl disable lvm2-monitor.service lvm2-lvmpolld.socket blk-availability.service uuidd.socket 2>/dev/null || true
systemctl mask apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
passwd -l root
# réseau par défaut : DHCP sur toutes les cartes tant que le produit n'a rien écrit (fichiers de rang inférieur à 90)
printf '[Match]\nName=en* eth*\n\n[Network]\nDHCP=ipv4\n' > /etc/systemd/network/90-socle-defaut.network
# nom et fuseau : ceux du produit (configuration signée, appliquée au démarrage) ; valeurs neutres ici
rm -f /etc/hostname
# rsyslog : pas de message d'urgence vers les terminaux ouverts (module omusrmsg, CVE-2026-151656)
sed -i '/omusrmsg/d' /etc/rsyslog.conf
echo Etc/UTC > /etc/timezone
ln -sf /usr/share/zoneinfo/Etc/UTC /etc/localtime
CHROOT

echo "== socle"
printf 'SOCLE_SOCLE_VERSION=%s\nSOCLE_NIVEAU=%s\nSOCLE_COMMIT=%s\nSOCLE_ARCHITECTURE=%s\nSOCLE_DEPOT=%s\nSOCLE_CMDLINE=""\n' "$V" "$NIVEAU" "$COMMIT" \
  "$ARCH_SYSTEMD" "${SOCLE_DEPOT:-komavil/socle-immuable-debian}" > "$W/socle.conf"
# pas de « lockdown= » dans la ligne de commande commune : le noyau verrouillé refuse les modules non signés, donc ceux
# d'une appli (ZFS, mhVTL). L'initramfs verrouille le noyau une fois l'image de l'appli connue (couche_verrouiller)
"$ICI/integrer.sh" --socle "$R" "$W/socle.conf" "$CLES"
chroot "$R" /bin/bash -euxo pipefail <<'CHROOT'
export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8
KVER="$(ls /lib/modules | sort -V | tail -1)"
for P in $(dpkg-query -W -f '${Package}\n' 'linux-image-[0-9]*'); do
  [ "$P" = "linux-image-$KVER" ] || apt-get purge -y "$P"
done
# microcode précoce des deux fabricants dans l'initramfs, donc dans l'UKI, quel que soit le processeur de la machine de
# construction : en mode « auto » (défaut), le crochet amd64-microcode n'ajoute rien si elle n'est pas AMD
if [ "$(dpkg --print-architecture)" = amd64 ]; then
sed -i 's/^#\?AMD64UCODE_INITRAMFS=.*/AMD64UCODE_INITRAMFS=early/' /etc/default/amd64-microcode
grep -qx 'AMD64UCODE_INITRAMFS=early' /etc/default/amd64-microcode || echo 'AMD64UCODE_INITRAMFS=early' >> /etc/default/amd64-microcode
sed -i 's/^#\?IUCODE_TOOL_INITRAMFS=.*/IUCODE_TOOL_INITRAMFS=early/' /etc/default/intel-microcode
grep -qx 'IUCODE_TOOL_INITRAMFS=early' /etc/default/intel-microcode || echo 'IUCODE_TOOL_INITRAMFS=early' >> /etc/default/intel-microcode
update-initramfs -u -k "$KVER"
lsinitramfs "/boot/initrd.img-$KVER" | grep -E '(^|/)kernel/x86/microcode/GenuineIntel.bin$'
lsinitramfs "/boot/initrd.img-$KVER" | grep -E '(^|/)kernel/x86/microcode/AuthenticAMD.bin$'
else
  update-initramfs -u -k "$KVER"
fi
apt-get purge -y unattended-upgrades 2>/dev/null || true
rm -f /etc/kernel/postinst.d/zz-systemd-boot /etc/kernel/postrm.d/zz-systemd-boot
apt-get clean
rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/* /var/log/apt/* /var/log/dpkg.log /var/log/alternatives.log \
  /var/cache/debconf/*-old /var/cache/ldconfig/aux-cache /etc/ssh/ssh_host_*
: > /etc/machine-id
rm -f /var/lib/dbus/machine-id
CHROOT
rm -f "$R/etc/.resolv.conf.systemd-resolved.bak"
ln -sfn ../run/systemd/resolve/stub-resolv.conf "$R/etc/resolv.conf"

echo "== code Python du socle compilé"
"$ICI/compiler_python.sh" --socle "$R"

echo "== contrôles bloquants de l'image"
IMAGES="$(chroot "$R" dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' | grep -E '^ii +(python3-pil|libdeflate0|libfreetype6|libfribidi0|libgraphite2-3|libharfbuzz0b|libimagequant0|libjbig0|libjpeg62-turbo|liblcms2-2|liblerc4|libopenjp2-7|libraqm0|libsharpyuv0|libtiff6|libwebp.*|libxau6|libxcb1|libxdmcp6)$' || true)"
[ -z "$IMAGES" ] || { echo "bibliothèques d'images revenues dans le socle : $IMAGES" >&2; exit 1; }
RESTE="$(chroot "$R" dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' | grep -E '^ii +((unattended-upgrades|gcc|g\+\+|cpp|binutils|make|dpkg-dev|libc6-dev|linux-libc-dev|dkms|build-essential|python3-pip|python3-dev|docker\.io|docker-ce|containerd|podman)(-[0-9.]+)?(-(x86-64|aarch64)-linux-gnu)?|linux-headers(-.*)?)$' || true)"
[ -z "$RESTE" ] || { echo "paquets interdits dans l'image : $RESTE" >&2; exit 1; }
for f in /usr/libexec/gcc /usr/bin/gcc /usr/bin/cc /usr/bin/as /usr/bin/ld /usr/include/stdio.h \
         /usr/bin/docker /usr/bin/dockerd /usr/lib/socle-immuable/app.conf /etc/hostname; do
  [ ! -e "$R$f" ] && [ ! -L "$R$f" ] || { echo "fichier interdit dans l'image du socle : $f" >&2; exit 1; }
done
for f in /usr/bin/login /usr/bin/sudo /etc/pam.d/login /usr/lib/socle-immuable/socle.py \
         /usr/lib/socle-immuable/socle_couches.py /usr/lib/socle-immuable/socle_voies.py /usr/lib/socle-immuable/socle-suite \
         /usr/share/initramfs-tools/scripts/socle /usr/share/initramfs-tools/scripts/socle-couches /usr/lib/socle-immuable/socle_messages.py \
         /usr/lib/socle-immuable/socle.conf \
         /usr/lib/socle-immuable/cles/socle.gpg /usr/sbin/rsyslogd /usr/sbin/nft /usr/bin/openssl /usr/bin/gpgv \
         /usr/bin/systemd-sysusers /usr/sbin/ldconfig /usr/sbin/veritysetup; do
  [ -e "$R$f" ] || { echo "image : $f absent" >&2; exit 1; }
done
# SSH : dans l'image, jamais actif, sans clé d'hôte ; root sans mot de passe
[ -z "$(ls "$R"/etc/ssh/ssh_host_* 2>/dev/null)" ] || { echo "clé d'hôte SSH dans l'image" >&2; exit 1; }
for u in ssh.service ssh.socket plymouth-quit.service plymouth-quit-wait.service; do
  [ "$(readlink "$R/etc/systemd/system/$u")" = /dev/null ] || { echo "$u : non masqué" >&2; exit 1; }
done
[ -z "$(find "$R/etc/systemd/system" -name 'socle-ssh.service' -path '*wants*')" ] || { echo "socle-ssh.service activé d'usine" >&2; exit 1; }
grep -Eq '^root:[!*]' "$R/etc/shadow" || { echo "root a un mot de passe dans l'image" >&2; exit 1; }
[ ! -s "$R/etc/machine-id" ] || { echo "machine-id non vide" >&2; exit 1; }
grep -qx 'IMAGE_ID=socle' "$R/usr/lib/os-release" && grep -qx "IMAGE_VERSION=$V" "$R/usr/lib/os-release" \
  && grep -qx "SYSEXT_LEVEL=$NIVEAU" "$R/usr/lib/os-release" || { echo "os-release : IMAGE_ID / IMAGE_VERSION / SYSEXT_LEVEL" >&2; exit 1; }
# connexion par clé de machine jamais utilisée : son outil perd ses droits root
chmod u-s,g-s "$R/usr/lib/openssh/ssh-keysign"
chroot "$R" systemctl is-enabled socle-sain.service socle-integrite.timer systemd-networkd.service >/dev/null
for u in apt-daily.timer apt-daily-upgrade.timer; do
  [ "$(chroot "$R" systemctl is-enabled "$u" 2>/dev/null || true)" != enabled ] || { echo "$u activé" >&2; exit 1; }
done
if grep -rs omusrmsg "$R/etc/rsyslog.conf" "$R/etc/rsyslog.d"; then echo "rsyslog : omusrmsg encore configuré" >&2; exit 1; fi
if [ -n "$EXPAT" ]; then
  chroot "$R" dpkg-query -W -f '${db:Status-Abbrev} ${Version}\n' libexpat1 | grep -Eq '^ii .*\+socle1$' || { echo "libexpat1 : paquet refait non installé" >&2; exit 1; }
fi
chroot "$R" python3 -B -c 'import sqlite3; c = sqlite3.connect(":memory:"); c.execute("CREATE VIRTUAL TABLE t USING fts5(x)")' \
  || { echo "image : SQLite sans FTS5" >&2; exit 1; }
chroot "$R" python3 -B -c 'import fastapi, uvicorn, pydantic, cryptography, qrcode, yaml' \
  || { echo "image : paquets Python communs non importables" >&2; exit 1; }
chroot "$R" python3 -B -c 'import importlib.util, io, qrcode, qrcode.image.svg as s
assert importlib.util.find_spec("PIL") is None
b = io.BytesIO(); qrcode.make("essai", image_factory=s.SvgPathImage).save(b); assert b"<svg" in b.getvalue()' \
  || { echo "image : QR code SVG sans Pillow impossible, ou Pillow présent" >&2; exit 1; }
for p in $FW_PAQUETS; do
  [ -s "$R/usr/share/doc/$p/copyright" ] || { echo "licence absente : $p" >&2; exit 1; }
done
chroot "$R" dpkg-query -W -f '${Package} ${source:Package} ${Version} ${source:Version}\n' > "$OUT/paquets-socle-$V.txt"
for m in dev/pts dev proc sys run; do mountpoint -q "$R/$m" && umount -R "$R/$m"; done
install -d "$R/run" "$R/proc" "$R/sys" "$R/dev"
mount -t proc proc "$R/proc"; mount -t sysfs sys "$R/sys"; mount --bind /dev "$R/dev"; mount -t tmpfs tmpfs "$R/run"

echo "== artefacts, signature"
"$ICI/construire.sh" artefacts-socle --racine "$R" --sortie "$OUT"
chown -R "$SUDO_UID:$SUDO_GID" "$OUT"
if [ "$SANS" = 1 ]; then
  echo "socle NON SIGNÉ (--sans-signature) : signer SHA256SUMS avec la clé du socle avant tout usage"
else
  # clé protégée par une phrase de passe (jamais passée en argument)
  gpg_signer "$OUT/SHA256SUMS" "$OUT/SHA256SUMS.gpg"
  unset PHRASE
  gpgv --keyring "$CLES/socle.gpg" "$OUT/SHA256SUMS.gpg" "$OUT/SHA256SUMS"
fi
demonter
T2=$(date +%s)
printf 'DUREE_MMDEBSTRAP_S=%s\nDUREE_TOTALE_S=%s\nCOMMIT=%s\n' "$((T1 - T0))" "$((T2 - T0))" "$COMMIT" > "$OUT/construction.env"   # hors SHA256SUMS : information
chown -R "$SUDO_UID:$SUDO_GID" "$OUT"
FINI=1
ls -la "$OUT"
cat "$OUT/socle.env" "$OUT/construction.env"
