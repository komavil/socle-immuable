#!/bin/bash
# Socle « OS immuable » — construction des livrables à partir de la racine d'une appli (socle intégré, initramfs
# généré). Deux étapes, la signature des empreintes (gpg, compte de l'éditeur, hors root) se faisant entre les deux :
#
#   construire.sh artefacts --racine R --sortie DIR
#       DIR/<app>_<v>_<uuid>.root.raw     image système squashfs (zstd), horodatages fixés (SOURCE_DATE_EPOCH)
#       DIR/<app>_<v>_<uuid>.verity.raw   arbre dm-verity (sel et UUID dérivés de l'image : construction reproductible)
#       DIR/<app>_<v>.efi                 UKI (ukify) : noyau + initramfs + ligne de commande avec l'empreinte racine
#       DIR/secours-<app>_<v>.efi         UKI de la clé de secours (socle.secours=1)
#       DIR/installateur-<app>_<v>.efi    UKI du support d'installation (socle.media=cd socle.installateur=1)
#       DIR/systemd-bootx64.efi           chargeur systemd-boot de l'image
#       DIR/SHA256SUMS                    empreintes des fichiers ci-dessus (à signer : SHA256SUMS.gpg)
#   construire.sh disques --sortie DIR [--disque-go 8] [--donnees-go 4] [--usb-go 12] [--secours-go 3]
#                         [--iso-extra DOSSIER]   (fichiers de l'appli ajoutés à la racine de l'ISO, ex. emplacement
#                                                  de configuration lu par SOCLE_INSTALLATION_AUTO)
#       DIR/<app>-<v>-systeme.img   disque système (OVA, Proxmox, Hyper-V après conversion)
#       DIR/<app>-<v>-donnees.img   disque de données vierge (ext4 <LABEL>-DATA)
#       DIR/<app>-<v>-usb.img       clé USB complète (système + configuration + données sur la clé)
#       DIR/<app>-<v>-secours.img   clé de secours (image d'usine seule ; configuration et données de la machine)
#       DIR/<app>-<v>-amd64.iso     support d'installation EFI (installateur en console)
#   L'étape disques commence par un contrôle : gpg présent dans l'image et signature de SHA256SUMS acceptée par lui,
#   avec les options de systemd-pull (mise à jour depuis GitHub) ; échec = construction arrêtée.
#   construire.sh artefacts-socle --racine R --sortie DIR
#       socle seul (image commune à tous les produits, build-socle.sh) : socle_<v>_<uuid>.root.raw,
#       socle_<v>_<uuid>.verity.raw, socle_<v>.efi (UKI commune : la ligne de commande ne porte que l'empreinte du
#       socle, aucune étiquette de produit), secours-socle_<v>.efi, installateur-socle_<v>.efi, systemd-bootx64.efi,
#       SHA256SUMS, socle.env
#   construire.sh assembler --socle DIR --cle-socle CLE.gpg --appli DIR --sortie DIR
#                           [--formats iso,usb,ova,bruts] [--ovf SCRIPT]
#                           [--disque-go 8] [--donnees-go 4] [--usb-go 12] [--iso-extra DOSSIER]
#       livrables d'une appliance à deux images, sans rien reconstruire : fichiers publiés du socle (DIR/socle.env) et
#       de l'appli (DIR/couche.env). Le socle est d'abord contrôlé avec --cle-socle, la clé publique gardée dans le
#       dépôt du produit, avant d'ouvrir son image ; puis la paire, avec les clés rangées dans cette image : signatures,
#       blocs des deux images, règle de compatibilité ; un refus arrête tout.
#       iso      DIR/<app>-<v>-amd64.iso               support d'installation et de dépannage EFI, CD ou clé USB (Proxmox, KVM, XCP-ng, Hyper-V, physique)
#       usb      DIR/<app>-<v>-usb-amd64.img.xz        appliance complète sur clé USB (données sur la clé)
#       ova      DIR/<app>-<v>.ova                     VMware : disques système et données, descripteur du produit
#                (--ovf : script du produit appelé avec --version --systeme --donnees --sortie ; il écrit l'OVF, convertit
#                les disques par « qemu-img convert -O vmdk -o subformat=streamOptimized » et réunit OVF, manifeste
#                SHA-256 et disques dans un tar USTAR, dans l'ordre de DSP0243 § 5.3 ; ovftool n'est pas utilisé)
#       bruts    DIR/<app>-<v>-systeme.img.xz, DIR/<app>-<v>-donnees.img.xz   (Proxmox, KVM ; Hyper-V après conversion)
#       arm64 (Raspberry Pi, docs/raspberry-pi.md) : <app>-<v>-usb-arm64.img.xz seulement. L'architecture est celle du socle.
# --arch amd64|arm64 (défaut : celle de cette machine, la seule qui se construise ici ; construction native) ; « artefacts » et « disques »
# (image unique) : amd64 seulement.
# Root requis (chroot, losetup, mount). Paquets hôtes : squashfs-tools fdisk dosfstools e2fsprogs xorriso mtools.
set -euo pipefail
# aucun message à l'écran : plymouth (« splash ») ; un port série déclaré ne force pas l'affichage en texte ; pas de curseur
ECRAN="quiet loglevel=3 splash plymouth.ignore-serial-consoles vt.global_cursor_default=0"
ICI="$(cd "$(dirname "$0")/.." && pwd)"
ETAPE="${1:-}"; shift || true
R="" OUT="" DISQUE_GO=8 DONNEES_GO=4 USB_GO=12 SECOURS_GO="" ISO_EXTRA="" DSOCLE="" DAPPLI="" FORMATS="" OVF="" CLE_SOCLE="" ARCH=""
while [ $# -gt 0 ]; do
  case "$1" in
    --racine) R="$2"; shift 2 ;;
    --sortie) OUT="$2"; shift 2 ;;
    --disque-go) DISQUE_GO="$2"; shift 2 ;;
    --donnees-go) DONNEES_GO="$2"; shift 2 ;;
    --usb-go) USB_GO="$2"; shift 2 ;;
    --secours-go) SECOURS_GO="$2"; shift 2 ;;
    --iso-extra) ISO_EXTRA="$2"; shift 2 ;;
    --socle) DSOCLE="$2"; shift 2 ;;
    --appli) DAPPLI="$2"; shift 2 ;;
    --formats) FORMATS="$2"; shift 2 ;;
    --ovf) OVF="$2"; shift 2 ;;
    --cle-socle) CLE_SOCLE="$2"; shift 2 ;;
    --arch) ARCH="$2"; shift 2 ;;
    *) echo "option inconnue : $1" >&2; exit 2 ;;
  esac
done
case "$(uname -m)" in
  x86_64) NATIVE=amd64; EFI_ARCH=x64 ;;
  aarch64) NATIVE=arm64; EFI_ARCH=aa64 ;;
  *) echo "architecture $(uname -m) non prise en charge" >&2; exit 2 ;;
esac
ARCH="${ARCH:-$NATIVE}"; CHARGEUR="systemd-boot$EFI_ARCH.efi"
[ "$ARCH" = "$NATIVE" ] || { echo "--arch $ARCH : à construire sur une machine $ARCH (celle-ci : $NATIVE)" >&2; exit 2; }
FORMATS="${FORMATS:-$([ "$ARCH" = arm64 ] && echo usb || echo iso,usb,ova)}"
[ "$ETAPE:$ARCH" != assembler:arm64 ] || [ "$FORMATS" = usb ] || { echo "arm64 : image USB seulement (--formats usb), pas $FORMATS" >&2; exit 2; }
case "$ETAPE:$ARCH" in artefacts:arm64|disques:arm64) echo "image unique : amd64 seulement (arm64 : deux images)" >&2; exit 2 ;; esac
[ "$(id -u)" = 0 ] || { echo "à lancer en root" >&2; exit 1; }
[ -n "$OUT" ] || { echo "--sortie requis" >&2; exit 2; }
install -d "$OUT"
[ -n "$SECOURS_GO" ] || SECOURS_GO=3
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(date +%s)}"
val() { sed -n "s/^$1=//p" "$2" | tr -d '"'; }

if [ "$ETAPE" = artefacts-socle ]; then
  C="$R/usr/lib/socle-immuable/socle.conf"
  [ -f "$C" ] || { echo "racine sans socle seul intégré (integrer.sh --socle)" >&2; exit 1; }
  [ ! -e "$R/usr/lib/socle-immuable/app.conf" ] || { echo "racine du socle avec un app.conf" >&2; exit 1; }
  VER="$(val SOCLE_SOCLE_VERSION "$C")"; NIV="$(val SOCLE_NIVEAU "$C")"; XCMD="$(val SOCLE_CMDLINE "$C")"
  KVER="$(ls "$R/lib/modules" | sort -V | tail -1)"
  [ -f "$R/boot/vmlinuz-$KVER" ] && [ -f "$R/boot/initrd.img-$KVER" ] || { echo "noyau / initramfs $KVER absent" >&2; exit 1; }
  LISTE="$(chroot "$R" lsinitramfs "/boot/initrd.img-$KVER")"
  for f in scripts/socle scripts/socle-couches sbin/gpgv sbin/veritysetup sbin/sha256sum \
    scripts/init-bottom/socle-ecran sbin/plymouthd usr/share/plymouth/themes/socle/socle.script; do
    grep -qx "$f" <<< "$LISTE" || grep -qx "usr/$f" <<< "$LISTE" || { echo "initramfs sans $f" >&2; exit 1; }
  done
  W="$R/run/socle-build"
  install -d "$W"
  mountpoint -q "$W" || mount --bind "$OUT" "$W"
  trap 'umount "$W" 2>/dev/null; rmdir "$W" 2>/dev/null || true' EXIT
  rm -f "$OUT"/*.root.raw "$OUT"/*.verity.raw "$OUT"/*.efi "$OUT/SHA256SUMS" "$OUT/SHA256SUMS.gpg"
  python3 -I "$ICI/construction/figer_pyc.py" "$R"
  mksquashfs "$R" "$OUT/root.sqfs" -noappend -comp zstd -Xcompression-level 15 -b 128K -no-progress -quiet \
    -wildcards -e 'proc/*' 'sys/*' 'dev/*' 'run/*' 'tmp/*' 'var/tmp/*' 'efi/*' 'var/lib/socle/donnees/*'
  SEL="$(sha256sum "$OUT/root.sqfs" | cut -c1-64)"
  VUUID="$(echo "$SEL" | sed -e 's/^\(........\)\(....\)\(....\)\(....\)\(............\).*/\1-\2-\3-\4-\5/')"
  chroot "$R" veritysetup format --data-block-size=4096 --hash-block-size=4096 --salt="$SEL" --uuid="$VUUID" \
    /run/socle-build/root.sqfs /run/socle-build/verity.tmp > "$OUT/verity-format.txt"
  RH="$(sed -n 's/^Root hash:[[:space:]]*//p' "$OUT/verity-format.txt")"
  [[ "$RH" =~ ^[0-9a-f]{64}$ ]] || { echo "empreinte racine illisible" >&2; cat "$OUT/verity-format.txt" >&2; exit 1; }
  u() { echo "$1" | sed -e 's/^\(........\)\(....\)\(....\)\(....\)\(............\)$/\1-\2-\3-\4-\5/'; }
  U1="$(u "${RH:0:32}")"; U2="$(u "${RH:32:32}")"
  mv "$OUT/root.sqfs" "$OUT/socle_${VER}_${U1}.root.raw"
  mv "$OUT/verity.tmp" "$OUT/socle_${VER}_${U2}.verity.raw"
  # UKI communes : aucune étiquette de produit, seulement l'empreinte du socle
  BASE="boot=socle socle.roothash=$RH systemd.gpt_auto=0 panic=10 $ECRAN${XCMD:+ $XCMD}"
  uki() {   # $1 = fichier, $2 = ligne de commande, $3 = nom affiché
    sed "s|^PRETTY_NAME=.*|PRETTY_NAME=\"$3\"|" "$R/usr/lib/os-release" > "$W/os-release.uki"
    chroot "$R" ukify build --linux="/boot/vmlinuz-$KVER" --initrd="/boot/initrd.img-$KVER" --uname="$KVER" \
      --cmdline="$2" --os-release="@/run/socle-build/os-release.uki" --output="/run/socle-build/$1" >/dev/null
    rm -f "$W/os-release.uki"
  }
  uki "socle_${VER}.efi" "$BASE" "socle $VER"
  # les deux entrées du menu de l'ISO
  uki "installateur-socle_${VER}.efi" "${BASE/ splash / nosplash } socle.media=cd socle.installateur=1 systemd.unit=socle-installation.target multipath=off systemd.swap=0 noresume" "Installer / Install"
  uki "secours-socle_${VER}.efi" "${BASE/ splash / nosplash } socle.media=cd socle.secours=1 noresume" "Dépanner une machine installée / Repair an installed machine"
  install -m 0644 "$R/usr/lib/systemd/boot/efi/$CHARGEUR" "$OUT/$CHARGEUR"
  printf 'VERSION=%s\nARCH=%s\nNIVEAU=%s\nROOTHASH=%s\nNOYAU=%s\nIMAGE_OCTETS=%s\nUKI_OCTETS=%s\n' "$VER" "$ARCH" "$NIV" "$RH" "$KVER" \
    "$(stat -c %s "$OUT/socle_${VER}_${U1}.root.raw")" "$(stat -c %s "$OUT/socle_${VER}.efi")" > "$OUT/socle.env"
  (cd "$OUT" && sha256sum "socle_${VER}_${U1}.root.raw" "socle_${VER}_${U2}.verity.raw" "socle_${VER}.efi" \
     "secours-socle_${VER}.efi" "installateur-socle_${VER}.efi" "$CHARGEUR" > SHA256SUMS
     # fichiers qui servent à construire les applis : signés eux aussi
     for f in socle.env "apt-listes-socle-${VER}.tar.zst" "paquets-socle-${VER}.txt" "entetes-noyau-${VER}.sha256" raspberry-pi.tar; do
       [ ! -f "$f" ] || sha256sum "$f" >> SHA256SUMS; done)
  chmod 0644 "$OUT"/*.root.raw "$OUT"/*.verity.raw "$OUT"/*.efi
  rm -f "$OUT/verity-format.txt"
  echo "artefacts socle $VER (niveau $NIV, noyau $KVER) : empreinte racine $RH"
  cat "$OUT/SHA256SUMS"
  exit 0
fi

LOOP=""
image() {   # $1 = fichier, $2 = Gio, $3… = action et options de socle-disque
  local f="$1" g="$2"; shift 2
  rm -f "$f"; truncate -s "${g}G" "$f"
  LOOP="$(losetup -fP --show "$f")"
  "$ICI/bin/socle-disque" "$@" --disque "$LOOP"
  losetup -d "$LOOP"; LOOP=""
}

# nom de volume ISO 9660 : majuscules, chiffres et « _ » seulement (ECMA-119)
volume_iso() { local v="${1}_${2//[.-]/_}"; echo "${v^^}"; }

iso() {   # $1 = dossier de l'arborescence (fichiers dans /socle), $2 = nom du volume, $3 = étiquette FAT, $4 = fichier ISO,
          # $5… = UKI du menu (la première est prise par défaut). El Torito EFI : image FAT avec systemd-boot et ces UKI, aussi
          # inscrite comme partition ESP de la GPT : la même ISO démarre gravée ou écrite telle quelle sur une clé USB
  local arbre="$1" vol="$2" fat="$3" sortie="$4" efi="$1.efiboot.img" t=16 u; shift 4
  for u in "$@"; do t=$(( t + $(stat -c %s "$u") / 1048576 + 1 )); done
  rm -f "$efi"; truncate -s "${t}M" "$efi"
  mkfs.vfat -n "$fat" "$efi" >/dev/null
  mmd -i "$efi" ::/EFI ::/EFI/BOOT ::/EFI/Linux ::/loader
  mcopy -i "$efi" "$arbre/socle/$CHARGEUR" "::/EFI/BOOT/BOOT${EFI_ARCH^^}.EFI"
  for u in "$@"; do mcopy -i "$efi" "$u" "::/EFI/Linux/$(basename "$u")"; done
  printf 'timeout 10\neditor no\nauto-entries no\nauto-firmware no\ndefault %s\n' "$(basename "$1")" > "$arbre.loader.conf"
  mcopy -i "$efi" "$arbre.loader.conf" ::/loader/loader.conf
  # l'image EFI est un fichier de l'ISO : ajoutée après le volume, elle est lue vide en lecteur CD par les micrologiciels EDK2
  # (QEMU, Proxmox, KVM), qui s'arrêtent à la taille du volume
  install -d "$arbre/boot"; mv "$efi" "$arbre/boot/efiboot.img"
  xorriso -as mkisofs -quiet -iso-level 3 -R -J -joliet-long -V "$vol" \
    -e boot/efiboot.img -no-emul-boot -efi-boot-part --efi-boot-image -o "$sortie" "$arbre"
  controle_iso "$sortie"
}

controle_iso() {   # l'image de démarrage EFI tient dans le volume ISO et sert aussi d'ESP (clé USB)
  python3 -I - "$1" <<'PY'
import struct, sys
ESP = bytes.fromhex('28732ac11ff8d211ba4b00a0c93ec93b')
with open(sys.argv[1], 'rb') as f:
    def lire(o, n):
        f.seek(o); return f.read(n)
    volume = struct.unpack('<I', lire(16 * 2048 + 80, 4))[0]
    cat = lire(struct.unpack('<I', lire(17 * 2048 + 71, 4))[0] * 2048, 64)
    lba = struct.unpack('<I', cat[40:44])[0]
    gpt = lire(512, 92)
    debut, nb, taille = struct.unpack('<QII', gpt[72:88]) if gpt[:8] == b'EFI PART' else (0, 0, 128)
    parts = [lire(debut * 512 + i * taille, 48) for i in range(min(nb, 128))]
    esp = [struct.unpack('<QQ', e[32:48]) for e in parts if e[:16] == ESP]
    fat = lire(lba * 2048, 512)
    octets = (struct.unpack('<H', fat[19:21])[0] or struct.unpack('<I', fat[32:36])[0]) * 512
if cat[32] != 0x88 or fat[510:512] != b'\x55\xaa':
    sys.exit("ÉCHEC : aucune image de démarrage EFI dans l'ISO")
if lba * 2048 + octets > volume * 2048:
    sys.exit("ÉCHEC : image de démarrage EFI hors du volume ISO (illisible en lecteur CD)")
if lba * 4 not in [d for d, _ in esp]:
    sys.exit("ÉCHEC : image de démarrage EFI absente de la table des partitions (clé USB)")
PY
}

controle_paire() {   # paire (socle, appli) contrôlée avec les clés et les outils de l'image du socle elle-même
  local t rc=0 img ver ai av rh srh f
  t="$(mktemp -d)"
  img="$(ls "$DSOCLE/socle_${SV}_"*.root.raw)"; ver="$(ls "$DSOCLE/socle_${SV}_"*.verity.raw)"
  ai="$(ls "$DAPPLI/${APP}_${AV}_"*.appli.raw)"; av="$(ls "$DAPPLI/${APP}_${AV}_"*.appli-verity.raw)"
  # origine du socle : clé du dépôt du produit, AVANT de monter l'image et de lancer ses outils (un faux socle peut porter
  # sa propre clé)
  gpgv --keyring "$CLE_SOCLE" "$DSOCLE/SHA256SUMS.gpg" "$DSOCLE/SHA256SUMS" || { echo "ÉCHEC : signature du socle refusée par la clé $CLE_SOCLE" >&2; rmdir "$t"; return 1; }
  (cd "$DSOCLE" && sha256sum --quiet -c SHA256SUMS) || { echo "ÉCHEC : fichiers du socle différents de SHA256SUMS" >&2; rmdir "$t"; return 1; }
  for f in "$(basename "$img")" "$(basename "$ver")" "socle_${SV}.efi" "installateur-socle_${SV}.efi" "secours-socle_${SV}.efi" "$CHARGEUR" socle.env $([ "$ARCH" != arm64 ] || echo raspberry-pi.tar); do
    grep -q " $f\$" "$DSOCLE/SHA256SUMS" || { echo "ÉCHEC : $f absent des empreintes signées du socle" >&2; rmdir "$t"; return 1; }
  done
  srh="$(val ROOTHASH "$DSOCLE/socle.env")"; rh="$(val ROOTHASH "$MAN")"
  mount -t squashfs -o loop,ro "$img" "$t"
  local cles="$t/usr/lib/socle-immuable/cles"
  gpgv --keyring "$cles/socle.gpg" "$DSOCLE/SHA256SUMS.gpg" "$DSOCLE/SHA256SUMS" || { echo "ÉCHEC : signature du socle refusée par sa propre clé (les mises à jour suivantes le seraient aussi)" >&2; rc=1; }
  if [ ! -s "$cles/$APP.gpg" ]; then echo "ÉCHEC : ce socle ne connaît pas « $APP » (clé absente)" >&2; rc=1
  else gpgv --keyring "$cles/$APP.gpg" "$MAN.sig" "$MAN" || { echo "ÉCHEC : signature du manifeste de $APP refusée" >&2; rc=1; }; fi
  if [ -f "$DAPPLI/$APP.paires" ]; then
    gpgv --keyring "$cles/$APP.gpg" "$DAPPLI/$APP.paires.sig" "$DAPPLI/$APP.paires" || { echo "ÉCHEC : signature de $APP.paires refusée" >&2; rc=1; }
  fi
  python3 -I "$ICI/bin/socle.py" compat "$t" "$MAN" || { echo "ÉCHEC : $APP $AV n'accepte pas le socle $SV" >&2; rc=1; }
  mount --bind /dev "$t/dev"
  mount --bind "$DSOCLE" "$t/mnt"
  chroot "$t" veritysetup verify "/mnt/$(basename "$img")" "/mnt/$(basename "$ver")" "$srh" || { echo "ÉCHEC : image du socle altérée" >&2; rc=1; }
  umount "$t/mnt"; mount --bind "$DAPPLI" "$t/mnt"
  chroot "$t" veritysetup verify "/mnt/$(basename "$ai")" "/mnt/$(basename "$av")" "$rh" || { echo "ÉCHEC : image de $APP altérée" >&2; rc=1; }
  umount "$t/mnt" "$t/dev" "$t"; rmdir "$t"
  return "$rc"
}

if [ "$ETAPE" = assembler ]; then
  [ -f "$DSOCLE/socle.env" ] && [ -f "$DAPPLI/couche.env" ] || { echo "--socle DIR (socle.env) et --appli DIR (couche.env) requis" >&2; exit 2; }
  [ -s "$CLE_SOCLE" ] || { echo "--cle-socle <clé publique du socle> requis" >&2; exit 2; }
  CLE_SOCLE="$(cd "$(dirname "$CLE_SOCLE")" && pwd)/$(basename "$CLE_SOCLE")"
  DSOCLE="$(cd "$DSOCLE" && pwd)"; DAPPLI="$(cd "$DAPPLI" && pwd)"; OUT="$(cd "$OUT" && pwd)"
  veut() { case ",$FORMATS," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }
  for f in ${FORMATS//,/ }; do
    case "$f" in iso|usb|ova|bruts) ;; *) echo "format inconnu : $f (iso, usb, ova, bruts ; le dépannage est une entrée de l'ISO)" >&2; exit 2 ;; esac
  done
  ! veut ova || [ -f "$OVF" ] || { echo "format ova : --ovf <script du produit> requis" >&2; exit 2; }
  SV="$(val VERSION "$DSOCLE/socle.env")"
  APP="$(val APP "$DAPPLI/couche.env")"; LABEL="$(val LABEL "$DAPPLI/couche.env")"; AV="$(val VERSION "$DAPPLI/couche.env")"
  MAN="$DAPPLI/${APP}_${AV}.manifeste"
  [ -f "$DSOCLE/SHA256SUMS.gpg" ] || { echo "socle non signé (SHA256SUMS.gpg absent)" >&2; exit 1; }
  [ -f "$MAN.sig" ] || { echo "image de l'appli non signée ($(basename "$MAN").sig absent)" >&2; exit 1; }
  a="$(val ARCH "$DSOCLE/socle.env")"
  [ "${a:-amd64}" = "$ARCH" ] || { echo "socle en ${a:-amd64}, $ARCH attendu" >&2; exit 1; }
  controle_paire || exit 1
  I=""
  fin() { [ -n "$LOOP" ] && losetup -d "$LOOP" 2>/dev/null; [ -n "$I" ] && rm -rf "$I"; true; }
  trap fin EXIT
  A=(--socle "$DSOCLE" --socle-version "$SV" --appli "$DAPPLI" --app "$APP" --label "$LABEL" --version "$AV")
  N="$OUT/$APP-$AV"; S=""; [ "$ARCH" = amd64 ] || S="-$ARCH"      # amd64 : noms d'avant, sans suffixe
  comprimer() { xz -T0 -6 -c "$1" > "$2"; rm -f "$1"; }
  if veut iso; then
    I="$(mktemp -d "$OUT/iso.XXXXXX")"
    install -d "$I/arbre/socle/couches/appli"
    # /socle : mêmes fichiers que les dossiers publiés, plus ce que l'initramfs lit sur l'ESP d'une machine installée
    F=("$DSOCLE/socle_${SV}_"*.root.raw "$DSOCLE/socle_${SV}_"*.verity.raw "$DSOCLE/socle_${SV}.efi" "$DSOCLE/$CHARGEUR" \
       "$DSOCLE/SHA256SUMS" "$DSOCLE/SHA256SUMS.gpg" "$DAPPLI/${APP}_${AV}_"*.appli.raw "$DAPPLI/${APP}_${AV}_"*.appli-verity.raw "$MAN" "$MAN.sig")
    [ ! -f "$DAPPLI/$APP.paires" ] || F+=("$DAPPLI/$APP.paires" "$DAPPLI/$APP.paires.sig")
    for p in "${F[@]}"; do
      [ -f "$p" ] || { echo "ISO : fichier absent : $p" >&2; exit 1; }
      ln "$p" "$I/arbre/socle/" 2>/dev/null || cp "$p" "$I/arbre/socle/"
    done
    cp "$MAN" "$MAN.sig" "$I/arbre/socle/couches/appli/"
    echo "$APP" > "$I/arbre/socle/produit"
    echo "$AV" > "$I/arbre/socle/couches/appli/actif"
    [ -z "$ISO_EXTRA" ] || cp -a "$ISO_EXTRA/." "$I/arbre/"
    # dépannage : le support est monté sur /efi, les empreintes signées y sont lues sous le nom qu'elles ont sur l'ESP
    for s in SHA256SUMS SHA256SUMS.gpg; do cp "$DSOCLE/$s" "$I/arbre/socle/socle_${SV}.$s"; done
    [ ! -f "$DAPPLI/$APP.paires" ] || cp "$DAPPLI/$APP.paires" "$DAPPLI/$APP.paires.sig" "$I/arbre/socle/couches/appli/"
    iso "$I/arbre" "$(volume_iso "$LABEL" "$AV")" "${LABEL:0:7}-ISO" "$N-$ARCH.iso" \
      "$DSOCLE/installateur-socle_${SV}.efi" "$DSOCLE/secours-socle_${SV}.efi"
    rm -rf "$I"; I=""
  fi
  if veut usb; then image "$N-usb.img" "$USB_GO" ecrire-images "${A[@]}" --donnees reste; comprimer "$N-usb.img" "$N-usb-$ARCH.img.xz"; fi
  if veut ova || veut bruts; then
    image "$N-systeme.img" "$DISQUE_GO" ecrire-images "${A[@]}" --donnees 0
    image "$N-donnees.img" "$DONNEES_GO" donnees --label "$LABEL"
    ! veut ova || python3 -I "$OVF" --version "$AV" --systeme "$N-systeme.img" --donnees "$N-donnees.img" --sortie "$N.ova"
    if veut bruts; then comprimer "$N-systeme.img" "$N-systeme.img.xz"; comprimer "$N-donnees.img" "$N-donnees.img.xz"
    else rm -f "$N-systeme.img" "$N-donnees.img"; fi
  fi
  printf '%s:%s\n' "$SV" "$AV" > "$OUT/PAIRE"
  (cd "$OUT" && find . -maxdepth 1 -type f -name "$APP-$AV*" ! -name '*.SHA256SUMS' -printf '%f\n' | sort | xargs sha256sum > "$APP-$AV$S.SHA256SUMS")
  ls -la "$OUT"
  exit 0
fi

if [ "$ETAPE" = artefacts ]; then
  [ -f "$R/usr/lib/socle-immuable/app.conf" ] || { echo "racine sans socle intégré (integrer.sh)" >&2; exit 1; }
  C="$R/usr/lib/socle-immuable/app.conf"
  APP="$(val SOCLE_APP "$C")"; LABEL="$(val SOCLE_LABEL "$C")"; VER="$(val SOCLE_VERSION "$C")"; XCMD="$(val SOCLE_CMDLINE "$C")"
  KVER="$(ls "$R/lib/modules" | sort -V | tail -1)"
  [ -f "$R/boot/vmlinuz-$KVER" ] && [ -f "$R/boot/initrd.img-$KVER" ] || { echo "noyau / initramfs $KVER absent" >&2; exit 1; }
  grep -q 'scripts/socle' <(lsinitramfs "$R/boot/initrd.img-$KVER" 2>/dev/null || chroot "$R" lsinitramfs "/boot/initrd.img-$KVER") \
    || { echo "initramfs sans le script du socle (update-initramfs après integrer.sh)" >&2; exit 1; }
  W="$R/run/socle-build"
  install -d "$W"
  mountpoint -q "$W" || mount --bind "$OUT" "$W"
  trap 'umount "$W" 2>/dev/null; rmdir "$W" 2>/dev/null || true' EXIT
  rm -f "$OUT"/*.root.raw "$OUT"/*.verity.raw "$OUT"/*.efi "$OUT/SHA256SUMS" "$OUT/SHA256SUMS.gpg"
  python3 -I "$ICI/construction/figer_pyc.py" "$R"
  mksquashfs "$R" "$OUT/root.sqfs" -noappend -comp zstd -Xcompression-level 15 -b 128K -no-progress -quiet \
    -wildcards -e 'proc/*' 'sys/*' 'dev/*' 'run/*' 'tmp/*' 'var/tmp/*' 'efi/*' 'var/lib/socle/donnees/*'
  SEL="$(sha256sum "$OUT/root.sqfs" | cut -c1-64)"
  VUUID="$(echo "$SEL" | sed -e 's/^\(........\)\(....\)\(....\)\(....\)\(............\).*/\1-\2-\3-\4-\5/')"
  chroot "$R" veritysetup format --data-block-size=4096 --hash-block-size=4096 --salt="$SEL" --uuid="$VUUID" \
    /run/socle-build/root.sqfs /run/socle-build/verity.tmp > "$OUT/verity-format.txt"
  RH="$(sed -n 's/^Root hash:[[:space:]]*//p' "$OUT/verity-format.txt")"
  [[ "$RH" =~ ^[0-9a-f]{64}$ ]] || { echo "empreinte racine illisible" >&2; cat "$OUT/verity-format.txt" >&2; exit 1; }
  u() { echo "$1" | sed -e 's/^\(........\)\(....\)\(....\)\(....\)\(............\)$/\1-\2-\3-\4-\5/'; }
  U1="$(u "${RH:0:32}")"; U2="$(u "${RH:32:32}")"
  mv "$OUT/root.sqfs" "$OUT/${APP}_${VER}_${U1}.root.raw"
  mv "$OUT/verity.tmp" "$OUT/${APP}_${VER}_${U2}.verity.raw"
  BASE="boot=socle socle.label=$LABEL socle.roothash=$RH systemd.gpt_auto=0 panic=10 $ECRAN${XCMD:+ $XCMD}"
  uki() {   # $1 = fichier, $2 = ligne de commande, $3 = nom affiché
    sed "s|^PRETTY_NAME=.*|PRETTY_NAME=\"$3\"|" "$R/usr/lib/os-release" > "$W/os-release.$1"
    chroot "$R" ukify build --linux="/boot/vmlinuz-$KVER" --initrd="/boot/initrd.img-$KVER" --uname="$KVER" \
      --cmdline="$2" --os-release="@/run/socle-build/os-release.$1" --output="/run/socle-build/$1" >/dev/null
    rm -f "$W/os-release.$1"
  }
  uki "${APP}_${VER}.efi" "$BASE" "$APP $VER"
  uki "secours-${APP}_${VER}.efi" "${BASE/ splash / nosplash } socle.secours=1" "$APP $VER (secours / rescue)"
  BASE="${BASE/ splash / nosplash }"
  uki "installateur-${APP}_${VER}.efi" "${BASE/boot=socle/boot=socle socle.media=cd socle.installateur=1 systemd.unit=socle-installation.target}" "$APP $VER (installation)"
  install -m 0644 "$R/usr/lib/systemd/boot/efi/$CHARGEUR" "$OUT/$CHARGEUR"
  (cd "$OUT" && sha256sum "${APP}_${VER}_${U1}.root.raw" "${APP}_${VER}_${U2}.verity.raw" "${APP}_${VER}.efi" \
     "secours-${APP}_${VER}.efi" "installateur-${APP}_${VER}.efi" "$CHARGEUR" > SHA256SUMS)
  printf 'APP=%s\nLABEL=%s\nVERSION=%s\nROOTHASH=%s\nNOYAU=%s\nIMAGE_OCTETS=%s\n' "$APP" "$LABEL" "$VER" "$RH" "$KVER" \
    "$(stat -c %s "$OUT/${APP}_${VER}_${U1}.root.raw")" > "$OUT/image.env"
  chmod 0644 "$OUT"/*.root.raw "$OUT"/*.verity.raw "$OUT"/*.efi
  rm -f "$OUT/verity-format.txt"
  echo "artefacts $APP $VER : empreinte racine $RH"
  cat "$OUT/SHA256SUMS"
  exit 0
fi

# Contrôle de la vérification de signature telle que systemd-pull la fait sur la machine installée (mise à jour depuis
# GitHub ou un miroir HTTPS) : image système montée (squashfs + couche en RAM, comme au démarrage), « gpg » de l'image
# lancé avec les options de systemd v257 (src/import/pull-common.c) et la clé publique intégrée. gpg absent, clé
# absente ou signature refusée = construction en échec (2026-12-27 : images sans gpg, mises à jour GitHub impossibles).
controle_gpg() {
  local img M T rc=0
  img="$(ls "$OUT/${APP}_${VERSION}_"*.root.raw)"
  T="$(mktemp -d)"; M="$T/racine"
  install -d "$T/sq" "$T/rw" "$M"
  mount -t squashfs -o loop,ro "$img" "$T/sq"
  mount -t tmpfs tmpfs "$T/rw"; install -d "$T/rw/haut" "$T/rw/travail"
  mount -t overlay overlay -o "lowerdir=$T/sq,upperdir=$T/rw/haut,workdir=$T/rw/travail" "$M"
  mount --bind /dev "$M/dev"; mount -t proc proc "$M/proc"; mount -t tmpfs tmpfs "$M/tmp"
  if [ ! -x "$M/usr/bin/gpg" ]; then
    echo "ÉCHEC : gpg absent de l'image ($img) : systemd-pull lance gpg2 puis gpg (jamais gpgv) ; mises à jour par URL impossibles" >&2; rc=1
  elif [ ! -s "$M/usr/lib/systemd/import-pubring.gpg" ]; then
    echo "ÉCHEC : clé publique /usr/lib/systemd/import-pubring.gpg absente de l'image" >&2; rc=1
  elif [ -f "$OUT/SHA256SUMS.gpg" ]; then
    cp "$OUT/SHA256SUMS.gpg" "$M/tmp/sigcontrole"
    install -d -m 0700 "$M/tmp/gpghomecontrole"
    if chroot "$M" gpg --no-options --no-default-keyring --no-auto-key-locate --no-auto-check-trustdb --batch \
        --trust-model=always --homedir=/tmp/gpghomecontrole --keyring=/usr/lib/systemd/import-pubring.gpg \
        --verify /tmp/sigcontrole - < "$OUT/SHA256SUMS"; then
      echo "contrôle : signature de SHA256SUMS vérifiée par le gpg de l'image (comme systemd-pull)"
    else
      echo "ÉCHEC : le gpg de l'image refuse SHA256SUMS.gpg avec la clé intégrée : mises à jour par URL impossibles" >&2; rc=1
    fi
  fi
  umount "$M/tmp" "$M/proc" "$M/dev" "$M" "$T/rw" "$T/sq"
  rm -rf "$T"
  return "$rc"
}

if [ "$ETAPE" = disques ]; then
  . "$OUT/image.env"
  [ -f "$OUT/SHA256SUMS.gpg" ] || echo "ATTENTION : SHA256SUMS non signé (pas de SHA256SUMS.gpg) : contrôle d'intégrité de l'ESP en échec" >&2
  controle_gpg || exit 1
  fin() { [ -n "$LOOP" ] && losetup -d "$LOOP" 2>/dev/null; true; }
  trap fin EXIT
  A=(--artefacts "$OUT" --app "$APP" --label "$LABEL" --version "$VERSION")
  image "$OUT/$APP-$VERSION-systeme.img" "$DISQUE_GO" ecrire "${A[@]}" --donnees 0
  image "$OUT/$APP-$VERSION-donnees.img" "$DONNEES_GO" donnees --label "$LABEL"
  image "$OUT/$APP-$VERSION-usb.img" "$USB_GO" ecrire "${A[@]}" --donnees reste
  image "$OUT/$APP-$VERSION-secours.img" "$SECOURS_GO" ecrire "${A[@]}" --secours
  # ISO : El Torito EFI (image FAT : systemd-boot + UKI d'installation) ; fichiers de l'image dans /socle
  I="$(mktemp -d "$OUT/iso.XXXXXX")"
  install -d "$I/arbre/socle"
  # motifs développés dans $OUT (pas dans le dossier courant) ; chaque fichier de l'image est obligatoire
  for p in "$OUT/${APP}_${VERSION}_"*.root.raw "$OUT/${APP}_${VERSION}_"*.verity.raw "$OUT/${APP}_${VERSION}.efi" \
           "$OUT/$CHARGEUR" "$OUT/SHA256SUMS" "$OUT/SHA256SUMS.gpg"; do
    [ -f "$p" ] || { echo "ISO : fichier de l'image absent : $p" >&2; exit 1; }
    ln "$p" "$I/arbre/socle/$(basename "$p")" 2>/dev/null || cp "$p" "$I/arbre/socle/$(basename "$p")"
  done
  ls "$I/arbre/socle/"*.root.raw "$I/arbre/socle/"*.verity.raw >/dev/null || { echo "ISO : image système absente" >&2; exit 1; }
  [ -n "$ISO_EXTRA" ] && cp -a "$ISO_EXTRA/." "$I/arbre/"
  iso "$I/arbre" "$(volume_iso "$LABEL" "$VERSION")" "${LABEL}-ISO" "$OUT/$APP-$VERSION-$ARCH.iso" "$OUT/installateur-${APP}_${VERSION}.efi"
  rm -rf "$I"
  ls -la "$OUT"/*.img "$OUT"/*.iso
  exit 0
fi
echo "étape attendue : artefacts | disques | artefacts-socle | assembler" >&2
exit 2
