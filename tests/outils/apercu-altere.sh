#!/bin/bash
# Aperçu du logo avec de vrais dm-verity, squashfs et gpgv : image intacte → logo copié ; image altérée → pas de logo, refusée ensuite comme avant.
# Root, machine d'essai seulement. apercu-altere.sh INITRAMFS SOCLE.root.raw SOCLE.verity.raw ROOTHASH DOSSIER_APPLI (manifeste, .appli.raw, .appli-verity.raw)
# Travaille sur des copies en fichiers, jamais sur un disque.
set -eu
I=$1; RD=$2; RV=$3; RH=$4; A=$5; T=$(mktemp -d); trap 'umount -l "$T"/*/s/apercu/* 2>/dev/null || true; rm -rf "$T"' EXIT
P=$(basename "$(ls "$A"/*.manifeste)" | cut -d_ -f1); V=$(sed -n 's/^VERSION=//p' "$A"/*.manifeste)
for cas in intacte alteree; do
  W=$T/$cas; mkdir -p "$W"/media/socle/couches/appli "$W"/theme "$W"/s; ln -s ../media "$W/s/media"; cp "$A"/*.manifeste* "$W/media/socle/couches/appli/"
  cp "$A"/*.appli.raw "$A"/*.appli-verity.raw "$W/media/socle/"; echo "$P" > "$W/media/socle/produit"; echo "$V" > "$W/media/socle/couches/appli/actif"
  if [ $cas = alteree ]; then       # un octet tous les 4 Kio : aucun bloc intact
    python3 -I - "$W"/media/socle/*.appli.raw <<'P'
import sys
with open(sys.argv[1], 'r+b') as f:
    n = f.seek(0, 2)
    for p in range(100, n, 4096):
        f.seek(p); c = f.read(1); f.seek(p); f.write(bytes([c[0] ^ 1]))
P
  fi
  { sed -n '/^socle_apercu()/,/^}/p;/^socle_marque()/,/^}/p' "$I/socle"; } | sed "s#/usr/share/plymouth/themes/socle/#$W/theme/#; s#/proc/cmdline#$W/ligne#" > "$W/f"
  echo ' boot=socle splash ' > "$W/ligne"
  cat > "$W/essai" <<S
socle_log() { echo "\$*"; }; socle_dire() { echo "\$*"; }
. $W/f
SOCLE=$W/s SOCLE_SUITE="" SOCLE_SCRIPTS=$W media=cd esp="" disque="" rh=$RH data=$RD hash=$RV
socle_apercu
echo "logo : \$([ -s $W/theme/demarrage.png ] && echo oui || echo non) ; restes : \$(dmsetup ls 2>/dev/null | grep -c apercu) \$(mount | grep -c $W/s/apercu)"
mkdir -p $W/bas; mount -t squashfs -o ro,loop $RD $W/bas
SOCLE_BAS=$W/bas COUCHE_ESP=$W/media SOCLE_DM=-essai; . $W/socle-couches; COUCHE_FICHIERS=$W/media/socle
if couche_verifier appli $P $V; then echo "ensuite : acceptée"; couche_fermer appli; else echo "ensuite : refusée, \$couche_raison"; fi
umount $W/bas
for l in \$(losetup -n -O NAME,BACK-FILE | grep $W/ | cut -d' ' -f1); do losetup -d \$l; done
S
  cp "$I/socle-couches" "$W/socle-couches"; [ -x /usr/sbin/plymouthd ] || sed -i 's#\[ -x /usr/sbin/plymouthd \]#true#' "$W/f"
  echo "## image $cas"; sh "$W/essai"
done
