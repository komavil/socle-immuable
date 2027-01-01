#!/bin/bash
# Socle « OS immuable » — intégration dans la racine d'une appli (chroot préparé par la chaîne de l'appli, AVANT la
# génération de l'initramfs). Copie les fichiers du socle, active les unités, journaux en RAM, fstab vide.
#
# Usage (root) : integrer.sh <racine> <app.conf> <cle-publique.gpg>
#   app.conf         : intégration de l'appli (voir docs/socle-os-immuable.md, « Adopter le socle »)
#   cle-publique.gpg : trousseau public (gpg --export) de la clé de signature des publications de l'appli
# Socle seul (image commune, sans appli : build-socle.sh) :
#   integrer.sh --socle <racine> <socle.conf> <dossier-cles>
#   socle.conf   : SOCLE_SOCLE_VERSION (x.y.z), SOCLE_NIVEAU (entier : règle de compatibilité socle ↔ appli),
#                  SOCLE_DEPOT (dépôt GitHub des publications du socle, facultatif), SOCLE_CMDLINE (facultatif)
#   dossier-cles : socle.gpg (clé de publication du socle) et <produit>.gpg (clé de publication de chaque produit
#                  dont ce socle accepte l'image d'appli)
# Paquets requis dans la racine : cryptsetup-bin systemd-boot systemd-boot-efi systemd-ukify systemd-container
#   dosfstools fdisk e2fsprogs gpgv gpg auditd audispd-plugins initramfs-tools busybox python3 python3-cryptography
#   python3-cryptography : configuration exportée vers la destination avant l'arrêt, chiffrée AES-256-GCM (socle.py)
#   gpgv : signature des fichiers envoyés et de l'attestation (socle.py) ; gpg : mises à jour par URL (GitHub, miroir
#   HTTPS) : systemd-pull lance « gpg2 » puis « gpg » pour vérifier SHA256SUMS.gpg, jamais gpgv (systemd v257,
#   src/import/pull-common.c). Sans gpg : « DOWNLOAD INVALID: Signature verification failed » (constaté le 2026-12-27).
set -euo pipefail
ICI="$(cd "$(dirname "$0")/.." && pwd)"
SEUL=0
if [ "${1:-}" = --socle ]; then SEUL=1; shift; fi
R="$1"; CONFAPP="$2"; PUB="$3"
if [ "$SEUL" = 1 ]; then
  [ -d "$R/usr" ] && [ -f "$CONFAPP" ] && [ -s "$PUB/socle.gpg" ] || { echo "usage : $0 --socle <racine> <socle.conf> <dossier-cles avec socle.gpg>" >&2; exit 2; }
  grep -Eq '^SOCLE_SOCLE_VERSION=[0-9]+\.[0-9]+\.[0-9]+$' "$CONFAPP" && grep -Eq '^SOCLE_NIVEAU=[0-9]+$' "$CONFAPP" \
    || { echo "socle.conf : SOCLE_SOCLE_VERSION (x.y.z) et SOCLE_NIVEAU (entier) requis" >&2; exit 2; }
  [ ! -e "$R/usr/lib/socle-immuable/app.conf" ] || { echo "racine du socle : app.conf présent (il appartient à l'image de l'appli)" >&2; exit 1; }
else
[ -d "$R/usr" ] && [ -f "$CONFAPP" ] && [ -f "$PUB" ] || { echo "usage : $0 <racine> <app.conf> <cle-publique.gpg>" >&2; exit 2; }
grep -q '^SOCLE_APP=' "$CONFAPP" && grep -q '^SOCLE_LABEL=' "$CONFAPP" || { echo "app.conf : SOCLE_APP et SOCLE_LABEL requis" >&2; exit 2; }
fi
for c in veritysetup ukify gpg gpgv; do
  chroot "$R" sh -c "command -v $c" >/dev/null || [ -x "$R/usr/bin/$c" ] || [ -x "$R/usr/sbin/$c" ] || { echo "$c absent de la racine" >&2; exit 1; }
done
chroot "$R" python3 -c 'from cryptography.hazmat.primitives.ciphers.aead import AESGCM' 2>/dev/null \
  || { echo "python3-cryptography absent de la racine (export chiffré de la configuration)" >&2; exit 1; }
L="$R/usr/lib/socle-immuable"
install -d -m 0755 "$L" "$L/sysupdate.d" "$R/efi" "$R/var/lib/socle/donnees"
install -m 0755 "$ICI/bin/socle.py" "$L/socle.py"
install -m 0755 "$ICI/bin/socle-disque" "$L/socle-disque"
install -m 0755 "$ICI/bin/socle-installateur" "$L/socle-installateur"
install -m 0644 "$ICI/bin/socle_console.py" "$L/socle_console.py"
install -m 0644 "$ICI/bin/socle_couches.py" "$L/socle_couches.py"
install -m 0644 "$ICI/bin/socle_voies.py" "$L/socle_voies.py"
for f in socle_ecran socle_etapes socle_acces socle_clavier socle_effacer; do install -m 0644 "$ICI/bin/$f.py" "$L/$f.py"; done
install -m 0644 "$ICI/ecran/polices.bin" "$L/polices.bin"
install -d "$L/claviers"; install -m 0644 "$ICI"/ecran/claviers/*.bmap "$L/claviers/"
install -m 0755 "$ICI/bin/socle-suite" "$L/socle-suite"
install -m 0644 "$ICI/bin/socle_messages.py" "$L/socle_messages.py"
install -m 0644 "$ICI"/sysupdate.d/*.transfer.in "$L/sysupdate.d/"
# failles connues des paquets du socle, examinées une par une : lues par la page Sécurité de l'appli (<APPLI>_VEX)
install -m 0644 "$ICI/vex.cdx.json" "$L/vex.cdx.json"
ln -sf ../lib/socle-immuable/socle.py "$R/usr/sbin/socle"
if [ "$SEUL" = 1 ]; then
  # clés publiques : celle du socle (ses propres mises à jour) et celle de chaque produit accepté ; elles sont dans
  # l'image du socle, donc protégées par dm-verity : l'initramfs y lit la clé du produit installé
  install -m 0644 "$CONFAPP" "$L/socle.conf"
  install -d -m 0755 "$L/cles"
  for k in "$PUB"/*.gpg; do
    n="$(basename "$k" .gpg)"
    [[ "$n" =~ ^[a-z][a-z0-9-]{0,15}$ ]] || { echo "clé $k : nom de produit invalide" >&2; exit 2; }
    install -m 0644 "$k" "$L/cles/$n.gpg"
  done
  install -m 0644 "$PUB/socle.gpg" "$R/usr/lib/systemd/import-pubring.gpg"
else
  install -m 0644 "$CONFAPP" "$L/app.conf"
  install -m 0644 "$PUB" "$R/usr/lib/systemd/import-pubring.gpg"
fi
install -m 0755 "$ICI/initramfs/hook" "$R/usr/share/initramfs-tools/hooks/socle-immuable"
install -m 0644 "$ICI/initramfs/socle" "$R/usr/share/initramfs-tools/scripts/socle"
install -m 0644 "$ICI/initramfs/socle-couches" "$R/usr/share/initramfs-tools/scripts/socle-couches"
install -m 0644 "$ICI/initramfs/conf" "$R/usr/share/initramfs-tools/conf-socle"
for d in init-bottom panic; do install -D -m 0755 "$ICI/initramfs/$d/socle-ecran" "$R/usr/share/initramfs-tools/scripts/$d/socle-ecran"; done
for u in "$ICI"/systemd/*.service "$ICI"/systemd/*.timer "$ICI"/systemd/*.target; do install -m 0644 "$u" "$R/usr/lib/systemd/system/"; done
# console d'administration sur tty1 (getty@tty1 : « socle console » à la place d'agetty ; curses de libpython3-stdlib,
# rien d'ajouté à l'image ; ping de iputils-ping pour le test réseau s'il est dans l'image)
install -d "$R/usr/lib/systemd/system/getty@tty1.service.d"
install -m 0644 "$ICI/systemd/getty@tty1.service.d/socle-console.conf" "$R/usr/lib/systemd/system/getty@tty1.service.d/"
install -d "$R/usr/lib/systemd/system/nftables.service.d" "$R/usr/share/doc/socle-immuable"
install -m 0644 "$ICI/systemd/nftables.service.d/socle-ssh.conf" "$R/usr/lib/systemd/system/nftables.service.d/"
install -m 0644 "$ICI"/ecran/licences/*.txt "$R/usr/share/doc/socle-immuable/"      # polices dessinées dans polices.bin et le thème
chroot "$R" python3 -c 'import curses' 2>/dev/null || { echo "module curses absent de la racine (libpython3-stdlib)" >&2; exit 1; }
# écran de démarrage et d'arrêt : plymouth et le thème du socle ; logo, nom et couleur viennent de l'image de l'appli.
# L'écran commence dans l'initramfs (initramfs/hook, initramfs/socle) : fond et barre, puis la marque de l'appli dès que son image est
# vérifiée. Le crochet de Debian n'est pas repris : il embarque tous les pilotes graphiques et leurs micrologiciels. « socle etapes »
# ferme plymouth quand l'appli répond : ses propres unités de fin sont masquées
install -d "$R/usr/share/plymouth/themes/socle"
install -m 0644 "$ICI"/ecran/theme/* "$R/usr/share/plymouth/themes/socle/"
printf '[Daemon]\nTheme=socle\nShowDelay=0\nDeviceTimeout=8\n' > "$R/usr/share/plymouth/plymouthd.defaults"
rm -f "$R/usr/share/initramfs-tools/hooks/plymouth" "$R"/usr/share/initramfs-tools/scripts/*/plymouth
chroot "$R" systemctl mask plymouth-quit.service plymouth-quit-wait.service >/dev/null
# accès système : le serveur SSH de Debian n'est jamais lancé, l'image ne porte aucune clé d'hôte ; seul socle-ssh.service sert
chroot "$R" systemctl mask ssh.service ssh.socket >/dev/null
rm -f "$R"/etc/ssh/ssh_host_*
# systemd ouvrirait de lui-même SSH à l'hyperviseur (AF_VSOCK) et par une socket locale, hors de l'accès système : générateur masqué
# (systemd.generator(7)). Sans vsock, il écrivait aussi une erreur au journal à chaque démarrage
install -d "$R/etc/systemd/system-generators"
ln -sf /dev/null "$R/etc/systemd/system-generators/systemd-ssh-generator"
# pas de Wi-Fi : cfg80211 était chargé par la seule question de systemd-networkd (alias nl80211) et cherchait regulatory.db, absent
install -d "$R/etc/modprobe.d"
printf '# Socle immuable : aucune carte Wi-Fi gérée\nblacklist cfg80211\n' > "$R/etc/modprobe.d/socle-sans-wifi.conf"
cat > "$R/etc/profile.d/socle-acces.sh" <<'PROFIL'
# dit à chaque session de root que le système est en RAM
[ "$(id -u)" != 0 ] || [ ! -t 1 ] || printf '%s\n' "Système immuable : ce qui est changé à la main disparaît au redémarrage. / Immutable system: manual changes are lost at the next restart."
PROFIL
install -d "$R/etc/systemd/journald.conf.d"
install -m 0644 "$ICI/systemd/journald-socle.conf" "$R/etc/systemd/journald.conf.d/socle.conf"
chroot "$R" systemctl enable socle-sain.service socle-integrite.timer socle-reglages.service \
  socle-config-arret.service socle-config-choix.service socle-config-alertes.service socle-config-controle.timer \
  socle-console-reprise.service socle-console-suite.service \
  socle-etapes.service socle-etapes-arret.service socle-acces.service socle-reinit.service
# commandes des sessions de root (accès système) journalisées puis renvoyées au syslog. pam_tty_audit ne voit que les sessions avec terminal :
# « ssh root@machine commande » et sftp passent par la règle d'auditd. auid (pam_loginuid) : 0 pour qui s'est connecté en root, absent pour un service
if [ -f "$R/etc/pam.d/common-session" ] && ! grep -q pam_tty_audit "$R/etc/pam.d/common-session"; then
  echo "session optional pam_tty_audit.so disable=* enable=root" >> "$R/etc/pam.d/common-session"
fi
if [ -f "$R/etc/audit/plugins.d/syslog.conf" ]; then
  sed -i 's/^active = .*/active = yes/' "$R/etc/audit/plugins.d/syslog.conf"
  chroot "$R" systemctl enable auditd.service >/dev/null 2>&1 || true
  install -d -m 0750 "$R/etc/audit/rules.d"
  arches=b64; [ "$(chroot "$R" dpkg --print-architecture)" != amd64 ] || arches="b64 b32"
  for b in $arches; do echo "-a always,exit -F arch=$b -S execve,execveat -F auid=0 -k socle-root"; done > "$R/etc/audit/rules.d/socle.rules"
  chmod 0640 "$R/etc/audit/rules.d/socle.rules"
fi
# version de l'image (sysupdate : %A ; attestation)
if [ "$SEUL" = 1 ]; then
  # SYSEXT_LEVEL : niveau de compatibilité des extensions système (os-release(5)) ; l'image de l'appli déclare le
  # même dans son fichier extension-release et dans son manifeste signé
  APP=socle
  VER="$(sed -n 's/^SOCLE_SOCLE_VERSION=//p' "$CONFAPP")"
  sed -i '/^IMAGE_ID=/d;/^IMAGE_VERSION=/d;/^SYSEXT_LEVEL=/d' "$R/usr/lib/os-release"
  printf 'IMAGE_ID=socle\nIMAGE_VERSION=%s\nSYSEXT_LEVEL=%s\n' "$VER" "$(sed -n 's/^SOCLE_NIVEAU=//p' "$CONFAPP")" >> "$R/usr/lib/os-release"
else
APP="$(sed -n 's/^SOCLE_APP=//p' "$CONFAPP" | tr -d '"')"
VER="$(sed -n 's/^SOCLE_VERSION=//p' "$CONFAPP" | tr -d '"')"
[ -n "$VER" ] || { echo "app.conf : SOCLE_VERSION requis" >&2; exit 2; }
sed -i '/^IMAGE_ID=/d;/^IMAGE_VERSION=/d' "$R/usr/lib/os-release"
printf 'IMAGE_ID=%s\nIMAGE_VERSION=%s\n' "$APP" "$VER" >> "$R/usr/lib/os-release"
fi
# aucun montage par fstab : tout est monté par l'initramfs (racine, ESP, configuration, données)
printf '# Socle immuable : montages faits par l%sinitramfs (boot=socle), voir /usr/share/initramfs-tools/scripts/socle\n' "'" > "$R/etc/fstab"
echo "socle intégré dans $R ($APP $VER)"
