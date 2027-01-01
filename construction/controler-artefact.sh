#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Avant la signature et la publication d'un socle : tout ce qui sera publié doit être dans SHA256SUMS, ou dans la liste des en-têtes du noyau
# que SHA256SUMS couvre. Un fichier en trop, un lien, une empreinte fausse ou une autre architecture : refus.
#   controler-artefact.sh amd64|arm64 VERSION DOSSIER
# construction.env (durées, commit) n'est qu'une information, hors de la liste : retiré ici, jamais publié.
set -euo pipefail
A="${1:-}" V="${2:-}" D="${3:-}"
case "$A" in amd64|arm64) ;; *) echo "usage : $0 amd64|arm64 VERSION DOSSIER" >&2; exit 2 ;; esac
[[ "$V" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] && [ -d "$D" ] || { echo "version x.y.z et dossier attendus" >&2; exit 2; }
cd "$D"
rm -f construction.env
E="entetes-noyau-$V"
noms() { sed -nE 's/^[0-9a-f]{64} [ *]([^/]+)$/\1/p' "$1"; }
presents="$(find . -mindepth 1 ! -path "./$E" -printf '%y %P\n' | LC_ALL=C sort)"
attendus="$({ echo SHA256SUMS; noms SHA256SUMS; noms "$E.sha256" | sed "s|^|$E/|"; } | sed 's/^/f /' | LC_ALL=C sort)"
[ "$presents" = "$attendus" ] || { echo "$A : fichiers différents de la liste à signer (< reçu, > attendu)" >&2; diff <(echo "$presents") <(echo "$attendus") >&2 || true; exit 1; }
[ -d "$E" ] && [ ! -L "$E" ] || { echo "$A : $E absent" >&2; exit 1; }
sha256sum --quiet --strict -c SHA256SUMS
(cd "$E" && sha256sum --quiet --strict -c "../$E.sha256")
grep -qx "ARCH=$A" socle.env && grep -qx "VERSION=$V" socle.env || { echo "$A : socle.env d'une autre architecture ou version" >&2; exit 1; }
