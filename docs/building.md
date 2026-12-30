# Build

On Debian 13, as root, on a machine of the target architecture (amd64, or arm64 for the Raspberry Pi):

```
apt install mmdebstrap squashfs-tools gnupg gpgv zstd git debian-archive-keyring ca-certificates busybox \
  fdisk mtools dosfstools xz-utils openssl python3 python3-cryptography
construction/build-socle.sh 0.0.3 --signature <GnuPG home with your key> --cles <folder with your public keys>
```

The system image and its signed checksums are written to `dist/socle-0.0.3/`. Add `--arch arm64` for the Raspberry Pi.

An appliance adds its own image on top, then gets its installation files:

```
construction/construire-couche.sh monter --socle dist/socle-0.0.3 --travail W
construction/construire-couche.sh finir  --travail W --app <name> --label <LABEL> --version <v> --ksocle <v> --sortie OUT
construction/construire.sh assembler --socle dist/socle-0.0.3 --cle-socle socle.gpg --appli OUT --sortie FILES --ovf ovf.py
```

GitHub builds both architectures with `.github/workflows/socle.yml`.
