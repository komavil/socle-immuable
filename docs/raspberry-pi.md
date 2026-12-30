# Raspberry Pi (arm64) : choix du démarrage

arm64 ne sert qu'au Raspberry Pi. Un seul livrable : `<appli>-<version>-usb-arm64.img.xz`, à écrire sur une clé USB, un SSD USB ou une carte SD.
Ni ISO ni OVA.

**Choix : micrologiciel UEFI du Raspberry Pi 4 ([pftf/RPi4](https://github.com/pftf/RPi4)), puis la même chaîne que sur amd64** (systemd-boot,
noyau unifié, dm-verity, essais comptés, retour automatique). Modèles visés : Pi 4 B, Pi 400, CM4. **Pas le Pi 5.**

État : étude faite, noyau et socle arm64 dans la chaîne de construction, partition de démarrage du Pi à écrire, rien d'essayé sur un Pi.

## Les deux voies

| | 1. Démarrage natif, `autoboot.txt` / `tryboot` | 2. UEFI du Pi 4, puis systemd-boot |
|---|---|---|
| Noyau Debian arm64 non modifié | **non** : ni `tryboot` ni le numéro de partition ne sont transmis au redémarrage (voir plus bas) | oui |
| Essai de la nouvelle version | un seul démarrage, par partition | deux essais comptés, comme amd64 |
| Retour automatique | au redémarrage suivant, si le système n'a pas validé | pareil, par systemd-boot |
| Chaîne dm-verity | empreinte dans `cmdline.txt`, noyau, initramfs et arbre de périphériques en fichiers séparés : deuxième format à signer et à contrôler | empreinte dans le noyau unifié signé, inchangé |
| Code du socle à écrire | partitions, écriture de l'ESP, bascule, validation, contrôle d'intégrité, réparation | fichiers du Pi posés sur la partition de démarrage |
| Pi 4 | oui | oui |
| Pi 5 | oui, avec le noyau de Raspberry Pi | non : pas de micrologiciel UEFI suivi pour lui |
| Tiers à suivre | noyau de Raspberry Pi (ou module à nous) | micrologiciel pftf, versions publiées tous les deux à quatre mois |

### Pourquoi pas la voie 1

`tryboot` est la méthode officielle ([doc `autoboot.txt`](https://github.com/raspberrypi/documentation/blob/master/documentation/asciidoc/computers/config_txt/autoboot.adoc)),
mais elle s'arme par `reboot "0 tryboot"`, que seul le noyau de Raspberry Pi comprend :

- pilote du noyau de Raspberry Pi : lit la partition et le mot `tryboot`
  ([raspberrypi.c, rpi-6.12.y](https://github.com/raspberrypi/linux/blob/rpi-6.12.y/drivers/firmware/raspberrypi.c)) ;
- pilote du noyau officiel : prévient seulement du redémarrage
  ([raspberrypi.c, 6.12](https://github.com/gregkh/linux/blob/v6.12/drivers/firmware/raspberrypi.c)). La série de correctifs de Debian 13 n'y ajoute rien
  pour le Pi ([liste](https://salsa.debian.org/kernel-team/linux/-/blob/debian/6.12/trixie/debian/patches/series)).

Il faudrait donc le noyau de Raspberry Pi (autre dépôt, autre clé, autre suivi des failles) ou un module à nous. La mise à jour sans risque reposerait
sur la partie la moins éprouvée.

U-Boot de Debian (`u-boot-rpi`) écarté aussi : son interface EFI 2025.01 ne sait pas renommer un fichier
([efi_file.c](https://github.com/u-boot/u-boot/blob/v2025.01/lib/efi_loader/efi_file.c)), or systemd-boot compte ses essais en renommant le noyau unifié
([Automatic Boot Assessment](https://systemd.io/AUTOMATIC_BOOT_ASSESSMENT/)).

## Clé USB, SSD USB, carte SD : la même image

Le programme de démarrage du Pi 4 (EEPROM) cherche la même partition FAT sur les trois supports.

| Point | Pi 4 | Source |
|---|---|---|
| Ordre par défaut (`BOOT_ORDER` 0xf41) | carte SD, puis USB, en boucle | [BOOT_ORDER](https://github.com/raspberrypi/documentation/blob/master/documentation/asciidoc/computers/raspberry-pi/eeprom-bootloader.adoc) |
| Démarrage par USB et table GPT | EEPROM du **2020-09-14** au moins | [notes de version](https://github.com/raspberrypi/rpi-eeprom/blob/master/firmware-2711/release-notes.md) |
| Recommandé | EEPROM du **2022-01-25** au moins (corrections GPT, FAT16 d'une partition EFI) | idem |

Un Pi 4 plus ancien demande une mise à jour de son EEPROM avec Raspberry Pi Imager. Une carte SD qui démarre passe avant la clé USB : la retirer.
Le Pi 5 a le même ordre par défaut, mais cette image ne démarre pas dessus.

## Pi 5

Le noyau 6.12 de Debian 13 contient `bcm2712-rpi-5-b.dtb`, mais pas le pilote de la puce RP1 (aucune option `RP1` dans sa configuration), qui porte
l'Ethernet et les ports USB. Le portage UEFI [worproject/rpi5-uefi](https://github.com/worproject/rpi5-uefi) n'a plus bougé depuis février 2025.
À revoir avec Debian 14.

## Le reste

| Sujet | Constat |
|---|---|
| **Licence** | `RPI_EFI.fd` : BSD-2-Clause-Patent. `start4.elf`, `fixup4.dat` : licence Broadcom, redistribution permise, usage sur Raspberry Pi seulement, texte à joindre ([LICENCE.broadcom](https://github.com/raspberrypi/firmware/blob/master/boot/LICENCE.broadcom)). Micrologiciel Wi-Fi du paquet pftf : licence Cypress à joindre |
| **Version** | v1.53 (2026-08-31), `RPi4_UEFI_Firmware_v1.53.zip`, SHA-256 `ca9973e2a7a546b3df871cfb7382e656829114b6dfa424f40dc67cc90a217d88`. La v1.54 est encore une « rc » |
| **Chaîne de vérification** | du noyau unifié au système : inchangée. Avant lui, le micrologiciel n'est pas vérifié, comme sur un PC sans Secure Boot. Qui tient la carte peut la réécrire |
| **TPM** | aucun. Le socle n'en demande pas |
| **Horloge** | pas d'horloge sauvegardée sur le Pi 4. Racine en RAM : l'heure retenue par systemd-timesyncd est perdue à l'arrêt. À faire : la garder sur le disque de données et la remettre avant les services ; sans réseau, l'heure est celle du dernier arrêt |
| **Mémoire** | 3 Go utilisés par défaut, même sur un Pi de 4 ou 8 Go (réglage du micrologiciel, *Advanced Settings*) |
| **Usure** | système et configuration en lecture seule, écritures sur la partition de données. SSD USB conseillé ; carte SD « endurance » sinon |
| **Blocage total** | le chien de garde du Pi n'est pas visible en mode ACPI : une machine figée attend qu'on coupe le courant, puis l'essai manqué est compté |
| **Réglages du micrologiciel** | écrits dans `RPI_EFI.fd` : le contrôle d'intégrité ne doit pas prendre ce changement pour une attaque |
| **Micrologiciel** | une seule copie sur la partition de démarrage, sans retour automatique : posé à l'écriture de l'image, pas remplacé par les mises à jour |

## À faire

1. Prendre le paquet pftf à la construction du socle, empreinte fixée ci-dessus, avec ses licences.
2. Poser ses fichiers à la racine de la partition de démarrage de l'image USB arm64, à côté de `EFI/`.
3. Contrôle d'intégrité : accepter ces fichiers ; `RPI_EFI.fd` peut changer.
4. Garder l'heure sur le disque de données.
5. Essai sur un Pi 4 : clé USB, SSD USB, carte SD ; mise à jour, retour automatique, coupure de courant.
