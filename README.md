# socle-immuable-debian — système immuable commun des appliances (Debian 13)

Composant partagé par les appliances (kstore d'abord, puis kastel, kassette, kbmc, kigrate, plugin vCenter) : l'image
système est en lecture seule, signée et vérifiée à chaque démarrage ; tout ce qui s'écrit dans le système pendant
le fonctionnement va en RAM et disparaît au redémarrage ; la configuration est un fichier déclaratif signé, réappliqué
à chaque démarrage ; les données de l'appli sont sur un disque séparé. Un système compromis redevient sain par un
simple redémarrage. Licence AGPL-3.0-or-later.

*English summary at the end.*

## Principe

| Couche | Contenu | Au redémarrage |
|---|---|---|
| Système | squashfs en lecture seule + arbre dm-verity, empreinte racine dans l'image noyau unifiée (UKI) | relu bloc par bloc, identique à la version publiée |
| Exécution | overlayfs : couche haute en tmpfs | effacée |
| Configuration | partition `<LABEL>-CONF` (ext4, montée en lecture seule), versions signées (HMAC-SHA256) | dernière version à signature valide réappliquée |
| Données | disque (ou partition) `<LABEL>-DATA`, ext4, `noexec,nosuid,nodev`, `e2fsck -p` au démarrage | conservées |

Mise à jour = nouvelle image écrite dans l'emplacement libre (A/B) ; deux essais au démarrage, puis retour
automatique sur la version précédente si la nouvelle ne démarre pas saine.

## Outils standard repris (rien de réinventé)

- **dm-verity / veritysetup** (cryptsetup) : arbre de hachage, `--restart-on-corruption`
  ([kernel.org dm-verity](https://docs.kernel.org/admin-guide/device-mapper/verity.html)).
- **UKI / ukify** et **systemd-boot** ([UAPI Boot Loader Specification](https://uapi-group.org/specifications/specs/boot_loader_specification/),
  [UKI](https://uapi-group.org/specifications/specs/unified_kernel_image/)) : noyau + initramfs + ligne de commande
  (avec l'empreinte racine) dans un seul binaire EFI.
- **Automatic Boot Assessment** de systemd ([systemd.io/AUTOMATIC_BOOT_ASSESSMENT](https://systemd.io/AUTOMATIC_BOOT_ASSESSMENT/)) :
  compteur d'essais dans le nom de l'UKI (`kstore_1.8.0+2.efi`), `systemd-bless-boot` + `boot-complete.target`.
- **systemd-sysupdate** ([man sysupdate.d](https://www.freedesktop.org/software/systemd/man/latest/sysupdate.d.html)) :
  téléchargement, vérification de `SHA256SUMS.gpg`, écriture dans la partition `_empty`, `InstancesMax=2`. Source :
  release GitHub de l'appli (défaut), miroir **HTTPS** (`SOCLE_MAJ_URL`) ou dossier local (fichiers envoyés par
  l'interface) ; HTTP non chiffré refusé. Versions au format `X.Y.Z` (SemVer) uniquement.
- **Discoverable Partitions Specification** ([UAPI DPS](https://uapi-group.org/specifications/specs/discoverable_partitions_specification/)) :
  types GPT racine/verity x86-64, UUID de partition = moitiés de l'empreinte racine (convention de systemd-repart /
  mkosi), attribut GPT 60 (lecture seule).
- Approches de référence : Flatcar et ChromeOS (A/B + dm-verity, compteur d'essais), Bottlerocket (racine dm-verity,
  configuration par API appliquée au démarrage), Talos (configuration déclarative seule, aucun shell).

Choix : initramfs-tools (Debian) avec un script de démarrage `boot=socle` plutôt que dracut ou `systemd.volatile`,
pour garder la chaîne de construction Debian des appliances (mmdebstrap) et le contrôle complet de l'ordre :
vérification complète → montage → configuration → données → persistance. mkosi/systemd-repart n'ont pas été retenus
pour la construction : les appliances construisent déjà leur racine par mmdebstrap ; le socle reprend leurs
conventions (noms, types et UUID de partitions, fichiers de sysupdate) pour rester compatible avec ces outils.

### Secure Boot : non activé (limite documentée)

Une image signée pour Secure Boot démarre seulement si sa clé est connue du firmware : clé Microsoft (shim signé par
Microsoft, impossible pour une appliance indépendante sans le processus de signature de shim) ou clé de l'éditeur
enrôlée dans chaque VM / serveur (geste manuel MOK ou enrôlement des clés UEFI à faire sur chaque machine). La demande
exclut tout geste manuel par machine : **dm-verity seul**. Conséquence : un attaquant root peut réécrire l'ESP
(chargeur ou UKI) pour un démarrage suivant. Atténuations : contrôle d'intégrité horaire de l'ESP (UKI comparée aux
`SHA256SUMS` signés de l'éditeur, chargeur comparé à celui de l'image vérifiée), alerte, et attestation à la demande
contre la release publiée. Sans Secure Boot, la ligne de commande de l'UKI peut aussi être changée depuis la console
de l'hyperviseur (shell EFI du firmware, entrée NVRAM) : **accès à la console de l'hyperviseur = accès root**, à
protéger comme la machine elle-même.

## Disposition des disques

| # | Nom GPT | Type | Taille | Rôle |
|---|---|---|---|---|
| 1 | `<LABEL>-ESP` | ESP | 512 Mio | systemd-boot, UKI de chaque emplacement, `loader.conf`, `SHA256SUMS(.gpg)` |
| 2 | `<app>_<v>` | racine de l'architecture (attribut 60) | 2 Gio | emplacement A : squashfs |
| 3 | `<app>_<v>_verity` | verity de l'architecture | 128 Mio | arbre dm-verity de A |
| 4 | `_empty` | racine | 2 Gio | emplacement B (libre) |
| 5 | `_empty` | verity | 128 Mio | arbre de B |
| 6 | `<LABEL>-CONF` | Linux | 256 Mio | configuration signée (ext4) |
| 7 | `<LABEL>-DATA` | Linux | reste | données (clé USB, ISO « partition ») ; sinon disque séparé |

Livrables construits : disque système (OVA), disque de données vierge, clé USB complète, ISO
d'installation et de dépannage EFI (gravée ou écrite telle quelle sur une clé USB). **EFI seulement** (systemd-boot) : un matériel BIOS seul garde l'édition précédente de l'appli.

## Démarrage

1. systemd-boot choisit l'UKI la plus récente encore éligible (compteur d'essais).
2. Initramfs `boot=socle` (`initramfs/socle`) : trouve la racine et l'arbre par leur UUID de partition (dérivés de
   l'empreinte racine de la ligne de commande), **vérifie l'image entière** (`veritysetup verify`) ; en cas d'écart,
   l'UKI est marquée en échec (`+0-1`) sur l'ESP et la machine redémarre sur l'autre emplacement (sinon : arrêt,
   refus de démarrer). Puis `veritysetup open --restart-on-corruption`, overlay (squashfs + tmpfs).
3. ESP montée sur `/efi` (noexec), configuration montée en lecture seule sur `/run/socle/conf`, données vérifiées
   (`e2fsck -p`) puis montées sur `/var/lib/socle/donnees` (noexec, nosuid, nodev). Le disque de données est **lié à
   la machine** au premier démarrage (`socle lier-donnees`, appelé par `socle-reglages.service`) par deux valeurs
   gardées sur la partition de configuration : l'UUID de son système de fichiers (`donnees.uuid`) et l'empreinte
   SHA-256 d'un **jeton aléatoire** (`donnees.jeton`) écrit sur le disque de données lui-même (`socle/liaison.jeton`,
   root, 0600). Ensuite seul le disque qui porte l'étiquette, l'UUID **et** le jeton est monté : un autre disque
   étiqueté `<LABEL>-DATA` (disque de VM rattaché par l'appli, volume d'un client iSCSI / NVMe) est ignoré, même s'il
   a recopié l'UUID, qui est une valeur affichée ; le jeton n'est jamais affiché, journalisé ni exporté, et la
   partition de configuration n'en garde que l'empreinte. Le candidat est monté en lecture seule sans rejeu du journal
   (`ro,noload`) le temps de lire le jeton : rien n'est écrit sur un disque étranger. Une machine liée par l'UUID seul
   (socle plus ancien) reçoit son jeton au premier démarrage sur le nouveau socle. Disque remplacé (il n'a pas le
   jeton, il n'est donc pas monté) : `socle lier-donnees --forcer`, accès système ouvert, retire la liaison, le disque
   étiqueté présent au démarrage suivant est lié à son tour ; avec le disque monté, `--forcer` réécrit la liaison.
   Plusieurs disques portent l'étiquette et l'UUID sans jeton pour les départager (machine pas encore passée au
   jeton, liaison retirée par `--forcer`) : l'initramfs note leur nombre (`donnees_candidats`), n'en monte aucun si
   la machine est déjà liée par l'UUID, et `socle lier-donnees` refuse de sceller la liaison (alerte
   `socle-donnees-ambigu`) : retirer le disque en trop, ou trancher par `--forcer`, accès système ouvert. **Dépannage
   depuis l'ISO** : même règle, avec la liaison lue sur la partition de configuration de la machine choisie ; sans
   liaison lisible, aucun disque de données n'est monté.
   Limites : le jeton est sur le disque de données ; qui peut lire ce disque hors ligne (administrateur de
   l'hyperviseur) peut le recopier, comme le reste du disque. La clé de signature de la configuration est sur le
   disque de données et les versions signées sur le disque système : la signature protège la configuration contre
   qui n'a pas le disque de données ; qui détient les deux disques hors ligne peut refaire un historique entier
   (aucun témoin local ne lui survit, il faudrait un TPM).
4. Dossiers persistants de l'appli (`SOCLE_PERSISTE`) montés par bind depuis le disque de données (noexec) ;
   fichiers d'identité (`SOCLE_FICHIERS` : machine-id, clés SSH d'hôte…) recopiés.
5. systemd : l'appli réapplique sa configuration signée (unité de l'appli), `socle-sain.service` appelle le crochet
   de santé de l'appli avant `boot-complete.target` ; succès → `systemd-bless-boot` valide l'entrée.

## Fonctions (commande `socle`, `/usr/lib/socle-immuable/socle.py`, sortie JSON)

| Commande | Rôle |
|---|---|
| `socle etat` | version, empreinte racine, emplacements, entrées et essais, configuration, données, intégrité, accès système |
| `socle integrite [--planifie]` | contrôle complet (option 1) : image relue contre son arbre, table dm-verity, chargeur, UKI contre `SHA256SUMS` signés, options de montage des données, recherche d'exécutables sur le disque de données (option 5) ; alerte ; redémarrage propre automatique si réglé |
| `socle attester [--depuis URL]` | attestation (option 7) : empreinte racine et UKI en service comparées à la release publiée (signature vérifiée) |
| `socle config-enregistrer` / `config-liste` / `config-lire N` / `config-courante` | configuration signée et historique (options 3 et 4) : 100 versions, signature HMAC-SHA256 (clé sur le disque de données) portant le numéro de version, version modifiée hors interface refusée au démarrage ; numéro de la dernière version écrite gardé sur le disque de données : versions récentes supprimées ou ancienne version recopiée sous un autre numéro → `retour_arriere` (alerte de l'appli) |
| `socle config-sauver` | avant tout arrêt ou redémarrage (`socle-config-arret.service`) : réglages en service relus, enregistrés s'ils diffèrent de la dernière version, puis version exportée, chiffrée et signée, vers la destination de la sauvegarde de l'appli ; délai borné ; échec = alerte, relevée au démarrage suivant |
| `socle config-verifier` | réglages en service comparés à la dernière version signée, après le démarrage puis toutes les 5 min : une différence lève une alerte, rien n'est enregistré ni corrigé |
| `socle config-ecart` / `config-garder` / `config-remettre` | différences en cours (secrets masqués) ; une personne garde les réglages en service (nouvelle version) ou remet la version signée |
| `socle demarrage-choix` / `demarrage-etat` / `demarrage-alertes` | menu de configuration du démarrage (`socle-config-choix.service`) : versions gardées sur la machine, la dernière présélectionnée et prise après 10 s ; état du menu ; alertes du démarrage |
| `socle distantes-lister` / `distantes-differences ID` / `distantes-reprendre ID` | versions gardées sur la destination de sauvegarde, à la demande d'une personne, une fois la machine démarrée |
| `socle maj-verifier` / `maj-appliquer [--source]` | mise à jour par image (systemd-sysupdate) depuis GitHub ou un dossier local ; source locale (fichiers envoyés, clé USB) : systemd-sysupdate ne contrôle pas une source `regular-file`, chaque fichier de la version est donc copié dans un dossier que seul root écrit et comparé à son empreinte des `SHA256SUMS` signés avant l'écriture (refus au moindre écart, ou si un fichier grossit pendant la copie) ; la copie va sur le disque de données (`socle/maj/`, 0700), plus dans la RAM : sans disque de données elle ne va dans `/run/socle` que si elle y tient avec 256 Mio de marge (place du tmpfs et mémoire disponible), sinon refus avant toute copie ; copie et empreintes téléchargées supprimées à la fin, restes d'une mise à jour interrompue purgés au démarrage et avant la suivante |
| `socle console` / `console-retour` / `console-reprise` / `console-suite` / `console-essai-etat` / `console-essai-confirmer` / `console-valider` / `console-netplan` | console d'administration sur tty1 (voir « Console d'administration ») : menu après connexion ; retour arrière de l'essai réseau (minuterie), reprise tôt au démarrage puis suite après le menu de démarrage, essai en cours et confirmation (root), identité validée et document netplan pour les applis |
| `socle lier-donnees [--forcer]` | lie le disque de données monté à la machine (UUID et empreinte du jeton de liaison sur la partition de configuration) ; `--forcer` : disque remplacé (voir « Démarrage ») |
| `socle config-echec --erreur TEXTE` | l'appli signale qu'elle n'a pas pu produire ou enregistrer sa configuration ; le socle le fait lui-même quand `config-enregistrer` échoue. État gardé (`socle/config-echec.json`), rendu par `config-courante` et `etat` (`echec_enregistrement`), alerte `socle-config-enregistrement` (une par heure au plus tant que l'échec dure), levée au premier enregistrement réussi |
| `socle config-expurger [--forcer]` | historique signé réécrit par le crochet facultatif `SOCLE_CONFIG_EXPURGER` de l'appli (voir « Historique expurgé ») ; lancé au démarrage par `socle-reglages.service`, une fois par révision du crochet |
| `socle basculer <version>` | démarrage unique sur une autre entrée (`systemctl reboot --boot-loader-entry`) |
| `socle voie-decision [--voie V]` | voie qui serait prise pour la mise à jour en attente (`services`, `soft-reboot`, `kexec`, `complet`), raison de chaque voie écartée ; relit l'image, ne change rien |
| `socle maj-activer [--voie V]` / `voie-etat` / `kexec-oublier` | met en service par la voie la plus courte qui est sûre ; progression, coupure mesurée et historique ; oubli d'un échec de `kexec` sur ce matériel (voir « Mise en service sans vrai redémarrage ») |
| `socle redemarrer-complet` | redémarrage par le micrologiciel et le chargeur, sans condition ; un « systemctl reboot » ordinaire deviendrait un kexec ou un soft-reboot si l'un des deux était préparé |
| `socle nettoyage [--motif demande]` | redémarrage « nettoyage » (option 2) : l'appli donne son accord (HA : un nœud après l'autre, réplication à jour), sinon nouvel essai dans 10 min. Remis de 15 min sans déranger l'appli tant qu'une image s'écrit ou est à l'essai. Une image en attente n'est pas essayée par ce redémarrage. Avec `--motif demande` (bouton d'un administrateur) : l'essai n'est pas attendu et l'image en attente est essayée ; pendant l'écriture d'une image, demande refusée tout de suite et jamais remise par le socle ; redémarrage abandonné après l'accord (essai commencé entre-temps, refus de systemd) : rien ne reste préparé, l'appli et l'administrateur sont prévenus |
| `socle reglages [JSON]` | réglages : nettoyage (jour, heure), intégrité (intervalle, redémarrage auto : une fois par jour au plus, seulement pour un écart qui ne vit qu'en mémoire), configuration (sauvegarde avant l'arrêt, rétention, délai de la destination, choix au démarrage et son délai), voies permises (`voies` : `services`, `soft_reboot`, `kexec`) |
| `socle acces-etat` / `acces-ouvrir 1h\|8h\|permanent [--ssh] [--reseaux A,B]` / `acces-fermer` | accès système : shell de root à la console, et SSH si demandé (voir « Accès système ») |
| `socle root-mot-de-passe` / `acces-cles` | mot de passe root et clés SSH, lus sur l'entrée standard ; depuis l'ISO de dépannage, `root-mot-de-passe` écrit sur la machine à dépanner |
| `socle reinitialiser reglages\|donnees` | réinitialise l'appliance au redémarrage suivant (voir « Réinitialiser l'appliance ») |
| `socle etapes [--arret]` / `ssh-parefeu` | suivi du démarrage et de l'arrêt pour l'écran ; port 22 remis après un rechargement du pare-feu |
| `socle reinstaller <disque>` | depuis l'ISO, « Dépanner une machine installée » (option 8) : chargeur et emplacement A réécrits avec les images du support, configuration et données intactes |
| (installation sans question) | une marque (`socle-installation.json` : UUID du support iso9660 + réponses) est écrite sur la partition de configuration ; un support resté inséré devant le disque dans l'ordre de démarrage arrête la machine au lieu de réinstaller en boucle |
| (démarrage par « Dépanner une machine installée ») | présence physique : session root sur le support, mot de passe temporaire affiché à la console (`/etc/issue.d/zz-socle-secours.issue`) ; `socle root-mot-de-passe` redéfinit le mot de passe root oublié de la machine, sans l'ancien : clés SSH et ouverture permanente retirées, journalisé, alerte rouge à son démarrage suivant |

**Confirmation vérifiée par le moteur root** (2026-12-27) : `basculer`, `reinstaller`,
`reinitialiser`, l'ouverture de l'accès système et le mot de passe root appelés en Python par le moteur root de l'appli exigent `confirmation={'machine': <nom de la machine>, 'utilisateur':
<compte>, 'secret': <mot de passe ou code TOTP>, …}`. Le socle compare le nom de la machine puis appelle
`socle.VERIFICATEUR(utilisateur, secret, contexte)`, que l'appli déclare dans son moteur root (lecture par root de sa
base de comptes, sans suivre de lien, anti-rejeu TOTP propre au moteur) ; 5 échecs en 5 min par compte → refus ; sans
vérificateur déclaré → refus. Ainsi la confirmation de l'interface n'est plus vérifiée seulement par le processus du
service : un service compromis qui parle directement au moteur root ne passe plus ces actions. La ligne de commande
root (`socle basculer …`, accès système ouvert) et le dépannage depuis l'ISO (présence physique) passent `socle.CONSOLE`.

### Installateur (ISO)

Chaque disque est montré avec sa taille, son modèle, son numéro de série et ce qu'il contient (partitions, systèmes de fichiers, LVM,
RAID md, ZFS, DRBD, LUKS, Ceph, ou données non reconnues : début, fin et 256 points répartis sur le disque). Au moindre doute, il est tenu pour rempli.
Le support d'installation n'est jamais proposé.

| Disque | En console | Sans question |
|---|---|---|
| vide | proposé | pris (`socle.auto=1` ou réponse de l'appli) ; données sans autre disque vide : partition du disque système |
| rempli | jamais proposé ; effacé seulement s'il est choisi **et** son nom tapé | refusé, sauf désigné **et** `"effacer": true` |
| disque système de la même appli | proposé d'abord, configuration et données **gardées** par défaut (images réécrites) | refusé, sauf `"garder": true` ou `"effacer": true` |
| disque de données de la même appli | proposé d'abord, données **gardées** par défaut, relié à la nouvelle installation | idem |

En console, l'installateur demande aussi le mot de passe root, deux fois et sans écho ; laissé vide, il est défini au premier démarrage. Seule
l'empreinte est écrite. Sans question, il vient du fichier de premier démarrage de l'appli. Système gardé : mot de passe root gardé.

Réponse de `SOCLE_INSTALLATION_AUTO` : `langue`, `systeme`, `donnees` (`"partition"` : sur le disque système), `effacer`, `garder`. Un
disque se désigne par `/dev/disk/by-id/…` ou par son numéro de série exact ; `/dev/sdX` est refusé, il change d'un démarrage à l'autre.
Garder n'est pas possible avec un support plus ancien que la version installée, ni depuis l'ancienne disposition à une image : c'est dit,
et rien n'est écrit.

Le support ne lance ni LVM, ni RAID, ni multipath, ni swap : aucun volume des disques n'est activé d'office. Ce qui tiendrait encore un
disque choisi (groupe LVM, RAID md) est arrêté après l'accord, sur ce disque seulement ; s'il reste tenu, refus avant la première écriture,
sur l'un comme sur l'autre disque. Un groupe LVM, RAID, ZFS ou btrfs réparti sur plusieurs disques est annoncé, avec les autres membres.

Le menu de l'ISO a deux entrées : « Installer » et « Dépanner une machine installée ». La seconde démarre le système depuis le support et
demande quelle machine ouvrir ; rien n'est monté ni réparé avant la réponse. Avec la machine ouverte : session root (mot de passe
temporaire à l'écran), `socle root-mot-de-passe`, `socle reinstaller`, remise d'accès de l'appli. Réponse 0 : console seule, aucun disque ouvert.

Unités : `socle-sain.service`, `socle-integrite.timer` (15 min après le démarrage puis toutes les heures),
`socle-nettoyage.timer` (posé par les réglages), `socle-reglages.service`, `socle-config-arret.service` (sauvegarde
avant l'arrêt), `socle-config-choix.service` (menu du démarrage), `socle-config-alertes.service`, `socle-config-controle.timer`
(comparaison des réglages en service), `socle-installateur.service` (ISO), dépôt
`getty@tty1.service.d/socle-console.conf` (console d'administration à la place d'agetty sur tty1),
`socle-console-reprise.service` et `socle-console-suite.service` (essai réseau de la console au démarrage).
Journaux : journald en RAM, transférés au syslog (`ForwardToSyslog=yes`) ; l'appli règle le serveur distant.

## Configuration signée : clé, échecs, historique expurgé

**Clé de signature** (`socle/config.cle`, 32 octets, root, 0600, sur le disque de données, hors des dossiers
persistants de l'appli donc hors de sa sauvegarde `.kbak`). Elle est créée au **premier enregistrement** et jamais par
une lecture : `config-liste`, `config-courante`, `config-lire` et l'export avant l'arrêt ne la créent pas. Clé absente
alors que des versions existent (disque de données neuf, remplacé ou réinitialisé) : chaque version porte la raison
`cle_absente` au lieu de `signature`, `config-courante` rend `cle_absente: true` (et pas `retour_arriere`), et
`config-lire` dit « clé de signature absente » : rien n'est vérifiable, ce n'est pas une altération constatée, et
l'appli peut le dire tel quel au lieu d'annoncer une configuration modifiée. L'enregistrement suivant recrée la clé,
l'écrit au journal et lève l'alerte `socle-config-cle` : les versions antérieures ne sont plus vérifiables (elles
restent listées, refusées). Raisons d'un refus dans `config-liste` : `cle_absente`, `signature` (fichier modifié hors
de l'interface, ou numéro recopié), `non_signee`, `indisponible` (disque de données absent). La signature protège la
partition de configuration ; elle ne vaut rien contre qui écrit sur le disque de données, où la clé se trouve.

**Enregistrement en échec.** Quand l'appli ne peut pas enregistrer (partition de configuration absente ou pleine,
fichier illisible) ou ne peut même pas produire son fichier (base restaurée invalide, export en erreur : elle appelle
alors `socle config-echec --erreur …`), son état a changé sans nouvelle version signée : au démarrage suivant c'est la
dernière version signée, plus ancienne, qui serait réappliquée. Le socle garde l'échec (`socle/config-echec.json` :
date du premier et du dernier échec, nombre, message réduit à une ligne, dernière version présente), le rend dans
`config-courante` et `etat` (`echec_enregistrement`) et lève l'alerte `socle-config-enregistrement` (niveau danger,
une par heure au plus tant qu'il dure) : l'erreur ne reste plus dans la seule page de l'appli. Le premier
enregistrement réussi (texte inchangé compris) efface l'échec et lève l'alerte.

**Historique expurgé** (crochet facultatif `SOCLE_CONFIG_EXPURGER`). L'historique garde 100 versions ; une valeur que
l'appli a cessé d'y écrire (empreinte de mot de passe, secret) resterait donc lisible dans les anciennes versions
jusqu'à leur rotation. Avec le crochet, `socle config-expurger` passe chaque version à signature valide au filtre de
l'appli (texte sur l'entrée standard, jamais en argument) ; une version dont le texte change est réécrite à sa place
et **resignée** : numéro, date, auteur et motif gardés, champ `expurgee` (date) ajouté à ses métadonnées signées. Les
versions non vérifiables ne sont pas touchées ; sortie vide ou code d'erreur du filtre = version laissée telle
quelle, nouvel essai au démarrage suivant ; la sortie du filtre n'est jamais journalisée. Fait une fois par révision
du filtre (`SOCLE_CONFIG_EXPURGER_REV`, marque `socle/config-expurgee`), borné à 5 min. Coupure pendant la passe : le
nouveau texte et sa signature sont d'abord écrits ensemble dans `gen/<n>.expurge` ; ce journal signé fait foi tant
qu'il existe, et la passe suivante termine la réécriture — une version n'est jamais laissée avec un texte et une
signature qui ne vont pas ensemble. Enregistrement et expurgation ne s'exécutent jamais en même temps. Limite : les blocs libérés de
la partition de configuration (ext4) ne sont pas effacés ; les exports `.kconf` déjà sur la destination ne sont pas
repris (ils ne contiennent que la version en service au moment de l'arrêt).

## Configuration avant l'arrêt et au démarrage

Règle : la configuration est enregistrée à chaque changement fait par une personne et contrôlée à chaque arrêt. Au démarrage, les réglages
en service doivent être ceux de la dernière version signée ; s'ils diffèrent, c'est une anomalie : elle est montrée, jamais corrigée ni
enregistrée d'office.

**Avant l'arrêt.** Tout arrêt ou redémarrage (demandé, « nettoyage » planifié, mise à jour, nœud HA, `systemctl reboot` d'une session root)
passe par `shutdown.target`. `socle-config-arret.service` utilise le mécanisme standard de systemd : service `Type=oneshot` resté actif
(`RemainAfterExit=yes`) dont l'action est `ExecStop=`. systemd arrête les unités dans l'ordre inverse du démarrage (`systemd.unit(5)`,
`Before=`/`After=`) ; ordonné `After=network.target` (`systemd.special(7)` : une unité ordonnée après `network.target` est arrêtée avant le
réseau) et `RequiresMountsFor=` sur la partition de configuration et le disque de données, il s'exécute réseau en place et disques montés.
Les services de l'appli sont ordonnés `After=socle-config-arret.service` : arrêtés avant, ils ne changent plus rien après la dernière
lecture (contrôlé à la construction de l'image de l'appli). `socle config-sauver` :
1. relit les réglages en service par le crochet `SOCLE_CONFIG_REELLE` de l'appli (30 s au plus, interface arrêtée, plantée ou non) et les
   enregistre s'ils diffèrent de la dernière version (`motif` : « arrêt : réglages changés depuis la version N : … ») ;
2. exporte la dernière version à signature valide : fichier `<app>-<hôte>-<AAAAMMJJ-HHMMSS>-c<N>.kconf` = `SOCLECONF1`, en-tête JSON lisible
   (appli, machine, date de l'export, méta de la version et sa signature HMAC) puis texte **chiffré AES-256-GCM**, en-tête en données
   associées ; clé dérivée de la clé de signature de la configuration (disque de données) : seule la machine qui garde ce disque relit ses
   exports, personne ne les fabrique ;
3. l'envoie par le crochet `SOCLE_CONFIG_DESTINATION` de l'appli, qui garde la destination de la sauvegarde de l'appli (SMB / NFS / SFTP) et
   son mot de passe chiffré ; garde les `retention` derniers exports de la machine (30 par défaut), jamais ceux d'une autre machine ;
4. **délai borné** (réglage `delai_envoi_s`, 10 à 120 s, 60 par défaut ; groupe de processus du crochet tué à l'échéance) puis
   `TimeoutStopSec=190` de l'unité ; `ExecStop=-…` et code de sortie toujours 0 : **l'arrêt n'est jamais bloqué**. Réglages non lus,
   destination muette ou en panne : alerte `socle-config-arret` (niveau `danger`), marque `socle/config-arret.json` sur le disque de données,
   alerte relevée de nouveau au démarrage suivant (celle de l'arrêt a pu ne pas arriver). Aucune destination réglée (code 69) : versions
   locales seulement, pas d'alerte.

**Menu du démarrage** (`socle-config-choix.service`), sur l'écran de la machine et le port série, avant que quoi que ce soit n'applique la
configuration et avant le réseau : les versions gardées sur la machine, avec date, heure, auteur et motif, la dernière présélectionnée.
Sans réponse en `delai_choix_s` (10 s par défaut, 0 = pas de menu), la dernière est prise. Une version plus ancienne choisie par son numéro
devient la dernière version signée (`motif` : « choix au démarrage : version N du … ») et s'applique dans ce même démarrage, sans
redémarrage. Une version à signature fausse n'est jamais proposée. Pas de menu après un `kexec` ou un soft-reboot, ni en dépannage. Aucun
démarrage sans personne ne crée de version, sauf la toute première mise en service.

**Retour à une ancienne configuration** : au menu du démarrage, depuis la destination de sauvegarde ou depuis l'interface de l'appli, un
compte, un accès ou un secret retiré depuis reste retiré. Avant de signer, `config_revenir` donne au crochet `SOCLE_CONFIG_REVENIR` la
version en service et l'ancienne ; il rend le texte à signer, relu ensuite par l'appli (`SOCLE_CONSOLE lire`). Le menu et la page montrent les
différences de ce texte-là. Crochet en erreur, refus, texte invalide ou 30 s passées : rien n'est signé, la dernière version reste, le
démarrage continue, la raison est à l'écran et dans l'alerte `socle-config-choix`. Sans aucune version vérifiable en service (disque de
données neuf, versions illisibles), il n'y a rien à comparer : la copie que quelqu'un a choisie est reprise entière, avec une alerte qui
demande de revoir les comptes.

**Comparaison** (`socle-config-controle.service` et `.timer`) : 30 s après la fin du démarrage, puis toutes les 5 min, les réglages en
service (`SOCLE_CONFIG_REELLE`) sont comparés à la dernière version signée. Une différence qui dure lève l'alerte `socle-config-ecart`
(niveau `danger`) qui nomme chaque réglage, sa valeur enregistrée et sa valeur en service, **secrets masqués** (tout ce qui est sous une clé
sensible, blocs PEM et identifiants d'URL remplacés par une empreinte). Rien n'est enregistré ni corrigé : une personne garde les réglages en
service ou remet la version signée, dans l'interface ou à la console. Réglages illisibles : alerte `socle-config-controle`. Seule exception :
une nouvelle version de l'appli qui ajoute ou retire des champs sans changer aucune valeur est enregistrée une fois (« format de la version … »).

**Versions de la destination** : copie de sauvegarde seulement, absentes du menu du démarrage. L'interface de l'appli et la console les
listent, montrent les différences et les reprennent après confirmation revérifiée par root ; exports de 5 Mio au plus, noms datés dans le
futur écartés, signature et date vérifiées, sinon refusés.

**Comparaison avec d'autres produits** : Junos garde une configuration de secours à côté de la
configuration validée, et signale un démarrage qui n'a pas pu l'appliquer
([Junos](https://www.juniper.net/documentation/us/en/software/junos/junos-install-upgrade/topics/topic-map/rescue-and-recovery-config-file.html)) ;
Cisco IOS demande d'enregistrer au `reload` une configuration modifiée
([reload](https://www.cisco.com/E-Learning/bulk/public/tac/cim/cib/using_cisco_ios_software/cmdrefs/reload.htm)). Ici l'enregistrement à
l'arrêt est fait sans question, et la comparaison est aussi faite après le démarrage. Délai et entrée par défaut du menu : même
principe que [systemd-boot](https://www.freedesktop.org/software/systemd/man/latest/systemd-boot.html).

**Sécurité.** Exports chiffrés et authentifiés (AES-256-GCM) puis signature HMAC de la version revérifiée : un fichier
modifié, venu d'une autre machine ou d'une autre appli, ou dont le nom ne correspond pas au contenu signé est refusé
(destination NFS v3 sans authentification du serveur comprise). La destination est authentifiée par le crochet de
l'appli (SMB : compte et mot de passe ; SFTP : mot de passe et clé d'hôte retenue ou épinglée). Journal et alertes :
noms de fichiers, numéros et dates seulement ; sortie d'erreur du crochet réduite à une ligne, valeurs `password=`,
`token=`… masquées.

**Limite (voulue, à connaître)** : les exports ne servent qu'à la machine qui garde son **disque de données** (clé de
signature `socle/config.cle`). Disque de données perdu ou remplacé = nouvelle clé : tous les exports de la destination
sont refusés ; la reprise après sinistre passe alors par le `.kbak` de l'appli. Les exports couvrent la perte ou le
retour arrière de la partition de configuration (disque système réinstallé, partition altérée).

## Écrans

Du démarrage à l'arrêt, l'écran de la machine montre le logo, le nom et la couleur de l'appli, sans ligne de code. Aucun fichier non signé
n'est affiché : les images viennent de l'image de l'appli, vérifiée.

- **Démarrage et arrêt** : [plymouth](https://wiki.freedesktop.org/Software/Plymouth/Scripts), thème `ecran/theme`. L'initramfs est commun à
  toutes les applis : l'écran commence quand l'image de l'appli est vérifiée et montée. Échap montre les messages.
- **Barre d'avancement** : elle suit les étapes réelles lues dans systemd (`bin/socle_etapes.py`), jamais une minuterie : vérification du
  système, disque de données, configuration, réseau, services, prêt. Le nom de l'étape est sous le nom de l'appli. 100 % seulement quand le
  contrôle de santé de l'appli réussit. Service en échec, ou aucun changement pendant 90 s : la barre s'arrête, la console dit l'étape et la
  cause en une phrase, puis les dernières lignes du journal. Même barre à l'arrêt et pour une mise à jour.
- **Accueil, menus et erreurs** : dessinés par `bin/socle_ecran.py` dans le tampon d'image du noyau (`/dev/fb0`). Sans carte utilisable
  (port série, 16 couleurs) : écran texte. En cas de plantage : écran texte au passage suivant, puis invite habituelle. Le démarrage n'attend jamais
  l'écran.
- **Port série** : menus en texte ; le menu de configuration du démarrage est présenté sur l'écran et sur le port série en même temps.
- **Poids** : plymouth et ses bibliothèques, 8,4 Mio installés, dont 6,7 Mio pour `xkb-data` ; polices et images du socle, 0,2 Mio.
  Caractères Inter (OFL 1.1) et DejaVu Sans Mono, licences dans `ecran/licences/`.

## Accès système

Un seul compte (**root**), un mot de passe propre à la machine, une durée, un journal (`bin/socle_acces.py`). Modèle : [accès au shell et à
SSH d'ESXi](https://docs.vmware.com/en/VMware-vSphere/8.0/vsphere-security/GUID-12E27BF3-3769-4665-8769-DA76C2BC9FFE.html), fermés par défaut
et ouverts pour une durée.

| | Fermé (par défaut) | Ouvert |
|---|---|---|
| Menu de la console par `root` | oui | oui |
| Shell à la console | non | oui |
| SSH, port 22 | arrêté, port fermé | seulement si demandé |

- **Mot de passe root** : 12 à 256 caractères, aucune valeur commune ni par défaut ; défini à l'installation, dans le fichier de premier
  démarrage ou dans l'interface. Seule l'empreinte (yescrypt) est gardée, sur la partition de configuration ; elle n'est ni exportée, ni
  présente dans `/etc/shadow` tant que l'accès est fermé. L'interface web n'accepte pas root. Oubli : l'administrateur le change depuis
  l'interface ou la console ; sinon, ISO, « Dépanner une machine installée », `socle root-mot-de-passe`.
- **Durée** : 1 h, 8 h, ou jusqu'à désactivation (reprise après un redémarrage). Fin de la durée : plus de nouvelle connexion, les sessions
  ouvertes se terminent d'elles-mêmes. Fermeture demandée : elles sont coupées.
- **SSH** : clés publiques (ed25519, ecdsa, rsa d'au moins 3072 bits, sans option) ou mot de passe root ; réseaux autorisés facultatifs ; ni
  redirection de port, ni agent, ni X11 ; pénalités par adresse après des échecs. Clé d'hôte propre à la machine, créée au premier usage et
  gardée sur le disque de données. Le port 22 est ouvert dans les chaînes d'entrée de nftables en place, et remis après un rechargement.
- **Signalé** : bandeau à la console, alerte et journal d'audit à l'ouverture et à la fermeture ; commandes de root journalisées
  (`pam_tty_audit`) et envoyées au syslog. Un accès ouvert depuis le démarrage écarte les voies courtes de mise à jour.
- Ce qui est changé à la main dans le système disparaît au redémarrage ; c'est dit à chaque connexion.

## Réinitialiser l'appliance

| Choix | Effacé | Gardé |
|---|---|---|
| Réglages d'usine | configuration signée, comptes, mot de passe root, clés SSH | données de l'appli ; anciennes versions signées dans `avant-reinit/` |
| Réglages et données | en plus, les dossiers `SOCLE_PERSISTE` de l'appli | disques de stockage, jamais touchés |

La configuration est d'abord sauvegardée ; l'appli peut refuser (`SOCLE_REINITIALISER pret`). L'effacement se fait au démarrage suivant, avant
l'appli, sans suivre un lien ni entrer dans un volume monté ; interrompu, il reprend. La machine revient à son premier démarrage, avec une
alerte qui dit qui l'a demandé.

## Console d'administration (tty1)

Après connexion à la console, un menu propose les réglages courants : adresse IP, nom, DNS, heure.

**Principe** : sur la console de la VM ou du serveur, tty1 n'affiche plus l'invite `login:`
mais un écran d'accueil (appli, version, nom de la machine, adresse de l'interface web, bannière de l'appli
`/etc/issue.d/<appli>.issue` — ports, empreinte du certificat, code d'enrôlement —, essai réseau ou accès système en cours) ; Entrée → connexion avec **root** (mot de passe root de la machine, vérifié par le socle) ou
le **compte administrateur de l'appli** (mot de passe, ou code selon l'appli), vérifié par l'appli elle-même (crochet `SOCLE_CONSOLE verifier`, secret passé sur l'entrée standard, jamais en
argument ; 5 échecs en 5 min par compte et 15 tous comptes confondus → refus, compteur gardé dans `/run/socle` :
une relance de getty ne le remet pas à zéro). Puis le menu :

| Entrée | Effet |
|---|---|
| Réseau | par carte : DHCP, adresse fixe IPv4/préfixe ou aucune ; VLAN 802.1Q sur une carte ; passerelle par défaut ; DNS (3 au plus). Un agrégat, un pont ou un VLAN y figure s'il est déclaré dans la configuration en service **et** présent sur la machine ; jamais de nom saisi librement |
| Nom de la machine | nom (minuscules, chiffres, « - ») et domaine de recherche |
| Heure | serveurs NTP (8 au plus) et fuseau horaire (contrôlé dans `/usr/share/zoneinfo`) |
| Test réseau | ping (iputils-ping de l'image) vers la passerelle ou une cible, résolution DNS (`getent ahosts`) |
| Adresse de l'interface web | adresses IPv4 de la machine selon `SOCLE_CONSOLE_URL` |
| Accès système | ouvrir (console, ou console et SSH ; 1 h, 8 h ou jusqu'à désactivation ; réseaux autorisés) ou fermer |
| Mot de passe root | défini ou changé, saisi deux fois ; l'ancien n'est pas demandé |
| Réinitialiser l'accès administrateur | `reset-admin` de l'appli (crochet), après saisie du nom de la machine ; nouveau code d'enrôlement affiché comme aujourd'hui sur la console |
| Redémarrer ou éteindre | confirmation (nom de la machine rappelé) ; `systemctl reboot/poweroff`, donc configuration sauvegardée avant l'arrêt |
| Réinitialiser l'appliance | réglages d'usine, données gardées ou effacées ; mot de passe redemandé et nom de la machine retapé |
| Shell | **seulement quand l'accès système est ouvert** : passe la main à `login` pour root (commandes journalisées) ; sinon l'entrée n'existe pas et le menu n'ouvre jamais de shell (Ctrl-C, Ctrl-Z, Ctrl-\ sont de simples touches) |
| Langue | français / anglais ; langue de départ : `SOCLE_LANGUE`, sinon `langue` renvoyée par le crochet `lire`, sinon `LANG` de `/etc/default/locale`, sinon français |

Déconnexion après 10 min sans touche (`console.inactivite_min`) ; « Se déconnecter » ou inactivité = fin du
processus, getty relance l'écran d'accueil.

**Pas de voie parallèle.** Le socle ne connaît pas le format de la configuration de l'appli : il travaille sur une
**identité système neutre** (`hostname`, `domaine`, `ntp`, `fuseau`, `interfaces` = `[{carte, vlan, mode
(dhcp|statique|aucune), adresse}]`, `passerelle`, `dns`). Le crochet `lire CONFIG` de l'appli la tire de sa version
signée en service ; le crochet `ecrire CONFIG IDENTITE NETPLAN SORTIE` écrit la configuration complète modifiée
(le reste inchangé) ; le socle la **relit** par `lire` et refuse si elle ne porte pas exactement l'identité validée
(une carte, un VLAN ou un DNS ignoré par l'appli). Le socle l'enregistre en **nouvelle version signée** (`config_enregistrer`, historique, auteur
`console (<compte>)`, motif = liste des changements), puis l'applique comme le choix au démarrage : crochet
`SOCLE_CONFIG_APPLIQUER` (à chaud), sinon redémarrage après `boot-complete.target` (annoncé à l'écran avant de
confirmer). L'appli garde son propre rendu réseau (netplan pour kstore, fichiers systemd-networkd pour les autres) ;
le socle lui passe aussi le document **netplan** de l'identité (`renderer: networkd`), qu'elle peut reprendre tel quel
(`socle console-netplan FICHIER` le donne aussi en ligne de commande).

**Validé avant application** : nom (RFC 1123, minuscules), domaine, NTP (nom ou adresse, jamais d'option), fuseau
existant, carte présente sur la machine, VLAN 1 à 4094, pas de doublon carte + VLAN, adresse IPv4 avec préfixe 8 à 32
(ni adresse du réseau, ni de diffusion, ni boucle locale, multidiffusion, lien local, réservée), réseaux qui ne se
chevauchent pas, au moins une carte en DHCP ou en adresse fixe, passerelle dans le réseau d'une adresse fixe et
différente des adresses de la machine, DNS = adresses IP (3 au plus). Messages en français et en anglais. Si
`netplan` est dans l'image, le document est aussi passé à `netplan generate` dans une racine jetable. Puis
l'appli valide sa configuration (refus = une ligne de raison affichée, rien d'enregistré). Écran de confirmation :
changements (avant → après), mode d'application, durée de l'essai, aperçu netplan.

**Essai réseau et retour arrière automatique** (comme `commit confirmed` / `reload in` des switchs). Tout changement
des cartes, VLAN, adresses ou passerelle est un **essai** (marque `socle/console-essai.json` sur le disque de données,
sous un verrou commun avec la confirmation, le retour et le choix au démarrage) :
1. marque écrite *avant* la nouvelle version (version d'avant et son empreinte) ; coupure juste après
   l'enregistrement : rattrapée au démarrage ;
2. nouvelle version signée enregistrée ; minuterie systemd transitoire `socle-console-retour-<version>` armée **avant**
   l'application (délai + 150 s : console tuée ou bloquée pendant l'application, le retour se fait quand même) ; version
   appliquée ; minuterie réarmée pour le délai réglé (`console.delai_confirmation_s`, 120 s par défaut, 30 à
   600) : tout le délai reste pour vérifier ; **indépendante du menu** (menu fermé, console débranchée : le retour se
   fait quand même) ; minuterie non créée par systemd → retour immédiat ; échéance dépassée de 30 s sans retour
   (minuterie perdue) → retour fait par la console. **L'appli ne relance jamais `getty@tty1`** (la console y tourne) :
   `agetty --reload` suffit, la console relit la bannière toutes les 5 s ;
3. l'écran d'essai montre le compte à rebours, l'adresse web à essayer depuis son poste et si la passerelle répond ;
   `C` confirme, `A` annule tout de suite ; la page web de l'appli peut aussi confirmer (`essai_confirmer`, confirmation
   revérifiée par root, ce qui prouve en plus que l'interface répond avec le nouveau réseau) ;
4. sans confirmation : la version d'avant (signature et empreinte revérifiées) est enregistrée en **nouvelle version**
   (motif « retour arrière de l'essai réseau (…) : version N reprise », rien n'est effacé de l'historique) et
   réappliquée, verrou gardé jusqu'au bout ; alerte `socle-console-reseau` ; retour en échec (partition de
   configuration, disque plein) : alerte `danger`, marque gardée, nouvel essai du retour dans 60 s ;
5. redémarrage pendant l'essai : `socle-console-reprise.service`, **tôt au démarrage (avant `sysinit.target`)**,
   réenregistre la version d'avant sans l'appliquer, pour que l'unité de configuration de l'appli démarre directement
   dessus (l'appli ordonne son unité `After=socle-console-reprise.service`) ; `socle-console-suite.service` (après
   `multi-user.target` et le menu de démarrage) l'applique par le crochet et lève l'alerte ;
6. appli sans application à chaud : essai appliqué par redémarrage ; le délai de confirmation repart dans
   `socle-console-suite.service`, après le menu de démarrage (la console est alors disponible), jamais pendant ;
7. configuration changée entre-temps par la page web ou par un choix au démarrage : pas de retour à l'aveugle,
   alerte `danger` ; version d'avant ou marque illisible : pas de retour, alerte. Un seul essai à la fois ; un essai
   dans un autre état qu'« essai » s'annule depuis le menu. DNS, nom, NTP et fuseau s'appliquent sans essai (ils ne
   coupent pas l'accès).

**Journal d'audit** : chaque connexion (réussie ou refusée), changement (version, liste des changements, essai,
résultat), confirmation, retour arrière, accès système, réinitialisation, reset-admin, shell, redémarrage et arrêt → syslog (`authpriv`,
renvoyé au syslog distant) et `socle/console-audit.jsonl` sur le disque de données (2000 lignes). Jamais de mot de
passe, de code ni de sortie de `reset-admin` dans le journal.

**Image** : écran graphique du socle (voir « Écrans »), sinon `curses` de la bibliothèque standard (`libpython3-stdlib` + `libncursesw6`, déjà tirés par
`python3`) : **aucun paquet ajouté** ; `whiptail` / `dialog` ne sont dans aucune image et n'ont pas été ajoutés.
`integrer.sh` contrôle `import curses` dans la racine. Le test ping demande `iputils-ping` (présent dans les images
des applis qui l'installent ; sinon l'écran le dit).

**Sans intégration** (pas de crochet `SOCLE_CONSOLE`, réglage `console.actif` faux), en dépannage et dans
l'installateur : `socle console` lance l'agetty habituel (bannière `/etc/issue` et procédure de secours inchangées).

**Pour l'appli** (crochet `SOCLE_CONSOLE`, un seul programme, sous-commandes) :

| Sous-commande | Entrée | Sortie / code |
|---|---|---|
| `verifier` | utilisateur et secret sur l'entrée standard (une ligne chacun) | 0 = accepté (compte administrateur, TOTP si l'appli l'exige), autre = refus |
| `lire CONFIG` | chemin de la version signée en service | identité JSON sur la sortie (+ `langue` facultative : `fr` / `en`) |
| `ecrire CONFIG IDENTITE NETPLAN SORTIE` | configuration en service, identité validée (JSON), document netplan | configuration complète écrite dans SORTIE, code 0 ; refus = code ≠ 0 + une ligne de raison (sans secret) |
| `reset-admin` | — | procédure de secours existante (`<appli>-ctl reset-admin`) |

Python (moteur root, page web) : `essai_etat()`, `essai_confirmer(confirmation)`. Unité de configuration de l'appli
(`Before=sysinit.target`) : ajouter `After=socle-console-reprise.service`. Sans crochet `SOCLE_CONFIG_APPLIQUER`,
chaque changement de la console redémarre la machine (annoncé avant de confirmer).

## Adopter le socle (une appli)

1. **Copier** `socle-immuable/` dans le dépôt de l'appli (ex. `packaging/socle-immuable/`), le resynchroniser à chaque
   évolution du socle : `rsync -a --delete --exclude .git ../socle-immuable/ packaging/socle-immuable/`.
2. **Écrire `app.conf`** (affectations simples, lues par l'initramfs et analysées sans exécution par `socle.py`) :

   | Variable | Exemple (kstore) | Rôle |
   |---|---|---|
   | `SOCLE_APP` / `SOCLE_LABEL` / `SOCLE_VERSION` | `kstore` / `KSTORE` / `1.8.0` | noms des fichiers et partitions |
   | `SOCLE_GITHUB` | `komavil/kstore` | releases (mises à jour, attestation) |
   | `SOCLE_PERSISTE` | `/etc/kstore /var/lib/kstore …` | dossiers gardés sur le disque de données |
   | `SOCLE_FICHIERS` | `/etc/machine-id /etc/ssh/ssh_host_ed25519_key …` | fichiers d'identité |
   | `SOCLE_SAIN` | `/usr/sbin/kstore-ctl socle-sain` | santé de l'appli (code 0 = saine) |
   | `SOCLE_SAIN_ATTENTE_COURTE` | `90` | secondes laissées à l'appli après une mise en service sans redémarrage complet (90 à 180, défaut 120) |
   | `SOCLE_PROGRES` | `/run/kyslog/demarrage` | fichier où l'appli écrit son avancement pendant un démarrage long (facultatif) |
   | `SOCLE_ALERTE` | `/usr/sbin/kstore-ctl socle-alerte` | alertes : `<code> <niveau> <message>` (niveau `ok` = levée) |
   | `SOCLE_NETTOYAGE_PRET` | `/usr/sbin/kstore-ctl socle-nettoyage-pret` | accord du « nettoyage », appelé `MOTIF REPRISE` (`planifie`, `integrite`, `demande` ; nombre de fois où l'appli a déjà répondu « plus tard ») : 0 = oui, 75 = plus tard. Accord donné puis redémarrage abandonné : `SOCLE_VOIE_PRETE apres nettoyage annulee`, sauf si une mise en service ou un arrêt a pris la main |
   | `SOCLE_VOIES` | `"services soft-reboot kexec"` | (facultatif) voies courtes que l'appli permet ; absent : toujours un redémarrage complet |
   | `SOCLE_SERVICES` | `"kyslog.service kyslog-socle.service"` | le service principal d'abord (celui dont l'échec définitif condamne la version) ; unités arrêtées puis relancées par la voie `services` (celles qui étaient actives) ; toutes celles qui exécutent du code de l'image de l'appli. Chacune doit exister dans une des deux images (contrôlé à la construction) ; un service en échec (travail planifié `oneshot` à part), ou aucun en marche : autre voie. Travail planifié en cours : arrêté puis relancé sans attendre sa fin ; l'appli qui ne veut pas le couper répond 75 à `verifier` |
   | `SOCLE_VOIE_PRETE` | `/usr/sbin/kyslog-ctl socle-voie` | **obligatoire pour toute voie courte** ; appelé `verifier VOIE`, `avant VOIE`, `apres VOIE RESULTAT` : 0 = oui, 75 = plus tard (rien n'est fait, pas même un redémarrage), autre = pas cette voie ; `verifier` ne change rien ; `avant` laisse l'appli prête aussi pour un redémarrage complet. `apres nettoyage annulee` (depuis 0.0.3) : le « nettoyage » accordé n'aura pas lieu, rouvrir tout de suite ; un crochet qui ne connaît pas ce mot le refuse sans effet et la pause de l'appli expire seule |
   | `SOCLE_COMPLET_DEPUIS` | `1.7.2` | (facultatif, socle 0.0.3) version qui exige un redémarrage complet de toute machine plus ancienne qu'elle |
   | `SOCLE_A_CHAUD` | `/usr/libexec/kyslog` | (facultatif) dossiers de plus que la voie `services` peut remplacer, sous `/usr/lib`, `/usr/libexec` ou `/usr/share` |
   | `SOCLE_INSTALLATION_QUESTIONS` / `SOCLE_INSTALLATION_AUTO` | `kstore-ctl socle-installation(-auto)` | questions de l'installateur ISO (`SOCLE_DONNEES_GARDEES=1` : le disque de données est gardé, ne pas remplacer ce qui s'y trouve) / installation sans question (réponse JSON, voir « Installateur ») |
   | `SOCLE_REINITIALISER` | `/usr/sbin/kstore-ctl socle-reinitialiser` | **obligatoire** ; `pret reglages\|donnees` : 0 = possible, sinon refus et raison sur la sortie d'erreur (nœud actif d'un cluster, synchronisation) ; `appliquer reglages\|donnees` : au démarrage suivant, avant les services de l'appli. `reglages` : l'appli efface ses réglages, garde ses données. Jamais un disque de stockage |
   | `SOCLE_COULEUR` | `"#3fa7ba"` | **obligatoire** ; couleur de l'appli à l'écran (contraste du texte calculé) ; quatre images avec elle, dans `/usr/share/plymouth/themes/socle/` : `demarrage.png`, `accueil.png`, `nom.png`, `couleur.png` (`outils/ecran-appli.py`) |
   | `SOCLE_CONFIG_DESTINATION` | `/usr/sbin/kstore-ctl socle-config-destination` | **obligatoire** ; destination des configurations (celle de la sauvegarde de l'appli) : `envoyer FICHIER NOM`, `lister` (un nom par ligne), `recuperer NOM FICHIER TAILLE_MAX` (refuser au-delà), `supprimer NOM` ; code 0 = fait, 69 = aucune destination réglée, autre = panne ; jamais de secret sur la sortie ; doit marcher service de l'appli arrêté (appelé à l'arrêt) ; délai du socle respecté (groupe de processus tué à l'échéance) |
   | `SOCLE_SCEAUX` | `acces` | (facultatif) sceaux tenus à jour par cette image d'appli ; sans `acces`, le socle retire ce sceau au démarrage (voir « État scellé ») |
   | `SOCLE_CONFIG_EXPURGER` | `/usr/sbin/kstore-ctl socle-config-expurger` | (facultatif) filtre de l'historique signé : texte d'une version sur l'entrée standard, texte sans les valeurs à retirer sur la sortie, code 0 ; `SOCLE_CONFIG_EXPURGER_REV` (défaut `1`) : à augmenter quand le filtre change, pour le repasser |
   | `SOCLE_CONFIG_APPLIQUER` | `/usr/sbin/kstore-ctl config-appliquer` | **obligatoire** ; applique à chaud une version signée (chemin du fichier en argument, 0 = fait) ; en échec : redémarrage |
   | `SOCLE_CONFIG_REVENIR` | `/usr/sbin/kstore-ctl socle-config-revenir` | **obligatoire** ; `ACTUELLE ANCIENNE SORTIE` (fichiers de root en RAM, SORTIE absente au départ) : écrit dans SORTIE la configuration à signer pour un retour à ANCIENNE, sans rendre un accès retiré depuis ; 30 s au plus ; autre code que 0 = refus, raison sur la sortie d'erreur. Jamais appelé sans version en service |
   | `SOCLE_CONFIG_REELLE` | `/usr/sbin/kstore-ctl socle-config-reelle` | **obligatoire** ; réglages en service, sur la sortie standard, au format exact d'une version signée (mêmes octets si rien n'a changé) ; lancé en root, service de l'appli arrêté ou non, 30 s au plus. Une lecture ratée = code différent de 0 et motif sur la sortie d'erreur, jamais un texte incomplet. Ni rôle, ni état, ni date. `socle.identite_en_service()` rend nom, domaine, NTP, fuseau et cartes |
   | (Python, moteur root) `socle.VERIFICATEUR` | `fonction(utilisateur, secret, contexte) -> bool` | confirmation de basculer / accès système / réinitialiser / réinstaller revérifiée par root (obligatoire : refus sinon) |
   | `SOCLE_CONSOLE` | `/usr/sbin/kstore-ctl socle-console` | console d'administration sur tty1 : `verifier`, `lire`, `ecrire`, `reset-admin` (voir « Console d'administration ») ; **obligatoire** |
   | `SOCLE_COUPURE` | `/usr/sbin/kstore-ctl coupure` | **obligatoire** ; coupure automatique de l'interface d'administration (ksocle 0.5.0) : `etat` (JSON `{coupee, depuis, declencheurs}` ; code ≠ 0 = état inconnu, bandeau d'alerte) et `retablir --qui QUI` (code 0 = remise en service) ; tant que l'interface est coupée : bandeau à la console, question « Remettre l'interface d'administration en service ? (o/N) » à chaque connexion, entrée de menu `C` ; audit de la console |
   | `SOCLE_CONSOLE_URL` | `https://{ip}/` | (facultatif) adresse de l'interface web affichée à la console (`{ip}` remplacé) |
   | `SOCLE_LANGUE` | `fr` | (facultatif) langue de la console (`fr` / `en`) |
   | `SOCLE_CMDLINE` | | options du noyau en plus |
3. **Construire** la racine de l'appli (mmdebstrap Debian 13) avec les paquets `cryptsetup-bin systemd-boot
   systemd-boot-efi systemd-ukify systemd-container dosfstools fdisk e2fsprogs gpgv gpg auditd audispd-plugins
   initramfs-tools busybox python3 python3-cryptography`, les micrologiciels et le microcode pour le matériel physique
   (sources avec le composant `non-free-firmware`) `firmware-linux-free firmware-realtek firmware-bnx2 firmware-bnx2x
   firmware-qlogic firmware-misc-nonfree firmware-intel-misc intel-microcode amd64-microcode` (présence et
   `/usr/share/doc/<paquet>/copyright` contrôlés en fin de construction, licences jamais supprimées ; l'appli reste
   AGPL-3.0-or-later), puis `construction/integrer.sh <racine> app.conf <cle-publique.gpg>`,
   `update-initramfs -u` dans la racine, `construction/construire.sh artefacts`, signature de `SHA256SUMS`
   (`gpg --detach-sign`, clé de l'éditeur hors dépôt), `construction/construire.sh disques`.
4. **Configuration au démarrage** : une unité de l'appli (`Before=sysinit.target`) lit `socle config-courante` et
   réapplique le fichier (réseau, comptes, services) de façon idempotente ; l'appli enregistre une nouvelle version
   signée après chaque changement fait dans son interface (`socle config-enregistrer`).
5. **Interface** : page « Système immuable » (état, intégrité, attestation, mise à jour, nettoyage, accès système, dépannage), historique de
   configuration, écart en cours (`config_ecart()` : garder ou remettre) et versions de la destination (`distantes_*`) ; réglages des sections
   `configuration` et `console`.
6. **Publier** les fichiers de mise à jour sur la release : `SHA256SUMS`, `SHA256SUMS.gpg`, `<app>_<v>_<uuid>.root.raw`,
   `<app>_<v>_<uuid>.verity.raw`, `<app>_<v>.efi`.
7. **Essayer en réel** (compromission, image altérée, A→B puis échec, configuration, données, secours) et noter
   chaque essai (plateforme + version, OS + version, réussi ou non).

### Clé de publication (signature des `SHA256SUMS`)

Une clé gpg **par appli** (une clé compromise ne touche qu'une appli), **hors du dépôt** (`~/.local/share/<appli>-signing/`,
0700, sur la machine de construction), utilisée par `build-immuable.sh` ; seule la clé publique est dans l'image
(`/usr/lib/systemd/import-pubring.gpg`). Choix connus, à ne pas prendre pour des oublis :
- **sans phrase de passe** : la construction est non interactive ; la protection est celle du compte et du disque de
  la machine de construction. Une clé avec phrase de passe (ou sur jeton matériel) demande une construction lancée à
  la main : décision de l'éditeur, pas du socle ;
- **sans date d'expiration** : une image en service ne peut recevoir une nouvelle clé publique que par une mise à
  jour signée avec l'ancienne ; une clé expirée bloquerait donc toute mise à jour des machines qui ont sauté une
  version. Rotation = nouvelle clé publique ajoutée au trousseau d'une version signée par l'ancienne, puis ancienne
  retirée une version plus tard ;
- **copie de secours** : hors ligne et chiffrée, à refaire à chaque nouvelle clé (une clé perdue = plus aucune mise à
  jour par image pour cette appli, réinstallation obligatoire). Procédure du workspace :
  `docs/sauvegarde-cles-publication.txt`.

### `gpg` obligatoire dans l'image (2026-12-27)

`systemd-pull`, que `systemd-sysupdate` appelle pour une source URL (release GitHub, miroir HTTPS), vérifie
`SHA256SUMS.gpg` en lançant `gpg2` puis `gpg`, **jamais `gpgv`** (systemd v257, `src/import/pull-common.c`). Les images
construites jusqu'au 2026-12-27 ne contenaient que `gpgv` : toute mise à jour par URL échouait avec « DOWNLOAD INVALID:
Signature verification failed » (signature pourtant bonne). Correctif : paquet `gpg` dans la racine ; `integrer.sh`
refuse une racine sans `gpg` ni `gpgv` ; `construire.sh disques` commence par monter l'image système (squashfs + couche
en RAM) et y lance `gpg` avec les options de systemd-pull sur `SHA256SUMS.gpg` : refus = construction arrêtée.

Une machine déjà installée avec une image sans `gpg` ne peut pas faire sa **première** mise à jour vers une image
corrigée depuis GitHub : elle passe par une source locale (fichiers envoyés par l'interface ou clé USB), où `socle.py`
vérifie lui-même la signature avec `gpgv` puis l'empreinte de chaque fichier (`_copie_verifiee`) avant l'écriture ;
les mises à jour suivantes peuvent venir de GitHub.

## Deux images : socle et appli

Une appliance est faite de deux images signées, superposées au démarrage. État (2026-12-29) : socle 0.0.1 construit et
essayé avec kyslog 1.7.1, sur QEMU / KVM et VMware ; **non publié**. Le code de la branche est celui du socle 0.0.2, pas
encore construit. Matrice : `outils/banc-deux-images.py`, 25 cas
réussis. Tailles : mise à jour du socle 389 Mo (toutes les applis), de kyslog 11,1 Mo ; construction du socle : environ
3 min 30 et 1,3 Go de disque ; mémoire au repos avec kyslog : environ 500 Mio.

| Image | Contenu | Signée par | Version |
|---|---|---|---|
| **Socle** | Debian 13, noyau, initramfs / UKI, systemd, Python et ses paquets communs, démarrage vérifié, mises à jour, accès système, écrans | clé du socle (`SHA256SUMS.gpg`) | commune à toutes les appliances |
| **Appli** | ksocle-immuable-app (ksocle), code de l'appli, ses paquets Debian et ses modules noyau | clé du produit (`<app>_<v>.manifeste.sig`) | celle de l'appli ; ksocle y est figé, publié et essayé avec elle |

Un socle avec `app.conf` dans l'image (anciennes appliances) démarre en image unique, sans changement
(`couches=1` dans `/run/socle/etat`). Une appliance à deux images s'installe neuve : il n'y a pas de passage de
l'ancien format au nouveau.

### Disques

| # | Nom GPT | Taille | Rôle |
|---|---|---|---|
| 1 | `<LABEL>-ESP` | 512 Mio | systemd-boot, UKI du socle, `socle/produit`, `socle/couches/appli/` (manifestes signés, `<app>.paires(.sig)`, `actif`, `essai`, `refus`) |
| 2, 3 | `socle_<v>`, `socle_<v>_verity` | 1536 + 64 Mio | socle, emplacement A |
| 4, 5 | `_empty` | 1536 + 64 Mio | socle, emplacement B |
| 6, 7 | `<app>_<v>`, `<app>_<v>_verity` | 1024 + 32 Mio | appli, emplacement A |
| 8, 9 | `_appli_vide`, `_appli_vide_verity` | 1024 + 32 Mio | appli, emplacement B |
| 10 | `<LABEL>-CONF` | 256 Mio | configuration signée |
| 11 | `<LABEL>-DATA` | reste | données (clé USB, ISO « partition ») ; sinon disque séparé |

### Démarrage

1. Le socle est vérifié comme avant (empreinte dans l'UKI, signée avec le reste des fichiers du socle).
2. `initramfs/socle-couches` lit le produit (`socle/produit`) et la version de l'appli (`essai` s'il reste un essai,
   sinon `actif`), puis exige dans cet ordre : manifeste signé par **la** clé de ce produit (clés publiques de l'image du
   socle : `cles/`), type `appli`, nom et version attendus, compatibilité avec ce socle, chaque bloc de l'image conforme à
   l'empreinte du manifeste (`veritysetup verify`).
3. Superposition : `overlay lowerdir=<appli>:<socle>`, écritures en RAM. Les fichiers alimentés par les deux images sont
   refaits en RAM : comptes (`systemd-sysusers`, identifiants fixes) et cache des bibliothèques (`ldconfig`).
   Puis le noyau est verrouillé en mode intégrité (kernel_lockdown(7)), sauf si le manifeste porte des modules noyau :
   ils ne sont pas signés par la clé du noyau Debian. `verrouillage=integrity|modules|non` dans `/run/socle/etat`. La ligne de commande
   commune ne porte donc pas `lockdown=`, et `SOCLE_CMDLINE` de l'appli n'a pas d'effet avec deux images.
4. Refus : message `IMAGE DE L'APPLI REFUSÉE (<nom> <version>) : <raison>` en console (et port série), gardé dans
   `/run/socle/etat` et `socle/couches/appli/refus` ; la version en service est reprise au même démarrage. Si c'est un
   nouveau socle qui refuse l'appli en service, l'entrée du socle est marquée en échec et la machine redémarre sur le
   socle précédent. Sans aucune appli acceptable : démarrage du socle seul, à réparer avec l'ISO (« Dépanner » ou « Installer », qui garde les données).

### Compatibilité

L'appli déclare dans son manifeste ce qu'elle accepte ; la règle est la même, avec les mêmes mots, avant l'écriture
(`socle_couches.compatible`) et au démarrage (`couche_compatible`) :

- `SOCLE_MIN` à `SOCLE_MAX` : plage de versions du socle ;
- `SYSEXT_LEVEL` : niveau de compatibilité (`construction/niveau`), augmenté quand le socle change d'une façon qui casse
  les applis (Python, bibliothèque C, retrait d'un paquet) ;
- `NOYAU` (applis à modules noyau) : noyaux **exacts** pour lesquels les modules ont été compilés ;
- `REPRIS=<chemin>:<sha256>` : fichiers du socle que l'appli remplace ; refus si le socle les a changés.

`NOYAU`, `SYSEXT_LEVEL` et `REPRIS` se répètent : une image d'appli construite avec `--socle-precedent` accepte le socle
courant et le précédent. C'est obligatoire pour une appli à modules noyau, sinon aucune des deux images ne pourrait
passer la première.

**Paires validées** : `<app>.paires`, signée par la clé du produit et publiée avec l'appli, liste les couples
(socle, appli) passés au banc ensemble (`outils/paires.py`). `socle maj-verifier` calcule le plus court chemin de la paire
en service à la paire courante, une image et un redémarrage par étape, socle d'abord quand c'est possible ; chaque état
traversé doit tenir la compatibilité déclarée. La liste ne la remplace jamais. Une liste de série plus basse que celle
déjà installée est refusée. Elle porte sa date de publication (`DATE=AAAA-MM-JJ`) : plus de 90 jours, sans date, ou date
future, la recherche de mise à jour répond avec un avertissement et une alerte (`socle-publication-ancienne`), car un miroir
figé ou une coupure donnerait sinon « à jour ». Il faut donc la redater et la signer **au moins une fois par mois**, même
sans nouvelle version (`outils/paires.py redater`). Fenêtre supportée : paire courante et précédente ; plus ancienne : à mettre à jour.

### Numéros de version

- **Appli** : `x.y.z`, ou `x.y.z-alpha`, `-beta`, `-rc`. Même texte partout : étiquette Git (`v0.0.1-alpha`), release, manifeste signé,
  noms de fichiers, partitions, liste des paires, écran. Ordre SemVer : `0.0.1-alpha` < `0.0.1-beta` < `0.0.1-rc` < `0.0.1` < `0.0.2-alpha`,
  calculé par le socle lui-même (`socle_couches.num`) : aucun outil de systemd ne lit la version d'une appli.
- **Socle** : `x.y.z` seulement. systemd-sysupdate et systemd-boot classent `0.0.1-alpha` après `0.0.1`
  ([UAPI.10](https://uapi-group.org/specifications/specs/version_format_specification/)).
- Bornes : nom de partition GPT, 36 caractères (`kstore-vcenter_0.0.1-alpha_verity` : 33) ; nom de volume ISO 9660, majuscules, chiffres et
  `_` (`KSTORE_0_0_1_ALPHA`) ; paquet Debian d'une appli : `0.0.1~alpha`, seule forme que dpkg classe avant `0.0.1`.

### Architectures : amd64 et arm64

| | amd64 | arm64 |
|---|---|---|
| Construction | machine x86_64 (GitHub `ubuntu-24.04`) | machine aarch64 (GitHub `ubuntu-24.04-arm`, dépôts publics seulement) |
| Option, réglages | `--arch amd64` (défaut) | `--arch arm64` ; `ARCH=` dans `socle.env` et `couche.env` |
| Chargeur UEFI | `systemd-bootx64.efi`, `BOOTX64.EFI` | `systemd-bootaa64.efi`, `BOOTAA64.EFI` |
| Types de partition | racine, verity, usr et usr-verity x86-64 | les mêmes, arm64 ([spécification](https://uapi-group.org/specifications/specs/discoverable_partitions_specification/)) |
| Noyau | `linux-image-amd64` | `linux-image-arm64` (pages de 4 Kio, image EFI non compressée) |
| Microcode du processeur | Intel et AMD, dans l'initramfs | aucun : livré par le microprogramme de la machine |
| Port série | `ttyS0` | `ttyAMA0`, et `ttyS0` s'il existe |
| Mise en service | services, soft-reboot, kexec, complète | sans kexec : noyau Debian construit sans `CONFIG_KEXEC_FILE` |
| Livrables | `<app>-<v>-amd64.iso`, `-usb-amd64.img.xz`, `<app>-<v>.ova` | `<app>-<v>-arm64.iso`, `-usb-arm64.img.xz`, `<app>-<v>-arm64.ova` |
| Fichiers de mise à jour | `SHA256SUMS`, `socle_<v>…`, `<app>.paires`… | les mêmes avec `arm64_` devant (`construction/noms-publies.sh`) |

- Construction native, jamais d'émulation : `--arch` d'une autre architecture que celle de la machine est refusé.
- Les deux architectures d'une version sont dans la même release. Chaque machine ne demande que ses noms ; une image de l'autre
  architecture est en plus refusée par les fichiers signés : `ARCHITECTURE` du manifeste de l'appli et de la liste des paires (une liste et
  une série par architecture), `SOCLE_ARCHITECTURE` de l'image du socle. Sans ces lignes : amd64. Une machine amd64 déjà installée n'a rien à changer.
- Matériel arm64 : serveur ou VM à microprogramme UEFI (ACPI). Un Raspberry Pi démarre par son propre microprogramme, sans UEFI : il lui
  faut une image à part, qui n'existe pas.
- `.ova` arm64 : ESXi-Arm la déploie, par vCenter ou ovftool
  ([exemple](https://williamlam.com/2020/10/packer-reference-for-photonos-arm-nfs-virtual-appliance-using-ovf-properties-for-esxi-arm.html)) ;
  VirtualBox sur hôte Arm, 7.2 ou plus récent ([versions](https://www.virtualbox.org/wiki/Changelog-7.2)) ; pas VMware Fusion sur Apple
  Silicon, qui n'importe aucun OVF ([réponse](https://community.broadcom.com/communities/community-home/digestviewer/viewthread?GroupId=7165&MessageKey=9f6c5e41-a4b6-4de2-a82b-da45ac3dff77&CommunityKey=0c3a2021-5113-4ad1-af9e-018f5da40bc0)) :
  l'ISO y sert. Le noyau Debian arm64 n'a pas le pilote PVSCSI : disques en SATA ou NVMe dans l'OVF. Le script `--ovf` du produit
  reçoit `--arch arm64`.
- État : code et tests seulement ; aucune image arm64 construite ni démarrée.

### Mise à jour et retour arrière

- `socle maj-appliquer [--source DOSSIER|URL] [--couche socle|appli]` écrit **une** image, la prochaine étape. Tant
  qu'elle attend son redémarrage ou sa validation, toute autre écriture est refusée.
- Source : dossier plat (fichiers envoyés, clé USB) ou miroir https à plat (`SOCLE_MAJ_URL`) ; sinon GitHub, dépôt du
  socle (`SOCLE_DEPOT`) et dépôt de l'appli (`SOCLE_GITHUB`), chaque version dans sa release `v<version>`.
- Socle : systemd-sysupdate, deux essais comptés par systemd-boot. Appli : deux essais comptés par l'initramfs (fichier
  `essai`), effacés quand le démarrage est déclaré sain. Dans les deux cas : retour automatique ensuite.
- À la main : `socle basculer <version> --couche socle|appli`, vers une paire de la liste seulement. Pour le socle, la
  bascule vaut pour un démarrage ; pour l'appli, la version reprise reste en service après un démarrage sain.

- Redémarrage « nettoyage » automatique (planifié, ou après un contrôle d'intégrité en échec) : la machine repart sur les
  images en service, l'image en attente continue d'attendre. Le bouton de la page, lui, essaie l'image en attente.

### Ce que voit le contrôle d'intégrité

En plus des contrôles d'une image unique : les deux images relues, le manifeste signé, la compatibilité ; tout fichier de
démarrage inattendu sur l'ESP ; une ligne de commande du noyau différente de celle de l'UKI signée ; une version plus
ancienne que la plus haute déjà validée, sauf retour arrière demandé. Ces trois derniers écarts alertent sans redémarrer
(un redémarrage ne les corrige pas). Revue et limites : `docs/securite/socle-0.0.1.md`.

### Paquet Debian refait : python3-qrcode

`python3-qrcode` dépend de Pillow pour ses sorties PNG, inutiles ici : les QR codes sont en SVG. `construction/refaire-paquet.sh` refait le
paquet Debian, vérifié par apt, sans cette dépendance : Pillow et 21 bibliothèques d'images ne sont plus dans le socle. Mêmes fichiers, même
licence, version `8.2-1+0socle1`, source `python-qrcode (8.2-1)` : la liste des composants, la veille Debian et le scan de failles le suivent comme
l'original, et une version corrigée par Debian reste plus récente que lui. Une appli qui traite des images apporte sa propre Pillow.

### Paquet Debian corrigé : libexpat1

`construction/refaire-expat.sh` refait `libexpat1` à partir des sources Debian (vérifiées par apt) avec quatre correctifs amont que Debian 13 n'a
pas encore publiés : CVE-2026-117610, CVE-2026-118370, CVE-2026-137992, CVE-2026-141595 (lecture de XML venu d'ailleurs). Origine de chaque
partie : `construction/correctifs/expat/ORIGINE.md`. Compilé dans un Debian 13 jetable, suite d'essais d'expat comprise, de façon reproductible ;
version `2.9.0-1~deb13u1+socle1`. Dès que Debian publie une version suivante, la veille la signale et la construction prend le paquet Debian
tel quel. Environ 3 minutes de plus par construction.

### État scellé : ce qui ouvre l'administration

Le disque de données peut être détaché et modifié machine éteinte. Une appli y garde pourtant l'empreinte du mot de passe de
l'appliance : la remplacer revenait à choisir le mot de passe (revue 0.0.1, T-13). L'appli confie donc cette empreinte au
socle, qui en garde une copie sur la partition de configuration du disque système (`sceaux/<nom>`, root seul) :

- `sceller(nom, contenu)` : **avant** d'écrire la copie du disque de données. En erreur, l'appli abandonne le changement ;
- `sceau_lire(nom)` : la copie qui fait foi (`None` sans sceau : l'appli lit alors sa copie habituelle) ;
- `sceau_controler(nom, chemin, libelle)` : au démarrage ; `conforme`, `retabli` (copie remise, alerte
  `socle-sceau-<nom>`), `scelle` (premier passage : la copie en place devient la copie scellée), `absent`.

**Sceau « acces »** : une appli dont l'administrateur est un compte de sa base y garde tous ses accès (comptes, double
authentification, jetons d'API, connexions d'entreprise) par `ksocle.sceau`, 1 Mio au plus. Elle le déclare dans son
app.conf (`SOCLE_SCEAUX="acces"`). kstore y ajoute `cluster` (clé et membres du cluster). Le socle retire un tel sceau dans deux cas, après lesquels les accès du disque de données
sont adoptés : l'image d'appli en service ne le déclare pas (retour à une version d'avant, qui changerait un mot de passe
sans mettre le sceau à jour), ou `lier-donnees --forcer` (disque de données remplacé sur ordre de l'administrateur). Ni l'un
ni l'autre ne s'obtient en écrivant le disque de données. `sceller(…, secours=True)`, réservé à la remise d'accès à la
console, garde la copie en RAM jusqu'à l'arrêt quand la partition de configuration ne s'écrit plus ; les changements suivants
la suivent (l'administrateur peut recréer son compte) et l'alerte `socle-sceau-<nom>-ram` dit qu'ils seront perdus au redémarrage.

Aucun TPM n'est exigé : une VM n'en a souvent pas, et une clé liée au TPM enfermerait dehors après un changement de matériel
ou de démarrage. **Ce que le sceau n'arrête pas** : qui écrit aussi le disque système (Secure Boot n'est pas activé) ; qui
lit le disque de données (secrets, sauvegardes) ou y change autre chose que les accès. Une appli qui n'utilise pas encore le
sceau « acces » reste exposée. Fermer le reste demande le disque de données chiffré (LUKS2) et Secure Boot, étudiés à part :
ils exigent une conversion des machines installées, à essayer sur VM avant tout.

### Construire

```
sudo construction/build-socle.sh 0.0.2 --signature <trousseau du socle>          # dist/socle-0.0.2/
sudo construction/construire-couche.sh monter  --socle dist/socle-0.0.2 --travail W
#    … la chaîne du produit installe dans W/racine (paquets, code, unités, app.conf) …
sudo construction/compiler-modules.sh --cle-socle socle.gpg --socle DIR [--socle-precedent DIR] --recette SCRIPT --travail T --sortie MODULES   # modules noyau
sudo construction/construire-couche.sh modules --travail W --depuis MODULES [--socle-precedent DIR]
sudo construction/construire-couche.sh finir   --travail W --app A --label L --version V --ksocle K --sortie OUT …
gpg --homedir <trousseau du produit> --detach-sign --output OUT/A_V.manifeste.sig OUT/A_V.manifeste
outils/paires.py ajouter --liste OUT/A.paires --socle dist/socle-0.0.2 --appli OUT        # puis signer A.paires
sudo construction/construire.sh assembler --socle dist/socle-0.0.2 --cle-socle socle.gpg --appli OUT --sortie LIV --ovf ovf.py
```

L'image de l'appli est la **différence** entre le socle et le socle où l'appli est installée. `garde_fou_couche.py` la
refuse si elle supprime, remplace ou change les droits d'un fichier du socle (hors liste « repris »), si elle change la
version d'un paquet du socle, si un paquet source Debian se retrouve dans les deux images, ou si un compte est créé sans
identifiant fixe (`usr/lib/sysusers.d`). `outils/simuler-paquets.py` donne la répartition des paquets avant toute
construction. Les modules noyau se compilent dans un atelier jetable, avec les en-têtes publiés de chaque socle. Les paquets s'installent avec l'index apt gardé à la construction du socle. « finir » compile le code Python de l'appli (`construction/compiler_python.sh`) : aucune ligne à ajouter dans la chaîne du produit.
`build-socle.sh` compile de même le code du socle (`--socle`) ; un fichier du socle non compilé arrête la construction. Limite : Python
ne garde jamais compilé le fichier qu'il lance lui-même, donc `/usr/sbin/socle` relit `socle.py` à chaque appel ; ses modules et les
moteurs qui l'importent en profitent.

`assembler` ne reconstruit rien : il contrôle le socle avec `--cle-socle` (clé publique gardée dans le dépôt du produit)
avant de l'ouvrir, puis la paire avec les clés de l'image du socle, puis écrit au choix `.iso`,
clé USB `.img.xz`, `.ova`, disques bruts. L'`.ova` ne demande pas ovftool : le script du produit écrit
l'OVF, convertit les disques (`qemu-img convert -O vmdk -o subformat=streamOptimized`) et réunit OVF, manifeste SHA-256
et disques dans une archive USTAR, dans l'ordre exigé par
[DSP0243](https://www.dmtf.org/sites/default/files/standards/documents/DSP0243_2.1.1.pdf) § 5.3.

Un fichier qui remplace une unité du socle ou donne des droits (`sudoers.d`, `pam.d`, setuid…) se déclare dans la liste
« repris » du produit, précédé de « + » (générateurs d'unités compris : nfs-common, netplan et ZFS en livrent) ; `/usr/local`, `/etc/ld.so.preload` et `usr/lib/socle-immuable/` sont refusés.

**Ajouter un produit** : sa clé publique dans `cles/<app>.gpg` son empreinte dans `cles/EMPREINTES` et sa ligne dans `cles/PRODUITS` ; seul un socle construit ensuite l'acceptera.

### Outils

| Outil | Rôle |
|---|---|
| `outils/simuler-paquets.py` | paquets d'une appli à côté de ceux du socle : ce que le garde-fou refuserait, sans rien construire ; `--repris LISTE` compare aussi leurs fichiers sensibles (udev, PAM, sudo, générateurs, setuid) à la liste du produit |
| `outils/paires.py` | liste des paires validées : `ajouter`, `retirer`, `redater`, `lire` |
| `outils/banc-deux-images.py` | matrice d'essais sur une VM QEMU, images non modifiées |
| `outils/jeu-essai.sh` | trois paires d'essai qui se suivent, faites des images construites, sans reconstruction ; clés jetables, donc refusées par toute appliance publiée |
| `outils/veille-debian.py` | correctifs Debian disponibles pour le socle publié (`docs/veille-debian.md`) |
| `.github/workflows/construire-socle.yml` | construction sans secret, appelée par les deux flux suivants |
| `.github/workflows/socle.yml` | construction, signature dans l'environnement protégé `publication`, release en brouillon |
| `.github/workflows/veille-debian.yml` | veille de nuit, ticket, candidat non signé ; ne publie jamais |

**Limite** : les chaînes SMBIOS de type 11 que l'hyperviseur donne à la VM sont lues par systemd (options du noyau,
identifiants, unités : smbios-type-11(7)) ; le banc s'en sert. Qui règle l'hyperviseur a donc root dans la machine,
comme avec la console (voir « Secure Boot »).

## Mise en service sans vrai redémarrage

Une image écrite attend sa mise en service. `socle maj-activer` prend la voie la plus courte qui est sûre ; la raison de
chaque voie écartée est rendue. Essayé au banc (VM QEMU, images d'essai).

| Voie | Quand | Ce qui est relancé | Si ça échoue |
|---|---|---|---|
| `services` | seuls des fichiers de l'appli changent | services de l'appli, au-dessus d'un `/usr` superposé en lecture seule | image précédente remise aussitôt, version refusée |
| `soft-reboot` | le noyau, sa ligne de commande et les modules ne changent pas | systemd et tous les services, sur une racine neuve | redémarrage complet ; version malade : version précédente reprise, sans second essai |
| `kexec` | le noyau change, et le noyau en service accepte d'en lancer un autre | tout, sans micrologiciel ni chargeur | redémarrage complet |
| `complet` | tout le reste, retour en arrière, « nettoyage », sortie d'accès système | tout | compteur d'essais de systemd-boot |

- **Avant** : image relue en entier, signature, empreinte, paire dans la liste signée, version plus récente, démarrage sain,
  intégrité bonne, aucun accès système ouvert depuis le démarrage, accord de l'appli. Image douteuse : rien n'est fait. Voie en panne avec
  une image bonne : redémarrage complet.
- **Noyau verrouillé** (applis sans module noyau) : le noyau de Debian 13 ne connaît pas la clé qui signe les noyaux de Debian et
  refuse `kexec`. Un changement de noyau y est un redémarrage complet, tant que cette clé ne vient pas du micrologiciel.
- **Matériel physique, Xen, inconnu** : `kexec` seulement si l'administrateur le demande une première fois (`--voie kexec`). Un échec est retenu.
- **Retour automatique** : le compteur d'essais est décompté avant la bascule. Un socle arrivé sans le chargeur garde ses essais et la
  marque `socle/a-chaud` ; l'emplacement précédent n'est pas réécrit avant qu'un redémarrage complet l'ait prouvé.
- **Version malade** : la panne se lit dans les faits, une fois par seconde, pour toute version à l'essai (voies courtes et redémarrage
  complet). Est certaine, donc retour immédiat :
  - une **erreur fatale déclarée** par l'appli : ligne de journal `MESSAGE_ID=9e490e39207e4fce9a457c8f1fdabc54` (`ksocle/demarrage.py`), acceptée
    seulement si `_SYSTEMD_UNIT`, posé par journald, est le service principal ;
  - un **service principal** (le premier de `SOCLE_SERVICES`, à défaut `<appli>.service`) en échec définitif, ou arrêté en erreur deux fois de suite. Pendant l'essai
    par une voie courte, il est relancé sans attendre (`RestartSec=100ms`, en RAM, retiré après la validation).

  Le texte des journaux n'est jamais interprété : une bonne version écrit aussi des erreurs. Appli vivante mais muette : seul cas où un
  délai joue, `SOCLE_SAIN_ATTENTE_COURTE` après une voie courte (défaut 120 s, ramené entre 90 et 180 ; environ quatre fois son temps de
  démarrage mesuré), `SOCLE_SAIN_ATTENTE` après un redémarrage complet (défaut 900 s).
- **Essais** : un seul après `services` ou `soft-reboot` (l'essai restant est retiré, le redémarrage complet reprend la version précédente),
  deux après `kexec` ou un redémarrage complet. Bascule ratée ou carte réseau perdue : c'est la voie qui est en cause, la version
  garde son second essai.
- **Cause** : l'erreur déclarée, ou les dernières lignes d'erreur du service, est gardée (`panne.json`, disque de données) et montrée par la
  version reprise, dans l'alerte et l'historique.
- **Démarrage légitimement long** (migration de base, import de pool, resynchronisation) : l'appli déclare `SOCLE_PROGRES="/run/<appli>/demarrage"`
  et y écrit une ligne qui change à chaque pas (`migration 1200/54000`). Chaque changement redonne un délai entier, une heure au
  plus en tout ; une ligne qui ne bouge plus ne prolonge rien. Vaut pour toutes les voies.
- **Données et retour** : une migration doit être additive (colonne, table) et faite par transactions, car la version précédente peut
  rouvrir la base au milieu ou à la fin ; sinon l'appli copie sa base avant.
- **Voie `services`** : une fois par démarrage. L'image de départ est encore lue ; `maj-activer` la libère ensuite par un soft-reboot.
  Elle garde ses essais jusque-là : le démarrage suivant la valide, ou revient à l'ancienne.
- **Appli livrée en paquet Debian** : la liste `couches/<appli>.paquets` peut changer à chaud si seuls changent les numéros de version des
  paquets dont le paquet source est l'appli. Interdits : paquet de Debian mis à jour, ajouté ou retiré (raison : `paquets Debian changés`), liste
  mal formée, lien, droits changés, et tout autre fichier de `/usr/lib/socle-immuable` sauf `app.conf`. `SOCLE_A_CHAUD` n'y peut rien. Une
  machine en 0.0.2 garde l'ancien refus jusqu'à ce que son socle passe en 0.0.3.
- **`/run` survit à un soft-reboot** : ce n'est pas un nettoyage, et un intrus déjà root peut survivre à toute voie courte. Le nettoyage
  planifié reste complet. Une version `X` qui corrige une intrusion peut exiger un redémarrage complet : `SOCLE_COMPLET_DEPUIS="X"` dans
  l'`app.conf`, fichier `/usr/lib/socle-immuable/complet-depuis` (une ligne, `X`) dans le socle. À garder dans les versions suivantes : toute machine plus
  ancienne que `X` redémarre alors en entier, même si elle saute `X`. Valeur illisible : redémarrage complet. Un socle en 0.0.2 ne lit pas cette
  exigence ; pour lui, `SOCLE_VOIES=""` ou un fichier `voies-permises` vide.
- **Unités `DefaultDependencies=no`** : sans `Conflicts=shutdown.target`, systemd ne les rejoue pas au soft-reboot (réseau perdu) ; le socle écarte
  alors la voie.
- **Crochet de l'appli** : sa réponse ne doit pas dépendre de données que le service peut écrire, sinon un service compromis repousse
  les mises à jour (`redemarrer-complet` passe outre).
- **État gardé par le noyau** (DRBD, ZFS, LIO, nvmet, TCMU) : ne pas permettre `soft-reboot`. Sur un cluster DRBD, deux nœuds pourraient être actifs.
- **Réglages des voies et mémoire de `kexec`** : sur le disque de données. Les changer machine éteinte peut rouvrir une voie que l'appli
  permet, jamais passer outre une signature.
- **Limite** : une machine figée juste après `kexec` doit être éteinte et rallumée ; elle ne reprend pas cette voie d'elle-même.

Code : `bin/socle_voies.py`, `bin/socle-suite` (nouvelle racine assemblée par l'`initramfs/socle` de l'image visée). Suivi :
`/run/socle/voie.json`, copie et historique sur le disque de données. L'interface de l'appli ne doit plus appeler
`systemctl reboot`, mais `socle.redemarrer_complet()`.

## Tests

`python3 -m pytest -q tests` (sans root ni VM : partition de configuration, disque de données et destination
simulés ; menu console joué dans un pseudo-terminal ; console d'administration : appli simulée par un crochet,
écran simulé — `tests/test_console.py` : validation, netplan, essai, confirmation, retour arrière, reprise au
démarrage, connexion, audit, écrans). Les essais réels (arrêt, redémarrage, destination SMB / NFS / SFTP muette, menus
sur la console de l'hyperviseur, changement réseau qui coupe l'accès puis retour automatique) se font au banc, à la
construction de chaque appli. `tests/test_restes_revues.py` : disque de données lié par jeton (fonction
`socle_jeton_ok` de l'initramfs jouée avec un montage simulé), copie de vérification hors RAM, clé de signature jamais
créée par une lecture, enregistrement en échec, historique expurgé ; à essayer au banc : `sha256sum` présent dans
l'initramfs construit, disque portant l'UUID recopié sans le jeton ignoré au démarrage.

Deux images : `tests/test_couches.py` (signatures gpg réelles avec des clés jetables, règle de compatibilité jouée des
deux côtés, initramfs exécuté sous busybox, écriture, chemins, garde-fou), `test_paires.py`, `test_construction.py`,
`test_banc_deux_images.py` (matrice jouée contre une appliance simulée, juste puis défectueuse), `test_veille_debian.py`,
`test_workflows.py`, `test_architecture.py` (amd64 et arm64), `test_etat_scelle.py`, `test_cles_produits.py`. Ce qu'elles ne prouvent pas (dm-verity, overlay et systemd-boot réels, construction) est la matrice
du banc.

Mise en service : `tests/test_voies.py` (décisions, contrôles, retours, coupure à chaque étape, attaques ; systemctl, dm-verity et
l'appel kexec simulés) et `tests/outils/racine-isolee.sh` : vrais montages de la nouvelle racine dans un espace de noms à part, bascule de
systemd rejouée. Ni soft-reboot ni kexec réels : au banc.

## English summary

Two architectures, amd64 and arm64 (UEFI servers and VMs), each built natively; both are published in the same release and update files for arm64 start with `arm64_`. A machine only reads and accepts its own architecture (signed files). No arm64 image has been built or booted yet; Raspberry Pi is not covered.

Shared immutable base for the Debian 13 appliances: read-only squashfs system image verified by dm-verity at every
boot (root hash inside a unified kernel image), systemd-boot A/B slots with automatic boot assessment (two tries,
then automatic fallback), runtime writes in RAM (overlayfs on tmpfs) wiped at reboot, signed declarative
configuration (HMAC, 100-version history) reapplied at boot, separate `noexec` data disk, image updates with
systemd-sysupdate (signed `SHA256SUMS`), hourly integrity check, scheduled "cleanup" reboot (HA-aware through an app
hook), time-limited audited system access for root (console shell, optional SSH), appliance reset, branded boot screen with real progress steps, attestation against the GitHub release, rescue key that reinstalls the
factory image without touching data. Before every shutdown or reboot, the running signed configuration is exported
(AES-256-GCM, HMAC-signed) to the app backup destination (SMB / NFS / SFTP) with a bounded timeout that never blocks the
shutdown (alert on failure); at boot, a console menu (and an API for the app web page) lists local and remote
configurations with their date and time, preselects the most recent and picks it automatically after 30 s; signatures
are verified and a diff (secrets masked) is shown before applying. Administration console on tty1
(framebuffer screen, text fallback): after logging in as root or with the app administrator account,
a text menu sets per-card DHCP / static IPv4 / VLAN, gateway, DNS, host name, NTP and time zone, runs ping / DNS
tests, shows the web address, opens or closes system access, resets admin access or the whole appliance, restarts or shuts down, and
offers a shell only while system access is open. Every change is validated, translated by the app into its own
configuration, saved as a new signed version and applied; network changes are a trial with automatic rollback
(independent systemd timer, 120 s) unless confirmed, also after a reboot; everything is audited without secrets. The data disk is bound to the machine by its filesystem UUID and by a random token stored on the data disk (only its SHA-256 is kept on the configuration partition, checked by the initramfs); uploaded update files are verified from a root-only copy on the data disk instead of RAM; the configuration signing key is never created by a read, a failed configuration save raises an alert, and an optional app hook rewrites and re-signs old history versions. Secure Boot is not enabled (it would need a manual key enrolment on every
machine); see "Secure Boot" above. Adoption: copy this folder, write `app.conf`, call `integrer.sh`, then
`construire.sh artefacts`, sign `SHA256SUMS`, `construire.sh disques`. Two-image appliances (built and tried on a test bench, not published yet): one base image shared by
every product (Debian, kernel, systemd, verified boot, updates) and one product image (ksocle-immuable-app library, product code and
packages), each signed by its own key, verified and stacked by the initramfs, updated and rolled back separately; the
product image declares the base versions (and exact kernels) it accepts, and a signed list of validated pairs drives the
update path, one image and one reboot at a time.

Activating an update: `socle maj-activer` takes the shortest safe path (application services restarted, systemd soft-reboot, kexec, full
restart), explains why shorter paths were rejected, and falls back to a full restart. Not tried on a real machine yet. kexec is refused by the
locked Debian 13 kernel, which does not carry the key that signs Debian kernels, so a kernel change stays a full restart there.
