# Changelog — socle-immuable-debian

Format : [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/). Le socle est copié dans chaque appli
(`packaging/socle-immuable/`) ; une entrée « Non publié » est reprise à la prochaine construction de chaque appli.

## socle 0.0.3 — Non publié

Une machine en 0.0.2 y passe par la mise à jour normale (formats et niveau inchangés : `tests/test_compat_0_0_2.py`). Une appli doit
déclarer `SOCLE_CONFIG_REELLE`, `SOCLE_CONFIG_REVENIR`, `SOCLE_CONFIG_DESTINATION`, `SOCLE_CONFIG_APPLIQUER`, `SOCLE_CONSOLE`, `SOCLE_COUPURE`,
`SOCLE_REINITIALISER` et `SOCLE_COULEUR`, et livrer ses quatre images d'écran (`outils/ecran-appli.py`).

### Ajouté
- **arm64** (serveurs et VM UEFI), à côté d'amd64 : `--arch arm64` sur les scripts de construction, native seulement ; types de partition,
  chargeur, port série et noms de livrables propres à l'architecture ; fichiers de mise à jour préfixés `arm64_` dans la release commune ;
  image, manifeste ou liste d'une autre architecture refusés. Noms et formats d'amd64 inchangés. Aucune image arm64 construite ni essayée.
- **Retour à une ancienne configuration sans rendre un accès retiré** : crochet `SOCLE_CONFIG_REVENIR`, appelé avant toute signature au menu du
  démarrage et à la reprise d'une copie de la destination ; refus, erreur ou 30 s passées : dernière version gardée, alerte avec la raison.
- **Écrans** du démarrage à l'arrêt au logo et à la couleur de l'appli, sans ligne de code ; barre qui suit les étapes réelles, 100 % quand
  l'appli répond, étape et cause en clair si un service échoue. Écran texte sans carte graphique ou en cas de plantage. Ajoute plymouth
  (8,4 Mio installés).
- **Accès système** (remplace le mode maintenance) : compte root, mot de passe propre à la machine, shell à la console et SSH pour 1 h, 8 h ou
  jusqu'à désactivation, fermés par défaut. `root` ouvre aussi le menu de la console, en permanence. Ajoute `openssh-server` (3,4 Mio, plus 5 Mio
  de client et de sftp).
- **Réinitialiser l'appliance** : réglages d'usine, données gardées ou effacées ; jamais les disques de stockage.
- Mot de passe root demandé par l'installateur ; redéfini depuis l'ISO de dépannage sans l'ancien, avec une alerte au démarrage suivant.

### Retiré
- Mode maintenance, compte `SOCLE_COMPTE_MAINTENANCE`, sudo temporaire (`socle maintenance-ouvrir` / `maintenance-fermer`).

### Modifié
- **Version malade** : panne lue dans les faits chaque seconde (service principal arrêté en erreur deux fois, ou erreur fatale que l'appli
  déclare par un `MESSAGE_ID` convenu) et retour sans attendre de délai ; cause montrée dans l'alerte après le retour. Appli muette :
  `SOCLE_SAIN_ATTENTE_COURTE` (90 à 180 s, défaut 120) après une voie courte, et un seul essai (22 min mesurées au banc avant). Service
  principal relancé sans attendre pendant l'essai par une voie courte (`RestartSec=100ms` en RAM ; 10,5 s mesurées avant). Une appli qui
  démarre longtemps pour une bonne raison le signale (`SOCLE_PROGRES`) et l'attente se prolonge tant qu'elle avance.
- Journal des versions et tests relus avant publication.
- Publications et mises à jour : organisation GitHub `komavil` (`komavil/socle-immuable-debian`, adresse inscrite dans l'image par défaut).
- Projet renommé `socle-immuable-debian`, et ksocle `ksocle-immuable-app` : adresses des dépôts seulement. Dossiers, unités, variables, clés et noms
  des fichiers de mise à jour restent les mêmes.
- **Pillow et 21 bibliothèques d'images retirés** : `python3-qrcode` refait sans cette dépendance (`construction/refaire-paquet.sh`). Une
  appli qui traite des images apporte sa propre Pillow. Niveau de compatibilité inchangé : aucune appli publiée n'accepte ce socle.

### Corrigé
- **Écran réseau de la console** : refusait toute modification quand l'adresse était sur un agrégat, un pont ou un VLAN déclaré par l'appli
  (« carte bond0 »). Ces interfaces y sont réglables si la configuration en service les déclare et qu'elles existent sur la machine.
- **Menu de configuration au démarrage** : il s'affichait après l'application de la configuration, appliquait un choix par un redémarrage et,
  avec une appli qui enregistrait son état au démarrage, redémarrait en boucle. Il est maintenant présenté avant toute application et avant le
  réseau, sur l'écran et le port série : versions de la machine, la dernière présélectionnée, prise après 10 s. Une version plus ancienne
  s'applique dans le même démarrage. Commandes `demarrage-differences` et `demarrage-choisir` retirées.
- Version signée illisible distinguée de l'absence de version (`config_courante()['etat']`) : une appli ne se croit plus au premier démarrage.
- **Installateur ISO : volumes LVM et RAID des disques activés d'office**, ce qui empêchait d'écrire un disque choisi. Plus rien n'est activé
  sur le support ; un disque encore tenu est libéré après l'accord, ou refusé avant la première écriture ; un groupe réparti sur plusieurs
  disques est annoncé.
- **Installateur ISO : un disque rempli n'est plus jamais effacé d'office.** Il proposait le plus petit disque pour le système et le
  premier autre disque pour les données, sans regarder leur contenu, et les prenait sans question en installation automatique. Contenu,
  modèle et numéro de série affichés ; seul un disque vide est proposé ; un disque rempli s'efface en tapant son nom, ou, sans question,
  s'il est désigné (by-id ou numéro de série, plus `/dev/sdX`) avec `"effacer": true`. Support d'installation jamais proposé.
- **Réinstallation** : le système d'une appliance déjà installée est réécrit en gardant sa configuration et ses données (choix par défaut) ;
  un disque de données séparé est gardé et relié à la nouvelle installation.
- Fin de la saisie sans réponse sûre : l'installateur s'arrête sans rien écrire.
- Machines déployées depuis une même OVA : identifiants des systèmes de fichiers tirés de nouveau au premier démarrage.

### Sécurité
- **construction reproductible** : cache de `ldconfig` retiré de l'image et dates de l'archive des index apt bornées ; deux constructions
  du même commit donnent les mêmes octets. Paquets refaits installés par `dpkg`.
- **expat** : `libexpat1` refait avec les correctifs amont de CVE-2026-117610, CVE-2026-118370, CVE-2026-137992 et CVE-2026-141595
  (`construction/refaire-expat.sh`) ; le paquet Debian reprend sa place dès qu'une version suivante est publiée.
- Failles connues sans correctif Debian examinées une par une : `vex.cdx.json`, livré dans l'image (`/usr/lib/socle-immuable/vex.cdx.json`).
- **rsyslog** : plus de message d'urgence vers les terminaux ouverts (`omusrmsg`, CVE-2026-151656) ; construction arrêtée s'il revient, dans le
  socle ou dans l'image d'une appli.

### Ajouté
- **Réglages en service comparés à la dernière version signée**, après le démarrage puis toutes les 5 min (`SOCLE_CONFIG_REELLE`) : une
  différence lève une alerte qui nomme chaque réglage, secrets masqués ; une personne garde ou remet. À l'arrêt, les réglages sont relus et
  enregistrés s'ils diffèrent, puis copiés, même si l'interface de l'appli ne répond plus.
- Versions de la destination de sauvegarde listées, comparées et reprises à la demande (`distantes-*`, console).
- **Console** : tout ce qui s'affiche passe par `texte_ecran()` ; plus aucun carré à la place d'un caractère absent de la police.
- Journal : un message du socle lancé par systemd n'y est plus écrit deux fois.
- `outils/noms_definis.py` : refus d'un nom Python utilisé sans être défini (contrôlé par les tests).
- Crochets de configuration, de console et de coupure exigés à la construction de l'image d'une appli ; ordre des unités contrôlé.
- **Dépannage depuis l'ISO** : seconde entrée du menu, qui n'ouvre aucun disque avant la réponse. La même ISO se grave ou s'écrit telle quelle
  sur une clé USB ; l'image « clé de secours » séparée est retirée.
- Numéro d'appli à suffixe : `0.0.1-alpha`, `-beta`, `-rc`, classés avant `0.0.1`. Acceptés par la mise à jour, le démarrage, les partitions,
  la construction et la liste des paires ; le socle garde un numéro `x.y.z`. Une appliance dont la version est plus haute n'accepte jamais
  une telle version comme mise à jour.
- Voie `services` ouverte à une appli livrée en paquet Debian : le changement de son propre numéro de version dans
  `couches/<appli>.paquets` ne l'écarte plus. Tout autre changement de cette liste l'écarte toujours, avec sa raison.
- `SOCLE_COMPLET_DEPUIS` (appli) et `complet-depuis` (socle) : exigence d'un redémarrage complet tenue même si la version qui l'a posée
  est sautée.
- Code Python du socle compilé à la construction de son image, validé par l'empreinte de sa source, mêmes octets d'une construction à
  l'autre. Un fichier non compilé arrête la construction.
- Flux GitHub : images Debian épinglées par empreinte. Pour avancer : `docker buildx imagetools inspect debian:trixie`.

### Corrigé
- **Redémarrage « nettoyage »** : l'essai d'une image et l'écriture d'une mise à jour sont vus avant de demander l'accord de l'appli, qui
  ferme ses travaux en le donnant, puis revus juste avant de redémarrer, mises à jour tenues à l'écart. Redémarrage abandonné ou refusé
  par systemd : le report de l'image en attente est défait, l'appli est prévenue (`SOCLE_VOIE_PRETE apres nettoyage annulee`) et une
  alerte le dit ; avant, il était annoncé fait. Accord de l'appli en panne ou trop long : dit, au lieu d'une erreur Python. Nouvel
  essai que systemd ne programme pas : dit aussi.
- Voie `services` : une unité de `SOCLE_SERVICES` absente de la machine est ignorée, et dite au journal, au lieu de mener à un redémarrage
  complet. La construction d'une appli refuse une unité déclarée qui n'est dans aucune des deux images (nom mal écrit).
- Voie `services` écartée, avec la raison, quand un service de l'appli est en échec, en cours d'arrêt ou d'état inconnu (il n'aurait pas été
  relancé) ou quand aucun n'est en marche (une bonne version était alors rejetée). Une autre voie prend la suite. Un travail planifié en
  échec (sauvegarde de la nuit) ne compte pas ; en cours, il est arrêté puis relancé sans attendre : sa durée ou son échec ne fait plus
  rejeter la nouvelle version.
- Bascule vers une autre version : verrou des mises à jour tenu jusqu'au redémarrage, sur une machine à une image comme à deux.
- « Nettoyage » demandé par un administrateur pendant l'écriture d'une image : refusé tout de suite avec la raison. Il était remis de
  15 min, et la machine redémarrait alors sans personne devant.
- Un seul « nettoyage » à la fois. L'appli ne compte plus que ses propres refus ; un report du socle attend 15 min : sur un cluster, les
  deux nœuds ne se retrouvent pas à la même heure. Demande d'un administrateur jamais absorbée par une reprise planifiée.
- Redémarrage automatique après un contrôle d'intégrité en échec (réglage, coupé d'usine) : lancé dans sa propre unité. Simple enfant du
  contrôle, systemd le tuait dès que celui-ci se terminait. Une fois par jour au plus, et seulement pour un écart qu'un redémarrage
  corrige : un service compromis ne fait pas redémarrer la machine en boucle.
- Fichier d'essai illisible sur la partition de démarrage, ou sortie de crochet qui n'est pas de l'UTF-8 : plus d'erreur Python.
- Bouton « Redémarrage complet » et bascule : un refus de systemd est rendu comme une erreur. Un arrêt déjà en cours n'est pas un refus.

## socle 0.0.2 — construit et signé le 2026-12-29 (`3180e98`), non essayé, non publié (branche `socle-separe`)

**À construire avant toute publication, avec kyslog et chaque appli convertie** : une appli sans l'état scellé qui change le
mot de passe n'écrit que le disque de données ; la première version scellée remettrait ensuite l'ancien mot de passe. Le
socle 0.0.1, construit mais jamais publié, ne contient rien de ce qui suit.

### Modifié
- Commentaires et documentation : demandes internes et comparaisons de style retirées (2026-12-29, avant publication). Aucun
  changement de comportement ; l'image est reconstruite, son empreinte change.

### Ajouté dans les outils de construction (hors image)
- `construction/compiler_python.sh`, appelé par `construire-couche.sh finir` : le code Python apporté par l'appli est compilé dans son
  image. L'image est en lecture seule, chaque service le recompilait à chaque démarrage. `.pyc` validés par empreinte
  (`checked-hash`), jamais par date : la construction reste reproductible. L'image du socle ne change pas.

### Corrigé dans les outils de construction (hors image)
- `construction/compiler-modules.sh` : listes d'apt relues dans l'atelier avant la recette ; `mmdebstrap` les vide, et la
  compilation des modules s'arrêtait sur « Unable to locate package zfs-dkms » (kstore ; kassette passe par le même atelier).
- `construction/construire-couche.sh` : `/run/lock` créé dans la racine de travail ; `/var/lock` est un lien vers lui, et dpkg
  refusait `drbd-utils` (« trying to overwrite '/var/lock' »).
- `construction/garde_fou_couche.py` : un compte dont le groupe principal est `nogroup` (`u sshd 956:65534`) n'est plus pris pour
  un groupe à créer ; un groupe principal du socle (root, disk…) ou jamais déclaré reste refusé.
- `outils/jeu-essai.sh` : le numéro de version est aussi changé dans le paquet Python d'une appli livrée par paquet Debian
  (`dist-packages/<appli>/__init__.py`, cas de kstore) ; le jeu d'essai de kstore se fabrique en entier.

### Mise en service sans vrai redémarrage (codé, jamais essayé sur une machine)
- `socle maj-activer` met en service l'image en attente par la voie la plus courte qui est sûre : services relancés,
  `soft-reboot`, `kexec`, redémarrage complet. Raison de chaque voie écartée affichée ; repli automatique sur le redémarrage
  complet ; retour à la version précédente dans chaque voie. Commandes `voie-decision`, `voie-etat`, `kexec-oublier`,
  `redemarrer-complet` ; choix à la console (« Redémarrer ou éteindre ») ; réglage `voies` pour en interdire une.
- Une appli n'y a droit que si elle le déclare (`SOCLE_VOIES`, `SOCLE_SERVICES`, `SOCLE_VOIE_PRETE`) ; sinon rien ne change.
- `kexec` refusé par le noyau verrouillé de Debian 13 (il ne connaît pas la clé de signature de ses propres noyaux) :
  redémarrage complet dans ce cas.
- Tout redémarrage du socle passe par `redemarrer_complet` : « systemctl reboot » deviendrait un kexec ou un soft-reboot si
  l'un des deux était préparé, et un « nettoyage » ne nettoierait rien. Contrôle d'intégrité : racine préparée, noyau chargé
  ou montage sur `/usr` hors du socle signalés.
- Après `kexec` ou soft-reboot, les variables de systemd-boot décrivent l'entrée précédente : l'initramfs et le socle suivent
  `socle.entree`, sinon une image altérée ferait perdre ses essais à la mauvaise version.
- Verrous des mises à jour et de la configuration sur des fichiers que seul root ouvre : sur les dossiers, lisibles par tous, un
  service aurait pu les tenir et bloquer toute mise à jour. Fichiers d'état du disque de données lus sans jamais attendre (un tube posé
  machine éteinte bloquait le contrôle de santé).
- Revue par trois experts (attaque, systemd, noyau) : `docs/securite/socle-0.0.2-voies.md`.

### Sécurité
- **État scellé** (T-13 de la revue) : l'appli confie au socle ce qui ouvre l'administration de l'appliance
  (`sceller`, `sceau_lire`, `sceau_controler`). La copie qui fait foi est sur la partition de configuration du disque
  système ; une copie changée sur le disque de données, machine éteinte, est remise et une alerte est levée. Personne n'est
  jamais enfermé dehors : sans copie scellée, celle du disque de données sert et devient la copie scellée. Limites : README.
- **Sceau « acces »** (T-13, applis dont l'administrateur est un compte de leur base) : comptes, jetons et connexions gardés
  sur le disque système par `ksocle.sceau` (ksocle 0.5.5). Sceaux jusqu'à 1 Mio ; `sceau_oublier`, `sceaux_suspendre`
  (app.conf `SOCLE_SCEAUX`), `sceaux_possibles`, copie de secours en RAM pour `reset-admin`. Un sceau écrit dont la partition
  ne repasse pas en lecture seule n'est plus annoncé en échec ; après `reset-admin` partition en panne, le compte recréé est
  gardé lui aussi (en RAM, avec alerte) ; sceau « cluster » pour kstore ; un temporaire n'est plus laissé quand la partition est
  pleine ; `sync` de toute la machine remplacé par celui du dossier.
- **Publication ancienne signalée** (A-4) : la liste signée des paires porte sa date (`DATE=`). Au-delà de 90 jours, sans
  date ou datée du futur, `maj-verifier` et `etat` le disent et une alerte est levée : un miroir figé n'affiche plus
  « à jour » sans réserve. `outils/paires.py redater` renouvelle la date, à signer ensuite, au moins une fois par mois.
- **Clés des produits** : `cles/PRODUITS` donne chaque appli à appliance et l'état de sa clé ; un test échoue si une appli
  convertie n'a pas la sienne, `build-socle.sh` prévient. Clé publique de kdeploy ajoutée (elle existait déjà). Clés de
  kisk, kartovia, kertivo, kompendo, konfora et kuvago créées et ajoutées, celle de klab
  remplacée (« klab publication ») : les 16 produits ont la leur.

### Modifié
- **Garde-fou** : un générateur d'unités se déclare dans « repris » (« + ») au lieu d'être toujours refusé : ceux des paquets
  Debian nfs-common, nfs-kernel-server, netplan et ZFS, et celui de kstore, bloquaient la construction. Remplacer un
  générateur du socle reste refusé.
- **`outils/simuler-paquets.py --repris`** : fichiers sensibles des paquets d'une appli comparés à sa liste « repris », avant
  toute construction.

## socle 0.0.1 — non publié (branche `socle-separe`)

Première version du socle comme image à part, commune à toutes les appliances ; l'appli (ksocle, code, paquets) est une
seconde image. Détail : README, « Deux images : socle et appli ».

### Ajouté
- **Démarrage à deux images** (`initramfs/socle-couches`) : manifeste de l'appli signé par la clé de son produit, image
  vérifiée bloc par bloc, compatibilité avec le socle, superposition, deux essais puis retour à la version en service,
  refus expliqué en console ; comptes et cache des bibliothèques refaits en RAM.
- **Compatibilité et paires validées** (`bin/socle_couches.py`, `outils/paires.py`) : plage de socle, niveau, noyaux
  exacts, fichiers repris ; liste signée des paires ; chemin d'une image et d'un redémarrage à la fois.
- **Mises à jour et retours arrière séparés** : `maj-verifier`, `maj-appliquer --couche`, `basculer --couche`, `compat` ;
  état, intégrité et attestation des deux images. `attester --depuis` accepte un dossier local.
- **Construction** : `build-socle.sh`, `construire-couche.sh`, `garde_fou_couche.py`, `construire.sh assembler` (`.iso`,
  clé USB, clé de secours, `.ova` sans ovftool, disques bruts) ; en-têtes du noyau gardés avec le socle pour les applis
  à modules.
- **Verrou du noyau** posé par l'initramfs (`couche_verrouiller`) et non par la ligne de commande commune : une appli à
  modules noyau (ZFS, mhVTL) n'aurait pas pu les charger.
- **Microcode précoce** Intel et AMD imposé dans l'initramfs du socle et contrôlé à la construction (il dépendait sinon du
  processeur de la machine de construction).
- **Modules noyau** : `construction/compiler-modules.sh`, atelier jetable, en-têtes publiés avec chaque socle et signés
  par `SHA256SUMS` (comme les index apt et la liste des paquets).
- **Paquets** : `outils/simuler-paquets.py` ; rsyslog-gnutls, lvm2, krb5-user et quelques petits paquets passent dans le
  socle (paquet source partagé avec une bibliothèque du socle).
- **Banc** (`outils/banc-deux-images.py`), **veille Debian** (`outils/veille-debian.py`), flux GitHub (`socle.yml`,
  `veille-debian.yml`).

### Sécurité
- Revue à trois experts avant la première construction (`docs/securite/socle-0.0.1.md`) : aucun constat haut. Ajouts :
  contrôle des fichiers de démarrage de l'ESP et de la ligne de commande du noyau, versions les plus hautes validées,
  liste des paires gardée dès qu'elle est lue, essai non compté jamais lancé, liens du disque de données retirés, réglages
  contrôlés à la lecture, `--cle-socle` obligatoire à l'assemblage, `socle.env` signé, garde-fou étendu.

### Corrigé
- **Redémarrage « nettoyage » automatique** (planifié ou après un contrôle en échec) : il n'essaie plus une image en
  attente, qui continue d'attendre un redémarrage demandé.
- **Messages en anglais** : raisons de refus, contrôles et alertes traduits (`bin/socle_messages.py`) quand l'interface est
  en anglais.
- `--phrase-fd N` : phrase de passe de signature lue sur un descripteur.
- **Contrôle d'intégrité périodique jamais lancé** : `OnUnitActiveSec=` vide dans le réglage généré effaçait aussi
  `OnBootSec` (systemd.timer(5)) ; les deux échéances sont réécrites. Le même défaut est dans les appliances à image unique
  déjà publiées : à reprendre dans leur copie du socle. Le banc vérifie l'échéance.
- **Page « Système immuable » et attestation en erreur** à deux images (`'socle_immuable'`) quand l'appli charge `socle.py`
  par son chemin.
- Attestation traduite en anglais ; tirets longs de la console (affichés en carrés) ; menu de démarrage sans message
  interne quand l'appli n'a pas de destination de configuration.
- **Installation par l'ISO** : l'installateur a sa propre cible (`socle-installation.target`) ; les services de l'appli ne
  démarrent plus, leurs échecs recouvraient les questions.
- **Écran d'accueil de tty1** : reprend la bannière de l'appli (`/etc/issue.d/<appli>.issue`). Sans mot de passe donné au
  déploiement, le code d'enrôlement et le mot de passe généré n'étaient visibles nulle part à l'écran.
- **Essai réseau de la console : retour automatique garanti.** La minuterie de retour est armée avant l'application (puis
  réarmée après) : une console tuée pendant l'application laissait la machine sur le nouveau réseau, sans retour. Un retour
  en échec se réarme sous un autre nom d'unité (il arrêtait son propre service).
- `SHA256SUMS` des livrables ne se cite plus lui-même (`sha256sum -c` échouait, le flux GitHub aussi).
- `build-socle.sh` : lecture de la clé sans dossier `.gnupg` du compte root.

### Outils
- `outils/jeu-essai.sh` : trois paires d'essai qui se suivent, faites à partir des images construites, sans
  reconstruction, signées par des clés jetables. `outils/banc-deux-images.py` : 25 cas.

### Inchangé
- Les appliances à image unique (`app.conf` dans l'image du socle) démarrent et se mettent à jour comme avant.

## Non publié

### Sécurité
Restes des revues de sécurité (kastel 0.6.0, kstore 1.9.1) corrigés le 2026-12-28 ; tests `tests/test_restes_revues.py`.
- **Disque de données lié par un jeton, plus par le seul UUID (S2-B1)** : l'UUID est une valeur affichée et
  recopiable (un client iSCSI / NVMe peut la donner à son volume, étiquette comprise). `socle lier-donnees` écrit en
  plus un jeton aléatoire sur le disque de données (`socle/liaison.jeton`, root, 0600, jamais affiché) et son
  empreinte SHA-256 sur la partition de configuration (`donnees.jeton`) ; l'initramfs ne monte que le disque qui porte
  l'étiquette, l'UUID et le jeton (candidat monté `ro,noload` le temps de la lecture, tous les candidats essayés).
  Machine déjà liée par l'UUID : jeton posé au premier démarrage. Disque remplacé : `socle lier-donnees --forcer` en
  maintenance retire la liaison (avant : la commande exigeait le disque monté, que l'initramfs refusait). Contrôle
  d'intégrité « disque de données lié » : UUID et jeton. `sha256sum` ajouté à l'initramfs (`initramfs/hook`).
- **Copie de vérification d'une mise à jour envoyée hors de la RAM (S2-B2)** : elle va sur le disque de données
  (`socle/maj/`, root, 0700) ; sans disque de données, dans `/run` seulement si elle y tient avec 256 Mio de marge
  (tmpfs et mémoire disponible), sinon refus avant toute copie ; fichier qui grossit pendant la copie refusé ; le
  dossier des empreintes (`SHA256SUMS`) n'est plus laissé dans `/run` ; restes d'une mise à jour interrompue purgés.
- **Anciennes versions de configuration signées réécrites (S2-B3)** : crochet facultatif `SOCLE_CONFIG_EXPURGER` de
  l'appli (filtre : texte sur l'entrée standard) ; `socle config-expurger`, lancé au démarrage, réécrit et resigne les
  versions dont le texte change (métadonnées gardées, `expurgee` daté), une fois par révision du filtre.
- **Clé de signature de la configuration jamais recréée par une lecture (N3-8)** : seule `config-enregistrer` la crée ;
  clé absente = raison `cle_absente` (au lieu de « signature fausse ») dans `config-liste`, `cle_absente` dans
  `config-courante`, message propre de `config-lire` ; clé recréée alors que des versions existent : journal et alerte
  `socle-config-cle`.
- **Enregistrement de la configuration en échec (N3-10)** : gardé (`socle/config-echec.json`), rendu par
  `config-courante` / `etat` (`echec_enregistrement`), alerte `socle-config-enregistrement` (une par heure au plus),
  levée au succès suivant ; `socle config-echec --erreur …` pour l'appli qui ne peut pas produire son fichier.

Revue de sécurité de ces correctifs (2026-12-28, trois experts : application, système, attaquant ; rapport
`kstore/docs/securite/1.9.13-correctifs.md`) ; tests `tests/test_revue_correctifs.py`.
- **Clé de secours : même liaison du disque de données qu'au démarrage normal (Y2-1)** : l'initramfs prenait, en
  secours, le premier volume étiqueté `<APPLI>-DATA` venu et le montait en écriture. Il lit désormais l'UUID et
  l'empreinte du jeton sur la partition de configuration de la machine et ne monte que le disque qui les porte ; sans
  liaison lisible, aucun disque de données n'est monté.
- **Expurgation de l'historique sans perte en cas de coupure (Y2-2)** : le texte et sa signature sont deux fichiers ;
  une coupure entre leurs deux écritures laissait une version à signature fausse, perdue pour de bon (retour à une
  version plus ancienne au démarrage). Le nouveau texte et sa signature sont d'abord écrits dans un seul fichier
  (`gen/<n>.expurge`, durable) qui fait foi tant qu'il existe et que sa signature est valide ; la passe suivante
  termine la paire. La marque « fait » n'est posée que si chaque version réécrite reste vérifiable ; enregistrement
  et expurgation sous le même verrou.
- **Réglages enregistrés pendant une mise à jour (Y2-3)** : la purge des restes ne détruit plus la copie de
  vérification ni les empreintes d'une mise à jour en cours (verrou) ; une seconde mise à jour lancée pendant la
  première est refusée.
- **Plusieurs disques candidats sans jeton pour les départager (Y2-4, T3-3)** : l'initramfs les compte
  (`donnees_candidats` de `/run/socle/etat`) et n'en monte aucun quand la machine est liée par l'UUID seul ;
  `socle lier-donnees` refuse de sceller une liaison quand il y en avait plus d'un (alerte `socle-donnees-ambigu`) et
  signale un jeton déjà présent sur le disque que la partition de configuration ne connaît pas
  (`socle-donnees-jeton-present`).
- **Disque de données absent ou refusé : « indisponible », pas « signature fausse » (Y2-6)** : `config-courante` rend
  `indisponible` ; l'appli n'annonce plus une altération qui n'en est pas une.

### Modifié
- **Mot de passe du mode maintenance dit « temporaire »** et non plus « à usage unique » (N1-6) : il sert à toutes les
  connexions du compte jusqu'à la fermeture. Textes de `socle.py`, de la console tty1 (FR / EN), de la bannière de la
  clé de secours et du README ; comportement inchangé.
- README : choix de la clé de publication (sans phrase de passe, sans expiration, copie de secours) écrits (N1-6).

### Ajouté
- **Coupure automatique de l'interface d'administration (ksocle 0.5.0)** : nouveau crochet facultatif `SOCLE_COUPURE`
  (`etat`, `retablir --qui`) ; `socle.coupure_etat()` (cache 30 s, `None` sans crochet, `{"erreur"}` si l'appli ne
  répond pas), `coupure_retablir()`, `coupure_maintenue()` ; console tty1 : bandeau tant que l'interface est coupée,
  question « Remettre l'interface d'administration en service ? (o/N) » à chaque connexion (réponse par défaut : non),
  entrée de menu `C`, audit de la console. Seul changement du socle, indispensable pour que la remise en service passe
  par la console ; tout le reste (moteur, état, règle réseau) est dans ksocle. 6 tests (`tests/test_console.py`).
- **Micrologiciels non libres Debian et microcode CPU** dans la liste des paquets de la racine d'une appli (README,
  « Intégrer le socle », étape 3) : composant `non-free-firmware`, `firmware-linux-free`, `firmware-realtek`,
  `firmware-bnx2`, `firmware-bnx2x`, `firmware-qlogic`, `firmware-misc-nonfree`, `firmware-intel-misc`,
  `intel-microcode`, `amd64-microcode` (cartes Broadcom / QLogic / Intel / Realtek des serveurs physiques, failles
  CPU) ; licences gardées dans `/usr/share/doc/<paquet>/copyright`. Repris dans les `build-immuable.sh` de kstore
  (et la clé USB), kastel, kstore-vcenter, kigrate, kbmc, kassette, kcenter, kdeploy, klab.
- **Sauvegarde de la configuration avant tout arrêt ou redémarrage** (demandé, « nettoyage », mise à jour, nœud HA) :
  `socle-config-arret.service` (`ExecStop=` d'un service oneshot resté actif, arrêté avant le réseau et les disques)
  lance `socle config-sauver` : version en service exportée vers la destination de la sauvegarde de l'appli (SMB /
  NFS / SFTP, nouveau crochet `SOCLE_CONFIG_DESTINATION`), fichier horodaté
  `<app>-<hôte>-<AAAAMMJJ-HHMMSS>-c<N>.kconf`, 30 versions gardées par machine. Délai borné (10 à 120 s, 60 par
  défaut) : l'arrêt n'est jamais bloqué ; destination muette = alerte `socle-config-arret`, relevée au démarrage
  suivant.
- **Choix de la configuration au démarrage** : `socle-config-choix.service`, menu sur la console (tty1, avant getty)
  et fonctions pour la page web de l'appli (`demarrage_etat`, `demarrage_differences`, `demarrage_attendre`,
  `demarrage_choisir` avec confirmation revérifiée par root). Versions locales et de la destination avec date et
  heure, la plus récente présélectionnée et prise seule après 30 s (réglable de 0 à 600 s ; au plus 15 min de menu).
  Écran des différences avec la version en service, secrets masqués. Version choisie revérifiée, enregistrée en
  nouvelle version signée puis appliquée (crochet facultatif `SOCLE_CONFIG_APPLIQUER`, sinon redémarrage après
  `boot-complete.target`, sans perdre d'essai de démarrage).
- Réglages `configuration` (`sauvegarde_arret`, `retention`, `delai_envoi_s`, `choix_demarrage`, `delai_choix_s`) ;
  `socle etat` montre la dernière sauvegarde avant l'arrêt et l'état du menu.
- Tests unitaires `tests/test_config_arret_demarrage.py`.
- **Console d'administration sur tty1** : `getty@tty1` lance `socle console`
  (`bin/socle_console.py`, curses de la bibliothèque standard, aucun paquet ajouté) ; écran d'accueil (appli, version,
  machine, adresse web), connexion du compte administrateur de l'appli (nouveau crochet `SOCLE_CONSOLE verifier`,
  5 échecs en 5 min par compte, 15 tous comptes, compteur dans `/run/socle`), puis menu : réseau par carte (DHCP / adresse fixe / aucune, VLAN), passerelle, DNS, nom
  et domaine, NTP et fuseau, test ping / DNS, adresse de l'interface web, mode maintenance, réinitialisation de l'accès
  administrateur (`reset-admin` de l'appli), redémarrer / éteindre confirmés, shell seulement en mode maintenance
  (login du compte de maintenance), français / anglais. Sans crochet `SOCLE_CONSOLE` : agetty habituel.
- Changements faits à la console : identité validée (messages FR / EN), document netplan, traduite par l'appli dans sa
  configuration (crochet `SOCLE_CONSOLE lire` / `ecrire`), enregistrée en **nouvelle version signée** puis appliquée
  (crochet `SOCLE_CONFIG_APPLIQUER`, sinon redémarrage).
- **Essai réseau avec retour arrière automatique** : cartes, VLAN, adresses ou passerelle changés = essai à confirmer
  dans le délai (120 s par défaut, réglage `console.delai_confirmation_s`), à la console ou par la page web de l'appli
  (`essai_confirmer`) ; sinon la version d'avant est reprise (nouvelle version signée, historique conservé) et
  réappliquée, alerte `socle-console-reseau` ; minuterie systemd indépendante du menu ; redémarrage pendant l'essai =
  retour au démarrage suivant : `socle-console-reprise.service` (avant `sysinit.target`, version d'avant réenregistrée
  avant que l'appli applique sa configuration) puis `socle-console-suite.service` (application et alerte une fois
  l'appli lancée, après le menu de démarrage ; délai d'un essai appliqué par redémarrage qui repart là). Configuration
  produite par l'appli relue et comparée à l'identité demandée ; minuterie propre à chaque essai, armée après
  l'application, refus de systemd = retour immédiat ; retour en échec = alerte et nouvel essai dans 60 s ; le choix
  automatique au démarrage garde la version en service pendant un essai.
- Journal d'audit de la console (syslog `authpriv` + `socle/console-audit.jsonl`, 2000 lignes) ; réglages `console`
  (`actif`, `delai_confirmation_s`, `inactivite_min`) ; `socle etat` montre l'essai réseau en cours ; commandes
  `console-valider` et `console-netplan` pour les applis ; variables facultatives `SOCLE_CONSOLE_URL`, `SOCLE_LANGUE`.
- Tests unitaires `tests/test_console.py` (87 tests).

### Sécurité
- Contrôle d'intégrité (`scan_executables`) : un fichier du disque de données est ouvert sans suivre de lien et sans
  blocage (`O_NOFOLLOW | O_NONBLOCK`, type revérifié sur le descripteur). Le compte d'un service pouvait remplacer un
  fichier par une FIFO entre `lstat` et l'ouverture et bloquer à vie le contrôle planifié, qui est en plus borné à
  1 h (`TimeoutStartSec`). Revue de sécurité de l'appliance kyslog / kisk 1.8.0, constat S1-01 ;
  `tests/test_integrite_fifo.py`.
- Exports de configuration chiffrés AES-256-GCM (en-tête authentifié), clé dérivée de la clé de signature de la
  configuration (disque de données) ; signature HMAC de la version revérifiée après déchiffrement ; fichier altéré,
  d'une autre machine ou d'une autre appli, ou dont le nom diffère du contenu signé : refusé. Aucun secret au journal
  ni dans les alertes (sortie du crochet réduite et masquée). Écran des différences : secrets masqués par la structure
  (JSON / YAML), blocs PEM et identifiants d'URL compris. Noms de fichiers de la destination datés dans le futur
  écartés, date du nom comparée à la date d'export signée, 5 Mio au plus par fichier.
- Limite : exports lisibles seulement par la machine qui garde son disque de données (clé de signature) ; disque de
  données perdu = reprise par le `.kbak` de l'appli.
- Console : aucun shell hors mode maintenance (Ctrl-C / Ctrl-Z / Ctrl-\ sans effet, erreur = écran d'accueil
  relancé par getty) ; secret de connexion passé à l'appli sur l'entrée standard, jamais en argument ni au journal ;
  mot de passe à usage unique de la maintenance affiché une seule fois puis effacé de l'écran ; sortie de
  `reset-admin` jamais journalisée ; cibles du ping et de la résolution validées (aucune option passée).

### Modifié
- Paquet `python3-cryptography` requis dans la racine (contrôlé par `integrer.sh`) ; `integrer.sh` active les deux
  nouvelles unités.
- `integrer.sh` installe `socle_console.py` et le dépôt `getty@tty1.service.d/socle-console.conf`, contrôle
  `import curses` dans la racine, active `socle-console-reprise.service` et `socle-console-suite.service` ; `alerte`
  lance le crochet de l'appli sans terminal (entrée fermée, sortie capturée) ; l'application d'une
  version choisie (démarrage ou console) est commune (`_appliquer_version`).
