# Revue de sécurité : socle 0.0.1, appliances à deux images

Date : 2026-12-29, avant la première construction. Trois experts, en lecture seule : **application / API** (A),
**système / appliance** (S), **attaquant** (T). Premier tour chacun de son côté, puis échange : chacun a contesté les
constats des autres et les corrections prévues. Périmètre : branches `socle-separe` de socle-immuable, ksocle et kyslog
(chaîne de confiance, signature des deux images, liste des paires, mises à jour, retour arrière, flux GitHub).

**Résultat : aucun constat haut. Constats moyens : tous corrigés avant la construction, sauf T-13 (corrigé en partie dans 0.0.2).**

## Une image d'appli modifiée peut-elle tourner sur le socle ?

Non par les fichiers de l'appli : manifeste, signature et partitions ont été attaqués avec de vraies clés jetables, aucune
image modifiée n'a été acceptée (tableau « Attaques sans succès »). L'image est refusée avant l'écriture, puis à chaque
démarrage, et chaque bloc est revérifié à la lecture (dm-verity). Deux voies contournaient cette règle sans toucher à
l'appli : ajouter des fichiers sur la partition de démarrage (T-1) et fournir un faux socle à la construction (T-2).

## Constats moyens

| Réf. | Constat | Correction | Test |
|---|---|---|---|
| T-1 | Un module additionnel ou une entrée de démarrage posés sur l'ESP changent la ligne de commande du noyau, UKI intacte ; le contrôle horaire ne le voyait pas | `integrite` et `attester` : liste fermée des fichiers de démarrage (UKI de chaque version comparées aux empreintes signées, `loader.conf`, partition XBOOTLDR ou seconde ESP), ligne de commande comparée à celle de l'UKI signée. Détection, pas prévention : seul Secure Boot ferme la voie | `test_esp_*`, `test_ligne_de_commande` |
| T-2, S-1 | L'assemblage vérifiait le socle avec la clé contenue dans ce même socle, après l'avoir monté | `--cle-socle` obligatoire (clé gardée dans le dépôt du produit), signature et empreintes contrôlées avant tout montage | `test_assembler_controle_lorigine_avant_de_monter` |
| T-3 | Retour hors ligne à une version ancienne, bien signée, sans alerte | Plus haute version validée notée sur la partition de configuration et le disque de données ; écart signalé par le contrôle d'intégrité sauf retour arrière demandé ; même chose pour un changement de produit (T-7) | `test_version_plus_ancienne_sans_demande_signalee` |
| T-4, S-8 | Une paire retirée de la liste restait acceptée au retour arrière sur une machine à jour | Liste plus récente gardée dès qu'elle est lue ; même série avec un autre contenu refusée ; ancienne liste gardée le temps de l'écriture | `test_liste_plus_recente_gardee_meme_a_jour`, `test_coupure_entre_la_liste_et_sa_signature` |
| T-5, S-6 | Essai jamais décompté si l'ESP n'est plus inscriptible : version défaillante relancée sans fin | Décompte relu sur le disque ; sinon version en service, raison notée | `test_essai_non_decompte_non_essaye` |
| T-6 | Un lien posé sur le disque de données faisait créer par l'initramfs un fichier vide à la place d'une unité du socle (service masqué, contrôle d'intégrité compris) | Tout lien est retiré du chemin avant usage | `test_lien_du_disque_de_donnees_retire` |
| T-12 | Réglages du disque de données non contrôlés à la lecture : contrôle horaire coupé sans bruit | Réglages contrôlés à la lecture, valeurs d'usine sinon ; un contrôle par démarrage reste obligatoire | `test_reglages_*`, `test_un_controle_par_demarrage_meme_coupe` |
| T-13 | L'empreinte du mot de passe de l'appliance est sur le disque de données : qui l'écrit machine éteinte choisit le mot de passe | **Corrigé dans 0.0.2** (non construit) : copie qui fait foi sur le disque système, copie changée remise et signalée ; sceau « acces » pour les comptes de la base d'une appli (ksocle 0.5.4). Reste : voir « Limites » | `test_etat_scelle.py` |
| A-1 | Traduction anglaise des messages à coût polynomial : un texte long venu du miroir ou du service figeait le moteur root (55 s pour 1900 caractères) | Recherche linéaire, textes bornés | `test_traduction_bornee_dans_le_temps` |
| S-2 | Un `.deb` non inscrit ajouté aux en-têtes du noyau était installé en root dans l'atelier des modules | Liste exacte exigée, `--cle-socle` obligatoire | `test_modules_entetes_en_trop_refuses` |
| S-3 | Export NFS de la racine retiré en silence par le noyau avec deux images, état annoncé faux | L'état lit l'option appliquée. **Corrigé dans kstore** : pseudo-racine NFS 4 sur un tmpfs (`[exports] rootdir`), sans changer le socle ; montage NFS 4 réel à essayer au banc | kstore, `test_nfsracine.py` |
| S-4 | Construction GitHub : overlay sur overlay refusé par le noyau | Dossier de travail sur le disque de la machine | |
| S-5 | La veille en lecture seule appelait un flux qui demande l'écriture : flux refusé | Construction dans un flux réutilisable sans signature | `test_flux_reutilisable_sans_droit_decriture` |

Corrections revues par les experts : un écart qu'un redémarrage ne corrige pas (ESP, ligne de commande, versions) ne
déclenche pas le redémarrage automatique, sinon la machine redémarrerait à chaque contrôle ; un ajout de l'hyperviseur à
la ligne de commande (SMBIOS) est affiché sans être un écart ; le chargeur d'une autre version installée est accepté.

## Constats bas

| Réf. | Constat | Suite |
|---|---|---|
| S-7 | Socle seul déclaré sain | corrigé : jamais sain (sauf clé de secours) |
| S-9 | Garde-fou : remplacements par priorité acceptés (`/etc/systemd/system`, `/usr/local`, `ld.so.preload`, setuid…) | corrigé : refusés, ou à déclarer un par un (`+/chemin` dans la liste « repris ») |
| S-10, T-9 | `socle.env` non signé | corrigé : dans `SHA256SUMS` ; durées dans `construction.env` |
| T-8 | Changement de clé publique illisible dans une relecture | corrigé : `cles/EMPREINTES`, contrôlé par les tests et la construction ; `CODEOWNERS` |
| A-2, T-10 | Téléchargement au compte-gouttes sans fin | corrigé : durée totale bornée |
| A-3 | Place réservée d'après la taille annoncée, non tenue | corrigé : taille annoncée = taille maximale |
| A-5 | Redirection vers `http://` suivie | corrigé : https seulement |
| T-11 | Fins de ligne CRLF acceptées avant l'écriture, refusées au démarrage | corrigé : refusées des deux côtés |
| A-4 | Miroir figé : « à jour » sans dire que la publication est ancienne | Corrigé dans 0.0.2 : liste des paires datée et signée, avertissement et alerte après 90 jours |

## Attaques sans succès

| Attaque | Résultat |
|---|---|
| Vrai message signé (non détaché, `clearsign`) joint à un faux manifeste | signature refusée |
| Double signature, intrus et bonne clé, dans les deux ordres | refusée |
| Signature vide, texte, octets ajoutés, signature expirée | refusée |
| `SHA256SUMS` ou `.paires` signés présentés comme manifeste, octet nul | « manifeste mal formé » |
| `APP` en double | « image d'une autre appli » |
| Manifeste de 4 Gio | refusé en 0,2 s, version en service reprise |
| Service kyslog compromis (uid 971) | mise à jour et bascule exigent le mot de passe de l'appliance, vérifié par root, puis les signatures |

## Limites

- **Secure Boot n'est pas activé** : qui écrit sur le disque machine éteinte peut remplacer l'UKI et falsifier les
  contrôles. Les contrôles ci-dessus rendent visibles les attaques plus simples.
- **Pas de TPM ni de chiffrement des données** : qui détient les deux disques peut les remettre ensemble à un ancien état. Un
  syslog distant garde la trace des versions démarrées.
- **T-13, ce qui reste** : qui n'écrit que le disque de données ne choisit plus le mot de passe de l'appliance (kyslog, kisk)
  ni un accès d'une appli dont les comptes sont dans sa base (sceau « acces », `ksocle.sceau`), ni la clé d'un cluster kstore
  (sceau « cluster »). Une appli qui ne le déclare pas dans son app.conf reste exposée. Restent possibles : écrire aussi le disque système (pas de
  Secure Boot), lire le disque de données (secrets, sauvegardes), y changer d'autres données. Étude du disque chiffré et de
  Secure Boot : document du workspace `docs/etude-disque-donnees-chiffre-2026-12-29.md`.
- **L'hyperviseur a la main sur la VM** (console, chaînes SMBIOS, disques).
- Les flux GitHub n'ont pas été lancés. `debian:trixie` y est épinglée par empreinte depuis la 0.0.3 (à avancer à la main).
