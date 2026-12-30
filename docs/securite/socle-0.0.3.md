# Revue du socle 0.0.3 (2026-12-29)

Un relecteur distinct de l'auteur du code, sur toute la différence avec la 0.0.2 : redémarrage « nettoyage », voie `services` des applis
en paquet Debian, exigence de redémarrage complet, compilation Python, flux GitHub, compatibilité. Lecture et tests ; **aucun essai sur
une machine** (systemd, EFI, cluster DRBD).

| Constat | Gravité | Suite | Test |
|---|---|---|---|
| Redémarrage automatique après un écart d'intégrité permanent (exécutable posé par un service, ESP changée) : boucle | haute, réglage coupé d'usine | corrigé : liste des écarts qu'un redémarrage corrige, une fois par jour au plus, noté avant d'être demandé | `test_integrite_en_echec_redemarre_une_fois_par_une_unite_a_part` |
| Cluster : un report du socle comptait comme un refus de l'appli ; l'ordre des nœuds se perdait, les deux pouvaient redémarrer ensemble | moyenne | corrigé : comptes séparés, délai différent | `test_appli_ne_compte_que_ses_propres_refus` |
| Deux « nettoyages » à la fois, ou une mise en service pendant l'accord : l'abandon de l'un rouvrait l'appli fermée pour l'autre | moyenne | corrigé : verrou propre, tenu de la question à la fin ; appli laissée à celui qui a pris la main | `test_un_seul_nettoyage_a_la_fois`, `test_mise_en_service_ou_arret_pendant_laccord_appli_laissee_fermee` |
| Demande d'un administrateur absorbée par une reprise planifiée | basse | corrigé : unités distinctes | `test_appli_ne_compte_que_ses_propres_refus` |
| Fichier d'essai abîmé, sortie de crochet hors UTF-8 : erreur Python, ni alerte ni nouvel essai | basse | corrigé | `test_essai_ou_sortie_de_crochet_illisibles` |
| Bascule choisie par l'administrateur reportée par un « nettoyage » en cours | basse | corrigé : arrêt déjà en cours reconnu avant tout report | `test_mise_en_service_ou_arret_pendant_laccord_appli_laissee_fermee` |
| Trois modifications volontaires du code passaient les tests | basse | corrigé : tests qui exécutent le code | les précédents, `test_ecriture_commencee_pendant_laccord` |
| `--motif demande` non documenté | basse | corrigé (`docs/technique.md`) | |

Second tour, sur les corrections (aucun défaut haut ni moyen) :

| Constat | Gravité | Suite | Test |
|---|---|---|---|
| Mise en service annulée avant d'avoir fermé l'appli : ni elle ni le « nettoyage » abandonné ne la rouvraient | basse | corrigé : « fermée » noté juste avant l'appel | `test_mise_en_service_dite_engagee_seulement_apres_avoir_ferme_lappli` |
| Bascule encore reportable entre son écriture et le redémarrage | basse | corrigé : verrou des mises à jour tenu | `test_bascule_tient_le_verrou_jusqu_au_redemarrage` |
| Demande d'un administrateur pendant un « nettoyage » planifié : remise, puis perdue | basse | corrigé : refusée tout de suite, avec la raison | `test_un_seul_nettoyage_a_la_fois` |

Troisième tour, sur les deux derniers changements du code (unité absente ignorée ; bascule sans verrou sur une machine à une image), par un
autre relecteur. Aucun défaut haut :

| Constat | Gravité | Suite | Test |
|---|---|---|---|
| Aucune unité active : « systemctl start » sans nom échouait, la bonne version était rejetée et ses essais perdus | moyenne | corrigé : voie écartée avant toute coupure, essais gardés | `test_services_arretes_ou_en_echec_version_gardee` |
| Unité mal nommée dans `SOCLE_SERVICES` : ignorée sans le dire, l'ancien code restait en mémoire après une mise en service dite réussie | moyenne | corrigé : dite au journal ; construction refusée si elle n'est dans aucune image | `test_unite_declaree_mais_absente_de_la_machine`, `test_garde_fou_service_declare_absent_refuse` |
| Service en échec ou en cours d'arrêt : jamais relancé, mise en service dite réussie (existait avant) | moyenne | corrigé : voie écartée, le redémarrage complet repart de zéro | `test_releve_des_unites`, `test_services_arretes_ou_en_echec_version_gardee` |
| Unité sans fichier mais en cours d'arrêt : `/usr` remplacé sans attendre sa fin | basse | corrigé : ignorée seulement si elle est arrêtée | `test_releve_des_unites` |
| Machine à une image : un « nettoyage » pouvait défaire une bascule, ou un redémarrage couper une écriture | basse | corrigé : même verrou qu'à deux images | `test_bascule_tient_le_verrou_jusqu_au_redemarrage` |
| Cinq modifications volontaires du code passaient les tests | basse | corrigé ; elles échouent toutes | les précédents, `test_unite_arretee_au_releve_quand_meme_arretee` |

Quatrième tour, sur ces corrections (aucun défaut haut) :

| Constat | Gravité | Suite | Test |
|---|---|---|---|
| Travail planifié en échec (sauvegarde vers un NAS éteint) : voie `services` refusée à tort jusqu'au passage suivant | moyenne | corrigé : `oneshot` sans `RemainAfterExit` pas compté | `test_travail_planifie_en_echec_n_ecarte_pas_la_voie` |
| État que `systemctl` ne donne pas : unité arrêtée, jamais relancée | basse | corrigé : voie écartée | `test_releve_des_unites` |
| `SOCLE_SERVICES` lu autrement à la construction que sur la machine | basse | corrigé : même lecture, noms contrôlés | `test_garde_fou_service_declare_absent_refuse` |
| Avertissement au journal à chaque consultation | basse | corrigé : une ligne par mise en service | `test_unite_declaree_mais_absente_de_la_machine` |

Trouvé ensuite par la relecture d'une appli en cluster (moyenne) : « nettoyage » demandé par un administrateur pendant l'écriture d'une
image, remis de 15 min par le socle ; la machine redémarrait alors sans personne devant. Corrigé : refusé tout de suite avec la raison,
test `test_demande_dun_administrateur_jamais_remise_par_le_socle`.

Cinquième tour, par un autre relecteur, sur les deux derniers commits (`3ba1822`, `2a5cb9d`). Aucun défaut haut ni moyen :

| Constat | Gravité | Suite | Test |
|---|---|---|---|
| Travail planifié en cours au moment de la mise en service (`3ba1822` ne traitait que celui en échec) : « systemctl start » attendait sa fin et rendait son échec ; au-delà de 5 min, ou s'il échouait, la bonne version était rejetée. Existait avant ; fenêtre étroite (kstore et kassette, contrôle de la coupure toutes les 5 min) | basse | corrigé : relancé sans attendre, ne juge plus la version ; seul en marche, la voie est écartée | `test_travail_planifie_en_cours_ne_juge_pas_la_version`, `test_travail_planifie_seul_en_cours_ecarte_la_voie` |

`2a5cb9d` relu, rien trouvé : refus dès le début, pendant l'accord et à la reprise d'un « plus tard » de l'appli, appli rouverte après
abandon, message traduit, alerte acquittable. Lecture de `SOCLE_SERVICES` à la construction relue aussi, avec les unités des huit applis en
`appliance/`, de kassette et de kstore.

Trouvé par l'auteur pendant la relecture : une bascule demandée et pas encore prise était effacée par l'abandon du « nettoyage » ;
elle est rendue.

Vérifié sans rien trouver : verrou des mises à jour (ni réentrance ni interblocage), liste des paquets (lien, droits, taille, Unicode, fins
de ligne, doublons, ajout, retrait), « complet depuis » vide ou illisible, `.pyc` identiques entre deux constructions et validés par
empreinte, empreintes des conteneurs Debian, formats 0.0.2 dans les deux sens, crochets actuels de trois applis.

## Accès système, réinitialisation et écrans (2026-12-30)

Relecture par l'auteur ; pas encore par un autre relecteur.

| Point examiné | Constat | Suite | Test |
|---|---|---|---|
| Empreinte de root passée à `usermod -p` | basse : ligne de commande lisible par le compte de l'appli | corrigé : `chpasswd -e`, entrée standard | `test_empreinte_jamais_en_ligne_de_commande` |
| Mot de passe root en clair | jamais écrit, affiché ni journalisé ; empreinte yescrypt sur la partition de configuration, hors de portée du service | conforme | `test_mot_de_passe_root_empreinte_seule` |
| Devinette à la console | mêmes limites que le compte administrateur (5 par compte, 15 en tout, en 5 min) ; même calcul sans mot de passe défini | conforme | `test_console_connexion_root_puis_menu` |
| Durée dont la minuterie est perdue | basse : comptée comme fermée, mais serveur SSH encore en marche | corrigé : refermé par le contrôle de 5 min | `test_ouvrir_une_heure_puis_fin` |
| Ouverture en échec au milieu | tout est refermé | conforme | `test_ouverture_en_echec_tout_est_referme` |
| Clé SSH avec option (`command=`), RSA courte | refusée | conforme | `test_cles_ssh` |
| Port 22 après rechargement du pare-feu | remis seulement si l'accès est ouvert ; règles de l'appli intactes | conforme | `test_pare_feu_dans_chaque_chaine_d_entree` |
| Mot de passe redéfini depuis l'ISO | présence physique ; clés et ouverture permanente retirées, alerte rouge et journal au démarrage suivant | conforme | `test_depannage_redefinit_root_sans_l_ancien` |
| Réinitialisation demandée par un service compromis | confirmation du moteur root, refus possible de l'appli, sauvegarde exigée avant | conforme | `test_reinit_refusee_par_l_appli_ou_sans_sauvegarde` |
| Effacement qui suit un lien ou entre dans un volume | impossible : liens retirés sans être suivis, montages laissés | conforme | `test_reinit_ne_franchit_pas_un_montage` |
| Images affichées | seulement celles de l'image vérifiée | conforme | `test_theme_complet` |

Quand l'accès est ouvert, root peut tout changer jusqu'au redémarrage, y compris les données et l'historique signé. C'est le but de
l'accès ; il est journalisé hors de la machine si un syslog distant est réglé.

## Limites

- Une appli en cluster ne doit pas fonder sa sûreté sur le seul ordre des nœuds : elle vérifie l'état de la réplication à chaque appel.
- Accord donné par une appli qui ne connaît pas `apres nettoyage annulee`, puis abandon : elle reste fermée jusqu'à la fin de sa pause.
- `/usr/sbin/socle` relit `socle.py` à chaque appel : Python ne garde pas compilé le fichier qu'il lance.
- Limites de `socle-0.0.1.md` et de `socle-0.0.2-voies.md` : inchangées, sauf l'exigence « complet » d'une version sautée, tenue.

À confirmer sur banc : `bootctl set-oneshot ''`, refus de redémarrage par systemd, redémarrage automatique lancé par `systemd-run` ;
`systemctl stop` sur une unité absente, masquée ou illisible ; prise ou minuterie qui relance un service pendant le remplacement de `/usr`.
