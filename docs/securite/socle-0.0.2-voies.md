# Revue du socle 0.0.2 : mise en service sans vrai redémarrage (2026-12-29)

Trois relecteurs (attaque, systemd et montages, noyau et stockage), deux tours chacun : constats, puis discussion croisée et
relecture des corrections. Lecture du code et des sources de systemd 257, cryptsetup 2.7.5 et Linux 6.12 ; **aucun essai sur une
machine**. Aucun contournement de signature, d'empreinte, de paire ou d'ancienne version trouvé.

| Constat | Gravité | Suite |
|---|---|---|
| `veritysetup open` sans `--shared` : aucune voie courte ne pouvait aboutir | haute | corrigé |
| `static-nodes.conf`, écrit par systemd, écartait toujours le soft-reboot | haute | corrigé, liste exacte |
| Unités `DefaultDependencies=no` non rejouées : machine sans adresse IP | haute | voie écartée ; à corriger dans chaque appli |
| Demande de redémarrage tuée avec l'unité qui la lance | haute | corrigé, la demande est attendue |
| Service compromis : root écrit où il veut pendant la préparation (`.socle-init` remplacé par un lien) | haute | corrigé, la préparation n'écrit plus sur le disque de données |
| Socle non prouvé et appli que l'ancien socle refuse : machine sans appli | haute | corrigé, paire avec l'ancien socle exigée |
| kstore HA : DRBD actif des deux côtés après un soft-reboot | haute | voie à ne jamais déclarer (`docs/technique.md`) |
| Microcode et micrologiciels changés, soft-reboot dit réussi | moyenne | corrigé, archive de chaque fabricant comparée |
| Essai perdu quand la voie courte est refusée ou tuée | moyenne | corrigé, essai rendu |
| Mémoire de `kexec` fausse, cartes réseau non revenues | moyenne | corrigé |
| VM avec une carte réelle attribuée prise pour une machine virtuelle | moyenne | corrigé |
| Réglages posés dans `/run` par leur seul préfixe | moyenne | corrigé ; reste un constat, pas une barrière |
| Tube ou JSON imbriqué sur le disque de données : contrôle de santé bloqué | moyenne | corrigé |
| Verrou des mises à jour tenu par n'importe quel compte | moyenne | corrigé |
| Verrou tenu : contrôle de l'ESP noté bon sans être fait | moyenne | corrigé |
| Redémarrage refusé par logind, services laissés arrêtés | moyenne | corrigé, demandé à systemd, sinon services rendus |
| Fichiers d'identité périmés après la bascule | moyenne | corrigé |
| Appli à chaud validée sans démarrage | moyenne | corrigé, elle garde ses essais |
| Version notée « plus haute » avant preuve, suivi non filtré, maintenance ouverte pendant la préparation, limite de ligne | basse | corrigé |
| Réglages des voies et mémoire de `kexec` sur le disque de données | basse | accepté, limite écrite |
| Exigence « complet » perdue si une version est sautée | basse | corrigé en 0.0.3 (`complet-depuis`) |

À confirmer sur banc : chaque voie de bout en bout, coupures comprises, sur VMware, Proxmox, Hyper-V et un serveur physique.
