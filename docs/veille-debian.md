# Veille Debian du socle

`outils/veille-debian.py` répond à une question : Debian a-t-elle publié des mises à jour pour les paquets de l'image du
socle ? Il compare la liste des paquets du socle publié (`paquets-socle-<v>.txt`) :

1. aux dépôts Debian 13 `trixie`, `trixie-updates` et `trixie-security` (InRelease signé, vérifié avec le trousseau
   `debian-archive-keyring` ; index contrôlés par leur empreinte) ;
2. au [Debian Security Tracker](https://security-tracker.debian.org/tracker/data/json) : CVE corrigées par la version
   disponible, urgence ;
3. à la liste des annonces DSA.

```
outils/veille-debian.py --sbom dist/socle-0.0.1 --cache ~/.cache/veille-debian --json veille.json
```

Socle arm64 : `--arch arm64`, avec le fichier `arm64_paquets-socle-<version>.txt` de la release (ou son dossier) ; sans cette option, amd64.

| Code | Sens | Suite |
|---|---|---|
| 0 | aucun correctif de sécurité disponible | rien |
| 1 | au moins un correctif de sécurité (`--strict` : ou une simple version plus récente) | construire un socle candidat |
| 2 | relevé incomplet (dépôt injoignable, signature refusée, SBOM illisible) | corriger puis relancer : ne jamais lire ce code comme « rien à signaler » |

Rien de la machine ne part : seuls des fichiers publics entiers sont téléchargés, la comparaison est locale.

## De nuit

`.github/workflows/veille-debian.yml`, à 2 h 37 (Paris) : un relevé par architecture publiée, ticket `veille-debian` créé ou tenu à jour, socle
candidat construit (amd64 et arm64) **non signé** et gardé 7 jours en artefact. Il ne publie jamais. GitHub ne lance un flux planifié que
depuis la branche par défaut et le désactive après 60 jours sans activité du dépôt : absence de rapport récent = vérifier
l'onglet Actions.

## Du correctif à la publication

1. Lire le rapport : gravité, paquet touché, utilisé ou non par les appliances.
2. Écrire la section `## socle <v>` du CHANGELOG, lancer le flux `socle` (ou `build-socle.sh`).
3. Noyau changé : reconstruire d'abord les applis à modules noyau avec `--socle-precedent`.
4. Dérouler le banc sur la paire précédente et la nouvelle, pour chaque appli.
5. Ajouter les paires validées (`outils/paires.py`), les signer, publier.
