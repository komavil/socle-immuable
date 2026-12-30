# Correctif expat du socle

`cve-2026.patch` s'ajoute à `expat 2.9.0-1~deb13u1` (Debian 13) tant que Debian n'a pas publié ces correctifs. SHA-256 :
`1b4e99f504d9ac250f0927fd928a1a751562af650a89b212cd05ae1b6b1882ed` (contrôlé par `construction/refaire-expat.sh`).

Seul `expat/lib/xmlparse.c` change. Chaque ligne ajoutée ou retirée a été comparée aux demandes de fusion d'origine : le
correctif en est la réunion exacte, sans ligne de plus ni de moins ; leurs essais ne sont pas repris.

| Partie | Faille | Origine | Fusion amont |
|---|---|---|---|
| `externalEntityInitProcessor2` : cas `XML_TOK_NONE` | CVE-2026-117610 | [PR 1444](https://github.com/libexpat/libexpat/pull/1444) | `2480a0520fee` (2026-10-29, publié dans 2.10.0) |
| `storeAtts` : `attIndex`, `nPrefixes` et `i` en `size_t`, bornes `INT_MAX` | CVE-2026-118370 | [PR 1450](https://github.com/libexpat/libexpat/pull/1450) | `c8c6d89617e7` (2026-10-29, publié dans 2.10.0) |
| `valueDefaultIndex`, `nValueDefaultIndex` (`ELEMENT_TYPE`, `storeAtts`, `defineAttribute`, `dtdReset`, `dtdDestroy`, `dtdCopy`) | CVE-2026-141595 | [PR 1535](https://github.com/libexpat/libexpat/pull/1535) | `d6febd894fd9` (2026-12-02) |
| `defineAttribute` : recherche du doublon pour toute déclaration | CVE-2026-137992 | [PR 1537](https://github.com/libexpat/libexpat/pull/1537) | `ae1ada35c871` (2026-11-30) |

Licence : celle d'expat (MIT). À retirer dès que Debian publie une version qui corrige ces quatre failles.
