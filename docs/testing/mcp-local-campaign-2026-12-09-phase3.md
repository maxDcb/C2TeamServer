# Campagne MCP locale — phase 3 : modules, artefacts et perte de beacon

Date : 2026-12-09. Suite des [premiers tests réels](mcp-local-campaign-2026-12-09-phase2.md). Les opérations ont utilisé le même TeamServer isolé, les deux VM de lab et les binaires beacon/module du lot `0.19.0`. Aucun code source n'a été modifié pendant cette phase.

## Modules et sorties

`list_commands` et `get_command_help` ont fourni la syntaxe de `pwd`. Sur les deux routes actives de la phase 2, `scripts/mcp_operator.py run --ensure-module` a chargé le module compatible puis suivi le job `pwd` jusqu'à `succeeded` et lu sa sortie.

| Cible | Job `loadModule pwd` | Job `pwd` | Sortie |
| --- | --- | --- | --- |
| Kali, beacon `ewNUDaHf…` | `8f1d387330904e14b0185f55c939dbc8` | `b7f07846-b70d-466e-a6d9-547a46a385c2` | `/` |
| Windows, beacon `zD5urjme…` | `2b6a9814bcab45d786173597c6fb70af` | `f2e50722-09d3-4ba9-a43c-f4fd41eeb12c` | `C:\WINDOWS\system32` |

Une relecture du job Windows `whoami` de la phase 2 avec `read_job_output(max_bytes=37)` a produit 13 morceaux et reconstitué exactement les 469 octets de la sortie initiale (SHA-256 `80a7c41ad90d134bbcdc8601d72616a7495c5d877e9284e92a1cc02cc75ff386`). La pagination du résultat durable fonctionne sur ce cas.

## Cycle d'un artefact de test

Un fichier binaire déterministe de 8 193 octets a été envoyé par `upload_artifact`, retrouvé par `list_artifacts`, lu avec `download_artifact(max_bytes=1024)` en 9 morceaux, puis récupéré par `download_artifact_to_file`. Les deux contenus sont identiques au fichier source ; SHA-256 `db8e82fcacaeceb336ecb8be90fad31da698c72a6c10fd1ea68a2e5874b78b17`. L'ID de l'artefact était `2653d446e633af3a503abb77a8391ae6860705fbe9aa817b5bf377225a23acc2`.

Un second `download_artifact_to_file` vers le même chemin a été refusé (`File exists`). `delete_artifact` a réussi, l'inventaire filtré est passé de 1 à 0, et une lecture ultérieure a renvoyé `Artifact not found`. Le fixture local, le fichier récupéré et les résultats structurés restent dans `build-codex-scratch/mcp-campaign-2026-12-09/` ; l'artefact TeamServer a été supprimé.

Observation secondaire : l'artefact créé pendant ce test était catégorisé `upload`/`operator`, mais son champ `source` valait `release`. La provenance affichée paraît trompeuse pour un envoi opérateur ; sa sémantique doit être vérifiée.

## Erreurs et sélection de route

- `get_job` sur un ID inconnu renvoie une erreur MCP avec `NOT_FOUND` ; `get_command_help` sur une commande inconnue renvoie `No help available`.
- **Route incohérente acceptée.** `send_session_command` a reçu le beacon Kali `ewNUDaHf…` avec le listener **Windows** `TqmafyEC…`. Le job `4bedc50f-dc9e-456e-b66a-6af1a3533da6` a été accepté, puis marqué `succeeded` ; sa sortie `/` montre qu'il a effectivement été exécuté par Kali. Les audits d'entrée conservent le listener demandé, sans indiquer dans le reçu la route finalement utilisée.
- Le code `TeamServerListenerSessionService::resolveActiveListenerHash` autorise intentionnellement le repli vers une route unique du même beacon pour gérer une ancienne route. Ici, le listener fourni était actif mais appartenait à l'autre beacon. Le comportement ne croise pas les identifiants de beacon, mais il masque une erreur d'opérateur et contredit l'attente de correspondance stricte des deux hash. **Priorité haute :** distinguer une route historiquement associée au même beacon d'un listener arbitraire ; rejeter ce dernier ou exposer explicitement la route résolue dans le reçu et l'audit.

Les détails bruts de ces appels sont dans `phase3-error-results.json` sous le dossier de campagne ignoré par Git.

## Perte contrôlée de Kali et récupération

Le processus Kali PID `16769` a été arrêté dans la VM après les tests bénins. Un `pwd` soumis ensuite sur son ancienne route, job `87748e16-918c-427f-91b3-5c91490ff5fd`, est resté `queued`. Après environ 31,6 secondes sans preuve de vie, `list_sessions(expected_checkin_seconds=1, missed_proofs=3)` affichait `liveness=suspected_lost`, 26 preuves manquées estimées et un seuil effectif de 3,6 secondes, tandis que l'état de cycle de vie restait `SESSION_STATE_RUNNING`. `get_job(stale_after_seconds=5)` ajoutait `route_liveness=suspected_lost` et `response_outlook=unlikely_while_stale`.

Le beacon Kali a été relancé depuis le même binaire. Il a créé une **nouvelle** session `nUOefXKX19z9ZUsEzB9ynXPTr0nYoEsz`, PID `32938`, sur le même listener. `loadModule whoami` (`10bfdde2d6d1452d817a0bec4d5e15af`) puis `whoami` (`32f34a43-e911-425c-ac16-f868d90ccdf9`) ont réussi sur cette nouvelle session. L'ancienne est restée visible avec `suspected_lost` et son job était toujours `queued` après plus de 91 secondes, sans réponse ni transition terminale.

**Priorité haute :** permettre d'annuler ou d'expirer un job lié à une session disparue, avec un état terminal et une raison distincte de l'échec d'exécution. La liveness actuelle avertit correctement l'opérateur, mais ne résout pas la file durable. Une nouvelle session issue du même hôte ne récupère pas automatiquement les jobs de l'ancien hash ; il faut le signaler clairement. Le champ `last_seen_at_ms=0` sur les sessions actives, déjà relevé en phase 2, demeure présent.

Les reçus et snapshots de ce scénario sont dans `phase3-loss-results.json`. Le TeamServer, les deux listeners, le beacon Windows et la **nouvelle** beacon Kali sont restés actifs pour la suite. L'ancienne session Kali et son job en attente ont été conservés comme preuve du cas de perte.

## Suite proposée

1. Corriger la sélection de route incohérente et exposer la route réellement résolue dans les reçus de commande.
2. Définir la politique d'expiration ou d'annulation d'un job quand sa session ne répond plus, puis tester le retour éventuel de la même beacon sans assimiler absence de preuve de vie à une mort certaine.
3. Renseigner `last_seen_at_ms` sur le flux des sessions actives et clarifier la provenance `source` des artefacts opérateur.
4. Poursuivre la campagne fonctionnelle avec SOCKS, Vault et des modules supplémentaires sur ce lab. Le parcours autonome par une nouvelle session Codex reste non validé, conformément au refus observé en phase 2.
