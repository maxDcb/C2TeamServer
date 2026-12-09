# Campagne MCP locale — corrections et rejeu de la phase 3

Date : 2026-12-09. Rejeu sur le TeamServer isolé de `build-codex-scratch/mcp-campaign-2026-12-09/runtime`, avec les beacons Windows et Kali du lot `0.19.0`. Les listeners ont été recréés après les redémarrages du TeamServer ; la base de jobs et les preuves de test ont été conservées. Aucun service hors de ce lab n'a été redémarré.

## Comportements corrigés

- `beacon_hash` est la cible obligatoire des commandes et arrêts de session. `listener_hash` est facultatif et sert d'indice de route ; le TeamServer choisit l'unique route active du beacon ou demande un indice si plusieurs routes sont possibles. La commande d'aide et le script `mcp_operator.py` acceptent aussi le beacon seul.
- Le flux des sessions actives remplit `last_seen_at_ms` à partir de l'âge de la dernière preuve de vie. Le client continue de distinguer `SESSION_STATE_RUNNING` du diagnostic `suspected_lost` : une preuve tardive ne prouve pas une mort définitive.
- `cancel_job` enlève atomiquement une tâche de la file du TeamServer avant livraison, puis enregistre `cancelled` et `cancelled_by_operator` dans la base durable. Une tâche déjà livrée est refusée ; il n'y a pas d'expiration automatique à partir de la seule liveness. Une migration SQLite préserve les anciens jobs et événements et ajoute l'état `cancelled` à la contrainte de la table.
- Les artefacts téléversés indiquent `source=operator`. Le calcul de leurs IDs conserve l'ancien préfixe de hachage afin que les références déjà distribuées restent valides.
- Après un redémarrage du TeamServer, un beacon encore actif peut avoir des modules chargés que l'inventaire mémoire du serveur ne connaît plus. La réponse explicite `Module already loaded` rétablit l'état `loaded` côté serveur ; le script opérateur poursuit alors la commande demandée et expose `module_state_reconciled=true`.

## Rejeu réel

| Vérification | Résultat observé |
| --- | --- |
| Sessions Windows et Kali après redémarrage | Reconnexion sur les nouveaux listeners, `liveness=responsive`, `last_seen_at_ms>0`. |
| `whoami` avec le seul `beacon_hash` | Jobs `succeeded` et sorties lues sur les deux VM. Le premier `--ensure-module` après redémarrage a rencontré `Module already loaded`, puis la commande réelle a réussi. Le second appel Windows n'a plus soumis de chargement. |
| `get_command_help(pwd, beacon_hash=Windows)` | Aide non vide sans listener. |
| Ancien listener fourni comme indice pour `pwd` Windows | Job `cd9cf3fa-b13c-4d55-9f3e-722d9e91c6ef` exécuté sur la nouvelle route et terminé `succeeded`. Le reçu garde l'indice soumis ; il ne prétend pas prouver la route résolue. |
| Annulation d'un job déjà terminé | Refus `FAILED_PRECONDITION`, sans faux état `cancelled`. |
| Perte contrôlée de Kali, PID 32938 | L'ancienne session est passée à `suspected_lost`, avec `last_seen_at_ms>0`. Le job `4fabcb71-4929-42af-a351-4181f9e05402` était `queued` et `response_outlook=unlikely_while_stale` ; `cancel_job` l'a mis à `cancelled`. Une seconde annulation a renvoyé le même état. |
| Redémarrage du TeamServer puis nouvelle beacon Kali | La nouvelle session `KAOCBcRAaqNLwIH1eUMwADGFrY7aaYC1` est `responsive`. Le job annulé est resté `cancelled` dans SQLite. |
| Artefact opérateur | Le fichier de test de la phase 3 a été téléversé, affiché avec `source=operator`, puis supprimé. Son ID `2653d446e633af3a503abb77a8391ae6860705fbe9aa817b5bf377225a23acc2` est identique à celui d'avant correction. |

Les reçus structurés du rejeu se trouvent dans `build-codex-scratch/mcp-campaign-2026-12-09/corrections-*.json` (dossier ignoré par Git). Le TeamServer isolé, ses deux listeners et les beacons Windows/Kali sont actifs en fin de test.

## Validation automatisée

- Configuration CMake Release avec tests, compilation complète et `ctest` : 86/86 tests réussis.
- Tests Python du client : 417/417 réussis.
- `validate_release_bundle` et `packaging/validate_release.py` : réussis.
- Compilation Python des fichiers modifiés et `git diff --check` : réussis.

## Limites conservées

Le listener reste nécessaire comme indice si un même beacon présente plusieurs routes actives que le TeamServer ne peut pas départager. Une annulation ne concerne que les tâches encore dans sa file ; une absence de preuve de vie ne transforme pas automatiquement un job en échec. La route réellement empruntée n'est pas encore inscrite dans le reçu durable du job.
