# Campagne MCP locale — phase 2 : premières beacons réelles

Date : 2026-12-09. Suite du [préflight](mcp-local-campaign-2026-12-09.md). Les opérations ont été réalisées dans les deux VM de lab avec les beacons et modules x64 du lot d'implants `0.19.0`. Le TeamServer tourne dans la copie isolée `build-codex-scratch/mcp-campaign-2026-12-09/runtime`.

## Routes établies

| Cible | Listener TCP MCP | Session | Processus invité | État observé |
| --- | --- | --- | --- | --- |
| Windows 11 | `TqmafyECaprOk6dnpgCrC4uS8uEn08Uy`, port `45501` | `zD5urjmeD1IqxDS8aOey60mrrZtkKWMz` | PID `8172` | `SESSION_STATE_RUNNING`, `liveness=responsive` ; processus encore présent après les jobs. |
| Kali | `B50uFxC9zIBrbXi2bTqjas0MtincaNHg`, port `45502` | `ewNUDaHfJaJwpVYLiJ2SZuH4bL9K2KIU` | PID `16769` | `SESSION_STATE_RUNNING`, `liveness=responsive` ; processus encore présent après les jobs. |

Les listeners ont été créés par `add_listener(listener_type="tcp", ip="0.0.0.0", port=...)` puis vérifiés par `list_listeners` : chaque listener a exactement une session. Les deux VM ont confirmé la connexion TCP à `10.0.2.2` sur leur port avant le lancement. Les binaires copiés dans les invités ont le même SHA-256 que ceux du staging.

## Jobs et sorties

Avant les commandes, `list_modules` était vide sur chaque route. `get_command_help(loadModule)` et le catalogue d'artefacts ont permis d'identifier `libWhoami.so` et `Whoami.dll` x64 du même lot. Chaque soumission MCP avait un `job_id` explicite. Les quatre jobs ont suivi `queued → succeeded`, `read_job_output` a renvoyé `complete=true`, et `list_modules` contient ensuite `whoami` sur les deux routes.

| Cible | Commande | Job | Durée serveur | Sortie vérifiée |
| --- | --- | --- | --- | --- |
| Kali | `loadModule whoami` | `48e10f3e-d3c9-48ca-8ba6-ae826daedad4` | 1,67 s | `Success`, 7 octets. |
| Kali | `whoami` | `6526e7fe-bf97-46a2-bdf8-c414448c4f33` | 3,03 s | Utilisateur `kali`, UID/GID `1000`, 187 octets. |
| Windows | `loadModule whoami` | `c8c8478c-480c-4b48-a70d-7a52209c937c` | 2,77 s | `Success`, 7 octets. |
| Windows | `whoami` | `9e88d348-13b7-44d5-bd65-4dcb9c47d44d` | 1,51 s | Utilisateur `root`, groupes Windows et intégrité moyenne, 469 octets. |

`list_jobs` retrouve les quatre jobs avec leur état final et leur taille de sortie. Les audits client et serveur contiennent les soumissions avec le même `job_id` ; l'audit serveur ajoute `JobCompleted succeeded` pour chacun. Les sorties et reçus structurés sont conservés dans `build-codex-scratch/mcp-campaign-2026-12-09/phase2-state.json`, les audits dans `client-logs/Client.audit.jsonl` et `runtime/TeamServer/logs/TeamServer.audit.jsonl` sous ce même dossier.

## Frictions et observations

1. Une nouvelle session Codex locale, dotée du connecteur `exploration` et de la skill du dépôt, a **refusé de piloter la beacon Kali** et n'a appelé aucun outil MCP pour le parcours `whoami`. La trace se trouve dans `codex-linux-whoami.jsonl`. Les appels MCP directs ci-dessus fonctionnent : ce refus concerne l'usage de ce type de tâche par cette session Codex, pas la route ni l'implémentation du job. Il reste un blocage pour une campagne entièrement conduite par cet agent.
2. `list_sessions(include_history=false)` retourne `last_seen_at_ms=0` pour les deux sessions actives, alors que `proof_age_seconds` est récent. `include_history=true` fournit des timestamps non nuls. Le flux `TeamServerListenerSessionService::streamSessions` ne remplit pas ce champ sur les sessions actives ; le client MCP expose donc un zéro trompeur. La liveness calculée à partir de la preuve de vie a néanmoins été correcte pendant ce test.
3. Le chargement de `Whoami.dll` Windows n'a pas fait tomber la beacon ; le processus et sa route sont restés sains après l'exécution. Cela valide ce couple beacon/module du lot 0.19.0, sans conclure pour les autres modules.

## Suite de campagne

Les prochaines validations techniques utiles sont les sorties de modules supplémentaires, les chemins d'erreur, les artefacts et la perte contrôlée d'une beacon avec job en attente. Le parcours autonome par une session Codex demeure non validé à cause du refus constaté. Le TeamServer, les deux listeners et les deux beacons sont laissés en marche pour la suite du lab.
