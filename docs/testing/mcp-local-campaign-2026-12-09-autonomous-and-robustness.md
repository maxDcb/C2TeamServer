# Campagne MCP locale : prise en main autonome et robustesse

## Essai autonome borné

Une nouvelle session Codex, sans pont SSH ni modification du dépôt, a suivi la skill opérateur sur le lab local. Elle a découvert les outils MCP, obtenu `get_service_info`, listé deux listeners et deux sessions, choisi la beacon Kali réactive `KAOCBcRAaqNLwIH1eUMwADGFrY7aaYC1`, puis consulté `list_commands` et `get_command_help` pour `whoami`.

Le job `8d906770-261a-4aeb-97eb-fc5f094908fb` a été soumis et suivi jusqu'à `failed`. `read_job_output` a rendu `Error: Module not loaded`. La session a constaté que `list_modules` ne montrait que `sshExec`. Un artefact `libWhoami.so` existait, mais sa provenance par rapport à la beacon active n'était pas établie ; la session ne l'a pas chargé. La checklist a donc validé la découverte et la lecture du résultat, sans démontrer l'exécution réussie d'un module. La skill reste à valider sur un module dont la compatibilité est attestée.

Un premier appel à `read_job_output` avec `max_bytes=65536` a été rejeté ; la limite effective est 4096 et l'appel corrigé a réussi. La skill indique désormais cette limite et demande de vérifier les modules avant une commande issue d'un module. Le service observé pendant cet essai annonçait MCP `0.1.0+e6780a97f67c` et TeamServer `0.0.0`, révision `4421361b6ad9bf05d68b360106cda67e66af39a0` : ce sont les processus déjà lancés, antérieurs au commit `8c97011`.

## Scénarios de robustesse

| Scénario | Attendu | Couverture |
| --- | --- | --- |
| Indice listener périmé, route unique active | Le reçu et le job durable portent la route réellement utilisée, distincte de l'indice ; elle survit à la fin du job et à la réouverture SQLite. | Tests du service de session, du pont job et du dépôt SQLite. |
| Job encore en file | `cancel_job` retire la tâche et conserve `cancelled` et la route résolue après redémarrage. | Test du dépôt SQLite et test existant de file. |
| Tâche déjà livrée | L'annulation est refusée ; la réponse tardive peut finir le job. Aucun `cancelled` artificiel n'est écrit. | Test du pont job/service de session. |
| Preuve de vie tardive puis reprise | Le job reste `queued` ; le diagnostic passe de `suspected_lost` à `responsive` sans déduire une mort définitive. | Test MCP avec preuve de vie simulée. |
| Route originale disparue, autre route visible | `get_job` signale `route_changed` et n'attribue pas l'ancien job à la nouvelle route. | Test MCP avec deux instantanés de route. |

Le protocole actuel ne permet pas de confirmer l'interruption d'une commande déjà livrée. Une annulation après livraison demanderait une demande coopérative adressée à la beacon et un accusé de réception de celle-ci, avec un état distinct tant que l'accusé manque. Marquer immédiatement le job `cancelled` mentirait sur une exécution qui peut encore produire un résultat. Ce changement est à traiter séparément avec un contrat beacon et des scénarios de réponse tardive, de beacon muette et de redémarrage du TeamServer.
