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

## Correction du parcours module

Le blocage autonome provenait d'une règle de skill impossible à satisfaire avec les métadonnées disponibles : le catalogue atteste `source=release` pour le module du TeamServer, mais la session ne rapporte pas la révision du binaire beacon en cours. La skill accepte maintenant l'unique module de la livraison correspondant à la plateforme et à l'architecture lorsque aucune incompatibilité de build n'est connue. Elle impose le suivi du job `loadModule` avant la commande du module. Le script opérateur effectue cette sélection et ce chargement par défaut, avec `--no-ensure-module` comme exception explicite.

Validation opérationnelle sur la beacon Kali réactive `KAOCBcRAaqNLwIH1eUMwADGFrY7aaYC1` : `loadModule whoami` a réussi (job `47d8cd5717bf49fa9a5a6156617b52b8`), puis `whoami` a rendu l'identité Kali (job `3959a23adccc476cbdf38ce0c12cdc1f`). Le nouveau parcours automatique a ensuite sélectionné l'artefact de la livraison `libPrintWorkingDirectory.so` (ID `1eace7bf10d7981f79edafd4caf655c67da1c8d808afef804848b949b474fda5`), chargé ce module (job `da161de548f0400e8308ab4e0fb7be29`) et exécuté `pwd` (job `92612e15c1e04e63905587d2c0b24c71`), sortie `/`. Après ajout de la vérification de `list_modules`, le même parcours a chargé `libIpConfig.so` (job `a23c9a1d387e415d8a1c2e932c91e8a8`), confirmé son état chargé et exécuté `ipConfig` (job `a94f656acf654d25b01696ad0317ceac`). Les trois commandes ont obtenu une réponse de la beacon ; aucun échec de session n'a été observé pendant ces essais.

Sur la beacon Windows `zD5urjmeD1IqxDS8aOey60mrrZtkKWMz`, le premier chargement de `Whoami.dll` a renvoyé `Error: Module already loaded` (job `52acb80c286a4c4793e4c8a753356954`). Ce cas a révélé que le script ne reconnaissait pas le préfixe `Error:`. La correction accepte uniquement cette réponse précise, puis vérifie `list_modules`. Au second passage, le module était déjà inventorié ; `whoami` a réussi (job `58a5de00e27a4c269f4880bb8029dcfe`) et la session est restée réactive. Le cas de réconciliation exacte est également couvert par un simulateur Python.
