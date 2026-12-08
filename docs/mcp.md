# Serveur MCP local du client Exploration C2

Le point d'entrée `c2mcp` expose une interface MCP sur l'API gRPC du TeamServer. Un harness lance ce programme comme sous-processus `stdio` ; l'UI Qt et l'assistant intégré n'ont pas besoin d'être ouverts. Le serveur MCP ne choisit pas de modèle LLM et ne demande aucune clé de fournisseur LLM.

## Capacités disponibles

| Outil | Données retournées |
| --- | --- |
| `list_listeners` | Identifiants, adresses, états et nombre de sessions des listeners, sans leurs jetons. |
| `add_listener` | Crée un listener et renvoie le reçu du TeamServer avec son identifiant et son état. |
| `stop_listener` | Demande l'arrêt d'un listener par son identifiant et renvoie le reçu du TeamServer. |
| `list_sessions` | Sessions actives ou historique du serveur avec `include_history=true`. |
| `stop_session` | Demande l'arrêt d'une session par `beacon_hash` et `listener_hash` ; renvoie la route effectivement ciblée et l'état. |
| `list_artifacts` | Métadonnées du catalogue, sans octets binaires. |
| `upload_artifact` | Envoie un fichier local du processus MCP au catalogue et renvoie son `artifact_id`, sa taille et son SHA-256. |
| `delete_artifact` | Supprime un artefact par son identifiant exact et renvoie le reçu du TeamServer. |
| `list_commands` | Catalogue des commandes et description de leurs arguments. |
| `get_command_help` | Aide d'une commande, avec une session optionnelle. |
| `list_modules` | Modules chargés pour une session précise. |
| `list_local_generators` | Modules dropper ou shellcode installés localement, sans cloner de dépôt. |
| `sync_local_generators` | Clone les dépôts manquants de la configuration locale, puis retourne les modules trouvés et les erreurs. |
| `generate_local_dropper` | Génère un dropper avec les modules locaux installés, héberge ses fichiers sur le listener choisi et renvoie la commande d'exécution. |
| `list_jobs` | Page de jobs durables selon le curseur du TeamServer. |
| `get_job` | État et métadonnées d'un job, sans charger toute sa sortie. |
| `read_job_output` | Au plus 4 Kio de sortie par appel, avec un décalage et les octets exacts en base64. |
| `host_artifact` | Héberge un artefact existant sur un listener explicite ; renvoie `job_id` et `state`. |
| `send_session_command` | Soumet une commande à une session désignée par `beacon_hash` et `listener_hash` ; renvoie `job_id` et `state`. |
| `control_socks` | Démarre, arrête, lie ou délie le proxy SOCKS ; renvoie `job_id` et `state`. |

Les listes d'inventaire acceptent `offset` et `limit` (1 à 100), et renvoient `next_offset` lorsqu'une autre page existe. `list_jobs` reprend `next_created_at` et `next_job_id` du TeamServer. `read_job_output` renvoie `next_offset`, `total_size` et `complete` pour lire une sortie par morceaux.

`add_listener` prend `listener_type` (`http`, `https`, `tcp`, `dns` ou `github`) et les champs adaptés : `ip` et `port` pour HTTP/HTTPS/TCP, `domain` et `port` pour DNS, `project` et `token` pour GitHub. Le type doit être disponible sur le TeamServer connecté. Le jeton GitHub n'est pas repris dans le résultat. `stop_listener` prend `listener_hash`. Les deux résultats contiennent `ok`, `message`, `listener_hash` et `state` ; un état `LISTENER_STATE_STOPPING` indique que l'arrêt est en cours. Un refus métier du TeamServer donne `ok=false` et son message. Vérifier ensuite l'état courant avec `list_listeners`.

`stop_session` prend `beacon_hash` et `listener_hash`. Son résultat contient `ok`, `message`, les identifiants de session et de route résolus par le TeamServer, ainsi que `state`. Un état `SESSION_STATE_STOPPING` indique une demande d'arrêt en cours ; consulter `list_sessions` ou son historique pour vérifier la suite.

`upload_artifact` prend `source_file`, chemin absolu vers un fichier sur la machine du processus MCP, et éventuellement `name`, `platform` et `arch` (`any` par défaut pour les deux derniers). Le résultat contient `ok`, `message`, `artifact_id`, `name`, `size` et `sha256` ; aucune donnée binaire n'est renvoyée. `delete_artifact` prend `artifact_id` et renvoie `ok`, `message` et cet identifiant. `list_artifacts` permet de consulter le catalogue après ces opérations. Un refus du TeamServer est retourné avec `ok=false`.

`list_local_generators` et `sync_local_generators` prennent `kind="dropper"` ou `kind="shellcode"`, ainsi que `offset` et `limit`. Ils renvoient `modules`, `total`, `next_offset`, `cloned` et des `errors` avec `kind`, `source` et `message`. Ces outils utilisent le service local sans Qt et ne nécessitent pas de connexion au TeamServer. La découverte charge les modules Python au moment de l'appel ; `sync_local_generators` peut aussi effectuer des clones réseau. Les chemins suivent `C2_DROPPER_MODULES_DIR`, `C2_DROPPER_MODULES_CONF`, `C2_SHELLCODE_MODULES_DIR` et `C2_SHELLCODE_MODULES_CONF`, ou les chemins du client par défaut.

`generate_local_dropper` prend `module`, `download_listener_hash`, `beacon_listener_hash`, et éventuellement `target_arch` (`x86`, `x64` ou `arm64`), `shellcode_generator` (`donut` par défaut, ou un module shellcode installé) et `additional_args` (liste de chaînes). Il consulte les modules installés sans déclencher de clone, puis utilise un répertoire temporaire pour le beacon et le shellcode intermédiaires. Le résultat structuré contient `ok`, `execution_command`, `hosted_files`, `target_os` et une erreur typée en cas d'échec. `hosted_files` permet de voir les fichiers déjà envoyés si un envoi ultérieur échoue. Certains modules tiers écrivent aussi dans leur propre répertoire de module.

`host_artifact` accepte `artifact_reference` (ID ou nom exact), `listener_hash`, et un `hosted_filename` optionnel. `send_session_command` accepte `beacon_hash`, `listener_hash` et `command`. `control_socks` accepte `action` (`start`, `stop`, `bind` ou `unbind`) et exige `beacon_hash` uniquement pour `bind`. Pour ces trois outils, le harness peut fournir `job_id` : il doit réutiliser le même identifiant et les mêmes arguments si la réponse initiale est perdue ou incertaine. Sans identifiant fourni, le client en génère un. L'état retourné est celui du reçu du serveur, notamment `queued`, `succeeded`, `failed` ou `outcome_unknown`. Utiliser `get_job` pour suivre le job et `read_job_output` pour lire sa sortie ; une commande `queued` n'est pas encore un résultat d'exécution.

## Lancement depuis le dépôt

Après génération des bindings Python du protocole par CMake :

```bash
cd C2Client
uv sync --locked
```

Le harness doit lancer `C2Client/.venv/bin/c2mcp` et lui transmettre les variables de connexion. `C2_IP`, `C2_PORT`, `C2_DEV_MODE`, `C2_CERT_PATH`, `C2_USERNAME` et `C2_PASSWORD` suivent le fonctionnement du client existant. `C2_ENV_FILE` peut pointer vers un fichier de configuration local ; une variable déjà fournie par le processus prend le dessus sur ce fichier. En développement, définir aussi `C2_PROTOCOL_PYTHON_ROOT` vers `build-codex-scratch/generated/python_protocol` si les bindings ne sont pas trouvés automatiquement.

Exemple de configuration pour un harness qui accepte `mcpServers` :

```json
{
  "mcpServers": {
    "exploration": {
      "command": "/chemin/absolu/C2TeamServer/C2Client/.venv/bin/c2mcp",
      "env": {
        "C2_ENV_FILE": "/chemin/absolu/vers/client.env",
        "C2_PROTOCOL_PYTHON_ROOT": "/chemin/absolu/C2TeamServer/build-codex-scratch/generated/python_protocol"
      }
    }
  }
}
```

Fournir `C2_PASSWORD` par le mécanisme de secrets ou l'environnement du harness ; ne pas l'ajouter au dépôt. Le certificat du TeamServer doit être accessible au processus MCP. Le programme utilise `stdout` pour le protocole MCP : les diagnostics passent par `stderr`.

Après une installation de release, le point d'entrée se trouve sous `<prefix>/client/.venv/bin/c2mcp`. Utiliser `<prefix>/client/config/client.env` comme `C2_ENV_FILE` et `<prefix>/client/app` comme `C2_PROTOCOL_PYTHON_ROOT`. Le fichier `client.env` installé contient l'adresse, le certificat et le nom de l'opérateur, mais pas son mot de passe.

## Génération locale des droppers

La génération passe par `LocalGenerationService`, partagé par l'UI et le MCP. Le `DropperWorker(QObject)` de l'UI sert d'adaptateur pour exécuter ce service hors du fil de l'interface.

Les skills d'un harness seront définis sur les outils réellement disponibles après validation de cette tranche. Voir [l'inventaire des capacités du client](mcp-ui-capability-inventory.md) pour les autres fonctions et leurs dépendances à Qt.
