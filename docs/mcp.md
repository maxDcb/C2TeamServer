# Serveur MCP local du client Exploration C2

Le point d'entrée `c2mcp` expose une première interface MCP en lecture seule sur l'API gRPC du TeamServer. Un harness lance ce programme comme sous-processus `stdio` ; l'UI Qt et l'assistant intégré n'ont pas besoin d'être ouverts. Le serveur MCP ne choisit pas de modèle LLM et ne demande aucune clé de fournisseur LLM.

## Capacités disponibles

| Outil | Données retournées |
| --- | --- |
| `list_listeners` | Identifiants, adresses, états et nombre de sessions des listeners, sans leurs jetons. |
| `list_sessions` | Sessions actives ou historique du serveur avec `include_history=true`. |
| `list_artifacts` | Métadonnées du catalogue, sans octets binaires. |
| `list_commands` | Catalogue des commandes et description de leurs arguments. |
| `get_command_help` | Aide d'une commande, avec une session optionnelle. |
| `list_modules` | Modules chargés pour une session précise. |
| `list_jobs` | Page de jobs durables selon le curseur du TeamServer. |
| `get_job` | État et métadonnées d'un job, sans charger toute sa sortie. |
| `read_job_output` | Au plus 4 Kio de sortie par appel, avec un décalage et les octets exacts en base64. |

Les listes d'inventaire acceptent `offset` et `limit` (1 à 100), et renvoient `next_offset` lorsqu'une autre page existe. `list_jobs` reprend `next_created_at` et `next_job_id` du TeamServer. `read_job_output` renvoie `next_offset`, `total_size` et `complete` pour lire une sortie par morceaux. Aucun de ces outils ne modifie l'état du C2.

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

## Tranche de développement suivante

La prochaine tranche comprendra **l'hébergement d'un artefact** et **la génération locale des droppers** :

1. `hostArtifact` existe déjà comme opération gRPC avec identifiant de job durable. Son outil MCP devra accepter un artefact existant et un listener explicite, puis restituer l'état et l'identifiant du job.
2. La génération des droppers utilise actuellement `DropperWorker(QObject)` et le registre de modules de `TerminalPanel.py`. La logique devra être extraite dans un service Python sans Qt, appelé ensuite par l'UI et par le MCP. Le lieu des fichiers temporaires et des modules installés devra être défini pour le processus MCP.

Ces deux capacités ne font pas partie des outils du premier MCP. Les skills d'un harness seront définis sur les outils réellement disponibles après validation de cette tranche. Voir [l'inventaire des capacités du client](mcp-ui-capability-inventory.md) pour les autres fonctions et leurs dépendances à Qt.
