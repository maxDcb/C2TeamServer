# Serveur MCP local du client Exploration C2

Le point d'entrée `c2mcp` expose une interface MCP sur l'API gRPC du TeamServer. Un harness lance ce programme comme sous-processus `stdio` ; l'UI Qt et l'assistant intégré n'ont pas besoin d'être ouverts. Le serveur MCP ne choisit pas de modèle LLM et ne demande aucune clé de fournisseur LLM.

## Capacités disponibles

| Outil | Données retournées |
| --- | --- |
| `get_service_info` | Version du processus MCP chargé et identité du build TeamServer connecté. |
| `list_listeners` | Identifiants, adresses, états et nombre de sessions des listeners, sans leurs jetons. |
| `add_listener` | Crée un listener et renvoie le reçu du TeamServer avec son identifiant et son état. |
| `stop_listener` | Demande l'arrêt d'un listener par son identifiant et renvoie le reçu du TeamServer. |
| `list_sessions` | Sessions actives ou historique, âge de la dernière preuve de vie et estimation de disponibilité. |
| `stop_session` | Demande l'arrêt d'un beacon par `beacon_hash` ; `listener_hash` est un indice de route facultatif. Renvoie la route ciblée. |
| `list_credentials` | Liste les métadonnées et noms de champs secrets du Vault, sans leurs valeurs. |
| `get_credential_metadata` | Lit une entrée précise par son ID complet, sans révéler ses secrets. |
| `add_credential_from_file` | Crée une entrée depuis un fichier de secrets privé sur l'hôte MCP, sans secret dans l'appel. |
| `rotate_credential_from_file` | Remplace tous les champs secrets d'une entrée depuis un fichier privé sur l'hôte MCP. |
| `delete_credential` | Supprime une entrée du Vault par son ID complet, sans exposer de secret. |
| `list_artifacts` | Métadonnées du catalogue, filtrables par plateforme, architecture et cible, sans octets binaires. |
| `download_artifact` | Lit un artefact par morceaux base64 et vérifie sa taille et son SHA-256 avec le catalogue. |
| `download_artifact_to_file` | Récupère un artefact vérifié dans un nouveau fichier sur l'hôte MCP, sans écrasement. |
| `upload_artifact` | Envoie un fichier local du processus MCP au catalogue et renvoie son `artifact_id`, sa taille et son SHA-256. |
| `install_tool` | Installe un artefact existant dans les tools du TeamServer par son identifiant. |
| `delete_artifact` | Supprime un artefact par son identifiant exact et renvoie le reçu du TeamServer. |
| `list_commands` | Catalogue des commandes avec modèle de saisie, arguments, filtres d'artefacts et exemples. |
| `get_command_help` | Syntaxe et exemples d'une commande désignée par son nom, avec une session optionnelle. |
| `list_modules` | Modules suivis pour un beacon, avec filtre de listener facultatif et `inventory_state` (`known` ou `unknown`). |
| `list_local_generators` | Modules dropper ou shellcode installés localement, sans cloner de dépôt. |
| `sync_local_generators` | Clone les dépôts manquants de la configuration locale, puis retourne les modules trouvés et les erreurs. |
| `generate_local_dropper` | Génère un dropper avec les modules locaux installés, héberge ses fichiers sur le listener choisi et renvoie la commande d'exécution. |
| `list_jobs` | Page de jobs durables selon le curseur du TeamServer. |
| `get_job` | État, étape de file et diagnostic de délai d'un job, sans charger toute sa sortie. |
| `cancel_job` | Annule une commande uniquement si sa tâche est encore dans la file du TeamServer. |
| `read_job_output` | Au plus 4 Kio de sortie par appel, avec un décalage et les octets exacts en base64 ; décodage texte optionnel. |
| `host_artifact` | Héberge un artefact existant sur un listener explicite ; renvoie `job_id` et `state`. |
| `send_session_command` | Soumet une commande au `beacon_hash`, avec un indice `listener_hash` facultatif ; renvoie `job_id`, `state`, cet indice et la route résolue si elle est connue. |
| `control_socks` | Démarre, arrête, lie ou délie le proxy SOCKS ; renvoie `job_id` et `state`. |

Les listes d'inventaire acceptent `offset` et `limit` (1 à 100), et renvoient `next_offset` lorsqu'une autre page existe. `list_jobs` reprend `next_created_at` et `next_job_id` du TeamServer. `read_job_output` renvoie `next_offset`, `total_size` et `complete` pour lire une sortie par morceaux.

`serverInfo.version` dans la négociation MCP contient la version du paquet client et une empreinte du code MCP chargé au démarrage. `get_service_info` renvoie cette même valeur et, après authentification, la version CMake, le commit source complet et l'indicateur `source_dirty` du TeamServer. Le projet utilise encore `0.0.0` comme version CMake : le commit et `source_dirty` identifient le build de développement. Sur un ancien TeamServer sans `GetServerInfo`, l'outil indique que l'identité distante est indisponible ; la version MCP reste visible. Une mise à jour des fichiers sur disque ne change pas la version d'un processus déjà lancé : relancer le processus pour vérifier le nouveau code.

`add_listener` prend `listener_type` (`http`, `https`, `tcp`, `dns` ou `github`) et les champs adaptés : `ip` et `port` pour HTTP/HTTPS/TCP, `domain` et `port` pour DNS, `project` et `token` pour GitHub. Le type doit être disponible sur le TeamServer connecté. Le jeton GitHub n'est pas repris dans le résultat. `stop_listener` prend `listener_hash`. Les deux résultats contiennent `ok`, `message`, `listener_hash` et `state` ; un état `LISTENER_STATE_STOPPING` indique que l'arrêt est en cours. Un refus métier du TeamServer donne `ok=false` et son message. Vérifier ensuite l'état courant avec `list_listeners`.

`stop_session` prend `beacon_hash` et un `listener_hash` facultatif. Le TeamServer choisit la route active unique du beacon sans indice ; si plusieurs routes sont possibles, indiquer le listener souhaité. Son résultat contient `ok`, `message`, les identifiants de session et de route résolus par le TeamServer, ainsi que `state`. Un état `SESSION_STATE_STOPPING` indique une demande d'arrêt en cours ; consulter `list_sessions` ou son historique pour vérifier la suite.

`list_sessions` expose `proof_age_seconds` et `liveness`. L'état `suspected_lost` signifie qu'aucune preuve de vie n'a été vue pendant `stale_after_seconds` (30 secondes par défaut) ; **ce n'est pas une preuve que le processus est mort**. Avec `expected_checkin_seconds`, le seuil devient `expected_checkin_seconds × 1,2 × missed_proofs` (3 preuves manquées par défaut), pour tenir compte de la gigue habituelle ; `missed_proofs_estimate` est aussi retourné. `state` reste l'état de cycle de vie déclaré par le TeamServer. Une session peut encore apparaître `SESSION_STATE_RUNNING` après l'arrêt brutal du processus ; vérifier `liveness` avant d'y envoyer une commande.

`get_job` conserve l'état durable `queued` tant qu'aucune réponse n'arrive. `queue_phase=server_queue` signifie que la tâche est encore dans la file du TeamServer ; `queue_phase=dequeued` signifie qu'elle en est sortie, sans prouver sa réception ni son exécution par la beacon. `last_dequeued_at` et `last_requeued_at` sont des horodatages Unix en millisecondes. `phase_age_seconds` et `phase_wait_status=overdue` utilisent `response_timeout_seconds` (120 secondes par défaut) comme **diagnostic**, sans transformer le job en échec ni déclarer la beacon morte. Une erreur de transport peut remettre la tâche en file. `response_outlook` reste un diagnostic distinct fondé sur la preuve de vie et la route.

`list_modules` renvoie `inventory_state=unknown` lorsque le hash de beacon existait déjà dans l'historique avant le démarrage du TeamServer, ou lorsque le TeamServer connecté ne prend pas encore en charge cette information. Une liste vide signifie alors seulement qu'aucun module n'est suivi par ce processus ; des modules peuvent encore être chargés dans la beacon. Les modules observés depuis ce démarrage restent listés, mais ne rendent pas l'inventaire exhaustif. `known` signifie qu'aucune session portant ce hash n'était connue avant ce démarrage, pas que la beacon atteste elle-même son inventaire.

### Credentials du Vault

`list_credentials` accepte les filtres `credential_type`, `username`, `domain`, `target`, `protocol`, `tag`, `name_contains` et `include_expired`, ainsi que `offset` et `limit`. `get_credential_metadata` exige l'ID complet. Les deux outils renvoient les métadonnées et `secret_fields`, jamais les valeurs. `list_commands` expose aussi `credential_filter` et `credential_filters` pour les arguments `--vault` : vérifier le type attendu avant de choisir une entrée.

Après usage, `delete_credential(credential_id=<ID complet>)` vérifie l'ID exact puis supprime l'entrée. Relire `list_credentials` pour confirmer sa disparition. Un préfixe d'ID est refusé ; la suppression ne modifie pas les fichiers privés d'import sur l'hôte MCP.

Pour créer une entrée sans transmettre le secret dans la conversation ou les arguments MCP, préparer sur **l'hôte du processus MCP** un fichier UTF-8 privé au format `{"secrets":{"password":"<valeur>"}}`. Le fichier doit avoir un chemin absolu, appartenir à l'utilisateur qui lance `c2mcp`, être un fichier ordinaire de 64 Kio au maximum et avoir des permissions `0600` ou plus strictes ; les liens symboliques sont refusés. Cette importation est actuellement disponible sur un hôte MCP POSIX. Ne pas mettre ce fichier dans le dépôt. `add_credential_from_file` reçoit le chemin et les métadonnées non secrètes (`display_name`, `credential_type`, `username`, `domain`, `realm`, `target`, `protocol`, `description`, `expires_at`, `tags`) et retourne l'ID créé avec les seuls noms des champs secrets. `rotate_credential_from_file` reçoit cet ID complet et un nouveau fichier du même format : **tous** les anciens champs secrets sont remplacés par ceux du fichier. Garder dans le fichier l'ensemble des champs à conserver. Les fichiers restent locaux après l'opération ; l'opérateur gère leur suppression.

Exemple de création locale sans secret dans la ligne de commande ou l'historique du terminal (choisir un **nouveau** chemin hors du dépôt) :

```bash
python3 - "$HOME/credential-import.json" <<'PY'
import getpass, json, os, sys
secret = getpass.getpass("Secret du Vault : ")
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as output:
    json.dump({"secrets": {"password": secret}}, output)
PY
```

Pour utiliser un credential, sélectionner sa fiche par métadonnées, consulter `list_commands` et `get_command_help` pour vérifier que la commande accepte `--vault`, puis envoyer par exemple `makeToken --vault cred:<credential_id_complet>` à la route choisie. Le TeamServer résout la référence avant l'envoi à la beacon. Le MCP ne révèle pas le secret, mais le TeamServer et la beacon l'utilisent en mémoire pour exécuter la commande. `makeToken`, `spawnAs`, `psExec`, `wmiExec`, `winRm`, `dcomExec`, `cimExec`, `taskScheduler` et `sshExec` acceptent actuellement `--vault`. Un mot de passe littéral dans `send_session_command` reste visible dans les arguments MCP et dans l'entrée durable du job ; utiliser la référence Vault pour ces commandes.

`upload_artifact` prend `source_file`, chemin absolu vers un fichier sur la machine du processus MCP, et éventuellement `name`, `platform` et `arch` (`any` par défaut pour les deux derniers). Le résultat contient `ok`, `message`, `artifact_id`, `name`, `size` et `sha256` ; aucune donnée binaire n'est renvoyée. `delete_artifact` prend `artifact_id` et renvoie `ok`, `message` et cet identifiant. `list_artifacts` permet de consulter le catalogue après ces opérations. Un refus du TeamServer est retourné avec `ok=false`.

`download_artifact` prend `artifact_id`, `offset` et `max_bytes` (1 à 4096). Il renvoie `data_base64`, `next_offset`, `total_size`, `complete` et `sha256`. Répéter avec `next_offset` jusqu'à `complete`, puis vérifier le SHA-256 des octets reconstitués. Le MCP vérifie aussi le contenu complet contre la taille et l'empreinte du catalogue avant chaque réponse. Le RPC TeamServer actuel télécharge encore l'artefact complet à chaque appel : pour les gros fichiers, une future lecture par blocs côté serveur évitera ces transferts répétés.

Pour un fichier volumineux, utiliser `download_artifact_to_file(artifact_id, destination_file)` : le chemin doit être absolu sur la machine du processus MCP et son dossier parent doit exister. Le MCP télécharge une seule fois, vérifie taille et SHA-256, puis crée le fichier sans écraser un fichier existant. Cette méthode reste limitée par la taille maximale des messages gRPC configurée ; elle ne transfère pas les octets à travers la réponse MCP.

`install_tool` prend l'`artifact_id` d'un fichier déjà présent dans le catalogue et un `filename` simple (lettres, chiffres, point, tiret ou souligné). Le MCP télécharge cet artefact par son ID puis appelle `InstallTool` avec ses octets. L'installation actuelle écrit dans `Tools/Any/any` et remplace un fichier de même nom. Le résultat contient `ok`, `message`, l'ID de l'artefact source, `filename`, `size` et `sha256` lorsque le téléchargement a réussi. Le RPC d'installation ne renvoie pas l'ID du nouveau tool ; vérifier sa présence avec `list_artifacts(category="tool", scope="server", name_contains="<filename>")`. `delete_artifact` ne supprime pas les tools installés. L'installation ne vérifie pas encore la compatibilité du binaire avec une session.

Pour trouver le module livré avec le TeamServer pour une session, filtrer `list_artifacts` avec `category="module"`, `scope="beacon"`, `target="beacon"`, `runtime="native"`, `platform` et `arch` tirés de `list_sessions`, puis retenir un seul nom correspondant avec `source="release"` et un SHA-256. Envoyer `loadModule <nom du fichier>`, suivre son job et sa sortie, puis envoyer la commande du module dans un second job. Le nom du fichier peut différer de la commande (`pwd` → `libPrintWorkingDirectory.so` sur Linux). Le catalogue atteste la provenance du fichier du TeamServer, mais pas la révision du processus beacon ; une différence de build connue reste un motif d'arrêt. Le catalogue de `list_commands` contient `command_template`, `examples`, `artifact_filter` pour les arguments d'artefact et `credential_filter` pour ceux du Vault. `get_command_help` accepte le **nom seul**, par exemple `loadModule` ou `whoami`; le MCP construit lui-même la requête `help <nom>` attendue par le TeamServer. `get_command_help(command="help")` donne l'aide générale.

`list_local_generators` et `sync_local_generators` prennent `kind="dropper"` ou `kind="shellcode"`, ainsi que `offset` et `limit`. Ils renvoient `modules`, `total`, `next_offset`, `cloned` et des `errors` avec `kind`, `source` et `message`. Ces outils utilisent le service local sans Qt et ne nécessitent pas de connexion au TeamServer. La découverte charge les modules Python au moment de l'appel ; `sync_local_generators` peut aussi effectuer des clones réseau. Les chemins suivent `C2_DROPPER_MODULES_DIR`, `C2_DROPPER_MODULES_CONF`, `C2_SHELLCODE_MODULES_DIR` et `C2_SHELLCODE_MODULES_CONF`, ou les chemins du client par défaut.

`generate_local_dropper` prend `module`, `download_listener_hash`, `beacon_listener_hash`, et éventuellement `target_arch` (`x86`, `x64` ou `arm64`), `shellcode_generator` (`donut` par défaut, ou un module shellcode installé) et `additional_args` (liste de chaînes). Il consulte les modules installés sans déclencher de clone, puis utilise un répertoire temporaire pour le beacon et le shellcode intermédiaires. Le résultat structuré contient `ok`, `execution_command`, `hosted_files`, `target_os` et une erreur typée en cas d'échec. `hosted_files` permet de voir les fichiers déjà envoyés si un envoi ultérieur échoue. Certains modules tiers écrivent aussi dans leur propre répertoire de module.

`host_artifact` accepte `artifact_reference` (ID ou nom exact), `listener_hash`, et un `hosted_filename` optionnel. `send_session_command` accepte `beacon_hash`, `command` et un `listener_hash` facultatif. Le beacon est l'identifiant principal ; le listener est un indice que le TeamServer peut remplacer par l'unique route active de ce beacon. Avec plusieurs routes actives, indiquer le listener voulu. Le reçu MCP distingue `listener_hash_hint` de `resolved_listener_hash`, enregistré durablement après la mise en file ; ce dernier reste vide si la route n'a pas été établie ou si l'ancien serveur ne sait pas la renseigner. `control_socks` accepte `action` (`start`, `stop`, `bind` ou `unbind`) et exige `beacon_hash` uniquement pour `bind`. Pour un débit SOCKS élevé, envoyer temporairement `sleep 0` à la session choisie et attendre son job **avant** de lier le proxy ; restaurer ensuite le sommeil précédent. `sleep 0` provoque des check-ins sans pause et peut augmenter la charge du beacon. Pour ces trois outils, le harness peut fournir `job_id` : il doit réutiliser le même identifiant et les mêmes arguments si la réponse initiale est perdue ou incertaine. Sans identifiant fourni, le client en génère un. L'état retourné est celui du reçu du serveur, notamment `queued`, `succeeded`, `failed`, `cancelled` ou `outcome_unknown`. Utiliser `get_job` pour suivre le job et `read_job_output` pour lire sa sortie ; une commande `queued` n'est pas encore un résultat d'exécution. Pour une commande de session, `succeeded` signifie qu'une réponse est arrivée sans erreur signalée par le module ; lire et interpréter sa sortie pour conclure sur l'opération demandée. `get_job` ajoute `route_liveness`, `proof_age_seconds` et `response_outlook="unlikely_while_stale"` lorsqu'un job reste `queued` sur une session sans preuve de vie récente. Cette indication ne clôt pas le job : la beacon peut revenir.

`cancel_job(job_id)` retire la tâche de la file du TeamServer, puis marque le job `cancelled` avec `error_code=cancelled_by_operator`. Si la tâche a déjà quitté cette file, l'appel est refusé avec `FAILED_PRECONDITION` car elle peut être en cours d'exécution. Le job reste ouvert après un refus, et une réponse tardive peut encore le terminer. Une annulation répétée du même job déjà `cancelled` renvoie son état final. Aucune expiration automatique n'est déclenchée par une preuve de vie tardive. `get_job` renvoie `response_outlook="route_changed"` si la route durable a disparu mais qu'une autre route du beacon est visible ; il ne réattribue pas le job à cette nouvelle route.

Le routage par beacon seul et `cancel_job` nécessitent un TeamServer mis à jour avec ce protocole. Un client MCP mis à jour face à une ancienne installation peut encore utiliser le couple beacon/listener, mais l'annulation RPC n'y est pas disponible.

`read_job_output` utilise UTF-8 par défaut. Si `text_decode_error` est présent, les octets restent accessibles dans `data_base64`. Pour un module Windows qui renvoie du texte dans la page de code occidentale, relancer avec `text_encoding="cp1252"` ; `latin-1` est aussi accepté. Le décodage s'applique à chaque morceau : pour du texte UTF-8 coupé entre deux morceaux, assembler les octets base64 avant de décoder.

## Parcours assisté pour un agent externe

La skill de dépôt [exploration-mcp-operator](../.agents/skills/exploration-mcp-operator/SKILL.md) décrit la stratégie de sélection de session, découverte de commande, suivi de job et restitution des preuves pour un agent utilisant directement les outils MCP. Elle est distincte des skills de l'assistant intégré au client, dont les noms d'outils diffèrent.

Le script [scripts/mcp_operator.py](../scripts/mcp_operator.py) fournit un petit parcours JSON sur le MCP :

```bash
C2Client/.venv/bin/python scripts/mcp_operator.py guide
C2Client/.venv/bin/python scripts/mcp_operator.py sessions
C2Client/.venv/bin/python scripts/mcp_operator.py help whoami
C2Client/.venv/bin/python scripts/mcp_operator.py run \
  --beacon-hash HASH --command whoami \
  --text-encoding cp1252
```

Il utilise les mêmes variables `C2_*` que `c2mcp`, renvoie un objet JSON sur `stdout` et suit chaque job jusqu'à son résultat ou à un délai. Pour une commande de module, il consulte `list_modules` et charge par défaut l'unique artefact `release` correspondant avant la commande ; `--no-ensure-module` désactive cette préparation. Après un redémarrage du TeamServer, son inventaire mémoire peut être vide alors que la beacon conserve ses modules. Si le chargement répond précisément `Module already loaded` ou `Error: Module already loaded`, le script vérifie de nouveau `list_modules`, poursuit si l'état est `loaded` et signale `module_state_reconciled=true`. Il refuse par défaut une session dont la preuve de vie est inconnue ou en retard ; `--allow-unconfirmed` laisse l'opérateur passer outre après vérification. Pour préserver les octets sans doubler une sortie texte, ajouter `--include-base64`. Le script ne découvre aucun identifiant secret et ne stocke pas le mot de passe.

Lors d'un test Windows, utiliser un beacon et des DLL du même build. Une DLL d'un autre build peut être acceptée par le chargeur puis faire tomber le processus ; un job suivant peut alors rester `queued` même si la session est encore affichée `RUNNING`. Le protocole actuel n'impose pas de version d'ABI commune avant l'appel du constructeur du module.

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

### Mettre à jour le MCP d'une installation 0.19.0

La release 0.19.0 ne contient pas encore `c2mcp`. Depuis cette release, le protocole gRPC a évolué : les champs de phase de file de `get_job` et l'état de confiance de `list_modules` exigent un TeamServer et des bindings Python générés depuis **le même commit** que le client MCP. Une installation 0.19.0 peut encore servir à des essais limités avec les anciennes capacités ; elle ne valide pas les nouveaux champs ni les nouveaux RPC.

Pour préparer le client dans un checkout séparé :

```bash
PREFIX="$HOME/.local/Exploration"             # adapter si --prefix a été utilisé
REPO="$HOME/src/C2TeamServer-mcp"
git clone --branch codex/mcp-readonly-lot1 --single-branch \
  https://github.com/maxDcb/C2TeamServer.git "$REPO"
uv sync --project "$REPO/C2Client" --locked --no-dev
```

Pour exploiter toutes les capacités, compiler et déployer le TeamServer et les bindings Python de ce checkout selon [Build](build.md), puis définir `C2_PROTOCOL_PYTHON_ROOT="$REPO/build-codex-scratch/generated/python_protocol"`. Configurer le serveur STDIO avec `command="$REPO/C2Client/.venv/bin/c2mcp"` et `C2_ENV_FILE="$PREFIX/client/config/client.env"`. Fournir `C2_PASSWORD` par le mécanisme de secrets ou l'environnement du harness. Vérifier `list_listeners`, `get_job` et `list_modules` après redémarrage de la connexion MCP. Pour Codex, copier `.agents/skills/exploration-mcp-operator` dans `~/.agents/skills/` si l'agent ne travaille pas directement dans ce checkout. Les implants 0.19.0 peuvent se connecter à ce serveur pour les essais de protocole ; les nouveaux binaires d'implants doivent être validés séparément avant la prochaine release.

## Génération locale des droppers

La génération passe par `LocalGenerationService`, partagé par l'UI et le MCP. Le `DropperWorker(QObject)` de l'UI sert d'adaptateur pour exécuter ce service hors du fil de l'interface.

Voir [l'inventaire des capacités du client](mcp-ui-capability-inventory.md) pour les autres fonctions et leurs dépendances à Qt.
