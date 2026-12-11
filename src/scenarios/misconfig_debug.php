<?php
/**
 * Scénario 8 : Mode Debug & Fuite de Stack Trace
 * Partie 2 : Security Misconfiguration
 */

declare(strict_types=1);

return [
    'part' => 2,
    'part_title' => 'Partie 2 : Security Misconfiguration',
    'title' => 'Mode Debug & Fuite de Stack Trace (Debug Mode & Information Disclosure)',
    'owasp' => 'OWASP A05:2021 - Security Misconfiguration',
    'cwe' => 'CWE-209 : Generation of Error Message Containing Sensitive Information & CWE-489 : Active Debug Code',
    'criticality' => 'ÉLEVÉE',
    'entry_point' => 'GET /api/user-profile?id={valeur}&debug=1',

    'theory' => [
        'definition' => "Laisser activé le mode de débogage (`display_errors = On`, `WP_DEBUG = true`, `APP_DEBUG = true`) en environnement de production expose des traces complètes d'exécution (Stack Traces), des variables d'environnement, des clés d'API et des secrets système lors de toute anomalie non gérée.",
        'technical_context' => "Lorsqu'une exception n'est pas interceptée ou lorsque le framework est en mode développement, l'interpréteur génère une page d'erreur interactive ou verbeuse. Cette dernière dévoile la structure interne du code, les bibliothèques tierces avec leurs versions exactes (facilitant la recherche de CVE connues), les chemins absolus des fichiers et parfois les mots de passe de connexion passés en arguments de fonctions.",
        'ascii_diagram' => <<<'ASCII'
[Environnement de Production Non Sécurisé (Debug: On)]
Requête Invalide ---> Exception PHP ---> display_errors: On
                                             |
                                             v
  Page d'erreur retournée au visiteur :
  +-------------------------------------------------------------+
  | Fatal Error: Uncaught PDOException in /var/www/html/src/... |
  | DB_HOST=db; DB_USER=root; DB_PASS=root_secure_pass_2026     |
  | Stack trace: #0 Database::connect() called at line 42       |
  +-------------------------------------------------------------+
               ==> Cartographie immédiate offerte à l'attaquant !
ASCII,
        'cia_impact' => [
            'confidentiality' => 'Critique : Fuite des identifiants de bases de données, tokens d\'API et arborescence serveur.',
            'integrity' => 'Faible : Pas de modification directe.',
            'availability' => 'Faible : Aucun déni de service direct.'
        ]
    ],

    'attack' => [
        'step_by_step' => [
            "Étape 1 : L'attaquant envoie des paramètres inattendus (ex: chaîne de caractères au lieu d'un entier, tableau au lieu d'une chaîne) ou active les drapeaux de débogage (`?debug=1`, `?XDEBUG_TRIGGER=1`).",
            "Étape 2 : Le serveur plante et retourne la pile d'exécution complète avec les variables globales exposées.",
            "Étape 3 : L'attaquant extrait les chemins absolus (/var/www/html/...), la version exacte de PHP (8.2) et les credentials de base de données.",
            "Étape 4 : Les secrets récupérés sont réutilisés pour attaquer d'autres services exposés."
        ],
        'interactive_payloads' => [
            [
                'label' => 'Requête Nominale (id=1, debug=0)',
                'type' => 'normal',
                'description' => 'Appel standard sans erreur de profil.',
                'inputs' => ['id' => '1', 'debug' => '0']
            ],
            [
                'label' => 'Déclenchement Exception avec Debug=1',
                'type' => 'exploit',
                'description' => 'Force une erreur de division par zéro avec drapeau de débogage actif.',
                'inputs' => ['id' => 'trigger_fatal_exception', 'debug' => '1']
            ],
            [
                'label' => 'Injection de Type Inattendu (Tableau)',
                'type' => 'malformed',
                'description' => 'Passage d\'un argument provoquant une TypeError en PHP.',
                'inputs' => ['id' => 'invalid_object_cast', 'debug' => '1']
            ]
        ]
    ],

    'sandbox' => [
        'form_fields' => [
            [
                'name' => 'id',
                'label' => 'Paramètre ID Profil',
                'type' => 'text',
                'placeholder' => '1 ou trigger_fatal_exception',
                'default' => 'trigger_fatal_exception'
            ],
            [
                'name' => 'debug',
                'label' => 'Drapeau de Débogage (debug)',
                'type' => 'select',
                'options' => ['1' => 'Activé (debug=1)', '0' => 'Désactivé (debug=0)'],
                'default' => '1'
            ]
        ],
        'execute' => function (array $inputs, string $mode, ?PDO $pdo): array {
            $id = $inputs['id'] ?? '1';
            $debug = ($inputs['debug'] ?? '0') === '1';

            if ($mode === 'vulnerable') {
                $phpCode = <<<'PHP'
// Configuration vulnérable : Erreurs affichées au client
ini_set('display_errors', '1');
ini_set('display_startup_errors', '1');
error_reporting(E_ALL);

if ($_GET['debug'] === '1' || !is_numeric($_GET['id'])) {
    throw new RuntimeException("DivisionByZeroError / DatabaseFailure in /var/www/html/src/ProfileManager.php at line 84.
    Environment Dump:
    [DB_HOST] => db
    [DB_USER] => root
    [DB_PASS] => root_secure_pass_2026
    [APP_KEY] => base64:7qZ3WwL9T9P2Q1Y8U7I6O5P4A3S2D1F0
    Stack Trace:
    #0 /var/www/html/src/ProfileManager.php(84): PDO->query('SELECT...')
    #1 /var/www/html/public/index.php(12): ProfileManager->load()");
}
PHP;
                if ($id === 'trigger_fatal_exception' || $id === 'invalid_object_cast' || $debug) {
                    $trace = [
                        'error_type' => 'CRITICAL_DEBUG_DUMP',
                        'exception' => 'RuntimeException: Uncaught Database Connection Failure & Memory Fault',
                        'file' => '/var/www/html/src/ProfileManager.php:84',
                        'php_version' => PHP_VERSION,
                        'operating_system' => PHP_OS,
                        'server_software' => $_SERVER['SERVER_SOFTWARE'] ?? 'Apache/2.4.56 (Debian)',
                        'stack_trace' => [
                            '#0 /var/www/html/src/Database.php(42): PDO->__construct("mysql:host=db;dbname=sqli_lab", "root", "root_secure_pass_2026")',
                            '#1 /var/www/html/src/ProfileManager.php(84): SqliLab\Database::getConnection()',
                            '#2 /var/www/html/public/index.php(19): SqliLab\ProfileManager->render()'
                        ],
                        'environment_variables_leaked' => [
                            'DB_HOST' => 'db',
                            'DB_USER' => 'root',
                            'DB_PASS' => 'root_secure_pass_2026',
                            'APP_SECRET' => 'super_secret_jwt_hmac_key_2026'
                        ]
                    ];

                    return [
                        'sql' => "CRASH AVANT EXÉCUTION SQL",
                        'php_code' => $phpCode,
                        'result' => $trace,
                        'error' => "Fatal Error: Uncaught RuntimeException in /var/www/html/src/ProfileManager.php:84",
                        'http_status' => 500,
                        'extra_info' => "Gravité critique : Le mode debug actif divulgue les secrets d'environnement et la pile logicielle."
                    ];
                }

                return [
                    'sql' => "SELECT * FROM users WHERE id = 1",
                    'php_code' => $phpCode,
                    'result' => ['id' => 1, 'username' => 'admin', 'email' => 'admin@sqli-lab.local'],
                    'http_status' => 200,
                    'extra_info' => 'Exécution nominale en mode debug'
                ];
            } else {
                $phpCode = <<<'PHP'
// Configuration sécurisée pour la production
ini_set('display_errors', '0');
ini_set('display_startup_errors', '0');
ini_set('log_errors', '1');
ini_set('error_log', '/var/log/php/application_errors.log');
error_reporting(E_ALL);

set_exception_handler(function (Throwable $e) {
    $incidentId = bin2hex(random_bytes(8));
    // Enregistrement des détails dans le journal système privé
    error_log(sprintf(
        "[%s] Incident ID: %s | Message: %s | File: %s:%d",
        date('c'), $incidentId, $e->getMessage(), $e->getFile(), $e->getLine()
    ));
    
    // Réponse neutre et standardisée vers l'utilisateur
    http_response_code(500);
    header('Content-Type: application/json');
    echo json_encode([
        'error' => 'Une erreur interne est survenue.',
        'reference' => $incidentId
    ]);
    exit;
});
PHP;
                $incidentId = 'ERR-' . strtoupper(bin2hex(random_bytes(5)));
                return [
                    'sql' => "SELECT * FROM users WHERE id = :id [Requête gérée sous gestionnaire d'exception]",
                    'php_code' => $phpCode,
                    'result' => [
                        'status' => 'error',
                        'message' => 'Une erreur interne est survenue. Nos équipes techniques ont été notifiées.',
                        'support_ticket_reference' => $incidentId
                    ],
                    'http_status' => 500,
                    'extra_info' => "Protection conforme : Aucun chemin de fichier, secret ou pile d'exécution n'est révélé au client. Détails stockés dans /var/log/app.log."
                ];
            }
        }
    ],

    'remediation' => [
        'why_it_works' => "En environnement de production, les directives `display_errors` et `display_startup_errors` doivent être strictement désactivées (`0`). Un gestionnaire d'exception centralisé intercepte toutes les erreurs fatales pour consigner la pile d'appels et le contexte dans un journal sécurisé inaccessible depuis le Web, tout en renvoyant à l'utilisateur un code HTTP 500 accompagné d'un identifiant de corrélation opaque.",
        'why_blacklist_fails' => "Tenter d'intercepter les erreurs au cas par cas avec des blocs try/catch locaux est une stratégie incomplète : une erreur de syntaxe PHP, une fatal error de mémoire ou une exception dans une bibliothèque tierce non interceptée sera quand même affichée par le moteur PHP si la directive globale `display_errors` est active.",
        'code_sample' => <<<'PHP'
// 1. Durcissement dans php.ini de production
// display_errors = Off
// display_startup_errors = Off
// log_errors = On
// error_log = /var/log/php/app_error.log

// 2. Gestionnaire global dans le bootstrap de l'application
set_exception_handler(function (Throwable $exception) {
    $incidentReference = bin2hex(random_bytes(8));
    
    // Log complet vers le journal serveur
    error_log("[INCIDENT {$incidentReference}] " . $exception->getMessage() . "\n" . $exception->getTraceAsString());
    
    // Réponse opaque vers le navigateur client
    http_response_code(500);
    echo json_encode([
        'success' => false,
        'message' => 'Erreur de traitement interne.',
        'incident_id' => $incidentReference
    ]);
});
PHP
    ]
];

