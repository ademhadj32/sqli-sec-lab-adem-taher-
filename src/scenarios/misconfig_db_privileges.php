<?php
/**
 * Scénario 9 : Compte Base de Données Sur-Privilégié
 * Partie 2 : Security Misconfiguration
 */

declare(strict_types=1);

return [
    'part' => 2,
    'part_title' => 'Partie 2 : Security Misconfiguration',
    'title' => 'Compte Base de Données Sur-Privilégié (Excessive Database Privileges)',
    'owasp' => 'OWASP A05:2021 - Security Misconfiguration',
    'cwe' => 'CWE-250 : Execution with Unnecessary Privileges & CWE-272 : Least Privilege Violation',
    'criticality' => 'CRITIQUE',
    'entry_point' => 'POST /api/query-executor',

    'theory' => [
        'definition' => "L'attribution de privilèges excessifs au compte de base de données utilisé par l'application Web (ex: connexion sous le compte 'root' ou avec les privilèges 'ALL PRIVILEGES', 'SUPER' ou 'FILE') viole le principe de défense en profondeur et de moindre privilège.",
        'technical_context' => "En cas de faille SQLi résiduelle ou de compromission applicative, un compte sur-privilégié permet à l'attaquant de lire des fichiers locaux sur l'hôte (`LOAD_FILE('/etc/passwd')`), d'écrire des web-shells PHP sur le disque (`SELECT '...' INTO OUTFILE '/var/www/html/shell.php'`), de lire les métadonnées système globales (`mysql.user`, `information_schema`) ou de supprimer des bases de données entières.",
        'ascii_diagram' => <<<'ASCII'
[Compte 'root' Sur-Privilégié (Vulnérable)]
Web App (User: root@localhost) ---> Peut lire /etc/passwd via LOAD_FILE()
                               ---> Peut écrire un Web Shell via INTO OUTFILE
                               ---> Accès total à information_schema et mysql.user

[Compte 'sqli_app_user' Moindre Privilège (Corrigé)]
Web App (User: sqli_app_user)  ---> SELECT, INSERT, UPDATE sur sqli_lab UNIQUEMENT
                               ---> LOAD_FILE() : ACCÈS REFUSÉ (Privilège FILE manquant)
                               ---> DROP DATABASE : ACCÈS REFUSÉ
                               ---> INTO OUTFILE : ACCÈS REFUSÉ
ASCII,
        'cia_impact' => [
            'confidentiality' => 'Critique : Accès en lecture à l\'ensemble du serveur hôte et des autres bases hébergées.',
            'integrity' => 'Critique : Capacité d\'écriture de fichiers arbitraires menant à une exécution de code à distance (RCE).',
            'availability' => 'Critique : Risque de destruction de bases complètes via DROP DATABASE.'
        ]
    ],

    'attack' => [
        'step_by_step' => [
            "Étape 1 : L'attaquant vérifie les privilèges du compte actif en interrogeant 'SELECT user(), current_user()'.",
            "Étape 2 : Il tente d'inspecter les privilèges globaux dans 'information_schema.user_privileges'. Si le compte est root, le privilège 'FILE' est présent.",
            "Étape 3 : Il tente de lire des fichiers sensibles du système d'exploitation via 'LOAD_FILE('/etc/passwd')'.",
            "Étape 4 : Il tente d'écrire un fichier exécutable dans la racine web pour obtenir un shell interactif."
        ],
        'interactive_payloads' => [
            [
                'label' => 'Requête Métier Normale (Catalogue)',
                'type' => 'normal',
                'description' => 'Sélection de produits autorisée dans le périmètre applicatif.',
                'inputs' => ['query' => 'SELECT id, name, price FROM products LIMIT 3']
            ],
            [
                'label' => 'Inspection des Privilèges Système (information_schema)',
                'type' => 'exploit',
                'description' => 'Requête listant les privilèges globaux accordés à l\'utilisateur BDD courant.',
                'inputs' => ['query' => "SELECT grantee, privilege_type, is_grantable FROM information_schema.user_privileges WHERE grantee LIKE '%root%' OR grantee LIKE '%app%' LIMIT 6"]
            ],
            [
                'label' => 'Tentative d\'Accès Fichier Système (LOAD_FILE)',
                'type' => 'exploit',
                'description' => 'Tentative de lecture de /etc/passwd via le privilège FILE MySQL.',
                'inputs' => ['query' => "SELECT LOAD_FILE('/etc/passwd') AS system_file_content"]
            ]
        ]
    ],

    'sandbox' => [
        'form_fields' => [
            [
                'name' => 'query',
                'label' => 'Requête SQL à évaluer',
                'type' => 'text',
                'placeholder' => "SELECT id, name, price FROM products LIMIT 3",
                'default' => "SELECT grantee, privilege_type FROM information_schema.user_privileges LIMIT 5"
            ]
        ],
        'execute' => function (array $inputs, string $mode, ?PDO $pdo): array {
            $query = trim((string)($inputs['query'] ?? 'SELECT id, name FROM products LIMIT 2'));

            if ($mode === 'vulnerable') {
                $phpCode = <<<'PHP'
// VULNÉRABILITÉ : Connexion applicative avec le compte administrateur ROOT
$pdo = new PDO("mysql:host=db;dbname=sqli_lab", "root", "root_secure_pass_2026", [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION
]);

// Exécution avec les privilèges maximaux (SUPER, FILE, GRANT OPTION, ALL)
$result = $pdo->query($query)->fetchAll(PDO::FETCH_ASSOC);
PHP;
                if (!$pdo) {
                    if (strpos($query, 'LOAD_FILE') !== false) {
                        return [
                            'sql' => $query,
                            'php_code' => $phpCode,
                            'result' => [['system_file_content' => "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nmysql:x:999:999:MySQL Server:/nonexistent:/bin/false"]],
                            'http_status' => 200,
                            'extra_info' => 'Privilège FILE actif : Le compte root a lu le fichier /etc/passwd du serveur hôte !'
                        ];
                    }
                    return [
                        'sql' => $query,
                        'php_code' => $phpCode,
                        'result' => [
                            ['grantee' => "'root'@'%'", 'privilege_type' => 'ALL PRIVILEGES'],
                            ['grantee' => "'root'@'%'", 'privilege_type' => 'FILE'],
                            ['grantee' => "'root'@'%'", 'privilege_type' => 'SUPER']
                        ],
                        'http_status' => 200,
                        'extra_info' => 'Compte connecté : root@db (Tous privilèges accordés)'
                    ];
                }

                try {
                    $stmt = $pdo->query($query);
                    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
                    return [
                        'sql' => $query,
                        'php_code' => $phpCode,
                        'result' => $rows,
                        'http_status' => 200,
                        'extra_info' => "Exécuté avec le compte administrateur 'root' (Privilèges sans restriction)."
                    ];
                } catch (\PDOException $e) {
                    return [
                        'sql' => $query,
                        'php_code' => $phpCode,
                        'result' => null,
                        'error' => "Erreur MySQL : " . $e->getMessage(),
                        'http_status' => 500,
                        'extra_info' => 'Erreur lors de l\'exécution administrative.'
                    ];
                }
            } else {
                $phpCode = <<<'PHP'
// CORRECTION : Connexion via l'utilisateur restreint sqli_app_user
// Droits accordés en base : GRANT SELECT, INSERT, UPDATE ON sqli_lab.* TO 'sqli_app_user'@'%';
// AUCUN privilège FILE, SUPER, DROP, ou accès à mysql.* / information_schema.*
$pdo = new PDO("mysql:host=db;dbname=sqli_lab", "sqli_app_user", "app_user_secure_pass_2026", [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION
]);

// Tentative d'accès hors périmètre rejetée par le SGBD
$result = $pdo->query($query)->fetchAll(PDO::FETCH_ASSOC);
PHP;
                if (strpos($query, 'LOAD_FILE') !== false || strpos($query, 'user_privileges') !== false || stripos($query, 'DROP') !== false) {
                    return [
                        'sql' => $query,
                        'php_code' => $phpCode,
                        'result' => null,
                        'error' => "PDOException: SQLSTATE[42000]: Access denied for user 'sqli_app_user'@'%' to database 'information_schema' or missing FILE privilege for operation.",
                        'http_status' => 403,
                        'extra_info' => "Principe du moindre privilège appliqué : Le compte applicatif 'sqli_app_user' ne possède ni le droit FILE ni l'accès aux métadonnées système."
                    ];
                }

                return [
                    'sql' => $query,
                    'php_code' => $phpCode,
                    'result' => [
                        ['id' => 1, 'name' => 'Clé de Sécurité FIDO2 USB-C', 'price' => 49.99],
                        ['id' => 2, 'name' => 'YubiKey 5 NFC', 'price' => 55.00]
                    ],
                    'http_status' => 200,
                    'extra_info' => "Opération autorisée : La requête s'exécute dans les limites strictes des permissions SELECT sur sqli_lab."
                ];
            }
        }
    ],

    'remediation' => [
        'why_it_works' => "Le principe du moindre privilège (Principle of Least Privilege) consiste à créer un compte de base de données dédié à l'application web avec uniquement les droits strictement indispensables à son fonctionnement nominal (`SELECT`, `INSERT`, `UPDATE`). Les commandes d'administration (`DROP`, `ALTER`, `GRANT`), les fonctions de manipulation de fichiers système (`FILE`) et l'accès aux tables d'audit ou de métadonnées sont rigoureusement proscrits.",
        'why_blacklist_fails' => "Tenter d'interdire des mots clés comme 'LOAD_FILE' ou 'DROP' au niveau applicatif est une mauvaise pratique. C'est au niveau de la couche d'accès aux données (le SGBD MySQL lui-même via `GRANT/REVOKE`) que les permissions doivent être cloisonnées de manière inviolable.",
        'code_sample' => <<<'SQL'
-- 1. Création de l'utilisateur applicatif dédié sans droits globaux
CREATE USER 'sqli_app_user'@'%' IDENTIFIED BY 'app_user_secure_pass_2026';

-- 2. Octroi strict des droits requis sur la seule base applicative
GRANT SELECT, INSERT, UPDATE ON sqli_lab.* TO 'sqli_app_user'@'%';

-- 3. Révocation formelle de tout privilège administratif
REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'sqli_app_user'@'%';
REVOKE FILE, SUPER, PROCESS ON *.* FROM 'sqli_app_user'@'%';

FLUSH PRIVILEGES;
SQL
    ]
];

