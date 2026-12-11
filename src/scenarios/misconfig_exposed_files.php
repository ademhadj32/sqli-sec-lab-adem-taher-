<?php
/**
 * Scénario 10 : Fichiers Sensibles Exposés & Directory Listing
 * Partie 2 : Security Misconfiguration
 */

declare(strict_types=1);

return [
    'part' => 2,
    'part_title' => 'Partie 2 : Security Misconfiguration',
    'title' => 'Fichiers Sensibles Exposés & Directory Listing (Exposed Sensitive Files)',
    'owasp' => 'OWASP A05:2021 - Security Misconfiguration',
    'cwe' => 'CWE-548 : Exposure of Information Through Directory Listing & CWE-552 : Files or Directories Accessible to External Parties',
    'criticality' => 'ÉLEVÉE',
    'entry_point' => 'GET /{path_to_file}',

    'theory' => [
        'definition' => "Laisser des fichiers de configuration (`.env`), des dépôts de contrôle de version (`.git/config`), des sauvegardes SQL (`backup.sql`) ou l'indexation de répertoires (`Options +Indexes`) accessible publiquement depuis le serveur Web permet à tout attaquant de télécharger le code source et les clés de chiffrement de l'infrastructure.",
        'technical_context' => "Dans une architecture saine, seul le dossier `public/` (ou `web/`) doit être exposé en tant que `DocumentRoot` par le serveur Web (Apache ou Nginx). Tous les répertoires sources (`src/`), de migration (`database/`), de configuration (`.env`) et de gestion de version (`.git`) doivent impérativement être situés en dehors de l'arborescence accessible par HTTP.",
        'ascii_diagram' => <<<'ASCII'
[Architecture Vulnérable (Root = Racine du projet)]
http://example.com/           ---> Accès à tout le projet !
http://example.com/.env       ---> Télécharge les mots de passe et clés secrètes !
http://example.com/.git/      ---> Télécharge l'historique de tout le code source !
http://example.com/backup.sql ---> Télécharge l'intégralité de la base de données !

[Architecture Sécurisée (DocumentRoot = /public)]
http://example.com/           ---> Pente uniquement vers /public/index.php
http://example.com/.env       ---> 404 Not Found (Fichier en dehors du web root)
http://example.com/.git/      ---> 403 Forbidden (Règle serveur restrictive)
ASCII,
        'cia_impact' => [
            'confidentiality' => 'Critique : Divulgation totale du code source et des secrets de production.',
            'integrity' => 'Moyenne : Facilitation de falsifications de tokens ou d\'accès directs aux APIs.',
            'availability' => 'Faible : Aucun impact direct sur la disponibilité.'
        ]
    ],

    'attack' => [
        'step_by_step' => [
            "Étape 1 : L'attaquant utilise des outils de reconnaissance (fuff, gobuster, dirsearch) ou des requêtes ciblées sur des chemins standards : `/.env`, `/.git/HEAD`, `/backup.sql`, `/phpinfo.php`.",
            "Étape 2 : Le serveur renvoie le fichier `.env` avec les identifiants SMTP, AWS S3 et MySQL en clair.",
            "Étape 3 : L'attaquant clone l'intégralité du dépôt git à distance en téléchargeant récursivement `/.git/` avec des outils comme git-dumper.",
            "Étape 4 : L'intégralité du système est compromise sans avoir eu besoin d'exploiter la moindre faille applicative."
        ],
        'interactive_payloads' => [
            [
                'label' => 'Requête Normale (assets/style.css)',
                'type' => 'normal',
                'description' => 'Fichier statique légitime accessible publiquement.',
                'inputs' => ['target_file' => 'assets/style.css']
            ],
            [
                'label' => 'Extraction Fichier Secrets (.env)',
                'type' => 'exploit',
                'description' => 'Tente de lire le fichier de variables d\'environnement .env.',
                'inputs' => ['target_file' => '.env']
            ],
            [
                'label' => 'Extraction Dépôt Source (.git/config)',
                'type' => 'exploit',
                'description' => 'Tente de lire la configuration du dépôt Git pour cartographier le code.',
                'inputs' => ['target_file' => '.git/config']
            ],
            [
                'label' => 'Dossier sans Index (Directory Listing)',
                'type' => 'exploit',
                'description' => 'Demande un répertoire sans index.html pour obtenir le listing des fichiers.',
                'inputs' => ['target_file' => 'database/']
            ]
        ]
    ],

    'sandbox' => [
        'form_fields' => [
            [
                'name' => 'target_file',
                'label' => 'Chemin du fichier ou dossier sollicité',
                'type' => 'text',
                'placeholder' => 'Ex : .env ou .git/config ou database/',
                'default' => '.env'
            ]
        ],
        'execute' => function (array $inputs, string $mode, ?PDO $pdo): array {
            $target = trim((string)($inputs['target_file'] ?? '.env'));
            $targetClean = ltrim($target, '/');

            if ($mode === 'vulnerable') {
                $phpCode = <<<'PHP'
// VULNÉRABILITÉ : DocumentRoot fixé à la racine du projet
// Options +Indexes activé, aucune directive de restriction sur les fichiers sensibles
$requestedFile = $_GET['file'] ?? '.env';
$filePath = '/var/www/html/' . $requestedFile;

if (is_dir($filePath)) {
    // Directory listing actif (Options +Indexes)
    echo "Index of /" . htmlspecialchars($requestedFile);
    print_r(scandir($filePath));
} else {
    // Téléchargement direct sans contrôle d'accès
    readfile($filePath);
}
PHP;
                if ($targetClean === '.env') {
                    $envContent = <<<'ENV'
APP_NAME=SQLi-Lab-Production
APP_ENV=production
APP_KEY=base64:X8vB4z1w+QpRtYuIoP7AsDfGhJkLmN9bV3c2X1z0Aq=
APP_DEBUG=true

DB_CONNECTION=mysql
DB_HOST=10.0.0.55
DB_PORT=3306
DB_DATABASE=sqli_lab_prod
DB_USERNAME=admin_prod
DB_PASSWORD=P@ssw0rdProdSecret2026!

AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
AWS_DEFAULT_REGION=eu-west-3
AWS_BUCKET=corp-confidential-backups
ENV;
                    return [
                        'sql' => 'OPÉRATION SYSTÈME DE FICHIERS (readfile)',
                        'php_code' => $phpCode,
                        'result' => [
                            'http_code' => '200 OK',
                            'content_type' => 'text/plain',
                            'file_content' => $envContent
                        ],
                        'http_status' => 200,
                        'extra_info' => 'ALERTE CRITIQUE : Le fichier .env a été téléchargé en clair par un utilisateur anonyme !'
                    ];
                } elseif (strpos($targetClean, '.git') !== false) {
                    $gitConfig = <<<'GIT'
[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
	logallrefupdates = true
[remote "origin"]
	url = https://gitlab-internal.company.test/cyber-team/sqli-lab.git
	fetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
	remote = origin
	merge = refs/heads/main
GIT;
                    return [
                        'sql' => 'OPÉRATION SYSTÈME DE FICHIERS (readfile)',
                        'php_code' => $phpCode,
                        'result' => [
                            'http_code' => '200 OK',
                            'file' => '.git/config',
                            'content' => $gitConfig
                        ],
                        'http_status' => 200,
                        'extra_info' => "Fuite du dépôt Git : L'attaquant découvre l'URL du repository interne et l'historique des commits."
                    ];
                } elseif (is_dir(dirname(__DIR__) . '/' . $targetClean) || $targetClean === 'database' || $targetClean === 'database/') {
                    return [
                        'sql' => 'DIRECTORY LISTING (scandir)',
                        'php_code' => $phpCode,
                        'result' => [
                            'directory' => '/' . $targetClean,
                            'files_exposed' => ['init.sql', 'backup_customers_2026.sql', 'schema_private.dump']
                        ],
                        'http_status' => 200,
                        'extra_info' => 'Index of actif (Options +Indexes) : Le contenu des dossiers sans index.html est exposé.'
                    ];
                }

                return [
                    'sql' => 'OPÉRATION SYSTÈME DE FICHIERS',
                    'php_code' => $phpCode,
                    'result' => ['status' => 'Fichier standard accessible', 'target' => $targetClean],
                    'http_status' => 200,
                    'extra_info' => 'Lecture autorisée'
                ];
            } else {
                $phpCode = <<<'PHP'
// CORRECTION : DocumentRoot pointé exclusivement vers /var/www/html/public
// 1. Règle serveur Apache (.htaccess / httpd.conf)
// Options -Indexes
// <FilesMatch "^\.|\.(env|sql|bak|conf|git|sh|md)$">
//     Require all denied
// </FilesMatch>

// 2. Vérification applicative
$publicDir = realpath('/var/www/html/public');
$requestedPath = realpath($publicDir . '/' . $target);

if ($requestedPath === false || strpos($requestedPath, $publicDir) !== 0 || preg_match('/\.(env|git|sql)/', $target)) {
    http_response_code(403);
    exit('403 Forbidden : Accès strictement interdit.');
}
PHP;
                if (preg_match('/(\.env|\.git|sql|database)/i', $targetClean)) {
                    return [
                        'sql' => 'CONTRÔLE D\'ACCÈS SERVEUR (HTTP 403 Forbidden)',
                        'php_code' => $phpCode,
                        'result' => [
                            'http_status' => '403 Forbidden',
                            'message' => 'Accès refusé. Les fichiers de configuration, dépôts et sauvegardes sont protégés par la politique serveur.'
                        ],
                        'http_status' => 403,
                        'error' => '403 Forbidden : La ressource demandée n\'est pas accessible publiquement.',
                        'extra_info' => 'Sécurisation validée : DocumentRoot isolé dans public/ et interdiction formelle des extensions sensibles.'
                    ];
                }

                return [
                    'sql' => 'FICHIER PUBLIC (public/assets/style.css)',
                    'php_code' => $phpCode,
                    'result' => [
                        'status' => 'Fichier statique autorisé',
                        'mime_type' => 'text/css'
                    ],
                    'http_status' => 200,
                    'extra_info' => 'Accès légitime à une ressource publique.'
                ];
            }
        }
    ],

    'remediation' => [
        'why_it_works' => "La sécurisation des fichiers sensibles repose sur 3 règles inviolables : (1) Configurer le `DocumentRoot` du serveur Web sur le sous-dossier `public/` afin que le fichier `.env` et les dossiers `src/`, `vendor/` ou `.git/` soient situés physiquement au-dessus de la racine Web. (2) Désactiver l'indexation automatique des répertoires (`Options -Indexes`). (3) Déclarer des règles de refus strictes (`Require all denied`) pour tout fichier ou dossier débutant par un point (`.`).",
        'why_blacklist_fails' => "Ajouter des règles spécifiques pour chaque fichier (ex: bloquer uniquement '.env') échoue dès qu'un développeur crée une copie de sauvegarde (ex: `.env.backup`, `.env.old`, `.env.save` ou `dump.sql.gz`). Il faut interdire par défaut et n'autoriser que les dossiers de ressources publiques.",
        'code_sample' => <<<'APACHE'
# Configuration Apache / VirtualHost sécurisé
<VirtualHost *:80>
    DocumentRoot /var/www/html/public
    
    <Directory /var/www/html/public>
        # 1. Désactivation du listing de répertoires
        Options -Indexes +FollowSymLinks
        AllowOverride None
        Require all granted
    </Directory>
    
    # 2. Blocage systématique de tout fichier sensible ou caché
    <FilesMatch "(^\.|\.(env|sql|bak|inc|old|log|git|sh|yml)$)">
        Require all denied
    </FilesMatch>
</VirtualHost>
APACHE
    ]
];

