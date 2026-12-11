<?php
/**
 * Scénario 2 : Contournement d'Authentification
 * TP Partie II - Activité 4
 */

declare(strict_types=1);

return [
    'part' => 1,
    'part_title' => 'Partie 1 : Injections SQL',
    'title' => 'Contournement d\'Authentification (Auth Bypass)',
    'owasp' => 'OWASP A03:2021 - Injection / A07:2021 - Identification and Authentication Failures',
    'cwe' => 'CWE-89 : SQL Injection & CWE-287 : Improper Authentication',
    'criticality' => 'CRITIQUE',
    'entry_point' => 'POST /scenarios/auth.php (username, password)',

    'theory' => [
        'definition' => "Le contournement d'authentification par SQLi survient lorsqu'une application concatène les identifiants saisis par l'utilisateur directement dans une clause WHERE destinée à vérifier un couple nom d'utilisateur / mot de passe. L'attaquant injecte des délimiteurs de chaîne (') et des commentaires SQL pour invalider la vérification du mot de passe.",
        'technical_context' => "Dans une application non sécurisée, la requête générée ressemble à : `SELECT * FROM users WHERE username = '\$user' AND password = '\$pass'`. En injectant `' OR '1'='1' -- `, la condition de comparaison du mot de passe est neutralisée par le commentaire MySQL (`-- `), et la condition booléenne devient toujours vraie pour le premier utilisateur retourné (généralement l'administrateur).",
        'ascii_diagram' => <<<'ASCII'
[Flux Légitime]
User: 'admin' + Pass: 'Secret123'
SQL: WHERE username = 'admin' AND password = 'Secret123'
     [Vrai]                   ET [Vrai]                   ==> Authentifié

[Attaque par Contournement]
User: ' OR '1'='1' --  + Pass: (n'importe quoi)
SQL: WHERE username = '' OR '1'='1' -- ' AND password = '...'
     [Faux]              OU [VRAI]  ^^^^^^^^^^^^^^^^^^^^^^^^ (Commenté et ignoré !)
     ==> Condition totale VRAIE ==> Session ouverte sur le 1er utilisateur (admin) !
ASCII,
        'cia_impact' => [
            'confidentiality' => 'Critique : Accès total aux comptes à privilèges élevés et aux données privées.',
            'integrity' => 'Critique : Usurpation d\'identité permettant de modifier ou supprimer des données sensibles.',
            'availability' => 'Élevée : Possibilité de révoquer les accès des utilisateurs légitimes.'
        ]
    ],

    'attack' => [
        'step_by_step' => [
            "Étape 1 : L'attaquant repère le formulaire de connexion ciblant la table des utilisateurs.",
            "Étape 2 : Il injecte dans le champ username la chaîne : ' OR '1'='1' -- (l'espace final après le double tiret est indispensable en MySQL).",
            "Étape 3 : Le parseur MySQL considère tout le reste de la requête (y compris 'AND password = ...') comme un commentaire et l'ignore.",
            "Étape 4 : La requête retourne le premier utilisateur de la table (id 1, le compte admin) et octroie les privilèges associés."
        ],
        'interactive_payloads' => [
            [
                'label' => 'Connexion Légitime (admin)',
                'type' => 'normal',
                'description' => 'Authentification normale avec les identifiants admin.',
                'inputs' => [
                    'username' => 'admin',
                    'password' => 'SuperAdmin2026!'
                ]
            ],
            [
                'label' => 'Auth Bypass (\' OR \'1\'=\'1\' -- )',
                'type' => 'exploit',
                'description' => 'Payload injectant une tautologie et commentant la vérification du mot de passe.',
                'inputs' => [
                    'username' => "' OR '1'='1' -- ",
                    'password' => 'NimporteQuoi'
                ]
            ],
            [
                'label' => 'Apostrophe Malformée (\')',
                'type' => 'malformed',
                'description' => 'Injecte une simple apostrophe pour tester la rupture de délimiteur.',
                'inputs' => [
                    'username' => "admin'",
                    'password' => 'test'
                ]
            ]
        ]
    ],

    'sandbox' => [
        'form_fields' => [
            [
                'name' => 'username',
                'label' => 'Nom d\'utilisateur',
                'type' => 'text',
                'placeholder' => "Ex : admin ou ' OR '1'='1' -- ",
                'default' => "' OR '1'='1' -- "
            ],
            [
                'name' => 'password',
                'label' => 'Mot de passe',
                'type' => 'password',
                'placeholder' => 'Entrez le mot de passe',
                'default' => 'fake_password'
            ]
        ],
        'execute' => function (array $inputs, string $mode, ?PDO $pdo): array {
            $username = $inputs['username'] ?? '';
            $password = $inputs['password'] ?? '';

            if ($mode === 'vulnerable') {
                $phpCode = <<<'PHP'
$username = $_POST['username'] ?? '';
$password = $_POST['password'] ?? '';
$sql = "SELECT id, username, role, email FROM users WHERE username = '$username' AND password_plain = '$password'";
$user = $pdo->query($sql)->fetch(PDO::FETCH_ASSOC);
if ($user) {
    echo "Authentification réussie pour " . $user['username'];
}
PHP;
                $sql = "SELECT id, username, role, email FROM users WHERE username = '{$username}' AND password_plain = '{$password}'";

                if (!$pdo) {
                    $isExploit = strpos($username, "' OR '1'='1'") !== false || strpos($username, "' or '1'='1'") !== false;
                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => $isExploit ? [
                            'status' => 'SUCCÈS (USURPATION)',
                            'user' => ['id' => 1, 'username' => 'admin', 'role' => 'admin', 'email' => 'admin@sqli-lab.local'],
                            'message' => 'Contournement réussi : Connecté en tant qu\'administrateur sans connaître le mot de passe !'
                        ] : ['status' => 'ÉCHEC', 'message' => 'Identifiants invalides.'],
                        'http_status' => $isExploit ? 200 : 401,
                        'extra_info' => 'Mode simulation (BDD non connectée)'
                    ];
                }

                $stmt = $pdo->query($sql);
                $user = $stmt->fetch(PDO::FETCH_ASSOC);

                if ($user) {
                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => [
                            'status' => 'AUTHENTIFICATION RÉUSSIE',
                            'authenticated_user' => $user,
                            'token' => 'SIMULATED_SESSION_COOKIE_' . bin2hex(random_bytes(8))
                        ],
                        'http_status' => 200,
                        'extra_info' => "Alerte de sécurité critique : Connexion validée. Si vous avez utilisé un payload SQLi, le mot de passe a été ignoré."
                    ];
                } else {
                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => ['status' => 'ÉCHEC', 'message' => 'Identifiants incorrects.'],
                        'http_status' => 401,
                        'extra_info' => 'Aucun enregistrement ne correspond.'
                    ];
                }
            } else {
                $phpCode = <<<'PHP'
$username = trim((string)($_POST['username'] ?? ''));
$password = (string)($_POST['password'] ?? '');

// 1. Requête préparée pour récupérer l'utilisateur par son nom exact
$stmt = $pdo->prepare('SELECT id, username, password_hash, role, email FROM users WHERE username = :username');
$stmt->bindValue(':username', $username, PDO::PARAM_STR);
$stmt->execute();
$user = $stmt->fetch(PDO::FETCH_ASSOC);

// 2. Vérification cryptographique de l'empreinte bcrypt
if ($user && password_verify($password, $user['password_hash'])) {
    unset($user['password_hash']);
    // Succès de l'authentification
}
PHP;
                $sql = "SELECT id, username, password_hash, role, email FROM users WHERE username = :username [Param :username = '" . htmlspecialchars($username) . "']";

                if (!$pdo) {
                    $valid = ($username === 'admin' && $password === 'SuperAdmin2026!');
                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => $valid ? [
                            'status' => 'AUTHENTIFICATION RÉUSSIE',
                            'user' => ['id' => 1, 'username' => 'admin', 'role' => 'admin']
                        ] : [
                            'status' => 'ÉCHEC',
                            'message' => 'Identifiants invalides.'
                        ],
                        'http_status' => $valid ? 200 : 401,
                        'extra_info' => 'Mode simulation corrigé : Le payload est traité comme une chaîne littérale inoffensive.'
                    ];
                }

                $stmt = $pdo->prepare('SELECT id, username, password_hash, role, email FROM users WHERE username = :username');
                $stmt->bindValue(':username', $username, PDO::PARAM_STR);
                $stmt->execute();
                $user = $stmt->fetch(PDO::FETCH_ASSOC);

                if ($user && password_verify($password, $user['password_hash'])) {
                    unset($user['password_hash']);
                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => [
                            'status' => 'AUTHENTIFICATION SÉCURISÉE RÉUSSIE',
                            'authenticated_user' => $user
                        ],
                        'http_status' => 200,
                        'extra_info' => "Vérification en temps constant via password_verify() et requête paramétrée."
                    ];
                } else {
                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => [
                            'status' => 'ÉCHEC D\'AUTHENTIFICATION',
                            'message' => 'Nom d\'utilisateur ou mot de passe incorrect.'
                        ],
                        'http_status' => 401,
                        'extra_info' => "Protection efficace : La chaîne d'injection a été recherchée comme nom littéral introuvable."
                    ];
                }
            }
        }
    ],

    'remediation' => [
        'why_it_works' => "La remédiation repose sur deux piliers indissociables : (1) Une requête préparée qui empêche l'attaquant de manipuler la logique SQL, et (2) Le stockage exclusif de mots de passe sous forme d'empreintes à dérivation de clé lente (bcrypt ou Argon2id) vérifiées via password_verify(). Même si le mot de passe est faux ou que des guillemets sont injectés, le SGBD recherche la chaîne brute.",
        'why_blacklist_fails' => "Supprimer ou échapper les guillemets (comme le faisait l'ancienne directive dépréciée magic_quotes) est insuffisant. Selon l'encodage (ex: GBK, UTF-7 ou encodages multi-octets non synchronisés), des séquences comme %bf%27 permettent d'avaler le caractère d'échappement et de restaurer le guillemet dans le SGBD.",
        'code_sample' => <<<'PHP'
// 1. Validation de présence
$username = trim((string)($_POST['username'] ?? ''));
$password = (string)($_POST['password'] ?? '');

if ($username === '' || $password === '') {
    http_response_code(400);
    exit('Champs obligatoires manquants.');
}

// 2. Requête préparée : Aucune logique SQL modifiable
$stmt = $pdo->prepare('SELECT id, username, password_hash, role FROM users WHERE username = :username');
$stmt->bindValue(':username', $username, PDO::PARAM_STR);
$stmt->execute();
$user = $stmt->fetch(PDO::FETCH_ASSOC);

// 3. Comparaison temporelle constante du hachage
if ($user && password_verify($password, $user['password_hash'])) {
    session_regenerate_id(true); // Prévention fixation de session
    $_SESSION['user_id'] = $user['id'];
    $_SESSION['role'] = $user['role'];
    echo "Bienvenue " . htmlspecialchars($user['username']);
} else {
    http_response_code(401);
    echo "Identifiants invalides.";
}
PHP
    ]
];

