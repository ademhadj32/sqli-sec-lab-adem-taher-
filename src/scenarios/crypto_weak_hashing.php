<?php
/**
 * Scénario 16 : Hachage Faible & Absence de Sel
 * Partie 4 : Cryptographic Failures
 */

declare(strict_types=1);

return [
    'part' => 4,
    'part_title' => 'Partie 4 : Cryptographic Failures',
    'title' => 'Hachage Faible & Absence de Sel (Weak Hashing & Unsalted Hashes)',
    'owasp' => 'OWASP A02:2021 - Cryptographic Failures',
    'cwe' => 'CWE-328 : Use of Weak Hash & CWE-759 : Use of a One-Way Hash without a Salt',
    'criticality' => 'CRITIQUE',
    'entry_point' => 'POST /api/user/change-password (Password: admin123)',

    'theory' => [
        'definition' => "L'utilisation de fonctions de hachage obsolètes ou rapides (MD5, SHA-1, SHA-256 sans sel) pour stocker des mots de passe constitue une défaillance cryptographique majeure. Ces algorithmes ont été conçus pour être ultra-rapides pour l'intégrité de fichiers, ce qui permet aux attaquants de tester des dizaines de milliards de combinaisons par seconde sur GPU ou de déchiffrer instantanément les empreintes via des tables arc-en-ciel (Rainbow Tables).",
        'technical_context' => "Sans sel (Salt) cryptographique unique par utilisateur, deux utilisateurs ayant le même mot de passe ont rigoureusement la même empreinte en base de données. De plus, sans facteur de coût temporel et mémoire (Slow Hashing), les attaques par force brute hors-ligne (Offline Brute Force via Hashcat) brisent les mots de passe de 8 caractères en quelques minutes.",
        'ascii_diagram' => <<<'ASCII'
[Hachage Faible MD5 sans Sel (Vulnérable)]
Mot de passe: 'Password123' ---> md5() ---> '284e30076635204d805327f97880794b'
                                                 |
                                                 v
Attaquant consulte une table arc-en-ciel en ligne :
'284e30076635204d805327f97880794b' ===> 'Password123' (Trouvé en 0.001 sec !)

[Hachage Moderne à Dérivation Lente Argon2id / Bcrypt (Corrigé)]
Mot de passe: 'Password123' + Sel Aléatoire Unique (16 octets) + Coût Mémoire (64 Mo)
       |
       v
$argon2id$v=19$m=65536,t=4,p=1$Z3Vlc3RzYWx0...$Jk9p8...
==> Temps de calcul imposé (~250 ms par essai) : Attaque par GPU impossible !
ASCII,
        'cia_impact' => [
            'confidentiality' => 'Critique : Compromission instantanée des mots de passe lors d\'une fuite de base de données.',
            'integrity' => 'Critique : Usurpation massive de comptes utilisateurs et administrateurs.',
            'availability' => 'Faible : Pas d\'impact direct sur la disponibilité.'
        ]
    ],

    'attack' => [
        'step_by_step' => [
            "Étape 1 : L'attaquant obtient un dump de la table `users` suite à une faille SQLi ou une sauvegarde exposée.",
            "Étape 2 : Il constate que les hachages sont au format MD5 ou SHA-1 sans sel (32 ou 40 caractères hexadécimaux).",
            "Étape 3 : Il soumet les hachages à des bases de pré-calcul (CrackStation, Rainbow Tables) ou à un cluster GPU avec Hashcat.",
            "Étape 4 : Plus de 80% des mots de passe usuels sont inversés en quelques secondes."
        ],
        'interactive_payloads' => [
            [
                'label' => 'Mot de passe Standard (Password123)',
                'type' => 'normal',
                'description' => 'Mot de passe courant vulnérable aux tables arc-en-ciel.',
                'inputs' => ['password' => 'Password123']
            ],
            [
                'label' => 'Mot de passe Admin Complexe (SuperAdmin2026!)',
                'type' => 'exploit',
                'description' => 'Test de résistance avec mot de passe robuste.',
                'inputs' => ['password' => 'SuperAdmin2026!']
            ],
            [
                'label' => 'Collision Rapide (admin)',
                'type' => 'malformed',
                'description' => 'Mot de passe ultra court présent dans tous les dictionnaires.',
                'inputs' => ['password' => 'admin']
            ]
        ]
    ],

    'sandbox' => [
        'form_fields' => [
            [
                'name' => 'password',
                'label' => 'Mot de passe à hacher',
                'type' => 'text',
                'placeholder' => 'Ex : Password123',
                'default' => 'Password123'
            ]
        ],
        'execute' => function (array $inputs, string $mode, ?PDO $pdo): array {
            $pass = (string)($inputs['password'] ?? 'Password123');

            if ($mode === 'vulnerable') {
                $phpCode = <<<'PHP'
// VULNÉRABILITÉ : Utilisation de MD5 rapide sans sel
// Calcul instantané (< 1 microseconde), vulnérable aux Rainbow Tables
$hash = md5($password);
// Stockage direct en base
$sql = "UPDATE users SET password_hash = '$hash' WHERE id = 1";
PHP;
                $t0 = microtime(true);
                $md5Hash = md5($pass);
                $sha1Hash = sha1($pass);
                $calcTime = round((microtime(true) - $t0) * 1000000, 2); // en microsecondes

                return [
                    'sql' => "UPDATE users SET password_hash = '{$md5Hash}' WHERE id = 1",
                    'php_code' => $phpCode,
                    'result' => [
                        'algorithm' => 'MD5 (NON SÉCURISÉ) & SHA-1',
                        'salt_present' => false,
                        'md5_hash' => $md5Hash,
                        'sha1_hash' => $sha1Hash,
                        'calculation_speed' => "{$calcTime} µs (Permet des milliards de tests/sec sur GPU)",
                        'rainbow_table_lookup' => in_array($pass, ['Password123', 'admin', '123456'], true) ? "CRACKÉ INSTANTANÉMENT DANS LES TABLES : Mot de passe retrouvé = '{$pass}'" : "Vulnérable à l'attaque GPU par dictionnaire"
                    ],
                    'http_status' => 200,
                    'extra_info' => 'ALERTE CRYPTOGRAPHIQUE : Aucun sel cryptographique, algorithme obsolète cassable en force brute.'
                ];
            } else {
                $phpCode = <<<'PHP'
// CORRECTION : Primitives modernes de hachage de mot de passe (Argon2id ou Bcrypt)
// 1. Sel cryptographique aléatoire de 16 octets généré automatiquement
// 2. Facteurs de coût configurables (mémoire, itérations, parallélisme)
// 3. Temps de calcul ciblé : 250 à 500 ms par tentative
$hash = password_hash($password, PASSWORD_ARGON2ID, [
    'memory_cost' => 65536, // 64 Mo
    'time_cost'   => 4,     // 4 itérations
    'threads'     => 1
]);

// Vérification en temps constant
$isValid = password_verify($submittedPassword, $hash);
PHP;
                $t0 = microtime(true);
                // Utilisation de Argon2id si disponible, sinon Bcrypt
                $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
                $options = defined('PASSWORD_ARGON2ID') ? ['memory_cost' => 32768, 'time_cost' => 3, 'threads' => 1] : ['cost' => 11];
                $secureHash = password_hash($pass, $algo, $options);
                $calcTime = round((microtime(true) - $t0) * 1000, 2); // en millisecondes

                return [
                    'sql' => "UPDATE users SET password_hash = :hash WHERE id = :id [Param :hash = '{$secureHash}']",
                    'php_code' => $phpCode,
                    'result' => [
                        'algorithm' => defined('PASSWORD_ARGON2ID') ? 'Argon2id (Recommandé ANSSI / OWASP)' : 'Bcrypt (Cost: 11)',
                        'salt_auto_generated' => 'Oui (16 octets cryptographiques CSPRNG intégrés)',
                        'secure_hash_stored' => $secureHash,
                        'hash_length' => strlen($secureHash) . ' caractères',
                        'calculation_time' => "{$calcTime} ms (Ralentissement protecteur contre les attaques GPU)",
                        'verification_method' => 'password_verify() avec comparaison temporelle constante'
                    ],
                    'http_status' => 200,
                    'extra_info' => "Standard de sécurité respecté : L'empreinte résiste aux attaques matérielles distribuées et aux rainbow tables."
                ];
            }
        }
    ],

    'remediation' => [
        'why_it_works' => "Les fonctions de hachage dédiées aux mots de passe (Argon2id, Bcrypt) répondent à trois exigences cryptographiques fondamentales : (1) **Unicité du sel** : Chaque hachage génère automatiquement un sel pseudo-aléatoire d'au moins 128 bits, garantissant que deux mots de passe identiques produisent des hashs totalement différents. (2) **Ralentissement intentionnel (Cost Factor)** : Le coût de calcul CPU et mémoire est ajustable afin de rendre le coût d'une attaque par dictionnaire prohibitif pour les attaquants (ex: 200 ms par essai). (3) **Résistance matérielle ASIC/GPU** : Argon2id sature la bande passante mémoire pour paralyser les fermes de GPU des attaquants.",
        'why_blacklist_fails' => "Ajouter manuellement un sel statique fixe (ex: `md5(\$pass . 'mon_sel')`) est un leurre : si le code source est divulgué ou si l'attaquant devine le sel, la vitesse d'attaque sur GPU reste intacte (plusieurs milliards de hashs/sec).",
        'code_sample' => <<<'PHP'
// 1. Hachage sécurisé lors de l'inscription ou changement de mot de passe
$hashedPassword = password_hash($plainPassword, PASSWORD_ARGON2ID, [
    'memory_cost' => 65536, // 64 MB
    'time_cost'   => 4,     // 4 passes
    'threads'     => 1
]);

// 2. Vérification sécurisée lors de l'authentification
if (password_verify($inputPassword, $hashedPassword)) {
    // Vérifier si l'algorithme ou le coût doit être mis à niveau
    if (password_needs_rehash($hashedPassword, PASSWORD_ARGON2ID)) {
        $newHash = password_hash($inputPassword, PASSWORD_ARGON2ID);
        // Sauvegarder $newHash en base
    }
    // Succès
}
PHP
    ]
];

