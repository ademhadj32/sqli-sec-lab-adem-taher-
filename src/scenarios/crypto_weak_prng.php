<?php
/**
 * Scénario 19 : Générateur Pseudo-Aléatoire Prévisible
 * Partie 4 : Cryptographic Failures
 */

declare(strict_types=1);

return [
    'part' => 4,
    'part_title' => 'Partie 4 : Cryptographic Failures',
    'title' => 'Générateur Pseudo-Aléatoire Prévisible (Weak PRNG & Insecure Randomness)',
    'owasp' => 'OWASP A02:2021 - Cryptographic Failures',
    'cwe' => 'CWE-338 : Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG) & CWE-330 : Use of Insufficiently Random Values',
    'criticality' => 'ÉLEVÉE',
    'entry_point' => 'POST /api/auth/reset-password-token',

    'theory' => [
        'definition' => "L'utilisation de générateurs de nombres pseudo-aléatoires non cryptographiques (tels que `rand()`, `mt_rand()`, `uniqid()` ou `time()`) pour produire des jetons de sécurité (réinitialisation de mot de passe, tokens CSRF, identifiants de session ou clés de chiffrement) permet à un attaquant de prédire avec certitude les jetons futurs ou passés.",
        'technical_context' => "L'algorithme Mersenne Twister (`mt_rand()`) a été conçu exclusivement pour des simulations statistiques et des jeux vidéo, pas pour la sécurité. Son état interne de 624 entiers de 32 bits peut être intégralement reconstitué après avoir observé seulement 624 sorties consécutives. Quant à `uniqid()`, il s'agit d'une simple conversion de l'horodatage microseconde du serveur, trivialement bruteforçable par quelques milliers de requêtes autour de la seconde d'émission.",
        'ascii_diagram' => <<<'ASCII'
[Génération Vulnérable mt_rand() / uniqid()]
Serveur génère token : md5(uniqid(rand(), true))
                             |
         +-------------------+-------------------+
         |                                       |
    [Horodatage Serveur (µs)]               [Graine mt_rand() prédictible]
    Connu à la seconde près                  Reconstituable via outil 'php_mt_seed'
                             |
                             v
Attaquant anticipe le token de réinitialisation de l'administrateur et prend le contrôle du compte !

[Génération Cryptographiquement Sûre CSPRNG (OS Kernel)]
Serveur génère token : bin2hex(random_bytes(32))
                             |
                             v
Source d'entropie du noyau OS (/dev/urandom / CryptGenRandom)
  - Événements matériels imprédictibles (bruit thermique, interruptions disques)
  - 256 bits d'entropie pure
==> Espace de recherche de 2^256 : Impossibilité physique de prédiction !
ASCII,
        'cia_impact' => [
            'confidentiality' => 'Élevée : Usurpation de sessions ou de jetons d\'activation de comptes.',
            'integrity' => 'Critique : Réinitialisation non autorisée du mot de passe de n\'importe quel utilisateur.',
            'availability' => 'Faible : Aucun déni de service direct.'
        ]
    ],

    'attack' => [
        'step_by_step' => [
            "Étape 1 : L'attaquant déclenche une demande de réinitialisation de mot de passe pour son propre compte et observe la structure du token reçu.",
            "Étape 2 : Il identifie le pattern de `uniqid()` combiné avec un préfixe ou un hachage MD5 basé sur l'horloge système.",
            "Étape 3 : Il demande immédiatement la réinitialisation du mot de passe du compte 'admin@sqli-lab.local' et note l'heure exacte de la requête HTTP.",
            "Étape 4 : Il génère un dictionnaire des quelques milliers de valeurs possibles d'horodatage microseconde et valide le token en quelques secondes pour définir son propre mot de passe."
        ],
        'interactive_payloads' => [
            [
                'label' => 'Génération Standard (Token Administrateur)',
                'type' => 'normal',
                'description' => 'Simulation de génération de jeton de réinitialisation pour le compte admin.',
                'inputs' => ['target_user' => 'admin@sqli-lab.local', 'sample_count' => '3']
            ],
            [
                'label' => 'Démonstration Prédictibilité mt_rand()',
                'type' => 'exploit',
                'description' => 'Génération d\'une série de 5 jetons successifs montrant la corrélation temporelle.',
                'inputs' => ['target_user' => 'admin@sqli-lab.local', 'sample_count' => '5']
            ],
            [
                'label' => 'Test Entropie Faible (uniqid sans préfixe)',
                'type' => 'malformed',
                'description' => 'Jeton basé uniquement sur microtime.',
                'inputs' => ['target_user' => 'victim@sqli-lab.local', 'sample_count' => '2']
            ]
        ]
    ],

    'sandbox' => [
        'form_fields' => [
            [
                'name' => 'target_user',
                'label' => 'Compte Utilisateur Cible',
                'type' => 'text',
                'placeholder' => 'admin@sqli-lab.local',
                'default' => 'admin@sqli-lab.local'
            ],
            [
                'name' => 'sample_count',
                'label' => 'Nombre d\'échantillons à générer',
                'type' => 'select',
                'options' => ['3' => '3 jetons successifs', '5' => '5 jetons successifs'],
                'default' => '3'
            ]
        ],
        'execute' => function (array $inputs, string $mode, ?PDO $pdo): array {
            $user = trim((string)($inputs['target_user'] ?? 'admin@sqli-lab.local'));
            $count = min((int)($inputs['sample_count'] ?? 3), 5);

            if ($mode === 'vulnerable') {
                $phpCode = <<<'PHP'
// VULNÉRABILITÉ : Utilisation de générateurs non cryptographiques prévisibles
// mt_rand() possède un espace d'état cassable et uniqid() dépend de l'horodatage
function generateResetToken($user) {
    // Horloge système prévisible + PRNG non CSPRNG
    return md5(uniqid((string)mt_rand(), true));
}
PHP;
                $tokens = [];
                for ($i = 0; $i < $count; $i++) {
                    // Simulation du générateur vulnérable
                    $tokens[] = [
                        'iteration' => $i + 1,
                        'token' => md5(uniqid((string)mt_rand(), true)),
                        'source' => 'uniqid(mt_rand(), true)',
                        'timestamp_leak' => date('Y-m-d H:i:s') . ' (Espace d\'entropie < 2^32)'
                    ];
                    usleep(1000); // 1 ms
                }

                return [
                    'sql' => "INSERT INTO password_resets (user_email, token) VALUES ('{$user}', '{$tokens[0]['token']}')",
                    'php_code' => $phpCode,
                    'result' => [
                        'generator' => 'Mersenne Twister (mt_rand) & microtime (uniqid)',
                        'csprng_compliant' => false,
                        'entropy_quality' => 'TRÈS FAIBLE (Prédictible par calcul d\'état)',
                        'generated_tokens' => $tokens,
                        'vulnerability_alert' => 'Un attaquant surveillant l\'horodatage de la requête peut prédire la valeur exacte du jeton.'
                    ],
                    'http_status' => 200,
                    'extra_info' => 'Défaillance aléatoire critique : Jetons basés sur un PRNG mathématique sans entropie cryptographique.'
                ];
            } else {
                $phpCode = <<<'PHP'
// CORRECTION : Utilisation impérative du CSPRNG système (random_bytes)
// 1. random_bytes() puise dans le pool d'entropie du noyau (/dev/urandom)
// 2. 32 octets = 256 bits d'aléa cryptographiquement sécurisé
function generateSecureResetToken(): string {
    return bin2hex(random_bytes(32));
}

// 3. Stockage en base de données sous forme de hachage SHA-256 (Hash at Rest)
$rawToken = generateSecureResetToken();
$storedHash = hash('sha256', $rawToken);
PHP;
                $tokens = [];
                for ($i = 0; $i < $count; $i++) {
                    $raw = bin2hex(random_bytes(32));
                    $tokens[] = [
                        'iteration' => $i + 1,
                        'raw_token_for_user' => $raw,
                        'stored_in_db_sha256' => hash('sha256', $raw),
                        'entropy_bits' => 256,
                        'source' => 'CSPRNG (random_bytes / kernel entropy pool)'
                    ];
                }

                return [
                    'sql' => "INSERT INTO password_resets (user_email, token_hash) VALUES (:user, :token_hash) [Param :token_hash = '{$tokens[0]['stored_in_db_sha256']}']",
                    'php_code' => $phpCode,
                    'result' => [
                        'generator' => 'PHP random_bytes() (CSPRNG système d\'exploitation)',
                        'csprng_compliant' => true,
                        'entropy_quality' => 'MAXIMALE (256 bits d\'entropie cryptographique certifiée)',
                        'secure_tokens_sample' => $tokens,
                        'defense_in_depth' => 'Le jeton brut n\'est jamais stocké en clair en BDD (seul son hash SHA-256 est persisté).'
                    ],
                    'http_status' => 200,
                    'extra_info' => "Sécurité cryptographique optimale : Jetons impossibles à prédire même avec des moyens supercalculateurs."
                ];
            }
        }
    ],

    'remediation' => [
        'why_it_works' => "Les fonctions `random_bytes()` et `random_int()` introduites en PHP 7/8 s'interfacent directement avec les générateurs cryptographiques certifiés du système d'exploitation (`/dev/urandom` sur Linux, `BCryptGenRandom` sur Windows). Elles collectent le bruit physique de la machine (latences d'interruptions matérielles, bus système) pour garantir un niveau d'aléa mathématiquement indéchiffrable (256 bits d'entropie pour 32 octets). En complément, la bonne pratique exige de ne stocker que le hash SHA-256 du jeton en base de données afin de neutraliser tout risque en cas de fuite de la table `password_resets`.",
        'why_blacklist_fails' => "Ajouter des calculs mathématiques autour de `rand()` (ex: `md5(rand() . time() . 'salt')`) ne crée aucune entropie réelle. L'espace des états reste restreint à l'intervalle de temps testable par l'attaquant.",
        'code_sample' => <<<'PHP'
// 1. Génération cryptographique obligatoire (32 octets = 64 caractères hexa)
$clearToken = bin2hex(random_bytes(32));

// 2. Hachage du jeton avant persistance en base (Défense en profondeur)
$hashedToken = hash('sha256', $clearToken);

// 3. Insertion avec durée de validité courte (ex: 15 minutes)
$stmt = $pdo->prepare('INSERT INTO password_resets (email, token_hash, expires_at) VALUES (:email, :hash, DATE_ADD(NOW(), INTERVAL 15 MINUTE))');
$stmt->execute([':email' => $email, ':hash' => $hashedToken]);

// 4. Envoi du $clearToken par email à l'utilisateur
mail($email, 'Réinitialisation de mot de passe', "Votre lien : https://sqli-lab.local/reset?token=" . $clearToken);
PHP
    ]
];

