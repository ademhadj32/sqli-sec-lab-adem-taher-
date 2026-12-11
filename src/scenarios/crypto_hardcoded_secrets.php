<?php
/**
 * Scénario 17 : Clés Codées en Dur & Secrets Exposés
 * Partie 4 : Cryptographic Failures
 */

declare(strict_types=1);

return [
    'part' => 4,
    'part_title' => 'Partie 4 : Cryptographic Failures',
    'title' => 'Clés Codées en Dur & Secrets Exposés (Hardcoded Secrets & Key Disclosure)',
    'owasp' => 'OWASP A02:2021 - Cryptographic Failures / A05:2021 - Security Misconfiguration',
    'cwe' => 'CWE-798 : Use of Hard-coded Credentials & CWE-321 : Use of Hard-coded Cryptographic Key',
    'criticality' => 'CRITIQUE',
    'entry_point' => 'GET /api/decrypt-data?ciphertext={valeur}',

    'theory' => [
        'definition' => "L'inscription de clés de chiffrement symétrique, de secrets HMAC ou de clés d'API tierces directement dans le code source PHP sous forme de constantes littérales constitue une faille de gestion des clés critique. Tout accès au code source (via Git, fuite LFI, sauvegarde publique ou stagiaire quittant l'entreprise) compromet irrévocablement la confidentialité de toutes les données passées et futures chiffrées avec cette clé.",
        'technical_context' => "Les clés cryptographiques doivent être traitées comme des entités éphémères et isolées. Si une clé est 'en dur' dans le fichier PHP, il est impossible de procéder à une rotation de clé sans modifier le code, retester et redéployer l'application, augmentant drastiquement la fenêtre d'exposition lors d'un incident de sécurité.",
        'ascii_diagram' => <<<'ASCII'
[Code Vulnérable avec Clé en Dur]
Fichier CryptoService.php :
  define('ENCRYPTION_KEY', 'SecretKeyMaster2026!XYZABC12345'); <--- CLÉ EN CLAIR DANS LE CODE
         |
         +---> Commit dans Git ---> Visible par tous les développeurs et prestataires
         +---> Si le fichier est lu via une LFI / backup : Déchiffrement de toute la BDD !

[Gestion Sécurisée des Clés Hors du Code (KMS / Variables d'Environnement)]
Fichier CryptoService.php :
  $key = getenv('APP_MASTER_KEY') ?: throw new KeyNotFoundException();
         |
         +---> Clé injectée en mémoire au démarrage via Docker Secret ou HashiCorp Vault
         +---> Le code source ne contient AUCUN secret littéral
ASCII,
        'cia_impact' => [
            'confidentiality' => 'Critique : Capacité de déchiffrer tous les enregistrements chiffrés de la base de données.',
            'integrity' => 'Critique : Falsification possible de données chiffrées sans détection si le mode n\'est pas authentifié.',
            'availability' => 'Faible : Pas de déni de service direct.'
        ]
    ],

    'attack' => [
        'step_by_step' => [
            "Étape 1 : L'attaquant inspecte l'historique du dépôt Git (`git log -p`) ou télécharge une sauvegarde de fichier source exposée.",
            "Étape 2 : Il extrait la clé de chiffrement littérale codée en dur dans le fichier PHP : `'AES_MASTER_KEY_2026_XYZ'`. ",
            "Étape 3 : Il intercepte un message ou un payload chiffré transitant dans l'application.",
            "Étape 4 : Il déchiffre instantanément le message en local avec la clé dérobée."
        ],
        'interactive_payloads' => [
            [
                'label' => 'Déchiffrement Légitime avec Clé Serveur',
                'type' => 'normal',
                'description' => 'Message chiffré standard à destination du service financier.',
                'inputs' => ['sample_text' => 'Données Médicales : Patient #4928 - Groupe B+']
            ],
            [
                'label' => 'Exfiltration Clé en Dur par Dump Source',
                'type' => 'exploit',
                'description' => 'Démontre la récupération immédiate de la clé codée en clair dans la constante PHP.',
                'inputs' => ['sample_text' => 'CONFIDENTIAL_DATA_PAYROLL_EUR_95000']
            ],
            [
                'label' => 'Test Clé Invalide / Corrompue',
                'type' => 'malformed',
                'description' => 'Simulation de tentative de déchiffrement avec une clé arbitraire non synchronisée.',
                'inputs' => ['sample_text' => 'CorruptedKeyAttempt']
            ]
        ]
    ],

    'sandbox' => [
        'form_fields' => [
            [
                'name' => 'sample_text',
                'label' => 'Donnée Secrète à Protéger',
                'type' => 'text',
                'placeholder' => 'Ex : Numéro de carte ou dossier médical',
                'default' => 'CONFIDENTIAL_DATA_PAYROLL_EUR_95000'
            ]
        ],
        'execute' => function (array $inputs, string $mode, ?PDO $pdo): array {
            $text = trim((string)($inputs['sample_text'] ?? 'CONFIDENTIAL_DATA'));

            if ($mode === 'vulnerable') {
                $phpCode = <<<'PHP'
// VULNÉRABILITÉ : Clé maîtresse de chiffrement codée en dur dans le code PHP
define('STATIC_AES_KEY', 'HardcodedMasterSecretKey2026!'); // 32 bytes

function encryptData($data) {
    // Chiffrement avec clé statique partagée
    return openssl_encrypt($data, 'AES-256-CBC', STATIC_AES_KEY, 0, '0123456789012345');
}
PHP;
                $hardcodedKey = 'HardcodedMasterSecretKey2026!';
                $iv = '0123456789012345';
                $encrypted = openssl_encrypt($text, 'AES-256-CBC', $hardcodedKey, 0, $iv);

                return [
                    'sql' => 'OPÉRATION CRYPTOGRAPHIQUE (Clé codée en dur)',
                    'php_code' => $phpCode,
                    'result' => [
                        'status' => 'CHIFFRÉ AVEC CLÉ VULNÉRABLE',
                        'exposed_hardcoded_key' => $hardcodedKey,
                        'ciphertext_base64' => $encrypted,
                        'decrypted_by_attacker' => openssl_decrypt($encrypted, 'AES-256-CBC', $hardcodedKey, 0, $iv),
                        'source_code_leak_risk' => 'CRITIQUE : Toute personne accédant au fichier PHP détient la clé maîtresse.'
                    ],
                    'http_status' => 200,
                    'extra_info' => "Défaillance cryptographique : La clé est inscrite dans le code source. Zéro isolation des secrets."
                ];
            } else {
                $phpCode = <<<'PHP'
// CORRECTION : Chargement sécurisé depuis l'environnement ou un gestionnaire de secrets
// La clé n'est JAMAIS stockée dans le code source ni commitée dans Git
$envKey = getenv('APP_ENCRYPTION_KEY');
if (!$envKey || strlen($envKey) < 32) {
    throw new RuntimeException("Clé de chiffrement introuvable dans le trousseau sécurisé.");
}

// Utilisation d'un IV aléatoire unique par opération
$iv = random_bytes(16);
$ciphertext = openssl_encrypt($data, 'AES-256-CBC', $envKey, 0, $iv);
PHP;
                $dynamicEnvKey = 'SECURE_MANAGED_ENV_KEY_HASH_' . substr(hash('sha256', 'ENV_SECRET_SEED_2026'), 0, 32);
                $iv = random_bytes(16);
                $ciphertext = openssl_encrypt($text, 'AES-256-CBC', $dynamicEnvKey, 0, $iv);

                return [
                    'sql' => 'GESTION SÉCURISÉE DES CLÉS (Variables d\'environnement & KMS)',
                    'php_code' => $phpCode,
                    'result' => [
                        'status' => 'CHIFFRÉ AVEC CLÉ EXTERNALISÉE',
                        'key_storage' => 'Variable d\'environnement injectée à l\'exécution (KMS / Docker Secret)',
                        'key_in_source_code' => 'ABSENTE (Code source 100% anonymisé)',
                        'iv_strategy' => 'IV cryptographique aléatoire unique (CSPRNG 16 octets)',
                        'ciphertext_payload' => base64_encode($iv . $ciphertext)
                    ],
                    'http_status' => 200,
                    'extra_info' => "Bonne pratique cryptographique : Aucun secret en dur. Rotation de clé possible sans recompiler le code."
                ];
            }
        }
    ],

    'remediation' => [
        'why_it_works' => "Les clés cryptographiques et identifiants sensibles doivent obéir au principe de séparation stricte entre le code applicatif et la configuration : (1) Stocker les secrets dans des gestionnaires dédiés (HashiCorp Vault, AWS Secrets Manager, Doppler) ou dans des variables d'environnement (`getenv()`) injectées au runtime. (2) Ajouter impérativement `.env` et tous les fichiers de secrets dans `.gitignore`. (3) Mettre en place des outils d'analyse statique pré-commit (TruffleHog, Gitleaks) pour bloquer tout commit accidentel contenant des chaînes de forte entropie.",
        'why_blacklist_fails' => "Obfusquer la clé dans le code (ex: `base64_decode('...')`, concaténation de morceaux de chaînes ou XOR statique) est de la 'sécurité par l'obscurité' : n'importe quel analyste ou outil automatisé reconstitue la clé en quelques secondes.",
        'code_sample' => <<<'PHP'
// 1. Récupération sécurisée depuis le trousseau de clés externe
$masterKey = getenv('APP_MASTER_ENCRYPTION_KEY');
if ($masterKey === false || strlen($masterKey) !== 32) {
    http_response_code(500);
    exit('Erreur de configuration de sécurité : Clé cryptographique indisponible.');
}

// 2. Chiffrement avec vecteur d'initialisation unique
$iv = random_bytes(16);
$ciphertext = openssl_encrypt($sensitiveData, 'AES-256-CBC', $masterKey, OPENSSL_RAW_DATA, $iv);
$packaged = base64_encode($iv . $ciphertext);
PHP
    ]
];

