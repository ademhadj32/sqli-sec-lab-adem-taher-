<?php
/**
 * Scénario 18 : Mode de Chiffrement Déterministe ECB vs AEAD GCM
 * Partie 4 : Cryptographic Failures
 */

declare(strict_types=1);

return [
    'part' => 4,
    'part_title' => 'Partie 4 : Cryptographic Failures',
    'title' => 'Mode de Chiffrement Déterministe ECB vs AEAD GCM (ECB Mode Leakage)',
    'owasp' => 'OWASP A02:2021 - Cryptographic Failures',
    'cwe' => 'CWE-327 : Use of a Broken or Risky Cryptographic Algorithm',
    'criticality' => 'ÉLEVÉE',
    'entry_point' => 'POST /api/crypto/encrypt-block (Data: repetitive_blocks)',

    'theory' => [
        'definition' => "Le mode ECB (Electronic Codebook) est le mode d'opération le plus basique et le plus dangereux pour le chiffrement par bloc (AES). Il découpe le message en blocs indépendants de 16 octets et chiffre chaque bloc avec la même clé sans aucun vecteur d'initialisation (IV). Par conséquent, deux blocs de texte en clair identiques produisent rigoureusement le même bloc chiffré, préservant les motifs structurels des données (phénomène illustré par le célèbre 'manchot Tux d'ECB').",
        'technical_context' => "De surcroît, le mode ECB n'offre aucune intégrité ni authentification des données (absence de code MAC ou de tag d'authentification). Un attaquant en position d'homme du milieu (MitM) peut intervertir l'ordre des blocs chiffrés, dupliquer des blocs ou en injecter de nouveaux (attaques par substitution de blocs) sans que le récepteur ne détecte la falsification.",
        'ascii_diagram' => <<<'ASCII'
[Mode Vulnérable AES-128-ECB (Déterministe & Sans IV)]
Bloc 1: 'ADMIN_PRIVILEGE_' ---> AES-ECB ---> '9F83C605D415F0D01362DD85C9497E57'
Bloc 2: 'ADMIN_PRIVILEGE_' ---> AES-ECB ---> '9F83C605D415F0D01362DD85C9497E57' (IDENTIQUE !)
==> L'attaquant observe la répétition parfaite des blocs chiffrés et en déduit le contenu !

[Mode Moderne Sécurisé AES-256-GCM (AEAD Authentifié avec Nonce Unique)]
Bloc 1: 'ADMIN_PRIVILEGE_' + Nonce Aléatoire (12 octets) ---> AES-GCM ---> '7B4A1C...'
Bloc 2: 'ADMIN_PRIVILEGE_' + Nonce Aléatoire (12 octets) ---> AES-GCM ---> 'E93F82...' (TOTALEMENT DIFFÉRENT)
+ Tag d'Authentification (16 octets) garantissant l'intégrité anti-falsification !
ASCII,
        'cia_impact' => [
            'confidentiality' => 'Élevée : Fuite de motifs structurels, reconnaissance de formats de fichiers et de répétitions.',
            'integrity' => 'Critique : Vulnérabilité totale aux attaques par réarrangement et injection de blocs chiffrés.',
            'availability' => 'Faible : Aucun déni de service direct.'
        ]
    ],

    'attack' => [
        'step_by_step' => [
            "Étape 1 : L'attaquant soumet un message comportant des blocs de 16 caractères identiques répétés (ex: 32 fois le caractère 'A' ou deux fois le mot 'PAIEMENT_VALIDE_').",
            "Étape 2 : Il examine le résultat hexadécimal chiffré généré en mode AES-128-ECB.",
            "Étape 3 : Il observe que la première moitié du texte chiffré (32 caractères hexa = 16 octets) est strictement identique à la seconde moitié.",
            "Étape 4 : Il exploite ce déterminisme pour réordonner les blocs de permissions ou de solde sans connaître la clé secrète."
        ],
        'interactive_payloads' => [
            [
                'label' => 'Blocs Répétés Identiques (AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA)',
                'type' => 'exploit',
                'description' => 'Deux blocs de 16 octets de \'A\' démontrant la duplication parfaite du chiffrement ECB.',
                'inputs' => ['plaintext' => 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA']
            ],
            [
                'label' => 'Données Structurées Répétitives (PROFIL_ETUDIANT_PROFIL_ETUDIANT_)',
                'type' => 'exploit',
                'description' => 'Deux blocs identiques de 16 octets chacun.',
                'inputs' => ['plaintext' => 'PROFIL_ETUDIANT_PROFIL_ETUDIANT_']
            ],
            [
                'label' => 'Texte Aléatoire Complexe',
                'type' => 'normal',
                'description' => 'Chaîne arbitraire sans motif de répétition.',
                'inputs' => ['plaintext' => 'CyberSecurityLabEngineering2026!']
            ]
        ]
    ],

    'sandbox' => [
        'form_fields' => [
            [
                'name' => 'plaintext',
                'label' => 'Texte en clair à chiffrer',
                'type' => 'text',
                'placeholder' => 'Ex : AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                'default' => 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
            ]
        ],
        'execute' => function (array $inputs, string $mode, ?PDO $pdo): array {
            $plaintext = (string)($inputs['plaintext'] ?? 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA');
            $key = 'SecretKeyForAesExperiment2026!XX'; // 32 octets

            if ($mode === 'vulnerable') {
                $phpCode = <<<'PHP'
// VULNÉRABILITÉ : Utilisation du mode AES-128-ECB déterministe
// Aucun IV, aucun tag d'authentification
$key = 'SecretKeyForAesExperiment2026!';
$ciphertext = openssl_encrypt($plaintext, 'aes-128-ecb', substr($key, 0, 16), OPENSSL_RAW_DATA);
$hex = bin2hex($ciphertext);

// Découpage en blocs de 16 octets (32 caractères hexadécimaux)
$blocks = str_split($hex, 32);
PHP;
                $rawCipher = openssl_encrypt($plaintext, 'aes-128-ecb', substr($key, 0, 16), OPENSSL_RAW_DATA);
                $hex = bin2hex($rawCipher);
                $blocks = str_split($hex, 32);

                $hasDuplicate = count($blocks) > count(array_unique($blocks));

                return [
                    'sql' => 'CHIFFREMENT PAR BLOCS (Mode AES-128-ECB)',
                    'php_code' => $phpCode,
                    'result' => [
                        'cipher_algorithm' => 'AES-128-ECB (Electronic Codebook)',
                        'initialization_vector' => 'AUCUN (Interdit par le mode ECB)',
                        'total_blocks_count' => count($blocks),
                        'ciphertext_blocks_hex' => $blocks,
                        'identical_blocks_detected' => $hasDuplicate ? 'OUI ! Répétition parfaite détectée entre les blocs !' : 'Non visible sur cette entrée',
                        'security_verdict' => $hasDuplicate ? 'FUITE DE MOTIF CRITIQUE : Le chiffrement préserve la géométrie du message clair.' : 'Mode intrinsèquement non sécurisé.'
                    ],
                    'http_status' => 200,
                    'extra_info' => $hasDuplicate ? "Alerte ECB : Les blocs identiques produisent des empreintes chiffrées strictement jumelles." : "Attention : Le mode ECB reste vulnérable aux falsifications de blocs."
                ];
            } else {
                $phpCode = <<<'PHP'
// CORRECTION : Chiffrement Authentifié AEAD (AES-256-GCM)
// 1. Génération d'un Nonce (IV) aléatoire unique de 12 octets (96 bits)
$nonce = random_bytes(12);

// 2. Chiffrement avec production automatique d'un tag d'authentification (16 octets)
$tag = '';
$ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, '', 16);

// 3. Concaténation sécurisée : Nonce (12) + Tag (16) + Données chiffrées
$payload = base64_encode($nonce . $tag . $ciphertext);
PHP;
                $nonce = random_bytes(12);
                $tag = '';
                $rawCipher = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, '', 16);
                $hex = bin2hex($rawCipher);
                $blocks = str_split($hex, 32);

                return [
                    'sql' => 'CHIFFREMENT AUTHENTIFIÉ AEAD (AES-256-GCM)',
                    'php_code' => $phpCode,
                    'result' => [
                        'cipher_algorithm' => 'AES-256-GCM (Galois/Counter Mode)',
                        'nonce_cspreng_hex' => bin2hex($nonce),
                        'authentication_tag_hex' => bin2hex($tag),
                        'ciphertext_blocks_hex' => $blocks,
                        'identical_blocks_detected' => 'NON (Aléa cryptographique parfait garanti par le compteur GCM)',
                        'anti_tampering_protection' => 'ACTIVE : Toute modification d\'un bit rend le déchiffrement impossible.'
                    ],
                    'http_status' => 200,
                    'extra_info' => "Standard militaire AEAD : Même avec des blocs clairs identiques, les blocs chiffrés sont imprévisibles et protégés contre les falsifications."
                ];
            }
        }
    ],

    'remediation' => [
        'why_it_works' => "Le mode moderne **AES-256-GCM (Galois/Counter Mode)** résout simultanément le problème de confidentialité et d'intégrité : (1) Il transforme le chiffrement de bloc en chiffrement de flux grâce à un compteur incrémenté combiné avec un nonce unique de 96 bits (`random_bytes(12)`). Deux blocs identiques ont donc un chiffrement totalement aléatoire. (2) Il calcule un tag d'authentification MAC de 128 bits sur le texte chiffré. Toute altération, inversion ou insertion de bloc provoque le rejet immédiat du message lors du déchiffrement.",
        'why_blacklist_fails' => "Ajouter du bourrage (padding) aléatoire avant un chiffrement ECB ne résout rien pour les données volumineuses ou les fichiers images, où la corrélation statistique entre blocs adjacents reste exploitable.",
        'code_sample' => <<<'PHP'
// 1. Chiffrement Authentifié AEAD AES-256-GCM
function encryptSecureAEAD(string $plaintext, string $key): string {
    $nonce = random_bytes(12); // Recommandation NIST GCM : 12 octets
    $tag = '';
    $ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag);
    return base64_encode($nonce . $tag . $ciphertext);
}

// 2. Déchiffrement avec validation de l'intégrité
function decryptSecureAEAD(string $packagedPayload, string $key): ?string {
    $raw = base64_decode($packagedPayload);
    $nonce = substr($raw, 0, 12);
    $tag   = substr($raw, 12, 16);
    $ciphertext = substr($raw, 28);
    
    $decrypted = openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag);
    return $decrypted === false ? null : $decrypted; // null si falsifié
}
PHP
    ]
];

