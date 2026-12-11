<?php
/**
 * Scénario 20 : Validation Défaillante de Jetons Signés / Algorithme "none"
 * Partie 4 : Cryptographic Failures
 */

declare(strict_types=1);

return [
    'part' => 4,
    'part_title' => 'Partie 4 : Cryptographic Failures',
    'title' => 'Validation Défaillante de Jetons Signés (JWT Algorithm "none" Exploit)',
    'owasp' => 'OWASP A02:2021 - Cryptographic Failures / A07:2021 - Identification and Authentication Failures',
    'cwe' => 'CWE-347 : Improper Verification of Cryptographic Signature & CWE-345 : Insufficient Verification of Data Authenticity',
    'criticality' => 'CRITIQUE',
    'entry_point' => 'POST /api/jwt-auth (Header: Authorization: Bearer {token})',

    'theory' => [
        'definition' => "La faille de l'algorithme 'none' dans les jetons JWT (JSON Web Tokens) survient lorsqu'une bibliothèque ou une implémentation serveur fait aveuglément confiance au champ 'alg' spécifié dans l'en-tête (Header) non vérifié du jeton envoyé par le client. Si le serveur accepte 'alg': 'none', il désactive le contrôle cryptographique de la signature, permettant à un attaquant de forger n'importe quel rôle (ex: 'admin') en supprimant simplement la signature.",
        'technical_context' => "Un JWT valide comprend 3 parties encodées en Base64Url séparées par des points : `En-tête.ChargeUtile.Signature`. Dans le standard RFC 7519, l'algorithme 'none' a été conçu pour des jetons non signés en environnement sécurisé. Si le validateur n'impose pas explicitement la liste des algorithmes attendus (`['HS256']`), l'attaquant remplace `HS256` par `none` et supprime la signature finale (`header.payload.`). De plus, comparer la signature avec l'opérateur non strict `==` au lieu de `hash_equals()` ouvre la voie aux attaques par comparaison temporelle (Timing Attacks).",
        'ascii_diagram' => <<<'ASCII'
[Jeton JWT Légitime Signé (HMAC-SHA256)]
eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoic3R1ZGVudDEiLCJyb2xlIjoic3R1ZGVudCJ9.k8b9v2... (Signature Cryptographique Valide)
    [Header HS256]                    [Payload Étudiant]                     [Signature Vérifiée]

[Attaque par Algorithme 'none' (Usurpation Admin)]
eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJ1c2VyIjoiYXR0YWNrZXIiLCJyb2xlIjoiYWRtaW4ifQ.
    [Header 'none' injecté]                [Payload modifié : 'role': 'admin']         (Signature vide !)
                                         |
                                         v
Serveur vulnérable lit 'alg: none' ---> Ignore la signature et accorde les droits ADMIN !
ASCII,
        'cia_impact' => [
            'confidentiality' => 'Critique : Accès complet aux ressources et API d\'administration protégées.',
            'integrity' => 'Critique : Capacité d\'usurper l\'identité de n\'importe quel utilisateur sans connaître la clé secrète.',
            'availability' => 'Moyenne : Risque de révocation ou suppression des accès légitimes.'
        ]
    ],

    'attack' => [
        'step_by_step' => [
            "Étape 1 : L'attaquant intercepte son propre jeton JWT émis lors de sa connexion légitime.",
            "Étape 2 : Il décode la charge utile JSON et modifie le champ `\"role\": \"student\"` en `\"role\": \"admin\"`.",
            "Étape 3 : Il modifie l'en-tête pour spécifier `{\"alg\": \"none\", \"typ\": \"JWT\"}`.",
            "Étape 4 : Il ré-encode les deux blocs en Base64Url et les sépare par un point, suivi d'un point final sans signature (`header.payload.`).",
            "Étape 5 : L'application vulnérable valide le jeton et accorde les privilèges administrateur."
        ],
        'interactive_payloads' => [
            [
                'label' => 'Jeton Étudiant Légitime (Signé HS256)',
                'type' => 'normal',
                'description' => 'Jeton authentique avec signature cryptographique HMAC-SHA256 valide.',
                'inputs' => [
                    'jwt_token' => 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoic3R1ZGVudDEiLCJyb2xlIjoic3R1ZGVudCIsImV4cCI6MTc5ODc2MTYwMH0.14b8bafe091c5e93e2b8c5e94b1a0e9b6a1e5c4a3b2c1d0e9f8a7b6c5d4e3f2a'
                ]
            ],
            [
                'label' => 'Attaque Algorithme none (Usurpation Rôle admin)',
                'type' => 'exploit',
                'description' => 'Jeton falsifié avec alg: none et role: admin sans aucune signature.',
                'inputs' => [
                    'jwt_token' => 'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJ1c2VyIjoiYXR0YWNrZXIiLCJyb2xlIjoiYWRtaW4iLCJleHAiOjE3OTg3NjE2MDB9.'
                ]
            ],
            [
                'label' => 'Jeton Corrompu / Fausse Signature',
                'type' => 'malformed',
                'description' => 'Jeton avec charge utile modifiée mais signature originale invalide.',
                'inputs' => [
                    'jwt_token' => 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYXR0YWNrZXIiLCJyb2xlIjoiYWRtaW4ifQ.FAKESIGNATURE123456789'
                ]
            ]
        ]
    ],

    'sandbox' => [
        'form_fields' => [
            [
                'name' => 'jwt_token',
                'label' => 'Jeton JWT Soumis (Bearer Token)',
                'type' => 'text',
                'placeholder' => 'eyJhbGciOiJub25lIn0.eyJyb2xlIjoiYWRtaW4ifQ.',
                'default' => 'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJ1c2VyIjoiYXR0YWNrZXIiLCJyb2xlIjoiYWRtaW4iLCJleHAiOjE3OTg3NjE2MDB9.'
            ]
        ],
        'execute' => function (array $inputs, string $mode, ?PDO $pdo): array {
            $token = trim((string)($inputs['jwt_token'] ?? ''));
            $secretKey = 'super_secret_jwt_hmac_key_2026';

            $parts = explode('.', $token);
            if (count($parts) < 2) {
                return [
                    'sql' => 'VÉRIFICATION FORMAT JWT',
                    'php_code' => 'N/A',
                    'result' => null,
                    'error' => 'Format de jeton invalide (Séparateurs de points manquants)',
                    'http_status' => 400,
                    'extra_info' => 'Structure non conforme'
                ];
            }

            $headerJson = base64_decode(strtr($parts[0], '-_', '+/'));
            $payloadJson = base64_decode(strtr($parts[1], '-_', '+/'));
            $signatureReceived = $parts[2] ?? '';

            $header = json_decode($headerJson ?: '{}', true);
            $payload = json_decode($payloadJson ?: '{}', true);

            if ($mode === 'vulnerable') {
                $phpCode = <<<'PHP'
// VULNÉRABILITÉ : Confiance aveugle dans l'en-tête du client
// Accepte 'none' et ignore la vérification de signature
$alg = $header['alg'] ?? 'HS256';

if (strtolower($alg) === 'none') {
    // Signature non requise ! Accès immédiat
    $userRole = $payload['role'] ?? 'guest';
    grant_access($payload);
} else {
    // Vérification naïve
    $expectedSig = hash_hmac('sha256', "$parts[0].$parts[1]", $secret);
    if ($signatureReceived == $expectedSig) {
        grant_access($payload);
    }
}
PHP;
                $alg = strtolower((string)($header['alg'] ?? 'hs256'));

                if ($alg === 'none' || empty($signatureReceived)) {
                    return [
                        'sql' => 'VÉRIFICATION TOKEN JWT (Algorithme "none" accepté)',
                        'php_code' => $phpCode,
                        'result' => [
                            'algorithm_detected' => 'none (DÉSACTIVATION SIGNATURE)',
                            'signature_checked' => false,
                            'parsed_header' => $header,
                            'authenticated_identity' => $payload,
                            'privileges_granted' => $payload['role'] ?? 'user',
                            'exploit_success' => ($payload['role'] ?? '') === 'admin'
                        ],
                        'http_status' => 200,
                        'extra_info' => "FAILLE CRITIQUE : Le serveur a accepté l'algorithme 'none' sans vérifier la signature ! Rôle actif : " . ($payload['role'] ?? 'inconnu')
                    ];
                }

                return [
                    'sql' => 'VÉRIFICATION STANDARD HS256',
                    'php_code' => $phpCode,
                    'result' => [
                        'parsed_header' => $header,
                        'payload' => $payload,
                        'status' => 'Jeton signé traité'
                    ],
                    'http_status' => 200,
                    'extra_info' => 'Traitement de jeton signé standard.'
                ];
            } else {
                $phpCode = <<<'PHP'
// CORRECTION : Algorithme imposé côté serveur & signature en temps constant
// 1. Rejet strict et systématique de l'algorithme 'none'
if (!isset($header['alg']) || $header['alg'] !== 'HS256') {
    http_response_code(401);
    throw new SecurityException("Algorithme non autorisé ou non supporté.");
}

// 2. Calcul du HMAC avec la clé secrète serveur
$expectedSigRaw = hash_hmac('sha256', "{$parts[0]}.{$parts[1]}", $serverSecretKey, true);
$expectedSigB64 = rtrim(strtr(base64_encode($expectedSigRaw), '+/', '-_'), '=');

// 3. Comparaison temporelle constante (hash_equals) contre les timing attacks
if (!hash_equals($expectedSigB64, $signatureReceived)) {
    http_response_code(401);
    throw new SecurityException("Signature JWT invalide ou falsifiée.");
}

// 4. Contrôle d'expiration obligatoire (exp)
if (isset($payload['exp']) && $payload['exp'] < time()) {
    throw new SecurityException("Jeton expiré.");
}
PHP;
                $alg = $header['alg'] ?? '';
                if ($alg !== 'HS256') {
                    return [
                        'sql' => 'VÉRIFICATION POLITIQUE CRYPTOGRAPHIQUE JWT',
                        'php_code' => $phpCode,
                        'result' => [
                            'status' => 'JETON REJETÉ',
                            'header_submitted' => $header,
                            'reason' => "L'algorithme '{$alg}' est formellement interdit. Seul 'HS256' signé est autorisé."
                        ],
                        'http_status' => 401,
                        'error' => "Authentification refusée : Tentative d'exploitation de l'algorithme '{$alg}' bloquée.",
                        'extra_info' => "Protection validée : Les jetons sans signature ou 'none' sont rejetés dès la lecture de l'en-tête."
                    ];
                }

                // Vérification de la signature
                $expectedSigRaw = hash_hmac('sha256', "{$parts[0]}.{$parts[1]}", $secretKey, true);
                $expectedSig = rtrim(strtr(base64_encode($expectedSigRaw), '+/', '-_'), '=');

                if (!hash_equals($expectedSig, $signatureReceived)) {
                    return [
                        'sql' => 'VÉRIFICATION SIGNATURE HMAC-SHA256 (hash_equals)',
                        'php_code' => $phpCode,
                        'result' => [
                            'status' => 'SIGNATURE INVALIDE',
                            'expected_algorithm' => 'HS256',
                            'signature_match' => false
                        ],
                        'http_status' => 401,
                        'error' => 'Signature cryptographique falsifiée ou invalide.',
                        'extra_info' => 'Échec d\'authentification : Le jeton a été altéré sans la clé secrète.'
                    ];
                }

                return [
                    'sql' => 'SESSION JWT AUTHENTIFIÉE AVEC SUCCÈS',
                    'php_code' => $phpCode,
                    'result' => [
                        'status' => 'CONFORME & SÉCURISÉ',
                        'algorithm' => 'HS256',
                        'verified_payload' => $payload,
                        'signature_check' => 'VALIDÉ VIA hash_equals'
                    ],
                    'http_status' => 200,
                    'extra_info' => 'Authentification JWT réussie : Signature et expiration conformes.'
                ];
            }
        }
    ],

    'remediation' => [
        'why_it_works' => "Pour sécuriser la validation des jetons JWT, le serveur doit obéir à quatre exigences : (1) **Imposition stricte de l'algorithme** : Le serveur ne doit jamais déléguer au client le choix de l'algorithme ; il doit imposer en dur la liste des algorithmes cryptographiques valides (`['HS256']` ou `['RS256']`) et bannir formellement `none`. (2) **Comparaison temporelle constante** : Vérifier la signature via `hash_equals()` pour empêcher les attaques par canal auxiliaire sur le temps de comparaison. (3) **Vérification systématique des assertions temporelles** : Valider les champs `exp` (expiration), `nbf` (not before) et `iat` (issued at). (4) **Utilisation de secrets robustes** : Pour HS256, utiliser une clé secrète d'au moins 256 bits d'entropie.",
        'why_blacklist_fails' => "Interdire uniquement la chaîne en minuscules `'none'` est vulnérable aux variations de casse (`'None'`, `'nOnE'`, `'NONE'`) ou à la confusion d'algorithme symétrique/asymétrique (Key Confusion Attack où une clé publique RSA est utilisée comme secret HMAC).",
        'code_sample' => <<<'PHP'
function verifyTokenSecure(string $jwtToken, string $hmacSecret): array {
    $segments = explode('.', $jwtToken);
    if (count($segments) !== 3) {
        throw new InvalidArgumentException("Structure JWT invalide.");
    }
    
    $header  = json_decode(base64_decode(strtr($segments[0], '-_', '+/')), true);
    $payload = json_decode(base64_decode(strtr($segments[1], '-_', '+/')), true);
    
    // 1. Forcer formellement l'algorithme attendu
    if (($header['alg'] ?? '') !== 'HS256') {
        throw new SecurityException("Algorithme non autorisé.");
    }
    
    // 2. Calcul du HMAC et comparaison en temps constant
    $expectedSignature = rtrim(strtr(base64_encode(
        hash_hmac('sha256', "{$segments[0]}.{$segments[1]}", $hmacSecret, true)
    ), '+/', '-_'), '=');
    
    if (!hash_equals($expectedSignature, $segments[2])) {
        throw new SecurityException("Signature JWT invalide.");
    }
    
    // 3. Validation de l'expiration
    if (isset($payload['exp']) && $payload['exp'] < time()) {
        throw new SecurityException("Jeton expiré.");
    }
    
    return $payload;
}
PHP
    ]
];

