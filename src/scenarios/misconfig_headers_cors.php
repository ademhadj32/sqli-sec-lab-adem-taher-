<?php
/**
 * Scénario 11 : En-têtes HTTP Manquants & CORS Permissif
 * Partie 2 : Security Misconfiguration
 */

declare(strict_types=1);

return [
    'part' => 2,
    'part_title' => 'Partie 2 : Security Misconfiguration',
    'title' => 'En-têtes HTTP Manquants & CORS Permissif (Insecure CORS & Missing Headers)',
    'owasp' => 'OWASP A05:2021 - Security Misconfiguration',
    'cwe' => 'CWE-942 : Permissive Cross-Domain Policy with Untrusted Domains & CWE-1021 : Improper Restriction of Rendered UI Layers (Clickjacking)',
    'criticality' => 'ÉLEVÉE',
    'entry_point' => 'OPTIONS /api/user-data & GET /api/user-data (Header: Origin)',

    'theory' => [
        'definition' => "Une configuration CORS (Cross-Origin Resource Sharing) permissive ou une absence d'en-têtes HTTP de sécurité permet à un site malveillant tiers d'exécuter des requêtes authentifiées au nom de la victime, de lire les réponses JSON privées et d'intégrer le site dans une iframe invisible à des fins de Clickjacking.",
        'technical_context' => "La politique de même origine (Same-Origin Policy - SOP) du navigateur bloque par défaut la lecture des réponses cross-origin. Cependant, si le serveur répond avec l'en-tête `Access-Control-Allow-Origin: *` (ou reflète dynamiquement l'en-tête `Origin` de la requête) en combinaison avec `Access-Control-Allow-Credentials: true`, le navigateur de la victime transmettra ses cookies de session et autorisera le script malveillant à aspirer les données.",
        'ascii_diagram' => <<<'ASCII'
Victime connectée à sqli-lab.local ---> Visite le site pirate attacker.com
                                                |
              Script pirate envoie fetch('http://sqli-lab.local/api/user-data', {credentials: 'include'})
                                                |
                                                v
              Serveur vulnérable renvoie :
              Access-Control-Allow-Origin: https://attacker.com
              Access-Control-Allow-Credentials: true
                                                |
                                                v
              Navigateur de la victime autorise attacker.com à LIRE les données bancaires/privées !
ASCII,
        'cia_impact' => [
            'confidentiality' => 'Élevée : Exfiltration de données personnelles et de jetons de session via des requêtes cross-origin.',
            'integrity' => 'Moyenne : Attaques par Clickjacking ou falsification de contenu si CSP / X-Frame-Options sont absents.',
            'availability' => 'Faible : Pas d\'impact direct sur la disponibilité.'
        ]
    ],

    'attack' => [
        'step_by_step' => [
            "Étape 1 : L'attaquant inspecte les en-têtes de réponse d'une API sensible renvoyant les profils utilisateurs.",
            "Étape 2 : Il envoie une requête avec l'en-tête 'Origin: https://malicious-website.test'.",
            "Étape 3 : Le serveur vulnérable recopie bêtement l'origine reçue dans 'Access-Control-Allow-Origin: https://malicious-website.test' avec 'Access-Control-Allow-Credentials: true'.",
            "Étape 4 : L'attaquant héberge une page Web piégée qui vole les données privées des étudiants dès qu'ils cliquent sur un lien."
        ],
        'interactive_payloads' => [
            [
                'label' => 'Requête Interne Légitime (Origin: localhost:8080)',
                'type' => 'normal',
                'description' => 'Origine officielle du laboratoire pédagogique.',
                'inputs' => ['origin' => 'http://127.0.0.1:8080']
            ],
            [
                'label' => 'Origine Pirate Externe (Origin: https://evil-corp.test)',
                'type' => 'exploit',
                'description' => 'Simulation d\'un site attaquant cherchant à exploiter la politique CORS trop permissive.',
                'inputs' => ['origin' => 'https://evil-attacker.test']
            ],
            [
                'label' => 'Origine Nulle (Origin: null)',
                'type' => 'malformed',
                'description' => 'Test d\'origine sandboxed (iframe ou fichier local file://) souvent autorisée par erreur.',
                'inputs' => ['origin' => 'null']
            ]
        ]
    ],

    'sandbox' => [
        'form_fields' => [
            [
                'name' => 'origin',
                'label' => 'En-tête HTTP Origin reçu',
                'type' => 'text',
                'placeholder' => 'Ex : https://evil-attacker.test ou http://127.0.0.1:8080',
                'default' => 'https://evil-attacker.test'
            ]
        ],
        'execute' => function (array $inputs, string $mode, ?PDO $pdo): array {
            $origin = trim((string)($inputs['origin'] ?? 'https://evil-attacker.test'));

            if ($mode === 'vulnerable') {
                $phpCode = <<<'PHP'
// VULNÉRABILITÉ : Réflexion aveugle de l'origine avec support des cookies/credentials
$incomingOrigin = $_SERVER['HTTP_ORIGIN'] ?? '*';

header("Access-Control-Allow-Origin: {$incomingOrigin}");
header("Access-Control-Allow-Credentials: true");
header("Access-Control-Allow-Methods: GET, POST, OPTIONS, PUT, DELETE");
header("Access-Control-Allow-Headers: Content-Type, Authorization");

// Aucun en-tête de sécurité moderne n'est émis (Pas de CSP, Pas de X-Frame-Options, Pas de HSTS)
echo json_encode([
    'user' => 'admin',
    'email' => 'admin@sqli-lab.local',
    'secret_token' => 'SEC_TOK_994827104928'
]);
PHP;
                $headersGenerated = [
                    'Access-Control-Allow-Origin' => $origin,
                    'Access-Control-Allow-Credentials' => 'true',
                    'Access-Control-Allow-Methods' => 'GET, POST, OPTIONS, PUT, DELETE',
                    'Access-Control-Allow-Headers' => 'Content-Type, Authorization',
                    'X-Frame-Options' => 'NON DÉFINI (Vulnérable Clickjacking)',
                    'Content-Security-Policy' => 'NON DÉFINI (Vulnérable XSS)',
                    'Strict-Transport-Security' => 'NON DÉFINI (Vulnérable Downgrade HTTP)',
                    'X-Content-Type-Options' => 'NON DÉFINI (Vulnérable MIME Sniffing)'
                ];

                return [
                    'sql' => 'INSPECTION DES EN-TÊTES HTTP DE RÉPONSE',
                    'php_code' => $phpCode,
                    'result' => [
                        'http_status' => '200 OK',
                        'response_headers' => $headersGenerated,
                        'response_body' => [
                            'student_id' => 1,
                            'name' => 'Ahmed Benali',
                            'role' => 'admin',
                            'internal_notes' => 'Données confidentielles exfiltrables par ' . htmlspecialchars($origin)
                        ]
                    ],
                    'http_status' => 200,
                    'extra_info' => "Vulnérabilité critique CORS : L'origine malveillante '{$origin}' est validée avec transfert de credentials !"
                ];
            } else {
                $phpCode = <<<'PHP'
// CORRECTION : Liste blanche stricte des origines de confiance
$allowedOrigins = [
    'http://127.0.0.1:8080',
    'http://localhost:8080',
    'https://sqli-lab.university.test'
];

$incomingOrigin = $_SERVER['HTTP_ORIGIN'] ?? '';

if (in_array($incomingOrigin, $allowedOrigins, true)) {
    header("Access-Control-Allow-Origin: {$incomingOrigin}");
    header("Access-Control-Allow-Credentials: true");
    header("Vary: Origin");
} else {
    // Origine non reconnue : Aucun en-tête CORS favorable n'est émis
    http_response_code(403);
    exit(json_encode(['error' => 'Origine Cross-Domain non autorisée']));
}

// Injection systématique des en-têtes de sécurité HTTP stricts
header("Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none';");
header("X-Frame-Options: DENY");
header("X-Content-Type-Options: nosniff");
header("Referrer-Policy: strict-origin-when-cross-origin");
header("Strict-Transport-Security: max-age=31536000; includeSubDomains; preload");
header("Permissions-Policy: geolocation=(), camera=(), microphone=()");
PHP;
                $allowedOrigins = [
                    'http://127.0.0.1:8080',
                    'http://localhost:8080',
                    'https://sqli-lab.university.test'
                ];

                $isAllowed = in_array($origin, $allowedOrigins, true);

                if (!$isAllowed) {
                    return [
                        'sql' => 'VÉRIFICATION DE L\'ORIGINE VIA LISTE BLANCHE',
                        'php_code' => $phpCode,
                        'result' => [
                            'http_status' => '403 Forbidden',
                            'cors_verdict' => 'Origine rejetée',
                            'active_security_headers' => [
                                'X-Frame-Options' => 'DENY',
                                'X-Content-Type-Options' => 'nosniff',
                                'Content-Security-Policy' => "default-src 'self'; frame-ancestors 'none';",
                                'Strict-Transport-Security' => 'max-age=31536000; includeSubDomains'
                            ]
                        ],
                        'http_status' => 403,
                        'error' => "Politique CORS stricte : L'origine externe '{$origin}' ne fait pas partie des domaines autorisés.",
                        'extra_info' => "Blocage SOP conforme : Le navigateur du visiteur interdit la communication avec ce domaine."
                    ];
                }

                return [
                    'sql' => 'VALIDATION ORIGINE AUTORISÉE',
                    'php_code' => $phpCode,
                    'result' => [
                        'http_status' => '200 OK',
                        'cors_verdict' => 'Origine légitime approuvée',
                        'headers_sent' => [
                            'Access-Control-Allow-Origin' => $origin,
                            'Vary' => 'Origin',
                            'X-Frame-Options' => 'DENY',
                            'Content-Security-Policy' => "default-src 'self'",
                            'X-Content-Type-Options' => 'nosniff'
                        ]
                    ],
                    'http_status' => 200,
                    'extra_info' => "Échange sécurisé avec domaine de confiance : En-têtes de défense en profondeur actifs."
                ];
            }
        }
    ],

    'remediation' => [
        'why_it_works' => "Une politique CORS sécurisée ne doit **jamais** recopier aveuglément l'en-tête `Origin` du client lorsqu'elle autorise les `credentials` (cookies de session, en-têtes Authorization). Elle doit valider l'origine contre une liste blanche exacte. En parallèle, les en-têtes HTTP de sécurité (`Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `HSTS`) protègent les utilisateurs contre le Clickjacking, les injections XSS et les attaques de rétrogradation SSL/TLS.",
        'why_blacklist_fails' => "Tenter d'utiliser des listes noires de domaines (ex: bloquer uniquement '.ru' ou des noms connus) est inutile car n'importe quel domaine acheté par un attaquant ou un sous-domaine tiers vulnérable contournera la règle.",
        'code_sample' => <<<'PHP'
// 1. Liste blanche stricte des domaines autorisés
$trustedDomains = [
    'https://sqli-lab.local',
    'https://api.sqli-lab.local'
];

$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
if (in_array($origin, $trustedDomains, true)) {
    header("Access-Control-Allow-Origin: {$origin}");
    header("Access-Control-Allow-Credentials: true");
    header("Vary: Origin");
}

// 2. En-têtes de durcissement HTTP indispensables
header("Content-Security-Policy: default-src 'self'; frame-ancestors 'none';");
header("X-Frame-Options: DENY");
header("X-Content-Type-Options: nosniff");
header("Strict-Transport-Security: max-age=31536000; includeSubDomains");
header("Referrer-Policy: strict-origin-when-cross-origin");
PHP
    ]
];

