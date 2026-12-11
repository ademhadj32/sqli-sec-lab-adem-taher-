<?php
/**
 * Scénario 4 : Injection Fondée sur les Erreurs (Error-Based SQLi)
 * TP Partie II - Activité 6
 */

declare(strict_types=1);

return [
    'part' => 1,
    'part_title' => 'Partie 1 : Injections SQL',
    'title' => 'Injection Fondée sur les Erreurs (Error-Based SQLi)',
    'owasp' => 'OWASP A03:2021 - Injection / A05:2021 - Security Misconfiguration',
    'cwe' => 'CWE-89 : SQL Injection & CWE-209 : Generation of Error Message Containing Sensitive Information',
    'criticality' => 'ÉLEVÉE',
    'entry_point' => 'GET /scenarios/errors.php?search={terme}',

    'theory' => [
        'definition' => "L'injection SQL basée sur les erreurs se produit lorsqu'une entrée malformée provoque une exception SQL non capturée ou retransmise textuellement au client. Les messages d'erreur du SGBD divulguent des informations sensibles critiques : schéma de la base, noms des tables et colonnes, syntaxe de la requête interne et chemins de fichiers sur le serveur.",
        'technical_context' => "Dans les attaques avancées (Error-Based), l'attaquant exploite délibérément des fonctions mathématiques ou de manipulation XML (ex: `extractvalue()`, `updatexml()` en MySQL) pour forcer le moteur SQL à évaluer une sous-requête et à afficher son résultat directement au cœur du message d'erreur d'exécution.",
        'ascii_diagram' => <<<'ASCII'
[Attaque par Provocation d'Erreur]
Client ---> GET ?search=test' ---> PHP concatène ---> MySQL Parse Error :
                                                       'You have an error in your SQL syntax near ...'
                                                       [Divulgation de la requête entière et de la table]

[Attaque Error-Based Avancée]
search=' AND EXTRACTVALUE(1, CONCAT(0x7e, (SELECT @@version), 0x7e)) --
MySQL renvoie : 'XPATH syntax error: ~8.0.35~' <--- La version du SGBD est exfiltrée dans l'erreur !
ASCII,
        'cia_impact' => [
            'confidentiality' => 'Élevée : Divulgation de données confidentielles via les messages d\'erreur XPATH ou de conversion.',
            'integrity' => 'Faible : Renseignement préalable pour préparer d\'autres vecteurs d\'attaque.',
            'availability' => 'Moyenne : Risque de crash applicatif ou d\'épuisement des connexions BDD.'
        ]
    ],

    'attack' => [
        'step_by_step' => [
            "Étape 1 : L'attaquant soumet un caractère spécial tel qu'une apostrophe non appariée (') pour briser la syntaxe.",
            "Étape 2 : L'application vulnérable capture l'exception PDO et renvoie `\$e->getMessage()` dans le corps HTML de la réponse.",
            "Étape 3 : L'attaquant analyse le message d'erreur pour connaître le SGBD sous-jacent (MySQL), les noms de tables et les délimiteurs utilisés.",
            "Étape 4 : Il injecte `ExtractValue(1, concat(0x7e, (SELECT user()), 0x7e))` pour forcer l'affichage de l'utilisateur actif de la base dans le message d'erreur."
        ],
        'interactive_payloads' => [
            [
                'label' => 'Recherche Nominale (USB)',
                'type' => 'normal',
                'description' => 'Recherche standard de produits contenant le mot "USB".',
                'inputs' => ['search' => 'USB']
            ],
            [
                'label' => 'Rupture de Syntaxe Simple (\')',
                'type' => 'exploit',
                'description' => 'Injecte une simple apostrophe pour déclencher une erreur de syntaxe SQL verbeuse.',
                'inputs' => ['search' => "test'"]
            ],
            [
                'label' => 'Extraction XPATH (extractvalue)',
                'type' => 'exploit',
                'description' => 'Payload forçant MySQL à renvoyer la version du serveur dans l\'erreur XPATH.',
                'inputs' => ['search' => "' OR extractvalue(1, concat(0x7e, (SELECT @@version), 0x7e)) -- "]
            ]
        ]
    ],

    'sandbox' => [
        'form_fields' => [
            [
                'name' => 'search',
                'label' => 'Recherche de Produit',
                'type' => 'text',
                'placeholder' => "Ex : USB ou ' OR extractvalue(1, concat(0x7e, (SELECT @@version), 0x7e)) -- ",
                'default' => "test'"
            ]
        ],
        'execute' => function (array $inputs, string $mode, ?PDO $pdo): array {
            $search = $inputs['search'] ?? '';

            if ($mode === 'vulnerable') {
                $phpCode = <<<'PHP'
$search = $_GET['search'] ?? '';
try {
    $sql = "SELECT id, name, price, description FROM products WHERE name LIKE '%$search%'";
    $result = $pdo->query($sql);
    $products = $result->fetchAll(PDO::FETCH_ASSOC);
} catch (PDOException $e) {
    // VULNÉRABILITÉ : Fuite d'informations système vers l'utilisateur
    echo "<h1>Database Error</h1>";
    echo "<p>Message: " . $e->getMessage() . "</p>";
    echo "<pre>File: " . $e->getFile() . ":" . $e->getLine() . "</pre>";
    echo "<pre>" . $e->getTraceAsString() . "</pre>";
}
PHP;
                $sql = "SELECT id, name, price, description FROM products WHERE name LIKE '%{$search}%'";

                if (!$pdo) {
                    if (strpos($search, "'") !== false) {
                        return [
                            'sql' => $sql,
                            'php_code' => $phpCode,
                            'result' => null,
                            'error' => "PDOException: SQLSTATE[42000]: Syntax error or access violation: 1064 You have an error in your SQL syntax near '%'' at line 1 in /var/www/html/src/scenarios/errors.php:42",
                            'http_status' => 500,
                            'extra_info' => "Fuite d'exception non filtrée : L'attaquant voit la requête SQL interne, les noms de fichiers et la ligne de code source !"
                        ];
                    }
                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => [['id' => 1, 'name' => 'Clé de Sécurité FIDO2 USB-C', 'price' => 49.99]],
                        'http_status' => 200,
                        'extra_info' => 'Mode simulation sans erreur'
                    ];
                }

                try {
                    $stmt = $pdo->query($sql);
                    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => $rows,
                        'http_status' => 200,
                        'extra_info' => 'Requête exécutée avec succès.'
                    ];
                } catch (\PDOException $e) {
                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => null,
                        'error' => "PDOException [CRITIQUE] : " . $e->getMessage() . "\nFichier : " . $e->getFile() . " à la ligne " . $e->getLine(),
                        'http_status' => 500,
                        'extra_info' => "Gravité : L'erreur technique est exposée directement à l'écran, facilitant la cartographie de la base par l'attaquant."
                    ];
                }
            } else {
                $phpCode = <<<'PHP'
$search = trim((string)($_GET['search'] ?? ''));

try {
    // 1. Requête paramétrée sécurisée
    $stmt = $pdo->prepare('SELECT id, name, price, description FROM products WHERE name LIKE :search');
    $stmt->bindValue(':search', '%' . $search . '%', PDO::PARAM_STR);
    $stmt->execute();
    $products = $stmt->fetchAll(PDO::FETCH_ASSOC);
} catch (PDOException $e) {
    // 2. Journalisation sécurisée côté serveur exclusivement
    $incidentId = bin2hex(random_bytes(8));
    error_log("[SECURITY_INCIDENT {$incidentId}] " . $e->getMessage() . " | File: " . $e->getFile());
    
    // 3. Message générique neutre vers l'utilisateur
    http_response_code(500);
    echo "Une erreur temporaire est survenue. Référence d'incident : " . $incidentId;
}
PHP;
                $sql = "SELECT id, name, price, description FROM products WHERE name LIKE :search [Param :search = '%" . htmlspecialchars($search) . "%']";

                if (!$pdo) {
                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => [
                            ['id' => 1, 'name' => 'Clé de Sécurité FIDO2 USB-C', 'price' => 49.99]
                        ],
                        'http_status' => 200,
                        'extra_info' => "Recherche sécurisée : Les apostrophes ou charges XPATH sont traitées comme du texte pur recherché dans le titre."
                    ];
                }

                try {
                    $stmt = $pdo->prepare('SELECT id, name, price, description FROM products WHERE name LIKE :search');
                    $stmt->bindValue(':search', '%' . $search . '%', PDO::PARAM_STR);
                    $stmt->execute();
                    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => $rows,
                        'http_status' => 200,
                        'extra_info' => "Requête préparée exécutée sans aucune modification possible de la structure SQL."
                    ];
                } catch (\PDOException $e) {
                    $incidentId = 'SEC-' . bin2hex(random_bytes(6));
                    error_log("[INCIDENT {$incidentId}] " . $e->getMessage());

                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => null,
                        'error' => "Une erreur inattendue est survenue lors du traitement. Référence de support : {$incidentId}",
                        'http_status' => 500,
                        'extra_info' => "Journalisation sécurisée : L'erreur technique a été consignée dans les logs serveur sans fuiter vers l'utilisateur."
                    ];
                }
            }
        }
    ],

    'remediation' => [
        'why_it_works' => "La remédiation nécessite deux niveaux de défense : (1) L'utilisation de requêtes préparées avec `bindValue` empêche la chaîne de recherche de générer une erreur de syntaxe ou d'invoquer des fonctions malveillantes comme `extractvalue()`. (2) En production, la directive PHP `display_errors = Off` doit être activée et les exceptions PDO doivent être interceptées par un bloc try/catch qui journalise l'erreur détaillée dans un fichier de log protégé tout en renvoyant un identifiant d'incident opaque au client.",
        'why_blacklist_fails' => "Masquer ou supprimer les erreurs sans utiliser de requêtes préparées ne corrige absolument pas la faille SQLi sous-jacente. L'application reste vulnérable à des attaques aveugles (Blind Boolean ou Blind Time-based) où l'absence de message d'erreur est compensée par l'observation des temps de réponse ou des comportements conditionnels.",
        'code_sample' => <<<'PHP'
$search = trim((string)($_GET['search'] ?? ''));

try {
    $stmt = $pdo->prepare('SELECT id, name, price, description FROM products WHERE name LIKE :search');
    // Le joker % est concaténé à la valeur liée, jamais dans la chaîne SQL
    $stmt->bindValue(':search', '%' . $search . '%', PDO::PARAM_STR);
    $stmt->execute();
    $results = $stmt->fetchAll(PDO::FETCH_ASSOC);
} catch (PDOException $e) {
    // Journalisation interne stricte
    $incidentId = bin2hex(random_bytes(8));
    error_log("[SEC_ERR {$incidentId}] " . $e->getMessage());
    
    // Réponse client opaque sans information sensible
    http_response_code(500);
    exit("Erreur interne du service. Référence incident : {$incidentId}");
}
PHP
    ]
];

