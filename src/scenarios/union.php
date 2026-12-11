<?php
/**
 * Scénario 3 : SQLi avec UNION (Extraction de Données)
 * TP Partie II - Activité 5
 */

declare(strict_types=1);

return [
    'part' => 1,
    'part_title' => 'Partie 1 : Injections SQL',
    'title' => 'SQLi avec UNION (UNION-Based Extraction)',
    'owasp' => 'OWASP A03:2021 - Injection',
    'cwe' => 'CWE-89 : SQL Injection (UNION query)',
    'criticality' => 'CRITIQUE',
    'entry_point' => 'GET /scenarios/union.php?category_id={valeur}',

    'theory' => [
        'definition' => "L'injection SQL basée sur l'opérateur UNION permet à un attaquant de joindre les résultats de la requête originale de l'application aux résultats d'une requête injectée arbitraire, permettant l'exfiltration directe de tables confidentielles (utilisateurs, tokens, etc.).",
        'technical_context' => "Pour que l'opérateur UNION fonctionne en SQL, deux conditions strictes sont requises par le SGBD : (1) La seconde requête doit renvoyer exactement le même nombre de colonnes que la première, et (2) Les types de données de chaque colonne correspondante doivent être compatibles.",
        'ascii_diagram' => <<<'ASCII'
Requête originale : SELECT id, name, price FROM products WHERE category_id = 1
                      [Col 1]  [Col 2] [Col 3]
                              UNION
Requête injectée  : SELECT id, username, email FROM users
                      [Col 1]  [Col 2]    [Col 3]
                              ||
                              \\/
Résultat fusionné dans l'interface Web :
[Produits Légitimes...]
[101 | 'admin' | 'admin@sqli-lab.local'] <--- Données exfiltrées !
ASCII,
        'cia_impact' => [
            'confidentiality' => 'Critique : Exfiltration massive de données stockées dans d\'autres tables de la base.',
            'integrity' => 'Nulle à Faible : UNION est principalement une technique de lecture.',
            'availability' => 'Faible : Faible impact sur le service hors volumétrie excessive.'
        ]
    ],

    'attack' => [
        'step_by_step' => [
            "Étape 1 : Déterminer le nombre de colonnes de la requête initiale via ORDER BY : 'ORDER BY 1', 'ORDER BY 2', 'ORDER BY 3', jusqu'à provoquer une erreur à 'ORDER BY 4'. Le nombre de colonnes est donc 3.",
            "Étape 2 : Déterminer les types compatibles en injectant des valeurs scalaires : '-1 UNION SELECT 1, 'a', 2.0 -- '.",
            "Étape 3 : Remplacer l'identifiant par un ID inexistant (-1) pour masquer les résultats légitimes et faire apparaître les données cibles de la table 'users' : '-1 UNION SELECT id, username, email FROM users -- '."
        ],
        'interactive_payloads' => [
            [
                'label' => 'Catégorie Normale (category_id=1)',
                'type' => 'normal',
                'description' => 'Affiche les produits de la catégorie 1 (Matériel de sécurité).',
                'inputs' => ['category_id' => '1']
            ],
            [
                'label' => 'Test Découverte TP (-1 UNION SELECT 101, ...)',
                'type' => 'exploit',
                'description' => 'Payload du TP : -1 UNION SELECT 101, \'Produit fictif\', 99.99',
                'inputs' => ['category_id' => "-1 UNION SELECT 101, 'Produit fictif', 99.99 -- "]
            ],
            [
                'label' => 'Exfiltration Table USERS (-1 UNION SELECT id, username, email ...)',
                'type' => 'exploit',
                'description' => 'Exfiltration directe des comptes administrateurs depuis la table users.',
                'inputs' => ['category_id' => "-1 UNION SELECT id, username, email FROM users -- "]
            ]
        ]
    ],

    'sandbox' => [
        'form_fields' => [
            [
                'name' => 'category_id',
                'label' => 'Identifiant Catégorie (category_id)',
                'type' => 'text',
                'placeholder' => "Ex : 1 ou -1 UNION SELECT id, username, email FROM users -- ",
                'default' => "-1 UNION SELECT id, username, email FROM users -- "
            ]
        ],
        'execute' => function (array $inputs, string $mode, ?PDO $pdo): array {
            $catIdRaw = $inputs['category_id'] ?? '1';

            if ($mode === 'vulnerable') {
                $phpCode = <<<'PHP'
$categoryId = $_GET['category_id'] ?? '1';
$sql = "SELECT id, name, price FROM products WHERE category_id = " . $categoryId;
$result = $pdo->query($sql);
$products = $result->fetchAll(PDO::FETCH_ASSOC);
PHP;
                $sql = "SELECT id, name, price FROM products WHERE category_id = " . $catIdRaw;

                if (!$pdo) {
                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => [
                            ['id' => 1, 'name' => 'admin', 'price' => 'admin@sqli-lab.local'],
                            ['id' => 2, 'name' => 'prof_dupont', 'price' => 'dupont@universite.test'],
                            ['id' => 3, 'name' => 'student1', 'price' => 'student1@etudiant.test']
                        ],
                        'http_status' => 200,
                        'extra_info' => 'Simulation d\'exfiltration UNION réussie !'
                    ];
                }

                $stmt = $pdo->query($sql);
                $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

                return [
                    'sql' => $sql,
                    'php_code' => $phpCode,
                    'result' => $rows,
                    'http_status' => 200,
                    'extra_info' => "Données extraites via la requête UNION."
                ];
            } else {
                $phpCode = <<<'PHP'
$categoryId = filter_input(INPUT_GET, 'category_id', FILTER_VALIDATE_INT);
if ($categoryId === false || $categoryId === null || $categoryId < 1) {
    http_response_code(400);
    exit('Catégorie invalide : entier positif requis.');
}
$stmt = $pdo->prepare('SELECT id, name, price FROM products WHERE category_id = :cat_id');
$stmt->bindValue(':cat_id', $categoryId, PDO::PARAM_INT);
$stmt->execute();
$products = $stmt->fetchAll(PDO::FETCH_ASSOC);
PHP;
                $validated = filter_var($catIdRaw, FILTER_VALIDATE_INT);
                if ($validated === false || $validated === null || $validated < 1) {
                    return [
                        'sql' => "REJETÉ EN AMONT (Validation de type entier échouée)",
                        'php_code' => $phpCode,
                        'result' => null,
                        'error' => "Requête rejetée : La catégorie doit être un entier positif (Code HTTP 400).",
                        'http_status' => 400,
                        'extra_info' => "Blocage structurel : Le payload UNION contenant des caractères non numériques est stoppé net."
                    ];
                }

                $sql = "SELECT id, name, price FROM products WHERE category_id = :cat_id [Param :cat_id = {$validated}]";

                if (!$pdo) {
                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => [
                            ['id' => 1, 'name' => 'Clé de Sécurité FIDO2 USB-C', 'price' => '49.99'],
                            ['id' => 2, 'name' => 'YubiKey 5 NFC', 'price' => '55.00']
                        ],
                        'http_status' => 200,
                        'extra_info' => 'Mode corrigé sécurisé'
                    ];
                }

                $stmt = $pdo->prepare('SELECT id, name, price FROM products WHERE category_id = :cat_id');
                $stmt->bindValue(':cat_id', $validated, PDO::PARAM_INT);
                $stmt->execute();
                $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

                return [
                    'sql' => $sql,
                    'php_code' => $phpCode,
                    'result' => $rows,
                    'http_status' => 200,
                    'extra_info' => "Requête paramétrée conforme. Seuls les produits de la catégorie sont retournés."
                ];
            }
        }
    ],

    'remediation' => [
        'why_it_works' => "En liant la variable via un paramètre entier PDO (`PDO::PARAM_INT`), le SGBD n'interprète jamais le mot clé 'UNION' comme un opérateur logique de fusion d'instructions. Par ailleurs, la mise en œuvre du principe du moindre privilège (Least Privilege) garantit que l'utilisateur de base de données de l'application web ne dispose d'aucun accès en lecture sur les tables système ou les métadonnées (information_schema).",
        'why_blacklist_fails' => "Filtrer 'UNION' ou 'SELECT' est inutile : les attaquants utilisent des variations de casse ('uNiOn sElEcT'), des commentaires SQL insérés au milieu ('UN/**/ION SEL/**/ECT'), ou des encodages alternatifs.",
        'code_sample' => <<<'PHP'
// 1. Validation stricte du type entier
$categoryId = filter_input(INPUT_GET, 'category_id', FILTER_VALIDATE_INT);
if ($categoryId === false || $categoryId === null || $categoryId < 1) {
    http_response_code(400);
    exit('Catégorie invalide.');
}

// 2. Requête préparée hermétique
$stmt = $pdo->prepare('SELECT id, name, price FROM products WHERE category_id = :cat_id');
$stmt->bindValue(':cat_id', $categoryId, PDO::PARAM_INT);
$stmt->execute();
$products = $stmt->fetchAll(PDO::FETCH_ASSOC);
PHP
    ]
];

