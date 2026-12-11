<?php
/**
 * Scénario 7 : Injection dans ORDER BY (Structure SQL et Liste Blanche)
 * TP Partie III - Activité 9
 */

declare(strict_types=1);

return [
    'part' => 1,
    'part_title' => 'Partie 1 : Injections SQL',
    'title' => 'Injection dans ORDER BY (ORDER BY SQLi)',
    'owasp' => 'OWASP A03:2021 - Injection',
    'cwe' => 'CWE-89 : SQL Injection & CWE-707 : Improper Neutralization',
    'criticality' => 'ÉLEVÉE',
    'entry_point' => 'GET /scenarios/order_by.php?sort={colonne}&dir={ASC|DESC}',

    'theory' => [
        'definition' => "L'injection dans la clause ORDER BY survient lorsqu'une application permet à l'utilisateur de choisir la colonne ou l'orientation du tri en concaténant directement ces paramètres dans la requête.",
        'technical_context' => "Contrairement aux valeurs de clauses WHERE qui acceptent des requêtes préparées avec paramètres liés (`:val`), la norme SQL et PDO interdisent formellement de lier des identifiants structurels (noms de tables, noms de colonnes, sens ASC/DESC) via des marqueurs préparés. Si le développeur concatène ces variables, un attaquant peut injecter des expressions conditionnelles complexes (`CASE WHEN ... THEN ... ELSE ... END`) pour exfiltrer des données ou provoquer des dénis de service.",
        'ascii_diagram' => <<<'ASCII'
[Requête Nominale]
ORDER BY name ASC

[Injection Conditionnelle dans ORDER BY]
ORDER BY (CASE WHEN (SUBSTRING(DATABASE(),1,1)='s') THEN name ELSE price END) ASC
         ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
            |                                                      |
    [Si VRAI]                                              [Si FAUX]
    Tri par 'name' : Produit 'Clé FIDO2...' en 1er         Tri par 'price' : Produit à 0.00 € en 1er
    ==> L'ordre d'affichage révèle la condition !
ASCII,
        'cia_impact' => [
            'confidentiality' => 'Élevée : Exfiltration aveugle de données via l\'analyse de l\'ordre des lignes retournées.',
            'integrity' => 'Faible : Pas de modification directe des données.',
            'availability' => 'Moyenne : Tris abusifs sur de grands volumes provoquant du swapping disque sur le SGBD.'
        ]
    ],

    'attack' => [
        'step_by_step' => [
            "Étape 1 : Observer le tri par défaut : ?sort=name&dir=ASC.",
            "Étape 2 : Injecter une expression CASE conditionnelle dans le paramètre sort : '(CASE WHEN (1=1) THEN name ELSE price END)'.",
            "Étape 3 : Comparer avec la condition inverse (1=2) : l'ordre de tri bascule entre le nom alphabétique et le prix croissant, confirmant l'interprétation d'expressions SQL.",
            "Étape 4 : Utiliser cette bascule pour exfiltrer les hachages de mots de passe ou les tables système sans déclencher d'erreur."
        ],
        'interactive_payloads' => [
            [
                'label' => 'Tri Légal par Nom (sort=name, ASC)',
                'type' => 'normal',
                'description' => 'Tri alphabétique standard croissant sur le nom.',
                'inputs' => ['sort' => 'name', 'dir' => 'ASC']
            ],
            [
                'label' => 'Condition VRAIE via CASE (Tri sur name)',
                'type' => 'exploit',
                'description' => 'CASE WHEN (SUBSTRING(DATABASE(),1,1)=\'s\') THEN name ELSE price END',
                'inputs' => [
                    'sort' => "(CASE WHEN (SUBSTRING(DATABASE(),1,1)='s') THEN name ELSE price END)",
                    'dir' => 'ASC'
                ]
            ],
            [
                'label' => 'Condition FAUSSE via CASE (Tri sur price)',
                'type' => 'exploit',
                'description' => 'CASE WHEN (SUBSTRING(DATABASE(),1,1)=\'z\') THEN name ELSE price END',
                'inputs' => [
                    'sort' => "(CASE WHEN (SUBSTRING(DATABASE(),1,1)='z') THEN name ELSE price END)",
                    'dir' => 'ASC'
                ]
            ]
        ]
    ],

    'sandbox' => [
        'form_fields' => [
            [
                'name' => 'sort',
                'label' => 'Colonne de tri (sort)',
                'type' => 'text',
                'placeholder' => "Ex : name ou (CASE WHEN (1=1) THEN name ELSE price END)",
                'default' => "(CASE WHEN (SUBSTRING(DATABASE(),1,1)='s') THEN name ELSE price END)"
            ],
            [
                'name' => 'dir',
                'label' => 'Direction (dir)',
                'type' => 'select',
                'options' => ['ASC' => 'Croissant (ASC)', 'DESC' => 'Décroissant (DESC)'],
                'default' => 'ASC'
            ]
        ],
        'execute' => function (array $inputs, string $mode, ?PDO $pdo): array {
            $sortRaw = $inputs['sort'] ?? 'name';
            $dirRaw = strtoupper(trim((string)($inputs['dir'] ?? 'ASC')));

            if ($mode === 'vulnerable') {
                $phpCode = <<<'PHP'
$sort = $_GET['sort'] ?? 'name';
$dir = $_GET['dir'] ?? 'ASC';
$sql = "SELECT id, name, price, stock FROM products ORDER BY $sort $dir";
$result = $pdo->query($sql);
$products = $result->fetchAll(PDO::FETCH_ASSOC);
PHP;
                $sql = "SELECT id, name, price, stock FROM products ORDER BY {$sortRaw} {$dirRaw}";

                if (!$pdo) {
                    $isName = (strpos($sortRaw, "'s'") !== false || $sortRaw === 'name');
                    $items = [
                        ['id' => 4, 'name' => 'Burp Suite Professional', 'price' => 449.00, 'stock' => 15],
                        ['id' => 1, 'name' => 'Clé de Sécurité FIDO2 USB-C', 'price' => 49.99, 'stock' => 120],
                        ['id' => 5, 'name' => 'Ghidra Reverse Engineering', 'price' => 0.00, 'stock' => 999]
                    ];
                    if (!$isName) {
                        // Tri par prix (0.00 en 1er)
                        usort($items, fn($a, $b) => $a['price'] <=> $b['price']);
                    }
                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => $items,
                        'http_status' => 200,
                        'extra_info' => $isName ? "Résultat : Tri appliqué sur 'name' (Condition VRAIE)" : "Résultat : Tri appliqué sur 'price' (Condition FAUSSE)"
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
                        'extra_info' => "Requête exécutée directement : La clause ORDER BY a été dynamiquement détournée."
                    ];
                } catch (\PDOException $e) {
                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => null,
                        'error' => "Erreur SQL : " . $e->getMessage(),
                        'http_status' => 500,
                        'extra_info' => "Erreur de syntaxe dans la clause ORDER BY injectée."
                    ];
                }
            } else {
                $phpCode = <<<'PHP'
// 1. Définition stricte des listes blanches autorisées
$allowedColumns = [
    'id' => 'id',
    'name' => 'name',
    'price' => 'price',
    'stock' => 'stock'
];
$allowedDirections = [
    'ASC' => 'ASC',
    'DESC' => 'DESC'
];

// 2. Filtrage par clé avec repli par défaut (whitelist mapping)
$sortParam = $_GET['sort'] ?? 'name';
$dirParam = strtoupper((string)($_GET['dir'] ?? 'ASC'));

$column = $allowedColumns[$sortParam] ?? 'name';
$direction = $allowedDirections[$dirParam] ?? 'ASC';

// 3. Exécution avec identifiants validés
$sql = "SELECT id, name, price, stock FROM products ORDER BY {$column} {$direction}";
$stmt = $pdo->query($sql);
$products = $stmt->fetchAll(PDO::FETCH_ASSOC);
PHP;
                $allowedColumns = [
                    'id' => 'id',
                    'name' => 'name',
                    'price' => 'price',
                    'stock' => 'stock'
                ];
                $allowedDirections = [
                    'ASC' => 'ASC',
                    'DESC' => 'DESC'
                ];

                $column = $allowedColumns[$sortRaw] ?? 'name';
                $direction = $allowedDirections[$dirRaw] ?? 'ASC';

                $sql = "SELECT id, name, price, stock FROM products ORDER BY {$column} {$direction}";

                if (!$pdo) {
                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => [
                            ['id' => 4, 'name' => 'Burp Suite Professional', 'price' => 449.00, 'stock' => 15],
                            ['id' => 1, 'name' => 'Clé de Sécurité FIDO2 USB-C', 'price' => 49.99, 'stock' => 120]
                        ],
                        'http_status' => 200,
                        'extra_info' => "Liste blanche appliquée : La valeur inconnue '{$sortRaw}' a été neutralisée et remplacée par la colonne autorisée '{$column}'."
                    ];
                }

                $stmt = $pdo->query($sql);
                $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

                return [
                    'sql' => $sql,
                    'php_code' => $phpCode,
                    'result' => $rows,
                    'http_status' => 200,
                    'extra_info' => "Sécurisation par liste blanche (Whitelist mapping) : Seules les colonnes autorisées sont injectées."
                ];
            }
        }
    ],

    'remediation' => [
        'why_it_works' => "Puisque les spécifications SQL et l'API PDO n'autorisent pas les paramètres préparés sur les identifiants de schéma (colonnes, tables, ordre de tri), la seule remédiation techniquement sûre est la mise en œuvre d'une **liste blanche stricte (Allowlist Mapping)**. L'entrée de l'utilisateur est utilisée comme clé d'un dictionnaire associatif PHP statique. Si la clé n'existe pas dans le tableau d'autorisation, la valeur par défaut sécurisée est retenue.",
        'why_blacklist_fails' => "Essayer de filtrer les parenthèses, les espaces ou le mot clé 'CASE' est fragile car la grammaire SQL autorise d'autres syntaxes de sélection comme `IF(condition, col1, col2)` ou des fonctions de calcul.",
        'code_sample' => <<<'PHP'
// 1. Liste blanche stricte des colonnes autorisées pour le tri
$allowedColumns = [
    'name'  => 'name',
    'price' => 'price',
    'stock' => 'stock',
    'id'    => 'id'
];

// 2. Liste blanche des directions
$allowedDirections = [
    'ASC'  => 'ASC',
    'DESC' => 'DESC'
];

// 3. Résolution avec repli sécurisé garanti (Fallback)
$sort = $_GET['sort'] ?? 'name';
$dir  = strtoupper((string)($_GET['dir'] ?? 'ASC'));

$safeColumn    = $allowedColumns[$sort] ?? 'name';
$safeDirection = $allowedDirections[$dir] ?? 'ASC';

// 4. Concaténation 100% sûre car issue de valeurs statiques serveur
$sql = "SELECT id, name, price, stock FROM products ORDER BY {$safeColumn} {$safeDirection}";
$stmt = $pdo->query($sql);
$products = $stmt->fetchAll(PDO::FETCH_ASSOC);
PHP
    ]
];

