<?php
/**
 * Scénario 1 : Injection SQL Numérique
 * TP Partie I - Activité 2 & 3
 */

declare(strict_types=1);

return [
    'part' => 1,
    'part_title' => 'Partie 1 : Injections SQL',
    'title' => 'Injection SQL Numérique (Numeric SQLi)',
    'owasp' => 'OWASP A03:2021 - Injection',
    'cwe' => 'CWE-89 : Improper Neutralization of Special Elements used in an SQL Command',
    'criticality' => 'CRITIQUE',
    'entry_point' => 'GET /scenarios/numeric.php?id={valeur}',

    'theory' => [
        'definition' => "L'injection SQL numérique se produit lorsqu'un paramètre numérique reçu du client (ex: identifiant entier dans une URL) est directement concaténé ou interpolé dans une clause SQL sans délimiteurs de chaîne et sans validation de type préalable.",
        'technical_context' => "Dans une architecture Web classique, le moteur SQL compile la syntaxe de la requête avant de l'exécuter. Lorsque l'entrée utilisateur altère la grammaire de l'instruction, le parseur SQL interprète la donnée malveillante comme des opérateurs logiques (OR, AND) ou des instructions (UNION, SELECT), brisant l'isolation attendue.",
        'ascii_diagram' => <<<'ASCII'
[Flux Normal]
Navigateur ---> GET ?id=1 ---> PHP ---> SELECT * FROM students WHERE id = 1 ---> MySQL (Retourne l'étudiant 1)

[Flux Détourné]
Navigateur ---> GET ?id=1 OR 1=1 ---> PHP ---> SELECT * FROM students WHERE id = 1 OR 1=1 ---> MySQL
                                                                         ^^^^^^^^
                                                                 (Clause toujours vraie : Fuite de toute la table !)
ASCII,
        'cia_impact' => [
            'confidentiality' => 'Élevée : Exfiltration intégrale des enregistrements de la table students (noms, emails, filières).',
            'integrity' => 'Moyenne : Possibilité d\'altération via des requêtes empilées si le driver le permet.',
            'availability' => 'Faible à Moyenne : Risque de surcharge CPU du serveur de base de données.'
        ]
    ],

    'attack' => [
        'step_by_step' => [
            "Étape 1 : L'attaquant envoie une requête nominale (ex: id=1) et observe la fiche de l'étudiant ciblé.",
            "Étape 2 : L'attaquant injecte une disjonction logique simple : '1 OR 1=1'.",
            "Étape 3 : Le moteur SQL évalue l'expression 'WHERE id = 1 OR 1=1'. Comme '1=1' est universellement vrai, le filtre devient inopérant et toutes les lignes sont retournées sans restriction."
        ],
        'interactive_payloads' => [
            [
                'label' => 'Test Normal (id=1)',
                'type' => 'normal',
                'description' => 'Requête légitime demandant l\'étudiant avec l\'identifiant 1.',
                'inputs' => ['id' => '1']
            ],
            [
                'label' => 'Payload Exploit (1 OR 1=1)',
                'type' => 'exploit',
                'description' => 'Injection booléenne élargissant la sélection à l\'intégralité de la base.',
                'inputs' => ['id' => '1 OR 1=1']
            ],
            [
                'label' => 'Test Malformé (abc)',
                'type' => 'malformed',
                'description' => 'Valeur non numérique provoquant une anomalie de parsing ou un type mismatch.',
                'inputs' => ['id' => 'abc']
            ]
        ]
    ],

    'sandbox' => [
        'form_fields' => [
            [
                'name' => 'id',
                'label' => 'Identifiant Étudiant (id)',
                'type' => 'text',
                'placeholder' => 'Ex : 1 ou 1 OR 1=1',
                'default' => '1'
            ]
        ],
        'execute' => function (array $inputs, string $mode, ?PDO $pdo): array {
            $idRaw = $inputs['id'] ?? '1';

            if ($mode === 'vulnerable') {
                // Code vulnérable : interpolation directe sans validation
                $phpCode = <<<'PHP'
$id = $_GET['id'] ?? '';
$sql = "SELECT * FROM students WHERE id = $id";
$result = $pdo->query($sql);
$students = $result->fetchAll(PDO::FETCH_ASSOC);
PHP;
                $sql = "SELECT * FROM students WHERE id = {$idRaw}";

                if (!$pdo) {
                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => [
                            ['id' => 1, 'name' => 'Ahmed Benali', 'email' => 'ahmed@example.test', 'department' => 'Cybersecurity'],
                            ['id' => 2, 'name' => 'Sara Mansouri', 'email' => 'sara@example.test', 'department' => 'Software Engineering'],
                            ['id' => 3, 'name' => 'Yacine Bouziane', 'email' => 'yacine@example.test', 'department' => 'Cybersecurity']
                        ],
                        'http_status' => 200,
                        'extra_info' => 'Mode simulation (BDD non connectée)'
                    ];
                }

                $stmt = $pdo->query($sql);
                $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

                return [
                    'sql' => $sql,
                    'php_code' => $phpCode,
                    'result' => $rows,
                    'http_status' => 200,
                    'extra_info' => count($rows) > 1 ? "Alerte : Plus d'une ligne renvoyée pour une recherche par clé primaire !" : "Recherche unitaire."
                ];
            } else {
                // Code corrigé : validation stricte + requête préparée PDO
                $phpCode = <<<'PHP'
$id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);
if ($id === false || $id === null || $id < 1) {
    http_response_code(400);
    exit('Identifiant invalide');
}
$stmt = $pdo->prepare('SELECT * FROM students WHERE id = :id');
$stmt->bindValue(':id', $id, PDO::PARAM_INT);
$stmt->execute();
$students = $stmt->fetchAll(PDO::FETCH_ASSOC);
PHP;
                $idValidated = filter_var($idRaw, FILTER_VALIDATE_INT);
                if ($idValidated === false || $idValidated === null || $idValidated < 1) {
                    return [
                        'sql' => "REJETÉ AVANT SQL (Validation type échouée pour : " . htmlspecialchars($idRaw) . ")",
                        'php_code' => $phpCode,
                        'result' => null,
                        'error' => "Requête rejetée : L'identifiant doit être un entier positif strict (Code HTTP 400).",
                        'http_status' => 400,
                        'extra_info' => "Validation en amont réussie : La charge malveillante n'a même pas atteint le parseur SQL."
                    ];
                }

                $sql = "SELECT * FROM students WHERE id = :id [Param :id = {$idValidated} (INT)]";

                if (!$pdo) {
                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => [['id' => $idValidated, 'name' => 'Ahmed Benali', 'email' => 'ahmed@example.test', 'department' => 'Cybersecurity']],
                        'http_status' => 200,
                        'extra_info' => 'Exécution sécurisée via paramètre lié PDO'
                    ];
                }

                $stmt = $pdo->prepare('SELECT * FROM students WHERE id = :id');
                $stmt->bindValue(':id', $idValidated, PDO::PARAM_INT);
                $stmt->execute();
                $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

                return [
                    'sql' => $sql,
                    'php_code' => $phpCode,
                    'result' => $rows,
                    'http_status' => 200,
                    'extra_info' => "Exécution sécurisée via PDO::PARAM_INT. Isolation garantie entre code SQL et donnée."
                ];
            }
        }
    ],

    'remediation' => [
        'why_it_works' => "Les requêtes préparées (Prepared Statements) séparent hermétiquement la compilation de l'instruction SQL de l'évaluation des données. Le plan d'exécution est figé par le SGBD lors du prepare() ; la valeur transmise au bindValue() est traitée uniquement comme un scalaire littéral, ne pouvant jamais modifier l'arbre syntaxique abstrait (AST) de la requête.",
        'why_blacklist_fails' => "Tenter de filtrer des mots clés comme 'OR', '=', '--' ou les espaces via une liste noire échoue systématiquement : les attaquants contournent ces filtres par des encodages alternatifs (URL encoding, commentaires '/**/', opérateurs alternatifs 'LIKE', '||', ou fonctions hexadécimales). Seule l'approche structurelle garantit l'innocuité de l'entrée.",
        'code_sample' => <<<'PHP'
// 1. Validation stricte du type d'entrée au niveau HTTP
$id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);
if ($id === false || $id === null || $id < 1) {
    http_response_code(400);
    exit('Identifiant invalide : entier positif attendu.');
}

// 2. Préparation de la requête avec marqueur nommé
$stmt = $pdo->prepare('SELECT id, name, email, department FROM students WHERE id = :id');

// 3. Liaison de type fort (PARAM_INT neutralise toute interpolation)
$stmt->bindValue(':id', $id, PDO::PARAM_INT);
$stmt->execute();

$students = $stmt->fetchAll(PDO::FETCH_ASSOC);
PHP
    ]
];

