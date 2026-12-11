<?php
/**
 * Scénario 5 : Blind SQLi Booléenne (Inférence par Condition Logique)
 * TP Partie III - Activité 7
 */

declare(strict_types=1);

return [
    'part' => 1,
    'part_title' => 'Partie 1 : Injections SQL',
    'title' => 'Blind SQLi Booléenne (Boolean-Based Blind SQLi)',
    'owasp' => 'OWASP A03:2021 - Injection',
    'cwe' => 'CWE-89 : SQL Injection (Blind / Inference)',
    'criticality' => 'ÉLEVÉE',
    'entry_point' => 'GET /scenarios/blind_boolean.php?id={valeur}',

    'theory' => [
        'definition' => "L'injection SQL aveugle booléenne survient lorsqu'une application ne retourne aucune donnée directement issue de la base de données et ne divulgue aucun message d'erreur, mais renvoie deux états de réponse distincts (ex: 'Produit trouvé' vs 'Produit introuvable').",
        'technical_context' => "L'attaquant pose une succession de questions binaires (VRAI ou FAUX) au moteur SQL en injectant une condition. En observant la différence de réponse, il peut reconstruire caractère par caractère n'importe quelle donnée de la base (nom de la base, schéma, mots de passe hashés) par dichotomie.",
        'ascii_diagram' => <<<'ASCII'
Attaquant injecte : ?id=1 AND SUBSTRING(DATABASE(), 1, 1) = 's'
                            ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
                                  [Question binaire]

              +------------------------------------------+
              | Évaluation de la condition par MySQL     |
              +--------------------+---------------------+
                                   |
              +--------------------+---------------------+
              |                                          |
          [Si VRAI]                                  [Si FAUX]
    Condition 1 AND 1                          Condition 1 AND 0
              |                                          |
              v                                          v
HTTP: 'Produit trouvé' (200 OK)             HTTP: 'Produit introuvable' (404)
==> 1er caractère = 's' !                   ==> 1er caractère != 'z'
ASCII,
        'cia_impact' => [
            'confidentiality' => 'Élevée : Exfiltration bit à bit de l\'intégralité des données confidentielles.',
            'integrity' => 'Faible : Attaque principalement orientée extraction d\'informations.',
            'availability' => 'Moyenne : Génération d\'un volume important de requêtes HTTP automatisées.'
        ]
    ],

    'attack' => [
        'step_by_step' => [
            "Étape 1 : Tester une condition toujours vraie : '1 AND 1=1' -> Réponse : 'Produit trouvé'.",
            "Étape 2 : Tester une condition toujours fausse : '1 AND 1=2' -> Réponse : 'Produit introuvable'.",
            "Étape 3 : La différence de comportement confirme la présence d'une Blind SQLi booléenne.",
            "Étape 4 : Déterminer la première lettre de la base courante : '1 AND SUBSTRING(DATABASE(),1,1)='s''. Si 'Produit trouvé', la lettre est bien 's' (sqli_lab)."
        ],
        'interactive_payloads' => [
            [
                'label' => 'Test Normal (id=1)',
                'type' => 'normal',
                'description' => 'Recherche légitime d\'un produit existant.',
                'inputs' => ['id' => '1']
            ],
            [
                'label' => 'Condition VRAIE (Lettre \'s\' de sqli_lab)',
                'type' => 'exploit',
                'description' => '1 AND SUBSTRING(DATABASE(),1,1)=\'s\' -> Confirme que la base commence par s.',
                'inputs' => ['id' => "1 AND SUBSTRING(DATABASE(),1,1)='s'"]
            ],
            [
                'label' => 'Condition FAUSSE (Lettre \'z\')',
                'type' => 'exploit',
                'description' => '1 AND SUBSTRING(DATABASE(),1,1)=\'z\' -> Renvoie Produit introuvable.',
                'inputs' => ['id' => "1 AND SUBSTRING(DATABASE(),1,1)='z'"]
            ],
            [
                'label' => 'Brute-Force User \'demo\' (1er char = \'1\')',
                'type' => 'exploit',
                'description' => 'Teste si le 1er caractère du mot de passe simple de demo (1234) vaut 1.',
                'inputs' => ['id' => "1 AND SUBSTRING((SELECT password_plain FROM users WHERE username='demo'),1,1)='1'"]
            ]
        ]
    ],

    'sandbox' => [
        'form_fields' => [
            [
                'name' => 'id',
                'label' => 'Identifiant Produit (id)',
                'type' => 'text',
                'placeholder' => "Ex : 1 ou 1 AND SUBSTRING(DATABASE(),1,1)='s'",
                'default' => "1 AND SUBSTRING(DATABASE(),1,1)='s'"
            ]
        ],
        'execute' => function (array $inputs, string $mode, ?PDO $pdo): array {
            $id = $inputs['id'] ?? '1';

            if ($mode === 'vulnerable') {
                $phpCode = <<<'PHP'
$id = $_GET['id'] ?? '';
$sql = "SELECT id FROM products WHERE id = $id";
$result = $pdo->query($sql)->fetch();

if ($result) {
    echo "Produit trouvé dans l'inventaire.";
} else {
    echo "Produit introuvable.";
}
PHP;
                $sql = "SELECT id FROM products WHERE id = {$id}";

                if (!$pdo) {
                    $isTrue = false;
                    if ($id === '1' || strpos($id, '1=1') !== false) {
                        $isTrue = true;
                    } elseif (preg_match("/SUBSTRING\(\(SELECT\s+password_plain\s+FROM\s+users\s+WHERE\s+username='([^']+)'\),\s*(\d+),\s*1\)\s*=\s*'([^']*)'/i", $id, $m)) {
                        $simPasswords = ['demo' => '1234', 'guest' => 'azerty', 'student1' => 'Password123', 'admin' => 'SuperAdmin2026!'];
                        $pwd = $simPasswords[$m[1]] ?? '';
                        $pos = ((int) $m[2]) - 1;
                        $isTrue = ($pos >= 0 && $pos < strlen($pwd) && $pwd[$pos] === $m[3]);
                    } elseif (preg_match("/SUBSTRING\(DATABASE\(\),\s*(\d+),\s*1\)\s*=\s*'([^']*)'/i", $id, $m)) {
                        $db = 'sqli_lab';
                        $pos = ((int) $m[1]) - 1;
                        $isTrue = ($pos >= 0 && $pos < strlen($db) && $db[$pos] === $m[2]);
                    }
                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => $isTrue ? ['message' => 'Produit trouvé dans l\'inventaire.'] : ['message' => 'Produit introuvable.'],
                        'http_status' => $isTrue ? 200 : 404,
                        'extra_info' => $isTrue ? "Inférence : Condition évaluée à VRAI par le serveur." : "Inférence : Condition évaluée à FAUX par le serveur."
                    ];
                }

                try {
                    $stmt = $pdo->query($sql);
                    $found = $stmt->fetch();
                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => $found ? ['message' => 'Produit trouvé dans l\'inventaire.'] : ['message' => 'Produit introuvable.'],
                        'http_status' => $found ? 200 : 404,
                        'extra_info' => $found ? "Canal auxiliaire : Réponse VRAI (Condition vérifiée)" : "Canal auxiliaire : Réponse FAUX (Condition rejetée)"
                    ];
                } catch (\PDOException $e) {
                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => ['message' => 'Erreur technique lors de la vérification.'],
                        'http_status' => 500,
                        'extra_info' => 'Erreur de syntaxe dans la condition injectée.'
                    ];
                }
            } else {
                $phpCode = <<<'PHP'
$id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);
if ($id === false || $id === null || $id < 1) {
    http_response_code(400);
    exit('Identifiant invalide.');
}

$stmt = $pdo->prepare('SELECT id FROM products WHERE id = :id');
$stmt->bindValue(':id', $id, PDO::PARAM_INT);
$stmt->execute();
$found = $stmt->fetch();

if ($found) {
    echo "Produit trouvé dans l'inventaire.";
} else {
    echo "Produit introuvable.";
}
PHP;
                $validated = filter_var($id, FILTER_VALIDATE_INT);
                if ($validated === false || $validated === null || $validated < 1) {
                    return [
                        'sql' => "REJETÉ AVANT SQL (Validation d'entier)",
                        'php_code' => $phpCode,
                        'result' => ['message' => 'Identifiant invalide.'],
                        'http_status' => 400,
                        'error' => "Rejet de l'entrée : Seul un entier strict est accepté.",
                        'extra_info' => "Échec de l'inférence aveugle : Les expressions logiques injectées sont stoppées en amont."
                    ];
                }

                $sql = "SELECT id FROM products WHERE id = :id [Param :id = {$validated}]";

                if (!$pdo) {
                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => ['message' => 'Produit trouvé dans l\'inventaire.'],
                        'http_status' => 200,
                        'extra_info' => 'Mode corrigé sécurisé'
                    ];
                }

                $stmt = $pdo->prepare('SELECT id FROM products WHERE id = :id');
                $stmt->bindValue(':id', $validated, PDO::PARAM_INT);
                $stmt->execute();
                $found = $stmt->fetch();

                return [
                    'sql' => $sql,
                    'php_code' => $phpCode,
                    'result' => $found ? ['message' => 'Produit trouvé dans l\'inventaire.'] : ['message' => 'Produit introuvable.'],
                    'http_status' => $found ? 200 : 404,
                    'extra_info' => "Requête paramétrée PDO : Aucune inférence logique possible."
                ];
            }
        }
    ],

    'remediation' => [
        'why_it_works' => "Une application exempte d'erreurs visibles n'est absolument pas immunisée contre les SQLi. Les requêtes préparées avec typage strict (`PDO::PARAM_INT`) empêchent l'évaluation de sous-requêtes logiques et de fonctions scalaires comme `SUBSTRING()` ou `DATABASE()`. Les valeurs injectées ne sont pas exécutées.",
        'why_blacklist_fails' => "Interdire des fonctions comme 'SUBSTRING' ou 'MID' est contournable en utilisant 'LEFT()', 'RIGHT()', des expressions régulières ('REGEXP') ou des comparaisons directes par masquage binaire.",
        'code_sample' => <<<'PHP'
// 1. Validation HTTP stricte du type entier
$id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);
if ($id === false || $id === null || $id < 1) {
    http_response_code(400);
    exit('Identifiant invalide.');
}

// 2. Requête préparée insensible aux injections logiques
$stmt = $pdo->prepare('SELECT id FROM products WHERE id = :id');
$stmt->bindValue(':id', $id, PDO::PARAM_INT);
$stmt->execute();
$product = $stmt->fetch();
PHP
    ]
];

