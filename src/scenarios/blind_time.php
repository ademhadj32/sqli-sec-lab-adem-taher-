<?php
/**
 * Scénario 6 : Blind SQLi Temporelle (Time-Based Blind SQLi)
 * TP Partie III - Activité 8
 */

declare(strict_types=1);

return [
    'part' => 1,
    'part_title' => 'Partie 1 : Injections SQL',
    'title' => 'Blind SQLi Temporelle (Time-Based Blind SQLi)',
    'owasp' => 'OWASP A03:2021 - Injection',
    'cwe' => 'CWE-89 : SQL Injection (Time-based Blind)',
    'criticality' => 'ÉLEVÉE',
    'entry_point' => 'GET /scenarios/blind_time.php?id={valeur}',

    'theory' => [
        'definition' => "L'injection SQL aveugle temporelle survient lorsqu'une application renvoie rigoureusement le même contenu HTML et le même code HTTP quelle que soit l'entrée, mais permet à l'attaquant d'exécuter des instructions provoquant une pause mesurable (ex: SLEEP() sous MySQL, pg_sleep() sous PostgreSQL).",
        'technical_context' => "L'attaquant utilise le temps d'exécution comme canal auxiliaire de communication (covert timing channel). En injectant une condition qui déclenche un délai uniquement si une assertion est vérifiée, il déduit la valeur des données à distance en mesurant la latence HTTP.",
        'ascii_diagram' => <<<'ASCII'
[Requête Nominale]
GET ?id=1 ---> MySQL exécute immédiatement ---> Temps de réponse : ~15 ms

[Injection Temporelle avec Sommeil Conditionnel]
GET ?id=1 AND IF(SUBSTRING(DATABASE(),1,1)='s', SLEEP(2), 0)
                                                 ^^^^^^^^
                  +-----------------------------------+
                  | Évaluation de la condition MySQL  |
                  +-----------------+-----------------+
                                    |
            +-----------------------+-----------------------+
            |                                               |
     [Condition VRAIE]                               [Condition FAUSSE]
    Exécute SLEEP(2 secondes)                       Pas de pause
    Temps total : ~2 018 ms                         Temps total : ~15 ms
            |                                               |
            v                                               v
Attaquant observe : 2 sec de délai !           Attaquant observe : Réponse immédiate
==> Confirmation du caractère 's'              ==> Caractère réfuté
ASCII,
        'cia_impact' => [
            'confidentiality' => 'Élevée : Exfiltration de l\'intégralité des secrets de la base par analyse temporelle.',
            'integrity' => 'Faible : Attaque d\'exfiltration passive.',
            'availability' => 'Élevée : L\'injection de multiples requêtes SLEEP() peut saturer le pool de connexions du SGBD et provoquer un déni de service (DoS).'
        ]
    ],

    'attack' => [
        'step_by_step' => [
            "Étape 1 : Mesurer le temps moyen de réponse nominal de la page (ex: ~10 à 30 ms).",
            "Étape 2 : Injecter une instruction forçant une pause de 2 secondes : '1 AND SLEEP(2)'.",
            "Étape 3 : Observer le chronomètre serveur : le temps grimpe à ~2 000 ms, confirmant l'interprétation SQL de la fonction de pause.",
            "Étape 4 : Répéter les mesures pour distinguer les délais délibérés des variations de latence réseau ou de charge serveur."
        ],
        'interactive_payloads' => [
            [
                'label' => 'Recherche Nominale (id=1, ~15 ms)',
                'type' => 'normal',
                'description' => 'Requête normale sans délai additionnel.',
                'inputs' => ['id' => '1']
            ],
            [
                'label' => 'Test Délai Fixe (1 AND SLEEP(2))',
                'type' => 'exploit',
                'description' => 'Injecte une pause forcée de 2 secondes dans MySQL.',
                'inputs' => ['id' => '1 AND SLEEP(2)']
            ],
            [
                'label' => 'Condition Temporelle (IF DATABASE() débute par \'s\')',
                'type' => 'exploit',
                'description' => 'Délai déclenché uniquement si le nom de la base débute par \'s\'.',
                'inputs' => ['id' => "1 AND IF(SUBSTRING(DATABASE(),1,1)='s', SLEEP(2), 0)"]
            ]
        ]
    ],

    'sandbox' => [
        'form_fields' => [
            [
                'name' => 'id',
                'label' => 'Identifiant Produit (id)',
                'type' => 'text',
                'placeholder' => "Ex : 1 ou 1 AND SLEEP(2)",
                'default' => "1 AND SLEEP(2)"
            ]
        ],
        'execute' => function (array $inputs, string $mode, ?PDO $pdo): array {
            $id = $inputs['id'] ?? '1';

            if ($mode === 'vulnerable') {
                $phpCode = <<<'PHP'
$id = $_GET['id'] ?? '';
$sql = "SELECT id, name FROM products WHERE id = $id";
$pdo->query($sql);

// Réponse toujours générique et identique
echo "Traitement de vérification effectué avec succès.";
PHP;
                $sql = "SELECT id, name FROM products WHERE id = {$id}";

                if (!$pdo) {
                    $delay = 0;
                    if (strpos($id, 'SLEEP(') !== false || strpos($id, 'sleep(') !== false) {
                        preg_match('/SLEEP\((\d+)\)/i', $id, $matches);
                        $seconds = isset($matches[1]) ? (int)$matches[1] : 2;
                        $delay = min($seconds, 2); // Limité à 2s max pour les tests pédagogiques
                        sleep($delay);
                    }
                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => ['message' => 'Traitement de vérification effectué avec succès.'],
                        'http_status' => 200,
                        'extra_info' => $delay > 0 ? "Pause artificielle de {$delay}s observée via SLEEP() !" : "Exécution instantanée."
                    ];
                }

                $execSql = ($pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite')
                    ? (preg_replace('/\bIF\s*\(/i', 'IIF(', $sql) ?? $sql)
                    : $sql;
                $stmt = $pdo->query($execSql);
                $stmt->fetchAll();

                return [
                    'sql' => $sql,
                    'php_code' => $phpCode,
                    'result' => ['message' => 'Traitement de vérification effectué avec succès.'],
                    'http_status' => 200,
                    'extra_info' => "Observez le temps d'exécution en millisecondes ci-dessus."
                ];
            } else {
                $phpCode = <<<'PHP'
$id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);
if ($id === false || $id === null || $id < 1) {
    http_response_code(400);
    exit('Identifiant invalide.');
}

$stmt = $pdo->prepare('SELECT id, name FROM products WHERE id = :id');
$stmt->bindValue(':id', $id, PDO::PARAM_INT);
$stmt->execute();
$stmt->fetchAll();

echo "Traitement de vérification effectué avec succès.";
PHP;
                $validated = filter_var($id, FILTER_VALIDATE_INT);
                if ($validated === false || $validated === null || $validated < 1) {
                    return [
                        'sql' => "REJETÉ AVANT SQL (Validation d'entier)",
                        'php_code' => $phpCode,
                        'result' => ['message' => 'Identifiant invalide.'],
                        'http_status' => 400,
                        'error' => "Rejet immédiat : L'entrée n'est pas un entier valide.",
                        'extra_info' => "Protection temporelle : Aucune fonction SLEEP() ne peut être exécutée."
                    ];
                }

                $sql = "SELECT id, name FROM products WHERE id = :id [Param :id = {$validated}]";

                if (!$pdo) {
                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => ['message' => 'Traitement de vérification effectué avec succès.'],
                        'http_status' => 200,
                        'extra_info' => 'Mode corrigé sans délai'
                    ];
                }

                $stmt = $pdo->prepare('SELECT id, name FROM products WHERE id = :id');
                $stmt->bindValue(':id', $validated, PDO::PARAM_INT);
                $stmt->execute();
                $stmt->fetchAll();

                return [
                    'sql' => $sql,
                    'php_code' => $phpCode,
                    'result' => ['message' => 'Traitement de vérification effectué avec succès.'],
                    'http_status' => 200,
                    'extra_info' => "Exécution sécurisée instantanée. Les fonctions temporelles sont neutralisées."
                ];
            }
        }
    ],

    'remediation' => [
        'why_it_works' => "Les requêtes préparées avec `bindValue` garantissent que la valeur injectée est stockée en mémoire tampon comme un littéral de type entier ou chaîne, sans passer par la phase de tokenisation du compilateur SQL. Par conséquent, les appels de fonctions SQL comme `SLEEP()`, `BENCHMARK()` ou `WAITFOR DELAY` ne sont jamais exécutés.",
        'why_blacklist_fails' => "Interdire le mot 'SLEEP' est inefficace. Sous MySQL, un attaquant peut générer des délais équivalents avec des calculs intensifs (`BENCHMARK(10000000, MD5(1))`), des verrouillages (`GET_LOCK()`) ou des jointures cartésiennes récursives sans jamais taper le mot clé 'SLEEP'.",
        'code_sample' => <<<'PHP'
$id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);
if ($id === false || $id === null || $id < 1) {
    http_response_code(400);
    exit('Requête invalide.');
}

$stmt = $pdo->prepare('SELECT id, name FROM products WHERE id = :id');
$stmt->bindValue(':id', $id, PDO::PARAM_INT);
$stmt->execute();
PHP
    ]
];

