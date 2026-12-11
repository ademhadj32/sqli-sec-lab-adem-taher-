<?php
/**
 * SQLi-LAB : Moteur d'Exécution et Registre des Scénarios Pédagogiques
 */

declare(strict_types=1);

namespace SqliLab;

use PDO;
use Throwable;

class ScenarioRunner
{
    private static ?array $registry = null;

    /**
     * Charge et retourne le registre complet des 20 scénarios
     */
    public static function getRegistry(): array
    {
        if (self::$registry !== null) {
            return self::$registry;
        }

        $scenariosDir = __DIR__ . '/scenarios';
        $scenarioFiles = [
            // PARTIE 1 : INJECTIONS SQL (7 Scénarios)
            'numeric' => $scenariosDir . '/numeric.php',
            'auth' => $scenariosDir . '/auth.php',
            'union' => $scenariosDir . '/union.php',
            'errors' => $scenariosDir . '/errors.php',
            'blind_boolean' => $scenariosDir . '/blind_boolean.php',
            'blind_time' => $scenariosDir . '/blind_time.php',
            'order_by' => $scenariosDir . '/order_by.php',

            // PARTIE 2 : ERREURS DE CONFIGURATION (4 Scénarios)
            'misconfig_debug' => $scenariosDir . '/misconfig_debug.php',
            'misconfig_db_privileges' => $scenariosDir . '/misconfig_db_privileges.php',
            'misconfig_exposed_files' => $scenariosDir . '/misconfig_exposed_files.php',
            'misconfig_headers_cors' => $scenariosDir . '/misconfig_headers_cors.php',

            // PARTIE 3 : CHAÎNE LOGISTIQUE LOGICIELLE (4 Scénarios)
            'supply_chain_dep_confusion' => $scenariosDir . '/supply_chain_dep_confusion.php',
            'supply_chain_typosquatting' => $scenariosDir . '/supply_chain_typosquatting.php',
            'supply_chain_integrity_sri' => $scenariosDir . '/supply_chain_integrity_sri.php',
            'supply_chain_cicd_secrets' => $scenariosDir . '/supply_chain_cicd_secrets.php',

            // PARTIE 4 : DÉFAILLANCES CRYPTOGRAPHIQUES (5 Scénarios)
            'crypto_weak_hashing' => $scenariosDir . '/crypto_weak_hashing.php',
            'crypto_hardcoded_secrets' => $scenariosDir . '/crypto_hardcoded_secrets.php',
            'crypto_ecb_padding' => $scenariosDir . '/crypto_ecb_padding.php',
            'crypto_weak_prng' => $scenariosDir . '/crypto_weak_prng.php',
            'crypto_jwt_none' => $scenariosDir . '/crypto_jwt_none.php',
        ];

        $teachingMap = self::getTeachingRegistry();

        self::$registry = [];
        foreach ($scenarioFiles as $id => $path) {
            if (file_exists($path)) {
                $scenarioData = require $path;
                if (is_array($scenarioData)) {
                    $scenarioData['id'] = $id;
                    if (isset($teachingMap[$id])) {
                        $scenarioData['teaching'] = $teachingMap[$id];
                    }
                    self::$registry[$id] = $scenarioData;
                }
            }
        }

        return self::$registry;
    }

    /**
     * Récupère un scénario par son identifiant
     */
    public static function getScenario(string $id): ?array
    {
        $registry = self::getRegistry();
        return $registry[$id] ?? null;
    }

    /**
     * Regroupe les scénarios par parties thématiques
     */
    public static function getScenariosByPart(): array
    {
        $registry = self::getRegistry();
        $parts = [
            1 => [
                'title' => 'Partie 1 : Injections SQL (TP)',
                'badge' => '7 scénarios',
                'description' => 'Comprendre, exploiter et remédier aux vulnérabilités d\'injection SQL',
                'scenarios' => []
            ],
            2 => [
                'title' => 'Partie 2 : Security Misconfiguration',
                'badge' => '4 scénarios',
                'description' => 'Défauts de durcissement, débogage et permissions excessives',
                'scenarios' => []
            ],
            3 => [
                'title' => 'Partie 3 : Software Supply Chain Failures',
                'badge' => '4 scénarios',
                'description' => 'Confusion de dépendances, typosquatting, intégrité et secrets CI/CD',
                'scenarios' => []
            ],
            4 => [
                'title' => 'Partie 4 : Cryptographic Failures',
                'badge' => '5 scénarios',
                'description' => 'Hachages faibles, aléa prédictible, modes ECB et manipulation JWT',
                'scenarios' => []
            ],
        ];

        foreach ($registry as $scenario) {
            $part = (int)($scenario['part'] ?? 1);
            if (isset($parts[$part])) {
                $parts[$part]['scenarios'][] = $scenario;
            }
        }

        return $parts;
    }

    /**
     * Exécute un scénario donné avec les entrées utilisateur et le mode choisi
     */
    public static function run(string $scenarioId, array $inputs, string|bool $mode, bool $includeTeaching = true): array
    {
        $scenario = self::getScenario($scenarioId);
        if (!$scenario) {
            return [
                'error' => "Scénario inconnu : {$scenarioId}",
                'http_status' => 404,
                'execution_time_ms' => 0.0,
                'sql' => 'N/A',
                'php_code' => 'N/A',
                'result' => null
            ];
        }

        if (is_bool($mode)) {
            $mode = $mode ? 'corrected' : 'vulnerable';
        }
        $mode = ($mode === 'corrected' || $mode === 'secure') ? 'corrected' : 'vulnerable';

        // Tente d'obtenir la connexion PDO (SQLite autonome ou MySQL si configuré)
        $pdo = null;
        try {
            $emulatePrepares = ($mode === 'vulnerable');
            $asAdmin = !($scenarioId === 'misconfig_db_privileges' && $mode === 'corrected');
            $pdo = Database::getConnection($asAdmin, $emulatePrepares);
        } catch (Throwable $e) {
            $pdo = null;
        }

        $startTime = microtime(true);

        try {
            $executor = $scenario['sandbox']['execute'];
            $executionOutput = $executor($inputs, $mode, $pdo);

            $endTime = microtime(true);
            $executionTimeMs = round(($endTime - $startTime) * 1000, 2);

            $diffAnalysis = self::generateDiffAnalysis($inputs, $mode, $executionOutput['sql'] ?? '', $executionOutput, $scenarioId);

            $finalOutput = array_merge([
                'execution_time_ms' => $executionTimeMs,
                'mode' => $mode,
                'http_status' => 200,
                'error' => null,
                'diff_analysis' => $diffAnalysis,
                'status' => empty($executionOutput['error']) ? 'success' : 'error',
                'message' => $executionOutput['extra_info'] ?? ($executionOutput['error'] ?? 'Exécution terminée.'),
                'query' => $executionOutput['sql'] ?? '',
                'results' => is_array($executionOutput['result']) ? $executionOutput['result'] : [],
                'explanation' => $scenario['theory']['definition'] ?? '',
                'remediation' => $scenario['remediation']['why_it_works'] ?? ''
            ], $executionOutput);

            if ($includeTeaching && isset($scenario['teaching'])) {
                $finalOutput['teaching'] = self::buildTeachingData($scenarioId, $inputs, $mode, $finalOutput, $scenario);
            }

            return $finalOutput;
        } catch (Throwable $e) {
            $endTime = microtime(true);
            $executionTimeMs = round(($endTime - $startTime) * 1000, 2);

            $attemptedSql = self::inferAttemptedSql($scenarioId, $inputs, $mode);
            $diffAnalysis = self::generateDiffAnalysis($inputs, $mode, $attemptedSql, [], $scenarioId);

            $errorOutput = [
                'execution_time_ms' => $executionTimeMs,
                'mode' => $mode,
                'http_status' => 500,
                'error' => $e->getMessage(),
                'sql' => $attemptedSql,
                'php_code' => $scenario['teaching']['vuln_code'] ?? 'N/A',
                'result' => null,
                'exception_trace' => ($mode === 'vulnerable') ? $e->getTraceAsString() : null,
                'diff_analysis' => $diffAnalysis,
                'status' => 'error',
                'message' => "Exception : " . $e->getMessage(),
                'query' => $attemptedSql,
                'results' => [],
                'explanation' => $scenario['theory']['definition'] ?? ("Erreur d'exécution : " . $e->getMessage()),
                'remediation' => $scenario['remediation']['why_it_works'] ?? "Consultez la trace et le code source de remédiation."
            ];

            if ($includeTeaching && isset($scenario['teaching'])) {
                $errorOutput['teaching'] = self::buildTeachingData($scenarioId, $inputs, $mode, $errorOutput, $scenario);
            }

            return $errorOutput;
        }
    }

    /**
     * Analyse dynamique des différences et surbrillance colorée de l'attaque
     */
    public static function generateDiffAnalysis(array $inputs, string $mode, string $sql, array $executionOutput, string $scenarioId): array
    {
        $rawValues = [];
        foreach ($inputs as $k => $v) {
            if ($k !== 'mode') {
                $rawValues[$k] = is_string($v) ? $v : json_encode($v);
            }
        }

        $sqlEscaped = htmlspecialchars($sql);
        $injectedFound = [];
        $isAttack = false;

        $attackTokens = ["'", "OR", "1=1", "UNION", "SELECT", "--", "SLEEP", "extractvalue", "CASE", ".env", ".git", "none", "9.9.9", "printenv", "md5", "ECB", "uniqid", "LOAD_FILE"];

        foreach ($rawValues as $val) {
            if ($val === '') continue;
            foreach ($attackTokens as $tok) {
                if (stripos($val, $tok) !== false) {
                    $isAttack = true;
                    $injectedFound[] = $val;
                    break;
                }
            }
        }

        if ($mode === 'vulnerable') {
            foreach ($rawValues as $val) {
                if ($val !== '') {
                    $valEsc = htmlspecialchars($val);
                    if (str_contains($sqlEscaped, $valEsc)) {
                        $sqlEscaped = str_replace(
                            $valEsc,
                            '<mark class="diff-mark injected" title="Charge utile injectée (altère la syntaxe)">' . $valEsc . '</mark>',
                            $sqlEscaped
                        );
                    }
                }
            }

            if ($isAttack) {
                $whatChanged = "L'entrée utilisateur s'est insinuée dans la structure SQL : les délimiteurs ou opérateurs saisis ont modifié la logique d'exécution compilée.";
                $verdict = "🚨 SYNTAXE DÉTOURNÉE (Charge injectée active)";
                $verdictClass = "verdict-vuln";
            } else {
                $whatChanged = "Interpolation directe sans protection préparée. Les caractères de contrôle éventuels modifieront la requête.";
                $verdict = "⚠️ INTERPOLATION NON PROTÉGÉE";
                $verdictClass = "verdict-warn";
            }
        } else {
            $sqlEscaped = preg_replace(
                '/(:[a-zA-Z0-9_]+)/',
                '<mark class="diff-mark secured" title="Paramètre lié PDO (séparé du code)">$1</mark>',
                $sqlEscaped
            );
            $sqlEscaped = preg_replace(
                '/(\[Param[^\]]+\])/',
                '<mark class="diff-mark param-meta">$1</mark>',
                $sqlEscaped
            );

            $whatChanged = "Séparation hermétique code/données : L'entrée est liée via un marqueur de paramètre PDO, filtrée par liste blanche stricte ou rejetée en amont.";
            $verdict = "🛡️ DONNÉE SÉPARÉE DU CODE (Exécution sécurisée)";
            $verdictClass = "verdict-corr";
        }

        return [
            'sql_highlighted' => $sqlEscaped,
            'is_attack_detected' => $isAttack,
            'injected_samples' => array_values(array_unique($injectedFound)),
            'what_changed' => $whatChanged,
            'verdict' => $verdict,
            'verdict_class' => $verdictClass,
            'raw_inputs' => $rawValues
        ];
    }

    /**
     * Registre pédagogique ("teaching") complet des 20 scénarios (4 Pôles OWASP)
     */
    public static function getTeachingRegistry(): array
    {
        return array_merge(
            self::getPole1Teaching(),
            self::getPole2Teaching(),
            self::getPole3Teaching(),
            self::getPole4Teaching()
        );
    }

    /**
     * PÔLE 1 : Injections SQL (7 scénarios)
     */
    private static function getPole1Teaching(): array
    {
        return [
            'numeric' => [
                'intent' => "Le développeur voulait afficher la fiche d'un seul étudiant en récupérant son numéro identifiant (`id`) depuis l'URL (`?id=1`).",
                'payload_breakdown' => [
                    ['token' => '1', 'effect' => "Complète la condition légitime `WHERE id = 1` (sélectionne le 1er étudiant)."],
                    ['token' => 'OR', 'effect' => "Opérateur logique OU : si la partie gauche OU la partie droite est vraie, la ligne est retournée."],
                    ['token' => '1=1', 'effect' => "Tautologie toujours vraie : force la clause `WHERE` à accepter absolument toutes les lignes de la table `students`."],
                ],
                'cia' => [
                    'c' => true, 'i' => true, 'a' => true,
                    'details' => [
                        'c' => "Confidentialité : fuite de tous les étudiants (noms, emails, filières) au lieu d'un seul.",
                        'i' => "Intégrité : risque d'altération si le SGBD autorise les requêtes empilées ou sous-requêtes.",
                        'a' => "Disponibilité : extraction massive pouvant ralentir ou saturer la base de données.",
                    ],
                ],
                'blacklist_note' => "Une liste noire bloquant `OR` ou `=` est inutile : un attaquant contourne facilement avec `oR`, des commentaires (`1/**/OR/**/1=1`), l'opérateur `||` ou une comparaison équivalente (`2>1`).",
                'fix_explanation' => "Deux verrous complémentaires protègent le code : (1) `filter_var(..., FILTER_VALIDATE_INT)` vérifie avant même de toucher à la BDD que `id` est un entier positif strict (sinon HTTP 400). (2) `prepare()` fige la structure SQL et `bindValue(':id', ..., PDO::PARAM_INT)` envoie la valeur séparément : elle ne peut jamais devenir du code SQL.",
                'vuln_code' => <<<'PHP'
$id = $_GET['id'] ?? '';
// ❌ Danger : concaténation directe sans guillemets ni validation
$sql = "SELECT * FROM students WHERE id = $id";
$result = $pdo->query($sql);
$students = $result->fetchAll(PDO::FETCH_ASSOC);
PHP,
                'fix_code' => <<<'PHP'
$id = filter_var($_GET['id'] ?? '', FILTER_VALIDATE_INT);
if ($id === false || $id === null || $id < 1) {
    http_response_code(400);
    exit('Identifiant invalide : entier positif requis.');
}
// ✅ Sécurisé : requête préparée + typage strict PDO::PARAM_INT
$stmt = $pdo->prepare('SELECT * FROM students WHERE id = :id');
$stmt->bindValue(':id', $id, PDO::PARAM_INT);
$stmt->execute();
$students = $stmt->fetchAll(PDO::FETCH_ASSOC);
PHP,
                'takeaway' => "Même sans guillemets autour d'un nombre, il faut toujours valider l'entier (`FILTER_VALIDATE_INT`) et utiliser une requête préparée (`PDO::PARAM_INT`).",
                'quiz' => [
                    'question' => "Pourquoi `1 OR 1=1` fonctionne-t-il sur `SELECT * FROM students WHERE id = \$id` même si on ajoute `htmlspecialchars(\$id)` ?",
                    'options' => [
                        "Parce que `htmlspecialchars()` échappe le HTML (`<`, `>`), pas les opérateurs SQL (`OR`, `=`) ni les chiffres.",
                        "Parce que PDO ignore automatiquement `htmlspecialchars()`.",
                        "Parce que `1=1` est chiffré en Base64 par le navigateur.",
                        "Parce que MySQL et SQLite exécutent `OR` uniquement en HTML.",
                    ],
                    'answer' => 0,
                    'explanation' => "`htmlspecialchars()` protège contre les failles XSS dans le navigateur, jamais contre l'injection SQL. Ici, `1 OR 1=1` ne contient aucun caractère HTML spécial : seule la séparation code/données (`prepare` + `PARAM_INT`) protège la requête SQL.",
                ],
            ],

            'auth' => [
                'intent' => "Le développeur voulait vérifier le nom d'utilisateur et le mot de passe saisis dans le formulaire de connexion pour authentifier le compte.",
                'payload_breakdown' => [
                    ['token' => "'", 'effect' => "Ferme prématurément la chaîne `username = ''` dans la requête SQL."],
                    ['token' => "OR '1'='1'", 'effect' => "Tautologie toujours vraie : la condition globale devient VRAIE pour le 1er compte de la table (`admin`)."],
                    ['token' => "-- ", 'effect' => "Commentaire SQL (avec espace final) qui ignore complètement la suite `AND password_plain = '...'`."],
                ],
                'cia' => [
                    'c' => true, 'i' => true, 'a' => true,
                    'details' => [
                        'c' => "Confidentialité : connexion directe sur le compte `admin` et accès à toutes les données privées.",
                        'i' => "Intégrité : usurpation totale d'identité permettant de modifier ou supprimer des enregistrements.",
                        'a' => "Disponibilité : un attaquant connecté en admin peut verrouiller ou supprimer les comptes légitimes.",
                    ],
                ],
                'blacklist_note' => "Supprimer `--` ou bloquer `OR` échoue : l'attaquant utilise `#` (MySQL), `/**/`, `' OR 1=1 LIMIT 1;--`, ou des chaînes comme `'='` qui restent valides en SQL.",
                'fix_explanation' => "La requête préparée (`prepare` + `bindValue`) cherche uniquement le `username` comme une chaîne littérale exacte (les apostrophes injectées ne peuvent pas modifier la syntaxe SQL). Ensuite, `password_verify()` compare le mot de passe saisi avec l'empreinte `bcrypt` stockée en base (jamais en clair).",
                'vuln_code' => <<<'PHP'
$username = $_POST['username'] ?? '';
$password = $_POST['password'] ?? '';
// ❌ Danger : interpolation directe + mot de passe en clair
$sql = "SELECT id, username, role, email FROM users WHERE username = '$username' AND password_plain = '$password'";
$user = $pdo->query($sql)->fetch(PDO::FETCH_ASSOC);
PHP,
                'fix_code' => <<<'PHP'
$username = trim((string) ($_POST['username'] ?? ''));
$password = (string) ($_POST['password'] ?? '');
// ✅ Sécurisé : requête préparée sur username + vérification bcrypt
$stmt = $pdo->prepare('SELECT id, username, password_hash, role, email FROM users WHERE username = :username');
$stmt->bindValue(':username', $username, PDO::PARAM_STR);
$stmt->execute();
$user = $stmt->fetch(PDO::FETCH_ASSOC);
if ($user && password_verify($password, $user['password_hash'])) {
    session_regenerate_id(true);
}
PHP,
                'takeaway' => "Séparez la recherche du compte par requête préparée (`PDO::PARAM_STR`) et la vérification du mot de passe via `password_verify()` sur un hash `bcrypt`/`Argon2id`.",
                'quiz' => [
                    'question' => "Dans `' OR '1'='1' -- `, à quoi sert exactement la séquence `-- ` à la fin du payload ?",
                    'options' => [
                        "À transformer la vérification `AND password_plain = '...'` en commentaire SQL ignoré.",
                        "À hacher le mot de passe en MD5 automatiquement.",
                        "À créer un nouvel utilisateur administrateur.",
                        "À fermer la connexion PDO proprement.",
                    ],
                    'answer' => 0,
                    'explanation' => "Tout ce qui suit `-- ` (deux tirets + espace) sur la ligne est ignoré par le parseur SQL, ce qui supprime la vérification du mot de passe.",
                ],
            ],

            'union' => [
                'intent' => "Le développeur voulait lister les produits d'une catégorie donnée (`id`, `name`, `price`) selon `category_id`.",
                'payload_breakdown' => [
                    ['token' => '-1', 'effect' => "Identifiant de catégorie inexistant : la 1re requête `products` ne renvoie aucune ligne."],
                    ['token' => 'UNION SELECT', 'effect' => "Fusionne le résultat avec une 2e requête choisie par l'attaquant (avec exactement 3 colonnes)."],
                    ['token' => 'id, username, email FROM users', 'effect' => "Exfiltre les comptes de la table `users` dans les colonnes prévues pour les produits."],
                    ['token' => '-- ', 'effect' => "Commente tout éventuel reste de clause SQL après l'injection."],
                ],
                'cia' => [
                    'c' => true, 'i' => false, 'a' => false,
                    'details' => [
                        'c' => "Confidentialité : lecture non autorisée d'autres tables sensibles (`users`, `api_tokens`).",
                        'i' => "Intégrité : `UNION` sert principalement à la lecture de données (impact faible).",
                        'a' => "Disponibilité : impact faible sauf extraction massive sur de très grandes tables.",
                    ],
                ],
                'blacklist_note' => "Bloquer les mots `UNION` ou `SELECT` en majuscules est contourné immédiatement par `uNiOn SeLeCt`, des commentaires `UN/**/ION` ou des requêtes imbriquées.",
                'fix_explanation' => "Comme `category_id` est un entier positif, `filter_var(..., FILTER_VALIDATE_INT)` rejette immédiatement toute chaîne contenant `UNION SELECT` (HTTP 400). De plus, la requête préparée (`PDO::PARAM_INT`) rend impossible l'ajout de nouveaux mots-clés SQL.",
                'vuln_code' => <<<'PHP'
$categoryId = $_GET['category_id'] ?? '1';
// ❌ Danger : concaténation directe dans la requête SELECT
$sql = "SELECT id, name, price FROM products WHERE category_id = " . $categoryId;
$products = $pdo->query($sql)->fetchAll(PDO::FETCH_ASSOC);
PHP,
                'fix_code' => <<<'PHP'
$categoryId = filter_var($_GET['category_id'] ?? '', FILTER_VALIDATE_INT);
if ($categoryId === false || $categoryId === null || $categoryId < 1) {
    http_response_code(400);
    exit('Catégorie invalide.');
}
// ✅ Sécurisé : typage entier + requête préparée PDO
$stmt = $pdo->prepare('SELECT id, name, price FROM products WHERE category_id = :cat_id');
$stmt->bindValue(':cat_id', $categoryId, PDO::PARAM_INT);
$stmt->execute();
$products = $stmt->fetchAll(PDO::FETCH_ASSOC);
PHP,
                'takeaway' => "Pour bloquer une injection `UNION`, validez le type attendu (`FILTER_VALIDATE_INT`) et liez toujours le paramètre via `prepare()` + `bindValue()`.",
                'quiz' => [
                    'question' => "Quelle règle stricte le SGBD impose-t-il pour qu'une injection `UNION SELECT` fonctionne ?",
                    'options' => [
                        "Les deux requêtes `SELECT` doivent retourner exactement le même nombre de colonnes.",
                        "Les deux tables doivent porter le même nom.",
                        "Le serveur doit utiliser obligatoirement HTTPS.",
                        "Le mot-clé `UNION` doit être écrit en minuscules.",
                    ],
                    'answer' => 0,
                    'explanation' => "Le SGBD fusionne les lignes dans une même grille : si la requête d'origine sélectionne 3 colonnes (`id, name, price`), le `UNION SELECT` injecté doit aussi fournir 3 colonnes.",
                ],
            ],

            'errors' => [
                'intent' => "Le développeur voulait rechercher des produits contenant le mot-clé saisi par l'utilisateur via `LIKE '%\$search%'`.",
                'payload_breakdown' => [
                    ['token' => "'", 'effect' => "Rompt la chaîne SQL entourée d'apostrophes et provoque une erreur de syntaxe."],
                    ['token' => 'extractvalue(1, concat(...))', 'effect' => "Sous MySQL, force une erreur XML contenant le résultat d'une sous-requête (`@@version`, `user()`)."],
                    ['token' => '-- ', 'effect' => "Commente la fin `'%'` d'origine pour éviter une seconde erreur de syntaxe."],
                ],
                'cia' => [
                    'c' => true, 'i' => false, 'a' => true,
                    'details' => [
                        'c' => "Confidentialité : les exceptions PDO exposent le moteur BDD, la requête SQL et les chemins fichiers.",
                        'i' => "Intégrité : permet surtout de cartographier la base avant d'autres attaques.",
                        'a' => "Disponibilité : erreurs fatales répétées (HTTP 500) dégradant le service.",
                    ],
                ],
                'blacklist_note' => "Désactiver uniquement l'affichage des erreurs (`display_errors=Off`) ne supprime pas l'injection SQL : l'attaquant bascule vers des attaques aveugles (Blind Boolean / Blind Time).",
                'fix_explanation' => "La requête préparée (`LIKE :search` avec `PDO::PARAM_STR`) traite les apostrophes et fonctions comme du texte ordinaire inoffensif. En plus, le bloc `try/catch` enregistre les détails dans `error_log()` côté serveur et n'affiche qu'un numéro d'incident neutre.",
                'vuln_code' => <<<'PHP'
$search = $_GET['search'] ?? '';
try {
    // ❌ Danger : concaténation directe dans LIKE
    $sql = "SELECT id, name, price FROM products WHERE name LIKE '%$search%'";
    $products = $pdo->query($sql)->fetchAll(PDO::FETCH_ASSOC);
} catch (PDOException $e) {
    // ❌ Fuite d'erreur technique vers le navigateur
    echo $e->getMessage() . ' in ' . $e->getFile();
}
PHP,
                'fix_code' => <<<'PHP'
$search = trim((string) ($_GET['search'] ?? ''));
try {
    // ✅ Sécurisé : paramètre lié même pour LIKE
    $stmt = $pdo->prepare('SELECT id, name, price FROM products WHERE name LIKE :search');
    $stmt->bindValue(':search', '%' . $search . '%', PDO::PARAM_STR);
    $stmt->execute();
    $products = $stmt->fetchAll(PDO::FETCH_ASSOC);
} catch (PDOException $e) {
    $ref = bin2hex(random_bytes(8));
    error_log("[INCIDENT $ref] " . $e->getMessage());
    echo "Erreur temporaire. Référence : $ref";
}
PHP,
                'takeaway' => "Ne montrez jamais les exceptions SQL brutes à l'utilisateur (journalisez côté serveur) et utilisez toujours des requêtes préparées, y compris avec `LIKE`.",
                'quiz' => [
                    'question' => "Si un développeur masque les messages d'erreur (`display_errors = Off`) sans utiliser de requêtes préparées, l'application est-elle sécurisée ?",
                    'options' => [
                        "Non : la faille SQL reste active et exploitable en Blind SQLi (booléenne ou temporelle).",
                        "Oui : sans message d'erreur, aucune requête injectée ne peut s'exécuter.",
                        "Oui, à condition d'utiliser `GET` au lieu de `POST`.",
                        "Oui, car PHP bloque automatiquement les apostrophes.",
                    ],
                    'answer' => 0,
                    'explanation' => "Masquer l'erreur enlève seulement le retour visuel : le moteur SQL continue d'exécuter le code injecté, exploitable via des tests Vrai/Faux ou `SLEEP()`.",
                ],
            ],

            'blind_boolean' => [
                'intent' => "Le développeur voulait vérifier si un produit existe et renvoyer uniquement un statut discret (`Produit trouvé` vs `Produit introuvable`).",
                'payload_breakdown' => [
                    ['token' => '1', 'effect' => "Sélectionne le produit #1 (existant)."],
                    ['token' => 'AND', 'effect' => "Exige que la condition injectée à droite soit aussi vraie pour renvoyer le produit."],
                    ['token' => "SUBSTRING(DATABASE(),1,1)='s'", 'effect' => "Teste si la 1re lettre du nom de la base (`sqli_lab`) vaut `'s'` : HTTP 200 si VRAI, HTTP 404 si FAUX."],
                ],
                'cia' => [
                    'c' => true, 'i' => false, 'a' => true,
                    'details' => [
                        'c' => "Confidentialité : extraction caractère par caractère des noms de base, tables et mots de passe.",
                        'i' => "Intégrité : attaque orientée lecture par inférence.",
                        'a' => "Disponibilité : milliers de requêtes automatisées (sqlmap) pouvant charger le serveur.",
                    ],
                ],
                'blacklist_note' => "Bloquer `SUBSTRING` est contourné par `SUBSTR()`, `MID()`, `LEFT()`, `RIGHT()` ou `LIKE 's%'`.",
                'fix_explanation' => "La validation stricte `FILTER_VALIDATE_INT` rejette toute expression logique (`AND ...`) avant la BDD, et `prepare()` + `PDO::PARAM_INT` empêche toute évaluation de fonction SQL injectée.",
                'vuln_code' => <<<'PHP'
$id = $_GET['id'] ?? '';
// ❌ Danger : l'attaquant pose des questions Vrai/Faux via AND ...
$sql = "SELECT id FROM products WHERE id = $id";
$found = $pdo->query($sql)->fetch();
echo $found ? "Produit trouvé" : "Produit introuvable";
PHP,
                'fix_code' => <<<'PHP'
$id = filter_var($_GET['id'] ?? '', FILTER_VALIDATE_INT);
if ($id === false || $id === null || $id < 1) {
    http_response_code(400);
    exit('Identifiant invalide.');
}
// ✅ Sécurisé : seul un entier strict est lié à :id
$stmt = $pdo->prepare('SELECT id FROM products WHERE id = :id');
$stmt->bindValue(':id', $id, PDO::PARAM_INT);
$stmt->execute();
$found = $stmt->fetch();
PHP,
                'takeaway' => "Même sans afficher aucune donnée ni erreur, une différence de réponse (200 vs 404, Trouvé vs Introuvable) permet à un attaquant d'extraire toute la base.",
                'quiz' => [
                    'question' => "Dans une Blind SQLi booléenne, comment l'attaquant devine-t-il un secret sans rien voir s'afficher ?",
                    'options' => [
                        "En comparant les deux réponses possibles (ex. « Trouvé » vs « Introuvable » ou code 200 vs 404) lettre par lettre.",
                        "En lisant directement le fichier `php.ini` via CSS.",
                        "En forçant le navigateur à afficher une alerte JavaScript.",
                        "En redémarrant le serveur MySQL après chaque requête.",
                    ],
                    'answer' => 0,
                    'explanation' => "Chaque réponse binaire (Vrai/Faux) révèle 1 bit ou 1 caractère testé, ce qui permet de reconstruire tout un mot de passe automatiquement.",
                ],
            ],

            'blind_time' => [
                'intent' => "Le développeur voulait effectuer une vérification en base et renvoyer toujours la même réponse neutre (HTTP 200) pour ne rien divulguer.",
                'payload_breakdown' => [
                    ['token' => '1 AND', 'effect' => "Évalue le produit #1 puis exécute obligatoirement l'expression temporelle suivante."],
                    ['token' => 'SLEEP(2)', 'effect' => "Met volontairement le serveur en pause pendant 2 secondes (~2000 ms)."],
                    ['token' => "IF(SUBSTRING(DATABASE(),1,1)='s', SLEEP(2), 0)", 'effect' => "Ne déclenche la pause de 2s QUE si la condition testée est vraie : le chronomètre devient un canal de fuite."],
                ],
                'cia' => [
                    'c' => true, 'i' => false, 'a' => true,
                    'details' => [
                        'c' => "Confidentialité : déduction des données par mesure du temps de réponse en millisecondes.",
                        'i' => "Intégrité : pas d'écriture directe, mais lecture complète possible.",
                        'a' => "Disponibilité : des `SLEEP()` répétés saturent les workers PHP/BDD (déni de service).",
                    ],
                ],
                'blacklist_note' => "Filtrer `SLEEP(` ne suffit pas : sous MySQL l'attaquant utilise `BENCHMARK(5000000, SHA1('a'))` ou des jointures lourdes pour créer le même retard.",
                'fix_explanation' => "`FILTER_VALIDATE_INT` rejette immédiatement toute saisie qui n'est pas un entier strict (temps ~0 ms, HTTP 400), et la requête préparée empêche toute exécution de fonction `SLEEP()`.",
                'vuln_code' => <<<'PHP'
$id = $_GET['id'] ?? '';
// ❌ Danger : même avec une réponse fixe, SLEEP() s'exécute !
$sql = "SELECT id, name FROM products WHERE id = $id";
$pdo->query($sql);
echo "Traitement effectué avec succès.";
PHP,
                'fix_code' => <<<'PHP'
$id = filter_var($_GET['id'] ?? '', FILTER_VALIDATE_INT);
if ($id === false || $id === null || $id < 1) {
    http_response_code(400);
    exit('Identifiant invalide.');
}
// ✅ Sécurisé : aucune fonction SQL injectée ne peut s'exécuter
$stmt = $pdo->prepare('SELECT id, name FROM products WHERE id = :id');
$stmt->bindValue(':id', $id, PDO::PARAM_INT);
$stmt->execute();
PHP,
                'takeaway' => "Ne pas afficher de résultat ne protège pas : si le temps de réponse varie selon une condition SQL (`SLEEP`), l'attaquant lit la base au chronomètre.",
                'quiz' => [
                    'question' => "Pourquoi une Blind SQLi temporelle (`SLEEP`) menace-t-elle aussi la Disponibilité (A du modèle CIA) ?",
                    'options' => [
                        "Parce que des pauses simultanées bloquent les connexions et threads du serveur web/BDD jusqu'au déni de service.",
                        "Parce que `SLEEP()` supprime la table `products`.",
                        "Parce que `SLEEP()` désactive le pare-feu Windows.",
                        "Parce qu'elle vide le cache navigateur de l'utilisateur.",
                    ],
                    'answer' => 0,
                    'explanation' => "Chaque requête `SLEEP()` monopolise un worker PHP et une connexion BDD pendant plusieurs secondes, ce qui permet de saturer le serveur très facilement.",
                ],
            ],

            'order_by' => [
                'intent' => "Le développeur voulait laisser l'utilisateur choisir la colonne de tri (`name`, `price`, `stock`) et le sens (`ASC` ou `DESC`).",
                'payload_breakdown' => [
                    ['token' => 'CASE WHEN (...)', 'effect' => "Condition SQL injectée directement dans la clause `ORDER BY`."],
                    ['token' => "SUBSTRING(DATABASE(),1,1)='s'", 'effect' => "Teste la 1re lettre du nom de la base de données."],
                    ['token' => 'THEN name ELSE price END', 'effect' => "Trie par `name` si VRAI, ou par `price` si FAUX : l'ordre des produits trahit la réponse."],
                ],
                'cia' => [
                    'c' => true, 'i' => false, 'a' => true,
                    'details' => [
                        'c' => "Confidentialité : inférence aveugle de données d'après l'ordre de tri retourné.",
                        'i' => "Intégrité : pas de modification directe des lignes.",
                        'a' => "Disponibilité : tris complexes coûteux en CPU/disque.",
                    ],
                ],
                'blacklist_note' => "Attention piège classique : PDO `prepare()` NE PEUT PAS lier un nom de colonne ou `ASC`/`DESC` avec `:sort` ! Une liste noire échoue aussi face aux expressions ou numéros de colonnes.",
                'fix_explanation' => "La seule parade sûre pour un identifiant SQL (colonne ou table) est une **liste blanche stricte** (`\$allowedColumns[\$sort] ?? 'name'`) et un choix binaire strict pour `ASC`/`DESC`. L'entrée utilisateur n'entre jamais directement dans la requête SQL.",
                'vuln_code' => <<<'PHP'
$sort = $_GET['sort'] ?? 'name';
$dir  = $_GET['dir'] ?? 'ASC';
// ❌ Danger : PDO ne peut pas paramétrer ORDER BY, concaténation vulnérable
$sql = "SELECT id, name, price, stock FROM products ORDER BY $sort $dir";
$products = $pdo->query($sql)->fetchAll(PDO::FETCH_ASSOC);
PHP,
                'fix_code' => <<<'PHP'
$allowedColumns = ['id' => 'id', 'name' => 'name', 'price' => 'price', 'stock' => 'stock'];
$sortInput = (string) ($_GET['sort'] ?? 'name');
$dirInput  = strtoupper(trim((string) ($_GET['dir'] ?? 'ASC')));
// ✅ Sécurisé : mappage strict par liste blanche côté serveur
$safeCol = $allowedColumns[$sortInput] ?? 'name';
$safeDir = ($dirInput === 'DESC') ? 'DESC' : 'ASC';
$sql = "SELECT id, name, price, stock FROM products ORDER BY {$safeCol} {$safeDir}";
$products = $pdo->query($sql)->fetchAll(PDO::FETCH_ASSOC);
PHP,
                'takeaway' => "PDO ne permet pas de lier des noms de colonnes ni `ASC`/`DESC` : sécurisez `ORDER BY` avec une liste blanche stricte en dur côté serveur.",
                'quiz' => [
                    'question' => "Que se passe-t-il si vous écrivez `ORDER BY :col` avec `\$stmt->bindValue(':col', 'price')` ?",
                    'options' => [
                        "Le SGBD trie par la chaîne constante `'price'` (ou échoue), car PDO ne lie que des valeurs littérales, jamais des noms de colonnes.",
                        "Le SGBD trie automatiquement par la colonne `price` en toute sécurité.",
                        "PDO convertit `:col` en liste blanche automatique.",
                        "Le tri devient toujours décroissant (`DESC`).",
                    ],
                    'answer' => 0,
                    'explanation' => "Les paramètres liés (`:col`) représentent uniquement des valeurs scalaires (`'price'`), pas des identifiants SQL. Il faut donc obligatoirement valider la colonne via une liste blanche.",
                ],
            ],
        ];
    }

    /**
     * PÔLE 2 : Erreurs de Configuration / Security Misconfiguration (4 scénarios)
     */
    private static function getPole2Teaching(): array
    {
        return [
            'misconfig_debug' => [
                'intent' => "Le développeur voulait afficher des détails techniques pendant le développement (`debug=1`) pour diagnostiquer rapidement les bugs.",
                'payload_breakdown' => [
                    ['token' => 'trigger_fatal_exception', 'effect' => "Provoque volontairement une exception serveur pour déclencher le gestionnaire d'erreurs."],
                    ['token' => 'debug=1', 'effect' => "Active la sortie détaillée : affiche la stack trace, les chemins fichiers et les variables d'environnement (`DB_PASS`, `JWT_SECRET`)."],
                ],
                'cia' => [
                    'c' => true, 'i' => false, 'a' => false,
                    'details' => [
                        'c' => "Confidentialité : fuite critique de mots de passe BDD, clés JWT et arborescence serveur.",
                        'i' => "Intégrité : pas de modification directe, mais facilite des attaques ciblées.",
                        'a' => "Disponibilité : impact faible.",
                    ],
                ],
                'blacklist_note' => "Filtrer quelques mots dans les messages d'erreur (`password`) ne suffit pas : les stack traces fuient des chemins, noms de variables, versions PHP et requêtes SQL.",
                'fix_explanation' => "En production, `display_errors` doit être à `0` (`Off`). Un gestionnaire d'exceptions global (`set_exception_handler`) génère un identifiant d'incident aléatoire, journalise la trace complète dans un fichier privé (`error_log`), et ne renvoie au client qu'un message générique neutre.",
                'vuln_code' => <<<'PHP'
// ❌ Danger : debug actif en production
ini_set('display_errors', '1');
error_reporting(E_ALL);
if ($debug === '1') {
    echo json_encode(['trace' => $e->getTraceAsString(), 'env' => $_ENV]);
}
PHP,
                'fix_code' => <<<'PHP'
// ✅ Sécurisé : erreurs masquées au public, journalisées en interne
ini_set('display_errors', '0');
$incidentId = bin2hex(random_bytes(8));
error_log("[INCIDENT {$incidentId}] " . $e->getMessage());
http_response_code(500);
echo json_encode(['error' => 'Erreur interne.', 'reference' => $incidentId]);
PHP,
                'takeaway' => "Désactivez toujours `display_errors` en production : journalisez les détails en privé et n'affichez qu'une référence d'incident opaque.",
                'quiz' => [
                    'question' => "Que faut-il renvoyer au navigateur lorsqu'une exception grave survient en production ?",
                    'options' => [
                        "Un message générique avec un identifiant d'incident opaque, tout en écrivant la trace dans les logs privés.",
                        "La stack trace complète et `\$_ENV` pour que l'utilisateur aide au support.",
                        "Le contenu du fichier `.env` pour vérifier la config.",
                        "Une alerte contenant la requête SQL brute.",
                    ],
                    'answer' => 0,
                    'explanation' => "L'identifiant d'incident permet au support de retrouver l'erreur dans `error_log` sans jamais exposer la stack trace ni les secrets aux attaquants.",
                ],
            ],

            'misconfig_db_privileges' => [
                'intent' => "Le développeur voulait connecter l'application web à la base de données pour lire le catalogue `products`.",
                'payload_breakdown' => [
                    ['token' => 'SELECT ... FROM information_schema.user_privileges', 'effect' => "Interroge les métadonnées globales du SGBD pour lister les privilèges du compte connecté."],
                    ['token' => "LOAD_FILE('/etc/passwd')", 'effect' => "Tente de lire un fichier système du serveur via le privilège `FILE` du compte `root`."],
                ],
                'cia' => [
                    'c' => true, 'i' => true, 'a' => true,
                    'details' => [
                        'c' => "Confidentialité : lecture des métadonnées et fichiers système si `FILE` est actif.",
                        'i' => "Intégrité : un compte `root` peut modifier d'autres bases ou écrire un webshell (`INTO OUTFILE`).",
                        'a' => "Disponibilité : un compte sur-privilégié peut exécuter `DROP DATABASE`.",
                    ],
                ],
                'blacklist_note' => "Interdire les mots `LOAD_FILE` ou `DROP` en PHP est une rustine fragile : le SGBD lui-même doit refuser ces opérations via ses droits utilisateurs (`GRANT`).",
                'fix_explanation' => "Le principe du **moindre privilège** impose de créer un compte applicatif dédié (`sqli_app_user`) n'ayant que `SELECT, INSERT, UPDATE` sur la seule base `sqli_lab.*`. Sans droits `FILE`, `SUPER`, `DROP` ni accès à `information_schema` global, même une faille SQLi est fortement contenue.",
                'vuln_code' => <<<'PHP'
// ❌ Danger : l'application web utilise le compte administrateur root
$pdo = new PDO("mysql:host=db;dbname=sqli_lab", "root", "root_secure_pass_2026");
$rows = $pdo->query($query)->fetchAll(PDO::FETCH_ASSOC);
PHP,
                'fix_code' => <<<'PHP'
// ✅ Sécurisé : compte dédié à moindre privilège (SELECT, INSERT, UPDATE sur sqli_lab.*)
$pdo = new PDO("mysql:host=db;dbname=sqli_lab", "sqli_app_user", "app_user_secure_pass_2026");
// Toute requête hors périmètre (LOAD_FILE, DROP, mysql.*) est refusée par le SGBD
$rows = $pdo->query($query)->fetchAll(PDO::FETCH_ASSOC);
PHP,
                'takeaway' => "Ne connectez jamais une application web en `root` : appliquez le moindre privilège au niveau du SGBD (`sqli_app_user`).",
                'quiz' => [
                    'question' => "Quel est l'intérêt principal d'utiliser `sqli_app_user` (droits limités) au lieu de `root` ?",
                    'options' => [
                        "Limiter l'impact d'une éventuelle faille SQLi : pas de `FILE`, pas de `DROP`, pas d'accès aux autres bases.",
                        "Accélérer la vitesse du réseau Wi-Fi.",
                        "Remplacer les requêtes préparées PDO.",
                        "Chiffrer automatiquement les mots de passe en MD5.",
                    ],
                    'answer' => 0,
                    'explanation' => "Le moindre privilège est une défense en profondeur : même si une requête est détournée, le SGBD bloque les commandes administratives et lectures de fichiers.",
                ],
            ],

            'misconfig_exposed_files' => [
                'intent' => "Le développeur voulait servir les fichiers statiques du site (`assets/style.css`) depuis le serveur web.",
                'payload_breakdown' => [
                    ['token' => '.env', 'effect' => "Demande le fichier d'environnement contenant clés API, mots de passe BDD et secrets JWT."],
                    ['token' => '.git/config', 'effect' => "Accède aux métadonnées Git pouvant permettre de reconstituer tout le code source."],
                    ['token' => 'database/', 'effect' => "Exploite l'absence de fichier `index` pour lister le contenu du dossier (Directory Listing)."],
                ],
                'cia' => [
                    'c' => true, 'i' => true, 'a' => false,
                    'details' => [
                        'c' => "Confidentialité : exposition directe des secrets (`.env`), du code source (`.git`) ou des sauvegardes.",
                        'i' => "Intégrité : les clés volées permettent d'usurper des sessions ou d'accéder aux APIs.",
                        'a' => "Disponibilité : faible impact direct.",
                    ],
                ],
                'blacklist_note' => "Bloquer uniquement `.env` par nom oublie `.env.bak`, `.env.prod`, `.git/HEAD`, `composer.json` ou `database/init.sql`.",
                'fix_explanation' => "La vraie parade consiste à placer le `DocumentRoot` du serveur web uniquement sur le sous-dossier `public/` (ainsi `.env`, `src/` et `database/` sont hors racine web), à désactiver le Directory Listing (`Options -Indexes`), et à bloquer tout fichier commençant par un point (`^\\.`) en `403 Forbidden`.",
                'vuln_code' => <<<'PHP'
// ❌ Danger : DocumentRoot à la racine du projet + lecture directe sans filtre
$filePath = __DIR__ . '/../' . ltrim($targetFile, '/');
readfile($filePath); // Expose .env, .git/config, database/
PHP,
                'fix_code' => <<<'PHP'
// ✅ Sécurisé : DocumentRoot limité à public/ + blocage fichiers cachés (403)
$publicRoot = realpath(__DIR__ . '/public');
if (str_starts_with(basename($targetFile), '.') || is_dir($resolved)) {
    http_response_code(403);
    exit('Accès interdit (403 Forbidden).');
}
PHP,
                'takeaway' => "Placez uniquement les fichiers publics dans `public/` (DocumentRoot), désactivez le Directory Listing et bloquez les fichiers cachés (`.env`, `.git`).",
                'quiz' => [
                    'question' => "Quelle configuration serveur empêche structurellement l'accès web à `.env`, `src/` et `database/` ?",
                    'options' => [
                        "Pointer `DocumentRoot` vers le dossier `public/` uniquement et bloquer les dotfiles (`403`) + `Options -Indexes`.",
                        "Renommer `.env` en `secrets.txt` dans `public/`.",
                        "Mettre un mot de passe dans `style.css`.",
                        "Utiliser la méthode HTTP `POST` pour charger les images.",
                    ],
                    'answer' => 0,
                    'explanation' => "Si Apache/Nginx sert uniquement `public/`, aucun fichier situé au-dessus (`.env`, `src/`, `database/`) n'est joignable par URL.",
                ],
            ],

            'misconfig_headers_cors' => [
                'intent' => "Le développeur voulait autoriser des appels API JavaScript (`fetch`) depuis un autre domaine ou port.",
                'payload_breakdown' => [
                    ['token' => 'Origin: https://evil-attacker.test', 'effect' => "En-tête envoyé par le navigateur depuis un site pirate tentant de lire l'API avec les cookies de la victime."],
                    ['token' => 'Reflet dynamique + Credentials: true', 'effect' => "Le serveur recopie aveuglément `Origin` dans `Access-Control-Allow-Origin`, ouvrant l'API à n'importe quel site."],
                ],
                'cia' => [
                    'c' => true, 'i' => true, 'a' => false,
                    'details' => [
                        'c' => "Confidentialité : un site tiers lit les données privées de l'utilisateur connecté.",
                        'i' => "Intégrité : absence de `X-Frame-Options` / `CSP` exposant aussi au Clickjacking et XSS.",
                        'a' => "Disponibilité : impact faible.",
                    ],
                ],
                'blacklist_note' => "Bloquer seulement `evil` dans `Origin` échoue : l'attaquant utilise `https://my-app.attacker.com` ou l'origine `null` (iframe sandboxée).",
                'fix_explanation' => "On compare `\$_SERVER['HTTP_ORIGIN']` par égalité stricte (`in_array(\$origin, \$allowedOrigins, true)`) contre une **liste blanche** de domaines de confiance, puis on ajoute les en-têtes défensifs (`Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Strict-Transport-Security`).",
                'vuln_code' => <<<'PHP'
// ❌ Danger : reflet aveugle de Origin avec cookies autorisés
$origin = $_SERVER['HTTP_ORIGIN'] ?? '*';
header("Access-Control-Allow-Origin: " . $origin);
header("Access-Control-Allow-Credentials: true");
// ❌ En-têtes CSP, X-Frame-Options et nosniff absents
PHP,
                'fix_code' => <<<'PHP'
// ✅ Sécurisé : validation stricte par liste blanche d'origines
$allowedOrigins = ['http://127.0.0.1:8000', 'https://app.sqli-lab.local'];
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
if (in_array($origin, $allowedOrigins, true)) {
    header("Access-Control-Allow-Origin: " . $origin);
    header("Vary: Origin");
} else {
    http_response_code(403);
}
header("X-Frame-Options: DENY");
header("X-Content-Type-Options: nosniff");
PHP,
                'takeaway' => "Ne reflétez jamais `Origin` aveuglément et n'autorisez pas `*` avec `Credentials: true` : validez toujours contre une liste blanche exacte.",
                'quiz' => [
                    'question' => "Pourquoi refléter n'importe quel `Origin` avec `Access-Control-Allow-Credentials: true` est-il critique ?",
                    'options' => [
                        "Tout site web visité par la victime peut lire les réponses authentifiées de l'API via JavaScript.",
                        "Cela supprime automatiquement les certificats TLS du serveur.",
                        "Cela empêche les requêtes `GET` de fonctionner.",
                        "Cela transforme `curl` en navigateur web.",
                    ],
                    'answer' => 0,
                    'explanation' => "La Same-Origin Policy est alors désactivée au profit du site attaquant, qui lit les données privées grâce aux cookies de session de la victime.",
                ],
            ],
        ];
    }

    /**
     * PÔLE 3 : Chaîne Logistique Logicielle / Supply Chain (4 scénarios)
     */
    private static function getPole3Teaching(): array
    {
        return [
            'supply_chain_dep_confusion' => [
                'intent' => "Le développeur voulait installer la bibliothèque interne `@corp/auth-helper` (v1.2.0) lors du build.",
                'payload_breakdown' => [
                    ['token' => '@corp/auth-helper', 'effect' => "Nom de paquet interne recherché à la fois sur le registre privé et le registre public."],
                    ['token' => 'allow_public_fallback = 1', 'effect' => "Autorise le résolveur à interroger le registre public et choisir la version la plus haute (`9.9.9` pirate > `1.2.0` interne)."],
                ],
                'cia' => [
                    'c' => true, 'i' => true, 'a' => true,
                    'details' => [
                        'c' => "Confidentialité : le script post-install malveillant exfiltre clés AWS et secrets CI/CD.",
                        'i' => "Intégrité : code arbitraire d'un attaquant embarqué directement dans l'application.",
                        'a' => "Disponibilité : un paquet malveillant peut corrompre le build ou les services.",
                    ],
                ],
                'blacklist_note' => "Bloquer une version précise (`9.9.9`) ne sert à rien : l'attaquant publie immédiatement `9.9.10` ou `99.0.0`.",
                'fix_explanation' => "On configure un routage strict par espace de noms (**Scoped Registry**) : tout paquet `@corp/*` est résolu **uniquement** sur le registre interne privé, sans repli public, et son hash SHA-256 est vérifié contre le fichier verrouillé (`composer.lock` / `package-lock.json`).",
                'vuln_code' => <<<'PHP'
// ❌ Danger : interroge privé + public et prend la plus grande version
$packages = $pdo->query("SELECT * FROM packages_registry WHERE package_name = '$packageName' ORDER BY version DESC")->fetchAll();
$chosen = $packages[0] ?? null; // Retient v9.9.9 publique malveillante !
PHP,
                'fix_code' => <<<'PHP'
// ✅ Sécurisé : routage strict sur registre interne + vérification SHA-256
if (str_starts_with($packageName, '@corp/')) {
    $stmt = $pdo->prepare("SELECT * FROM packages_registry WHERE package_name = :pkg AND repository_type = 'internal' AND is_malicious = 0");
    $stmt->execute([':pkg' => $packageName]);
    $package = $stmt->fetch();
}
// Vérification de l'empreinte verrouillée dans composer.lock / package-lock.json
PHP,
                'takeaway' => "Isolez les paquets internes (`@corp/*`) sur un registre privé sans repli public et verrouillez les versions/hashes via un lockfile.",
                'quiz' => [
                    'question' => "Comment un attaquant réussit-il une attaque par *Dependency Confusion* ?",
                    'options' => [
                        "En publiant sur un registre public un paquet portant le même nom que le paquet interne avec un numéro de version plus élevé (ex. `9.9.9`).",
                        "En modifiant le CSS du navigateur de l'utilisateur.",
                        "En désactivant le Wi-Fi pendant `npm install`.",
                        "En utilisant un mot de passe trop court sur MySQL.",
                    ],
                    'answer' => 0,
                    'explanation' => "Si le gestionnaire de paquets compare les versions entre registre privé (`1.2.0`) et public (`9.9.9`), il télécharge la version publique piégée.",
                ],
            ],

            'supply_chain_typosquatting' => [
                'intent' => "Le développeur voulait installer la bibliothèque officielle `phpmailer` pour envoyer des emails.",
                'payload_breakdown' => [
                    ['token' => 'phpmailer-utils / phpmailler', 'effect' => "Nom presque identique au paquet officiel (`phpmailer`), publié par un attaquant avec un script d'installation malveillant."],
                ],
                'cia' => [
                    'c' => true, 'i' => true, 'a' => true,
                    'details' => [
                        'c' => "Confidentialité : vol des variables d'environnement et tokens dès l'installation.",
                        'i' => "Intégrité : porte dérobée installée dans `vendor/` ou `node_modules/`.",
                        'a' => "Disponibilité : instabilité ou sabotage possible du projet.",
                    ],
                ],
                'blacklist_note' => "Bloquer un nom piège (`phpmailer-utils`) laisse passer toutes les autres variantes (`phpmailer-pro`, `php-mailer`, `phpmailler`).",
                'fix_explanation' => "La parade repose sur une **liste blanche** de dépendances approuvées + lockfile (`composer.lock`), l'audit automatique (`composer audit` / `npm audit`), et l'exécution en CI avec `--no-scripts` / `--ignore-scripts` pour bloquer les scripts post-install non audités.",
                'vuln_code' => <<<'PHP'
// ❌ Danger : installation directe sans liste blanche ni vérification d'auteur
$pkg = $_POST['package_candidate'] ?? '';
installPackage($pkg); // Exécute les scripts post-install du paquet typosquatté
PHP,
                'fix_code' => <<<'PHP'
// ✅ Sécurisé : liste blanche de paquets audités + lockfile + --no-scripts
$approvedPackages = ['phpmailer' => 'Marcus Bointon'];
if (!isset($approvedPackages[$pkg])) {
    http_response_code(403);
    exit('Paquet non approuvé par la politique de sécurité.');
}
PHP,
                'takeaway' => "Vérifiez toujours l'orthographe exacte, l'auteur et le lockfile de vos dépendances, et désactivez les scripts automatiques en CI (`--no-scripts`).",
                'quiz' => [
                    'question' => "Quelle option permet d'empêcher l'exécution automatique de scripts malveillants lors de l'installation de dépendances ?",
                    'options' => [
                        "`--no-scripts` (Composer) / `--ignore-scripts` (npm), combiné à un lockfile audité.",
                        "`--force-install` sans vérification.",
                        "Supprimer le fichier `composer.lock` avant chaque build.",
                        "Installer les paquets en `root` sans vérifier l'auteur.",
                    ],
                    'answer' => 0,
                    'explanation' => "Beaucoup de paquets typosquattés déclenchent leur charge utile via `post-install-cmd` ou `postinstall` : désactiver ces scripts en CI bloque l'exécution automatique.",
                ],
            ],

            'supply_chain_integrity_sri' => [
                'intent' => "Le développeur voulait charger un script CDN (`crypto-utils.js`) ou un plugin externe dans l'application.",
                'payload_breakdown' => [
                    ['token' => 'asset_name = crypto-utils.js', 'effect' => "Ressource externe chargée depuis un CDN ou miroir distant."],
                    ['token' => 'tampered = 1', 'effect' => "Simule une altération en transit ou une compromission du CDN injectant un script voleur de données."],
                ],
                'cia' => [
                    'c' => true, 'i' => true, 'a' => false,
                    'details' => [
                        'c' => "Confidentialité : vol de mots de passe ou cartes bancaires saisies (attaque Magecart).",
                        'i' => "Intégrité : exécution de code JavaScript ou PHP modifié sans contrôle.",
                        'a' => "Disponibilité : impact faible.",
                    ],
                ],
                'blacklist_note' => "Vérifier seulement que l'URL commence par `https://cdn...` ne protège pas si le CDN lui-même est compromis ou altéré.",
                'fix_explanation' => "Le mécanisme **SRI (Subresource Integrity)** ajoute un attribut `integrity=\"sha384-...\"` vérifié par le navigateur, et côté PHP on compare le hash SHA-384/SHA-256 calculé avec le hash attendu via `hash_equals()` (comparaison en temps constant). Si un seul octet change, la ressource est bloquée (`502`).",
                'vuln_code' => <<<'PHP'
// ❌ Danger : inclusion d'une ressource externe sans vérification d'empreinte
echo '<script src="https://cdn.example.test/crypto-utils.js"></script>';
eval($downloadedPluginCode);
PHP,
                'fix_code' => <<<'PHP'
// ✅ Sécurisé : attribut SRI côté navigateur + hash_equals() côté serveur
$actualHash = hash('sha384', $downloadedBytes, true);
if (!hash_equals($expectedBinaryHash, $actualHash)) {
    http_response_code(502);
    exit('Intégrité compromise : ressource bloquée.');
}
echo '<script src="https://cdn.example.test/crypto-utils.js" integrity="sha384-..." crossorigin="anonymous"></script>';
PHP,
                'takeaway' => "Toute ressource ou dépendance externe doit être vérifiée cryptographiquement (`integrity=\"sha384-...\"` SRI ou `hash_equals()`).",
                'quiz' => [
                    'question' => "Que fait le navigateur si un script CDN possède un attribut `integrity=\"sha384-...\"` et que son contenu a été altéré d'un seul caractère ?",
                    'options' => [
                        "Il refuse d'exécuter le script immédiatement.",
                        "Il exécute le script en affichant juste un avertissement jaune.",
                        "Il répare automatiquement le hash.",
                        "Il envoie le mot de passe de l'utilisateur au CDN.",
                    ],
                    'answer' => 0,
                    'explanation' => "C'est tout l'intérêt du SRI (Subresource Integrity) : le hash ne correspond plus, donc le navigateur bloque l'exécution du script modifié.",
                ],
            ],

            'supply_chain_cicd_secrets' => [
                'intent' => "Le développeur voulait lancer automatiquement les tests unitaires à chaque Pull Request sur le dépôt Git.",
                'payload_breakdown' => [
                    ['token' => 'event_type = pull_request_fork', 'effect' => "Déclenche le pipeline depuis un fork externe non fiable avec accès privilégié (`pull_request_target`)."],
                    ['token' => 'printenv / curl webhook', 'effect' => "Commande modifiée dans la PR qui lit et exfiltre `DEPLOY_TOKEN` et les clés cloud."],
                ],
                'cia' => [
                    'c' => true, 'i' => true, 'a' => true,
                    'details' => [
                        'c' => "Confidentialité : fuite des clés cloud (AWS/GCP), tokens de déploiement et secrets CI.",
                        'i' => "Intégrité : déploiement possible d'images ou artefacts piégés en production.",
                        'a' => "Disponibilité : suppression possible de clusters ou environnements avec les tokens volés.",
                    ],
                ],
                'blacklist_note' => "Masquer `***` dans les logs CI échoue : un attaquant encode le secret en Base64 (`printenv | base64`) ou l'envoie vers un serveur externe via `curl`.",
                'fix_explanation' => "Les PR issues de forks externes doivent tourner dans un job **non privilégié** (`pull_request`) **sans aucun secret** injecté, avec `permissions: read-all` minimal. Les secrets de déploiement sont réservés uniquement aux branches protégées (`main`) après revue humaine, idéalement via jetons éphémères OIDC.",
                'vuln_code' => <<<'YAML'
# ❌ Danger : pull_request_target exécute du code non fiable avec les secrets
on: pull_request_target
jobs:
  test:
    env:
      DEPLOY_TOKEN: ${{ secrets.DEPLOY_TOKEN }}
    steps:
      - uses: actions/checkout@v4 # checkout du code du fork !
      - run: ${{ inputs.test_command }}
YAML,
                'fix_code' => <<<'YAML'
# ✅ Sécurisé : pull_request isolé sans secrets + permissions minimales
on: pull_request
permissions:
  contents: read
jobs:
  test:
    steps:
      - uses: actions/checkout@v4
      - run: npm run test:unit # Aucun secret accessible aux forks
YAML,
                'takeaway' => "N'injectez jamais de secrets CI/CD dans les workflows déclenchés par des forks externes (`pull_request_target`) et limitez `permissions` au strict minimum.",
                'quiz' => [
                    'question' => "Pourquoi combiner `pull_request_target` avec le checkout du code d'un fork externe et des secrets est-il critique ?",
                    'options' => [
                        "Le code modifié par l'attaquant dans le fork s'exécute avec accès aux secrets du dépôt cible.",
                        "Cela supprime l'historique Git local du développeur.",
                        "Cela ralentit seulement la coloration syntaxique.",
                        "Cela empêche `npm test` de s'exécuter sur `main`.",
                    ],
                    'answer' => 0,
                    'explanation' => "`pull_request_target` tourne dans le contexte du dépôt principal avec ses secrets : exécuter du code du fork à l'intérieur permet d'exfiltrer ces secrets.",
                ],
            ],
        ];
    }

    /**
     * PÔLE 4 : Défaillances Cryptographiques / Cryptographic Failures (5 scénarios)
     */
    private static function getPole4Teaching(): array
    {
        return [
            'crypto_weak_hashing' => [
                'intent' => "Le développeur voulait stocker une empreinte du mot de passe en base de données au lieu de l'enregistrer en clair.",
                'payload_breakdown' => [
                    ['token' => 'md5($password)', 'effect' => "Calcule un hash rapide et déterministe sans sel : deux utilisateurs avec le même mot de passe ont exactement le même hash."],
                ],
                'cia' => [
                    'c' => true, 'i' => true, 'a' => false,
                    'details' => [
                        'c' => "Confidentialité : en cas de fuite BDD, les hashes MD5/SHA-1 sont cassés par rainbow tables ou GPU (milliards d'essais/s).",
                        'i' => "Intégrité : prise de contrôle des comptes utilisateurs et admins.",
                        'a' => "Disponibilité : pas d'impact direct.",
                    ],
                ],
                'blacklist_note' => "Ajouter un sel fixe global (« pepper » seul) ou enchaîner `md5(md5(\$p))` reste beaucoup trop rapide sur GPU moderne.",
                'fix_explanation' => "On utilise `password_hash(\$password, PASSWORD_ARGON2ID)` (ou `PASSWORD_BCRYPT`), qui génère automatiquement un **sel aléatoire unique** par utilisateur et impose un coût mémoire/CPU élevé. La vérification se fait avec `password_verify()` en temps constant.",
                'vuln_code' => <<<'PHP'
// ❌ Danger : MD5 sans sel, rapide et vulnérable aux rainbow tables
$hash = md5($password);
$stmt = $pdo->prepare('INSERT INTO users (password_hash) VALUES (:h)');
$stmt->execute([':h' => $hash]);
PHP,
                'fix_code' => <<<'PHP'
// ✅ Sécurisé : algorithme lent avec sel aléatoire intégré (Argon2id / Bcrypt)
$algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
$hash = password_hash($password, $algo);
// Vérification : password_verify($inputPassword, $storedHash)
PHP,
                'takeaway' => "Ne hachez jamais un mot de passe avec MD5 ou SHA-1 : utilisez `password_hash()` (`Argon2id` ou `Bcrypt`) et `password_verify()`.",
                'quiz' => [
                    'question' => "À quoi sert le « sel » (salt) généré automatiquement par `password_hash()` ?",
                    'options' => [
                        "À garantir que deux mots de passe identiques produisent des empreintes différentes, bloquant les rainbow tables.",
                        "À compresser le mot de passe pour gagner de la place sur disque.",
                        "À permettre de déchiffrer le mot de passe en clair plus tard.",
                        "À accélérer le calcul sur GPU.",
                    ],
                    'answer' => 0,
                    'explanation' => "Grâce au sel aléatoire unique, une table précalculée (rainbow table) devient inutile et chaque mot de passe doit être attaqué séparément.",
                ],
            ],

            'crypto_hardcoded_secrets' => [
                'intent' => "Le développeur voulait chiffrer des données sensibles (paie, données médicales) avec une clé secrète.",
                'payload_breakdown' => [
                    ['token' => 'define("AES_KEY", "SUPER_SECRET_...")', 'effect' => "Inscrit la clé secrète en dur dans le code PHP (souvent versionné dans Git ou visible en cas de fuite)."],
                ],
                'cia' => [
                    'c' => true, 'i' => true, 'a' => false,
                    'details' => [
                        'c' => "Confidentialité : quiconque lit le code source (Git, backup, faille LFI) déchiffre toutes les données.",
                        'i' => "Intégrité : avec la clé exposée, l'attaquant peut forger de faux messages chiffrés.",
                        'a' => "Disponibilité : impact faible.",
                    ],
                ],
                'blacklist_note' => "Obfusquer la clé en Base64 ou la découper en plusieurs variables dans le code ne cache rien à un attaquant qui lit le source.",
                'fix_explanation' => "Aucune clé ne doit figurer dans le code source. On la charge depuis une variable d'environnement sécurisée (`getenv('APP_ENCRYPTION_KEY')`) injectée par le système/Docker/KMS, et on prévoit la rotation des clés.",
                'vuln_code' => <<<'PHP'
// ❌ Danger : clé cryptographique codée en dur dans le dépôt
define('APP_AES_KEY', 'MY_SUPER_HARDCODED_KEY_2026_DO_NOT_SHARE');
$cipher = openssl_encrypt($data, 'aes-256-cbc', APP_AES_KEY, 0, $iv);
PHP,
                'fix_code' => <<<'PHP'
// ✅ Sécurisé : clé injectée hors code source (env / KMS / Vault)
$key = getenv('APP_ENCRYPTION_KEY');
if ($key === false || strlen($key) < 32) {
    throw new RuntimeException('Clé de chiffrement absente ou invalide.');
}
PHP,
                'takeaway' => "Séparez toujours le code source et les secrets : chargez vos clés via variables d'environnement ou gestionnaire de secrets (Vault/KMS), jamais en dur.",
                'quiz' => [
                    'question' => "Pourquoi encoder une clé secrète en Base64 dans le code source PHP ne la protège-t-elle pas ?",
                    'options' => [
                        "Parce que le Base64 est un simple encodage réversible sans clé, lisible instantanément.",
                        "Parce que Base64 ne fonctionne que pour les images PNG.",
                        "Parce que PHP supprime automatiquement les chaînes Base64.",
                        "Parce que Base64 nécessite une base MySQL active.",
                    ],
                    'answer' => 0,
                    'explanation' => "Encoder n'est pas chiffrer : n'importe qui décodera le Base64 en 1 seconde (`base64_decode()`).",
                ],
            ],

            'crypto_ecb_padding' => [
                'intent' => "Le développeur voulait chiffrer une chaîne contenant des données répétitives avec AES-256.",
                'payload_breakdown' => [
                    ['token' => 'AAAA... (2 blocs de 16 octets)', 'effect' => "Deux blocs de texte identiques donnent exactement les mêmes 16 octets chiffrés en mode ECB."],
                    ['token' => 'aes-256-ecb', 'effect' => "Mode déterministe sans vecteur d'initialisation (IV/nonce) ni tag d'intégrité."],
                ],
                'cia' => [
                    'c' => true, 'i' => true, 'a' => false,
                    'details' => [
                        'c' => "Confidentialité : fuite de motifs et répétitions (ex. célèbre pingouin ECB).",
                        'i' => "Intégrité : un attaquant peut permuter ou dupliquer des blocs sans détection.",
                        'a' => "Disponibilité : impact faible.",
                    ],
                ],
                'blacklist_note' => "Ajouter du padding manuel avant ECB ne corrige pas le déterminisme bloc par bloc ni l'absence d'authentification.",
                'fix_explanation' => "On utilise un chiffrement **AEAD** comme `aes-256-gcm` avec un `nonce` aléatoire unique (`random_bytes(12)`). Chaque chiffrement produit un résultat différent et inclut un **tag d'authentification** qui détecte toute altération.",
                'vuln_code' => <<<'PHP'
// ❌ Danger : mode ECB déterministe (blocs identiques = chiffrés identiques, sans intégrité)
$ciphertext = openssl_encrypt($plaintext, 'aes-256-ecb', $key, OPENSSL_RAW_DATA);
PHP,
                'fix_code' => <<<'PHP'
// ✅ Sécurisé : AES-256-GCM authentifié (nonce unique + tag d'intégrité)
$iv = random_bytes(openssl_cipher_iv_length('aes-256-gcm'));
$tag = '';
$ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
PHP,
                'takeaway' => "Bannissez le mode ECB : utilisez un chiffrement authentifié (AEAD) comme `AES-256-GCM` avec un nonce unique par opération.",
                'quiz' => [
                    'question' => "Quel défaut majeur rend `AES-ECB` dangereux pour chiffrer des données structurées ?",
                    'options' => [
                        "Deux blocs identiques produisent exactement le même bloc chiffré, révélant les répétitions et permettant de réarranger les blocs.",
                        "Il ne fonctionne que sur des fichiers de moins de 4 octets.",
                        "Il utilise obligatoirement le port 3306.",
                        "Il est impossible à déchiffrer même avec la bonne clé.",
                    ],
                    'answer' => 0,
                    'explanation' => "Sans IV/nonce ni chaînage authentifié, ECB préserve les motifs entre blocs identiques et n'offre aucune protection d'intégrité.",
                ],
            ],

            'crypto_weak_prng' => [
                'intent' => "Le développeur voulait générer un jeton secret de réinitialisation de mot de passe pour un utilisateur.",
                'payload_breakdown' => [
                    ['token' => 'mt_rand() / uniqid()', 'effect' => "Générateurs non cryptographiques basés sur l'horloge ou une graine faible : prévisibles à partir de quelques échantillons ou de l'heure."],
                ],
                'cia' => [
                    'c' => true, 'i' => true, 'a' => false,
                    'details' => [
                        'c' => "Confidentialité : prédiction des jetons de session ou d'activation.",
                        'i' => "Intégrité : prise de contrôle de n'importe quel compte via reset de mot de passe.",
                        'a' => "Disponibilité : impact faible.",
                    ],
                ],
                'blacklist_note' => "Passer `mt_rand()` dans `md5()` ne rend pas le jeton imprévisible : si la sortie de `mt_rand()` est devinée, son MD5 est immédiatement calculé.",
                'fix_explanation' => "On utilise exclusivement un **CSPRNG** (générateur cryptographiquement sûr) du système d'exploitation : `bin2hex(random_bytes(32))` (256 bits d'entropie), et on ne stocke en base que son hash (`hash('sha256', \$token)`) avec une date d'expiration courte.",
                'vuln_code' => <<<'PHP'
// ❌ Danger : générateur pseudo-aléatoire prévisible (non cryptographique)
$token = md5((string) mt_rand(100000, 999999));
// ou $token = uniqid('', false); // basé sur la microseconde !
PHP,
                'fix_code' => <<<'PHP'
// ✅ Sécurisé : CSPRNG système (256 bits d'entropie) + stockage haché
$rawToken   = bin2hex(random_bytes(32));
$tokenHash  = hash('sha256', $rawToken); // Stocké en BDD avec expiration
PHP,
                'takeaway' => "Pour tout secret (token, reset MDP, clé), utilisez `random_bytes()` (jamais `rand()`, `mt_rand()` ni `uniqid()`).",
                'quiz' => [
                    'question' => "Pourquoi `uniqid()` ne doit-il jamais être utilisé pour générer un jeton de réinitialisation de mot de passe ?",
                    'options' => [
                        "Parce qu'il dérive directement de l'heure système (microseconde) et est donc facile à deviner.",
                        "Parce qu'il renvoie des caractères interdits en UTF-8.",
                        "Parce qu'il nécessite une extension MySQL payante.",
                        "Parce qu'il produit des jetons de 4096 octets.",
                    ],
                    'answer' => 0,
                    'explanation' => "Comme `uniqid()` repose sur l'horodatage courant, un attaquant qui connaît la seconde de la demande peut tester les quelques microsecondes possibles.",
                ],
            ],

            'crypto_jwt_none' => [
                'intent' => "Le développeur voulait vérifier l'authentification par jeton JWT (`Authorization: Bearer ...`) pour identifier l'utilisateur et son rôle.",
                'payload_breakdown' => [
                    ['token' => 'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0', 'effect' => "En-tête Base64URL décodé en `{\"alg\":\"none\",\"typ\":\"JWT\"}` demandant au serveur d'ignorer la signature."],
                    ['token' => 'eyJ1c2VyIjoiYXR0YWNrZXIiLCJyb2xlIjoiYWRtaW4i...}', 'effect' => "Payload forgé par l'attaquant avec `role: \"admin\"`."],
                    ['token' => '(signature vide après le 2e point)', 'effect' => "Aucune signature HMAC fournie ; un vérificateur naïf accepte le jeton tel quel !"],
                ],
                'cia' => [
                    'c' => true, 'i' => true, 'a' => true,
                    'details' => [
                        'c' => "Confidentialité : accès aux routes et données réservées à l'administrateur.",
                        'i' => "Intégrité : usurpation de n'importe quel rôle ou identité sans connaître le secret.",
                        'a' => "Disponibilité : un faux admin peut révoquer des comptes ou modifier la configuration.",
                    ],
                ],
                'blacklist_note' => "Refuser seulement `'none'` en minuscules échoue face à `'None'` ou `'NONE'`, ou si le serveur accepte de vérifier un JWT `RS256` avec la clé publique en `HS256`.",
                'fix_explanation' => "Le serveur ne doit **jamais** obéir aveuglément à l'en-tête `alg` du client : il impose une liste blanche stricte (`\$alg === 'HS256'`), exige une signature non vide, recalcule le HMAC SHA-256 côté serveur et compare en temps constant avec `hash_equals()`, tout en vérifiant l'expiration `exp`.",
                'vuln_code' => <<<'PHP'
// ❌ Danger : fait confiance au champ "alg" envoyé par le client
[$h64, $p64, $sig] = explode('.', $jwt);
$header  = json_decode(base64UrlDecode($h64), true);
$payload = json_decode(base64UrlDecode($p64), true);
if (($header['alg'] ?? '') === 'none') {
    return $payload; // Accepté sans signature !
}
PHP,
                'fix_code' => <<<'PHP'
// ✅ Sécurisé : algorithme imposé côté serveur + hash_equals() + exp
if (($header['alg'] ?? '') !== 'HS256' || $sig === '') {
    http_response_code(401);
    exit('Algorithme JWT non autorisé.');
}
$expected = base64UrlEncode(hash_hmac('sha256', "$h64.$p64", $serverSecret, true));
if (!hash_equals($expected, $sig) || ($payload['exp'] ?? 0) < time()) {
    http_response_code(401);
    exit('Signature invalide ou jeton expiré.');
}
PHP,
                'takeaway' => "Imposez l'algorithme JWT côté serveur (ex. `HS256`), refusez tout `alg: none` et validez la signature avec `hash_equals()`.",
                'quiz' => [
                    'question' => "Quelle erreur permet l'attaque JWT `alg: \"none\"` ?",
                    'options' => [
                        "Le serveur laisse l'en-tête non fiable du client choisir l'algorithme de vérification (`none` = pas de signature).",
                        "Le jeton JWT est trop long pour tenir dans un cookie.",
                        "Le serveur utilise `HTTPS` au lieu de `HTTP`.",
                        "Le payload JSON contient des accents UTF-8.",
                    ],
                    'answer' => 0,
                    'explanation' => "Un client ne doit jamais dicter comment le serveur vérifie son propre jeton : l'algorithme attendu doit être imposé côté serveur.",
                ],
            ],
        ];
    }

    /**
     * Construit les données pédagogiques dynamiques ("Comprendre" et "Corriger") pour une exécution donnée
     */
    public static function buildTeachingData(string $scenarioId, array $inputs, string $mode, array $executionOutput, array $scenario): array
    {
        $base = $scenario['teaching'] ?? [];
        $payloadParts = [];
        foreach ($inputs as $k => $v) {
            if ($k === 'mode') {
                continue;
            }
            $payloadParts[] = $k . ' = ' . (is_string($v) ? $v : json_encode($v, JSON_UNESCAPED_UNICODE));
        }
        $payloadSent = implode(' | ', $payloadParts);
        if ($payloadSent === '') {
            $payloadSent = '(aucun paramètre envoyé)';
        }

        // Calcul dynamique du résultat avec le MÊME payload en mode corrigé
        $correctedRun = ($mode === 'corrected')
            ? $executionOutput
            : self::run($scenarioId, $inputs, 'corrected', false);

        $correctedStatus = (int) ($correctedRun['http_status'] ?? 200);
        $correctedError = $correctedRun['error'] ?? null;
        $correctedSql = (string) ($correctedRun['sql'] ?? '');
        $correctedResult = $correctedRun['result'] ?? null;
        $correctedRowCount = is_array($correctedResult) && isset($correctedResult[0]) && is_array($correctedResult[0])
            ? count($correctedResult)
            : 0;

        if ($correctedStatus >= 400 || !empty($correctedError)) {
            $correctedBehavior = "Entrée rejetée avant exécution ({$correctedStatus}) : " . ($correctedError ?: ($correctedRun['extra_info'] ?? 'Requête bloquée.'));
        } elseif ($correctedRowCount > 0) {
            $correctedBehavior = "Requête paramétrée exécutée en sécurité (HTTP {$correctedStatus}) : {$correctedRowCount} ligne(s) légitime(s) retournée(s), aucune structure SQL altérée.";
        } else {
            $correctedBehavior = $correctedRun['extra_info'] ?? "Exécution sécurisée (HTTP {$correctedStatus}) : la donnée est isolée du code.";
        }

        $vulnCode = (string) ($base['vuln_code'] ?? '');
        $fixCode = (string) ($base['fix_code'] ?? '');

        return [
            'intent' => $base['intent'] ?? ($scenario['theory']['definition'] ?? ''),
            'payload_sent' => $payloadSent,
            'executed_code_highlighted' => $executionOutput['diff_analysis']['sql_highlighted']
                ?? htmlspecialchars((string) ($executionOutput['sql'] ?? 'N/A'), ENT_QUOTES, 'UTF-8'),
            'payload_breakdown' => self::buildDynamicBreakdown($scenarioId, $inputs, $base['payload_breakdown'] ?? []),
            'leaked_data' => self::buildDynamicLeakedData($scenarioId, $inputs, $mode, $executionOutput),
            'cia' => $base['cia'] ?? ['c' => true, 'i' => false, 'a' => false, 'details' => []],
            'blacklist_note' => $base['blacklist_note'] ?? ($scenario['remediation']['why_blacklist_fails'] ?? ''),
            'vuln_code' => $vulnCode,
            'fix_code' => $fixCode,
            'code_diff' => self::computeSideBySideDiff($vulnCode, $fixCode),
            'fix_explanation' => $base['fix_explanation'] ?? ($scenario['remediation']['why_it_works'] ?? ''),
            'corrected_same_payload' => [
                'http_status' => $correctedStatus,
                'sql' => $correctedSql,
                'message' => (string) ($correctedRun['extra_info'] ?? $correctedBehavior),
                'error' => $correctedError,
                'behavior_summary' => $correctedBehavior,
                'execution_time_ms' => (float) ($correctedRun['execution_time_ms'] ?? 0.0),
                'blocked' => ($correctedStatus >= 400 || !empty($correctedError)),
            ],
            'takeaway' => $base['takeaway'] ?? '',
            'quiz' => $base['quiz'] ?? null,
        ];
    }

    /**
     * Construit la décomposition morceau par morceau adaptée au payload réellement saisi
     */
    private static function buildDynamicBreakdown(string $scenarioId, array $inputs, array $defaultBreakdown): array
    {
        switch ($scenarioId) {
            case 'numeric':
                $raw = trim((string) ($inputs['id'] ?? ''));
                if ($raw === '') {
                    return [['token' => '(vide)', 'effect' => "Aucune valeur fournie : la requête devient `WHERE id = ` et échoue avec une erreur de syntaxe SQL."]];
                }
                if (ctype_digit($raw)) {
                    return [['token' => $raw, 'effect' => "Entier simple : complète `WHERE id = {$raw}` normalement sans modifier la logique SQL. Pour observer l'attaque, testez `1 OR 1=1`."]];
                }
                if (preg_match('/^(\d+)\s+(OR|AND)\s+(.+)$/i', $raw, $m)) {
                    $rest = trim($m[3]);
                    $effect = preg_match('/^1\s*=\s*1/i', $rest)
                        ? "Tautologie toujours vraie : force la base à renvoyer TOUTES les lignes de la table `students`."
                        : "Expression SQL injectée évaluée directement par le moteur de base de données.";
                    return [
                        ['token' => $m[1], 'effect' => "Valeur numérique de départ qui ferme la comparaison `id = {$m[1]}`."],
                        ['token' => strtoupper($m[2]), 'effect' => "Opérateur logique SQL injecté qui modifie la condition `WHERE` d'origine."],
                        ['token' => $rest, 'effect' => $effect],
                    ];
                }
                if (preg_match('/^[a-zA-Z_][a-zA-Z0-9_]*$/', $raw)) {
                    return [['token' => $raw, 'effect' => "Chaîne non numérique sans guillemets : SQL l'interprète comme un nom de colonne inexistant et déclenche une `PDOException` (HTTP 500)."]];
                }
                return [['token' => $raw, 'effect' => "Saisie non numérique injectée brute dans `WHERE id = ...`, ce qui brise ou détourne la grammaire SQL."]];

            case 'auth':
                $user = (string) ($inputs['username'] ?? '');
                $pass = (string) ($inputs['password'] ?? '');
                if ($user === 'admin' && $pass === 'SuperAdmin2026!') {
                    return [
                        ['token' => 'admin', 'effect' => "Nom d'utilisateur légitime recherché dans `users`."],
                        ['token' => 'SuperAdmin2026!', 'effect' => "Mot de passe exact (mais comparé en clair `password_plain` dans la version vulnérable)."],
                    ];
                }
                if (str_contains($user, "'") && stripos($user, 'OR') === false) {
                    return [
                        ['token' => $user, 'effect' => "L'apostrophe non échappée casse le délimiteur SQL `'...'` et provoque une erreur de syntaxe."],
                    ];
                }
                if (stripos($user, 'OR') !== false) {
                    return [
                        ['token' => "'", 'effect' => "Ferme prématurément la chaîne `username = ''`."],
                        ['token' => "OR '1'='1'", 'effect' => "Tautologie toujours vraie : retourne le 1er compte de la table (`admin`)."],
                        ['token' => '-- ', 'effect' => "Commente le reste de la requête (`AND password_plain = ...`) qui est ignoré."],
                    ];
                }
                return $defaultBreakdown;

            case 'union':
                $cat = trim((string) ($inputs['category_id'] ?? ''));
                if (ctype_digit($cat)) {
                    return [['token' => $cat, 'effect' => "Entier simple : affiche uniquement les produits de la catégorie {$cat}."]];
                }
                if (stripos($cat, 'UNION') !== false) {
                    return [
                        ['token' => strtok($cat, ' ') ?: '-1', 'effect' => "Identifiant invalide/inexistant : vide le résultat de la 1re requête `products`."],
                        ['token' => 'UNION SELECT ...', 'effect' => "Ajoute une 2e requête de 3 colonnes pour injecter des données arbitraires (ex. table `users`)."],
                        ['token' => '-- ', 'effect' => "Ignore tout texte SQL éventuel après l'injection."],
                    ];
                }
                return [['token' => $cat, 'effect' => "Valeur injectée directement après `category_id =`."]];

            case 'errors':
                $search = (string) ($inputs['search'] ?? '');
                if (stripos($search, 'extractvalue') !== false) {
                    return $defaultBreakdown;
                }
                if (str_contains($search, "'")) {
                    return [
                        ['token' => $search, 'effect' => "L'apostrophe `'` ferme la chaîne `LIKE '%...%'` et force une exception `PDOException` affichée à l'écran."],
                    ];
                }
                return [['token' => $search, 'effect' => "Recherche normale dans `products` sans caractère de rupture SQL."]];

            case 'blind_boolean':
                $id = trim((string) ($inputs['id'] ?? ''));
                if (ctype_digit($id)) {
                    return [['token' => $id, 'effect' => "Identifiant normal : renvoie HTTP 200 si le produit existe, 404 sinon."]];
                }
                return [
                    ['token' => strtok($id, ' ') ?: '1', 'effect' => "Identifiant produit de départ (`1`)."],
                    ['token' => 'AND ...', 'effect' => "Condition booléenne injectée : `HTTP 200` (« Trouvé ») si VRAI, `HTTP 404` (« Introuvable ») si FAUX."],
                ];

            case 'blind_time':
                $id = trim((string) ($inputs['id'] ?? ''));
                if (ctype_digit($id)) {
                    return [['token' => $id, 'effect' => "Identifiant normal : exécution quasi instantanée (~quelques ms)."]];
                }
                return [
                    ['token' => strtok($id, ' ') ?: '1', 'effect' => "Identifiant produit de départ (`1`)."],
                    ['token' => $id, 'effect' => "Condition temporelle : si vraie, `SLEEP()` met le serveur en pause (~2000 ms), mesurable côté client."],
                ];

            case 'order_by':
                $sort = trim((string) ($inputs['sort'] ?? 'name'));
                $dir = trim((string) ($inputs['dir'] ?? 'ASC'));
                if (in_array($sort, ['id', 'name', 'price', 'stock'], true)) {
                    return [
                        ['token' => $sort, 'effect' => "Nom de colonne légitime."],
                        ['token' => $dir, 'effect' => "Direction de tri légitime."],
                    ];
                }
                return [
                    ['token' => $sort, 'effect' => "Expression SQL injectée dans `ORDER BY` : modifie la colonne de tri selon une condition Vrai/Faux."],
                    ['token' => $dir, 'effect' => "Sens de tri appliqué à l'expression injectée."],
                ];

            default:
                return $defaultBreakdown;
        }
    }

    /**
     * Calcule dynamiquement ce que l'attaquant a réussi à voir / faire à partir du résultat réel
     */
    private static function buildDynamicLeakedData(string $scenarioId, array $inputs, string $mode, array $executionOutput): array
    {
        $status = (int) ($executionOutput['http_status'] ?? 200);
        $timeMs = (float) ($executionOutput['execution_time_ms'] ?? 0.0);
        $error = $executionOutput['error'] ?? null;
        $result = $executionOutput['result'] ?? null;

        $rows = [];
        if (is_array($result) && isset($result[0]) && is_array($result[0])) {
            $rows = $result;
        }
        $rowCount = count($rows);

        $previewLines = [];
        foreach (array_slice($rows, 0, 5) as $r) {
            $pairs = [];
            foreach ($r as $k => $v) {
                $pairs[] = "{$k}: " . (is_scalar($v) || $v === null ? (string) ($v ?? 'NULL') : json_encode($v, JSON_UNESCAPED_UNICODE));
            }
            $previewLines[] = implode(' | ', $pairs);
        }

        if (!empty($error)) {
            $summary = "Voici ce que l'attaquant a réussi à voir/faire : il a provoqué une erreur technique (HTTP {$status}) qui révèle des détails internes (" . mb_substr((string) $error, 0, 120, 'UTF-8') . ").";
            $kind = 'error';
        } elseif ($scenarioId === 'numeric' && $rowCount > 1 && $mode === 'vulnerable') {
            $summary = "Voici ce que l'attaquant a réussi à voir/faire : il a contourné le filtre unitaire et exfiltré {$rowCount} lignes complètes de `students` (noms, emails, filières).";
            $kind = 'rows';
        } elseif ($scenarioId === 'auth' && is_array($result) && (!empty($result['authenticated_user']) || !empty($result['user']))) {
            $u = $result['authenticated_user'] ?? $result['user'];
            $summary = "Voici ce que l'attaquant a réussi à voir/faire : il a ouvert une session en tant que `" . ($u['username'] ?? 'admin') . "` (rôle `" . ($u['role'] ?? 'admin') . "`) et récupéré son email/jeton.";
            $kind = 'object';
        } elseif ($scenarioId === 'union' && $rowCount > 0) {
            $summary = "Voici ce que l'attaquant a réussi à voir/faire : {$rowCount} ligne(s) retournée(s) via l'affichage des produits (permettant d'extraire la table `users`).";
            $kind = 'rows';
        } elseif ($scenarioId === 'blind_boolean') {
            $verdict = ($status === 200) ? "VRAI (« Produit trouvé »)" : "FAUX (« Produit introuvable »)";
            $summary = "Voici ce que l'attaquant a réussi à voir/faire : le serveur a répondu HTTP {$status} → condition évaluée à {$verdict}, révélant 1 bit d'information.";
            $kind = 'object';
        } elseif ($scenarioId === 'blind_time') {
            $delayTxt = ($timeMs >= 1400) ? "pause mesurable détectée ({$timeMs} ms) → condition VRAIE !" : "réponse immédiate ({$timeMs} ms) → pas de pause ou condition FAUSSE.";
            $summary = "Voici ce que l'attaquant a réussi à voir/faire : réponse HTTP {$status} avec {$delayTxt}";
            $kind = 'object';
        } elseif ($scenarioId === 'order_by' && $rowCount > 0) {
            $first = (string) ($rows[0]['name'] ?? ($rows[0]['id'] ?? ''));
            $summary = "Voici ce que l'attaquant a réussi à voir/faire : {$rowCount} produit(s) trié(s) selon l'expression injectée (1er élément : `{$first}`), ce qui trahit la condition testée.";
            $kind = 'rows';
        } elseif ($rowCount >= 1) {
            $summary = "Voici ce que l'attaquant a réussi à voir/faire : {$rowCount} enregistrement(s) retourné(s) (HTTP {$status}, {$timeMs} ms).";
            $kind = 'rows';
        } elseif ($rowCount === 0 && is_array($result) && empty($result)) {
            $summary = "Voici ce que l'attaquant a réussi à voir/faire : la requête s'est exécutée mais n'a renvoyé aucune ligne (HTTP {$status}, {$timeMs} ms).";
            $kind = 'empty';
        } else {
            $extra = (string) ($executionOutput['extra_info'] ?? '');
            $summary = "Voici ce que l'attaquant a réussi à voir/faire : réponse HTTP {$status} en {$timeMs} ms" . ($extra !== '' ? " — {$extra}" : '.');
            $kind = 'object';
        }

        return [
            'summary' => $summary,
            'kind' => $kind,
            'http_status' => $status,
            'execution_time_ms' => $timeMs,
            'row_count' => $rowCount,
            'preview_lines' => $previewLines,
            'error_message' => $error ? (string) $error : null,
            'raw_result_preview' => (!$rows && !$error && $result !== null)
                ? json_encode($result, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)
                : null,
        ];
    }

    /**
     * Infère la requête SQL tentée lorsqu'une exception PDO interrompt l'exécution
     */
    private static function inferAttemptedSql(string $scenarioId, array $inputs, string $mode): string
    {
        if ($mode !== 'vulnerable') {
            return 'Erreur avant exécution complète';
        }
        return match ($scenarioId) {
            'numeric' => "SELECT * FROM students WHERE id = " . ($inputs['id'] ?? '1'),
            'auth' => "SELECT id, username, role, email FROM users WHERE username = '" . ($inputs['username'] ?? '') . "' AND password_plain = '" . ($inputs['password'] ?? '') . "'",
            'union' => "SELECT id, name, price FROM products WHERE category_id = " . ($inputs['category_id'] ?? '1'),
            'errors' => "SELECT id, name, price, description FROM products WHERE name LIKE '%" . ($inputs['search'] ?? '') . "%'",
            'blind_boolean' => "SELECT id FROM products WHERE id = " . ($inputs['id'] ?? '1'),
            'blind_time' => "SELECT id, name FROM products WHERE id = " . ($inputs['id'] ?? '1'),
            'order_by' => "SELECT id, name, price, stock FROM products ORDER BY " . ($inputs['sort'] ?? 'name') . " " . ($inputs['dir'] ?? 'ASC'),
            default => 'Erreur avant exécution complète',
        };
    }

    /**
     * Calcule un diff ligne à ligne lisible entre le code vulnérable et le code corrigé
     */
    private static function computeSideBySideDiff(string $vulnCode, string $fixCode): array
    {
        $vulnLines = preg_split('/\r\n|\r|\n/', trim($vulnCode)) ?: [];
        $fixLines = preg_split('/\r\n|\r|\n/', trim($fixCode)) ?: [];

        $vulnSet = array_flip(array_map('trim', $vulnLines));
        $fixSet = array_flip(array_map('trim', $fixLines));

        $left = [];
        foreach ($vulnLines as $i => $line) {
            $trimmed = trim($line);
            $isChanged = ($trimmed !== '' && !isset($fixSet[$trimmed]));
            $left[] = [
                'num' => $i + 1,
                'text' => $line,
                'type' => $isChanged ? 'removed' : 'context',
            ];
        }

        $right = [];
        foreach ($fixLines as $i => $line) {
            $trimmed = trim($line);
            $isChanged = ($trimmed !== '' && !isset($vulnSet[$trimmed]));
            $right[] = [
                'num' => $i + 1,
                'text' => $line,
                'type' => $isChanged ? 'added' : 'context',
            ];
        }

        return ['left' => $left, 'right' => $right];
    }
}

