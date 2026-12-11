<?php
/**
 * SQLi-LAB : Assistant Éducatif & Chatbot Pédagogique Intégré
 * Architecture Hybride : Base de Connaissances Locale Instantanée (Q1 à Q36, Scénarios)
 * + Connecteur LLM Optionnel sécurisé côté serveur via LLM_API_KEY.
 */

declare(strict_types=1);

namespace SqliLab;

require_once __DIR__ . '/ScenarioRunner.php';

class ChatbotAssistant
{
    /**
     * Traite la question posée et renvoie une réponse pédagogique enrichie
     */
    public static function ask(string $question, string $scenarioId, string $mode): array
    {
        $questionClean = trim($question);
        if ($questionClean === '') {
            return [
                'success' => false,
                'answer' => "Veuillez poser une question sur le scénario, les notions théoriques du TP ou les mécanismes de sécurité.",
                'provider' => 'local_kb',
                'suggestions' => self::getQuickSuggestions($scenarioId)
            ];
        }

        // 1. Tente d'utiliser le connecteur LLM si LLM_API_KEY est configurée
        $apiKey = getenv('LLM_API_KEY');
        if (!empty($apiKey)) {
            $llmResponse = self::queryLLM($questionClean, $scenarioId, $mode, $apiKey);
            if ($llmResponse !== null) {
                return [
                    'success' => true,
                    'answer' => $llmResponse,
                    'provider' => 'llm_api',
                    'suggestions' => self::getQuickSuggestions($scenarioId)
                ];
            }
        }

        // 2. Base de connaissances locale intégrée (zéro latence, 100% autonome sans clé)
        $localAnswer = self::queryLocalKB($questionClean, $scenarioId, $mode);

        return [
            'success' => true,
            'answer' => $localAnswer,
            'provider' => 'local_kb',
            'suggestions' => self::getQuickSuggestions($scenarioId)
        ];
    }

    /**
     * Moteur de recherche et raisonnement dans la Base de Connaissances Locale
     */
    private static function queryLocalKB(string $question, string $scenarioId, string $mode): string
    {
        $q = function_exists('mb_strtolower') ? mb_strtolower($question, 'UTF-8') : strtolower($question);
        $scenario = ScenarioRunner::getScenario($scenarioId);
        $scTitle = $scenario['title'] ?? $scenarioId;

        // --- A. Détection de la liste des questions ou d'un numéro exact (Q1 à Q36) ---
        if (preg_match('/\b(liste|toutes|sommaire|index|catalogue)\b.*question|\bquestions\b|\bq1\s*[-àa]\s*q?36\b/i', $q)) {
            return self::formatTPQuestionsList();
        }

        if (preg_match('/^\s*0*([1-9]|[12][0-9]|3[0-6])\s*$/', $q, $m)
            || preg_match('/\b(?:q|question)\s*#?\s*0*([1-9]|[12][0-9]|3[0-6])\b/i', $q, $m)) {
            return self::formatTPQuestion((int) $m[1]);
        }

        $catalog = self::getTPQuestionsCatalog();
        foreach ($catalog as $num => $item) {
            if (!empty($item['keywords']) && preg_match('/' . $item['keywords'] . '/iu', $q)) {
                return self::formatTPQuestion($num);
            }
        }

        // --- B. Questions Contextuelles Adaptées au Scénario Actuel ---
        if (str_contains($q, 'explique cette faille') || str_contains($q, 'comment fonctionne la faille') || str_contains($q, 'fonctionne cette attaque')) {
            if ($scenario) {
                $teach = $scenario['teaching'] ?? null;
                $intentLine = $teach['intent'] ?? null;
                $breakdownText = '';
                if (!empty($teach['payload_breakdown'])) {
                    $breakdownLines = array_map(
                        static fn(array $b): string => "- `{$b['token']}` → {$b['effect']}",
                        $teach['payload_breakdown']
                    );
                    $breakdownText = "\n\n**Anatomie du payload :**\n" . implode("\n", $breakdownLines);
                }
                $steps = implode("\n- ", $scenario['attack']['step_by_step'] ?? []);
                return "### 🎯 Analyse de la Faille : {$scTitle}\n\n" .
                    ($intentLine ? "**Intention du développeur :** {$intentLine}\n\n" : '') .
                    "**Définition :** {$scenario['theory']['definition']}\n\n" .
                    "**Mécanisme d'exploitation :**\n- {$steps}" .
                    $breakdownText . "\n\n" .
                    "**Impact sur la Confidentialité :** {$scenario['theory']['cia_impact']['confidentiality']}\n\n" .
                    "💡 *Astuce :* Exécutez le payload en mode 🔴 Vulnérable et dépliez le panneau **🔍 Comprendre** pour voir les données réellement extraites.";
            }
        }

        if (str_contains($q, 'pourquoi cette correction') || str_contains($q, 'comment corriger') || str_contains($q, 'pourquoi la correction')) {
            if ($scenario) {
                $teach = $scenario['teaching'] ?? null;
                $fixWhy = $teach['fix_explanation'] ?? $scenario['remediation']['why_it_works'];
                $blacklist = $teach['blacklist_note'] ?? $scenario['remediation']['why_blacklist_fails'];
                $code = $teach['fix_code'] ?? $scenario['remediation']['code_sample'];
                $takeaway = !empty($teach['takeaway']) ? "\n\n**💡 À retenir :** {$teach['takeaway']}" : '';
                return "### 🛡️ Remédiation Structurelle pour : {$scTitle}\n\n" .
                    "**Principe clé :**\n" . $fixWhy . "\n\n" .
                    "**Pourquoi la liste noire (blacklist) échoue ?**\n" . $blacklist . "\n\n" .
                    "**Extrait de code sécurisé :**\n```php\n" . $code . "\n```" . $takeaway;
            }
        }

        if ((str_contains($q, 'liste noire') || str_contains($q, 'blacklist') || str_contains($q, 'à retenir') || str_contains($q, 'a retenir')) && $scenario && !empty($scenario['teaching'])) {
            $teach = $scenario['teaching'];
            return "### 📌 Points clés pour : {$scTitle}\n\n" .
                "**Pourquoi la liste noire ne suffit pas :** {$teach['blacklist_note']}\n\n" .
                "**💡 À retenir :** {$teach['takeaway']}";
        }

        if (str_contains($q, 'mode actif') || str_contains($q, 'mode actuel')) {
            $modeText = ($mode === 'corrected') 
                ? "🟢 **Mode Corrigé (Secured)** : Les entrées sont traitées comme de simples données isolées (requête préparée ou typage strict)."
                : "🔴 **Mode Vulnérable (Vulnerable)** : L'entrée utilisateur est directement concaténée ou interpolée sans validation, modifiant la structure logique.";
            return "Vous observez actuellement le scénario **{$scTitle}** en {$modeText}.";
        }

        // --- C. Dictionnaire Thématique de Cybersécurité Applicative ---
        if (str_contains($q, 'validation') && str_contains($q, 'requête préparée')) {
            return self::formatTPQuestion(9);
        }

        if (str_contains($q, 'pdo')) {
            return self::formatTPQuestion(1);
        }

        if (str_contains($q, 'union')) {
            return "### 🔗 Mécanisme de l'Injection UNION (CWE-89)\n\n" .
                "L'opérateur SQL `UNION` fusionne le résultat de la requête originale de l'application avec une seconde requête arbitraire forgée par l'attaquant.\n\n" .
                "**Deux règles strictes du SGBD :**\n" .
                "1. La requête injectée doit retourner **exactement le même nombre de colonnes** que la requête initiale (déterminé via `ORDER BY 1, 2, 3...`).\n" .
                "2. Les types de colonnes correspondants doivent être compatibles.\n\n" .
                "**Protection :** Typage entier strict (`FILTER_VALIDATE_INT`) et requête préparée PDO.";
        }

        if (str_contains($q, 'blind') || str_contains($q, 'aveugle')) {
            return "### 👁️ Injections Aveugles (Blind SQLi)\n\n" .
                "Une injection est dite **aveugle** quand l'application ne reflète aucune donnée issue de la base et n'affiche aucune erreur SQL.\n\n" .
                "- **Blind Booléenne :** L'attaquant pose des conditions vraies/fausses et observe la réponse binaire (ex: 'Trouvé' vs 'Introuvable').\n" .
                "- **Blind Temporelle :** L'attaquant injecte un délai (`SLEEP(2)`) et déduit l'information en mesurant le temps de réponse HTTP en millisecondes.\n\n" .
                "**Remédiation :** Requêtes préparées avec paramètres liés (`bindValue`), car masquer les erreurs ne supprime pas la faille !";
        }

        if (str_contains($q, 'order by') || str_contains($q, 'liste blanche') || str_contains($q, 'whitelist')) {
            return self::formatTPQuestion(28);
        }

        if (str_contains($q, 'argon2') || str_contains($q, 'bcrypt') || str_contains($q, 'hachage') || str_contains($q, 'md5')) {
            return self::formatTPQuestion(14);
        }

        if (str_contains($q, 'jwt') || str_contains($q, 'none')) {
            return "### 🔑 Vulnérabilité JWT Algorithme 'none' (CWE-347)\n\n" .
                "Les jetons JSON Web Tokens comportent un en-tête `{\"alg\": \"none\"}` prévu par la norme RFC 7519 pour les jetons non signés.\n\n" .
                "**La faille :** Si le serveur fait aveuglément confiance au champ `alg` soumis par le client, l'attaquant modifie son rôle en `admin`, retire la signature et le serveur accepte le jeton sans vérification !\n\n" .
                "**La remédiation :** Imposer côté serveur l'algorithme strict (ex: `HS256`), rejeter explicitement `none`, et comparer les signatures en temps constant via `hash_equals()`.";
        }

        if (str_contains($q, 'cors') || str_contains($q, 'same origin')) {
            return "### 🌐 Sécurité CORS & En-têtes HTTP (CWE-942)\n\n" .
                "**CORS permissif dangereux :** Renvoyer `Access-Control-Allow-Origin: *` avec `Access-Control-Allow-Credentials: true` permet à un site pirate d'aspirer les données privées des utilisateurs connectés.\n\n" .
                "**Bonne pratique :** Valider l'en-tête `Origin` contre une liste blanche exacte de domaines autorisés et émettre les en-têtes défensifs : `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` et `HSTS`.";
        }

        if (str_contains($q, 'dependency confusion') || str_contains($q, 'supply chain')) {
            return "### 📦 Défaillances de la Chaîne Logistique (Supply Chain)\n\n" .
                "- **Dependency Confusion :** Enregistrement d'un paquet du même nom qu'une bibliothèque interne privée sur un registre public avec une version supérieure (9.9.9).\n" .
                "- **Typosquatting :** Création d'un paquet portant un nom trompeur (`phpmailer-utils`) pour piéger les développeurs inattentifs.\n\n" .
                "**Défense :** Espaces de noms délimités (scoped registries), verrouillage strict via lockfiles (`composer.lock`), et interdiction des scripts à l'installation (`--no-scripts`).";
        }

        // --- D. Réponse Didactique Générale Par Défaut ---
        return "### 🎓 Assistant Pédagogique SQLi-LAB\n\n" .
            "Je suis configuré pour vous guider sur l'ensemble du laboratoire de cybersécurité.\n\n" .
            "**Pour le scénario actif ({$scTitle}) :**\n" .
            "- Vous pouvez me demander d'expliquer le fonctionnement de cette faille.\n" .
            "- Vous pouvez me demander pourquoi la correction fonctionne structurellement.\n" .
            "- Vous pouvez m'interroger sur l'une des 36 questions théoriques du TP (ex: *« Réponds à la question 9 »*, *« Rôle de PDO »*, *« Pourquoi OR 1=1 fonctionne ? »*).\n\n" .
            "Utilisez également les suggestions rapides ci-dessous pour démarrer un échange ciblé !";
    }

    /**
     * Connecteur LLM optionnel via API externe
     */
    private static function queryLLM(string $question, string $scenarioId, string $mode, string $apiKey): ?string
    {
        $apiUrl = getenv('LLM_API_URL') ?: 'https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key=' . $apiKey;
        $scenario = ScenarioRunner::getScenario($scenarioId);
        $scTitle = $scenario['title'] ?? $scenarioId;

        $systemPrompt = "Tu es l'assistant pédagogique expert de sqli-lab, plateforme d'enseignement de cybersécurité pour étudiants de 5e année ingénieur. " .
            "Ton rôle est d'expliquer les concepts, les mécanismes de failles et les remédiations structurelles de façon claire, bienveillante et didactique en français. " .
            "Règle de sécurité absolue : Tu réponds dans un cadre d'apprentissage purement défensif. Tu ne fournis jamais d'instructions offensives pour attaquer des cibles réelles. " .
            "Contexte actuel : Scénario actif = '{$scTitle}' ({$scenarioId}), Mode = '{$mode}'.";

        // Détection de l'endpoint : Format Gemini ou Format OpenAI
        $isGemini = str_contains($apiUrl, 'generativelanguage.googleapis.com');

        if ($isGemini) {
            $payload = [
                'contents' => [
                    [
                        'role' => 'user',
                        'parts' => [
                            ['text' => $systemPrompt . "\n\nQuestion de l'étudiant : " . $question]
                        ]
                    ]
                ],
                'generationConfig' => [
                    'temperature' => 0.3,
                    'maxOutputTokens' => 800
                ]
            ];
            $headers = ['Content-Type: application/json'];
        } else {
            // Format OpenAI-compatible (ex: Ollama, vLLM, OpenAI)
            $payload = [
                'model' => getenv('LLM_MODEL') ?: 'gpt-3.5-turbo',
                'messages' => [
                    ['role' => 'system', 'content' => $systemPrompt],
                    ['role' => 'user', 'content' => $question]
                ],
                'temperature' => 0.3,
                'max_tokens' => 800
            ];
            $headers = [
                'Content-Type: application/json',
                'Authorization: Bearer ' . $apiKey
            ];
        }

        try {
            $ch = curl_init($apiUrl);
            curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
            curl_setopt($ch, CURLOPT_POST, true);
            curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($payload));
            curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);
            curl_setopt($ch, CURLOPT_TIMEOUT, 8); // Timeout court pour fluidité UI

            $response = curl_exec($ch);
            $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
            curl_close($ch);

            if ($httpCode >= 200 && $httpCode < 300 && $response) {
                $data = json_decode($response, true);
                if ($isGemini) {
                    return $data['candidates'][0]['content']['parts'][0]['text'] ?? null;
                } else {
                    return $data['choices'][0]['message']['content'] ?? null;
                }
            }
        } catch (\Throwable $e) {
            // Repli transparent sur la base locale
            return null;
        }

        return null;
    }

    /**
     * Suggestions de questions rapides selon le scénario affiché
     */
    public static function getQuickSuggestions(string $scenarioId): array
    {
        $baseSuggestions = [
            'numeric' => [
                'Explique cette faille',
                'Pourquoi cette correction fonctionne ?',
                'Différence entre validation et requête préparée (Q9)',
                'Pourquoi OR 1=1 change le résultat ? (Q5)'
            ],
            'auth' => [
                'Explique cette faille',
                'Comment l\'injection modifie la condition ? (Q12)',
                'Rôle du commentaire -- suivi d\'un espace (Q13)',
                'Pourquoi Argon2id/Bcrypt sont indispensables ? (Q14)'
            ],
            'union' => [
                'Explique cette faille',
                'Pourquoi le même nombre de colonnes est nécessaire ? (Q16)',
                'Comment UNION peut divulguer des données ? (Q17)',
                'Comment le moindre privilège réduit l\'impact ? (Q18)'
            ],
            'errors' => [
                'Explique cette faille',
                'Quelles informations révèlent les erreurs ? (Q19)',
                'Pourquoi supprimer les messages ne supprime pas la faille ? (Q20)',
                'Différence entre message public et journal technique (Q21)'
            ],
            'blind_boolean' => [
                'Explique cette faille',
                'Pourquoi dit-on injection aveugle ? (Q22)',
                'Comment un simple oui/non révèle une info ? (Q23)',
                'Une page sans erreurs est-elle sûre ? (Q24)'
            ],
            'blind_time' => [
                'Explique cette faille',
                'Comment un délai peut révéler une condition ? (Q25)',
                'Pourquoi répéter les mesures de latence ? (Q26)',
                'Quelles autres causes créent des variations de durée ? (Q27)'
            ],
            'order_by' => [
                'Explique cette faille',
                'Pourquoi PDO ne peut lier un identifiant SQL ? (Q28)',
                'Qu\'est-ce qu\'une liste blanche stricte ? (Q29)',
                'Comment sécuriser le choix entre ASC et DESC ? (Q30)'
            ],
            'misconfig_debug' => [
                'Explique cette faille',
                'Pourquoi laisser display_errors est dangereux ?',
                'Comment concevoir un gestionnaire d\'exceptions sécurisé ?'
            ],
            'misconfig_db_privileges' => [
                'Explique cette faille',
                'Dangers du compte root MySQL (privilège FILE)',
                'Comment configurer le moindre privilège MySQL ?'
            ],
            'misconfig_exposed_files' => [
                'Explique cette faille',
                'Dangers de l\'exposition de .env et .git',
                'Comment restreindre le DocumentRoot à public/ ?'
            ],
            'misconfig_headers_cors' => [
                'Explique cette faille',
                'Pourquoi Access-Control-Allow-Origin: * est dangereux avec credentials ?',
                'Quels sont les en-têtes de sécurité HTTP obligatoires ?'
            ],
            'supply_chain_dep_confusion' => [
                'Explique cette faille',
                'Comment fonctionne la Dependency Confusion ?',
                'Comment sécuriser les espaces de noms d\'entreprise ?'
            ],
            'supply_chain_typosquatting' => [
                'Explique cette faille',
                'Comment les attaquants exploitent les hooks post-install ?',
                'Quelles commandes Composer durcissent la CI/CD ?'
            ],
            'supply_chain_integrity_sri' => [
                'Explique cette faille',
                'Qu\'est-ce que le Subresource Integrity (SRI) ?',
                'Pourquoi utiliser hash_equals() plutôt que == ?'
            ],
            'supply_chain_cicd_secrets' => [
                'Explique cette faille',
                'Dangers de l\'événement pull_request_target',
                'Comment isoler les secrets et utiliser OIDC ?'
            ],
            'crypto_weak_hashing' => [
                'Explique cette faille',
                'Pourquoi MD5 et SHA-1 sont vulnérables aux Rainbow Tables ?',
                'Avantages de Argon2id sur Bcrypt'
            ],
            'crypto_hardcoded_secrets' => [
                'Explique cette faille',
                'Dangers d\'avoir des clés codées en dur dans Git',
                'Comment gérer les secrets en production (KMS, Vault) ?'
            ],
            'crypto_ecb_padding' => [
                'Explique cette faille',
                'Pourquoi le mode ECB révèle la structure des données ?',
                'Pourquoi choisir le chiffrement authentifié AES-GCM ?'
            ],
            'crypto_weak_prng' => [
                'Explique cette faille',
                'Différence entre mt_rand() et random_bytes()',
                'Pourquoi hacher les jetons de réinitialisation en BDD ?'
            ],
            'crypto_jwt_none' => [
                'Explique cette faille',
                'Comment fonctionne l\'usurpation via l\'algorithme none ?',
                'Comment valider strictement un jeton JWT en PHP ?'
            ],
        ];

        return $baseSuggestions[$scenarioId] ?? [
            'Explique cette faille',
            'Pourquoi cette correction fonctionne ?',
            'Différence entre validation et requête préparée',
            'Rôle du moindre privilège'
        ];
    }

    /**
     * Formate une question du TP (Q1 à Q36) avec son énoncé exact et sa réponse détaillée
     */
    private static function formatTPQuestion(int $num): string
    {
        $catalog = self::getTPQuestionsCatalog();
        if (!isset($catalog[$num])) {
            return "Question Q{$num} introuvable. Tapez `questions` pour afficher la liste complète (Q1 à Q36).";
        }
        $item = $catalog[$num];
        return "### 📘 Question {$num} (Q{$num})\n\n" .
            "**Question :** {$item['question']}\n\n" .
            "**Réponse :**\n{$item['answer']}";
    }

    /**
     * Retourne la liste complète des 36 questions du TP (Q1 à Q36)
     */
    private static function formatTPQuestionsList(): string
    {
        $catalog = self::getTPQuestionsCatalog();
        $lines = ["### 📚 Liste des 36 Questions du TP (tapez `q1` à `q36`)\n"];
        foreach ($catalog as $num => $item) {
            $lines[] = "- **Q{$num} :** {$item['question']}";
        }
        $lines[] = "\n💡 *Astuce :* Tapez simplement `q1`, `q12`, `q28` ou `q36` pour obtenir la question et sa réponse complète.";
        return implode("\n", $lines);
    }

    /**
     * Catalogue structuré complet des 36 questions théoriques du TP (Q1 à Q36)
     */
    private static function getTPQuestionsCatalog(): array
    {
        return [
            1 => [
                'question' => "Quel est le rôle de PDO en PHP ?",
                'keywords' => 'r[oô]le.*pdo',
                'answer' => "**PDO (PHP Data Objects)** est une couche d'abstraction orientée objet standard pour l'accès aux bases de données en PHP.\n\n" .
                    "Ses rôles principaux sont :\n" .
                    "1. **Uniformisation de l'API :** Permet de changer de SGBD (MySQL, PostgreSQL, SQLite) sans réécrire le code métier.\n" .
                    "2. **Sécurité native (Requêtes préparées) :** Fournit les méthodes `prepare()`, `bindValue()` et `execute()` garantissant la stricte séparation entre syntaxe SQL et données.\n" .
                    "3. **Gestion moderne des erreurs :** Déclenche des exceptions structurées `PDOException` pouvant être interceptées proprement sans exposer d'informations sensibles.",
            ],
            2 => [
                'question' => "La valeur d'un paramètre `id` reçue dans l'URL est-elle fiable ?",
                'keywords' => 'valeur.*id.*re[cç]ue.*url.*fiable|id.*url.*fiable',
                'answer' => "**Non, la valeur de `id` reçue dans l'URL n'est JAMAIS fiable.**\n\n" .
                    "Dans le modèle de menace Web, toute donnée issue du client (URL `\$_GET`, formulaires `\$_POST`, cookies, en-têtes HTTP) est sous le contrôle exclusif de l'utilisateur ou de l'attaquant. Elle doit impérativement être validée (type, plage) et manipulée via des requêtes préparées avant toute utilisation.",
            ],
            3 => [
                'question' => "Quelle est la différence entre la structure d'une requête SQL et la valeur d'un paramètre ?",
                'keywords' => 'diff[eé]rence.*structure.*sql.*valeur.*param[eè]tre',
                'answer' => "- **Structure SQL :** Représente les commandes et la logique grammaticale compilée par le moteur SQL (`SELECT`, `FROM`, `WHERE`, opérateurs `AND`, `OR`, clauses de tri). Elle définit *ce que la requête doit faire*.\n" .
                    "- **Valeurs des paramètres :** Représentent les données scalaires littérales (un entier 42, une chaîne 'Dupont'). Elles définissent *sur quoi la requête opère*.\n\n" .
                    "⚠️ **Cause fondamentale de la SQLi :** La vulnérabilité survient lorsqu'une donnée utilisateur est malencontreusement interprétée comme de la structure SQL par le compilateur.",
            ],
            4 => [
                'question' => "Quelles erreurs de programmation permettent à une entrée utilisateur de modifier le comportement SQL ?",
                'keywords' => 'erreur.*programmation.*modifier.*comportement.*sql',
                'answer' => "1. **Concaténation directe de chaînes :** Ex: `\$sql = \"SELECT * FROM users WHERE id = \" . \$_GET['id'];`.\n" .
                    "2. **Interpolation de variables dans des guillemets doubles :** Ex: `\"SELECT * WHERE name = '\$name'\"`.\n" .
                    "3. **Absence de validation de type :** Ne pas vérifier qu'un identifiant attendu est un entier strict avant utilisation.\n" .
                    "4. **Émulation de requêtes préparées mal configurée :** Laisser `PDO::ATTR_EMULATE_PREPARES => true` qui effectue une simple concaténation avec échappement côté PHP au lieu d'une vraie préparation serveur.",
            ],
            5 => [
                'question' => "Pourquoi la saisie `1 OR 1=1` modifie-t-elle le résultat de la requête numérique ?",
                'keywords' => 'pourquoi.*or 1=1.*change|pourquoi.*or 1=1.*modifie',
                'answer' => "La requête devient : `SELECT * FROM students WHERE id = 1 OR 1=1`.\n\n" .
                    "L'opérateur logique `OR` évalue la condition globale à VRAI dès que l'un des termes est vrai. Comme `1=1` est une tautologie universellement vraie, la condition est satisfaite pour **chaque enregistrement** de la table `students`, neutralisant totalement le filtre unitaire et renvoyant toutes les lignes.",
            ],
            6 => [
                'question' => "Quelle est la cause racine des vulnérabilités d'injection SQL ?",
                'keywords' => 'cause.*racine',
                'answer' => "La cause racine est l'absence de **frontière hermétique entre les instructions de contrôle (code) et les données non fiables**. Lorsque des chaînes externes sont concaténées dans la requête, le parseur SQL ne peut pas distinguer ce qui relève de l'intention du développeur de ce qui relève de l'entrée de l'attaquant.",
            ],
            7 => [
                'question' => "Quel est l'impact d'une injection SQL sur la confidentialité des données ?",
                'keywords' => 'impact.*confidentialit[eé]',
                'answer' => "L'attaquant peut exfiltrer l'intégralité des données confidentielles stockées en base : données personnelles d'étudiants (adresses, notes), identifiants et empreintes de mots de passe de la table `users`, jetons d'API secrets, et métadonnées du schéma (`information_schema`).",
            ],
            8 => [
                'question' => "Masquer ou bloquer un champ côté HTML/JavaScript corrige-t-il une faille SQL ?",
                'keywords' => 'masquer.*champ.*html.*corrige',
                'answer' => "**Non, masquer ou désactiver un champ côté HTML ne résout absolument rien.**\n\n" .
                    "Le code HTML et JavaScript s'exécute sur le navigateur de l'utilisateur, qui en a le contrôle total. Un attaquant peut modifier le DOM, désactiver les restrictions ou forger directement la requête HTTP via cURL, un script Python ou Burp Suite sans passer par le formulaire du navigateur.",
            ],
            9 => [
                'question' => "Quelle est la différence entre validation des données et requête préparée ?",
                'keywords' => 'diff.*validation.*requ[eê]te.*pr[eé]par[eé]e',
                'answer' => "- **Validation des données :** Vérifie la conformité de l'entrée (ex: `filter_var(\$id, FILTER_VALIDATE_INT)`). Elle agit en amont au niveau HTTP mais n'offre aucune protection pour les champs de texte libre (ex: noms contenant une apostrophe).\n" .
                    "- **Requête préparée :** Transmet séparément l'instruction SQL pré-compilée et les paramètres au SGBD. La valeur transmise est garantie d'être traitée uniquement comme une donnée littérale, même si elle contient des guillemets ou des mots-clés SQL.",
            ],
            10 => [
                'question' => "Pourquoi la validation seule ne suffit-elle pas toujours contre les injections SQL ?",
                'keywords' => 'pourquoi.*validation.*seule.*ne.*suffit.*pas',
                'answer' => "Pour les paramètres textuels légitimes (noms avec apostrophes comme *O'Connor*, descriptions, adresses email), la validation ne peut pas interdire les caractères syntaxiques SQL (`'`, `-`, `;`) sous peine de bloquer des utilisateurs normaux. Seule la requête préparée permet d'accepter ces caractères sans risque d'injection.",
            ],
            11 => [
                'question' => "Comment sécuriser un nom de colonne ou une direction de tri dynamique en SQL ?",
                'keywords' => 's[eé]curiser.*nom.*colonne.*direction.*tri',
                'answer' => "Puisque la norme SQL et PDO interdisent de paramétrer les identifiants structurels (colonnes, clauses `ASC`/`DESC`), il faut utiliser une **liste blanche stricte (Allowlist Mapping)** :\n" .
                    "```php\n" .
                    "\$allowedCols = ['name' => 'name', 'price' => 'price'];\n" .
                    "\$column = \$allowedCols[\$_GET['sort']] ?? 'name';\n" .
                    "\$dir = (strtoupper(\$_GET['dir'] ?? 'ASC') === 'DESC') ? 'DESC' : 'ASC';\n" .
                    "```",
            ],
            12 => [
                'question' => "Comment l'injection `' OR '1'='1' -- ` modifie-t-elle la condition d'authentification ?",
                'keywords' => 'injection.*modifie.*condition.*authentification',
                'answer' => "La requête vulnérable est : `SELECT * FROM users WHERE username = '\$username' AND password = '\$password'`.\n\n" .
                    "En injectant `' OR '1'='1' -- `, la clause WHERE devient : `WHERE username = '' OR '1'='1' -- ' AND password = ...`.\n" .
                    "La vérification du mot de passe est commentée par `-- `, et la condition `1=1` étant vraie, la requête renvoie le premier utilisateur de la table (le compte admin).",
            ],
            13 => [
                'question' => "Quel est le rôle du commentaire `-- ` suivi d'un espace en MySQL ?",
                'keywords' => 'r[oô]le.*commentaire.*espace.*mysql',
                'answer' => "En MySQL, la séquence `-- ` (deux tirets **suivis d'au moins un espace**) introduit un commentaire de fin de ligne. Tout le reste de la requête est ignoré par le parseur.\n" .
                    "*Note technique :* L'espace est obligatoire pour éviter que MySQL ne confonde la séquence avec un opérateur de double négation mathématique ou de décrémentation (`--`).",
            ],
            14 => [
                'question' => "Pourquoi ne faut-il jamais stocker les mots de passe en clair en base de données ?",
                'keywords' => 'pourquoi.*pas.*stocker.*mot.*de.*passe.*clair',
                'answer' => "Si la base de données est compromise (SQLi, fuite de sauvegarde, accès physique), les mots de passe en clair permettent à l'attaquant d'usurper immédiatement les comptes des victimes sur la plateforme et sur d'autres services en exploitant la réutilisation de mots de passe (Credential Stuffing).",
            ],
            15 => [
                'question' => "En quoi le hachage des mots de passe et les requêtes préparées sont-ils complémentaires ?",
                'keywords' => 'hachage.*requ[eê]tes.*pr[eé]par[eé]es.*compl[eé]mentaires',
                'answer' => "- **La requête préparée** protège l'application au moment de la requête SQL (empêche l'attaquant de court-circuiter la vérification d'authentification).\n" .
                    "- **Le hachage lent avec sel (Argon2id / Bcrypt)** protège les données au repos en cas de fuite de la base de données, rendant l'inversion par force brute impossible sur GPU.",
            ],
            16 => [
                'question' => "Pourquoi une injection `UNION` impose-t-elle le même nombre de colonnes ?",
                'keywords' => 'pourquoi.*m[eê]me.*nombre.*colonnes.*union',
                'answer' => "L'opérateur SQL `UNION` combine les lignes retournées par deux requêtes `SELECT` distinctes au sein d'une même matrice de résultats. Le SGBD exige donc que les deux requêtes possèdent rigoureusement le même nombre de colonnes et des types de données compatibles pour chaque position.",
            ],
            17 => [
                'question' => "Comment une requête `UNION` peut-elle divulguer des données d'une autre table ?",
                'keywords' => 'comment.*union.*peut.*divulguer.*donn[eé]es',
                'answer' => "En fixant un identifiant inexistant dans la requête initiale (ex: `category_id = -1`), la première requête ne renvoie aucune ligne. La seconde requête injectée (`UNION SELECT id, username, email FROM users`) fournit alors ses propres données confidentielles qui sont affichées dans les champs prévus pour le produit.",
            ],
            18 => [
                'question' => "Comment le principe du moindre privilège MySQL réduit-il l'impact d'une SQLi ?",
                'keywords' => 'moindre.*privil[eè]ge.*mysql.*r[eé]duit.*impact',
                'answer' => "Si le compte MySQL utilisé par l'application web (`sqli_app_user`) n'a de droits que sur la table `products` et aucun droit sur `users`, `audit_logs` ou `information_schema`, une tentative d'injection UNION vers `users` est immédiatement rejetée par le SGBD avec une erreur de permission `Access denied`.",
            ],
            19 => [
                'question' => "Quelles informations sensibles peuvent révéler les messages d'erreur SQL ?",
                'keywords' => 'quelles.*informations.*r[eé]v[eé]ler.*erreurs',
                'answer' => "Les messages d'erreur non masqués dévoilent : le type et la version du SGBD (ex: MySQL 8.0.35), la syntaxe exacte de la requête interne, le nom des tables et des colonnes, et les chemins absolus des fichiers sources sur le serveur (`/var/www/html/...`).",
            ],
            20 => [
                'question' => "Pourquoi supprimer les messages d'erreur visibles ne supprime-t-il pas la faille SQLi ?",
                'keywords' => 'pourquoi.*supprimer.*messages.*visibles.*ne.*supprime.*pas.*sqli',
                'answer' => "Masquer les erreurs supprime uniquement le canal de communication visuel direct, mais la vulnérabilité de concaténation SQL reste active. L'attaquant utilisera alors des techniques d'injection aveugle (Blind Boolean ou Blind Time-based) pour extraire les données sans afficher d'erreurs.",
            ],
            21 => [
                'question' => "Quelle est la différence entre un message public et un journal technique serveur ?",
                'keywords' => 'diff[eé]rence.*message.*public.*journal.*technique',
                'answer' => "- **Message Public :** Doit être neutre et opaque (ex: *« Une erreur est survenue. Réf: SEC-4910 »*), sans divulguer de détails techniques à l'utilisateur.\n" .
                    "- **Journal Technique (Logs serveur) :** Doit enregistrer tous les détails (stack trace, horodatage, IP, requête exécutée) dans un fichier privé inaccessible depuis le Web pour permettre l'analyse par les équipes de sécurité.",
            ],
            22 => [
                'question' => "Pourquoi parle-t-on d'« injection aveugle » (Blind SQLi) ?",
                'keywords' => 'pourquoi.*dit.*on.*injection.*aveugle|pourquoi.*parle.*injection.*aveugle',
                'answer' => "On qualifie l'injection d'« aveugle » car l'application ne reflète aucune donnée issue de la base dans la page HTML et n'affiche aucun message d'erreur du SGBD. L'attaquant ne peut pas « voir » directement le résultat de ses requêtes.",
            ],
            23 => [
                'question' => "Comment une simple réponse Oui/Non révèle-t-elle une information confidentielle ?",
                'keywords' => 'comment.*simple.*oui.*non.*r[eé]v[eè]le.*information',
                'answer' => "L'attaquant pose une succession de questions logiques binaires au SGBD (ex: *« Le 1er caractère du mot de passe a-t-il un code ASCII > 70 ? »*). En observant le comportement binaire de la page (Produit trouvé vs Produit introuvable), il procède par recherche dichotomique pour reconstituer chaque caractère en 7 requêtes seulement.",
            ],
            24 => [
                'question' => "Une page web sans erreur visible est-elle forcément sûre contre les SQLi ?",
                'keywords' => 'page.*sans.*erreurs.*visibles.*s[uû]re',
                'answer' => "**Non.** Une page sans erreurs visibles peut tout à fait être vulnérable à des injections aveugles booléennes ou temporelles. La sécurité d'un système se mesure à la robustesse structurelle de son code, pas à l'absence de messages d'erreur.",
            ],
            25 => [
                'question' => "Comment un délai d'exécution (`SLEEP`) peut-il révéler une condition SQL ?",
                'keywords' => 'comment.*d[eé]lai.*peut.*r[eé]v[eé]ler.*condition',
                'answer' => "L'attaquant injecte une fonction conditionnelle comme `IF(condition, SLEEP(2), 0)`. Si l'assertion est vraie, le serveur MySQL marque une pause de 2 secondes avant de répondre. Si l'assertion est fausse, la réponse est instantanée. Le chronomètre devient le canal de lecture des données.",
            ],
            26 => [
                'question' => "Pourquoi faut-il répéter les mesures lors d'une attaque Blind Time-based ?",
                'keywords' => 'pourquoi.*r[eé]p[eé]ter.*mesures',
                'answer' => "Pour distinguer un délai délibérément provoqué par `SLEEP()` d'une fluctuation aléatoire de latence réseau (gigue), d'un pic de charge processeur ou d'un verrou temporaire en base de données.",
            ],
            27 => [
                'question' => "Quelles autres causes peuvent faire varier la durée d'une réponse HTTP ?",
                'keywords' => 'autres.*causes.*variations.*dur[eé]e',
                'answer' => "Congestion du réseau, mise en veille de disques, saturation du pool de connexions MySQL, exécution concomitante de sauvegardes, déclenchement du Garbage Collector PHP, ou contention de verrous de tables.",
            ],
            28 => [
                'question' => "Pourquoi PDO ne permet-il pas de lier un identifiant SQL (colonne, table) en paramètre ?",
                'keywords' => 'pourquoi.*pdo.*pas.*lier.*identifiant',
                'answer' => "Dans le protocole SQL, les paramètres liés (`:param`) ne remplacent que des **valeurs scalaires littérales**. Les identifiants (noms de tables, de colonnes, opérateurs de tri `ASC`/`DESC`) déterminent la grammaire même du plan d'exécution de la requête. Ils doivent être connus lors de la phase de préparation.",
            ],
            29 => [
                'question' => "Qu'est-ce qu'une liste blanche (Allowlist) en sécurité applicative ?",
                'keywords' => 'qu.*est.*ce.*qu.*une.*liste.*blanche',
                'answer' => "Une liste blanche est une politique de sécurité positive qui définit explicitement l'ensemble fini des valeurs légitimes autorisées. Toute entrée qui n'appartient pas strictement à cet ensemble est rejetée ou remplacée par une valeur par défaut sûre.",
            ],
            30 => [
                'question' => "Comment sécuriser le choix entre `ASC` et `DESC` dans un tri SQL ?",
                'keywords' => 's[eé]curiser.*choix.*entre.*asc.*desc',
                'answer' => "Par validation stricte via opérateur ternaire ou liste blanche binaire :\n" .
                    "```php\n" .
                    "\$direction = (strtoupper(\$_GET['dir'] ?? 'ASC') === 'DESC') ? 'DESC' : 'ASC';\n" .
                    "```",
            ],
            31 => [
                'question' => "Quelle est la cause commune à toutes les variantes d'injections SQL ?",
                'keywords' => 'cause.*commune.*injections.*sql',
                'answer' => "L'absence de délimitation étanche entre le flux de contrôle (les instructions de la requête SQL) et le flux de données (les valeurs non fiables fournies par l'utilisateur), résultant de la concaténation de chaînes de caractères.",
            ],
            32 => [
                'question' => "Une application n'affichant aucune erreur peut-elle rester vulnérable aux SQLi ?",
                'keywords' => 'application.*sans.*erreur.*rester.*vuln[eé]rable',
                'answer' => "**Oui**, elle peut être pleinement compromise par des injections aveugles (Blind Boolean ou Blind Time-based), où l'attaquant exploite les canaux auxiliaires logiques ou temporels sans générer d'erreur visible.",
            ],
            33 => [
                'question' => "Comment différencier validation, requêtes préparées, contrôle d'accès et moindre privilège ?",
                'keywords' => 'diff[eé]rencier.*validation.*requ[eê]tes.*contr[oô]le.*moindre.*privil[eè]ge',
                'answer' => "1. **Validation :** Contrôle aux frontières de l'application (HTTP) pour vérifier la conformité du format attendu.\n" .
                    "2. **Requêtes Préparées :** Séparation structurelle code/donnée au niveau du SGBD empêchant l'altération de la syntaxe SQL.\n" .
                    "3. **Contrôle d'Accès :** Vérification au niveau applicatif que l'utilisateur connecté a le droit légitime d'accéder à la ressource demandée.\n" .
                    "4. **Moindre Privilège :** Cloisonnement de l'utilisateur de base de données MySQL pour limiter les dégâts en cas de brèche résiduelle.",
            ],
            34 => [
                'question' => "Quelles sont les limites des requêtes préparées sur les éléments structurels SQL ?",
                'keywords' => 'limites.*requ[eê]tes.*pr[eé]par[eé]es.*structurels',
                'answer' => "Les requêtes préparées ne peuvent s'appliquer qu'aux littéraux de données (valeurs de filtres `WHERE`). Elles sont incapables de sécuriser dynamiquement les éléments structurels : noms de tables, noms de colonnes, clauses `ORDER BY` ou `GROUP BY`. Ces derniers exigent obligatoirement une liste blanche stricte côté applicatif.",
            ],
            35 => [
                'question' => "Comment démontrer expérimentalement qu'une vulnérabilité SQLi a bien été corrigée ?",
                'keywords' => 'd[eé]montrer.*exp[eé]rimentalement.*vuln[eé]rabilit[eé].*corrig[eé]e',
                'answer' => "En soumettant la même batterie de tests que lors de l'attaque et en vérifiant simultanément :\n" .
                    "1. **Non-Régression Fonctionnelle :** L'entrée nominale légitime renvoie toujours le résultat métier attendu.\n" .
                    "2. **Innocuité de la Charge Utile :** Le payload d'injection (ex: `1 OR 1=1`) est soit rejeté avec un code HTTP 400 (rejet en amont), soit recherché littéralement sans modifier la logique SQL.",
            ],
            36 => [
                'question' => "Quelles précautions prendre avant de distribuer un laboratoire volontairement vulnérable ?",
                'keywords' => 'pr[eé]cautions.*distribuer.*laboratoire.*vuln[eé]rable',
                'answer' => "1. **Isolement Réseau :** Lier les conteneurs uniquement sur `127.0.0.1` sans exposition sur Internet.\n" .
                    "2. **Données Factices :** N'utiliser que des données fictives sans aucun secret réel d'entreprise.\n" .
                    "3. **Absence de Sortie Arbitraire :** Bloquer les connexions sortantes depuis le conteneur.\n" .
                    "4. **Avertissement Légal :** Mentionner formellement l'interdiction de déploiement en production.",
            ],
        ];
    }
}

