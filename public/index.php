<?php
/**
 * SQLi SEC LAB — Laboratoire Pédagogique Avancé de Sécurité Applicative
 * 20 Ateliers Interactifs • 4 Pôles Majeurs OWASP :
 * - Partie 1 : Injections SQL (7 Ateliers)
 * - Partie 2 : Mauvaises Configurations / Misconfiguration (4 Ateliers)
 * - Partie 3 : Chaîne Logistique Logicielle / Supply Chain (4 Ateliers)
 * - Partie 4 : Défaillances Cryptographiques / Cryptographic (5 Ateliers)
 * 
 * PHP 8.2+ · PDO MySQL & SQLite Fallback · Vanilla JS · Zéro CDN
 */

declare(strict_types=1);

require_once dirname(__DIR__) . '/src/Database.php';
require_once dirname(__DIR__) . '/src/ScenarioRunner.php';
require_once dirname(__DIR__) . '/src/ChatbotAssistant.php';

use SqliLab\Database;
use SqliLab\ScenarioRunner;
use SqliLab\ChatbotAssistant;

// Action AJAX : Réinitialisation BDD
if (($_GET['action'] ?? '') === 'reset_database' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    header('Content-Type: application/json');
    echo json_encode(Database::reset());
    exit;
}

$dbHealth     = Database::checkHealth();
$dbDriver     = Database::getDriverName();
$rawRegistry  = ScenarioRunner::getRegistry();

// Construction du registre unifié des 20 scénarios
$scenarios = [];
$scenarioCounter = 1;

foreach ($rawRegistry as $id => $raw) {
    $part = (int)($raw['part'] ?? 1);
    $group = match ($part) {
        1 => 'INJECTIONS SQL',
        2 => 'MISCONFIGURATION',
        3 => 'SUPPLY CHAIN',
        4 => 'CRYPTOGRAPHIE',
        default => 'CYBERSÉCURITÉ'
    };

    $scenarios[$id] = [
        'id'              => $id,
        'part'            => $part,
        'group'           => $group,
        'code'            => str_pad((string)$scenarioCounter, 2, '0', STR_PAD_LEFT),
        'title'           => $raw['title'] ?? ucfirst($id),
        'subtitle'        => ($raw['cwe'] ?? '') . ' • ' . ($raw['owasp'] ?? ''),
        'cwe'             => $raw['cwe'] ?? 'CWE non spécifié',
        'owasp'           => $raw['owasp'] ?? 'OWASP Top 10',
        'criticality'     => $raw['criticality'] ?? 'MOYENNE',
        'desc'            => $raw['theory']['definition'] ?? "Atelier d'évaluation de sécurité applicative.",
        'exploit_preview' => $raw['entry_point'] ?? "GET /scenario?id=1",
        'fields'          => $raw['sandbox']['form_fields'] ?? [],
        'payloads'        => array_map(function ($p) {
            return [
                'label' => $p['label'] ?? 'Payload',
                'data'  => $p['inputs'] ?? []
            ];
        }, $raw['attack']['interactive_payloads'] ?? []),
        'theory'          => $raw['theory'] ?? [],
        'remediation'     => $raw['remediation'] ?? [],
        'attack'          => $raw['attack'] ?? []
    ];
    $scenarioCounter++;
}

// Routage & Posture
$scenarioParam = $_GET['scenario'] ?? null;
$isHome = empty($scenarioParam) || $scenarioParam === 'home' || !isset($scenarios[$scenarioParam]);
$currentKey = $isHome ? 'home' : $scenarioParam;
$scenarioInfo = !$isHome ? $scenarios[$currentKey] : null;

$modeParam = $_GET['mode'] ?? 'vuln';
$secureMode = ($modeParam === 'secure' || $modeParam === 'corrected');

// Extraction des paramètres du scénario
$params = [];
if (!$isHome && $scenarioInfo) {
    foreach ($scenarioInfo['fields'] as $field) {
        $fieldName = $field['name'];
        $params[$fieldName] = $_GET[$fieldName] ?? $field['default'] ?? '';
    }
}

// Exécution du scénario
$executionResult = null;
if (!$isHome && $scenarioInfo) {
    $executionResult = ScenarioRunner::run($currentKey, $params, $secureMode ? 'corrected' : 'vulnerable');
}

/**
 * Échappe le HTML puis formate les extraits entre backticks `...` en <code>...</code> (zéro XSS).
 */
function formatTeachingText(string $text): string
{
    $escaped = htmlspecialchars($text, ENT_QUOTES, 'UTF-8');
    return preg_replace('/`([^`]+)`/', '<code>$1</code>', $escaped) ?? $escaped;
}

// Suggestions Chatbot
$quickSuggestions = !$isHome ? array_merge(ChatbotAssistant::getQuickSuggestions($currentKey), ['Liste des 36 questions (Q1–Q36)']) : [
    "Liste des 36 questions (Q1–Q36)",
    "Qu'est-ce que l'injection SQL et pourquoi est-elle critique ?",
    "Quelle est la différence entre requêtes préparées et listes noires ?",
    "Pourquoi le mode debug ne doit-il jamais être activé en production ?",
    "Comment fonctionne une attaque par substitution de dépendance ?"
];
?>
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= !$isHome ? htmlspecialchars($scenarioInfo['title']) . ' • ' : '' ?>SQLi SEC LAB • 20 Ateliers</title>
    <link rel="icon" type="image/png" href="assets/media/logosite.png">
    <link rel="stylesheet" href="assets/style.css">
</head>
<body class="<?= $secureMode ? 'theme-secure' : 'theme-vulnerable' ?>">

<!-- Mascotte Flottante Évasive (anime2.png) -->
<div class="cyber-character-container" id="cyberMascot" data-scenario="<?= htmlspecialchars($currentKey) ?>" title="Mascotte Cyber — Impossible à attraper !">
    <div class="character-speech-bubble" id="mascotSpeechBubble">
        <span class="speech-tag">Cyber Conseil</span>
        <span id="mascotMessageText"><?= $isHome ? 'Bienvenue sur les 20 ateliers de sécurité !' : 'Teste les payloads en 1-clic ci-dessous !' ?></span>
    </div>
    <div class="cyber-character-wrapper">
        <img src="assets/media/anime2.png" alt="Mascotte" class="character-mascot-img">
    </div>
</div>

<!-- ===================================================================
     HEADER FIXE : LOGO & NOM À GAUCHE • NAV & CONTRÔLES BIEN ORGANISÉS À DROITE
     =================================================================== -->
<header class="main-header">
    <div class="header-inner">
        <a href="index.php" class="brand-block">
            <img src="assets/media/logosite.png" alt="Logo" class="brand-logo-img">
            <div class="brand-text">
                <span class="brand-title">SQLi SEC LAB</span>
                <span class="brand-tag">Web Security • USTO L5 ING</span>
            </div>
        </a>

        <div class="header-right-group">
            <nav class="header-nav">
                <ul>
                    <?php if ($isHome): ?>
                        <li><a href="index.php" class="active">Accueil</a></li>
                        <li><a href="#polesSection">Les 4 Pôles</a></li>
                        <li><a href="#scenariosGrid">Ateliers (20)</a></li>
                    <?php else: ?>
                        <li><a href="index.php">← Retour aux 20 Ateliers</a></li>
                    <?php endif; ?>
                </ul>
            </nav>

            <?php if (!$isHome): ?>
                <!-- Sélecteur de Mode Segmenté -->
                <div class="mode-toggle-group">
                    <a href="?scenario=<?= urlencode($currentKey) ?>&mode=vuln<?= !empty($params) ? '&' . http_build_query($params) : '' ?>" 
                       class="mode-btn <?= !$secureMode ? 'active-vuln' : '' ?>">
                        🔴 Vulnérable
                    </a>
                    <a href="?scenario=<?= urlencode($currentKey) ?>&mode=secure<?= !empty($params) ? '&' . http_build_query($params) : '' ?>" 
                       class="mode-btn <?= $secureMode ? 'active-sec' : '' ?>">
                        🟢 Corrigé
                    </a>
                </div>
            <?php endif; ?>

            <!-- Outils -->
            <button type="button" class="header-ai-btn" id="btn_toggle_chat" title="Ouvrir l'Assistant Pédagogique IA">
                <span>🎓</span>
                <span>Assistant IA</span>
            </button>
            <button type="button" class="hub-link-btn" id="btn_open_reset_modal" title="Réinitialiser les données de la base">
                🔄 Reset BDD
            </button>
            <a href="guide.html" class="hub-link-btn">📖 Guide TP</a>
        </div>
    </div>
</header>

<!-- État caché pour scripts JS -->
<input type="hidden" id="active_scenario_id" value="<?= htmlspecialchars($currentKey) ?>">
<input type="hidden" id="active_mode" value="<?= $secureMode ? 'corrected' : 'vulnerable' ?>">

<?php if ($isHome): ?>
    <!-- ===================================================================
         1. HERO SECTION : LA PREMIÈRE (PURE VIDÉO DE FOND SEULE SANS OVERLAY)
         =================================================================== -->
    <section class="hero-clean-video-section">
        <!-- PURE VIDÉO DE FOND SEULE -->
        <video autoplay muted loop playsinline class="pure-video-background">
            <source src="assets/media/back.mp4" type="video/mp4">
        </video>

        <div class="hero-content-float-card">
            <div class="hero-pill-badge">Travaux Pratiques • Cybersécurité Web &amp; Injections SQL</div>
            <h1>Plateforme d'Évaluation des Injections SQL</h1>
            <span class="hero-highlight-phrase">Comprendre, expérimenter &amp; sécuriser les applications Web</span>
            <p>
                Explorez 20 ateliers pratiques couvrant le Top 10 OWASP : injections SQL directes et aveugles, mauvaises configurations serveur, failles de la chaîne logistique logicielle et défaillances cryptographiques.
            </p>
            <div style="display: flex; gap: 12px; flex-wrap: wrap;">
                <button class="hero-action-btn" onclick="document.getElementById('polesSection').scrollIntoView({behavior: 'smooth'})">
                    <span>Explorer les 4 Pôles</span>
                    <span>&darr;</span>
                </button>
                <button class="hero-action-btn" style="background: rgba(2, 132, 199, 0.08); color: var(--primary-blue); border: 1.5px solid var(--border-blue); box-shadow: none;" onclick="document.getElementById('scenariosGrid').scrollIntoView({behavior: 'smooth'})">
                    <span>Voir les 20 Ateliers</span>
                    <span>&rarr;</span>
                </button>
            </div>
        </div>

        <div class="hero-side-preview">
            <div class="preview-inner-box">
                <video autoplay muted loop playsinline>
                    <source src="assets/media/vid.mp4" type="video/mp4">
                </video>
            </div>
            <div class="preview-bottom-info">
                <span>Moteur : <?= htmlspecialchars($dbDriver) ?></span>
                <span style="color: var(--primary-blue); font-weight: 700;">20 Scénarios Prêts</span>
            </div>
        </div>
    </section>

    <!-- ===================================================================
         2. LES 4 PÔLES MAJEURS (QUAND JE DESCENDS JE TROUVE LES 4)
         =================================================================== -->
    <section id="polesSection" class="poles-container">
        <div class="poles-heading-card">
            <h2>Les 4 Pôles Majeurs de Sécurité Applicative</h2>
            <p>Cliquez sur l'un des 4 pôles pour descendre directement et afficher ses fonctionnalités dédiées</p>
        </div>

        <div class="poles-4-grid">
            <!-- PÔLE 1 -->
            <div class="pole-card pole-1" onclick="selectPole('1')">
                <div>
                    <div class="pole-top-row">
                        <span class="pole-icon">💉</span>
                        <span class="pole-badge-count">7 Ateliers</span>
                    </div>
                    <h3>Pôle 1 : Injections SQL (SQLi)</h3>
                    <span class="pole-owasp-ref">OWASP A03:2021 — Injection • CWE-89</span>
                    <p>
                        Altération de syntaxe SQL : injection numérique, bypass d'authentification (<code>admin' --</code>), UNION, error-based, blind booléenne, blind temporelle (<code>SLEEP</code>) et ORDER BY.
                    </p>
                    <div class="pole-scenarios-pills">
                        <span class="pole-pill">01. Numérique</span>
                        <span class="pole-pill">02. Auth Bypass</span>
                        <span class="pole-pill">03. UNION</span>
                        <span class="pole-pill">04. Error-based</span>
                        <span class="pole-pill">05. Blind Bool</span>
                        <span class="pole-pill">06. Blind Time</span>
                        <span class="pole-pill">07. ORDER BY</span>
                    </div>
                </div>
                <button type="button" class="btn-pole-action">
                    <span>Afficher les 7 ateliers SQLi</span>
                    <span>&darr;</span>
                </button>
            </div>

            <!-- PÔLE 2 -->
            <div class="pole-card pole-2" onclick="selectPole('2')">
                <div>
                    <div class="pole-top-row">
                        <span class="pole-icon">⚙️</span>
                        <span class="pole-badge-count">4 Ateliers</span>
                    </div>
                    <h3>Pôle 2 : Mauvaises Configurations</h3>
                    <span class="pole-owasp-ref">OWASP A05:2021 — Security Misconfiguration</span>
                    <p>
                        Défauts de durcissement et exposition d'informations : mode debug actif avec stack trace et secrets d'environnement, privilèges DB excessifs, fichiers sensibles (.env, .git) et CORS permissif.
                    </p>
                    <div class="pole-scenarios-pills">
                        <span class="pole-pill">08. Mode Debug</span>
                        <span class="pole-pill">09. Droits BD</span>
                        <span class="pole-pill">10. Fichiers .env</span>
                        <span class="pole-pill">11. CORS Permissif</span>
                    </div>
                </div>
                <button type="button" class="btn-pole-action">
                    <span>Afficher les 4 ateliers Misconfig</span>
                    <span>&darr;</span>
                </button>
            </div>

            <!-- PÔLE 3 -->
            <div class="pole-card pole-3" onclick="selectPole('3')">
                <div>
                    <div class="pole-top-row">
                        <span class="pole-icon">📦</span>
                        <span class="pole-badge-count">4 Ateliers</span>
                    </div>
                    <h3>Pôle 3 : Chaîne Logistique Logicielle</h3>
                    <span class="pole-owasp-ref">OWASP A06 / A08:2021 — Supply Chain • CWE-829</span>
                    <p>
                        Compromission du cycle de build : confusion de paquets (Dependency Confusion v9.9.9), typosquatting sur packages tiers, intégrité SRI absente et fuite de secrets CI/CD.
                    </p>
                    <div class="pole-scenarios-pills">
                        <span class="pole-pill">12. Dep Confusion</span>
                        <span class="pole-pill">13. Typosquatting</span>
                        <span class="pole-pill">14. Intégrité SRI</span>
                        <span class="pole-pill">15. Secrets CI/CD</span>
                    </div>
                </div>
                <button type="button" class="btn-pole-action">
                    <span>Afficher les 4 ateliers Supply Chain</span>
                    <span>&darr;</span>
                </button>
            </div>

            <!-- PÔLE 4 -->
            <div class="pole-card pole-4" onclick="selectPole('4')">
                <div>
                    <div class="pole-top-row">
                        <span class="pole-icon">🔐</span>
                        <span class="pole-badge-count">5 Ateliers</span>
                    </div>
                    <h3>Pôle 4 : Défaillances Cryptographiques</h3>
                    <span class="pole-owasp-ref">OWASP A02:2021 — Cryptographic Failures • CWE-327</span>
                    <p>
                        Faiblesses dans les primitives de chiffrement : hachage faible MD5 sans sel vs Argon2id/Bcrypt, clés secrètes hardcodées, mode ECB déterministe, aléa faible rand() et bypass JWT "none".
                    </p>
                    <div class="pole-scenarios-pills">
                        <span class="pole-pill">16. Hachage MD5</span>
                        <span class="pole-pill">17. Clés en dur</span>
                        <span class="pole-pill">18. Chiffrement ECB</span>
                        <span class="pole-pill">19. Aléa rand()</span>
                        <span class="pole-pill">20. JWT "none"</span>
                    </div>
                </div>
                <button type="button" class="btn-pole-action">
                    <span>Afficher les 5 ateliers Crypto</span>
                    <span>&darr;</span>
                </button>
            </div>
        </div>
    </section>

    <!-- ===================================================================
         3. GRILLE COMPLÈTE DES ATELIERS (DESIGN COMME AVANT)
         =================================================================== -->
    <section id="scenariosGrid" class="scenarios-grid-container" style="padding-top: 0;">
        <div class="scenarios-heading-block">
            <h2>Catalogue des Ateliers Pédagogiques</h2>
            <p>Sélectionnez un pôle ou recherchez une vulnérabilité, puis cliquez pour tester chaque fonctionnalité individuellement</p>
        </div>

        <!-- Filtres et Recherche -->
        <div class="filter-toolbar">
            <div class="filter-pills-group">
                <button type="button" class="filter-btn active" data-part="all">Tous (20)</button>
                <button type="button" class="filter-btn" data-part="1">💉 Injections SQL (7)</button>
                <button type="button" class="filter-btn" data-part="2">⚙️ Misconfiguration (4)</button>
                <button type="button" class="filter-btn" data-part="3">📦 Supply Chain (4)</button>
                <button type="button" class="filter-btn" data-part="4">🔐 Cryptographique (5)</button>
            </div>

            <div class="search-box-wrap">
                <span>🔍</span>
                <input type="text" id="scenarioSearchInput" class="search-input-field" placeholder="Rechercher (UNION, CWE-89, JWT, .env)...">
            </div>
        </div>

        <!-- 20 Cartes modulaires comme avant -->
        <div class="cards-7-light-grid">
            <?php foreach ($scenarios as $key => $sc): 
                $critSlug = strtoupper(substr($sc['criticality'], 0, 4));
            ?>
                <a href="?scenario=<?= urlencode($key) ?>&mode=<?= $secureMode ? 'secure' : 'vuln' ?>" 
                   class="scenario-light-card"
                   data-part="<?= $sc['part'] ?>">
                    <div>
                        <div class="card-top-row">
                            <span class="badge-code-light"><?= $sc['code'] ?></span>
                            <span class="badge-group-light"><?= htmlspecialchars($sc['group']) ?></span>
                        </div>
                        <h3><?= htmlspecialchars($sc['title']) ?></h3>
                        <div style="font-size: 11px; font-family: var(--font-mono); color: var(--primary-blue); margin-bottom: 6px;">
                            <?= htmlspecialchars($sc['cwe']) ?>
                        </div>
                        <p><?= htmlspecialchars(substr($sc['desc'], 0, 130)) ?>...</p>
                        <div class="exploit-snippet-light">
                            <strong>Cible :</strong> <?= htmlspecialchars($sc['exploit_preview']) ?>
                        </div>
                    </div>
                    <div class="card-footer-link">
                        <span>Lancer l'atelier</span>
                        <span>&rarr;</span>
                    </div>
                </a>
            <?php endforeach; ?>
        </div>
    </section>

<?php else: ?>
    <!-- ===================================================================
         PAGE SCÉNARIO DÉTAILLÉ : NAVIGATION LATÉRALE + ATELIER INTERACTIF
         =================================================================== -->
    <div class="workbench-shell">
        <aside class="scenario-sidebar" aria-label="Navigation latérale par scénario">
            <div class="sidebar-top-header">
                <div>
                    <div class="sidebar-kicker">Navigation Latérale</div>
                    <h3 class="sidebar-heading">20 Ateliers du TP</h3>
                </div>
                <span class="sidebar-mode-badge <?= $secureMode ? 'badge-sec' : 'badge-vuln' ?>">
                    <?= $secureMode ? '🟢 Corrigé' : '🔴 Vulnérable' ?>
                </span>
            </div>

            <div class="sidebar-groups">
                <?php
                $partTitles = [
                    1 => '💉 Pôle 1 : Injections SQL',
                    2 => '⚙️ Pôle 2 : Misconfiguration',
                    3 => '📦 Pôle 3 : Supply Chain',
                    4 => '🔐 Pôle 4 : Cryptographie',
                ];
                $activePart = (int) ($scenarioInfo['part'] ?? 1);
                foreach ($partTitles as $partNum => $partLabel):
                    $partItems = array_filter($scenarios, static fn(array $s): bool => (int) ($s['part'] ?? 1) === $partNum);
                ?>
                    <details class="sidebar-group" <?= $partNum === $activePart ? 'open' : '' ?>>
                        <summary class="sidebar-group-title">
                            <span><?= htmlspecialchars($partLabel, ENT_QUOTES, 'UTF-8') ?></span>
                            <span class="sidebar-count"><?= count($partItems) ?></span>
                        </summary>
                        <ul class="sidebar-nav-list">
                            <?php foreach ($partItems as $k => $sc): ?>
                                <li>
                                    <a href="?scenario=<?= urlencode($k) ?>&amp;mode=<?= $secureMode ? 'secure' : 'vuln' ?>"
                                       class="sidebar-nav-link <?= $k === $currentKey ? 'active' : '' ?>">
                                        <span class="sidebar-code"><?= htmlspecialchars($sc['code'], ENT_QUOTES, 'UTF-8') ?></span>
                                        <span class="sidebar-item-title"><?= htmlspecialchars($sc['title'], ENT_QUOTES, 'UTF-8') ?></span>
                                    </a>
                                </li>
                            <?php endforeach; ?>
                        </ul>
                    </details>
                <?php endforeach; ?>
            </div>
        </aside>

        <main class="workbench-light-wrapper">
        <div class="workbench-light-card">
            <div class="workbench-header-flex">
                <div>
                    <div class="badges-row-light">
                        <span class="badge-tag-light"><?= htmlspecialchars($scenarioInfo['cwe']) ?></span>
                        <span class="badge-tag-light"><?= htmlspecialchars($scenarioInfo['owasp']) ?></span>
                        <span class="badge-tag-light"><?= htmlspecialchars($scenarioInfo['group']) ?></span>
                    </div>
                    <h2><?= htmlspecialchars($scenarioInfo['title']) ?></h2>
                </div>
                <div style="text-align: right;">
                    <span style="font-size: 13px; color: var(--text-muted);">Posture Active :</span><br>
                    <strong style="color: <?= $secureMode ? 'var(--sec-color)' : 'var(--vuln-color)' ?>; font-size: 15px;">
                        <?= $secureMode ? 'Corrigée (Requêtes Préparées / Durcie)' : 'Vulnérable (Concaténation / Sans Filtre)' ?>
                    </strong>
                </div>
            </div>

            <p style="color: var(--text-secondary); font-size: 14.5px; margin-bottom: 24px; line-height: 1.65;">
                <?= htmlspecialchars($scenarioInfo['desc']) ?>
            </p>

            <!-- Formulaire de test comme avant -->
            <form method="GET" action="index.php" id="scenarioForm">
                <input type="hidden" name="scenario" value="<?= htmlspecialchars($currentKey) ?>">
                <input type="hidden" name="mode" value="<?= $secureMode ? 'secure' : 'vuln' ?>">
                <input type="hidden" name="run" value="1">

                <div class="form-inputs-grid-light">
                    <?php foreach ($scenarioInfo['fields'] as $field): 
                        $val = $params[$field['name']] ?? $field['default'] ?? '';
                    ?>
                        <div>
                            <label for="field_<?= htmlspecialchars($field['name']) ?>" class="form-label-light">
                                <?= htmlspecialchars($field['label']) ?>
                            </label>
                            <?php if (($field['type'] ?? '') === 'select'): ?>
                                <select id="field_<?= htmlspecialchars($field['name']) ?>" 
                                        name="<?= htmlspecialchars($field['name']) ?>" 
                                        class="input-light" required>
                                    <?php foreach (($field['options'] ?? []) as $optVal => $optLabel): ?>
                                        <option value="<?= htmlspecialchars((string)$optVal) ?>" <?= ((string)$val === (string)$optVal) ? 'selected' : '' ?>>
                                            <?= htmlspecialchars($optLabel) ?>
                                        </option>
                                    <?php endforeach; ?>
                                </select>
                            <?php else: ?>
                                <input type="<?= htmlspecialchars($field['type'] ?? 'text') ?>" 
                                       id="field_<?= htmlspecialchars($field['name']) ?>" 
                                       name="<?= htmlspecialchars($field['name']) ?>" 
                                       value="<?= htmlspecialchars((string)$val) ?>"
                                       class="input-light mono" 
                                       autocomplete="off" required>
                            <?php endif; ?>
                        </div>
                    <?php endforeach; ?>
                </div>

                <button type="submit" class="btn-execute-light" id="btnSubmitForm">
                    <?= $secureMode ? 'Exécuter en Mode Sécurisé' : 'Déclencher la Requête SQL' ?>
                </button>
            </form>

            <!-- Boutons de test rapide (Chips) comme avant -->
            <?php if (!empty($scenarioInfo['payloads'])): ?>
                <div class="payloads-bar-light">
                    <span class="payloads-bar-label">Jeux de Test &amp; Vecteurs d'Attaque Préconfigurés :</span>
                    <div class="chips-list-light">
                        <?php foreach ($scenarioInfo['payloads'] as $p): ?>
                            <button type="button" class="chip-btn-light" 
                                    onclick='fillPayload(<?= json_encode($p['data'], JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP) ?>)'>
                                <?= htmlspecialchars($p['label']) ?>
                            </button>
                        <?php endforeach; ?>
                    </div>
                </div>
            <?php endif; ?>

            <?php if ($currentKey === 'blind_boolean'): ?>
                <!-- ===============================================================
                     DÉMONSTRATEUR BOOLEAN BLIND BRUTE-FORCE (MOT DE PASSE SIMPLE)
                     =============================================================== -->
                <div class="blind-bf-panel" id="blind_bf_panel">
                    <div class="blind-bf-header">
                        <div>
                            <span class="blind-bf-badge">⚡ Boolean Blind Brute-Force</span>
                            <h3>Extraction Automatique Caractère par Caractère</h3>
                            <p>Envoie automatiquement des requêtes <code>SUBSTRING(...)</code> via <code>api_execute.php</code> : chaque caractère est déduit uniquement grâce au code <strong>HTTP 200</strong> (Vrai) vs <strong>HTTP 404</strong> (Faux).</p>
                        </div>
                        <span class="sidebar-mode-badge <?= $secureMode ? 'badge-sec' : 'badge-vuln' ?>">
                            <?= $secureMode ? '🟢 Mode Corrigé' : '🔴 Mode Vulnérable' ?>
                        </span>
                    </div>

                    <div class="blind-bf-controls">
                        <div class="bf-select-wrap">
                            <label for="bf_target_select" class="form-label-light">Cible à extraire :</label>
                            <select id="bf_target_select" class="input-light">
                                <option value="demo">Compte « demo » — Mot de passe simple (4 chiffres)</option>
                                <option value="guest">Compte « guest » — Mot de passe faible (6 lettres)</option>
                                <option value="database">Nom de la base de données (DATABASE())</option>
                            </select>
                        </div>
                        <div class="bf-btn-group">
                            <button type="button" class="btn-execute-light bf-start-btn" id="btn_start_blind_bf">
                                ▶ Lancer le Brute-Force Blind
                            </button>
                            <button type="button" class="bf-stop-btn" id="btn_stop_blind_bf" disabled>
                                ⏹ Stop
                            </button>
                        </div>
                    </div>

                    <div class="blind-bf-output">
                        <div class="bf-result-row">
                            <span class="bf-label">Secret extrait en direct :</span>
                            <div class="bf-slots" id="bf_extracted_slots">
                                <span class="bf-slot bf-slot-idle">Prêt — cliquez sur Lancer</span>
                            </div>
                        </div>

                        <div class="bf-telemetry-row">
                            <span class="teach-tel-pill">Requêtes : <strong id="bf_req_count">0</strong></span>
                            <span class="teach-tel-pill">Trouvés (200) : <strong id="bf_hit_count">0</strong></span>
                            <span class="teach-tel-pill">Durée : <strong id="bf_elapsed">0 ms</strong></span>
                        </div>

                        <div class="bf-live-sql" id="bf_live_payload">En attente de lancement…</div>
                        <div class="bf-log-list" id="bf_log_list"></div>
                    </div>
                </div>
            <?php endif; ?>
        </div>

        <!-- Zone des Résultats de l'exécution (comme avant) -->
        <?php if ($executionResult): ?>
            <!-- Terminal SQL / Code Intercepté -->
            <div class="sql-console-light">
                <div class="console-topbar">
                    <div class="window-dots-light">
                        <span class="dot-unit dot-red"></span>
                        <span class="dot-unit dot-yellow"></span>
                        <span class="dot-unit dot-green"></span>
                    </div>
                    <span class="console-caption">Requête SQL interceptée • Temps : <?= $executionResult['execution_time_ms'] ?? '0.00' ?> ms</span>
                    <button type="button" class="btn-copy-light" id="btnCopySql">Copier SQL</button>
                </div>
                <div class="console-content-code" id="sqlCodeBlock"><?php 
                    if (!empty($executionResult['diff_analysis']['sql_highlighted'])) {
                        echo $executionResult['diff_analysis']['sql_highlighted'];
                    } else {
                        echo htmlspecialchars($executionResult['query'] ?? ($executionResult['sql'] ?? 'N/A'));
                    }
                ?></div>
            </div>

            <!-- Notification de Statut -->
            <div class="alert-box-light <?= htmlspecialchars($executionResult['status'] ?? 'warning') ?>">
                <strong>Statut du traitement :</strong><br>
                <?= nl2br(htmlspecialchars($executionResult['message'] ?? 'Exécution terminée.')) ?>
            </div>

            <!-- Journal Technique Interne (Scénario 4 & erreurs) -->
            <?php if (!empty($executionResult['internal_log'])): ?>
                <div style="background: #ffffff; border: 1px solid var(--border-blue); border-radius: var(--radius-sm); padding: 16px 20px; margin-bottom: 24px; box-shadow: 0 4px 12px rgba(0,0,0,0.05);">
                    <div style="font-size: 12px; font-weight: 700; color: var(--primary-blue); margin-bottom: 8px;">
                        JOURNAL TECHNIQUE INTERNE DU SERVEUR (error_log)
                    </div>
                    <div style="font-family: var(--font-mono); font-size: 13px; color: #334155; white-space: pre-wrap;"><?= htmlspecialchars($executionResult['internal_log']) ?></div>
                </div>
            <?php endif; ?>

            <!-- Tableau de résultats -->
            <?php if (!empty($executionResult['results']) && is_array($executionResult['results']) && is_array(reset($executionResult['results']))): ?>
                <div style="overflow-x: auto; margin-bottom: 26px;">
                    <table class="data-table-light">
                        <thead>
                            <tr>
                                <?php foreach (array_keys(reset($executionResult['results'])) as $col): ?>
                                    <th><?= htmlspecialchars((string)$col) ?></th>
                                <?php endforeach; ?>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($executionResult['results'] as $row): ?>
                                <tr>
                                    <?php foreach ($row as $val): ?>
                                        <td><?= htmlspecialchars((string)($val ?? 'NULL')) ?></td>
                                    <?php endforeach; ?>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php elseif (!empty($executionResult['result'])): ?>
                <div style="margin-bottom: 24px;">
                    <pre class="console-content-code" style="background: #0f172a; border-radius: var(--radius-sm);"><?= htmlspecialchars(json_encode($executionResult['result'], JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)) ?></pre>
                </div>
            <?php endif; ?>

            <!-- Analyse Pédagogique Double (comme avant) -->
            <div class="dual-cards-light">
                <div class="card-pedagogy-light box-vuln-light">
                    <h4>Analyse de la Vulnérabilité</h4>
                    <p><?= nl2br(htmlspecialchars($executionResult['explanation'] ?? ($scenarioInfo['theory']['definition'] ?? ''))) ?></p>
                </div>

                <div class="card-pedagogy-light box-sec-light">
                    <h4>Remédiation &amp; Protection Appliquée</h4>
                    <p><?= nl2br(htmlspecialchars($executionResult['remediation'] ?? ($scenarioInfo['remediation']['why_it_works'] ?? ''))) ?></p>
                </div>
            </div>

            <?php if (!empty($executionResult['teaching'])):
                $teach = $executionResult['teaching'];
                $leak = $teach['leaked_data'] ?? [];
                $cia = $teach['cia'] ?? ['c' => false, 'i' => false, 'a' => false, 'details' => []];
                $sameCorr = $teach['corrected_same_payload'] ?? [];
                $diff = $teach['code_diff'] ?? ['left' => [], 'right' => []];
                $quiz = $teach['quiz'] ?? null;
            ?>
                <!-- ===============================================================
                     BLOC 1 : « 🔍 Comprendre » (Affiché après exécution en mode vulnérable)
                     =============================================================== -->
                <?php if (!$secureMode): ?>
                <details class="teaching-panel teaching-understand">
                    <summary class="teaching-summary">
                        <span class="teaching-summary-left">
                            <span class="teaching-pill-vuln">Mode Vulnérable</span>
                            <span class="teaching-title">🔍 Comprendre l'attaque pas à pas</span>
                        </span>
                        <span class="teaching-chevron-wrap">
                            <span class="teaching-hint">Cliquer pour ouvrir</span>
                            <span class="teaching-chevron">▾</span>
                        </span>
                    </summary>

                    <div class="teaching-body">
                        <!-- 1. Intention vs Payload -->
                        <div class="teach-duo-grid">
                            <div class="teach-step-card">
                                <div class="teach-step-label">1. Ce que le développeur voulait faire</div>
                                <p class="teach-step-text"><?= formatTeachingText((string) ($teach['intent'] ?? '')) ?></p>
                            </div>
                            <div class="teach-step-card teach-step-attack">
                                <div class="teach-step-label">2. Ce que l'attaquant a envoyé (Payload exact)</div>
                                <pre class="teach-payload-code"><?= htmlspecialchars((string) ($teach['payload_sent'] ?? ''), ENT_QUOTES, 'UTF-8') ?></pre>
                            </div>
                        </div>

                        <!-- 2. Requête / Code réellement exécuté avec surbrillance -->
                        <div class="teach-section-box">
                            <div class="teach-step-label">3. Requête / Code réellement exécuté (partie injectée surlignée)</div>
                            <div class="teach-executed-bar"><?= $teach['executed_code_highlighted'] ?? '' ?></div>
                        </div>

                        <!-- 3. Explication morceau par morceau -->
                        <?php if (!empty($teach['payload_breakdown'])): ?>
                        <div class="teach-section-box">
                            <div class="teach-step-label">4. Explication pas à pas (morceau par morceau)</div>
                            <div class="teach-table-wrap">
                                <table class="teach-breakdown-table">
                                    <thead>
                                        <tr>
                                            <th style="width: 28%;">Morceau du payload</th>
                                            <th>Son effet</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        <?php foreach ($teach['payload_breakdown'] as $part): ?>
                                        <tr>
                                            <td><code class="teach-token-chip"><?= htmlspecialchars((string) ($part['token'] ?? ''), ENT_QUOTES, 'UTF-8') ?></code></td>
                                            <td><?= formatTeachingText((string) ($part['effect'] ?? '')) ?></td>
                                        </tr>
                                        <?php endforeach; ?>
                                    </tbody>
                                </table>
                            </div>
                        </div>
                        <?php endif; ?>

                        <!-- 4. Données obtenues par l'attaquant -->
                        <div class="teach-section-box teach-leak-box">
                            <div class="teach-step-label">5. Données obtenues par l'attaquant (base locale de démonstration)</div>
                            <p class="teach-leak-summary"><?= formatTeachingText((string) ($leak['summary'] ?? '')) ?></p>

                            <div class="teach-telemetry-pills">
                                <span class="teach-tel-pill">Code HTTP : <strong><?= (int) ($leak['http_status'] ?? 200) ?></strong></span>
                                <span class="teach-tel-pill">Temps : <strong><?= number_format((float) ($leak['execution_time_ms'] ?? 0), 2) ?> ms</strong></span>
                                <span class="teach-tel-pill">Lignes exposées : <strong><?= (int) ($leak['row_count'] ?? 0) ?></strong></span>
                            </div>

                            <?php if (!empty($leak['error_message'])): ?>
                                <pre class="teach-leak-error"><?= htmlspecialchars((string) $leak['error_message'], ENT_QUOTES, 'UTF-8') ?></pre>
                            <?php elseif (!empty($leak['preview_lines'])): ?>
                                <div class="teach-leak-list">
                                    <?php foreach ($leak['preview_lines'] as $idx => $line): ?>
                                        <div class="teach-leak-row">
                                            <span class="teach-leak-idx">#<?= $idx + 1 ?></span>
                                            <span><?= htmlspecialchars((string) $line, ENT_QUOTES, 'UTF-8') ?></span>
                                        </div>
                                    <?php endforeach; ?>
                                </div>
                            <?php elseif (!empty($leak['raw_result_preview'])): ?>
                                <pre class="teach-leak-json"><?= htmlspecialchars((string) $leak['raw_result_preview'], ENT_QUOTES, 'UTF-8') ?></pre>
                            <?php endif; ?>
                        </div>

                        <!-- 5. Impact CIA + 6. Liste noire -->
                        <div class="teach-duo-grid">
                            <div class="teach-step-card">
                                <div class="teach-step-label">6. Impact CIA (Confidentialité / Intégrité / Disponibilité)</div>
                                <div class="teach-cia-grid">
                                    <?php
                                    $ciaLabels = ['c' => 'Confidentialité', 'i' => 'Intégrité', 'a' => 'Disponibilité'];
                                    foreach ($ciaLabels as $k => $lbl):
                                        $hit = !empty($cia[$k]);
                                        $detail = (string) ($cia['details'][$k] ?? '');
                                    ?>
                                    <div class="teach-cia-item <?= $hit ? 'cia-hit' : 'cia-safe' ?>" title="<?= htmlspecialchars($detail, ENT_QUOTES, 'UTF-8') ?>">
                                        <span class="cia-mark"><?= $hit ? '☑' : '☐' ?></span>
                                        <div>
                                            <strong><?= $lbl ?></strong>
                                            <?php if ($detail !== ''): ?>
                                                <small><?= formatTeachingText($detail) ?></small>
                                            <?php endif; ?>
                                        </div>
                                    </div>
                                    <?php endforeach; ?>
                                </div>
                            </div>

                            <div class="teach-step-card teach-blacklist-card">
                                <div class="teach-step-label">7. Pourquoi une liste noire ne suffit pas</div>
                                <p class="teach-step-text"><?= formatTeachingText((string) ($teach['blacklist_note'] ?? '')) ?></p>
                            </div>
                        </div>
                    </div>
                </details>
                <?php endif; ?>

                <!-- ===============================================================
                     BLOC 2 : « 🛠 Corriger » (Disponible en mode vulnérable ET corrigé)
                     =============================================================== -->
                <details class="teaching-panel teaching-fix">
                    <summary class="teaching-summary">
                        <span class="teaching-summary-left">
                            <span class="teaching-pill-sec">Remédiation</span>
                            <span class="teaching-title">🛠 Corriger &amp; comparer la solution</span>
                        </span>
                        <span class="teaching-chevron-wrap">
                            <span class="teaching-hint">Cliquer pour ouvrir</span>
                            <span class="teaching-chevron">▾</span>
                        </span>
                    </summary>

                    <div class="teaching-body">
                        <!-- 1. Diff côte à côte Vulnérable vs Corrigé -->
                        <div class="teach-section-box">
                            <div class="teach-step-label">1. Comparaison du code (lignes modifiées surlignées)</div>
                            <div class="teach-diff-grid">
                                <div class="teach-code-pane pane-vuln">
                                    <div class="teach-code-header">
                                        <span>🔴 Code Vulnérable</span>
                                        <button type="button" class="btn-mini-copy" data-copy-target="teach_vuln_code_raw">Copier</button>
                                    </div>
                                    <div class="teach-code-lines">
                                        <?php foreach (($diff['left'] ?? []) as $line): ?>
                                        <div class="diff-line <?= $line['type'] === 'removed' ? 'line-removed' : '' ?>">
                                            <span class="line-num"><?= (int) $line['num'] ?></span>
                                            <span class="line-sign"><?= $line['type'] === 'removed' ? '−' : ' ' ?></span>
                                            <span class="line-txt"><?= htmlspecialchars((string) $line['text'], ENT_QUOTES, 'UTF-8') ?></span>
                                        </div>
                                        <?php endforeach; ?>
                                    </div>
                                    <textarea id="teach_vuln_code_raw" class="sr-only-copy" aria-hidden="true"><?= htmlspecialchars((string) ($teach['vuln_code'] ?? ''), ENT_QUOTES, 'UTF-8') ?></textarea>
                                </div>

                                <div class="teach-code-pane pane-fix">
                                    <div class="teach-code-header">
                                        <span>🟢 Code Corrigé</span>
                                        <button type="button" class="btn-mini-copy" data-copy-target="teach_fix_code_raw">Copier</button>
                                    </div>
                                    <div class="teach-code-lines">
                                        <?php foreach (($diff['right'] ?? []) as $line): ?>
                                        <div class="diff-line <?= $line['type'] === 'added' ? 'line-added' : '' ?>">
                                            <span class="line-num"><?= (int) $line['num'] ?></span>
                                            <span class="line-sign"><?= $line['type'] === 'added' ? '+' : ' ' ?></span>
                                            <span class="line-txt"><?= htmlspecialchars((string) $line['text'], ENT_QUOTES, 'UTF-8') ?></span>
                                        </div>
                                        <?php endforeach; ?>
                                    </div>
                                    <textarea id="teach_fix_code_raw" class="sr-only-copy" aria-hidden="true"><?= htmlspecialchars((string) ($teach['fix_code'] ?? ''), ENT_QUOTES, 'UTF-8') ?></textarea>
                                </div>
                            </div>
                        </div>

                        <!-- 2. Pourquoi la correction fonctionne + 3. Résultat du même payload en mode corrigé -->
                        <div class="teach-duo-grid">
                            <div class="teach-step-card teach-step-secure">
                                <div class="teach-step-label">2. Pourquoi la correction fonctionne</div>
                                <p class="teach-step-text"><?= formatTeachingText((string) ($teach['fix_explanation'] ?? '')) ?></p>
                            </div>

                            <div class="teach-step-card teach-same-payload-card">
                                <div class="teach-step-label">3. Résultat du MÊME payload en mode corrigé</div>
                                <div class="teach-telemetry-pills" style="margin-bottom: 10px;">
                                    <span class="teach-tel-pill">HTTP : <strong><?= (int) ($sameCorr['http_status'] ?? 200) ?></strong></span>
                                    <span class="teach-tel-pill">Statut : <strong><?= !empty($sameCorr['blocked']) ? '🛡️ Bloqué / Rejeté' : '✅ Traité sans danger' ?></strong></span>
                                </div>
                                <p class="teach-step-text"><?= formatTeachingText((string) ($sameCorr['behavior_summary'] ?? '')) ?></p>
                                <?php if (!empty($sameCorr['sql'])): ?>
                                    <div class="teach-mini-sql"><?= htmlspecialchars((string) $sameCorr['sql'], ENT_QUOTES, 'UTF-8') ?></div>
                                <?php endif; ?>
                            </div>
                        </div>

                        <!-- 4. À retenir -->
                        <?php if (!empty($teach['takeaway'])): ?>
                        <div class="teach-takeaway-banner">
                            <span class="takeaway-badge">💡 À retenir</span>
                            <span><?= formatTeachingText((string) $teach['takeaway']) ?></span>
                        </div>
                        <?php endif; ?>

                        <!-- 5. Mini-Quiz interactif -->
                        <?php if (!empty($quiz) && !empty($quiz['options'])): ?>
                        <div class="teach-quiz-box" data-correct-index="<?= (int) ($quiz['answer'] ?? 0) ?>">
                            <div class="teach-step-label">🎯 Mini-Quiz de compréhension</div>
                            <p class="teach-quiz-question"><?= formatTeachingText((string) ($quiz['question'] ?? '')) ?></p>
                            <div class="teach-quiz-options">
                                <?php foreach ($quiz['options'] as $optIdx => $optLabel): ?>
                                <button type="button" class="teach-quiz-opt" data-opt-index="<?= (int) $optIdx ?>">
                                    <span class="quiz-letter"><?= chr(65 + (int) $optIdx) ?></span>
                                    <span><?= formatTeachingText((string) $optLabel) ?></span>
                                </button>
                                <?php endforeach; ?>
                            </div>
                            <div class="teach-quiz-feedback" hidden data-explanation="<?= htmlspecialchars((string) ($quiz['explanation'] ?? ''), ENT_QUOTES, 'UTF-8') ?>"></div>
                        </div>
                        <?php endif; ?>
                    </div>
                </details>
            <?php endif; ?>

            <!-- Schéma ASCII explicatif si présent -->
            <?php if (!empty($scenarioInfo['theory']['ascii_diagram'])): ?>
                <div style="margin-top: 24px;">
                    <div style="font-size: 13px; font-weight: 700; color: #0f172a; margin-bottom: 8px;">
                        📐 Modélisation ASCII du Flux d'Exécution :
                    </div>
                    <div class="ascii-box"><?= htmlspecialchars($scenarioInfo['theory']['ascii_diagram']) ?></div>
                </div>
            <?php endif; ?>

            <!-- Guide Étudiant Dépliable Discret -->
            <details class="student-guide">
                <summary>📋 Guide de Validation Étudiant — <?= htmlspecialchars($scenarioInfo['title']) ?></summary>
                <div class="guide-body">
                    <div class="guide-section">
                        <h5><span class="guide-badge badge-action">Action</span> Protocole d'expérimentation</h5>
                        <ul>
                            <li>Testez d'abord la requête normale via les boutons de test rapide.</li>
                            <li>Basculez en mode <strong>🔴 Vulnérable</strong> et cliquez sur le payload d'exploit.</li>
                            <li>Observez l'impact direct dans la console SQL et dans le résultat retourné.</li>
                            <li>Basculez en mode <strong>🟢 Corrigé</strong> pour vérifier que la protection neutralise l'attaque.</li>
                        </ul>
                    </div>
                    <div class="guide-section">
                        <h5><span class="guide-badge badge-f12">F12</span> DevTools &amp; Inspection</h5>
                        <ul>
                            <li>Ouvrez l'inspecteur <strong>F12 → Réseau (Network)</strong>.</li>
                            <li>Inspectez la requête GET émise et vérifiez le code HTTP renvoyé.</li>
                            <li>Vérifiez que la donnée n'altère pas la structure de la commande en mode sécurisé.</li>
                        </ul>
                    </div>
                    <div class="guide-section">
                        <h5><span class="guide-badge badge-valid">Validation</span> Critères de Réussite</h5>
                        <ul>
                            <li>✅ Démonstration complète de l'altération de la logique en mode vulnérable.</li>
                            <li>✅ Blocage immédiat sans plantage système en mode corrigé (requêtes préparées PDO / validation).</li>
                        </ul>
                    </div>
                    <div class="guide-section">
                        <h5><span class="guide-badge badge-prof">Réponse Prof</span> Argumentation Technique</h5>
                        <ul>
                            <li><strong>Principe :</strong> "Les requêtes préparées dissocient strictement le code SQL précompilé des données utilisateurs."</li>
                            <li><strong>Innocuité :</strong> La donnée liée via bindValue() est interprétée comme un scalaire littéral, ne pouvant jamais modifier l'arbre syntaxique (AST).</li>
                        </ul>
                    </div>
                </div>
            </details>
        <?php endif; ?>
    </main>
    </div>
<?php endif; ?>

<!-- ===================================================================
     BOUTON FLOTTANT ASSISTANT IA (WIDGET FLOTTANT SUR TOUT LE SITE)
     =================================================================== -->
<button type="button" class="floating-ai-fab" id="btn_floating_chat" title="Ouvrir l'Assistant Pédagogique IA">
    <span class="fab-avatar-badge">🎓</span>
    <span class="fab-labels">
        <span class="fab-text">Assistant IA</span>
        <span class="fab-sub">Aide TP • Q1–Q36</span>
    </span>
    <span class="fab-status-dot" aria-hidden="true"></span>
</button>

<!-- ===================================================================
     ASSISTANT PÉDAGOGIQUE (CHATBOT EN DRAWER LATÉRAL ORGANISÉ)
     =================================================================== -->
<div class="chat-drawer-overlay" id="chat_drawer_overlay"></div>
<aside class="chat-drawer" id="chat_drawer" aria-label="Assistant Pédagogique IA">
    <div class="chat-drawer-header">
        <div class="chat-header-info">
            <div class="chat-header-title">
                <span>🎓</span> Assistant Pédagogique TP
            </div>
            <div class="chat-context-badge">
                <?= $isHome ? 'Mode : Vue globale (20 ateliers)' : 'Atelier : ' . htmlspecialchars($currentKey, ENT_QUOTES, 'UTF-8') . ' • ' . ($secureMode ? '🟢 Corrigé' : '🔴 Vulnérable') ?>
            </div>
        </div>
        <div class="chat-header-actions">
            <button type="button" class="chat-clear-btn" id="btn_clear_chat" title="Effacer la conversation">🗑 Effacer</button>
            <button type="button" class="chat-close-btn" id="btn_close_drawer" title="Fermer">&times;</button>
        </div>
    </div>

    <!-- Fil des messages -->
    <div class="chat-messages-container" id="chat_stream">
        <div class="chat-bubble assistant">
            <div class="bubble-avatar">🛡️</div>
            <div class="bubble-content">
                Bonjour ! Je suis votre assistant de cybersécurité pour le TP 03. Tapez un numéro (ex. <code>q1</code>, <code>q12</code>, <code>q28</code>, <code>q36</code>) pour obtenir la question exacte + la réponse, <code>questions</code> pour toute la liste, ou posez une question sur l'atelier actif.
            </div>
        </div>
    </div>

    <!-- Suggestions rapides organisées (Chips) -->
    <div class="chat-chips-section">
        <div class="chat-chips-label">💡 Questions rapides suggérées :</div>
        <div class="chat-chips-row">
            <?php foreach ($quickSuggestions as $sug):
                $shortSug = mb_strlen($sug, 'UTF-8') > 46 ? mb_substr($sug, 0, 46, 'UTF-8') . '…' : $sug;
            ?>
                <button type="button" class="quick-chip" data-question="<?= htmlspecialchars($sug, ENT_QUOTES, 'UTF-8') ?>">
                    <?= htmlspecialchars($shortSug, ENT_QUOTES, 'UTF-8') ?>
                </button>
            <?php endforeach; ?>
        </div>
    </div>

    <!-- Saisie message -->
    <div class="chat-input-area">
        <form class="chat-form" id="chat_form">
            <input type="text" class="chat-input" id="chat_input" placeholder="Tapez q1..q36, 'questions', ou votre question..." autocomplete="off">
            <button type="submit" class="chat-send-btn">Envoyer</button>
        </form>
    </div>
</aside>

<!-- ===================================================================
     MODAL DE RÉINITIALISATION DE LA BDD
     =================================================================== -->
<div class="modal-backdrop-custom" id="reset_modal_backdrop">
    <div class="modal-box-custom">
        <span class="modal-icon-big">🔄</span>
        <h3>Réinitialiser la Base de Données ?</h3>
        <p>
            Cette opération va réinitialiser l'ensemble des tables (<code>students</code>, <code>users</code>, <code>products</code>, <code>audit_logs</code>, etc.) et recharger les données pédagogiques par défaut.
        </p>
        <div class="modal-btns-row">
            <button type="button" class="btn-modal-cancel" id="btn_cancel_reset">Annuler</button>
            <button type="button" class="btn-modal-danger" id="btn_confirm_reset">Confirmer la Réinitialisation</button>
        </div>
    </div>
</div>

<!-- ===================================================================
     FOOTER DU SITE
     =================================================================== -->
<footer class="main-footer-light">
    <p>SQLi SEC LAB • 20 Ateliers Pratiques de Sécurité Applicative • 5ᵉ Année Ingénieur Cybersécurité • USTO-MB</p>
</footer>

<script src="assets/app.js"></script>
</body>
</html>
