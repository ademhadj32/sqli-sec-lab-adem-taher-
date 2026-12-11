<?php
/**
 * SQLi-LAB : API JSON listant les 4 familles et les 20 scénarios (métadonnées complètes).
 */

declare(strict_types=1);

header('Content-Type: application/json; charset=UTF-8');
header('X-Content-Type-Options: nosniff');

require_once dirname(__DIR__) . '/src/Database.php';
require_once dirname(__DIR__) . '/src/ScenarioRunner.php';

use SqliLab\Database;
use SqliLab\ScenarioRunner;

if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    http_response_code(405);
    echo json_encode(['error' => 'Méthode GET requise.']);
    exit;
}

$familyMeta = [
    1 => ['slug' => 'sqli', 'label' => 'Injection SQL'],
    2 => ['slug' => 'misconfig', 'label' => 'Mauvaise configuration'],
    3 => ['slug' => 'supply_chain', 'label' => 'Chaîne logistique'],
    4 => ['slug' => 'crypto', 'label' => 'Cryptographie'],
];

$partsRaw = ScenarioRunner::getScenariosByPart();
$families = [];

foreach ($partsRaw as $partNum => $partData) {
    $scenariosOut = [];
    foreach ($partData['scenarios'] as $sc) {
        $scenariosOut[] = [
            'id' => $sc['id'],
            'part' => (int) ($sc['part'] ?? $partNum),
            'part_title' => $sc['part_title'] ?? $partData['title'],
            'family_slug' => $familyMeta[$partNum]['slug'] ?? 'other',
            'family_label' => $familyMeta[$partNum]['label'] ?? $partData['title'],
            'title' => $sc['title'],
            'owasp' => $sc['owasp'],
            'cwe' => $sc['cwe'],
            'criticality' => $sc['criticality'],
            'entry_point' => $sc['entry_point'],
            'theory' => $sc['theory'],
            'attack' => $sc['attack'],
            'form_fields' => $sc['sandbox']['form_fields'] ?? [],
            'remediation' => $sc['remediation'],
        ];
    }

    $families[] = [
        'part' => (int) $partNum,
        'slug' => $familyMeta[$partNum]['slug'] ?? 'other',
        'label' => $familyMeta[$partNum]['label'] ?? $partData['title'],
        'title' => $partData['title'],
        'description' => $partData['description'],
        'scenarios' => $scenariosOut,
    ];
}

echo json_encode([
    'db_health' => Database::checkHealth(),
    'llm_enabled' => !empty(getenv('LLM_API_KEY')),
    'families' => $families,
], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
