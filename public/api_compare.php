<?php
/**
 * SQLi-LAB : API JSON de comparaison simultanée (Mode Vulnérable vs Mode Corrigé).
 */

declare(strict_types=1);

header('Content-Type: application/json; charset=UTF-8');
header('X-Content-Type-Options: nosniff');

require_once dirname(__DIR__) . '/src/Database.php';
require_once dirname(__DIR__) . '/src/ScenarioRunner.php';

use SqliLab\ScenarioRunner;

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'Méthode POST requise.']);
    exit;
}

$rawInput = file_get_contents('php://input');
$data = json_decode($rawInput ?: '', true);
if (!is_array($data)) {
    $data = $_POST;
}

$scenarioId = trim((string) ($data['scenario_id'] ?? 'auth'));
$inputs = (array) ($data['inputs'] ?? []);

$vulnerable = ScenarioRunner::run($scenarioId, $inputs, 'vulnerable');
$corrected = ScenarioRunner::run($scenarioId, $inputs, 'corrected');

echo json_encode([
    'scenario_id' => $scenarioId,
    'inputs' => $inputs,
    'vulnerable' => $vulnerable,
    'corrected' => $corrected,
], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
