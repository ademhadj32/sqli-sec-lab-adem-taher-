<?php
/**
 * SQLi-LAB : API Endpoint pour l'Exécution Asynchrone des Scénarios
 * Permet une exécution instantanée en AJAX sans rechargement de page ni saut de scroll.
 */

declare(strict_types=1);

header('Content-Type: application/json; charset=UTF-8');
header('X-Content-Type-Options: nosniff');

require_once dirname(__DIR__) . '/src/Database.php';
require_once dirname(__DIR__) . '/src/ScenarioRunner.php';

use SqliLab\ScenarioRunner;

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'Méthode POST requise']);
    exit;
}

$rawInput = file_get_contents('php://input');
$data = json_decode($rawInput ?: '', true);

if (!is_array($data)) {
    $data = $_POST;
}

$scenarioId = trim((string)($data['scenario_id'] ?? 'numeric'));
$mode = trim((string)($data['mode'] ?? 'vulnerable'));
$inputs = (array)($data['inputs'] ?? []);
$includeTeaching = empty($data['skip_teaching']);

$result = ScenarioRunner::run($scenarioId, $inputs, $mode, $includeTeaching);

echo json_encode($result, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

