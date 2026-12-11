<?php
/**
 * SQLi-LAB : API Endpoint pour le Chatbot Pédagogique
 * Reçoit la question, le scenario_id et le mode actif, et renvoie la réponse au format JSON.
 */

declare(strict_types=1);

header('Content-Type: application/json; charset=UTF-8');
header('X-Content-Type-Options: nosniff');

require_once dirname(__DIR__) . '/src/ChatbotAssistant.php';

use SqliLab\ChatbotAssistant;

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode([
        'success' => false,
        'error' => 'Méthode non autorisée. Utilisez POST.'
    ]);
    exit;
}

// Extraction du corps de la requête (support JSON et Form-Data)
$rawBody = file_get_contents('php://input');
$data = json_decode($rawBody ?: '', true);

if (!is_array($data)) {
    $data = $_POST;
}

$question = trim((string)($data['question'] ?? ''));
$scenarioId = trim((string)($data['scenario_id'] ?? 'numeric'));
$mode = trim((string)($data['mode'] ?? 'vulnerable'));

$response = ChatbotAssistant::ask($question, $scenarioId, $mode);

echo json_encode($response, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

