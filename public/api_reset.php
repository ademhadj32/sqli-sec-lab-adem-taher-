<?php
/**
 * SQLi-LAB : API JSON de réinitialisation de la base de données MySQL.
 */

declare(strict_types=1);

header('Content-Type: application/json; charset=UTF-8');
header('X-Content-Type-Options: nosniff');

require_once dirname(__DIR__) . '/src/Database.php';

use SqliLab\Database;

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'message' => 'Méthode POST requise.']);
    exit;
}

$resetResult = Database::reset();
$health = Database::checkHealth();

echo json_encode([
    'success' => (bool) ($resetResult['success'] ?? false),
    'message' => $resetResult['message'] ?? '',
    'db_health' => $health,
], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
