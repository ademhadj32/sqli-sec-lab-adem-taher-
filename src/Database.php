<?php
/**
 * SQLi-LAB : Gestionnaire d'Accès Base de Données Hybride & Robuste
 * Supporte MySQL 8.0 avec bascule automatique vers SQLite autonome et mode simulation.
 */

declare(strict_types=1);

namespace SqliLab;

use PDO;
use Throwable;

class Database
{
    private static ?PDO $sqlitePdo = null;
    private static string $driverName = '';

    private static bool $mysqlChecked = false;
    private static bool $mysqlAvailable = false;

    /**
     * Retourne une instance PDO configurée (SQLite autonome par défaut, ou MySQL si DB_HOST est configuré).
     *
     * @param bool $asAdmin Vrai pour le compte root/admin, Faux pour le compte moindre privilège sqli_app_user
     * @param bool $emulatePrepares Vrai pour autoriser l'émulation PDO (mode vulnérable), Faux pour les vrais prepared statements
     * @return PDO|null
     */
    public static function getConnection(bool $asAdmin = true, bool $emulatePrepares = false): ?PDO
    {
        // 1. Si DB_HOST est explicitement configuré dans l'environnement, tenter MySQL
        if (getenv('DB_HOST')) {
            $mysqlPdo = self::tryMySqlConnection($asAdmin, $emulatePrepares);
            if ($mysqlPdo !== null) {
                return $mysqlPdo;
            }
        }

        // 2. Accès direct SQLite autonome (0ms de latence, sans serveur MySQL requis)
        $sqlitePdo = self::getSqliteConnection();
        if ($sqlitePdo !== null) {
            return $sqlitePdo;
        }

        // 3. Fallback simulation (null)
        self::$driverName = 'Mode Simulation';
        return null;
    }

    /**
     * Tente la connexion à MySQL si explicitement demandé via DB_HOST
     */
    private static function tryMySqlConnection(bool $asAdmin, bool $emulatePrepares): ?PDO
    {
        if (self::$mysqlChecked && !self::$mysqlAvailable) {
            return null;
        }

        $host = getenv('DB_HOST') ?: '127.0.0.1';
        $port = getenv('DB_PORT') ?: '3306';
        $dbName = getenv('DB_NAME') ?: 'sqli_lab';

        if ($asAdmin) {
            $user = getenv('DB_USER') ?: 'root';
            $pass = getenv('DB_PASS') ?: 'root_secure_pass_2026';
        } else {
            $user = getenv('DB_APP_USER') ?: 'sqli_app_user';
            $pass = getenv('DB_APP_PASS') ?: 'app_user_secure_pass_2026';
        }

        try {
            $dsn = "mysql:host={$host};port={$port};dbname={$dbName};charset=utf8mb4";
            $options = [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES => $emulatePrepares,
                PDO::ATTR_TIMEOUT => 1,
            ];
            if (defined('PDO::MYSQL_ATTR_INIT_COMMAND')) {
                $options[PDO::MYSQL_ATTR_INIT_COMMAND] = "SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci";
            }
            $pdo = new PDO($dsn, $user, $pass, $options);
            self::$driverName = 'MySQL 8.0 (' . $host . ')';
            self::$mysqlChecked = true;
            self::$mysqlAvailable = true;
            return $pdo;
        } catch (Throwable $e) {
            self::$mysqlChecked = true;
            self::$mysqlAvailable = false;
            return null;
        }
    }

    /**
     * Retourne ou crée la base SQLite locale avec les fonctions de compatibilité MySQL pour les scénarios TP
     */
    public static function getSqliteConnection(): ?PDO
    {
        if (self::$sqlitePdo !== null) {
            return self::$sqlitePdo;
        }

        try {
            $dbDir = dirname(__DIR__) . '/database';
            if (!is_dir($dbDir)) {
                @mkdir($dbDir, 0777, true);
            }
            $sqlitePath = $dbDir . '/sqli_lab.sqlite';
            $needsInit = !file_exists($sqlitePath) || (filesize($sqlitePath) === 0);

            $pdo = new PDO("sqlite:{$sqlitePath}", null, null, [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC
            ]);

            self::registerSqliteHelpers($pdo);

            if ($needsInit) {
                self::initSqliteTables($pdo);
            }

            self::$sqlitePdo = $pdo;
            self::$driverName = 'SQLite (Autonome)';
            return self::$sqlitePdo;
        } catch (Throwable $e) {
            return null;
        }
    }

    /**
     * Enregistre des fonctions SQL compatibles MySQL dans SQLite (SLEEP, DATABASE, SUBSTRING, VERSION, CONCAT)
     */
    private static function registerSqliteHelpers(PDO $pdo): void
    {
        if (!method_exists($pdo, 'sqliteCreateFunction')) {
            return;
        }

        // Fonction SLEEP(seconds) pour le scénario Blind Time (plafonnée à 5s)
        @$pdo->sqliteCreateFunction('SLEEP', function ($seconds): int {
            $sec = max(0.0, min(5.0, (float) $seconds));
            usleep((int) ($sec * 1000000));
            return 1;
        }, 1);

        // Fonction DATABASE() pour les scénarios Blind Boolean / ORDER BY
        @$pdo->sqliteCreateFunction('DATABASE', function (): string {
            return 'sqli_lab';
        }, 0);

        // Fonction VERSION()
        @$pdo->sqliteCreateFunction('VERSION', function (): string {
            return '8.0.36-SQLite';
        }, 0);

        // Fonction SUBSTRING(str, start, length) (indexation SQL 1-based)
        @$pdo->sqliteCreateFunction('SUBSTRING', function ($str, $start, $length = null): string {
            $s = (string) $str;
            $pos = max(0, ((int) $start) - 1);
            if ($length === null) {
                return mb_substr($s, $pos, null, 'UTF-8');
            }
            return mb_substr($s, $pos, max(0, (int) $length), 'UTF-8');
        });

        // Fonction CONCAT(...)
        @$pdo->sqliteCreateFunction('CONCAT', function (...$args): string {
            return implode('', array_map(static fn($v) => (string) ($v ?? ''), $args));
        });
    }

    /**
     * Initialise les tables SQLite avec le jeu de données complet (aligné sur database/init.sql)
     */
    public static function initSqliteTables(PDO $pdo): void
    {
        $pdo->exec("
            DROP TABLE IF EXISTS students;
            CREATE TABLE students (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL,
                department TEXT NOT NULL
            );

            INSERT INTO students (name, email, department) VALUES
            ('Ahmed Benali', 'ahmed@example.test', 'Cybersecurity'),
            ('Sara Mansouri', 'sara@example.test', 'Software Engineering'),
            ('Yacine Bouziane', 'yacine@example.test', 'Cybersecurity'),
            ('Amina El Fassi', 'amina@example.test', 'Cloud Architecture'),
            ('Mehdi Tazi', 'mehdi@example.test', 'DevSecOps');

            DROP TABLE IF EXISTS users;
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_plain TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                email TEXT NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            );

            INSERT INTO users (username, password_plain, password_hash, role, email) VALUES
            ('admin', 'SuperAdmin2026!', '\$2y\$12\$NDKeS//7TSoGv3pzxXIMoOQL43AW8lPRiIJ8XW/4ecsv7KSrlkQT6', 'admin', 'admin@sqli-lab.local'),
            ('prof_dupont', 'TeachingSec123', '\$2y\$12\$KLNCD16mFm.y8w19RKZJEundLX1PSYFUd1RpObPV4ww80vbT3I/Ci', 'teacher', 'dupont@universite.test'),
            ('student1', 'Password123', '\$2y\$12\$vP96jH10u9kCO7frcYMFI.Hfx6eVSCkF21A5uVgqt7w9xuumn3.62', 'student', 'student1@etudiant.test'),
            ('auditor', 'AuditPass999', '\$2y\$12\$kzY020D998JIdGqhZapVdOyEwiHN0p/8azhdlugWoYbzpBubNjSuG', 'auditor', 'auditor@audit-sec.test'),
            ('demo', '1234', '\$2y\$12\$fPagHvmLXbb8mFKsCriDkOa/k1qGhvII6IPOdpamnInE7HksyEHty', 'demo', 'demo@sqli-lab.local'),
            ('guest', 'azerty', '\$2y\$12\$M/4PyDzc9O.3VqRxWXu5eer1iBVaWgrsHJzrTLDiY697/sCqfzDrm', 'guest', 'guest@sqli-lab.local');

            DROP TABLE IF EXISTS products;
            CREATE TABLE products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                category_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                description TEXT,
                price REAL NOT NULL,
                stock INTEGER NOT NULL
            );

            INSERT INTO products (category_id, name, description, price, stock) VALUES
            (1, 'Clé de Sécurité FIDO2 USB-C', 'Authentification forte matérielle avec support WebAuthn et FIDO2.', 49.99, 120),
            (1, 'YubiKey 5 NFC', 'Protection MFA robuste résistante aux attaques par hameçonnage.', 55.00, 85),
            (1, 'Rubber Ducky USB', 'Outil d injection de frappe clavier physique pour audits d intrusion.', 79.90, 30),
            (2, 'Burp Suite Professional (Licence 1 an)', 'Suite d outils professionnels de test d intrusion web.', 449.00, 15),
            (2, 'Ghidra Reverse Engineering Toolkit', 'Suite d analyse binaire avancée open-source de la NSA.', 0.00, 999),
            (2, 'Wireshark Network Analyzer Pro Pack', 'Analyseur de paquets réseau et sondes protocolaires.', 129.50, 45),
            (3, 'Livre : Web Application Hacker Handbook', 'Manuel de référence sur la sécurité et les failles des applications web.', 65.00, 200),
            (3, 'Livre : Practical Cryptography for Developers', 'Guide moderne des primitives et protocoles cryptographiques applicatifs.', 45.00, 150),
            (3, 'Formation Vidéo : Docker & DevSecOps Mastery', 'Module vidéo de 20 heures sur la sécurisation des pipelines CI/CD.', 199.99, 50);

            DROP TABLE IF EXISTS audit_logs;
            CREATE TABLE audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                description TEXT,
                ip_address TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            );

            INSERT INTO audit_logs (event_type, description, ip_address) VALUES
            ('SYSTEM_INIT', 'Base de données initialisée avec succès.', '127.0.0.1'),
            ('AUTH_SUCCESS', 'Connexion réussie utilisateur admin.', '192.168.1.50'),
            ('SECURITY_ALERT', 'Tentative de requête malformée détectée sur endpoint API.', '10.0.0.12');

            DROP TABLE IF EXISTS api_tokens;
            CREATE TABLE api_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                service_name TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                scopes TEXT NOT NULL,
                expires_at DATETIME NOT NULL
            );

            INSERT INTO api_tokens (user_id, service_name, token_hash, scopes, expires_at) VALUES
            (1, 'CI/CD Deploy Pipeline', '9f83c605d415f0d01362dd85c9497e57c8f2a1b9', 'read:all,write:deploy', '2027-12-31 23:59:59'),
            (2, 'Student Grade Exporter', '3b7b25e771c504825cbba743e4f35e9f88c5f3e2', 'read:students', '2027-06-30 18:00:00');

            DROP TABLE IF EXISTS packages_registry;
            CREATE TABLE packages_registry (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                package_name TEXT NOT NULL,
                version TEXT NOT NULL,
                author TEXT NOT NULL,
                repository_type TEXT NOT NULL,
                sha256_hash TEXT NOT NULL,
                signature TEXT,
                is_malicious INTEGER DEFAULT 0,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            );

            INSERT INTO packages_registry (package_name, version, author, repository_type, sha256_hash, signature, is_malicious) VALUES
            ('@corp/auth-helper', '1.2.0', 'Corp SecOps Core Team', 'internal', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'SIG_INTERNAL_VALID_KEY_2026', 0),
            ('@corp/auth-helper', '9.9.9', 'Attacker (Dependency Confusion)', 'public', 'a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e', 'SIG_UNTRUSTED_KEY_EXPLOIT', 1),
            ('phpmailer', '6.8.0', 'Marcus Bointon', 'public', '7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069', 'SIG_COMMUNITY_VERIFIED', 0),
            ('phpmailer-utils', '1.0.0', 'Typosquatter Group', 'public', 'b4c73499e0dfd6f35b44ec7eb12a4f4bb489d81d22bfb8d5a7d656037a77e231', 'SIG_NONE_UNTRUSTED', 1);
        ");
    }

    /**
     * Réinitialise complètement la base de données (SQLite via initSqliteTables ou MySQL via database/init.sql)
     *
     * @return array [success => bool, message => string]
     */
    public static function reset(): array
    {
        try {
            $pdo = self::getConnection(true, true);
            if (!$pdo) {
                return ['success' => false, 'message' => "Impossible d'accéder au SGBD pour la réinitialisation."];
            }

            $driver = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME);
            if ($driver === 'sqlite') {
                self::initSqliteTables($pdo);
                return [
                    'success' => true,
                    'message' => "Base SQLite réinitialisée avec succès ! Toutes les tables pédagogiques (students, users, products, audit_logs, api_tokens, packages_registry) ont été rechargées."
                ];
            }

            $initSqlPath = dirname(__DIR__) . '/database/init.sql';
            if (!file_exists($initSqlPath)) {
                return ['success' => false, 'message' => "Fichier introuvable : {$initSqlPath}"];
            }

            $sqlContent = file_get_contents($initSqlPath);
            if ($sqlContent === false) {
                return ['success' => false, 'message' => "Impossible de lire le fichier init.sql"];
            }

            // Suppression des commentaires SQL (-- ...) puis exécution instruction par instruction
            $cleanSql = preg_replace('/^\s*--.*$/m', '', $sqlContent) ?? $sqlContent;
            $statements = preg_split('/;\s*(?:\r?\n|$)/', $cleanSql) ?: [];
            foreach ($statements as $stmt) {
                $stmt = trim($stmt);
                if ($stmt !== '') {
                    $pdo->exec($stmt);
                }
            }

            return [
                'success' => true,
                'message' => "Base de données MySQL réinitialisée avec succès ! Toutes les tables et données fictives ont été rechargées."
            ];
        } catch (Throwable $e) {
            return [
                'success' => false,
                'message' => "Erreur SQL lors de la réinitialisation : " . $e->getMessage()
            ];
        }
    }

    /**
     * Test de disponibilité de la connexion à la base
     */
    public static function checkHealth(): array
    {
        try {
            $pdo = self::getConnection(true, false);
            if (!$pdo) {
                return [
                    'connected' => false,
                    'version' => null,
                    'database' => null,
                    'driver' => 'Simulation Fallback',
                    'error' => 'Aucun pilote PDO MySQL/SQLite disponible'
                ];
            }

            $driver = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME);
            $version = (string) $pdo->getAttribute(PDO::ATTR_SERVER_VERSION);

            return [
                'connected' => true,
                'version' => $driver === 'sqlite' ? "SQLite {$version}" : $version,
                'database' => 'sqli_lab',
                'driver' => self::$driverName ?: ($driver === 'sqlite' ? 'SQLite (Autonome)' : 'MySQL 8.0'),
                'error' => null
            ];
        } catch (Throwable $e) {
            return [
                'connected' => false,
                'version' => null,
                'database' => null,
                'driver' => 'Hors-ligne',
                'error' => $e->getMessage()
            ];
        }
    }

    public static function getDriverName(): string
    {
        if (empty(self::$driverName)) {
            self::checkHealth();
        }
        return self::$driverName ?: 'SQLite (Autonome)';
    }
}
