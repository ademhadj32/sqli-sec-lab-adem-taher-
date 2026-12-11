-- ====================================================================
-- SQLi-LAB : Script d'Initialisation de la Base de Données Pédagogique
-- Base : MySQL 8.0
-- Encodage : UTF-8 (utf8mb4)
-- ====================================================================

CREATE DATABASE IF NOT EXISTS sqli_lab CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE sqli_lab;

-- 1. Table STUDENTS (Fondamentaux du TP & Injections SQL)
DROP TABLE IF EXISTS students;
CREATE TABLE students (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(150) NOT NULL,
    department VARCHAR(100) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT INTO students (name, email, department) VALUES
('Ahmed Benali', 'ahmed@example.test', 'Cybersecurity'),
('Sara Mansouri', 'sara@example.test', 'Software Engineering'),
('Yacine Bouziane', 'yacine@example.test', 'Cybersecurity'),
('Amina El Fassi', 'amina@example.test', 'Cloud Architecture'),
('Mehdi Tazi', 'mehdi@example.test', 'DevSecOps');

-- 2. Table USERS (Contournement d'authentification & Sécurité des mots de passe)
DROP TABLE IF EXISTS users;
CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) UNIQUE NOT NULL,
    password_plain VARCHAR(255) NOT NULL, -- Utilisé à des fins de démonstration du mode vulnérable
    password_hash VARCHAR(255) NOT NULL,  -- Empreinte bcrypt sécurisée
    role VARCHAR(20) NOT NULL DEFAULT 'user',
    email VARCHAR(100) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Mot de passe admin : SuperAdmin2026!
-- Mot de passe prof : TeachingSec123
-- Mot de passe student : Password123
INSERT INTO users (username, password_plain, password_hash, role, email) VALUES
('admin', 'SuperAdmin2026!', '$2y$12$NDKeS//7TSoGv3pzxXIMoOQL43AW8lPRiIJ8XW/4ecsv7KSrlkQT6', 'admin', 'admin@sqli-lab.local'),
('prof_dupont', 'TeachingSec123', '$2y$12$KLNCD16mFm.y8w19RKZJEundLX1PSYFUd1RpObPV4ww80vbT3I/Ci', 'teacher', 'dupont@universite.test'),
('student1', 'Password123', '$2y$12$vP96jH10u9kCO7frcYMFI.Hfx6eVSCkF21A5uVgqt7w9xuumn3.62', 'student', 'student1@etudiant.test'),
('auditor', 'AuditPass999', '$2y$12$kzY020D998JIdGqhZapVdOyEwiHN0p/8azhdlugWoYbzpBubNjSuG', 'auditor', 'auditor@audit-sec.test'),
('demo', '1234', '$2y$12$fPagHvmLXbb8mFKsCriDkOa/k1qGhvII6IPOdpamnInE7HksyEHty', 'demo', 'demo@sqli-lab.local'),
('guest', 'azerty', '$2y$12$M/4PyDzc9O.3VqRxWXu5eer1iBVaWgrsHJzrTLDiY697/sCqfzDrm', 'guest', 'guest@sqli-lab.local');

-- 3. Table PRODUCTS (Extraction UNION, Error-based, Blind booléenne & temporelle, ORDER BY)
DROP TABLE IF EXISTS products;
CREATE TABLE products (
    id INT AUTO_INCREMENT PRIMARY KEY,
    category_id INT NOT NULL,
    name VARCHAR(150) NOT NULL,
    description TEXT,
    price DECIMAL(10,2) NOT NULL,
    stock INT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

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

-- 4. Table AUDIT_LOGS (Journalisation des événements de sécurité)
DROP TABLE IF EXISTS audit_logs;
CREATE TABLE audit_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    event_type VARCHAR(50) NOT NULL,
    description TEXT,
    ip_address VARCHAR(45),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT INTO audit_logs (event_type, description, ip_address) VALUES
('SYSTEM_INIT', 'Base de données initialisée avec succès.', '127.0.0.1'),
('AUTH_SUCCESS', 'Connexion réussie utilisateur admin.', '192.168.1.50'),
('SECURITY_ALERT', 'Tentative de requête malformée détectée sur endpoint API.', '10.0.0.12');

-- 5. Table API_TOKENS (Gestion des jetons d API et secrets applicatifs)
DROP TABLE IF EXISTS api_tokens;
CREATE TABLE api_tokens (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    service_name VARCHAR(100) NOT NULL,
    token_hash VARCHAR(255) NOT NULL,
    scopes VARCHAR(255) NOT NULL,
    expires_at DATETIME NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT INTO api_tokens (user_id, service_name, token_hash, scopes, expires_at) VALUES
(1, 'CI/CD Deploy Pipeline', '9f83c605d415f0d01362dd85c9497e57c8f2a1b9', 'read:all,write:deploy', '2027-12-31 23:59:59'),
(2, 'Student Grade Exporter', '3b7b25e771c504825cbba743e4f35e9f88c5f3e2', 'read:students', '2027-06-30 18:00:00');

-- 6. Table PACKAGES_REGISTRY (Chaîne logistique logicielle & Dépendances)
DROP TABLE IF EXISTS packages_registry;
CREATE TABLE packages_registry (
    id INT AUTO_INCREMENT PRIMARY KEY,
    package_name VARCHAR(100) NOT NULL,
    version VARCHAR(20) NOT NULL,
    author VARCHAR(100) NOT NULL,
    repository_type ENUM('internal', 'public') NOT NULL,
    sha256_hash VARCHAR(64) NOT NULL,
    signature TEXT,
    is_malicious BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT INTO packages_registry (package_name, version, author, repository_type, sha256_hash, signature, is_malicious) VALUES
('@corp/auth-helper', '1.2.0', 'Corp SecOps Core Team', 'internal', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'SIG_INTERNAL_VALID_KEY_2026', 0),
('@corp/auth-helper', '9.9.9', 'Attacker (Dependency Confusion)', 'public', 'a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e', 'SIG_UNTRUSTED_KEY_EXPLOIT', 1),
('phpmailer', '6.8.0', 'Marcus Bointon', 'public', '7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069', 'SIG_COMMUNITY_VERIFIED', 0),
('phpmailer-utils', '1.0.0', 'Typosquatter Group', 'public', 'b4c73499e0dfd6f35b44ec7eb12a4f4bb489d81d22bfb8d5a7d656037a77e231', 'SIG_NONE_UNTRUSTED', 1);

-- 7. Utilisateurs MySQL & Moindre Privilège (Scénario Misconfiguration DB)
CREATE USER IF NOT EXISTS 'sqli_app_user'@'%' IDENTIFIED BY 'app_user_secure_pass_2026';
GRANT SELECT, INSERT, UPDATE ON sqli_lab.* TO 'sqli_app_user'@'%';
FLUSH PRIVILEGES;
