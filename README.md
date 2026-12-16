# SQLi SEC LAB — Plateforme pédagogique de cybersécurité (TP 03)

Application web pédagogique en **PHP 8 + SQLite/MySQL + HTML/CSS/JavaScript Vanilla** (sans CDN ni dépendance externe) permettant de tester, comprendre et corriger **20 scénarios de vulnérabilités** répartis sur **4 pôles**, avec bascule en un clic entre le mode **Vulnérable** et le mode **Corrigé**.

📄 **Rapport complet du mini-projet** : [mini_projet_tp3.pdf](./mini_projet_tp3.pdf) (consultable directement depuis GitHub)

---

## 1. Démarrage rapide (pour votre binôme et le professeur)

### Option A — Avec Docker (recommandée, fonctionne à l'identique sur Windows, Linux et macOS)

Prérequis : **Docker Desktop** (ou Docker Engine + Docker Compose).

```bash
git clone https://github.com/ademhadj32/sqli-sec-lab-adem-taher-.git
cd sqli-sec-lab-adem-taher-
docker compose up -d --build
```

Puis ouvrez dans votre navigateur :
- **Laboratoire principal** : `http://localhost:8000`
- **Guide pédagogique complet** : `http://localhost:8000/guide.html`

> Docker démarre automatiquement le conteneur **PHP 8.2 Apache (`web`)** et le conteneur **MySQL 8.0 (`db`)** en initialisant la base via `database/init.sql` (utilisateurs `root` et `sqli_app_user` à moindre privilège).

Pour arrêter les conteneurs :
```bash
docker compose down
```

---

### Option B — Sans Docker (mode autonome SQLite avec PHP 8+)

Si `DB_HOST` n'est pas défini, l'application bascule automatiquement sur **SQLite** et crée/initialise la base `database/sqli_lab.sqlite` toute seule au premier chargement.

- **Windows** : double-cliquez sur `demarrer_lab.bat`, ou lancez dans PowerShell/CMD :
  ```bat
  php -c php.ini -S 127.0.0.1:8000 -t public
  ```
- **Linux / macOS** :
  ```bash
  chmod +x demarrer_lab.sh
  ./demarrer_lab.sh
  ```
  Ou directement :
  ```bash
  php -S 127.0.0.1:8000 -t public
  ```

Puis ouvrez : `http://127.0.0.1:8000`

---

## 2. Architecture du projet

```text
sqli-lab/
├── mini_projet_tp3.pdf      # Rapport complet du mini-projet TP 03 (PDF)
├── Dockerfile               # Image PHP 8.2 Apache + extensions PDO/MySQL + mod_rewrite
├── docker-compose.yml       # Orchestration web (port 8000) + db (MySQL 8.0)
├── .dockerignore
├── .gitignore
├── php.ini                  # Configuration PHP locale Windows (pdo_sqlite, pdo_mysql, openssl, mbstring)
├── demarrer_lab.bat         # Lanceur rapide Windows (PHP intégré + SQLite)
├── demarrer_lab.sh          # Lanceur rapide Linux/macOS (PHP intégré + SQLite)
├── database/
│   └── init.sql             # Schéma (students, users, products, audit_logs, api_tokens, packages_registry) + données de démo
├── public/
│   ├── index.php            # Workbench principal (navigation latérale, modes vuln/secure, blocs Comprendre & Corriger)
│   ├── guide.html           # Documentation et guide complet des attaques & corrections
│   ├── api_execute.php      # Exécution d'un scénario et retour structuré (SQL, temps, résultats, bloc pédagogique)
│   ├── api_compare.php      # Comparaison directe Vulnérable vs Corrigé
│   ├── api_reset.php        # Réinitialisation à la demande de la base de démonstration
│   ├── api_scenarios.php    # Liste JSON des 20 scénarios
│   ├── api_chat.php         # Endpoint de l'Assistant IA pédagogique
│   └── assets/
│       ├── style.css        # Thème clair moderne responsive + animations
│       ├── app.js           # Logique interactive (exécution, quiz, brute-force blind, assistant IA)
│       └── media/           # Vidéos et visuels locaux (sans CDN)
└── src/
    ├── Database.php         # Couche hybride MySQL 8.0 / SQLite (avec fonctions SQLITE compatibles SLEEP, SUBSTRING, DATABASE...)
    ├── ScenarioRunner.php   # Orchestrateur des 20 scénarios + blocs pédagogiques (Comprendre / Corriger / Quiz)
    ├── ChatbotAssistant.php # Assistant IA contextuel + réponses Q1 à Q36 de la fiche TP
    └── scenarios/           # Implémentations Vulnérable vs Corrigé par pôle
```

---

## 3. Les 4 pôles et les 20 ateliers

| Pôle | Scénarios inclus |
| :--- | :--- |
| **Pôle 1 — SQL Injection (SQLi)** | `numeric`, `auth`, `union`, `errors`, `blind_boolean`, `blind_time`, `order_by` |
| **Pôle 2 — Mauvaises configurations** | `misconfig_debug`, `misconfig_db_privileges`, `misconfig_exposed_files`, `misconfig_headers_cors` |
| **Pôle 3 — Supply Chain & Dépendances** | `supply_chain_dep_confusion`, `supply_chain_typosquatting`, `supply_chain_integrity_sri`, `supply_chain_cicd_secrets` |
| **Pôle 4 — Cryptographie & Secrets** | `crypto_weak_hashing`, `crypto_hardcoded_secrets`, `crypto_ecb_padding`, `crypto_weak_prng`, `crypto_jwt_none` |

### Fonctionnalités pédagogiques intégrées
- **Bascule `Vulnérable` / `Corrigé`** et comparaison côte à côte (`api_compare.php`).
- **Panneaux repliables dans chaque atelier** :
  - `🔍 Comprendre` : intention du développeur, payload envoyé, requête surlignée, tableau morceau-par-morceau, données réellement extraites, impact CIA et limite des listes noires.
  - `🛠 Corriger` : diff code vulnérable vs corrigé, explication simple, comportement du même payload en mode corrigé, « À retenir » et mini-quiz interactif.
- **Simulateur Boolean Blind Brute-Force** (`blind_boolean`) : extraction caractère par caractère avec mots de passe faibles de démonstration (`demo` / `1234`, `guest` / `azerty`).
- **Assistant IA flottant** : explique chaque scénario et répond directement aux questions du TP (`q1` à `q36` ou `questions`).
- **Bouton `Reset BDD`** : remet immédiatement la base locale dans son état initial.

---

## 4. Avertissement

Cette plateforme est strictement destinée à l'apprentissage de la sécurité applicative en environnement local isolé. Les données affichées appartiennent exclusivement à la base de démonstration locale (`database/init.sql`).
