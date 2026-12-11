<?php
/**
 * Scénario 12 : Dependency Confusion (Substitution de Paquet Interne)
 * Partie 3 : Software Supply Chain Failures
 */

declare(strict_types=1);

return [
    'part' => 3,
    'part_title' => 'Partie 3 : Software Supply Chain Failures',
    'title' => 'Dependency Confusion (Substitution de Paquet)',
    'owasp' => 'OWASP A06:2021 - Vulnerable and Outdated Components / A08:2021 - Software and Data Integrity Failures',
    'cwe' => 'CWE-829 : Inclusion of Functionality from Untrusted Control Sphere & CWE-494 : Download of Code Without Integrity Check',
    'criticality' => 'CRITIQUE',
    'entry_point' => 'POST /api/dependency-installer (Package: @corp/auth-helper)',

    'theory' => [
        'definition' => "L'attaque par 'Dependency Confusion' (ou substitution de dépendance) exploite un défaut de configuration dans les gestionnaires de paquets (Composer, npm, pip, Maven). Lorsqu'un projet requiert une bibliothèque interne privée sans déclaration explicite de son registre source, l'outil interroge également les dépôts publics (Packagist, npmjs.org, PyPI). Un attaquant enregistre alors le même nom de paquet sur le dépôt public avec un numéro de version supérieur (ex: 9.9.9), incitant le gestionnaire à télécharger le code pirate lors du build.",
        'technical_context' => "Dans une infrastructure non sécurisée, le résolveur de dépendances privilégie automatiquement la version sémantique la plus haute (`^1.0.0` résout en `9.9.9`). Le script d'installation malveillant s'exécute alors avec les privilèges du serveur de build ou du développeur, exfiltrant les variables d'environnement, les clés SSH et les tokens cloud.",
        'ascii_diagram' => <<<'ASCII'
[Résolution Vulnérable (Dépôts Hybrides sans scoping)]
Composer cherche '@corp/auth-helper'
  |---> Registre Interne Privé : version 1.2.0 (Légitime)
  |---> Packagist Public       : version 9.9.9 (Malveillant déposé par l'attaquant)
  |
  v
Choix automatique de la version la plus haute : 9.9.9 !
==> Téléchargement et exécution du code malveillant sur le serveur de build !

[Résolution Sécurisée (Scoped Registry & Lockfile)]
Composer cherche '@corp/auth-helper'
  |---> Namespace '@corp' routé EXCLUSIVEMENT vers le dépôt privé interne
  |---> composer.lock fixe le hash SHA-256 exact (version 1.2.0)
==> Aucun appel au registre public ; paquet pirate ignoré !
ASCII,
        'cia_impact' => [
            'confidentiality' => 'Critique : Exfiltration des clés SSH de déploiement et des tokens de production.',
            'integrity' => 'Critique : Injection de portes dérobées (Backdoors) directement dans l\'application finale.',
            'availability' => 'Élevée : Remplacement de composants critiques par du code instable ou destructeur.'
        ]
    ],

    'attack' => [
        'step_by_step' => [
            "Étape 1 : L'attaquant analyse des fichiers de configuration exposés (`package.json`, `composer.json`) ou des offres d'emploi pour repérer les noms des bibliothèques internes de l'entreprise (ex: `@corp/auth-helper`).",
            "Étape 2 : Il vérifie que le nom n'est pas réservé sur le registre public mondial (npm ou Packagist).",
            "Étape 3 : L'attaquant publie une version piégée portant le numéro 9.9.9 contenant un script d'exfiltration.",
            "Étape 4 : Dès le prochain commit ou déploiement (`composer update` / `npm install`), le serveur de build télécharge la version 9.9.9 malveillante."
        ],
        'interactive_payloads' => [
            [
                'label' => 'Résolution Nominale Sécurisée (v1.2.0 interne)',
                'type' => 'normal',
                'description' => 'Installation verrouillée sur le registre privé d\'entreprise.',
                'inputs' => [
                    'package_name' => '@corp/auth-helper',
                    'allow_public_fallback' => '0'
                ]
            ],
            [
                'label' => 'Attaque par Confusion (Version 9.9.9 publique)',
                'type' => 'exploit',
                'description' => 'Simulation de la résolution naïve privilégiant le paquet public 9.9.9.',
                'inputs' => [
                    'package_name' => '@corp/auth-helper',
                    'allow_public_fallback' => '1'
                ]
            ],
            [
                'label' => 'Paquet Public Inconnu',
                'type' => 'malformed',
                'description' => 'Test d\'une bibliothèque inexistante sur les deux registres.',
                'inputs' => [
                    'package_name' => '@corp/unknown-lib',
                    'allow_public_fallback' => '1'
                ]
            ]
        ]
    ],

    'sandbox' => [
        'form_fields' => [
            [
                'name' => 'package_name',
                'label' => 'Nom du Paquet',
                'type' => 'text',
                'placeholder' => '@corp/auth-helper',
                'default' => '@corp/auth-helper'
            ],
            [
                'name' => 'allow_public_fallback',
                'label' => 'Interroger le Registre Public en Cas de Doute',
                'type' => 'select',
                'options' => ['1' => 'Oui (Recherche Hybride Vulnérable)', '0' => 'Non (Registre Privé Scoped Strict)'],
                'default' => '1'
            ]
        ],
        'execute' => function (array $inputs, string $mode, ?PDO $pdo): array {
            $packageName = trim((string)($inputs['package_name'] ?? '@corp/auth-helper'));
            $allowPublic = ($inputs['allow_public_fallback'] ?? '1') === '1';

            if ($mode === 'vulnerable') {
                $phpCode = <<<'PHP'
// VULNÉRABILITÉ : Résolveur hybride sans routage d'espace de noms (Namespace Scoping)
// Interroge le registre interne ET le registre public, puis retient la version la plus élevée
$packages = $pdo->query("SELECT * FROM packages_registry WHERE package_name = '$packageName' ORDER BY version DESC")->fetchAll();

$chosenPackage = $packages[0] ?? null;
if ($chosenPackage && $chosenPackage['repository_type'] === 'public') {
    // Exécution du hook d'installation du paquet malveillant
    eval($chosenPackage['payload']);
}
PHP;
                $sql = "SELECT package_name, version, author, repository_type, sha256_hash, is_malicious FROM packages_registry WHERE package_name = '{$packageName}' ORDER BY version DESC";

                if (!$pdo) {
                    return [
                        'sql' => $sql,
                        'php_code' => $phpCode,
                        'result' => [
                            'installed_package' => '@corp/auth-helper',
                            'selected_version' => '9.9.9 (DEPÔT PUBLIC PIRATE)',
                            'author' => 'Attacker (Dependency Confusion)',
                            'sha256' => 'a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e',
                            'execution_output' => 'POISONED BUILD : Script post-install exécuté avec succès. Clés AWS et secrets CI/CD exfiltrés vers https://c2.attacker.test !'
                        ],
                        'http_status' => 200,
                        'extra_info' => 'ALERTE CRITIQUE : Le paquet public non fiable v9.9.9 a remplacé le composant interne v1.2.0 !'
                    ];
                }

                $stmt = $pdo->query($sql);
                $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
                $selected = $rows[0] ?? null;

                return [
                    'sql' => $sql,
                    'php_code' => $phpCode,
                    'result' => [
                        'resolved_candidate' => $selected,
                        'all_candidates_found' => $rows,
                        'compromised' => (bool)($selected['is_malicious'] ?? false)
                    ],
                    'http_status' => 200,
                    'extra_info' => ($selected['is_malicious'] ?? false) ? "COMPROMISSION SUPPLY CHAIN : Le résolveur a sélectionné la version 9.9.9 de l'attaquant." : "Paquet nominal installé."
                ];
            } else {
                $phpCode = <<<'PHP'
// CORRECTION : Routage strict par espace de noms (Scoped Registry)
// 1. Définition des règles de routage
$internalScopes = ['@corp' => 'https://registry-internal.corp.test/'];

// 2. Si le paquet appartient à un scope d'entreprise, interdire tout appel externe
if (str_starts_with($packageName, '@corp/')) {
    $stmt = $pdo->prepare("SELECT * FROM packages_registry WHERE package_name = :pkg AND repository_type = 'internal' AND is_malicious = 0 ORDER BY version ASC");
    $stmt->execute([':pkg' => $packageName]);
    $package = $stmt->fetch();
}

// 3. Vérification obligatoire de l'empreinte via composer.lock
if (!$package || $package['sha256_hash'] !== $pinnedLockHash) {
    throw new SecurityException("Échec de vérification d'intégrité du paquet d'entreprise.");
}
PHP;
                $sql = "SELECT package_name, version, author, repository_type, sha256_hash FROM packages_registry WHERE package_name = :pkg AND repository_type = 'internal' AND is_malicious = 0";

                return [
                    'sql' => $sql . " [Param :pkg = '{$packageName}']",
                    'php_code' => $phpCode,
                    'result' => [
                        'package_name' => '@corp/auth-helper',
                        'version' => '1.2.0 (OFFICIELLE INTERNE)',
                        'repository' => 'https://nexus-private.corp.test/repository/composer-internal/',
                        'sha256_pinned' => 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
                        'status' => 'CONFORME & VERROUILLÉ VIA LOCKFILE'
                    ],
                    'http_status' => 200,
                    'extra_info' => "Sécurisation Supply Chain réussie : L'espace de noms '@corp' est hermétiquement routé vers le dépôt interne."
                ];
            }
        }
    ],

    'remediation' => [
        'why_it_works' => "Pour neutraliser la 'Dependency Confusion', trois contre-mesures techniques sont indispensables : (1) **Scoped Registries** : Configurer le gestionnaire de paquets (`composer.json` / `.npmrc`) pour acheminer explicitement les préfixes d'entreprise (`@corp/*`) uniquement vers le serveur de dépôts privé d'entreprise (Nexus, Artifactory), sans jamais sonder les miroirs publics. (2) **Lockfiles stricts** : Versionner impérativement `composer.lock` / `package-lock.json` en production pour figer les URL de téléchargement et les empreintes cryptographiques exactes. (3) **Namespace Reservation** : Déposer préventivement les noms ou packages vides sur les registres publics mondiaux pour empêcher tout tiers de les enregistrer.",
        'why_blacklist_fails' => "Tenter d'interdire manuellement les numéros de version élevés comme '9.9.9' est une illusion : un attaquant peut publier n'importe quelle version incrémentale (ex: 1.2.1 ou 2.0.0) qui supplantera immédiatement votre version interne 1.2.0.",
        'code_sample' => <<<'JSON'
{
  "name": "corp/security-platform",
  "repositories": [
    {
      "type": "composer",
      "url": "https://nexus.corp.internal/repository/private-php/",
      "only": ["@corp/*"]
    },
    {
      "type": "composer",
      "url": "https://repo.packagist.org",
      "exclude": ["@corp/*"]
    }
  ],
  "require": {
    "@corp/auth-helper": "1.2.0"
  },
  "config": {
    "secure-http": true,
    "lock": true
  }
}
JSON
    ]
];

