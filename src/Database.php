<?php
namespace ElectionEngine;

use PDO;
use RuntimeException;

/**
 * Per-tenant and platform database connection manager (SQLite WAL default, MySQL supported).
 */
class Database {
    private const TENANT_SCHEMA_VERSION = 7;
    private const PLATFORM_SCHEMA_VERSION = 5;

    /** @var array<string, PDO> */
    private static array $instances = [];
    private static ?PDO $platformInstance = null;
    private static ?bool $sqliteUriSupported = null;
    private static bool $forcePlainSqliteFallback = false;

    /**
     * Test hook to exercise the non-URI SQLite fallback path deterministically on hosts that support SQLITE_USE_URI.
     */
    public static function setForcePlainSqliteFallbackForTesting(bool $force): void {
        self::$forcePlainSqliteFallback = $force;
        self::$sqliteUriSupported = null;
    }

    /**
     * Apply per-connection SQLite pragmas in safe order:
     * busy_timeout first, synchronous=FULL for crash-proof ballot & platform durability,
     * and read-only WAL verification (upgrading & confirming WAL independently of user_version).
     */
    private static function configureSqliteConnection(PDO $pdo, bool $ensureWalMode = true): void {
        $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
        $pdo->exec('PRAGMA busy_timeout = 5000;');
        $pdo->exec('PRAGMA synchronous = FULL;');
        if ($ensureWalMode) {
            $mode = strtolower((string)$pdo->query('PRAGMA journal_mode')->fetchColumn());
            if ($mode !== 'wal') {
                $newMode = strtolower((string)$pdo->query('PRAGMA journal_mode = WAL')->fetchColumn());
                if ($newMode !== 'wal' && $newMode !== 'memory') {
                    throw new RuntimeException('Failed to enable SQLite WAL journal_mode (got: ' . $newMode . ').');
                }
            }
        }
    }

    public static function forTenant(TenantConfig $tenant, bool $allowProvision = false): PDO {
        $key = $tenant->tenantId . '|' . $tenant->instanceId . '|' . $tenant->dbType . '|' . $tenant->sqlitePath;
        if (!isset(self::$instances[$key])) {
            $pdo = self::createTenantConnection($tenant, $allowProvision);
            self::initTenantSchema($pdo);
            // Only seed voter rosters during explicit provisioning or bundled Demo bootstrap (#231 M-10)
            if ($tenant->isDemo || $allowProvision) {
                self::autoSeedTenant($pdo, $tenant);
            }
            self::$instances[$key] = $pdo;
        }
        return self::$instances[$key];
    }

    /**
     * Validate that an existing SQLite database file is present, readable, non-empty, and starts with
     * the SQLite 3 magic header before opening it in no-create mode (#231 M-10).
     */
    private static function isValidExistingSqliteFile(string $path): bool {
        clearstatcache(true, $path);
        if (!is_file($path) || !is_readable($path)) {
            return false;
        }
        $sz = filesize($path);
        if ($sz === false || $sz < 100) {
            return false;
        }
        $hdr = @file_get_contents($path, false, null, 0, 16);
        return $hdr === "SQLite format 3\0";
    }

    /**
     * Open an existing SQLite database file without ever silently creating a blank replacement (#231 M-10, #233).
     * Prefers SQLite URI mode (`file:<path>?mode=ro|rw`) where supported by the host's pdo_sqlite/libsqlite3,
     * and falls back cleanly to plain `sqlite:<path>` when URI DSNs are unsupported or blocked by PHP open_basedir
     * (after re-verifying file validity and, when ext-sqlite3 is available, confirming C-level no-create open).
     */
    private static function openExistingSqlitePdo(string $path, bool $readOnly = false): PDO {
        if (!self::isValidExistingSqliteFile($path)) {
            throw new RuntimeException('Authoritative election database file is missing, empty, or corrupted.');
        }

        if (!self::$forcePlainSqliteFallback && self::$sqliteUriSupported !== false) {
            $mode = $readOnly ? 'ro' : 'rw';
            try {
                $pdo = new PDO('sqlite:file:' . $path . '?mode=' . $mode);
                self::$sqliteUriSupported = true;
                return $pdo;
            } catch (\PDOException $uriErr) {
                // On shared hosts whose libsqlite3 lacks SQLITE_USE_URI or where PHP open_basedir rejects `file:` DSNs,
                // PDO throws SQLSTATE[HY000] [14] unable to open database file. Re-verify the existing file before
                // falling back so we never create a blank replacement database.
                if (!self::isValidExistingSqliteFile($path)) {
                    throw new RuntimeException('Authoritative election database file is missing, empty, or corrupted.', 0, $uriErr);
                }
            }
        }

        if (class_exists(\SQLite3::class) && defined('SQLITE3_OPEN_READONLY') && defined('SQLITE3_OPEN_READWRITE')) {
            $flags = $readOnly ? \SQLITE3_OPEN_READONLY : \SQLITE3_OPEN_READWRITE;
            try {
                $probe = new \SQLite3($path, $flags);
                $probe->close();
            } catch (\Throwable $sqlite3Err) {
                throw new RuntimeException('Authoritative election database file could not be opened: ' . $sqlite3Err->getMessage(), 0, $sqlite3Err);
            }
        }

        if (!self::isValidExistingSqliteFile($path)) {
            throw new RuntimeException('Authoritative election database file is missing, empty, or corrupted.');
        }

        $pdo = new PDO('sqlite:' . $path);
        if (!self::$forcePlainSqliteFallback) {
            self::$sqliteUriSupported = false;
        }
        return $pdo;
    }

    /**
     * Open an existing tenant database in strict read-only inspection mode (#221 H-04, #231 M-10, #233).
     * Prefers SQLite URI mode=ro and safely falls back to plain path + PRAGMA query_only = ON when
     * the host lacks SQLITE_USE_URI or blocks `file:` via open_basedir; never runs schema migrations
     * and never auto-seeds voters. Returns null when the tenant database file is missing, empty, or invalid.
     */
    public static function openTenantReadOnly(TenantConfig $tenant): ?PDO {
        if ($tenant->dbType === 'mysql') {
            $dsn = sprintf(
                'mysql:host=%s;dbname=%s;charset=utf8mb4',
                $tenant->mysqlConfig['host'] ?? 'localhost',
                $tenant->mysqlConfig['name'] ?? ''
            );
            $pdo = new PDO(
                $dsn,
                (string)($tenant->mysqlConfig['user'] ?? ''),
                (string)($tenant->mysqlConfig['pass'] ?? ''),
                [
                    PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                ]
            );
            return $pdo;
        }

        if (!self::isValidExistingSqliteFile($tenant->sqlitePath)) {
            return null;
        }
        $pdo = self::openExistingSqlitePdo($tenant->sqlitePath, true);
        $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
        $pdo->exec('PRAGMA busy_timeout = 5000;');
        $pdo->exec('PRAGMA query_only = ON;');
        return $pdo;
    }

    /**
     * Open an existing tenant database for maintenance operations (e.g., post-election PII retention) (#221 H-04, #231 M-10, #233).
     * Strictly requires the database file to already exist, verifies initialized schema (`voters`),
     * never runs schema migrations, and never auto-seeds voters. Returns null if missing/unreadable/invalid.
     */
    public static function openTenantExistingForMaintenance(TenantConfig $tenant): ?PDO {
        if ($tenant->dbType === 'mysql') {
            $dsn = sprintf(
                'mysql:host=%s;dbname=%s;charset=utf8mb4',
                $tenant->mysqlConfig['host'] ?? 'localhost',
                $tenant->mysqlConfig['name'] ?? ''
            );
            return new PDO(
                $dsn,
                (string)($tenant->mysqlConfig['user'] ?? ''),
                (string)($tenant->mysqlConfig['pass'] ?? ''),
                [
                    PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                ]
            );
        }

        if (!self::isValidExistingSqliteFile($tenant->sqlitePath)) {
            return null;
        }
        $pdo = self::openExistingSqlitePdo($tenant->sqlitePath, false);
        self::configureSqliteConnection($pdo, true);
        $hasVoters = $pdo->query("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'voters' LIMIT 1")->fetchColumn();
        if ($hasVoters === false) {
            return null;
        }
        return $pdo;
    }

    public static function forPlatform(): PDO {
        if (self::$platformInstance === null) {
            if (!is_dir(EE_DATA_DIR)) {
                mkdir(EE_DATA_DIR, 0755, true);
            }
            $pdo = new PDO('sqlite:' . EE_DATA_DIR . '/platform.sqlite');
            self::configureSqliteConnection($pdo, true);
            $schemaVer = (int)$pdo->query('PRAGMA user_version')->fetchColumn();
            if ($schemaVer < self::PLATFORM_SCHEMA_VERSION) {
                $pdo->exec("
                CREATE TABLE IF NOT EXISTS auth_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scope TEXT NOT NULL,
                    client_key TEXT NOT NULL,
                    attempted_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_platform_auth_lookup ON auth_attempts(scope, client_key, attempted_at);

                CREATE TABLE IF NOT EXISTS form_nonces (
                    nonce_hash TEXT PRIMARY KEY,
                    used_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS platform_users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT UNIQUE NOT NULL,
                    full_name TEXT NOT NULL,
                    organization_hint TEXT DEFAULT '',
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'client',
                    status TEXT NOT NULL DEFAULT 'pending',
                    created_by TEXT NOT NULL DEFAULT 'self',
                    created_at DATETIME NOT NULL,
                    approved_at DATETIME NULL,
                    session_version INTEGER NOT NULL DEFAULT 1,
                    policy_version TEXT NOT NULL DEFAULT '',
                    consent_accepted_at DATETIME NULL,
                    dpa_terms_version TEXT NOT NULL DEFAULT '',
                    dpa_terms_accepted_at DATETIME NULL
                );
                CREATE INDEX IF NOT EXISTS idx_platform_users_status ON platform_users(status);

                CREATE TABLE IF NOT EXISTS payment_submissions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_slug TEXT NOT NULL,
                    tenant_instance_id TEXT NOT NULL DEFAULT '',
                    submitted_by_user_id INTEGER NULL,
                    submitted_by_email TEXT NOT NULL,
                    payment_method TEXT NOT NULL,
                    transaction_ref TEXT NOT NULL,
                    amount_kes TEXT NOT NULL,
                    payer_name TEXT NOT NULL,
                    notes TEXT DEFAULT '',
                    receipt_filename TEXT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    activation_phase TEXT NOT NULL DEFAULT '',
                    activation_started_at DATETIME NULL,
                    review_note TEXT DEFAULT '',
                    submitted_at DATETIME NOT NULL,
                    reviewed_at DATETIME NULL
                );
                CREATE INDEX IF NOT EXISTS idx_payment_tenant ON payment_submissions(tenant_slug);
                CREATE INDEX IF NOT EXISTS idx_payment_status ON payment_submissions(status);
                CREATE INDEX IF NOT EXISTS idx_payment_ref_status ON payment_submissions(transaction_ref, status);
            ");
                // Serialized schema migrations for existing platform databases under exclusive write lock
                $userCols = array_column($pdo->query('PRAGMA table_info(platform_users)')->fetchAll(PDO::FETCH_ASSOC), 'name');
                $payCols = array_column($pdo->query('PRAGMA table_info(payment_submissions)')->fetchAll(PDO::FETCH_ASSOC), 'name');
                if (
                    !in_array('session_version', $userCols, true)
                    || !in_array('policy_version', $userCols, true)
                    || !in_array('consent_accepted_at', $userCols, true)
                    || !in_array('dpa_terms_version', $userCols, true)
                    || !in_array('dpa_terms_accepted_at', $userCols, true)
                    || !in_array('tenant_instance_id', $payCols, true)
                    || !in_array('activation_phase', $payCols, true)
                    || !in_array('activation_started_at', $payCols, true)
                ) {
                    $pdo->exec('BEGIN IMMEDIATE');
                    try {
                        $userColsLocked = array_column($pdo->query('PRAGMA table_info(platform_users)')->fetchAll(PDO::FETCH_ASSOC), 'name');
                        if (!in_array('session_version', $userColsLocked, true)) {
                            $pdo->exec('ALTER TABLE platform_users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 1');
                        }
                        if (!in_array('policy_version', $userColsLocked, true)) {
                            $pdo->exec("ALTER TABLE platform_users ADD COLUMN policy_version TEXT NOT NULL DEFAULT ''");
                        }
                        if (!in_array('consent_accepted_at', $userColsLocked, true)) {
                            $pdo->exec('ALTER TABLE platform_users ADD COLUMN consent_accepted_at DATETIME NULL');
                        }
                        if (!in_array('dpa_terms_version', $userColsLocked, true)) {
                            $pdo->exec("ALTER TABLE platform_users ADD COLUMN dpa_terms_version TEXT NOT NULL DEFAULT ''");
                        }
                        if (!in_array('dpa_terms_accepted_at', $userColsLocked, true)) {
                            $pdo->exec('ALTER TABLE platform_users ADD COLUMN dpa_terms_accepted_at DATETIME NULL');
                        }
                        $payColsLocked = array_column($pdo->query('PRAGMA table_info(payment_submissions)')->fetchAll(PDO::FETCH_ASSOC), 'name');
                        if (!in_array('tenant_instance_id', $payColsLocked, true)) {
                            $pdo->exec("ALTER TABLE payment_submissions ADD COLUMN tenant_instance_id TEXT NOT NULL DEFAULT ''");
                        }
                        if (!in_array('activation_phase', $payColsLocked, true)) {
                            $pdo->exec("ALTER TABLE payment_submissions ADD COLUMN activation_phase TEXT NOT NULL DEFAULT ''");
                        }
                        if (!in_array('activation_started_at', $payColsLocked, true)) {
                            $pdo->exec('ALTER TABLE payment_submissions ADD COLUMN activation_started_at DATETIME NULL');
                        }
                        $pdo->exec('COMMIT');
                    } catch (\Throwable $migErr) {
                        @$pdo->exec('ROLLBACK');
                        if (stripos($migErr->getMessage(), 'duplicate column') === false) {
                            throw $migErr;
                        }
                    }
                }
                $pdo->exec('CREATE INDEX IF NOT EXISTS idx_payment_ref_status ON payment_submissions(transaction_ref, status)');
                $pdo->exec('PRAGMA user_version = ' . self::PLATFORM_SCHEMA_VERSION);
            }
            self::$platformInstance = $pdo;
        }
        return self::$platformInstance;
    }

    public static function resetConnections(): void {
        self::$instances = [];
        self::$platformInstance = null;
    }

    private static function createTenantConnection(TenantConfig $tenant, bool $allowProvision = false): PDO {
        if ($tenant->dbType === 'mysql') {
            $dsn = sprintf(
                'mysql:host=%s;dbname=%s;charset=utf8mb4',
                $tenant->mysqlConfig['host'] ?? 'localhost',
                $tenant->mysqlConfig['name'] ?? ''
            );
            return new PDO(
                $dsn,
                $tenant->mysqlConfig['user'] ?? '',
                $tenant->mysqlConfig['pass'] ?? '',
                [
                    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                    PDO::ATTR_EMULATE_PREPARES => false,
                ]
            );
        }

        $openSqlite = static function () use ($tenant, $allowProvision): PDO {
            $dir = dirname($tenant->sqlitePath);
            if ($tenant->isDemo || $allowProvision) {
                if (!is_dir($dir)) {
                    mkdir($dir, 0755, true);
                }
            } else {
                // Never recreate a purged tenant directory, open a replaced instance's SQLite file,
                // or silently create a blank replacement database when election.sqlite is missing (#231 M-10)
                $cfgFile = $tenant->tenantDir . '/config.json';
                if (!is_dir($tenant->tenantDir) || !is_file($cfgFile) || !is_dir($dir)) {
                    throw new RuntimeException('Election portal does not exist or has been purged.');
                }
                if ($tenant->instanceId !== '') {
                    $rawCfg = json_decode((string)@file_get_contents($cfgFile), true);
                    $liveInst = is_array($rawCfg) ? trim((string)($rawCfg['instanceId'] ?? '')) : '';
                    if ($liveInst !== '' && !hash_equals($tenant->instanceId, $liveInst)) {
                        throw new RuntimeException('Election portal instance has changed.');
                    }
                }
                clearstatcache(true, $tenant->sqlitePath);
                if (!is_file($tenant->sqlitePath)) {
                    throw new RuntimeException('Authoritative election database file is missing. Portal is unavailable until restored and verified.');
                }
                if (!self::isValidExistingSqliteFile($tenant->sqlitePath)) {
                    throw new RuntimeException('Authoritative election database file is empty or corrupted. Portal is unavailable until restored and verified.');
                }
                // Open existing DB strictly in no-create mode (prefers URI mode=rw; safely falls back on hosts lacking SQLITE_USE_URI / open_basedir) (#231 M-10, #233)
                $pdo = self::openExistingSqlitePdo($tenant->sqlitePath, false);
                self::configureSqliteConnection($pdo, true);
                $hasVoters = $pdo->query("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'voters' LIMIT 1")->fetchColumn();
                if ($hasVoters === false) {
                    throw new RuntimeException('Authoritative election database is uninitialized. Portal is unavailable until provisioned and verified.');
                }
                return $pdo;
            }
            $pdo = new PDO('sqlite:' . $tenant->sqlitePath);
            self::configureSqliteConnection($pdo, true);
            return $pdo;
        };

        if (!$tenant->isDemo && !$allowProvision) {
            return TenantManager::withTenantSharedLock($tenant->tenantId, $openSqlite);
        }
        return $openSqlite();
    }

    public static function initTenantSchema(PDO $pdo): void {
        $driver = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME);

        if ($driver === 'sqlite') {
            $schemaVer = (int)$pdo->query('PRAGMA user_version')->fetchColumn();
            if ($schemaVer >= self::TENANT_SCHEMA_VERSION) {
                return;
            }
            self::configureSqliteConnection($pdo, true);
            $pdo->exec("
                CREATE TABLE IF NOT EXISTS voters (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    token_hash TEXT UNIQUE NOT NULL,
                    member_name TEXT NOT NULL,
                    member_group TEXT DEFAULT 'Member',
                    voting_eligible INTEGER DEFAULT 1,
                    email TEXT,
                    telephone TEXT,
                    consumed INTEGER DEFAULT 0,
                    consumed_at DATETIME NULL,
                    attendance_status TEXT DEFAULT 'Pending',
                    proxy_holder TEXT NULL,
                    checked_in INTEGER DEFAULT 0,
                    checked_in_at DATETIME NULL,
                    last_seen_at DATETIME NULL,
                    early_vote_allowed INTEGER DEFAULT 0
                );

                CREATE INDEX IF NOT EXISTS idx_voters_token_hash ON voters(token_hash);
                CREATE INDEX IF NOT EXISTS idx_voters_consumed ON voters(consumed);

                CREATE TABLE IF NOT EXISTS ballots (
                    ballot_id TEXT PRIMARY KEY,
                    cast_date TEXT NOT NULL,
                    chain_seq INTEGER NOT NULL DEFAULT 0,
                    prev_hash TEXT NOT NULL DEFAULT '',
                    ballot_hash TEXT NOT NULL DEFAULT ''
                ) WITHOUT ROWID;

                CREATE TABLE IF NOT EXISTS votes (
                    ballot_id TEXT NOT NULL,
                    position_id TEXT NOT NULL DEFAULT 'default',
                    candidate_name TEXT NOT NULL,
                    cast_date TEXT NOT NULL,
                    PRIMARY KEY (ballot_id, position_id, candidate_name)
                ) WITHOUT ROWID;

                CREATE INDEX IF NOT EXISTS idx_votes_ballot_id ON votes(ballot_id);
                CREATE INDEX IF NOT EXISTS idx_votes_position ON votes(position_id);
                CREATE INDEX IF NOT EXISTS idx_votes_candidate ON votes(candidate_name);

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    action TEXT NOT NULL,
                    details TEXT,
                    created_at DATETIME NOT NULL
                );

                CREATE TABLE IF NOT EXISTS page_visits (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    visited_at DATETIME NOT NULL,
                    route TEXT NOT NULL,
                    token_label TEXT,
                    ip_address TEXT NOT NULL,
                    country TEXT,
                    country_code TEXT,
                    city TEXT,
                    isp TEXT,
                    device_type TEXT,
                    user_agent TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_visits_visited_at ON page_visits(visited_at);
                CREATE INDEX IF NOT EXISTS idx_visits_route ON page_visits(route);
                CREATE INDEX IF NOT EXISTS idx_visits_ip ON page_visits(ip_address);

                CREATE TABLE IF NOT EXISTS election_settings (
                    setting_key TEXT PRIMARY KEY,
                    setting_value TEXT NOT NULL,
                    updated_at DATETIME NOT NULL
                );

                CREATE TABLE IF NOT EXISTS auth_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scope TEXT NOT NULL,
                    client_key TEXT NOT NULL,
                    attempted_at INTEGER NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_auth_attempts_lookup ON auth_attempts(scope, client_key, attempted_at);
                CREATE INDEX IF NOT EXISTS idx_auth_attempts_time ON auth_attempts(scope, attempted_at);

                CREATE TABLE IF NOT EXISTS runoff_rounds (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    round_number INTEGER UNIQUE NOT NULL,
                    position_id TEXT NOT NULL DEFAULT 'default',
                    status TEXT NOT NULL DEFAULT 'open',
                    seats_to_fill INTEGER NOT NULL,
                    candidates_json TEXT NOT NULL,
                    opened_at DATETIME NOT NULL,
                    closed_at DATETIME NULL
                );

                CREATE TABLE IF NOT EXISTS runoff_ballot_consumption (
                    round_id INTEGER NOT NULL,
                    voter_id INTEGER NOT NULL,
                    consumed_at DATETIME NOT NULL,
                    PRIMARY KEY (round_id, voter_id)
                ) WITHOUT ROWID;

                CREATE INDEX IF NOT EXISTS idx_runoff_consumption_round ON runoff_ballot_consumption(round_id);

                CREATE TABLE IF NOT EXISTS runoff_ballots (
                    round_id INTEGER NOT NULL,
                    ballot_id TEXT NOT NULL,
                    cast_date TEXT NOT NULL,
                    chain_seq INTEGER NOT NULL DEFAULT 0,
                    prev_hash TEXT NOT NULL DEFAULT '',
                    ballot_hash TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY (round_id, ballot_id)
                ) WITHOUT ROWID;

                CREATE INDEX IF NOT EXISTS idx_runoff_ballots_round ON runoff_ballots(round_id);

                CREATE TABLE IF NOT EXISTS runoff_votes (
                    round_id INTEGER NOT NULL,
                    ballot_id TEXT NOT NULL,
                    candidate_name TEXT NOT NULL,
                    cast_date TEXT NOT NULL,
                    PRIMARY KEY (round_id, ballot_id, candidate_name)
                ) WITHOUT ROWID;

                CREATE INDEX IF NOT EXISTS idx_runoff_votes_round ON runoff_votes(round_id);
                CREATE INDEX IF NOT EXISTS idx_runoff_votes_ballot ON runoff_votes(ballot_id);

                CREATE TABLE IF NOT EXISTS dispatch_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    voter_id INTEGER NOT NULL,
                    recipient_email TEXT NOT NULL,
                    channel TEXT NOT NULL DEFAULT 'email',
                    status TEXT NOT NULL DEFAULT 'simulated',
                    transport TEXT NOT NULL DEFAULT 'demo_simulator',
                    dispatched_at TEXT NOT NULL,
                    note TEXT DEFAULT ''
                );

                CREATE INDEX IF NOT EXISTS idx_dispatch_log_voter ON dispatch_log(voter_id, id);

                CREATE TABLE IF NOT EXISTS nominations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    position_id TEXT NOT NULL,
                    nominee_voter_id INTEGER NOT NULL,
                    nominator_voter_id INTEGER NOT NULL DEFAULT 0,
                    source TEXT NOT NULL DEFAULT 'online',
                    submitted_at DATETIME NOT NULL,
                    UNIQUE(position_id, nominee_voter_id, nominator_voter_id)
                );

                CREATE INDEX IF NOT EXISTS idx_nominations_position ON nominations(position_id);
                CREATE INDEX IF NOT EXISTS idx_nominations_nominee ON nominations(nominee_voter_id);

                CREATE TABLE IF NOT EXISTS nomination_decisions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    position_id TEXT NOT NULL,
                    nominee_voter_id INTEGER NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    photo_url TEXT DEFAULT '',
                    writeup_text TEXT DEFAULT '',
                    notified_at DATETIME NULL,
                    request_sent_at DATETIME NULL,
                    consent_confirmed_at DATETIME NULL,
                    consent_basis TEXT NOT NULL DEFAULT '',
                    updated_at DATETIME NOT NULL,
                    UNIQUE(position_id, nominee_voter_id)
                );

                CREATE INDEX IF NOT EXISTS idx_nom_decisions_pos_status ON nomination_decisions(position_id, status);

                CREATE TABLE IF NOT EXISTS nominee_dispatch_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    position_id TEXT NOT NULL,
                    nominee_voter_id INTEGER NOT NULL,
                    email_type TEXT NOT NULL,
                    recipient_email TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'sending',
                    transport TEXT NOT NULL DEFAULT '',
                    dispatched_at DATETIME NOT NULL,
                    note TEXT DEFAULT ''
                );

                CREATE INDEX IF NOT EXISTS idx_nom_dispatch_lookup ON nominee_dispatch_log(position_id, nominee_voter_id, email_type, id);

                CREATE TABLE IF NOT EXISTS voter_invites (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    invite_hash TEXT UNIQUE NOT NULL,
                    voter_id INTEGER NOT NULL,
                    issued_at DATETIME NOT NULL,
                    expires_at DATETIME NOT NULL,
                    consumed_at DATETIME NULL,
                    revoked_at DATETIME NULL
                );
                CREATE INDEX IF NOT EXISTS idx_voter_invites_voter ON voter_invites(voter_id);
            ");

            $seedClosedStmt = $pdo->prepare("INSERT OR IGNORE INTO election_settings (setting_key, setting_value, updated_at) VALUES ('polls_closed', '0', :at)");
            $seedClosedStmt->execute([':at' => date('Y-m-d H:i:s')]);
            $seedNomOpenStmt = $pdo->prepare("INSERT OR IGNORE INTO election_settings (setting_key, setting_value, updated_at) VALUES ('nominations_open', '1', :at)");
            $seedNomOpenStmt->execute([':at' => date('Y-m-d H:i:s')]);

            // Safe migration: upgrade legacy AUTOINCREMENT votes & runoff tables to WITHOUT ROWID (eliminates insertion-order correlation)
            $votesCols = array_column($pdo->query('PRAGMA table_info(votes)')->fetchAll(PDO::FETCH_ASSOC), 'name');
            if (in_array('id', $votesCols, true)) {
                $pdo->exec('BEGIN IMMEDIATE');
                try {
                    $votesColsLocked = array_column($pdo->query('PRAGMA table_info(votes)')->fetchAll(PDO::FETCH_ASSOC), 'name');
                    if (in_array('id', $votesColsLocked, true)) {
                        $pdo->exec("
                            CREATE TABLE votes_new (
                                ballot_id TEXT NOT NULL,
                                position_id TEXT NOT NULL DEFAULT 'default',
                                candidate_name TEXT NOT NULL,
                                cast_date TEXT NOT NULL,
                                PRIMARY KEY (ballot_id, position_id, candidate_name)
                            ) WITHOUT ROWID;
                            INSERT OR IGNORE INTO votes_new (ballot_id, position_id, candidate_name, cast_date)
                                SELECT ballot_id, position_id, candidate_name, cast_date FROM votes;
                            DROP TABLE votes;
                            ALTER TABLE votes_new RENAME TO votes;
                            CREATE INDEX IF NOT EXISTS idx_votes_ballot_id ON votes(ballot_id);
                            CREATE INDEX IF NOT EXISTS idx_votes_position ON votes(position_id);
                            CREATE INDEX IF NOT EXISTS idx_votes_candidate ON votes(candidate_name);
                        ");
                    }
                    $pdo->exec('COMMIT');
                } catch (\Throwable $migErr) {
                    @$pdo->exec('ROLLBACK');
                    throw $migErr;
                }
            }
            $rbcCols = array_column($pdo->query('PRAGMA table_info(runoff_ballot_consumption)')->fetchAll(PDO::FETCH_ASSOC), 'name');
            if (in_array('id', $rbcCols, true)) {
                $pdo->exec('BEGIN IMMEDIATE');
                try {
                    $rbcColsLocked = array_column($pdo->query('PRAGMA table_info(runoff_ballot_consumption)')->fetchAll(PDO::FETCH_ASSOC), 'name');
                    if (in_array('id', $rbcColsLocked, true)) {
                        $pdo->exec('
                            CREATE TABLE runoff_ballot_consumption_new (
                                round_id INTEGER NOT NULL,
                                voter_id INTEGER NOT NULL,
                                consumed_at DATETIME NOT NULL,
                                PRIMARY KEY (round_id, voter_id)
                            ) WITHOUT ROWID;
                            INSERT OR IGNORE INTO runoff_ballot_consumption_new (round_id, voter_id, consumed_at)
                                SELECT round_id, voter_id, consumed_at FROM runoff_ballot_consumption;
                            DROP TABLE runoff_ballot_consumption;
                            ALTER TABLE runoff_ballot_consumption_new RENAME TO runoff_ballot_consumption;
                            CREATE INDEX IF NOT EXISTS idx_runoff_consumption_round ON runoff_ballot_consumption(round_id);
                        ');
                    }
                    $pdo->exec('COMMIT');
                } catch (\Throwable $migErr) {
                    @$pdo->exec('ROLLBACK');
                    throw $migErr;
                }
            }
            $rvCols = array_column($pdo->query('PRAGMA table_info(runoff_votes)')->fetchAll(PDO::FETCH_ASSOC), 'name');
            if (in_array('id', $rvCols, true)) {
                $pdo->exec('BEGIN IMMEDIATE');
                try {
                    $rvColsLocked = array_column($pdo->query('PRAGMA table_info(runoff_votes)')->fetchAll(PDO::FETCH_ASSOC), 'name');
                    if (in_array('id', $rvColsLocked, true)) {
                        $pdo->exec('
                            CREATE TABLE runoff_votes_new (
                                round_id INTEGER NOT NULL,
                                ballot_id TEXT NOT NULL,
                                candidate_name TEXT NOT NULL,
                                cast_date TEXT NOT NULL,
                                PRIMARY KEY (round_id, ballot_id, candidate_name)
                            ) WITHOUT ROWID;
                            INSERT OR IGNORE INTO runoff_votes_new (round_id, ballot_id, candidate_name, cast_date)
                                SELECT round_id, ballot_id, candidate_name, cast_date FROM runoff_votes;
                            DROP TABLE runoff_votes;
                            ALTER TABLE runoff_votes_new RENAME TO runoff_votes;
                            CREATE INDEX IF NOT EXISTS idx_runoff_votes_round ON runoff_votes(round_id);
                            CREATE INDEX IF NOT EXISTS idx_runoff_votes_ballot ON runoff_votes(ballot_id);
                        ');
                    }
                    $pdo->exec('COMMIT');
                } catch (\Throwable $migErr) {
                    @$pdo->exec('ROLLBACK');
                    throw $migErr;
                }
            }
            // Upgrade legacy v3 ballots & runoff_ballots tables with SHA-256 hash-chain columns (#206)
            $ballotCols = array_column($pdo->query('PRAGMA table_info(ballots)')->fetchAll(PDO::FETCH_ASSOC), 'name');
            $rbCols = array_column($pdo->query('PRAGMA table_info(runoff_ballots)')->fetchAll(PDO::FETCH_ASSOC), 'name');
            if (!in_array('ballot_hash', $ballotCols, true) || !in_array('ballot_hash', $rbCols, true)) {
                $pdo->exec('BEGIN IMMEDIATE');
                try {
                    $bColsLocked = array_column($pdo->query('PRAGMA table_info(ballots)')->fetchAll(PDO::FETCH_ASSOC), 'name');
                    if (!in_array('chain_seq', $bColsLocked, true)) {
                        $pdo->exec('ALTER TABLE ballots ADD COLUMN chain_seq INTEGER NOT NULL DEFAULT 0');
                    }
                    if (!in_array('prev_hash', $bColsLocked, true)) {
                        $pdo->exec("ALTER TABLE ballots ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''");
                    }
                    if (!in_array('ballot_hash', $bColsLocked, true)) {
                        $pdo->exec("ALTER TABLE ballots ADD COLUMN ballot_hash TEXT NOT NULL DEFAULT ''");
                    }
                    $rbColsLocked = array_column($pdo->query('PRAGMA table_info(runoff_ballots)')->fetchAll(PDO::FETCH_ASSOC), 'name');
                    if (!in_array('chain_seq', $rbColsLocked, true)) {
                        $pdo->exec('ALTER TABLE runoff_ballots ADD COLUMN chain_seq INTEGER NOT NULL DEFAULT 0');
                    }
                    if (!in_array('prev_hash', $rbColsLocked, true)) {
                        $pdo->exec("ALTER TABLE runoff_ballots ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''");
                    }
                    if (!in_array('ballot_hash', $rbColsLocked, true)) {
                        $pdo->exec("ALTER TABLE runoff_ballots ADD COLUMN ballot_hash TEXT NOT NULL DEFAULT ''");
                    }
                    $pdo->exec('COMMIT');
                } catch (\Throwable $chainMigErr) {
                    @$pdo->exec('ROLLBACK');
                    if (stripos($chainMigErr->getMessage(), 'duplicate column') === false) {
                        throw $chainMigErr;
                    }
                }
            }
            // Backfill ballots & runoff_ballots header tables for any legacy cast ballots
            $pdo->exec('INSERT OR IGNORE INTO ballots (ballot_id, cast_date) SELECT ballot_id, MIN(cast_date) FROM votes GROUP BY ballot_id');
            $pdo->exec('INSERT OR IGNORE INTO runoff_ballots (round_id, ballot_id, cast_date) SELECT round_id, ballot_id, MIN(cast_date) FROM runoff_votes GROUP BY round_id, ballot_id');

            // Safe migration: add notified_at, consent_confirmed_at, and consent_basis to nomination_decisions (#216, #224 M-02)
            $nomDecCols = array_column($pdo->query('PRAGMA table_info(nomination_decisions)')->fetchAll(PDO::FETCH_ASSOC), 'name');
            if (!in_array('notified_at', $nomDecCols, true) || !in_array('consent_confirmed_at', $nomDecCols, true) || !in_array('consent_basis', $nomDecCols, true)) {
                $pdo->exec('BEGIN IMMEDIATE');
                try {
                    $ndColsLocked = array_column($pdo->query('PRAGMA table_info(nomination_decisions)')->fetchAll(PDO::FETCH_ASSOC), 'name');
                    if (!in_array('notified_at', $ndColsLocked, true)) {
                        $pdo->exec('ALTER TABLE nomination_decisions ADD COLUMN notified_at DATETIME NULL');
                    }
                    if (!in_array('consent_confirmed_at', $ndColsLocked, true)) {
                        $pdo->exec('ALTER TABLE nomination_decisions ADD COLUMN consent_confirmed_at DATETIME NULL');
                    }
                    if (!in_array('consent_basis', $ndColsLocked, true)) {
                        $pdo->exec("ALTER TABLE nomination_decisions ADD COLUMN consent_basis TEXT NOT NULL DEFAULT ''");
                    }
                    $pdo->exec('COMMIT');
                } catch (\Throwable $ndMigErr) {
                    @$pdo->exec('ROLLBACK');
                    if (stripos($ndMigErr->getMessage(), 'duplicate column') === false) {
                        throw $ndMigErr;
                    }
                }
            }

            $pdo->exec('PRAGMA user_version = ' . self::TENANT_SCHEMA_VERSION);
        } else {
            $pdo->exec("
                CREATE TABLE IF NOT EXISTS voters (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    token_hash VARCHAR(64) UNIQUE NOT NULL,
                    member_name VARCHAR(120) NOT NULL,
                    member_group VARCHAR(60) DEFAULT 'Member',
                    voting_eligible TINYINT(1) DEFAULT 1,
                    email VARCHAR(120) NULL,
                    telephone VARCHAR(30) NULL,
                    consumed TINYINT(1) DEFAULT 0,
                    consumed_at DATETIME NULL,
                    attendance_status VARCHAR(30) DEFAULT 'Pending',
                    proxy_holder VARCHAR(120) NULL,
                    checked_in TINYINT(1) DEFAULT 0,
                    checked_in_at DATETIME NULL,
                    last_seen_at DATETIME NULL,
                    early_vote_allowed TINYINT(1) DEFAULT 0,
                    INDEX idx_voters_token_hash (token_hash),
                    INDEX idx_voters_consumed (consumed)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

                CREATE TABLE IF NOT EXISTS ballots (
                    ballot_id VARCHAR(64) PRIMARY KEY,
                    cast_date VARCHAR(20) NOT NULL,
                    chain_seq INT NOT NULL DEFAULT 0,
                    prev_hash VARCHAR(64) NOT NULL DEFAULT '',
                    ballot_hash VARCHAR(64) NOT NULL DEFAULT ''
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

                CREATE TABLE IF NOT EXISTS votes (
                    ballot_id VARCHAR(64) NOT NULL,
                    position_id VARCHAR(64) NOT NULL DEFAULT 'default',
                    candidate_name VARCHAR(120) NOT NULL,
                    cast_date VARCHAR(20) NOT NULL,
                    PRIMARY KEY (ballot_id, position_id, candidate_name),
                    INDEX idx_votes_ballot_id (ballot_id),
                    INDEX idx_votes_position (position_id),
                    INDEX idx_votes_candidate (candidate_name)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    action VARCHAR(64) NOT NULL,
                    details TEXT NULL,
                    created_at DATETIME NOT NULL
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

                CREATE TABLE IF NOT EXISTS page_visits (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    visited_at DATETIME NOT NULL,
                    route VARCHAR(120) NOT NULL,
                    token_label VARCHAR(64) NULL,
                    ip_address VARCHAR(45) NOT NULL,
                    country VARCHAR(64) NULL,
                    country_code VARCHAR(10) NULL,
                    city VARCHAR(64) NULL,
                    isp VARCHAR(120) NULL,
                    device_type VARCHAR(20) NULL,
                    user_agent VARCHAR(255) NULL,
                    INDEX idx_visits_visited_at (visited_at),
                    INDEX idx_visits_route (route),
                    INDEX idx_visits_ip (ip_address)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

                CREATE TABLE IF NOT EXISTS election_settings (
                    setting_key VARCHAR(64) PRIMARY KEY,
                    setting_value VARCHAR(255) NOT NULL,
                    updated_at DATETIME NOT NULL
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

                CREATE TABLE IF NOT EXISTS auth_attempts (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    scope VARCHAR(32) NOT NULL,
                    client_key VARCHAR(64) NOT NULL,
                    attempted_at INT NOT NULL,
                    INDEX idx_auth_attempts_lookup (scope, client_key, attempted_at),
                    INDEX idx_auth_attempts_time (scope, attempted_at)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

                CREATE TABLE IF NOT EXISTS runoff_rounds (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    round_number INT UNIQUE NOT NULL,
                    position_id VARCHAR(64) NOT NULL DEFAULT 'default',
                    status VARCHAR(16) NOT NULL DEFAULT 'open',
                    seats_to_fill INT NOT NULL,
                    candidates_json TEXT NOT NULL,
                    opened_at DATETIME NOT NULL,
                    closed_at DATETIME NULL
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

                CREATE TABLE IF NOT EXISTS runoff_ballot_consumption (
                    round_id INT NOT NULL,
                    voter_id INT NOT NULL,
                    consumed_at DATETIME NOT NULL,
                    PRIMARY KEY (round_id, voter_id),
                    INDEX idx_runoff_consumption_round (round_id)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

                CREATE TABLE IF NOT EXISTS runoff_ballots (
                    round_id INT NOT NULL,
                    ballot_id VARCHAR(64) NOT NULL,
                    cast_date VARCHAR(20) NOT NULL,
                    chain_seq INT NOT NULL DEFAULT 0,
                    prev_hash VARCHAR(64) NOT NULL DEFAULT '',
                    ballot_hash VARCHAR(64) NOT NULL DEFAULT '',
                    PRIMARY KEY (round_id, ballot_id),
                    INDEX idx_runoff_ballots_round (round_id)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

                CREATE TABLE IF NOT EXISTS runoff_votes (
                    round_id INT NOT NULL,
                    ballot_id VARCHAR(64) NOT NULL,
                    candidate_name VARCHAR(120) NOT NULL,
                    cast_date VARCHAR(20) NOT NULL,
                    PRIMARY KEY (round_id, ballot_id, candidate_name),
                    INDEX idx_runoff_votes_round (round_id),
                    INDEX idx_runoff_votes_ballot (ballot_id)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

                CREATE TABLE IF NOT EXISTS nominations (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    position_id VARCHAR(64) NOT NULL,
                    nominee_voter_id INT NOT NULL,
                    nominator_voter_id INT NOT NULL DEFAULT 0,
                    source VARCHAR(20) NOT NULL DEFAULT 'online',
                    submitted_at DATETIME NOT NULL,
                    UNIQUE KEY uq_nominations_entry (position_id, nominee_voter_id, nominator_voter_id),
                    INDEX idx_nominations_position (position_id),
                    INDEX idx_nominations_nominee (nominee_voter_id)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

                CREATE TABLE IF NOT EXISTS nomination_decisions (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    position_id VARCHAR(64) NOT NULL,
                    nominee_voter_id INT NOT NULL,
                    status VARCHAR(20) NOT NULL DEFAULT 'pending',
                    photo_url VARCHAR(255) DEFAULT '',
                    writeup_text TEXT NULL,
                    notified_at DATETIME NULL,
                    request_sent_at DATETIME NULL,
                    consent_confirmed_at DATETIME NULL,
                    consent_basis VARCHAR(64) NOT NULL DEFAULT '',
                    updated_at DATETIME NOT NULL,
                    UNIQUE KEY uq_nom_decisions_pos_nom (position_id, nominee_voter_id),
                    INDEX idx_nom_decisions_pos_status (position_id, status)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

                CREATE TABLE IF NOT EXISTS nominee_dispatch_log (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    position_id VARCHAR(64) NOT NULL,
                    nominee_voter_id INT NOT NULL,
                    email_type VARCHAR(32) NOT NULL,
                    recipient_email VARCHAR(160) NOT NULL,
                    status VARCHAR(32) NOT NULL DEFAULT 'sending',
                    transport VARCHAR(40) NOT NULL DEFAULT '',
                    dispatched_at DATETIME NOT NULL,
                    note VARCHAR(240) DEFAULT '',
                    INDEX idx_nom_dispatch_lookup (position_id, nominee_voter_id, email_type, id)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

                CREATE TABLE IF NOT EXISTS voter_invites (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    invite_hash VARCHAR(64) UNIQUE NOT NULL,
                    voter_id INT NOT NULL,
                    issued_at DATETIME NOT NULL,
                    expires_at DATETIME NOT NULL,
                    consumed_at DATETIME NULL,
                    revoked_at DATETIME NULL,
                    INDEX idx_voter_invites_voter (voter_id)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            ");

            // Idempotent MySQL column migrations for existing pre-v7 nomination_decisions tables (#224 M-02)
            $mysqlNdCols = array_column($pdo->query('SHOW COLUMNS FROM nomination_decisions')->fetchAll(PDO::FETCH_ASSOC), 'Field');
            foreach ([
                'notified_at'          => 'ALTER TABLE nomination_decisions ADD COLUMN notified_at DATETIME NULL AFTER writeup_text',
                'consent_confirmed_at' => 'ALTER TABLE nomination_decisions ADD COLUMN consent_confirmed_at DATETIME NULL AFTER request_sent_at',
                'consent_basis'        => "ALTER TABLE nomination_decisions ADD COLUMN consent_basis VARCHAR(64) NOT NULL DEFAULT '' AFTER consent_confirmed_at",
            ] as $colName => $alterSql) {
                if (!in_array($colName, $mysqlNdCols, true)) {
                    try {
                        $pdo->exec($alterSql);
                    } catch (\Throwable $mysqlMigErr) {
                        if (stripos($mysqlMigErr->getMessage(), 'Duplicate column') === false) {
                            throw $mysqlMigErr;
                        }
                    }
                }
            }

            $seedClosedStmt = $pdo->prepare("INSERT IGNORE INTO election_settings (setting_key, setting_value, updated_at) VALUES ('polls_closed', '0', :at)");
            $seedClosedStmt->execute([':at' => date('Y-m-d H:i:s')]);
            $seedNomStmt = $pdo->prepare("INSERT IGNORE INTO election_settings (setting_key, setting_value, updated_at) VALUES ('nominations_open', '1', :at)");
            $seedNomStmt->execute([':at' => date('Y-m-d H:i:s')]);
        }
    }

    private static function autoSeedTenant(PDO $pdo, TenantConfig $tenant): void {
        try {
            // Fast read-only guard: skip seed file reads, HMAC hashing, and BEGIN IMMEDIATE write locks
            // whenever the tenant electorate is already populated.
            if ($pdo->query('SELECT 1 FROM voters LIMIT 1')->fetchColumn() !== false) {
                return;
            }

            $votersData = [];
            $seedFile = $tenant->tenantDir . '/seed_voters.json';
            if (is_file($seedFile) && is_readable($seedFile)) {
                $decoded = json_decode((string)file_get_contents($seedFile), true);
                if (is_array($decoded)) {
                    $votersData = $decoded;
                }
            } elseif ($tenant->isDemo && !empty($tenant->demoVotersSeed)) {
                foreach ($tenant->demoVotersSeed as $dv) {
                    if (!is_array($dv) || empty($dv['member_name'])) {
                        continue;
                    }
                    $code = (string)($dv['token'] ?? '');
                    if ($code === '') {
                        continue;
                    }
                    $votersData[] = [
                        'token_hash'      => VoteEngine::hashTokenWithSecret($code, $tenant->appSecret),
                        'member_name'     => (string)$dv['member_name'],
                        'member_group'    => (string)($dv['member_group'] ?? 'Full Member'),
                        'voting_eligible' => array_key_exists('voting_eligible', $dv) ? (int)!empty($dv['voting_eligible']) : 1,
                        'email'           => $dv['email'] ?? null,
                        'telephone'       => $dv['telephone'] ?? null,
                    ];
                }
            }

            if (empty($votersData)) {
                return;
            }

            $driver = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME);
            $sqliteTx = false;
            if ($driver === 'sqlite') {
                $pdo->exec('BEGIN IMMEDIATE');
                $sqliteTx = true;
            } else {
                $pdo->beginTransaction();
            }

            try {
                $count = (int)$pdo->query('SELECT COUNT(*) FROM voters')->fetchColumn();
                if ($count === 0) {
                    $insertSql = 'INSERT INTO voters (token_hash, member_name, member_group, voting_eligible, email, telephone) VALUES (:hash, :name, :grp, :elig, :email, :phone)';
                    $stmt = $pdo->prepare($insertSql);
                    $seenHashes = [];
                    foreach ($votersData as $v) {
                        if (empty($v['token_hash']) || empty($v['member_name'])) {
                            continue;
                        }
                        $h = (string)$v['token_hash'];
                        if (isset($seenHashes[$h])) {
                            throw new RuntimeException('Duplicate voter access code hash detected during tenant seeding.');
                        }
                        $seenHashes[$h] = true;
                        $stmt->execute([
                            ':hash'  => $h,
                            ':name'  => (string)$v['member_name'],
                            ':grp'   => (string)($v['member_group'] ?? 'Member'),
                            ':elig'  => array_key_exists('voting_eligible', $v) ? (int)!empty($v['voting_eligible']) : 1,
                            ':email' => $v['email'] ?? null,
                            ':phone' => $v['telephone'] ?? null,
                        ]);
                    }
                }
                if ($sqliteTx) {
                    $pdo->exec('COMMIT');
                } else {
                    $pdo->commit();
                }
            } catch (\Throwable $inner) {
                if ($sqliteTx) {
                    @$pdo->exec('ROLLBACK');
                } elseif ($pdo->inTransaction()) {
                    $pdo->rollBack();
                }
                throw $inner;
            }
        } catch (RuntimeException $re) {
            throw $re;
        } catch (\Throwable $e) {
            error_log('Tenant auto-seed failed: ' . $e->getMessage());
        }
    }
}
