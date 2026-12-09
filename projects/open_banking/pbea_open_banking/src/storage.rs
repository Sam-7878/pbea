//! SQLite WAL shared ledger adapter for multi-worker Open Banking execution.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail};
use poa_core::TransitionOutcome;
use rusqlite::{Connection, ErrorCode, OpenFlags, params};

use crate::OpenBankingPbeaEngine;
use crate::audit::OpenBankingAuditRecord;
use crate::identity::{ActorStatus, ActorType, IdentityCredential};
use crate::kftc::KftcResponse;
use crate::ledger::{BankAccount, BankingLedgerState, GraphDeltaEvent};

const MAX_BUSY_RETRIES: usize = 64;

/// Access discipline for `SqliteLedgerStore`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageAccessMode {
    /// `ob-query-worker`: strictly read-only (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`).
    ReadOnly,
    /// `ob-transfer-executor` / initializer: WAL + `busy_timeout` + `BEGIN IMMEDIATE` exclusive locking.
    ReadWriteWal,
}

/// Persistent SQLite WAL store backing `BankingLedgerState`, trust counters, and audit records.
pub struct SqliteLedgerStore {
    db_path: PathBuf,
    conn: Connection,
    mode: StorageAccessMode,
}

impl SqliteLedgerStore {
    /// Opens the ledger database in `ReadOnly` or `ReadWriteWal` mode.
    ///
    /// Configures `PRAGMA temp_store = MEMORY` so SQLite never accesses `/tmp`
    /// after Landlock / `unveil` confinement is installed.
    pub fn open(db_path: &Path, mode: StorageAccessMode) -> anyhow::Result<Self> {
        let flags = match mode {
            StorageAccessMode::ReadOnly => OpenFlags::SQLITE_OPEN_READ_ONLY,
            StorageAccessMode::ReadWriteWal => {
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE
            }
        };
        let conn = Connection::open_with_flags(db_path, flags)
            .with_context(|| format!("failed to open sqlite ledger at {}", db_path.display()))?;

        conn.execute_batch("PRAGMA temp_store = MEMORY; PRAGMA busy_timeout = 10000;")?;

        match mode {
            StorageAccessMode::ReadWriteWal => {
                conn.execute_batch(
                    "
                    PRAGMA journal_mode = WAL;
                    PRAGMA synchronous = NORMAL;
                    PRAGMA foreign_keys = ON;
                    ",
                )?;
                init_schema(&conn)?;
            }
            StorageAccessMode::ReadOnly => {
                conn.execute_batch("PRAGMA query_only = ON;")?;
                // Warm up read-only snapshot before OS sandbox installation.
                let _: i64 = conn.query_row("SELECT COUNT(*) FROM actors", [], |r| r.get(0))?;
            }
        }

        Ok(Self {
            db_path: db_path.to_path_buf(),
            conn,
            mode,
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn mode(&self) -> StorageAccessMode {
        self.mode
    }

    /// Atomically seeds the database with `state`, replacing any previous rows.
    pub fn seed_from_state(&mut self, state: &BankingLedgerState) -> anyhow::Result<()> {
        if self.mode != StorageAccessMode::ReadWriteWal {
            bail!("seed_from_state requires ReadWriteWal mode");
        }
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        write_state_tx(&tx, state)?;
        tx.commit()?;
        Ok(())
    }

    /// Loads a consistent snapshot of `BankingLedgerState` from SQLite.
    pub fn load_state(&self) -> anyhow::Result<BankingLedgerState> {
        load_state_from_conn(&self.conn)
    }

    /// Loads `(violations, quarantined_actors)` from SQLite.
    pub fn load_trust_state(&self) -> anyhow::Result<(BTreeMap<String, u32>, BTreeSet<String>)> {
        load_trust_from_conn(&self.conn)
    }

    /// Executes a passive WAL checkpoint so the main `.sqlite` file incorporates recent WAL frames.
    pub fn checkpoint_passive(&self) -> anyhow::Result<()> {
        if self.mode == StorageAccessMode::ReadWriteWal {
            self.conn
                .execute_batch("PRAGMA wal_checkpoint(PASSIVE);")
                .context("wal_checkpoint(PASSIVE) failed")?;
        }
        Ok(())
    }

    /// Returns the total number of stored audit records.
    pub fn audit_count(&self) -> anyhow::Result<u64> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM audit_records", [], |r| r.get(0))?;
        Ok(count.max(0) as u64)
    }

    /// Executes one bound transition inside SQLite:
    /// - `ReadOnly`: loads snapshot and executes read-only transition without DB writes.
    /// - `ReadWriteWal`: retries on `SQLITE_BUSY`/`SQLITE_LOCKED`, runs `BEGIN IMMEDIATE`,
    ///   commits state updates only on `TransitionOutcome::Commit`, updates trust/audit on
    ///   non-commit outcomes, and commits atomically.
    pub fn execute_bound_transaction(
        &mut self,
        engine: &mut OpenBankingPbeaEngine,
        raw_request: &[u8],
    ) -> anyhow::Result<(TransitionOutcome, KftcResponse, OpenBankingAuditRecord)> {
        if self.mode == StorageAccessMode::ReadOnly {
            let state = load_state_from_conn(&self.conn)?;
            let (violations, quarantined) = load_trust_from_conn(&self.conn)?;
            engine.state = state;
            engine.violations = violations;
            engine.quarantined_actors = quarantined;
            return Ok(engine.process_json_bytes_with_response(raw_request));
        }

        for attempt in 0..MAX_BUSY_RETRIES {
            match self.try_execute_rw_once(engine, raw_request) {
                Ok(res) => return Ok(res),
                Err(err) if is_sqlite_busy(&err) && attempt + 1 < MAX_BUSY_RETRIES => {
                    std::thread::sleep(Duration::from_millis(1 + (attempt as u64 % 5)));
                }
                Err(err) => return Err(err),
            }
        }
        bail!("exceeded {MAX_BUSY_RETRIES} SQLite busy retries")
    }

    fn try_execute_rw_once(
        &mut self,
        engine: &mut OpenBankingPbeaEngine,
        raw_request: &[u8],
    ) -> anyhow::Result<(TransitionOutcome, KftcResponse, OpenBankingAuditRecord)> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        let state = load_state_from_conn(&tx)?;
        let (violations, quarantined) = load_trust_from_conn(&tx)?;
        engine.state = state;
        engine.violations = violations;
        engine.quarantined_actors = quarantined;

        let (outcome, response, audit) = engine.process_json_bytes_with_response(raw_request);

        match &outcome {
            TransitionOutcome::Commit => {
                write_state_tx(&tx, &engine.state)?;
                write_trust_tx(&tx, &engine.violations, &engine.quarantined_actors)?;
            }
            TransitionOutcome::Quarantine(_) => {
                // Quarantine may update actor status and violation maps without mutating balances.
                update_actor_statuses_tx(&tx, &engine.state)?;
                write_trust_tx(&tx, &engine.violations, &engine.quarantined_actors)?;
            }
            TransitionOutcome::Reject(_) | TransitionOutcome::Abort(_) => {
                write_trust_tx(&tx, &engine.violations, &engine.quarantined_actors)?;
            }
        }

        append_audit_tx(&tx, &audit)?;
        tx.commit()?;
        Ok((outcome, response, audit))
    }
}

/// Prepares `<data_root>/{db/readonly,ledger,audit}`, seeds `<data_root>/ledger/ledger.sqlite`
/// in WAL mode, checkpoints it, and links it into `<data_root>/db/readonly/ledger.sqlite`
/// so read-only workers can inspect committed state while unveiled solely to `db/readonly`.
pub fn prepare_data_root_and_seed(
    data_root: &Path,
    initial_state: &BankingLedgerState,
) -> anyhow::Result<PathBuf> {
    let readonly_dir = data_root.join("db/readonly");
    let ledger_dir = data_root.join("ledger");
    let audit_dir = data_root.join("audit");
    std::fs::create_dir_all(&readonly_dir)?;
    std::fs::create_dir_all(&ledger_dir)?;
    std::fs::create_dir_all(&audit_dir)?;

    let ledger_db = ledger_dir.join("ledger.sqlite");
    {
        let mut store = SqliteLedgerStore::open(&ledger_db, StorageAccessMode::ReadWriteWal)?;
        store.seed_from_state(initial_state)?;
        store.checkpoint_passive()?;
    }

    sync_readonly_links(data_root)?;
    Ok(ledger_db)
}

/// Refreshes hardlinks (or copies as fallback) for `ledger.sqlite*` into `<data_root>/db/readonly/`.
pub fn sync_readonly_links(data_root: &Path) -> anyhow::Result<()> {
    let readonly_dir = data_root.join("db/readonly");
    let ledger_dir = data_root.join("ledger");
    std::fs::create_dir_all(&readonly_dir)?;
    for name in ["ledger.sqlite", "ledger.sqlite-wal", "ledger.sqlite-shm"] {
        let src = ledger_dir.join(name);
        let dst = readonly_dir.join(name);
        if dst.exists() {
            let _ = std::fs::remove_file(&dst);
        }
        if src.exists() && std::fs::hard_link(&src, &dst).is_err() {
            std::fs::copy(&src, &dst)?;
        }
    }
    Ok(())
}

fn is_sqlite_busy(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<rusqlite::Error>()
            .and_then(|e| e.sqlite_error_code())
            .is_some_and(|code| matches!(code, ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked))
    })
}

fn init_schema(conn: &Connection) -> anyhow::Result<()> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS actors (
            service_key TEXT PRIMARY KEY,
            gov_hash TEXT NOT NULL,
            wallet_uuid TEXT NOT NULL,
            actor_type TEXT NOT NULL,
            status TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS accounts (
            account_number TEXT PRIMARY KEY,
            owner_did TEXT NOT NULL,
            owner_name TEXT NOT NULL,
            balance TEXT NOT NULL,
            lock_until INTEGER
        );
        CREATE TABLE IF NOT EXISTS ledger_meta (
            id INTEGER PRIMARY KEY CHECK(id = 1),
            total_supply TEXT NOT NULL,
            queue_delay_active INTEGER NOT NULL,
            next_seq INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS olap_nodes (
            owner_did TEXT PRIMARY KEY,
            balance TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS olap_edges (
            seq INTEGER PRIMARY KEY,
            tx_type TEXT NOT NULL,
            source_did TEXT NOT NULL,
            target_did TEXT NOT NULL,
            weight TEXT NOT NULL,
            timestamp INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS cqrs_queue (
            seq INTEGER PRIMARY KEY,
            tx_type TEXT NOT NULL,
            source_did TEXT NOT NULL,
            target_did TEXT NOT NULL,
            weight TEXT NOT NULL,
            timestamp INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS actor_violations (
            actor TEXT PRIMARY KEY,
            violation_count INTEGER NOT NULL,
            quarantined INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            transition_id TEXT NOT NULL,
            protocol_id TEXT NOT NULL,
            outcome TEXT NOT NULL,
            record_json TEXT NOT NULL
        );
        INSERT OR IGNORE INTO ledger_meta (id, total_supply, queue_delay_active, next_seq)
        VALUES (1, '0', 0, 0);
        ",
    )?;
    Ok(())
}

fn actor_type_to_str(t: ActorType) -> &'static str {
    match t {
        ActorType::User => "User",
        ActorType::Institution => "Institution",
    }
}

fn str_to_actor_type(s: &str) -> anyhow::Result<ActorType> {
    match s {
        "User" => Ok(ActorType::User),
        "Institution" => Ok(ActorType::Institution),
        other => bail!("unknown actor_type `{other}`"),
    }
}

fn actor_status_to_str(s: ActorStatus) -> &'static str {
    match s {
        ActorStatus::Active => "Active",
        ActorStatus::Suspended => "Suspended",
        ActorStatus::Quarantined => "Quarantined",
    }
}

fn str_to_actor_status(s: &str) -> anyhow::Result<ActorStatus> {
    match s {
        "Active" => Ok(ActorStatus::Active),
        "Suspended" => Ok(ActorStatus::Suspended),
        "Quarantined" => Ok(ActorStatus::Quarantined),
        other => bail!("unknown actor_status `{other}`"),
    }
}

fn parse_u128(s: &str) -> anyhow::Result<u128> {
    s.parse::<u128>()
        .with_context(|| format!("invalid u128 string `{s}`"))
}

fn write_state_tx(conn: &Connection, state: &BankingLedgerState) -> anyhow::Result<()> {
    conn.execute_batch(
        "
        DELETE FROM actors;
        DELETE FROM accounts;
        DELETE FROM olap_nodes;
        DELETE FROM olap_edges;
        DELETE FROM cqrs_queue;
        ",
    )?;

    {
        let mut stmt = conn.prepare(
            "INSERT INTO actors (service_key, gov_hash, wallet_uuid, actor_type, status)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for actor in state.actors.values() {
            stmt.execute(params![
                actor.service_key,
                actor.gov_hash,
                actor.wallet_uuid,
                actor_type_to_str(actor.actor_type),
                actor_status_to_str(actor.status),
            ])?;
        }
    }

    {
        let mut stmt = conn.prepare(
            "INSERT INTO accounts (account_number, owner_did, owner_name, balance, lock_until)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for acc in state.accounts.values() {
            stmt.execute(params![
                acc.account_number,
                acc.owner_did,
                acc.owner_name,
                acc.balance.to_string(),
                acc.lock_until.map(|v| v as i64),
            ])?;
        }
    }

    conn.execute(
        "INSERT OR REPLACE INTO ledger_meta (id, total_supply, queue_delay_active, next_seq)
         VALUES (1, ?1, ?2, ?3)",
        params![
            state.total_supply.to_string(),
            if state.queue_delay_active { 1i64 } else { 0i64 },
            state.next_seq as i64,
        ],
    )?;

    {
        let mut stmt =
            conn.prepare("INSERT INTO olap_nodes (owner_did, balance) VALUES (?1, ?2)")?;
        for (did, bal) in &state.olap_nodes {
            stmt.execute(params![did, bal.to_string()])?;
        }
    }

    {
        let mut stmt = conn.prepare(
            "INSERT INTO olap_edges (seq, tx_type, source_did, target_did, weight, timestamp)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        for ev in &state.olap_edges {
            stmt.execute(params![
                ev.seq as i64,
                ev.tx_type,
                ev.source_did,
                ev.target_did,
                ev.weight.to_string(),
                ev.timestamp as i64,
            ])?;
        }
    }

    {
        let mut stmt = conn.prepare(
            "INSERT INTO cqrs_queue (seq, tx_type, source_did, target_did, weight, timestamp)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        for ev in &state.cqrs_queue {
            stmt.execute(params![
                ev.seq as i64,
                ev.tx_type,
                ev.source_did,
                ev.target_did,
                ev.weight.to_string(),
                ev.timestamp as i64,
            ])?;
        }
    }

    Ok(())
}

fn update_actor_statuses_tx(conn: &Connection, state: &BankingLedgerState) -> anyhow::Result<()> {
    let mut stmt = conn.prepare("UPDATE actors SET status = ?1 WHERE service_key = ?2")?;
    for actor in state.actors.values() {
        stmt.execute(params![
            actor_status_to_str(actor.status),
            actor.service_key
        ])?;
    }
    Ok(())
}

fn write_trust_tx(
    conn: &Connection,
    violations: &BTreeMap<String, u32>,
    quarantined: &BTreeSet<String>,
) -> anyhow::Result<()> {
    conn.execute("DELETE FROM actor_violations", [])?;
    let mut keys: BTreeSet<&str> = violations.keys().map(String::as_str).collect();
    for q in quarantined {
        keys.insert(q.as_str());
    }
    let mut stmt = conn.prepare(
        "INSERT INTO actor_violations (actor, violation_count, quarantined) VALUES (?1, ?2, ?3)",
    )?;
    for actor in keys {
        let count = violations.get(actor).copied().unwrap_or(0);
        let is_q = if quarantined.contains(actor) {
            1i64
        } else {
            0i64
        };
        stmt.execute(params![actor, count as i64, is_q])?;
    }
    Ok(())
}

fn append_audit_tx(conn: &Connection, audit: &OpenBankingAuditRecord) -> anyhow::Result<()> {
    let json = serde_json::to_string(audit)?;
    conn.execute(
        "INSERT INTO audit_records (transition_id, protocol_id, outcome, record_json)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            audit.core.transition_id,
            audit.core.protocol_id,
            audit.core.outcome,
            json,
        ],
    )?;
    Ok(())
}

fn load_state_from_conn(conn: &Connection) -> anyhow::Result<BankingLedgerState> {
    let mut state = BankingLedgerState::default();

    {
        let mut stmt = conn.prepare(
            "SELECT service_key, gov_hash, wallet_uuid, actor_type, status
             FROM actors ORDER BY service_key",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        })?;
        for row in rows {
            let (service_key, gov_hash, wallet_uuid, actor_type_s, status_s) = row?;
            state.actors.insert(
                service_key.clone(),
                IdentityCredential {
                    gov_hash,
                    wallet_uuid,
                    service_key,
                    actor_type: str_to_actor_type(&actor_type_s)?,
                    status: str_to_actor_status(&status_s)?,
                },
            );
        }
    }

    {
        let mut stmt = conn.prepare(
            "SELECT account_number, owner_did, owner_name, balance, lock_until
             FROM accounts ORDER BY account_number",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Option<i64>>(4)?,
            ))
        })?;
        for row in rows {
            let (account_number, owner_did, owner_name, bal_s, lock_i) = row?;
            state.accounts.insert(
                account_number.clone(),
                BankAccount {
                    account_number,
                    owner_did,
                    owner_name,
                    balance: parse_u128(&bal_s)?,
                    lock_until: lock_i.map(|v| v as u64),
                },
            );
        }
    }

    let (supply_s, delay_i, next_seq_i): (String, i64, i64) = conn.query_row(
        "SELECT total_supply, queue_delay_active, next_seq FROM ledger_meta WHERE id = 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    state.total_supply = parse_u128(&supply_s)?;
    state.queue_delay_active = delay_i != 0;
    state.next_seq = next_seq_i as u64;

    {
        let mut stmt =
            conn.prepare("SELECT owner_did, balance FROM olap_nodes ORDER BY owner_did")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (did, bal_s) = row?;
            state.olap_nodes.insert(did, parse_u128(&bal_s)?);
        }
    }

    {
        let mut stmt = conn.prepare(
            "SELECT seq, tx_type, source_did, target_did, weight, timestamp
             FROM olap_edges ORDER BY seq",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, i64>(5)?,
            ))
        })?;
        for row in rows {
            let (seq, tx_type, source_did, target_did, weight_s, ts) = row?;
            state.olap_edges.push(GraphDeltaEvent {
                seq: seq as u64,
                tx_type,
                source_did,
                target_did,
                weight: parse_u128(&weight_s)?,
                timestamp: ts as u64,
            });
        }
    }

    {
        let mut stmt = conn.prepare(
            "SELECT seq, tx_type, source_did, target_did, weight, timestamp
             FROM cqrs_queue ORDER BY seq",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, i64>(5)?,
            ))
        })?;
        for row in rows {
            let (seq, tx_type, source_did, target_did, weight_s, ts) = row?;
            state.cqrs_queue.push(GraphDeltaEvent {
                seq: seq as u64,
                tx_type,
                source_did,
                target_did,
                weight: parse_u128(&weight_s)?,
                timestamp: ts as u64,
            });
        }
    }

    Ok(state)
}

fn load_trust_from_conn(
    conn: &Connection,
) -> anyhow::Result<(BTreeMap<String, u32>, BTreeSet<String>)> {
    let mut violations = BTreeMap::new();
    let mut quarantined = BTreeSet::new();
    let mut stmt =
        conn.prepare("SELECT actor, violation_count, quarantined FROM actor_violations")?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?,
        ))
    })?;
    for row in rows {
        let (actor, count, is_q) = row?;
        if count > 0 {
            violations.insert(actor.clone(), count as u32);
        }
        if is_q != 0 {
            quarantined.insert(actor);
        }
    }
    Ok((violations, quarantined))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::compute_gov_hash;

    #[test]
    fn sqlite_wal_seed_and_readonly_snapshot_work() {
        let tmp = std::env::temp_dir().join(format!("pbea_ob_storage_{}", uuid::Uuid::new_v4()));
        let mut state = BankingLedgerState::default();
        let cred = IdentityCredential::new_active(
            compute_gov_hash("800101-1234567", "Seoul"),
            "w1".into(),
            ActorType::User,
        );
        let did = cred.service_key.clone();
        state.register_actor(cred).unwrap();
        state
            .register_account("555-555-555", did, "홍길동", 10_000, None)
            .unwrap();

        let ledger_db = prepare_data_root_and_seed(&tmp, &state).unwrap();
        let rw = SqliteLedgerStore::open(&ledger_db, StorageAccessMode::ReadWriteWal).unwrap();
        let loaded_rw = rw.load_state().unwrap();
        assert_eq!(loaded_rw.total_supply, 10_000);

        let ro_db = tmp.join("db/readonly/ledger.sqlite");
        let ro = SqliteLedgerStore::open(&ro_db, StorageAccessMode::ReadOnly).unwrap();
        let loaded_ro = ro.load_state().unwrap();
        assert_eq!(loaded_ro.accounts["555-555-555"].balance, 10_000);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
