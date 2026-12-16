//! SQL-backed [`Store`]: Postgres, SQLite or any driver implementing [`SqlDriver`].
//!
//! Ported from mppx's `Store.sql()`: values live as JSON text in one table
//! (`mppx_store` by default, created on first use), and every write is a single
//! statement, so the atomic methods need no interactive transactions.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};

use super::atomic::{now_ms, update_conflict};
use super::{
    expires_after, validate_ttl, AtomicStore, BoxFuture, Change, PutOptions, ReplayMarker, Store,
    StoreError, UpdateFn, DEFAULT_MAX_UPDATE_ATTEMPTS,
};

/// Placeholder style of a [`SqlDriver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlDialect {
    /// Numbered placeholders (`$1`, `$2`, ...).
    Postgres,
    /// Positional `?` placeholders (SQLite, libSQL, D1).
    Sqlite,
}

/// A positional statement parameter.
#[derive(Debug, Clone, PartialEq)]
pub enum SqlParam {
    /// A `TEXT` value.
    Text(String),
    /// A `DOUBLE PRECISION` value, or `NULL`.
    Float(Option<f64>),
}

/// Runs one SQL statement for [`SqlStore`].
///
/// Implemented for `tokio_postgres::Client` (feature `postgres-store`) and
/// `Arc<std::sync::Mutex<rusqlite::Connection>>` (feature `sqlite-store`); implement it
/// to plug in another driver or a connection pool.
pub trait SqlDriver: Send + Sync {
    /// The driver's placeholder style. Statements are written with `?` and
    /// numbered for [`SqlDialect::Postgres`].
    fn dialect(&self) -> SqlDialect;

    /// Runs `sql` with `params` and returns the first column of each result row as text.
    fn query<'a>(
        &'a self,
        sql: &'a str,
        params: &'a [SqlParam],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, StoreError>> + Send + 'a>>;
}

/// Atomic [`Store`] on a SQL database, as mppx's `Store.sql()`.
///
/// The table has columns `key TEXT PRIMARY KEY, value TEXT NOT NULL, expires DOUBLE
/// PRECISION`, as mppx's. A value put with a TTL is stored as mppx's expiring record,
/// `{"expires": <Unix ms>, "type": "mppx:expiring", "value": ...}`, and `expires` (milliseconds
/// since the Unix epoch) mirrors the expiry of that record or of a replay marker that
/// [`try_claim`](super::try_claim) writes, so tables are shared with mppx both ways.
///
/// [`AtomicStoreExt::update`](super::AtomicStoreExt::update) commits with a
/// compare-and-swap on the stored text and retries a conflict after a jittered backoff,
/// up to [`with_max_attempts`](Self::with_max_attempts) times (32 by default).
/// [`try_claim`](super::try_claim) claims in one statement. Rows past their `expires` read as
/// absent (rows written by mpp-rs 0.26 keep their expiry only in that column) and are replaced
/// by the next insert. Needs `ON CONFLICT` and `RETURNING`
/// (Postgres, SQLite 3.35+).
///
/// ```ignore
/// let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls).await?;
/// tokio::spawn(connection);
/// let store = mpp::SqlStore::new(client).with_table("billing.mppx_store")?;
/// ```
pub struct SqlStore<D> {
    driver: D,
    table: String,
    create_table: bool,
    ready: AtomicBool,
    max_attempts: usize,
}

impl<D: SqlDriver> SqlStore<D> {
    /// A store in the `mppx_store` table, created on first use.
    pub fn new(driver: D) -> Self {
        Self {
            driver,
            table: "mppx_store".to_owned(),
            create_table: true,
            ready: AtomicBool::new(false),
            max_attempts: DEFAULT_MAX_UPDATE_ATTEMPTS,
        }
    }

    /// Attempts an update makes before it fails with an update conflict, as mppx's
    /// `maxAttempts` (default [`DEFAULT_MAX_UPDATE_ATTEMPTS`], at least 1).
    pub fn with_max_attempts(mut self, max_attempts: usize) -> Self {
        self.max_attempts = max_attempts.max(1);
        self
    }

    /// Uses `table`, optionally schema-qualified (`schema.table`).
    ///
    /// Fails for names that are not plain SQL identifiers.
    pub fn with_table(mut self, table: impl Into<String>) -> Result<Self, StoreError> {
        let table = table.into();
        if !is_valid_table(&table) {
            return Err(StoreError::Internal(format!(
                "Invalid SQL store table name: \"{table}\"."
            )));
        }
        self.table = table;
        Ok(self)
    }

    /// Whether to run `CREATE TABLE IF NOT EXISTS` on first use (default `true`).
    /// Pass `false` when migrations create the table.
    pub fn with_create_table(mut self, create_table: bool) -> Self {
        self.create_table = create_table;
        self
    }

    /// Deletes rows whose `expires` has passed and returns how many it removed.
    ///
    /// Expired claims read as absent and are replaced by the next insert of the same
    /// key, but replay keys rarely repeat, so call this periodically (for example from
    /// a timer) to keep the table from growing. Live and permanent rows are never
    /// touched. mppx's `Store.sql()` has no equivalent.
    pub async fn purge_expired(&self) -> Result<u64, StoreError> {
        let rows = self
            .query(
                "DELETE FROM {table} WHERE expires IS NOT NULL AND expires <= ? RETURNING key",
                &[SqlParam::Float(Some(now_ms()))],
            )
            .await?;
        Ok(rows.len() as u64)
    }

    async fn ensure_table(&self) -> Result<(), StoreError> {
        if !self.create_table || self.ready.load(Ordering::Acquire) {
            return Ok(());
        }
        let create = format!(
            "CREATE TABLE IF NOT EXISTS {} (key TEXT PRIMARY KEY, value TEXT NOT NULL, expires DOUBLE PRECISION)",
            self.table
        );
        if let Err(error) = self.driver.query(&create, &[]).await {
            // A concurrent CREATE TABLE IF NOT EXISTS from another process can fail on
            // Postgres (duplicate catalog row) although the table now exists: probe it.
            let probe = format!("SELECT key FROM {} WHERE 1 = 0", self.table);
            if self.driver.query(&probe, &[]).await.is_err() {
                return Err(error);
            }
        }
        self.ready.store(true, Ordering::Release);
        Ok(())
    }

    async fn query(&self, text: &str, params: &[SqlParam]) -> Result<Vec<String>, StoreError> {
        self.ensure_table().await?;
        let text = text.replace("{table}", &self.table);
        let text = match self.driver.dialect() {
            SqlDialect::Sqlite => text,
            SqlDialect::Postgres => number_placeholders(&text),
        };
        self.driver.query(&text, params).await
    }

    /// The live raw value of `key`.
    async fn read(&self, key: &str) -> Result<Option<String>, StoreError> {
        let rows = self
            .query(
                "SELECT value FROM {table} WHERE key = ? AND (expires IS NULL OR expires > ?)",
                &[text(key), SqlParam::Float(Some(now_ms()))],
            )
            .await?;
        Ok(rows.into_iter().next())
    }

    /// Writes `raw` at `key`, replacing any value and its expiry, in one statement.
    async fn upsert(&self, key: &str, raw: String, expires: Option<f64>) -> Result<(), StoreError> {
        self.query(
            "INSERT INTO {table} (key, value, expires) VALUES (?, ?, ?) \
             ON CONFLICT (key) DO UPDATE SET value = excluded.value, expires = excluded.expires",
            &[text(key), SqlParam::Text(raw), SqlParam::Float(expires)],
        )
        .await?;
        Ok(())
    }

    /// Inserts `raw` if `key` is absent or expired, in one statement.
    async fn claim(
        &self,
        key: &str,
        raw: String,
        expires: Option<f64>,
    ) -> Result<bool, StoreError> {
        let rows = self
            .query(
                "INSERT INTO {table} AS existing (key, value, expires) VALUES (?, ?, ?) \
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value, expires = excluded.expires \
                 WHERE existing.expires IS NOT NULL AND existing.expires <= ? RETURNING key",
                &[
                    text(key),
                    SqlParam::Text(raw),
                    SqlParam::Float(expires),
                    SqlParam::Float(Some(now_ms())),
                ],
            )
            .await?;
        Ok(!rows.is_empty())
    }

    /// Writes `value` with `expires` (or deletes, for `None`) only if `key` still holds the
    /// raw `expected`. Like mppx's, the statement compares only the text, not the expiry,
    /// unless `live`: then a row past its `expires` never matches, as `read` skips it.
    async fn swap(
        &self,
        key: &str,
        expected: &str,
        value: Option<&str>,
        expires: Option<f64>,
        live: bool,
    ) -> Result<bool, StoreError> {
        let mut params = match value {
            Some(value) => vec![
                text(value),
                SqlParam::Float(expires),
                text(key),
                text(expected),
            ],
            None => vec![text(key), text(expected)],
        };
        let live_only = if live {
            params.push(SqlParam::Float(Some(now_ms())));
            " AND (expires IS NULL OR expires > ?)"
        } else {
            ""
        };
        let statement = match value {
            Some(_) => format!(
                "UPDATE {{table}} SET value = ?, expires = ? WHERE key = ? AND value = ?{live_only} \
                 RETURNING key"
            ),
            None => format!(
                "DELETE FROM {{table}} WHERE key = ? AND value = ?{live_only} RETURNING key"
            ),
        };
        let rows = self.query(&statement, &params).await?;
        Ok(!rows.is_empty())
    }
}

impl<D: SqlDriver> Store for SqlStore<D> {
    fn get(
        &self,
        key: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<serde_json::Value>, StoreError>> + Send + '_>>
    {
        let key = key.to_owned();
        Box::pin(async move {
            Ok(self
                .read(&key)
                .await?
                .as_deref()
                .map(decode)
                .transpose()?
                .flatten())
        })
    }

    fn put(
        &self,
        key: &str,
        value: serde_json::Value,
        options: PutOptions,
    ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + '_>> {
        let key = key.to_owned();
        Box::pin(async move {
            let raw = match validate_ttl(options)? {
                Some(ttl) => serialize(&expiring(value, expires_after(ttl)))?,
                None => encode(value)?,
            };
            let expires = expires_of(&raw);
            self.upsert(&key, raw, expires).await
        })
    }

    fn delete(
        &self,
        key: &str,
    ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + '_>> {
        let key = key.to_owned();
        Box::pin(async move {
            self.query("DELETE FROM {table} WHERE key = ?", &[text(&key)])
                .await?;
            Ok(())
        })
    }

    fn compare_exchange(
        &self,
        key: &str,
        expected: Option<serde_json::Value>,
        value: Option<serde_json::Value>,
    ) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + '_>> {
        let key = key.to_owned();
        Box::pin(async move {
            let value = value.map(encode).transpose()?;
            let expires = value.as_deref().and_then(expires_of);
            let Some(expected) = expected else {
                return match value {
                    Some(value) => self.claim(&key, value, expires).await,
                    None => Ok(self.read(&key).await?.is_none()),
                };
            };
            let expected_raw = encode(expected.clone())?;
            if self
                .swap(&key, &expected_raw, value.as_deref(), expires, true)
                .await?
            {
                return Ok(true);
            }
            // The stored text may encode an equal value differently (another writer's
            // key order or number format): compare values, then swap against that text.
            match self.read(&key).await? {
                Some(current) if current != expected_raw && decode(&current)? == Some(expected) => {
                    self.swap(&key, &current, value.as_deref(), expires, true)
                        .await
                }
                _ => Ok(false),
            }
        })
    }

    fn put_if_absent(
        &self,
        key: &str,
        value: serde_json::Value,
    ) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + '_>> {
        let key = key.to_owned();
        Box::pin(async move {
            let raw = encode(value)?;
            let expires = expires_of(&raw);
            self.claim(&key, raw, expires).await
        })
    }

    fn put_if_absent_with_ttl(
        &self,
        key: &str,
        value: serde_json::Value,
        ttl: std::time::Duration,
    ) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + '_>> {
        let key = key.to_owned();
        Box::pin(async move {
            // A reservation that expires before it is recorded is refused.
            if ttl.is_zero() {
                return Ok(false);
            }
            let expires = expires_after(ttl);
            let raw = serialize(&expiring(value, expires))?;
            let expires = expires as f64;
            let claimed = self.claim(&key, raw, Some(expires)).await?;
            // The reservation's own expiry may have passed while the statement ran.
            Ok(claimed && expires > now_ms())
        })
    }
}

impl<D: SqlDriver> AtomicStore for SqlStore<D> {
    fn update_raw<'a>(
        &'a self,
        key: &'a str,
        f: &'a mut UpdateFn<'a>,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let mut raw = self.read(key).await?;
            for attempt in 0..self.max_attempts {
                let current = raw.as_deref().map(decode).transpose()?.flatten();
                let value = match f(current) {
                    Change::Noop { .. } => return Ok(()),
                    Change::Set { value, .. } => Some(encode(value)?),
                    Change::Delete { .. } => None,
                };
                let expires = value.as_deref().and_then(expires_of);
                let applied = match (&raw, value) {
                    // Deleting a missing key changes nothing.
                    (None, None) => true,
                    // Inserts unless a live value appeared, replacing an expired one.
                    (None, Some(value)) => self.claim(key, value, expires).await?,
                    (Some(expected), value) => {
                        self.swap(key, expected, value.as_deref(), expires, false)
                            .await?
                    }
                };
                if applied {
                    return Ok(());
                }
                if attempt + 1 < self.max_attempts {
                    backoff(attempt).await;
                    raw = self.read(key).await?;
                }
            }
            Err(update_conflict("SQL store", key, self.max_attempts))
        })
    }

    /// One statement: inserts the marker, or replaces one whose expiry has passed, as
    /// mppx's `Store.sql()` does.
    fn try_claim<'a>(
        &'a self,
        key: &'a str,
        expires: u64,
        owner: Option<&'a str>,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let expires_ms = expires as f64;
            if expires_ms <= now_ms() {
                return Ok(false);
            }
            let marker = serialize(&ReplayMarker::new(expires, owner).to_value())?;
            let claimed = self.claim(key, marker, Some(expires_ms)).await?;
            // The claim's own expiry may have passed while the statement ran.
            Ok(claimed && expires_ms > now_ms())
        })
    }

    fn release_claim<'a>(
        &'a self,
        key: &'a str,
        owner: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            for attempt in 0..self.max_attempts {
                let Some(raw) = self.read(key).await? else {
                    return Ok(());
                };
                // A SELECT, then a DELETE only if the text is unchanged, as mppx's
                // `Store.sql()`. A marker put with a TTL sits inside an expiring record.
                let owned = decode(&raw)?
                    .as_ref()
                    .and_then(ReplayMarker::from_value)
                    .is_some_and(|marker| marker.owner.as_deref() == Some(owner));
                if !owned || self.swap(key, &raw, None, None, false).await? {
                    return Ok(());
                }
                // The text changed in between, such as the owner renewing the claim: read
                // it again rather than leave a claim the owner released.
                if attempt + 1 < self.max_attempts {
                    backoff(attempt).await;
                }
            }
            Err(update_conflict("SQL store", key, self.max_attempts))
        })
    }
}

/// `expires` of an expiring record that only escapes a value of that shape written
/// without an expiry: the largest valid JavaScript `Date`, as mppx's `never`.
const NEVER_EXPIRES: u64 = 8_640_000_000_000_000;

/// Whether `value` is an mppx expiring record, `{"expires", "type": "mppx:expiring", "value"}`.
fn is_expiring(value: &serde_json::Value) -> bool {
    value.as_object().is_some_and(|object| {
        object.get("type").and_then(serde_json::Value::as_str) == Some("mppx:expiring")
            && object
                .get("expires")
                .is_some_and(serde_json::Value::is_number)
            && object.contains_key("value")
    })
}

/// The expiring record mppx writes for a value put with `ttlMs`.
fn expiring(value: serde_json::Value, expires: u64) -> serde_json::Value {
    let mut object = serde_json::Map::new();
    object.insert("expires".into(), expires.into());
    object.insert("type".into(), "mppx:expiring".into());
    object.insert("value".into(), value);
    serde_json::Value::Object(object)
}

/// The record to store for `value` written without an expiry: `value` itself, or, when
/// it has an expiring record's shape, a record around it that never expires, as mppx's
/// `escape`.
fn escape(value: serde_json::Value) -> serde_json::Value {
    if is_expiring(&value) {
        expiring(value, NEVER_EXPIRES)
    } else {
        value
    }
}

/// A stored value as callers see it: an expiring record's value, or `None` once it
/// expired, as mppx's `unwrap`.
fn unwrap_expiring(value: serde_json::Value) -> Option<serde_json::Value> {
    if !is_expiring(&value) {
        return Some(value);
    }
    let serde_json::Value::Object(mut object) = value else {
        unreachable!("an expiring record is an object")
    };
    let expires = object
        .get("expires")
        .and_then(serde_json::Value::as_f64)
        .unwrap_or(0.0);
    (expires > now_ms()).then(|| object.remove("value").unwrap_or_default())
}

/// The `expires` column for a serialized value: the expiry of a replay marker or an
/// expiring record, else `None`, as mppx's `expiresOf`.
fn expires_of(raw: &str) -> Option<f64> {
    let value: serde_json::Value = serde_json::from_str(raw).ok()?;
    if let Some(marker) = ReplayMarker::from_value(&value) {
        return Some(marker.expires as f64);
    }
    if !is_expiring(&value) {
        return None;
    }
    value["expires"]
        .as_f64()
        .filter(|expires| *expires != NEVER_EXPIRES as f64)
}

/// The stored text for a value written without an expiry: its JSON, escaped when it has an
/// expiring record's shape, as mppx's `Store.sql()` writes it.
fn encode(value: serde_json::Value) -> Result<String, StoreError> {
    serialize(&escape(value))
}

/// A stored text as callers see it: `None` for an expired expiring record.
fn decode(raw: &str) -> Result<Option<serde_json::Value>, StoreError> {
    parse(raw).map(unwrap_expiring)
}

/// Waits a random time below `min(2^(attempt + 1), 200)` milliseconds before retrying
/// a conflicted update, as mppx does.
async fn backoff(attempt: usize) {
    use std::sync::atomic::AtomicU64;
    static SEED: AtomicU64 = AtomicU64::new(0x9e37_79b9_7f4a_7c15);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    // SplitMix64 over a shared counter and the clock: cheap jitter, not cryptographic.
    let mut z = SEED
        .fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed)
        .wrapping_add(nanos);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    let unit = (z >> 11) as f64 / (1u64 << 53) as f64;
    let cap_ms = 2f64.powi(attempt.min(8) as i32 + 1).min(200.0);
    sleep(std::time::Duration::from_secs_f64(unit * cap_ms / 1000.0)).await;
}

/// Sleeps on a short-lived thread rather than Tokio's timer, so a custom [`SqlDriver`] can
/// retry on any runtime, including a Tokio runtime built without its time driver. When
/// no thread can be started, it retries without waiting rather than fail.
async fn sleep(duration: std::time::Duration) {
    let (done, wait) = tokio::sync::oneshot::channel();
    let spawned = std::thread::Builder::new()
        .name("mpp-sql-store-backoff".into())
        .spawn(move || {
            std::thread::sleep(duration);
            let _ = done.send(());
        });
    if spawned.is_ok() {
        let _ = wait.await;
    }
}

/// An identifier, optionally schema-qualified: `[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?`.
fn is_valid_table(table: &str) -> bool {
    let identifier = |part: &str| {
        let mut chars = part.chars();
        chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    let parts: Vec<&str> = table.split('.').collect();
    parts.len() <= 2 && parts.into_iter().all(identifier)
}

/// Rewrites `?` placeholders as `$1`, `$2`, ... (the statements here hold no `?` literals).
fn number_placeholders(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    let mut index = 0;
    for c in text.chars() {
        if c == '?' {
            index += 1;
            out.push('$');
            out.push_str(&index.to_string());
        } else {
            out.push(c);
        }
    }
    out
}

fn text(value: &str) -> SqlParam {
    SqlParam::Text(value.to_owned())
}

fn serialize(value: &serde_json::Value) -> Result<String, StoreError> {
    serde_json::to_string(value).map_err(|e| StoreError::Serialization(e.to_string()))
}

fn parse(raw: &str) -> Result<serde_json::Value, StoreError> {
    serde_json::from_str(raw).map_err(|e| StoreError::Serialization(e.to_string()))
}

#[cfg(feature = "postgres-store")]
impl SqlDriver for tokio_postgres::Client {
    fn dialect(&self) -> SqlDialect {
        SqlDialect::Postgres
    }

    fn query<'a>(
        &'a self,
        sql: &'a str,
        params: &'a [SqlParam],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, StoreError>> + Send + 'a>> {
        Box::pin(async move {
            let params: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = params
                .iter()
                .map(|param| match param {
                    SqlParam::Text(value) => value as &(dyn tokio_postgres::types::ToSql + Sync),
                    SqlParam::Float(value) => value,
                })
                .collect();
            let rows = tokio_postgres::Client::query(self, sql, &params)
                .await
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            rows.iter()
                .map(|row| row.try_get::<_, String>(0))
                .collect::<Result<_, _>>()
                .map_err(|e| StoreError::Internal(e.to_string()))
        })
    }
}

/// Runs each statement on Tokio's blocking pool, so a busy database file (rusqlite's
/// 5 s busy timeout) or a contended connection never stalls an async worker thread.
/// Needs a Tokio runtime.
#[cfg(feature = "sqlite-store")]
impl SqlDriver for std::sync::Arc<std::sync::Mutex<rusqlite::Connection>> {
    fn dialect(&self) -> SqlDialect {
        SqlDialect::Sqlite
    }

    fn query<'a>(
        &'a self,
        sql: &'a str,
        params: &'a [SqlParam],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, StoreError>> + Send + 'a>> {
        let connection = std::sync::Arc::clone(self);
        let sql = sql.to_owned();
        let params = params.to_vec();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || sqlite_query(&connection, &sql, params))
                .await
                .map_err(|e| StoreError::Internal(format!("SQLite task failed: {e}")))?
        })
    }
}

#[cfg(feature = "sqlite-store")]
fn sqlite_query(
    connection: &std::sync::Mutex<rusqlite::Connection>,
    sql: &str,
    params: Vec<SqlParam>,
) -> Result<Vec<String>, StoreError> {
    let connection = connection
        .lock()
        .map_err(|_| StoreError::Internal("SQLite connection lock poisoned".into()))?;
    let mut statement = connection.prepare_cached(sql).map_err(sqlite_error)?;
    let params = params.into_iter().map(|param| match param {
        SqlParam::Text(value) => rusqlite::types::Value::Text(value),
        SqlParam::Float(Some(value)) => rusqlite::types::Value::Real(value),
        SqlParam::Float(None) => rusqlite::types::Value::Null,
    });
    let rows = statement
        .query_map(rusqlite::params_from_iter(params), |row| {
            row.get::<_, String>(0)
        })
        .map_err(sqlite_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sqlite_error)?;
    Ok(rows)
}

#[cfg(feature = "sqlite-store")]
fn sqlite_error(error: rusqlite::Error) -> StoreError {
    StoreError::Internal(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::{Arc, Mutex};
    #[cfg(any(feature = "sqlite-store", feature = "postgres-store"))]
    use std::time::Duration;

    type Respond = Box<dyn Fn(&str) -> Result<Vec<String>, StoreError> + Send + Sync>;

    /// Records statements and answers them with `respond`.
    struct FakeDriver {
        dialect: SqlDialect,
        seen: Mutex<Vec<String>>,
        respond: Respond,
    }

    impl FakeDriver {
        fn new(
            dialect: SqlDialect,
            respond: impl Fn(&str) -> Result<Vec<String>, StoreError> + Send + Sync + 'static,
        ) -> Self {
            Self {
                dialect,
                seen: Mutex::new(Vec::new()),
                respond: Box::new(respond),
            }
        }
    }

    impl SqlDriver for FakeDriver {
        fn dialect(&self) -> SqlDialect {
            self.dialect
        }

        fn query<'a>(
            &'a self,
            sql: &'a str,
            _params: &'a [SqlParam],
        ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, StoreError>> + Send + 'a>> {
            self.seen.lock().unwrap().push(sql.to_owned());
            Box::pin(std::future::ready((self.respond)(sql)))
        }
    }

    #[tokio::test]
    async fn sql_store_numbers_placeholders_for_postgres_only() {
        for (dialect, values) in [
            (SqlDialect::Postgres, "VALUES ($1, $2, $3)"),
            (SqlDialect::Sqlite, "VALUES (?, ?, ?)"),
        ] {
            let store =
                SqlStore::new(FakeDriver::new(dialect, |_| Ok(vec![]))).with_create_table(false);
            store
                .put("k", json!(1), PutOptions::default())
                .await
                .unwrap();
            let seen = store.driver.seen.lock().unwrap();
            assert_eq!(seen.len(), 1);
            assert!(seen[0].contains(values), "{}", seen[0]);
        }
    }

    #[tokio::test]
    async fn sql_store_update_fails_after_max_attempts_conflicts() {
        use crate::store::{AtomicStoreExt, Change};
        // Every read finds a value and every swap loses to another writer.
        let respond = |sql: &str| {
            Ok(if sql.starts_with("SELECT value") {
                vec!["1".to_owned()]
            } else {
                vec![]
            })
        };
        let swaps = |store: &SqlStore<FakeDriver>| {
            let seen = store.driver.seen.lock().unwrap();
            seen.iter().filter(|sql| sql.starts_with("UPDATE")).count()
        };

        let store = SqlStore::new(FakeDriver::new(SqlDialect::Sqlite, respond))
            .with_create_table(false)
            .with_max_attempts(4);
        let mut calls = 0;
        let error = store
            .update("k", |current| {
                calls += 1;
                assert_eq!(current, Some(json!(1)));
                Change::set(json!(2), ())
            })
            .await
            .unwrap_err();
        assert!(
            matches!(&error, StoreError::UpdateConflict { store, key, attempts: 4 } if store == "SQL store" && key == "k"),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            "SQL store update of \"k\" conflicted 4 times."
        );
        assert_eq!(calls, 4);
        assert_eq!(swaps(&store), 4);

        // mppx's default: 32 attempts.
        let store =
            SqlStore::new(FakeDriver::new(SqlDialect::Sqlite, respond)).with_create_table(false);
        let error = store
            .update("k", |_| Change::set(json!(2), ()))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("conflicted 32 times"), "{error}");
        assert_eq!(swaps(&store), 32);

        // A noop never writes, so it cannot conflict.
        let store = SqlStore::new(FakeDriver::new(SqlDialect::Sqlite, respond))
            .with_create_table(false)
            .with_max_attempts(1);
        assert_eq!(store.update("k", |_| Change::noop(7)).await.unwrap(), 7);
        assert_eq!(swaps(&store), 0);
    }

    #[test]
    fn sql_store_rejects_table_names_that_are_not_identifiers() {
        for table in [
            "store; DROP TABLE x",
            "",
            "1store",
            "a.b.c",
            "a.",
            "\"quoted\"",
        ] {
            let result = SqlStore::new(FakeDriver::new(SqlDialect::Sqlite, |_| Ok(vec![])))
                .with_table(table);
            let error = result.err().expect(table).to_string();
            assert!(error.contains("Invalid SQL store table name"), "{error}");
        }
        for table in ["custom", "_store", "billing.mppx_store"] {
            assert!(
                SqlStore::new(FakeDriver::new(SqlDialect::Sqlite, |_| Ok(vec![])))
                    .with_table(table)
                    .is_ok()
            );
        }
    }

    #[tokio::test]
    async fn sql_store_treats_a_failed_create_table_as_ready_when_the_table_exists() {
        let store = SqlStore::new(FakeDriver::new(SqlDialect::Sqlite, |sql| {
            if sql.starts_with("CREATE") {
                Err(StoreError::Internal("duplicate key value".into()))
            } else {
                Ok(vec![])
            }
        }));
        assert_eq!(store.get("k").await.unwrap(), None);
        assert_eq!(store.get("k").await.unwrap(), None);
        // CREATE and its probe once, then two reads.
        assert_eq!(store.driver.seen.lock().unwrap().len(), 4);
    }

    #[tokio::test]
    async fn sql_store_retries_table_creation_after_a_failure() {
        let fail = Arc::new(Mutex::new(true));
        let flag = fail.clone();
        let store = SqlStore::new(FakeDriver::new(SqlDialect::Sqlite, move |_| {
            if *flag.lock().unwrap() {
                Err(StoreError::Internal("offline".into()))
            } else {
                Ok(vec![])
            }
        }));
        let error = store.get("k").await.unwrap_err().to_string();
        assert!(error.contains("offline"), "{error}");
        *fail.lock().unwrap() = false;
        assert_eq!(store.get("k").await.unwrap(), None);
        assert!(store.driver.seen.lock().unwrap()[2].starts_with("CREATE"));
    }

    // ==================== Shared suite ====================

    #[cfg(any(feature = "sqlite-store", feature = "postgres-store"))]
    /// Runs every behavior check against stores from `make`, each on its own table.
    async fn run_suite<D, F, Fut>(make: F)
    where
        D: SqlDriver,
        F: Fn(&'static str) -> Fut,
        Fut: Future<Output = SqlStore<D>>,
    {
        get_put_delete(&make("get_put_delete").await).await;
        compare_exchange(&make("compare_exchange").await).await;
        put_if_absent(&make("put_if_absent").await).await;
        expiring_claims(&make("expiring_claims").await).await;
        expiring_puts(&make("expiring_puts").await).await;
        concurrent_claims(&make("concurrent_claims").await).await;
        purge_expired(&make("purge_expired").await).await;
    }

    #[cfg(any(feature = "sqlite-store", feature = "postgres-store"))]
    async fn purge_expired<D: SqlDriver>(store: &SqlStore<D>) {
        store
            .put("permanent", json!(1), PutOptions::default())
            .await
            .unwrap();
        assert!(store
            .put_if_absent_with_ttl("short", json!(2), Duration::from_millis(100))
            .await
            .unwrap());
        assert!(store
            .put_if_absent_with_ttl("live", json!(3), Duration::from_secs(60))
            .await
            .unwrap());
        assert_eq!(store.purge_expired().await.unwrap(), 0);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(store.purge_expired().await.unwrap(), 1);
        assert_eq!(store.get("permanent").await.unwrap(), Some(json!(1)));
        assert_eq!(store.get("live").await.unwrap(), Some(json!(3)));
        assert_eq!(store.purge_expired().await.unwrap(), 0);
    }

    #[cfg(any(feature = "sqlite-store", feature = "postgres-store"))]
    async fn get_put_delete(store: &dyn Store) {
        assert_eq!(store.get("k").await.unwrap(), None);
        store
            .put("k", json!({"amount": "1", "n": 2}), PutOptions::default())
            .await
            .unwrap();
        assert_eq!(
            store.get("k").await.unwrap(),
            Some(json!({"amount": "1", "n": 2}))
        );
        store
            .put("k", json!("v2"), PutOptions::default())
            .await
            .unwrap();
        assert_eq!(store.get("k").await.unwrap(), Some(json!("v2")));
        store.delete("k").await.unwrap();
        assert_eq!(store.get("k").await.unwrap(), None);
        store.delete("k").await.unwrap();
    }

    #[cfg(any(feature = "sqlite-store", feature = "postgres-store"))]
    async fn compare_exchange(store: &dyn Store) {
        // Absent key: (None, None) reports absence, (None, Some) inserts once.
        assert!(store.compare_exchange("k", None, None).await.unwrap());
        assert!(store
            .compare_exchange("k", None, Some(json!(1)))
            .await
            .unwrap());
        assert!(!store
            .compare_exchange("k", None, Some(json!(2)))
            .await
            .unwrap());
        assert!(!store.compare_exchange("k", None, None).await.unwrap());
        assert_eq!(store.get("k").await.unwrap(), Some(json!(1)));

        // Swap succeeds only from the expected value.
        assert!(store
            .compare_exchange("k", Some(json!(1)), Some(json!(2)))
            .await
            .unwrap());
        assert!(!store
            .compare_exchange("k", Some(json!(1)), Some(json!(3)))
            .await
            .unwrap());
        assert_eq!(store.get("k").await.unwrap(), Some(json!(2)));

        // Expected value on an absent key conflicts.
        assert!(!store
            .compare_exchange("missing", Some(json!(1)), Some(json!(2)))
            .await
            .unwrap());
        assert_eq!(store.get("missing").await.unwrap(), None);

        // Delete by swap.
        assert!(!store
            .compare_exchange("k", Some(json!(1)), None)
            .await
            .unwrap());
        assert!(store
            .compare_exchange("k", Some(json!(2)), None)
            .await
            .unwrap());
        assert_eq!(store.get("k").await.unwrap(), None);

        // An equal value stored with another key order still matches.
        store
            .put("obj", json!({"b": 1, "a": 2}), PutOptions::default())
            .await
            .unwrap();
        assert!(store
            .compare_exchange("obj", Some(json!({"a": 2, "b": 1})), Some(json!({"c": 3})))
            .await
            .unwrap());
        assert_eq!(store.get("obj").await.unwrap(), Some(json!({"c": 3})));
    }

    #[cfg(any(feature = "sqlite-store", feature = "postgres-store"))]
    async fn put_if_absent(store: &dyn Store) {
        assert!(store.put_if_absent("k", json!("first")).await.unwrap());
        assert!(!store.put_if_absent("k", json!("second")).await.unwrap());
        assert_eq!(store.get("k").await.unwrap(), Some(json!("first")));

        // A reservation never evicts a permanent entry.
        assert!(!store
            .put_if_absent_with_ttl("k", json!("claim"), Duration::from_secs(60))
            .await
            .unwrap());
        assert_eq!(store.get("k").await.unwrap(), Some(json!("first")));
    }

    #[cfg(any(feature = "sqlite-store", feature = "postgres-store"))]
    async fn expiring_claims(store: &dyn Store) {
        let ttl = Duration::from_millis(300);
        assert!(store
            .put_if_absent_with_ttl("n", json!(1), ttl)
            .await
            .unwrap());
        // Refused while live, and the live claim is kept.
        assert!(!store
            .put_if_absent_with_ttl("n", json!(2), ttl)
            .await
            .unwrap());
        assert!(!store.put_if_absent("n", json!(2)).await.unwrap());
        assert!(!store
            .compare_exchange("n", None, Some(json!(2)))
            .await
            .unwrap());
        assert_eq!(store.get("n").await.unwrap(), Some(json!(1)));

        tokio::time::sleep(Duration::from_millis(400)).await;
        // Expired: reads as missing, no longer matches, and can be claimed again.
        assert_eq!(store.get("n").await.unwrap(), None);
        assert!(!store
            .compare_exchange("n", Some(json!(1)), Some(json!(3)))
            .await
            .unwrap());
        assert!(store
            .put_if_absent_with_ttl("n", json!(4), Duration::from_secs(60))
            .await
            .unwrap());
        assert_eq!(store.get("n").await.unwrap(), Some(json!(4)));

        // Plain inserts also replace an expired claim, and keep it permanently.
        assert!(store
            .put_if_absent_with_ttl("m", json!(1), ttl)
            .await
            .unwrap());
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(store.put_if_absent("m", json!(2)).await.unwrap());
        assert!(!store
            .put_if_absent_with_ttl("m", json!(3), ttl)
            .await
            .unwrap());
        assert_eq!(store.get("m").await.unwrap(), Some(json!(2)));

        // A claim that expires before it is recorded is refused.
        assert!(!store
            .put_if_absent_with_ttl("zero", json!(1), Duration::ZERO)
            .await
            .unwrap());
    }

    #[cfg(any(feature = "sqlite-store", feature = "postgres-store"))]
    async fn expiring_puts(store: &dyn Store) {
        let ttl = Duration::from_millis(300);
        store
            .put("n", json!(1), PutOptions::with_ttl(ttl))
            .await
            .unwrap();
        store
            .put("replaced", json!(1), PutOptions::with_ttl(ttl))
            .await
            .unwrap();
        store
            .put("replaced", json!(2), PutOptions::default())
            .await
            .unwrap();
        assert_eq!(store.get("n").await.unwrap(), Some(json!(1)));
        assert!(!store.put_if_absent("n", json!(2)).await.unwrap());
        assert!(store
            .put("zero", json!(1), PutOptions::with_ttl(Duration::ZERO))
            .await
            .is_err());
        assert_eq!(store.get("zero").await.unwrap(), None);

        tokio::time::sleep(Duration::from_millis(400)).await;
        // Expired: reads as missing and can be claimed again; a plain put dropped the expiry.
        assert_eq!(store.get("n").await.unwrap(), None);
        assert_eq!(store.get("replaced").await.unwrap(), Some(json!(2)));
        assert!(store.put_if_absent("n", json!(3)).await.unwrap());
        assert_eq!(store.get("n").await.unwrap(), Some(json!(3)));
    }

    #[cfg(any(feature = "sqlite-store", feature = "postgres-store"))]
    async fn concurrent_claims(store: &dyn Store) {
        let results = futures_util::future::join_all(
            (0..20)
                .map(|i| store.put_if_absent_with_ttl("nonce", json!(i), Duration::from_secs(60))),
        )
        .await;
        let claimed = results.into_iter().filter(|r| *r.as_ref().unwrap()).count();
        assert_eq!(claimed, 1);
    }

    // ==================== SQLite ====================

    #[cfg(feature = "sqlite-store")]
    fn sqlite_store() -> SqlStore<Arc<Mutex<rusqlite::Connection>>> {
        SqlStore::new(Arc::new(Mutex::new(
            rusqlite::Connection::open_in_memory().unwrap(),
        )))
    }

    #[cfg(feature = "sqlite-store")]
    #[tokio::test]
    async fn sqlite_store_suite() {
        run_suite(|table| async move { sqlite_store().with_table(table).unwrap() }).await;
        // The default and a schema-qualified table.
        get_put_delete(&sqlite_store()).await;
        get_put_delete(&sqlite_store().with_table("main.custom_store").unwrap()).await;
    }

    #[cfg(feature = "sqlite-store")]
    #[tokio::test]
    async fn sqlite_store_leaves_the_table_to_migrations_without_create_table() {
        assert!(sqlite_store()
            .with_create_table(false)
            .get("k")
            .await
            .is_err());
    }

    #[cfg(feature = "sqlite-store")]
    #[tokio::test]
    async fn sqlite_store_writes_ttl_values_as_mppx_expiring_records() {
        let store = sqlite_store();
        store
            .put(
                "k",
                json!({"n": 1}),
                PutOptions::with_ttl(Duration::from_secs(60)),
            )
            .await
            .unwrap();
        let row = |sql: &'static str| {
            let driver = Arc::clone(&store.driver);
            async move { driver.query(sql, &[]).await.unwrap().remove(0) }
        };
        let raw: serde_json::Value =
            serde_json::from_str(&row("SELECT value FROM mppx_store WHERE key = 'k'").await)
                .unwrap();
        assert_eq!(raw["type"], "mppx:expiring");
        assert_eq!(raw["value"], json!({"n": 1}));
        // The `expires` column mirrors the record's expiry, as mppx's `Store.sql()` writes it.
        let column: f64 = row("SELECT CAST(expires AS TEXT) FROM mppx_store WHERE key = 'k'")
            .await
            .parse()
            .unwrap();
        assert_eq!(column, raw["expires"].as_f64().unwrap());
        assert_eq!(store.get("k").await.unwrap(), Some(json!({"n": 1})));

        // An expired record reads as missing, and update sees it as absent.
        store
            .driver
            .query(
                "UPDATE mppx_store SET value = ? WHERE key = 'k'",
                &[text(r#"{"expires":1,"type":"mppx:expiring","value":1}"#)],
            )
            .await
            .unwrap();
        assert_eq!(store.get("k").await.unwrap(), None);
        use crate::store::{AtomicStoreExt, Change};
        let seen = store
            .update("k", |current| Change::set(json!(2), current))
            .await
            .unwrap();
        assert_eq!(seen, None);
        assert_eq!(store.get("k").await.unwrap(), Some(json!(2)));
    }

    #[cfg(feature = "sqlite-store")]
    #[tokio::test]
    async fn sqlite_store_reads_rows_with_their_expiry_only_in_the_column_as_expired() {
        use crate::store::{AtomicStoreExt, Change};
        // mpp-rs 0.26 wrote TTL values as plain JSON with only the `expires` column.
        let store = sqlite_store();
        store.get("init").await.unwrap();
        store
            .driver
            .query(
                "INSERT INTO mppx_store (key, value, expires) VALUES ('old', '1', ?)",
                &[SqlParam::Float(Some(1.0))],
            )
            .await
            .unwrap();
        assert_eq!(store.get("old").await.unwrap(), None);
        let seen = store
            .update("old", |current| Change::set(json!(2), current))
            .await
            .unwrap();
        assert_eq!(seen, None);
        assert_eq!(store.get("old").await.unwrap(), Some(json!(2)));
    }

    #[test]
    fn sql_store_update_retries_without_a_tokio_runtime() {
        use crate::store::{AtomicStoreExt, Change};
        use std::sync::atomic::AtomicUsize;
        // The first two swaps lose; the third applies.
        let swaps = Arc::new(AtomicUsize::new(0));
        let counter = swaps.clone();
        let store = SqlStore::new(FakeDriver::new(SqlDialect::Sqlite, move |sql| {
            Ok(if sql.starts_with("SELECT value") {
                vec!["1".to_owned()]
            } else if sql.starts_with("UPDATE") && counter.fetch_add(1, Ordering::SeqCst) >= 2 {
                vec!["k".to_owned()]
            } else {
                vec![]
            })
        }))
        .with_create_table(false);
        assert!(tokio::runtime::Handle::try_current().is_err());
        let result = block_on(store.update("k", |_| Change::set(json!(2), "done"))).unwrap();
        assert_eq!(result, "done");
        assert_eq!(swaps.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn sql_store_update_retries_on_a_tokio_runtime_without_its_timer() {
        use crate::store::{AtomicStoreExt, Change};
        use std::sync::atomic::AtomicUsize;
        let swaps = Arc::new(AtomicUsize::new(0));
        let counter = swaps.clone();
        let store = SqlStore::new(FakeDriver::new(SqlDialect::Sqlite, move |sql| {
            Ok(if sql.starts_with("SELECT value") {
                vec!["1".to_owned()]
            } else if sql.starts_with("UPDATE") && counter.fetch_add(1, Ordering::SeqCst) >= 1 {
                vec!["k".to_owned()]
            } else {
                vec![]
            })
        }))
        .with_create_table(false);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let result = runtime
            .block_on(store.update("k", |_| Change::set(json!(2), "done")))
            .unwrap();
        assert_eq!(result, "done");
        assert_eq!(swaps.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn sql_store_release_claim_reads_again_when_the_claim_changed() {
        use std::sync::atomic::AtomicUsize;
        // The owner renews its claim between the read and the first DELETE.
        let deletes = Arc::new(AtomicUsize::new(0));
        let counter = deletes.clone();
        let store = SqlStore::new(FakeDriver::new(SqlDialect::Sqlite, move |sql| {
            Ok(if sql.starts_with("SELECT value") {
                vec![format!(
                    r#"{{"expires":{},"owner":"a","type":"mppx:replay"}}"#,
                    now_ms() as u64 + 60_000
                )]
            } else if sql.starts_with("DELETE") && counter.fetch_add(1, Ordering::SeqCst) >= 1 {
                vec!["k".to_owned()]
            } else {
                vec![]
            })
        }))
        .with_create_table(false);
        crate::store::release_claim(&store, "k", "a").await.unwrap();
        assert_eq!(deletes.load(Ordering::SeqCst), 2);
    }

    #[cfg(feature = "sqlite-store")]
    #[tokio::test]
    async fn sqlite_store_releases_an_owned_marker_put_with_a_ttl() {
        let store = sqlite_store();
        let marker = crate::store::ReplayMarker::new(now_ms() as u64 + 60_000, Some("a"));
        store
            .put(
                "k",
                marker.to_value(),
                PutOptions::with_ttl(Duration::from_secs(60)),
            )
            .await
            .unwrap();
        crate::store::release_claim(&store, "k", "b").await.unwrap();
        assert!(store.get("k").await.unwrap().is_some());
        crate::store::release_claim(&store, "k", "a").await.unwrap();
        assert_eq!(store.get("k").await.unwrap(), None);
    }

    #[cfg(feature = "sqlite-store")]
    #[tokio::test]
    async fn sqlite_store_compare_exchange_never_matches_an_expired_row() {
        // mpp-rs 0.26 wrote TTL values as plain JSON with only the `expires` column.
        let store = sqlite_store();
        store.get("init").await.unwrap();
        store
            .driver
            .query(
                "INSERT INTO mppx_store (key, value, expires) VALUES ('old', '1', ?)",
                &[SqlParam::Float(Some(1.0))],
            )
            .await
            .unwrap();
        assert!(!store
            .compare_exchange("old", Some(json!(1)), Some(json!(2)))
            .await
            .unwrap());
        assert!(!store
            .compare_exchange("old", Some(json!(1)), None)
            .await
            .unwrap());
        assert_eq!(store.get("old").await.unwrap(), None);
    }

    /// Polls `future` to completion on this thread, outside any async runtime.
    fn block_on<F: Future>(future: F) -> F::Output {
        struct Unpark(std::thread::Thread);
        impl std::task::Wake for Unpark {
            fn wake(self: Arc<Self>) {
                self.0.unpark();
            }
        }
        let waker = std::task::Waker::from(Arc::new(Unpark(std::thread::current())));
        let mut cx = std::task::Context::from_waker(&waker);
        let mut future = std::pin::pin!(future);
        loop {
            match future.as_mut().poll(&mut cx) {
                std::task::Poll::Ready(output) => return output,
                std::task::Poll::Pending => std::thread::park(),
            }
        }
    }

    // ==================== Postgres ====================

    /// Postgres DSN for the tests below, which skip when it is unset.
    #[cfg(feature = "postgres-store")]
    const POSTGRES_URL_ENV: &str = "MPP_TEST_POSTGRES_URL";

    #[cfg(feature = "postgres-store")]
    async fn postgres_client() -> Option<tokio_postgres::Client> {
        let Ok(url) = std::env::var(POSTGRES_URL_ENV) else {
            eprintln!("skipping: {POSTGRES_URL_ENV} not set");
            return None;
        };
        let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
            .await
            .expect("connect to Postgres");
        tokio::spawn(connection);
        Some(client)
    }

    #[cfg(feature = "postgres-store")]
    #[tokio::test]
    async fn postgres_store_suite() {
        let Some(admin) = postgres_client().await else {
            return;
        };
        let schema = format!("mpp_test_{}", uuid::Uuid::new_v4().simple());
        admin
            .batch_execute(&format!("CREATE SCHEMA {schema}"))
            .await
            .unwrap();
        let schema_ref = schema.as_str();
        run_suite(|table| async move {
            SqlStore::new(postgres_client().await.unwrap())
                .with_table(format!("{schema_ref}.{table}"))
                .unwrap()
        })
        .await;

        // Separate connections race on separate backends: claims stay exclusive
        // and concurrent stores create the same table without failing.
        let stores: Vec<_> = futures_util::future::join_all((0..10).map(|_| async move {
            SqlStore::new(postgres_client().await.unwrap())
                .with_table(format!("{schema_ref}.shared"))
                .unwrap()
        }))
        .await;
        let results =
            futures_util::future::join_all(stores.iter().enumerate().map(|(i, s)| {
                s.put_if_absent_with_ttl("nonce", json!(i), Duration::from_secs(60))
            }))
            .await;
        assert_eq!(
            results.into_iter().filter(|r| *r.as_ref().unwrap()).count(),
            1
        );
        let results = futures_util::future::join_all(
            stores
                .iter()
                .map(|s| s.compare_exchange("cas", None, Some(json!(1)))),
        )
        .await;
        assert_eq!(
            results.into_iter().filter(|r| *r.as_ref().unwrap()).count(),
            1
        );

        let without_create = SqlStore::new(postgres_client().await.unwrap())
            .with_table(format!("{schema}.missing"))
            .unwrap()
            .with_create_table(false);
        assert!(without_create.get("k").await.is_err());

        admin
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
    }
}
