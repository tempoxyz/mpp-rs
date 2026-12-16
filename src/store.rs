//! Pluggable key-value store abstraction, with the same interface as mppx's `Store`.
//!
//! - [`Store`]: `get`, `put` (with an optional TTL in [`PutOptions`], mppx's `ttlMs`)
//!   and `delete`, modeled after Cloudflare KV. Implementations handle serialization.
//! - [`AtomicStore`]: the optional atomic capability. [`AtomicStoreExt::update`] reads a
//!   key, passes its value to a function and performs the [`Change`] it returns
//!   (`Noop`, `Set` or `Delete`, each with a result for the caller).
//! - [`try_claim`] and [`release_claim`]: replay claims built on `update`, as mppx's
//!   `Store.tryClaim` and `Store.releaseClaim`.
//!
//! [`MemoryStore`], [`FileStore`] and `SqlStore` (feature `sql-store`) implement both traits.

use std::future::Future;
use std::io::Write;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Options for [`Store::put`], as mppx's `Store.PutOptions`.
///
/// With a [`ttl`](Self::ttl), reads return `None` once the value expires, as for a
/// missing key, and [`AtomicStoreExt::update`] and [`try_claim`] see it as absent. A later
/// `put` or `update` of the key replaces the value and its expiry.
///
/// ```
/// use std::time::Duration;
/// use mpp::store::{MemoryStore, PutOptions, Store};
///
/// # async fn run() -> Result<(), mpp::StoreError> {
/// let store = MemoryStore::new();
/// store.put("forever", 1.into(), PutOptions::default()).await?;
/// store
///     .put("nonce", true.into(), PutOptions::with_ttl(Duration::from_secs(300)))
///     .await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PutOptions {
    /// How long until the value expires, as mppx's `ttlMs`; must be greater than zero.
    /// `None` (the default) keeps the value until it is replaced or deleted.
    pub ttl: Option<Duration>,
}

impl PutOptions {
    /// Options for a value that expires after `ttl`.
    pub const fn with_ttl(ttl: Duration) -> Self {
        Self { ttl: Some(ttl) }
    }
}

/// Async key-value store interface, as mppx's `Store`.
///
/// Simple `get`/`put`/`delete` API compatible with various backends:
/// - In-memory (for development/testing)
/// - File-system (for simple persistence)
/// - Redis, SQLite, etc. (for production)
///
/// Stores with atomic read-modify-write also implement [`AtomicStore`].
pub trait Store: Send + Sync {
    /// Get a value by key. Returns None if not found or expired.
    fn get(
        &self,
        key: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<serde_json::Value>, StoreError>> + Send + '_>>;

    /// Writes `value` at `key`, as mppx's `Store.put`; with [`PutOptions::ttl`], until it
    /// expires (see [`PutOptions`]).
    ///
    /// Fails for a zero `ttl`, as mppx rejects a `ttlMs` that is not positive. A store
    /// without TTL support keeps the value permanently, as mppx stores whose `put`
    /// ignores `ttlMs` do.
    fn put(
        &self,
        key: &str,
        value: serde_json::Value,
        options: PutOptions,
    ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + '_>>;

    /// Delete a value by key.
    fn delete(
        &self,
        key: &str,
    ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + '_>>;

    /// Atomically replace or delete a value only if it equals `expected`.
    ///
    /// Superseded by [`AtomicStoreExt::update`], which retries conflicts with backoff as
    /// mppx does; kept for existing stores and callers.
    ///
    /// `None` represents an absent key. Backends must perform comparison and
    /// mutation in one transaction across all clients/processes sharing storage.
    /// The default fails closed; get-then-put is not a valid implementation.
    fn compare_exchange(
        &self,
        _key: &str,
        _expected: Option<serde_json::Value>,
        _value: Option<serde_json::Value>,
    ) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + '_>> {
        Box::pin(async { Err(StoreError::AtomicUnsupported) })
    }

    /// Atomically store `value` only if `key` is absent; returns `true` if inserted.
    ///
    /// Superseded by [`try_claim`] for replay keys and [`AtomicStoreExt::update`]
    /// otherwise; kept for existing stores and callers.
    ///
    /// A generic `get`-then-`put` is racy, so the default **fails closed** with
    /// [`StoreError::AtomicUnsupported`]. Backends used for replay protection
    /// must override this with native atomics (Redis `SET NX`, SQL
    /// `ON CONFLICT DO NOTHING`, CAS, etc.).
    fn put_if_absent(
        &self,
        _key: &str,
        _value: serde_json::Value,
    ) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + '_>> {
        Box::pin(async { Err(StoreError::AtomicUnsupported) })
    }

    /// Atomically reserve a key for at least `ttl`. Expiration must never evict a live reservation.
    ///
    /// Superseded by [`try_claim`], mppx's replay claim; kept for existing stores and callers.
    ///
    /// Backends without TTL support retain the reservation permanently using their atomic insert.
    /// Redis implementations should use SET NX with expiration in the same operation.
    fn put_if_absent_with_ttl(
        &self,
        key: &str,
        value: serde_json::Value,
        _ttl: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + '_>> {
        self.put_if_absent(key, value)
    }

    /// Puts a value that expires after `ttl`: [`put`](Self::put) with
    /// [`PutOptions::with_ttl`].
    #[deprecated(
        since = "0.27.0",
        note = "use `put` with `PutOptions::with_ttl(ttl)`, as mppx's `put` takes `ttlMs`"
    )]
    fn put_with_ttl(
        &self,
        key: &str,
        value: serde_json::Value,
        ttl: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + '_>> {
        self.put(key, value, PutOptions::with_ttl(ttl))
    }
}

/// The TTL of `options`, rejecting a zero one as mppx rejects a `ttlMs` that is not positive.
pub(crate) fn validate_ttl(options: PutOptions) -> Result<Option<Duration>, StoreError> {
    match options.ttl {
        Some(ttl) if ttl.is_zero() => Err(StoreError::Internal(
            "Store::put: `ttl` must be greater than zero".into(),
        )),
        ttl => Ok(ttl),
    }
}

mod atomic;
pub use atomic::{
    release_claim, try_claim, AtomicStore, AtomicStoreExt, BoxFuture, Change, ReplayMarker,
    UpdateFn, DEFAULT_MAX_UPDATE_ATTEMPTS,
};

#[cfg(feature = "sql-store")]
mod sql;
#[cfg(feature = "sql-store")]
pub use sql::{SqlDialect, SqlDriver, SqlParam, SqlStore};

#[cfg(test)]
mod contract;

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
    (expires > atomic::now_ms()).then(|| object.remove("value").unwrap_or_default())
}

/// Errors from a [`Store`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// The backend failed.
    #[error("Store error: {0}")]
    Internal(String),
    /// A value could not be serialized or parsed.
    #[error("Serialization error: {0}")]
    Serialization(String),
    /// The store has no atomic support for the operation.
    #[error("required atomic operation is not supported by this store backend")]
    AtomicUnsupported,
    /// An [`AtomicStoreExt::update`] lost its compare-and-swap `attempts` times in a row
    /// to other writers, with mppx's message: `SQL store update of "k" conflicted 32 times.`
    #[error("{store} update of \"{key}\" conflicted {attempts} times.")]
    UpdateConflict {
        /// The store that conflicted, such as `SQL store`.
        store: String,
        /// The key being updated.
        key: String,
        /// Attempts made before giving up.
        attempts: usize,
    },
}

// ==================== MemoryStore ====================

/// In-memory store backed by a HashMap. JSON-roundtrips values to match production behavior.
pub struct MemoryStore {
    data: std::sync::Mutex<MemoryData>,
    expiring_capacity: usize,
}

#[derive(Default)]
struct MemoryData {
    values: std::collections::HashMap<String, (String, Option<std::time::SystemTime>)>,
    expirations: std::collections::BTreeSet<(std::time::SystemTime, String)>,
}

impl MemoryData {
    fn get(&self, key: &str) -> Option<&String> {
        self.values.get(key).map(|(value, _)| value)
    }

    fn contains_key(&self, key: &str) -> bool {
        self.values.contains_key(key)
    }

    fn remove(&mut self, key: &str) {
        if let Some((_, Some(deadline))) = self.values.remove(key) {
            self.expirations.remove(&(deadline, key.to_owned()));
        }
    }

    fn insert(&mut self, key: String, value: String) {
        self.insert_until(key, value, None);
    }

    fn insert_until(
        &mut self,
        key: String,
        value: String,
        deadline: Option<std::time::SystemTime>,
    ) {
        self.remove(&key);
        if let Some(deadline) = deadline {
            self.expirations.insert((deadline, key.clone()));
        }
        self.values.insert(key, (value, deadline));
    }

    fn expire(&mut self, now: std::time::SystemTime) {
        while self
            .expirations
            .first()
            .is_some_and(|(deadline, _)| *deadline <= now)
        {
            let (_, key) = self.expirations.pop_first().expect("expiry exists");
            self.values.remove(&key);
        }
    }
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self {
            data: std::sync::Mutex::new(MemoryData::default()),
            expiring_capacity: usize::MAX,
        }
    }
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Opts into a limit on simultaneously live TTL reservations.
    /// The default removes expired records without rejecting live traffic at a global cap.
    /// A full store rejects new reservations; it never evicts live replay markers.
    pub fn with_expiring_capacity(capacity: usize) -> Self {
        Self {
            expiring_capacity: capacity,
            ..Self::default()
        }
    }

    /// Writes `value` at `key` until the earlier of `ttl` from now and, for a replay
    /// marker, the marker's expiry, as mppx's `Store.memory()` does. A store at its
    /// [expiring capacity](Self::with_expiring_capacity) refuses a new expiring value.
    fn set(
        &self,
        data: &mut MemoryData,
        key: String,
        value: &serde_json::Value,
        ttl: Option<Duration>,
    ) -> Result<(), StoreError> {
        let raw =
            serde_json::to_string(value).map_err(|e| StoreError::Serialization(e.to_string()))?;
        let ttl_deadline = ttl
            .map(|ttl| {
                std::time::SystemTime::now()
                    .checked_add(ttl)
                    .ok_or_else(|| {
                        StoreError::Internal("value lifetime exceeds clock range".into())
                    })
            })
            .transpose()?;
        let marker_deadline = ReplayMarker::from_value(value).map(|marker| {
            std::time::UNIX_EPOCH
                .checked_add(Duration::from_millis(marker.expires))
                .unwrap_or(std::time::UNIX_EPOCH)
        });
        let deadline = match (ttl_deadline, marker_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let already_expiring = matches!(data.values.get(&key), Some((_, Some(_))));
        if deadline.is_some()
            && !already_expiring
            && data.expirations.len() >= self.expiring_capacity
        {
            return Err(StoreError::Internal(
                "live replay reservation capacity reached".into(),
            ));
        }
        data.insert_until(key, raw, deadline);
        Ok(())
    }

    /// The data with expired values removed. A panic in an `update` function leaves the
    /// data unchanged (writes happen after it returns), so a poisoned lock is still usable.
    fn lock(&self) -> std::sync::MutexGuard<'_, MemoryData> {
        let mut data = self
            .data
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        data.expire(std::time::SystemTime::now());
        data
    }
}

impl Store for MemoryStore {
    fn get(
        &self,
        key: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<serde_json::Value>, StoreError>> + Send + '_>>
    {
        let result = self.lock().get(key).cloned();
        Box::pin(async move {
            match result {
                Some(raw) => {
                    let value = serde_json::from_str(&raw)
                        .map_err(|e| StoreError::Serialization(e.to_string()))?;
                    Ok(Some(value))
                }
                None => Ok(None),
            }
        })
    }

    /// Drops the value at its expiry: the earlier of the `ttl` and, for a replay marker,
    /// the marker's own expiry, as mppx's `Store.memory()` does.
    fn put(
        &self,
        key: &str,
        value: serde_json::Value,
        options: PutOptions,
    ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + '_>> {
        let key = key.to_owned();
        Box::pin(async move {
            let ttl = validate_ttl(options)?;
            let mut data = self.lock();
            self.set(&mut data, key, &value, ttl)
        })
    }

    fn delete(
        &self,
        key: &str,
    ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + '_>> {
        self.lock().remove(key);
        Box::pin(async { Ok(()) })
    }

    fn compare_exchange(
        &self,
        key: &str,
        expected: Option<serde_json::Value>,
        value: Option<serde_json::Value>,
    ) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + '_>> {
        let key = key.to_string();
        Box::pin(async move {
            let mut data = self.lock();
            let current = data
                .get(&key)
                .map(|raw| serde_json::from_str(raw))
                .transpose()
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            if current != expected {
                return Ok(false);
            }
            if let Some(value) = value {
                let raw = serde_json::to_string(&value)
                    .map_err(|e| StoreError::Serialization(e.to_string()))?;
                data.insert(key, raw);
            } else {
                data.remove(&key);
            }
            Ok(true)
        })
    }

    fn put_if_absent(
        &self,
        key: &str,
        value: serde_json::Value,
    ) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + '_>> {
        let key = key.to_string();
        let serialized =
            serde_json::to_string(&value).map_err(|e| StoreError::Serialization(e.to_string()));
        Box::pin(async move {
            let serialized = serialized?;
            // Check-and-insert under one mutex guard.
            let mut data = self.lock();
            if data.contains_key(&key) {
                return Ok(false);
            }
            data.insert(key, serialized);
            Ok(true)
        })
    }

    fn put_if_absent_with_ttl(
        &self,
        key: &str,
        value: serde_json::Value,
        ttl: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + '_>> {
        let key = key.to_owned();
        Box::pin(async move {
            let serialized = serde_json::to_string(&value)
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            let deadline = std::time::SystemTime::now()
                .checked_add(ttl)
                .ok_or_else(|| {
                    StoreError::Internal("reservation lifetime exceeds clock range".into())
                })?;
            let mut data = self.lock();
            if data.contains_key(&key) {
                return Ok(false);
            }
            if data.expirations.len() >= self.expiring_capacity {
                return Err(StoreError::Internal(
                    "live replay reservation capacity reached".into(),
                ));
            }
            data.insert_until(key, serialized, Some(deadline));
            Ok(true)
        })
    }
}

impl AtomicStore for MemoryStore {
    /// Runs §f§ once, under the store's lock, so updates never conflict. A replay
    /// marker written by §f§ (as [§try_claim§] writes) is dropped at its expiry, as
    /// mppx's §Store.memory()§ does.
    fn update_raw<'a>(
        &'a self,
        key: &'a str,
        f: &'a mut UpdateFn<'a>,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let mut data = self.lock();
            let current = data
                .get(key)
                .map(|raw| serde_json::from_str(raw))
                .transpose()
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            match f(current) {
                Change::Noop { .. } => {}
                Change::Delete { .. } => data.remove(key),
                Change::Set { value, .. } => self.set(&mut data, key.to_owned(), &value, None)?,
            }
            Ok(())
        })
    }
}

// ==================== FileStore ====================

/// File-system backed store. Each key is stored as a JSON file.
///
/// Useful for development and simple deployments where a database is overkill.
///
/// Writes take an exclusive lock on `.mpp-store.lock` in the directory, so
/// [`AtomicStoreExt::update`] is atomic across threads and processes sharing it. A
/// value put with a TTL is stored as mppx's expiring record,
/// `{"expires": <Unix ms>, "type": "mppx:expiring", "value": ...}`, and reads as
/// missing once it expires; values written without a TTL keep their plain JSON.
pub struct FileStore {
    dir: std::path::PathBuf,
}

/// Name of the lock file [`FileStore`] takes for writes. Key files end in `.json`, so
/// no key maps to it.
const FILE_STORE_LOCK: &str = ".mpp-store.lock";

impl FileStore {
    /// Create a new FileStore that persists data in the given directory.
    ///
    /// Creates the directory if it does not exist.
    pub fn new(dir: impl Into<std::path::PathBuf>) -> Result<Self, StoreError> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)
            .map_err(|e| StoreError::Internal(format!("Failed to create store dir: {}", e)))?;
        Ok(Self { dir })
    }

    fn key_path(&self, key: &str) -> std::path::PathBuf {
        // Sanitize key: replace path separators and special chars
        let safe_key: String = key
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.dir.join(format!("{}.json", safe_key))
    }

    /// Unique sibling of `path` for staging a write before it is moved into place.
    fn tmp_path(path: &std::path::Path) -> std::path::PathBuf {
        static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

        path.with_extension(format!(
            "{}-{}.tmp",
            std::process::id(),
            TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ))
    }

    /// Runs `f` holding the directory's exclusive write lock, released when the
    /// returned guard drops (or the process exits).
    ///
    /// The lock file is opened read-only when it exists (a lock needs no write access), so
    /// processes running as other users can share the directory, as before the lock.
    fn locked<T>(&self, f: impl FnOnce() -> Result<T, StoreError>) -> Result<T, StoreError> {
        let path = self.dir.join(FILE_STORE_LOCK);
        let lock = match std::fs::File::open(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(&path)
                // Another user may have created it in between.
                .or_else(|_| std::fs::File::open(&path)),
            opened => opened,
        }
        .map_err(|e| StoreError::Internal(format!("Failed to open store lock: {e}")))?;
        lock.lock()
            .map_err(|e| StoreError::Internal(format!("Failed to lock store: {e}")))?;
        let result = f();
        let _ = lock.unlock();
        result
    }

    /// The stored JSON at `path`, as written (expiring records included).
    fn read_raw(path: &std::path::Path) -> Result<Option<serde_json::Value>, StoreError> {
        match std::fs::read_to_string(path) {
            Ok(raw) => serde_json::from_str(&raw)
                .map(Some)
                .map_err(|e| StoreError::Serialization(e.to_string())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(StoreError::Internal(e.to_string())),
        }
    }

    /// The live value at `path`: `None` when missing or expired.
    fn read_live(path: &std::path::Path) -> Result<Option<serde_json::Value>, StoreError> {
        Ok(Self::read_raw(path)?.and_then(unwrap_expiring))
    }

    /// Writes `stored` to a private temp file, then renames it over `path`. Readers see
    /// either the old or the new value, never a truncated one, and a failed write
    /// leaves the old value in place.
    fn write(path: &std::path::Path, stored: &serde_json::Value) -> Result<(), StoreError> {
        let serialized = serde_json::to_string_pretty(stored)
            .map_err(|e| StoreError::Serialization(e.to_string()))?;
        let tmp_path = Self::tmp_path(path);
        let result =
            std::fs::write(&tmp_path, serialized).and_then(|()| std::fs::rename(&tmp_path, path));
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
        result.map_err(|e| StoreError::Internal(e.to_string()))
    }

    fn remove(path: &std::path::Path) -> Result<(), StoreError> {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(StoreError::Internal(e.to_string())),
        }
    }

    /// Inserts `value` at `path` unless a live value is there, under the lock. With a
    /// `ttl`, the expiry counts from when the lock is held, so a reservation never
    /// starts out expired after waiting for the lock.
    fn insert(
        &self,
        path: &std::path::Path,
        value: serde_json::Value,
        ttl: Option<Duration>,
    ) -> Result<bool, StoreError> {
        self.locked(|| {
            let stored = match ttl {
                Some(ttl) => expiring(value, expires_after(ttl)),
                None => escape(value),
            };
            let serialized = serde_json::to_string_pretty(&stored)
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            if path.exists() {
                if Self::read_live(path)?.is_some() {
                    return Ok(false);
                }
                // Expired: replace it.
                Self::remove(path)?;
            }
            // Write the full value to a private temp file, then hard-link it into place.
            // The link fails with `AlreadyExists` if the key is taken (also by a writer
            // that predates the lock), and the key path never points at a partially
            // written file, so a failed or interrupted write cannot poison the key.
            let tmp_path = Self::tmp_path(path);
            let result = (|| {
                let mut f = std::fs::File::create(&tmp_path)?;
                f.write_all(serialized.as_bytes())?;
                f.sync_all()?;
                std::fs::hard_link(&tmp_path, path)
            })();
            let _ = std::fs::remove_file(&tmp_path);
            match result {
                Ok(()) => Ok(true),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
                Err(e) => Err(StoreError::Internal(e.to_string())),
            }
        })
    }
}

/// Unix milliseconds `ttl` from now, for an expiring record.
fn expires_after(ttl: Duration) -> u64 {
    let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX).max(1);
    (atomic::now_ms() as u64).saturating_add(ttl_ms)
}

impl Store for FileStore {
    fn get(
        &self,
        key: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<serde_json::Value>, StoreError>> + Send + '_>>
    {
        let path = self.key_path(key);
        Box::pin(async move { Self::read_live(&path) })
    }

    /// Stores a value with a `ttl` as mppx's expiring record and any other value as is
    /// (escaped when it has that record's shape), as mppx's stores do.
    fn put(
        &self,
        key: &str,
        value: serde_json::Value,
        options: PutOptions,
    ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + '_>> {
        let path = self.key_path(key);
        Box::pin(async move {
            let ttl = validate_ttl(options)?;
            self.locked(|| {
                let stored = match ttl {
                    Some(ttl) => expiring(value, expires_after(ttl)),
                    None => escape(value),
                };
                Self::write(&path, &stored)
            })
        })
    }

    fn delete(
        &self,
        key: &str,
    ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + '_>> {
        let path = self.key_path(key);
        Box::pin(async move { self.locked(|| Self::remove(&path)) })
    }

    fn put_if_absent(
        &self,
        key: &str,
        value: serde_json::Value,
    ) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + '_>> {
        let path = self.key_path(key);
        Box::pin(async move { self.insert(&path, value, None) })
    }

    fn put_if_absent_with_ttl(
        &self,
        key: &str,
        value: serde_json::Value,
        ttl: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + '_>> {
        let path = self.key_path(key);
        Box::pin(async move {
            // A reservation that expires before it is recorded is refused, as SqlStore does.
            if ttl.is_zero() {
                return Ok(false);
            }
            self.insert(&path, value, Some(ttl))
        })
    }
}

impl AtomicStore for FileStore {
    /// Runs `f` once, holding the directory's write lock, so updates never conflict.
    fn update_raw<'a>(
        &'a self,
        key: &'a str,
        f: &'a mut UpdateFn<'a>,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let path = self.key_path(key);
        Box::pin(async move {
            self.locked(|| match f(Self::read_live(&path)?) {
                Change::Noop { .. } => Ok(()),
                Change::Set { value, .. } => Self::write(&path, &escape(value)),
                Change::Delete { .. } => Self::remove(&path),
            })
        })
    }
}

// ==================== ChannelStoreAdapter ====================

/// Adapter that implements `ChannelStore` using a generic `Store` backend.
///
/// Local locks reduce contention; correctness requires backend-native
/// [`Store::compare_exchange`]. Unsupported stores (including `FileStore`) fail
/// closed on updates. A conflict returns an error before authorizing delivery;
/// the caller may retry its operation against fresh state.
#[cfg(all(feature = "server", feature = "tempo"))]
pub struct ChannelStoreAdapter {
    store: std::sync::Arc<dyn Store>,
    prefix: String,
    channel_locks:
        std::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<tokio::sync::Mutex<()>>>>,
}

#[cfg(all(feature = "server", feature = "tempo"))]
impl ChannelStoreAdapter {
    /// Create a new adapter with the given store and key prefix.
    pub fn new(store: std::sync::Arc<dyn Store>, prefix: impl Into<String>) -> Self {
        Self {
            store,
            prefix: prefix.into(),
            channel_locks: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    fn channel_key(&self, channel_id: &str) -> String {
        let channel_id =
            crate::protocol::methods::tempo::session_method::normalize_channel_id(channel_id);
        format!("{}{}", self.prefix, channel_id)
    }

    fn channel_lock(&self, key: &str) -> std::sync::Arc<tokio::sync::Mutex<()>> {
        self.channel_locks
            .lock()
            .unwrap()
            .entry(key.to_string())
            .or_insert_with(|| std::sync::Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }
}

#[cfg(all(feature = "server", feature = "tempo"))]
impl crate::protocol::methods::tempo::session_method::ChannelStore for ChannelStoreAdapter {
    fn check_writable(
        &self,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<(), crate::protocol::traits::VerificationError>> + Send + '_,
        >,
    > {
        Box::pin(async move {
            let key = format!("{}:atomic-probe", self.prefix);
            self.store
                .compare_exchange(&key, None, None)
                .await
                .map_err(|e| crate::protocol::traits::VerificationError::internal(e.to_string()))?;
            Ok(())
        })
    }

    fn get_channel(
        &self,
        channel_id: &str,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        Option<crate::protocol::methods::tempo::session_method::ChannelState>,
                        crate::protocol::traits::VerificationError,
                    >,
                > + Send
                + '_,
        >,
    > {
        let key = self.channel_key(channel_id);
        Box::pin(async move {
            let value =
                self.store.get(&key).await.map_err(|e| {
                    crate::protocol::traits::VerificationError::internal(e.to_string())
                })?;
            match value {
                Some(v) => {
                    let state = serde_json::from_value(v).map_err(|e| {
                        crate::protocol::traits::VerificationError::internal(format!(
                            "Failed to deserialize channel state: {}",
                            e
                        ))
                    })?;
                    Ok(Some(state))
                }
                None => Ok(None),
            }
        })
    }

    fn update_channel(
        &self,
        channel_id: &str,
        updater: Box<
            dyn FnOnce(
                    Option<crate::protocol::methods::tempo::session_method::ChannelState>,
                ) -> Result<
                    Option<crate::protocol::methods::tempo::session_method::ChannelState>,
                    crate::protocol::traits::VerificationError,
                > + Send,
        >,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        Option<crate::protocol::methods::tempo::session_method::ChannelState>,
                        crate::protocol::traits::VerificationError,
                    >,
                > + Send
                + '_,
        >,
    > {
        let key = self.channel_key(channel_id);
        let channel_lock = self.channel_lock(&key);
        Box::pin(async move {
            let _guard = channel_lock.lock().await;
            let current_value =
                self.store.get(&key).await.map_err(|e| {
                    crate::protocol::traits::VerificationError::internal(e.to_string())
                })?;
            let current_state: Option<
                crate::protocol::methods::tempo::session_method::ChannelState,
            > = match current_value.clone() {
                Some(v) => Some(serde_json::from_value(v).map_err(|e| {
                    crate::protocol::traits::VerificationError::internal(format!(
                        "Failed to deserialize channel state: {}",
                        e
                    ))
                })?),
                None => None,
            };

            let result = updater(current_state)?;

            let value = result
                .as_ref()
                .map(serde_json::to_value)
                .transpose()
                .map_err(|e| crate::protocol::traits::VerificationError::internal(e.to_string()))?;
            let committed = self
                .store
                .compare_exchange(&key, current_value, value)
                .await
                .map_err(|e| crate::protocol::traits::VerificationError::internal(e.to_string()))?;
            if !committed {
                return Err(crate::protocol::traits::VerificationError::internal(
                    "channel changed concurrently; retry against fresh state",
                ));
            }
            if result.is_none() {
                if let Ok(mut locks) = self.channel_locks.lock() {
                    locks.remove(&key);
                }
            }

            Ok(result)
        })
    }
}

// ==================== Tests ====================

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ttl_reservations_expire_without_evicting_live_or_permanent_entries() {
        use std::time::{Duration, SystemTime};
        let store = MemoryStore::with_expiring_capacity(2);
        store
            .put("permanent", serde_json::json!(1), PutOptions::default())
            .await
            .unwrap();
        assert!(store
            .put_if_absent_with_ttl("soon", serde_json::json!(true), Duration::from_secs(10))
            .await
            .unwrap());
        assert!(store
            .put_if_absent_with_ttl("live", serde_json::json!(true), Duration::from_secs(100))
            .await
            .unwrap());
        assert!(store
            .put_if_absent_with_ttl("overflow", serde_json::json!(true), Duration::from_secs(10))
            .await
            .is_err());
        assert!(!store
            .put_if_absent_with_ttl("live", serde_json::json!(false), Duration::ZERO)
            .await
            .unwrap());
        store
            .data
            .lock()
            .unwrap()
            .expire(SystemTime::now() + Duration::from_secs(20));
        assert_eq!(store.get("soon").await.unwrap(), None);
        assert_eq!(
            store.get("live").await.unwrap(),
            Some(serde_json::json!(true))
        );
        assert_eq!(
            store.get("permanent").await.unwrap(),
            Some(serde_json::json!(1))
        );
        assert!(store
            .put_if_absent_with_ttl("new", serde_json::json!(true), Duration::from_secs(10))
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn ttl_replacement_and_delete_remove_expiry_index_entries() {
        use std::time::{Duration, SystemTime};
        let store = MemoryStore::new();
        for key in ["replaced", "deleted"] {
            store
                .put_if_absent_with_ttl(key, serde_json::json!(true), Duration::from_secs(10))
                .await
                .unwrap();
        }
        store
            .put(
                "replaced",
                serde_json::json!("persistent"),
                PutOptions::default(),
            )
            .await
            .unwrap();
        store.delete("deleted").await.unwrap();
        let mut data = store.data.lock().unwrap();
        assert!(data.expirations.is_empty());
        data.expire(SystemTime::now() + Duration::from_secs(20));
        assert_eq!(data.values.len(), 1);
    }

    #[tokio::test]
    async fn ttl_reservation_is_atomic_and_reclaims_all_expired_keys() {
        use std::time::{Duration, SystemTime};
        let store = std::sync::Arc::new(MemoryStore::new());
        let mut tasks = Vec::new();
        for _ in 0..32 {
            let store = store.clone();
            tasks.push(tokio::spawn(async move {
                store
                    .put_if_absent_with_ttl(
                        "same",
                        serde_json::json!(true),
                        Duration::from_secs(10),
                    )
                    .await
                    .unwrap()
            }));
        }
        let mut successes = 0;
        for task in tasks {
            successes += usize::from(task.await.unwrap());
        }
        assert_eq!(successes, 1);
        for i in 0..1000 {
            store
                .put_if_absent_with_ttl(
                    &format!("proof-{i}"),
                    serde_json::json!(true),
                    Duration::from_secs(10),
                )
                .await
                .unwrap();
        }
        let mut data = store.data.lock().unwrap();
        data.expire(SystemTime::now() + Duration::from_secs(20));
        assert!(data.values.is_empty());
        assert!(data.expirations.is_empty());
    }

    #[tokio::test]
    async fn put_with_ttl_expires_and_a_later_put_replaces_the_expiry() {
        use std::time::{Duration, SystemTime};
        let store = MemoryStore::new();
        store
            .put(
                "k",
                serde_json::json!({"n": 1}),
                PutOptions::with_ttl(Duration::from_secs(10)),
            )
            .await
            .unwrap();
        store
            .put(
                "replaced",
                serde_json::json!(1),
                PutOptions::with_ttl(Duration::from_secs(10)),
            )
            .await
            .unwrap();
        store
            .put("replaced", serde_json::json!(2), PutOptions::default())
            .await
            .unwrap();
        assert_eq!(
            store.get("k").await.unwrap(),
            Some(serde_json::json!({"n": 1}))
        );
        // A live value blocks an insert; an expired one does not.
        assert!(!store
            .put_if_absent("k", serde_json::json!(2))
            .await
            .unwrap());
        store
            .data
            .lock()
            .unwrap()
            .expire(SystemTime::now() + Duration::from_secs(20));
        assert_eq!(store.get("k").await.unwrap(), None);
        assert_eq!(
            store.get("replaced").await.unwrap(),
            Some(serde_json::json!(2))
        );
        assert!(store
            .put_if_absent("k", serde_json::json!(2))
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn put_with_ttl_rejects_a_zero_ttl() {
        let store = MemoryStore::new();
        let error = store
            .put(
                "k",
                serde_json::json!(1),
                PutOptions::with_ttl(std::time::Duration::ZERO),
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("`ttl` must be"), "{error}");
        assert_eq!(store.get("k").await.unwrap(), None);
    }

    #[tokio::test]
    #[allow(deprecated)]
    async fn deprecated_put_with_ttl_puts_with_the_ttl() {
        let store = MemoryStore::new();
        store
            .put_with_ttl(
                "k",
                serde_json::json!(1),
                std::time::Duration::from_millis(1),
            )
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert_eq!(store.get("k").await.unwrap(), None);
        assert!(store
            .put_with_ttl("zero", serde_json::json!(1), std::time::Duration::ZERO)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn memory_store_put_of_a_replay_marker_drops_it_at_its_expiry() {
        let store = MemoryStore::new();
        let expires = atomic::now_ms() as u64 + 50;
        let marker = ReplayMarker::new(expires, None).to_value();
        store
            .put("marker", marker.clone(), PutOptions::default())
            .await
            .unwrap();
        // The earlier of the TTL and the marker's expiry wins.
        store
            .put(
                "marker-ttl",
                marker.clone(),
                PutOptions::with_ttl(std::time::Duration::from_secs(60)),
            )
            .await
            .unwrap();
        assert_eq!(store.get("marker").await.unwrap(), Some(marker));
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(store.get("marker").await.unwrap(), None);
        assert_eq!(store.get("marker-ttl").await.unwrap(), None);
    }

    #[tokio::test]
    async fn memory_store_survives_a_panicking_update() {
        let store = std::sync::Arc::new(MemoryStore::new());
        let panicking = store.clone();
        let result = tokio::spawn(async move {
            panicking
                .update("k", |_| -> Change<serde_json::Value> { panic!("boom") })
                .await
        })
        .await;
        assert!(result.is_err());
        store
            .put("k", serde_json::json!(1), PutOptions::default())
            .await
            .unwrap();
        assert_eq!(store.get("k").await.unwrap(), Some(serde_json::json!(1)));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn file_store_writes_with_a_read_only_lock_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("mpp-file-ro-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = FileStore::new(&dir).unwrap();
        // Another user's lock file: readable, not writable.
        let lock = dir.join(FILE_STORE_LOCK);
        std::fs::write(&lock, "").unwrap();
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o444)).unwrap();
        store
            .put("k", serde_json::json!(1), PutOptions::default())
            .await
            .unwrap();
        assert!(store
            .put_if_absent("n", serde_json::json!(1))
            .await
            .unwrap());
        assert_eq!(store.get("k").await.unwrap(), Some(serde_json::json!(1)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn file_store_reservation_expiry_counts_from_holding_the_lock() {
        let dir = std::env::temp_dir().join(format!("mpp-file-lock-wait-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = FileStore::new(&dir).unwrap();
        // Another writer holds the lock for longer than the reservation's TTL.
        let (held, wait) = std::sync::mpsc::channel();
        let lock_path = dir.join(FILE_STORE_LOCK);
        let holder = std::thread::spawn(move || {
            let lock = std::fs::File::create(lock_path).unwrap();
            lock.lock().unwrap();
            held.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(300));
            lock.unlock().unwrap();
        });
        wait.recv().unwrap();
        assert!(store
            .put_if_absent_with_ttl(
                "nonce",
                serde_json::json!(true),
                std::time::Duration::from_millis(200),
            )
            .await
            .unwrap());
        assert_eq!(
            store.get("nonce").await.unwrap(),
            Some(serde_json::json!(true)),
            "a reservation must not start out expired"
        );
        holder.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_conflict_has_mppx_message() {
        let error = atomic::update_conflict("SQL store", "k", 32);
        assert!(matches!(
            error,
            StoreError::UpdateConflict { attempts: 32, .. }
        ));
        assert_eq!(
            error.to_string(),
            "SQL store update of \"k\" conflicted 32 times."
        );
    }

    #[tokio::test]
    async fn file_store_writes_mppx_expiring_records_and_reads_plain_files() {
        let dir = std::env::temp_dir().join(format!("mpp-file-expiring-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = FileStore::new(&dir).unwrap();

        // A file written before TTL support (or by hand) reads as written.
        std::fs::write(dir.join("legacy.json"), r#"{"n": 1}"#).unwrap();
        assert_eq!(
            store.get("legacy").await.unwrap(),
            Some(serde_json::json!({"n": 1}))
        );

        // A put with a TTL stores mppx's expiring record.
        store
            .put(
                "k",
                serde_json::json!(1),
                PutOptions::with_ttl(std::time::Duration::from_secs(60)),
            )
            .await
            .unwrap();
        let raw: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("k.json")).unwrap()).unwrap();
        assert_eq!(raw["type"], "mppx:expiring");
        assert_eq!(raw["value"], 1);
        assert!(raw["expires"].as_f64().unwrap() > atomic::now_ms());

        // A record that expired reads as missing, and a claim replaces it.
        std::fs::write(
            dir.join("old.json"),
            r#"{"expires": 1, "type": "mppx:expiring", "value": true}"#,
        )
        .unwrap();
        assert_eq!(store.get("old").await.unwrap(), None);
        assert!(store
            .put_if_absent("old", serde_json::json!(2))
            .await
            .unwrap());
        assert_eq!(store.get("old").await.unwrap(), Some(serde_json::json!(2)));

        // A plain value of the record's shape is escaped and reads back as written.
        let shaped = serde_json::json!({"expires": 1, "type": "mppx:expiring", "value": 3});
        store
            .put("shaped", shaped.clone(), PutOptions::default())
            .await
            .unwrap();
        assert_eq!(store.get("shaped").await.unwrap(), Some(shaped));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn memory_store_get_put_delete() {
        let store = MemoryStore::new();

        // Missing key returns None
        assert!(store.get("missing").await.unwrap().is_none());

        // Put and get
        let value = serde_json::json!({"name": "alice", "balance": 100});
        store
            .put("user:1", value.clone(), PutOptions::default())
            .await
            .unwrap();
        assert_eq!(store.get("user:1").await.unwrap(), Some(value));

        // Delete
        store.delete("user:1").await.unwrap();
        assert!(store.get("user:1").await.unwrap().is_none());

        // Delete missing key is a no-op
        store.delete("nonexistent").await.unwrap();
    }

    #[tokio::test]
    async fn memory_store_put_if_absent() {
        let store = MemoryStore::new();

        // First reservation succeeds.
        assert!(store
            .put_if_absent("k", serde_json::json!(true))
            .await
            .unwrap());
        assert_eq!(store.get("k").await.unwrap(), Some(serde_json::json!(true)));

        // Second reservation of the same key fails and does not overwrite.
        assert!(!store
            .put_if_absent("k", serde_json::json!("other"))
            .await
            .unwrap());
        assert_eq!(store.get("k").await.unwrap(), Some(serde_json::json!(true)));
    }

    #[tokio::test]
    async fn memory_store_overwrite() {
        let store = MemoryStore::new();
        store
            .put("k", serde_json::json!("first"), PutOptions::default())
            .await
            .unwrap();
        store
            .put("k", serde_json::json!("second"), PutOptions::default())
            .await
            .unwrap();
        assert_eq!(
            store.get("k").await.unwrap(),
            Some(serde_json::json!("second"))
        );
    }

    #[tokio::test]
    async fn file_store_get_put_delete() {
        let tmp = std::env::temp_dir().join(format!("mpp_file_store_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let store = FileStore::new(&tmp).unwrap();

        // Missing key returns None
        assert!(store.get("missing").await.unwrap().is_none());

        // Put and get
        let value = serde_json::json!({"name": "bob", "items": [1, 2, 3]});
        store
            .put("data:1", value.clone(), PutOptions::default())
            .await
            .unwrap();
        assert_eq!(store.get("data:1").await.unwrap(), Some(value));

        // Delete
        store.delete("data:1").await.unwrap();
        assert!(store.get("data:1").await.unwrap().is_none());

        // Delete missing key is a no-op
        store.delete("nonexistent").await.unwrap();

        // Cleanup
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn default_put_if_absent_fails_closed() {
        // Inherited default must refuse rather than silently race.
        struct MinimalStore;
        impl Store for MinimalStore {
            fn get(
                &self,
                _key: &str,
            ) -> Pin<
                Box<dyn Future<Output = Result<Option<serde_json::Value>, StoreError>> + Send + '_>,
            > {
                Box::pin(async { Ok(None) })
            }
            fn put(
                &self,
                _key: &str,
                _value: serde_json::Value,
                _options: PutOptions,
            ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + '_>> {
                Box::pin(async { Ok(()) })
            }
            fn delete(
                &self,
                _key: &str,
            ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + '_>> {
                Box::pin(async { Ok(()) })
            }
        }

        let err = MinimalStore
            .put_if_absent("k", serde_json::json!(true))
            .await
            .unwrap_err();
        assert!(matches!(err, StoreError::AtomicUnsupported));
    }

    #[tokio::test]
    async fn memory_store_put_if_absent_sequential() {
        let store = MemoryStore::new();
        assert!(store
            .put_if_absent("k", serde_json::json!("first"))
            .await
            .unwrap());
        assert!(!store
            .put_if_absent("k", serde_json::json!("second"))
            .await
            .unwrap());
        assert_eq!(
            store.get("k").await.unwrap(),
            Some(serde_json::json!("first"))
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn memory_store_put_if_absent_concurrent_exactly_one_wins() {
        let store = std::sync::Arc::new(MemoryStore::new());
        let start = std::sync::Arc::new(tokio::sync::Barrier::new(16));
        let mut handles = Vec::new();
        for i in 0..16 {
            let store = store.clone();
            let start = start.clone();
            handles.push(tokio::spawn(async move {
                start.wait().await;
                store
                    .put_if_absent("k", serde_json::json!(i))
                    .await
                    .unwrap()
            }));
        }
        let mut winners = 0;
        for h in handles {
            if h.await.unwrap() {
                winners += 1;
            }
        }
        assert_eq!(winners, 1, "exactly one put_if_absent must win");
        assert!(store.get("k").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn file_store_put_if_absent_sequential() {
        let tmp =
            std::env::temp_dir().join(format!("mpp_file_store_pia_seq_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let store = FileStore::new(&tmp).unwrap();
        assert!(store
            .put_if_absent("k", serde_json::json!("first"))
            .await
            .unwrap());
        assert!(!store
            .put_if_absent("k", serde_json::json!("second"))
            .await
            .unwrap());
        assert_eq!(
            store.get("k").await.unwrap(),
            Some(serde_json::json!("first"))
        );
        let files: Vec<_> = std::fs::read_dir(&tmp)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name != FILE_STORE_LOCK)
            .collect();
        assert_eq!(files, ["k.json"], "temp files must not be left behind");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn file_store_put_if_absent_concurrent_exactly_one_wins() {
        let tmp =
            std::env::temp_dir().join(format!("mpp_file_store_pia_conc_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let store = std::sync::Arc::new(FileStore::new(&tmp).unwrap());
        let start = std::sync::Arc::new(tokio::sync::Barrier::new(16));
        let mut handles = Vec::new();
        for i in 0..16 {
            let store = store.clone();
            let start = start.clone();
            handles.push(tokio::spawn(async move {
                start.wait().await;
                store
                    .put_if_absent("k", serde_json::json!(i))
                    .await
                    .unwrap()
            }));
        }
        let mut winners = 0;
        for h in handles {
            if h.await.unwrap() {
                winners += 1;
            }
        }
        assert_eq!(winners, 1, "exactly one put_if_absent must win");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn file_store_overwrite() {
        let tmp = std::env::temp_dir().join(format!(
            "mpp_file_store_overwrite_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let store = FileStore::new(&tmp).unwrap();

        store
            .put("k", serde_json::json!("first"), PutOptions::default())
            .await
            .unwrap();
        store
            .put("k", serde_json::json!("second"), PutOptions::default())
            .await
            .unwrap();
        assert_eq!(
            store.get("k").await.unwrap(),
            Some(serde_json::json!("second"))
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn file_store_put_is_atomic_for_concurrent_readers() {
        let tmp =
            std::env::temp_dir().join(format!("mpp_file_store_atomic_put_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let store = std::sync::Arc::new(FileStore::new(&tmp).unwrap());

        let values = [
            serde_json::json!("a".repeat(256 * 1024)),
            serde_json::json!("b".repeat(128 * 1024)),
        ];
        store
            .put("k", values[0].clone(), PutOptions::default())
            .await
            .unwrap();

        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut readers = Vec::new();
        for _ in 0..3 {
            let store = store.clone();
            let values = values.clone();
            let done = done.clone();
            readers.push(tokio::spawn(async move {
                while !done.load(Ordering::Relaxed) {
                    match store.get("k").await {
                        Ok(Some(value)) if values.contains(&value) => {}
                        Ok(other) => panic!(
                            "read a torn value of {} bytes",
                            other.map_or(0, |v| v.to_string().len())
                        ),
                        Err(e) => panic!("read a torn value: {e}"),
                    }
                }
            }));
        }

        for i in 0..100 {
            store
                .put("k", values[i % 2].clone(), PutOptions::default())
                .await
                .unwrap();
        }
        done.store(true, Ordering::Relaxed);
        for reader in readers {
            reader.await.unwrap();
        }

        let files: Vec<_> = std::fs::read_dir(&tmp)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name != FILE_STORE_LOCK)
            .collect();
        assert_eq!(files, ["k.json"], "temp files must not be left behind");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}

#[cfg(all(test, feature = "server", feature = "tempo"))]
mod adapter_tests {
    use super::*;
    use crate::protocol::methods::tempo::session_method::deduct_from_channel;
    use crate::protocol::methods::tempo::session_method::{ChannelState, ChannelStore};
    use alloy::primitives::Address;
    use std::sync::Arc;
    use std::time::Duration;

    struct SlowMemoryStore {
        inner: MemoryStore,
        delay: Duration,
    }

    impl SlowMemoryStore {
        fn new(delay: Duration) -> Self {
            Self {
                inner: MemoryStore::new(),
                delay,
            }
        }
    }

    impl Store for SlowMemoryStore {
        fn get(
            &self,
            key: &str,
        ) -> Pin<Box<dyn Future<Output = Result<Option<serde_json::Value>, StoreError>> + Send + '_>>
        {
            let key = key.to_string();
            let delay = self.delay;
            Box::pin(async move {
                tokio::time::sleep(delay).await;
                self.inner.get(&key).await
            })
        }

        fn compare_exchange(
            &self,
            key: &str,
            expected: Option<serde_json::Value>,
            value: Option<serde_json::Value>,
        ) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + '_>> {
            self.inner.compare_exchange(key, expected, value)
        }

        fn put(
            &self,
            key: &str,
            value: serde_json::Value,
            options: PutOptions,
        ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + '_>> {
            let key = key.to_string();
            let delay = self.delay;
            Box::pin(async move {
                tokio::time::sleep(delay).await;
                self.inner.put(&key, value, options).await
            })
        }

        fn delete(
            &self,
            key: &str,
        ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + '_>> {
            let key = key.to_string();
            let delay = self.delay;
            Box::pin(async move {
                tokio::time::sleep(delay).await;
                self.inner.delete(&key).await
            })
        }
    }

    struct SynchronizedStore {
        inner: MemoryStore,
        readers: tokio::sync::Barrier,
    }

    impl Store for SynchronizedStore {
        fn get(
            &self,
            key: &str,
        ) -> Pin<Box<dyn Future<Output = Result<Option<serde_json::Value>, StoreError>> + Send + '_>>
        {
            let key = key.to_owned();
            Box::pin(async move {
                let value = self.inner.get(&key).await?;
                self.readers.wait().await;
                Ok(value)
            })
        }
        fn put(
            &self,
            key: &str,
            value: serde_json::Value,
            options: PutOptions,
        ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + '_>> {
            self.inner.put(key, value, options)
        }
        fn delete(
            &self,
            key: &str,
        ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + '_>> {
            self.inner.delete(key)
        }
        fn compare_exchange(
            &self,
            key: &str,
            expected: Option<serde_json::Value>,
            value: Option<serde_json::Value>,
        ) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + '_>> {
            self.inner.compare_exchange(key, expected, value)
        }
    }

    #[tokio::test]
    async fn independent_adapters_cannot_spend_the_same_balance() {
        let store = Arc::new(SynchronizedStore {
            inner: MemoryStore::new(),
            readers: tokio::sync::Barrier::new(2),
        });
        let mut state = test_channel_state("ch1");
        state.highest_voucher_amount = 10_000;
        store
            .inner
            .put(
                "channels:ch1",
                serde_json::to_value(state).unwrap(),
                PutOptions::default(),
            )
            .await
            .unwrap();
        let first = ChannelStoreAdapter::new(store.clone(), "channels:");
        let second = ChannelStoreAdapter::new(store.clone(), "channels:");
        let (a, b) = tokio::join!(
            deduct_from_channel(&first, "ch1", 7_000),
            deduct_from_channel(&second, "ch1", 7_000)
        );
        assert_ne!(a.is_ok(), b.is_ok());
        let saved: ChannelState =
            serde_json::from_value(store.inner.get("channels:ch1").await.unwrap().unwrap())
                .unwrap();
        assert_eq!(saved.spent, 7_000);
        assert_eq!(saved.units, 1);
    }

    #[tokio::test]
    async fn adapter_requires_native_compare_exchange() {
        let dir = std::env::temp_dir().join(format!("mpp_cas_unsupported_{}", std::process::id()));
        let adapter =
            ChannelStoreAdapter::new(Arc::new(FileStore::new(&dir).unwrap()), "channels:");
        assert!(adapter.check_writable().await.is_err());
        let result = adapter
            .update_channel("ch1", Box::new(|_| Ok(Some(test_channel_state("ch1")))))
            .await;
        assert!(result.unwrap_err().to_string().contains("atomic operation"));
        assert!(adapter.get_channel("ch1").await.unwrap().is_none());
    }

    fn test_channel_state(channel_id: &str) -> ChannelState {
        ChannelState {
            channel_id: channel_id.to_string(),
            chain_id: 42431,
            escrow_contract: Address::ZERO,
            payer: Address::ZERO,
            payee: Address::ZERO,
            token: Address::ZERO,
            settlement_route: None,
            authorized_signer: Address::ZERO,
            deposit: 1000,
            settled_on_chain: 0,
            highest_voucher_amount: 0,
            highest_voucher_signature: None,
            spent: 0,
            units: 0,
            finalized: false,
            closing: false,
            pending_close: None,
            close_requested_at: 0,
            created_at: "2025-01-01T00:00:00Z".to_string(),
            opening_commitment: None,
        }
    }

    #[tokio::test]
    async fn channel_store_adapter_get_and_update() {
        let store = Arc::new(MemoryStore::new());
        let adapter = ChannelStoreAdapter::new(store, "channels:");

        // Get missing channel
        assert!(adapter.get_channel("ch1").await.unwrap().is_none());

        // Update (insert) a channel
        let state = test_channel_state("ch1");
        let result = adapter
            .update_channel("ch1", Box::new(move |_current| Ok(Some(state))))
            .await
            .unwrap();
        assert!(result.is_some());
        assert_eq!(result.unwrap().channel_id, "ch1");

        // Get the channel back
        let fetched = adapter.get_channel("ch1").await.unwrap().unwrap();
        assert_eq!(fetched.channel_id, "ch1");
        assert_eq!(fetched.deposit, 1000);

        // Update existing channel (increment spent)
        let result = adapter
            .update_channel(
                "ch1",
                Box::new(|current| {
                    let mut s = current.unwrap();
                    s.spent = 500;
                    s.units = 10;
                    Ok(Some(s))
                }),
            )
            .await
            .unwrap();
        let updated = result.unwrap();
        assert_eq!(updated.spent, 500);
        assert_eq!(updated.units, 10);

        // Delete via update returning None
        let result = adapter
            .update_channel("ch1", Box::new(|_| Ok(None)))
            .await
            .unwrap();
        assert!(result.is_none());
        assert!(adapter.get_channel("ch1").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn channel_store_adapter_reports_store_failures_as_internal() {
        let store = Arc::new(MemoryStore::new());
        store
            .put(
                "channels:ch1",
                serde_json::json!("not a channel"),
                PutOptions::default(),
            )
            .await
            .unwrap();
        let adapter = ChannelStoreAdapter::new(store, "channels:");

        let err = adapter.get_channel("ch1").await.unwrap_err();
        assert_eq!(err.code, Some(crate::protocol::traits::ErrorCode::Internal));
        let err = adapter
            .update_channel("ch1", Box::new(Ok))
            .await
            .unwrap_err();
        assert_eq!(err.code, Some(crate::protocol::traits::ErrorCode::Internal));
    }

    #[tokio::test]
    async fn channel_store_adapter_channel_ids_are_case_insensitive() {
        let store = Arc::new(MemoryStore::new());
        let adapter = ChannelStoreAdapter::new(store.clone(), "channels:");
        let lower = format!("0x{}", "ab".repeat(32));
        let upper = format!("0x{}", "AB".repeat(32));

        let state = test_channel_state(&lower);
        adapter
            .update_channel(&upper, Box::new(move |_| Ok(Some(state))))
            .await
            .unwrap();

        // Stored under the lowercase key, reachable with either spelling.
        assert!(store
            .get(&format!("channels:{lower}"))
            .await
            .unwrap()
            .is_some());
        assert!(adapter.get_channel(&lower).await.unwrap().is_some());
        assert!(adapter.get_channel(&upper).await.unwrap().is_some());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn channel_store_adapter_same_channel_deduction_race() {
        let store = Arc::new(SlowMemoryStore::new(Duration::from_millis(25)));
        let adapter = Arc::new(ChannelStoreAdapter::new(store, "channels:"));

        let mut state = test_channel_state("ch1");
        state.highest_voucher_amount = 10_000;
        adapter
            .update_channel("ch1", Box::new(move |_| Ok(Some(state))))
            .await
            .unwrap();

        let start = Arc::new(tokio::sync::Barrier::new(3));

        let adapter1 = adapter.clone();
        let start1 = start.clone();
        let task1 = tokio::spawn(async move {
            start1.wait().await;
            deduct_from_channel(&*adapter1, "ch1", 7_000).await
        });

        let adapter2 = adapter.clone();
        let start2 = start.clone();
        let task2 = tokio::spawn(async move {
            start2.wait().await;
            deduct_from_channel(&*adapter2, "ch1", 7_000).await
        });

        // This is the original repro path: two concurrent deductions against the
        // same adapter-backed channel. Before the fix, both calls could report
        // success even though only one update was persisted.
        start.wait().await;

        let result1 = task1.await.unwrap();
        let result2 = task2.await.unwrap();
        let successes = [result1.is_ok(), result2.is_ok()]
            .into_iter()
            .filter(|ok| *ok)
            .count();
        assert_eq!(
            successes, 1,
            "the repro must not allow both concurrent deductions to succeed"
        );

        let error = result1.err().or_else(|| result2.err()).unwrap();
        assert!(
            error.to_string().contains("available 3000"),
            "expected insufficient balance after the first deduction, got: {error}"
        );

        let stored = adapter.get_channel("ch1").await.unwrap().unwrap();
        assert_eq!(stored.spent, 7_000);
        assert_eq!(stored.units, 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn channel_store_adapter_serializes_same_channel_update_channel_calls() {
        let store = Arc::new(SlowMemoryStore::new(Duration::from_millis(25)));
        let adapter = Arc::new(ChannelStoreAdapter::new(store, "channels:"));

        let state = test_channel_state("ch1");
        adapter
            .update_channel("ch1", Box::new(move |_| Ok(Some(state))))
            .await
            .unwrap();

        let start = Arc::new(tokio::sync::Barrier::new(3));

        let adapter1 = adapter.clone();
        let start1 = start.clone();
        let task1 = tokio::spawn(async move {
            start1.wait().await;
            adapter1
                .update_channel(
                    "ch1",
                    Box::new(|current| {
                        let mut state = current.unwrap();
                        state.spent += 1;
                        state.units += 1;
                        Ok(Some(state))
                    }),
                )
                .await
        });

        let adapter2 = adapter.clone();
        let start2 = start.clone();
        let task2 = tokio::spawn(async move {
            start2.wait().await;
            adapter2
                .update_channel(
                    "ch1",
                    Box::new(|current| {
                        let mut state = current.unwrap();
                        state.spent += 1;
                        state.units += 1;
                        Ok(Some(state))
                    }),
                )
                .await
        });

        start.wait().await;

        let result1 = task1.await.unwrap().unwrap().unwrap();
        let result2 = task2.await.unwrap().unwrap().unwrap();
        let mut returned_spent = [result1.spent, result2.spent];
        returned_spent.sort_unstable();
        assert_eq!(returned_spent, [1, 2]);

        let stored = adapter.get_channel("ch1").await.unwrap().unwrap();
        assert_eq!(stored.spent, 2);
        assert_eq!(stored.units, 2);
    }

    #[tokio::test]
    async fn channel_store_adapter_evicts_lock_on_channel_delete() {
        let store = Arc::new(MemoryStore::new());
        let adapter = ChannelStoreAdapter::new(store, "channels:");

        // Create channels
        for id in ["ch1", "ch2", "ch3"] {
            let state = test_channel_state(id);
            adapter
                .update_channel(id, Box::new(move |_| Ok(Some(state))))
                .await
                .unwrap();
        }
        assert_eq!(adapter.channel_locks.lock().unwrap().len(), 3);

        // Delete ch2 via update returning None
        adapter
            .update_channel("ch2", Box::new(|_| Ok(None)))
            .await
            .unwrap();

        // Lock entry for ch2 should be evicted
        let locks = adapter.channel_locks.lock().unwrap();
        assert_eq!(locks.len(), 2);
        assert!(!locks.contains_key("channels:ch2"));
        assert!(locks.contains_key("channels:ch1"));
        assert!(locks.contains_key("channels:ch3"));
    }
}
