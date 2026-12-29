//! Pluggable key-value store abstraction, with the same interface as mppx's `Store`.
//!
//! - [`Store`]: `get`, `put` (with an optional TTL in [`PutOptions`], mppx's `ttlMs`)
//!   and `delete`, modeled after Cloudflare KV. Implementations handle serialization.
//! - [`AtomicStore`]: the optional atomic capability. [`AtomicStoreExt::update`] reads a
//!   key, passes its value to a function and performs the [`Change`] it returns
//!   (`Noop`, `Set` or `Delete`, each with a result for the caller).
//! - [`try_claim`] and [`release_claim`]: replay claims built on `update`, as mppx's
//!   `Store.tryClaim` and `Store.releaseClaim`.
//! - [`ReplayLedger`]: the one ledger of replay claims the server methods record in a store,
//!   with an owner, an expiry and an explicit unknown outcome that keeps a claim for recovery.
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

mod ledger;
pub use ledger::{ClaimOutcome, ClaimState, LedgerRecord, Namespace, ReplayLedger};

#[cfg(feature = "sql-store")]
mod sql;
#[cfg(feature = "sql-store")]
pub use sql::{SqlDialect, SqlDriver, SqlParam, SqlStore};

#[cfg(test)]
mod contract;

/// The `expires` of a replay claim or record that never expires: the largest valid
/// JavaScript `Date`, as mppx's `never`.
pub(crate) const NEVER_EXPIRES: u64 = 8_640_000_000_000_000;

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

    fn remove(&mut self, key: &str) {
        if let Some((_, Some(deadline))) = self.values.remove(key) {
            self.expirations.remove(&(deadline, key.to_owned()));
        }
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
        let raw = serialize_readable(value)?;
        let ttl_deadline = ttl
            .map(|ttl| {
                std::time::SystemTime::now()
                    .checked_add(ttl)
                    .ok_or_else(|| {
                        StoreError::Internal("value lifetime exceeds clock range".into())
                    })
            })
            .transpose()?;
        // A marker that never expires (`NEVER_EXPIRES`, or an expiry past the clock's
        // range) takes no expiry slot.
        let marker_deadline = ReplayMarker::from_value(value)
            .filter(|marker| marker.expires < NEVER_EXPIRES)
            .and_then(|marker| {
                std::time::UNIX_EPOCH.checked_add(Duration::from_millis(marker.expires))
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

/// The JSON text of `value`. Fails for a value that would not read back, such as one
/// nested past serde_json's recursion limit or holding a key serde_json reserves.
fn serialize_readable(value: &serde_json::Value) -> Result<String, StoreError> {
    let invalid = |e: serde_json::Error| StoreError::Serialization(e.to_string());
    let raw = serde_json::to_string(value).map_err(invalid)?;
    serde_json::from_str::<serde_json::Value>(&raw).map_err(invalid)?;
    Ok(raw)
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
}

impl AtomicStore for MemoryStore {
    /// Runs `f` once, under the store's lock, so updates never conflict. A replay
    /// marker written by `f` (as [`try_claim`] writes) is dropped at its expiry, as
    /// mppx's `Store.memory()` does.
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
/// [`AtomicStoreExt::update`] is atomic across threads and processes sharing it. A value
/// without an expiry is stored as its plain JSON, as before TTL support. A value put with
/// a TTL, or a replay marker, is stored after a header holding its expiry,
/// `{"expires": <Unix ms>, "type": "mppx:expiring"}`, and reads as missing once it
/// expires. Only a file holding two JSON documents has a header, so no plain value is
/// ever read as one.
pub struct FileStore {
    dir: std::path::PathBuf,
    /// This process's writers to [`dir`](Self::dir), shared by every handle on it.
    writers: std::sync::Arc<std::sync::Mutex<()>>,
}

/// Name of the lock file [`FileStore`] takes for writes. Key files end in `.json`, so
/// no key maps to it.
const FILE_STORE_LOCK: &str = ".mpp-store.lock";

/// The mutex serializing this process's [`FileStore`] writers to `dir`. On some
/// platforms (Solaris) `File::lock` is a record lock held by the whole process, which
/// doesn't exclude the process's other threads. Each directory has its own, so a
/// contended directory never holds up writes to another.
fn file_store_writers(dir: &std::path::Path) -> std::sync::Arc<std::sync::Mutex<()>> {
    type Writers =
        std::collections::HashMap<std::path::PathBuf, std::sync::Arc<std::sync::Mutex<()>>>;
    static WRITERS: std::sync::OnceLock<std::sync::Mutex<Writers>> = std::sync::OnceLock::new();
    WRITERS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .entry(dir.to_path_buf())
        .or_default()
        .clone()
}

/// The contents of a [`FileStore`] key file.
struct FileRecord {
    value: serde_json::Value,
    /// When the value expires, in Unix milliseconds; `None` for a file without a header.
    expires: Option<f64>,
}

impl FileRecord {
    /// The record for `value`, expiring at the earlier of `ttl_expires` and, for a replay
    /// marker, the marker's own expiry, as [`MemoryStore`] drops values.
    fn new(value: serde_json::Value, ttl_expires: Option<u64>) -> Self {
        let marker_expires = ReplayMarker::from_value(&value).map(|marker| marker.expires);
        let expires = match (ttl_expires, marker_expires) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        Self {
            value,
            expires: expires.map(|expires| expires as f64),
        }
    }

    fn is_live(&self) -> bool {
        self.expires
            .is_none_or(|expires| expires > atomic::now_ms())
    }

    /// Parses a key file: one JSON document is a plain value; two are a header and a value.
    fn parse(raw: &str) -> Result<Self, StoreError> {
        let invalid = |message: &str| StoreError::Serialization(message.to_owned());
        let mut documents =
            serde_json::Deserializer::from_str(raw).into_iter::<serde_json::Value>();
        let mut next = || {
            documents
                .next()
                .transpose()
                .map_err(|e| StoreError::Serialization(e.to_string()))
        };
        let first = next()?.ok_or_else(|| invalid("empty store file"))?;
        let Some(value) = next()? else {
            return Ok(Self {
                value: first,
                expires: None,
            });
        };
        if next()?.is_some() {
            return Err(invalid("store file holds more than a header and a value"));
        }
        let expires = first
            .as_object()
            .filter(|header| {
                header.get("type").and_then(serde_json::Value::as_str) == Some("mppx:expiring")
            })
            .and_then(|header| header.get("expires")?.as_f64())
            .ok_or_else(|| invalid("store file has an invalid header"))?;
        Ok(Self {
            value,
            expires: Some(expires),
        })
    }

    /// The file contents for this record. Fails for a value that would not read back,
    /// such as one nested past serde_json's recursion limit.
    fn serialize(&self) -> Result<String, StoreError> {
        let value = serde_json::to_string_pretty(&self.value)
            .map_err(|e| StoreError::Serialization(e.to_string()))?;
        let contents = match self.expires {
            None => value,
            Some(expires) => {
                let header =
                    serde_json::json!({"expires": expires as u64, "type": "mppx:expiring"});
                format!("{header}\n{value}")
            }
        };
        Self::parse(&contents)?;
        Ok(contents)
    }
}

impl FileStore {
    /// Create a new FileStore that persists data in the given directory.
    ///
    /// Creates the directory if it does not exist.
    pub fn new(dir: impl Into<std::path::PathBuf>) -> Result<Self, StoreError> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)
            .map_err(|e| StoreError::Internal(format!("Failed to create store dir: {}", e)))?;
        // Handles opened through different paths to one directory share its writers.
        let writers =
            file_store_writers(&std::fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone()));
        Ok(Self { dir, writers })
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

    /// Runs `f` holding the directory's exclusive write lock, released when `f` returns
    /// (or the process exits). Keep `f` to a few metadata operations: other writers wait.
    fn locked<T>(&self, f: impl FnOnce() -> Result<T, StoreError>) -> Result<T, StoreError> {
        let _writers = self
            .writers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let path = self.dir.join(FILE_STORE_LOCK);
        // Open for writing where permitted: NFS emulates the lock with a POSIX write lock,
        // which needs a writable descriptor. A lock file another user created opens
        // read-only, which local file systems accept, so shared directories keep working.
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .or_else(|e| match e.kind() {
                std::io::ErrorKind::PermissionDenied => std::fs::File::open(&path),
                _ => Err(e),
            })
            .map_err(|e| StoreError::Internal(format!("Failed to open store lock: {e}")))?;
        lock.lock()
            .map_err(|e| StoreError::Internal(format!("Failed to lock store: {e}")))?;
        let result = f();
        let _ = lock.unlock();
        result
    }

    /// The record at `path`, expired or not.
    fn read_record(path: &std::path::Path) -> Result<Option<FileRecord>, StoreError> {
        match std::fs::read_to_string(path) {
            Ok(raw) => FileRecord::parse(&raw).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(StoreError::Internal(e.to_string())),
        }
    }

    /// The live value at `path`: `None` when missing or expired.
    fn read_live(path: &std::path::Path) -> Result<Option<serde_json::Value>, StoreError> {
        Ok(Self::read_record(path)?
            .filter(FileRecord::is_live)
            .map(|record| record.value))
    }

    /// Writes `contents` to a new temp file beside `path`, flushes it to disk and returns the
    /// temp file's path.
    fn stage(path: &std::path::Path, contents: &str) -> Result<std::path::PathBuf, StoreError> {
        let tmp_path = Self::tmp_path(path);
        let result = (|| {
            let mut f = std::fs::File::create(&tmp_path)?;
            f.write_all(contents.as_bytes())?;
            // Flush before the file is linked or renamed into place, so a crash cannot
            // leave the key pointing at an empty or partial record.
            f.sync_all()?;
            Ok::<(), std::io::Error>(())
        })();
        match result {
            Ok(()) => Ok(tmp_path),
            Err(e) => {
                let _ = std::fs::remove_file(&tmp_path);
                Err(StoreError::Internal(e.to_string()))
            }
        }
    }

    /// Renames the staged file over `path`. Readers see either the old or the new value,
    /// never a truncated one, and a failed write leaves the old value in place.
    fn replace(staged: &std::path::Path, path: &std::path::Path) -> Result<(), StoreError> {
        std::fs::rename(staged, path).map_err(|e| {
            let _ = std::fs::remove_file(staged);
            StoreError::Internal(e.to_string())
        })
    }

    /// Hard-links the staged file at `path` unless a file is there, then removes the
    /// staged file. Returns `false` when the key is taken, also by a writer that predates
    /// the lock. The key path never points at a partially written file.
    fn link(staged: &std::path::Path, path: &std::path::Path) -> Result<bool, StoreError> {
        let result = std::fs::hard_link(staged, path);
        let _ = std::fs::remove_file(staged);
        match result {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(StoreError::Internal(e.to_string())),
        }
    }

    fn remove(path: &std::path::Path) -> Result<(), StoreError> {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(StoreError::Internal(e.to_string())),
        }
    }
}

/// Unix milliseconds `ttl` from now for an expiring record, rounded up so the value lives
/// at least `ttl`.
fn expires_after(ttl: Duration) -> u64 {
    // The cast saturates for a `ttl` past the clock's range.
    (atomic::now_ms() + ttl.as_secs_f64() * 1000.0).ceil() as u64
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

    /// Stores a value with a `ttl`, or a replay marker, after a header holding its
    /// expiry, and any other value as its plain JSON. The file is written before taking
    /// the lock; a `ttl` that ran out while waiting for the lock is counted again from
    /// then, so the value never starts out expired.
    fn put(
        &self,
        key: &str,
        value: serde_json::Value,
        options: PutOptions,
    ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + '_>> {
        let path = self.key_path(key);
        Box::pin(async move {
            let ttl = validate_ttl(options)?;
            let record = FileRecord::new(value, ttl.map(expires_after));
            let staged = Self::stage(&path, &record.serialize()?)?;
            let result = self.locked(|| {
                if ttl.is_none() || record.is_live() {
                    return Self::replace(&staged, &path);
                }
                let fresh = FileRecord::new(record.value.clone(), ttl.map(expires_after));
                let restaged = Self::stage(&path, &fresh.serialize()?)?;
                Self::replace(&restaged, &path)
            });
            // Gone after a successful rename; left behind by a failed or repeated one.
            let _ = std::fs::remove_file(&staged);
            result
        })
    }

    fn delete(
        &self,
        key: &str,
    ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + '_>> {
        let path = self.key_path(key);
        Box::pin(async move { self.locked(|| Self::remove(&path)) })
    }
}

impl AtomicStore for FileStore {
    /// Runs `f` holding the directory's write lock, so updates never conflict. When the
    /// value `f` saw expires while it runs, `f` runs again on the key as it is then, so
    /// no reader sees an expired value come back.
    fn update_raw<'a>(
        &'a self,
        key: &'a str,
        f: &'a mut UpdateFn<'a>,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let path = self.key_path(key);
        Box::pin(async move {
            loop {
                let done = self.locked(|| {
                    let existing = Self::read_record(&path)?;
                    let live = existing.as_ref().filter(|record| record.is_live());
                    let read_expires = live.and_then(|record| record.expires);
                    let change = f(live.map(|record| record.value.clone()));
                    if read_expires.is_some_and(|expires| expires <= atomic::now_ms()) {
                        return Ok(false);
                    }
                    match change {
                        Change::Noop { .. } => Ok(true),
                        Change::Delete { .. } => Self::remove(&path).map(|()| true),
                        Change::Set { value, .. } => {
                            let record = FileRecord::new(value, None);
                            let staged = Self::stage(&path, &record.serialize()?)?;
                            if existing.is_some() {
                                Self::replace(&staged, &path).map(|()| true)
                            } else {
                                // Linked rather than renamed, so a key that a writer predating
                                // the lock created meanwhile isn't replaced: read it again.
                                Self::link(&staged, &path)
                            }
                        }
                    }
                })?;
                if done {
                    return Ok(());
                }
            }
        })
    }
}

// ==================== ChannelStoreAdapter ====================

/// Adapter that implements `ChannelStore` on an [`AtomicStore`].
///
/// Local locks reduce contention; each update commits with
/// [`AtomicStoreExt::update`], only if the channel still holds the state the
/// updater saw. A conflict returns an error before authorizing delivery; the
/// caller may retry its operation against fresh state.
#[cfg(all(feature = "server", feature = "tempo"))]
pub struct ChannelStoreAdapter {
    store: std::sync::Arc<dyn AtomicStore>,
    prefix: String,
    channel_locks:
        std::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<tokio::sync::Mutex<()>>>>,
}

#[cfg(all(feature = "server", feature = "tempo"))]
impl ChannelStoreAdapter {
    /// Create a new adapter with the given store and key prefix.
    pub fn new(store: std::sync::Arc<dyn AtomicStore>, prefix: impl Into<String>) -> Self {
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
                .update(&key, |_| Change::noop(()))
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
            // Commit only if the channel still holds the state the updater saw.
            let committed = self
                .store
                .update(&key, move |stored| {
                    if stored != current_value {
                        return Change::noop(false);
                    }
                    match &value {
                        Some(value) => Change::set(value.clone(), true),
                        None => Change::delete(true),
                    }
                })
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
    async fn ttl_values_expire_without_evicting_live_or_permanent_entries() {
        use std::time::{Duration, SystemTime};
        let store = MemoryStore::with_expiring_capacity(2);
        let ttl = |secs| PutOptions::with_ttl(Duration::from_secs(secs));
        store
            .put("permanent", serde_json::json!(1), PutOptions::default())
            .await
            .unwrap();
        store
            .put("soon", serde_json::json!(true), ttl(10))
            .await
            .unwrap();
        store
            .put("live", serde_json::json!(true), ttl(100))
            .await
            .unwrap();
        assert!(store
            .put("overflow", serde_json::json!(true), ttl(10))
            .await
            .is_err());
        // A claim that never expires takes no expiry slot.
        assert!(try_claim(&store, "forever", NEVER_EXPIRES, None)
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
        assert!(store.get("forever").await.unwrap().is_some());
        store
            .put("new", serde_json::json!(true), ttl(10))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn ttl_replacement_and_delete_remove_expiry_index_entries() {
        use std::time::{Duration, SystemTime};
        let store = MemoryStore::new();
        for key in ["replaced", "deleted"] {
            store
                .put(
                    key,
                    serde_json::json!(true),
                    PutOptions::with_ttl(Duration::from_secs(10)),
                )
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
    async fn claims_are_atomic_and_expired_claims_are_reclaimed() {
        use std::time::{Duration, SystemTime};
        let store = std::sync::Arc::new(MemoryStore::new());
        let expires = atomic::now_ms() as u64 + 10_000;
        let mut tasks = Vec::new();
        for _ in 0..32 {
            let store = store.clone();
            tasks.push(tokio::spawn(async move {
                try_claim(&*store, "same", expires, None).await.unwrap()
            }));
        }
        let mut successes = 0;
        for task in tasks {
            successes += usize::from(task.await.unwrap());
        }
        assert_eq!(successes, 1);
        for i in 0..1000 {
            assert!(try_claim(&*store, &format!("proof-{i}"), expires, None)
                .await
                .unwrap());
        }
        let mut data = store.data.lock().unwrap();
        data.expire(SystemTime::now() + Duration::from_secs(20));
        assert!(data.values.is_empty());
        assert!(data.expirations.is_empty());
    }

    #[tokio::test]
    async fn put_with_a_ttl_expires_and_a_later_put_replaces_the_expiry() {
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
        // A live value blocks a claim; an expired one does not.
        let expires = atomic::now_ms() as u64 + 60_000;
        assert!(!try_claim(&store, "k", expires, None).await.unwrap());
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
        assert!(try_claim(&store, "k", expires, None).await.unwrap());
    }

    #[tokio::test]
    async fn put_rejects_a_zero_ttl() {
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
        let dir = fresh_dir("mpp-file-ro-lock");
        let store = FileStore::new(&dir).unwrap();
        // Another user's lock file: readable, not writable.
        let lock = dir.join(FILE_STORE_LOCK);
        std::fs::write(&lock, "").unwrap();
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o444)).unwrap();
        store
            .put("k", serde_json::json!(1), PutOptions::default())
            .await
            .unwrap();
        let expires = atomic::now_ms() as u64 + 60_000;
        assert!(try_claim(&store, "n", expires, None).await.unwrap());
        assert_eq!(store.get("k").await.unwrap(), Some(serde_json::json!(1)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn file_store_ttl_value_never_starts_out_expired_after_waiting_for_the_lock() {
        let dir = fresh_dir("mpp-file-lock-wait");
        let store = FileStore::new(&dir).unwrap();
        // Another writer holds the lock for longer than the value's TTL.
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
        store
            .put(
                "nonce",
                serde_json::json!(true),
                PutOptions::with_ttl(std::time::Duration::from_millis(200)),
            )
            .await
            .unwrap();
        assert_eq!(
            store.get("nonce").await.unwrap(),
            Some(serde_json::json!(true)),
            "a value must not start out expired"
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

    /// A new directory for one test, never one an earlier run (or another user) left.
    fn fresh_dir(name: &str) -> std::path::PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "{name}-{}-{}-{}",
            std::process::id(),
            atomic::now_ms() as u64,
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn file_store_writes_expiring_values_after_a_header_and_reads_plain_files() {
        let dir = fresh_dir("mpp-file-expiring");
        let store = FileStore::new(&dir).unwrap();

        // A file written before TTL support (or by hand) reads as written, even one
        // shaped like mppx's expiring record.
        std::fs::write(dir.join("legacy.json"), r#"{"n": 1}"#).unwrap();
        assert_eq!(
            store.get("legacy").await.unwrap(),
            Some(serde_json::json!({"n": 1}))
        );
        let shaped = serde_json::json!({"expires": 1, "type": "mppx:expiring", "value": 3});
        std::fs::write(dir.join("shaped-legacy.json"), shaped.to_string()).unwrap();
        assert_eq!(
            store.get("shaped-legacy").await.unwrap(),
            Some(shaped.clone())
        );
        let expires = atomic::now_ms() as u64 + 60_000;
        assert!(!try_claim(&store, "shaped-legacy", expires, None)
            .await
            .unwrap());

        // A plain value of that shape is written and read back as is.
        store
            .put("shaped", shaped.clone(), PutOptions::default())
            .await
            .unwrap();
        assert_eq!(store.get("shaped").await.unwrap(), Some(shaped.clone()));
        assert_eq!(
            std::fs::read_to_string(dir.join("shaped.json"))
                .unwrap()
                .parse::<serde_json::Value>()
                .unwrap(),
            shaped
        );

        // A put with a TTL writes a header with the expiry, then the value.
        store
            .put(
                "k",
                serde_json::json!(1),
                PutOptions::with_ttl(std::time::Duration::from_secs(60)),
            )
            .await
            .unwrap();
        let raw = std::fs::read_to_string(dir.join("k.json")).unwrap();
        let (header, value) = raw.split_once('\n').unwrap();
        let header: serde_json::Value = serde_json::from_str(header).unwrap();
        assert_eq!(header["type"], "mppx:expiring");
        assert!(header["expires"].as_f64().unwrap() > atomic::now_ms());
        assert_eq!(value.trim(), "1");
        assert_eq!(store.get("k").await.unwrap(), Some(serde_json::json!(1)));

        // A record that expired reads as missing, and a claim replaces it.
        std::fs::write(
            dir.join("old.json"),
            "{\"expires\": 1, \"type\": \"mppx:expiring\"}\ntrue",
        )
        .unwrap();
        assert_eq!(store.get("old").await.unwrap(), None);
        assert!(try_claim(&store, "old", expires, None).await.unwrap());
        assert_eq!(
            store.get("old").await.unwrap(),
            Some(ReplayMarker::new(expires, None).to_value())
        );

        // A file that can't be read holds its key: a claim fails rather than replace it.
        std::fs::write(dir.join("corrupt.json"), "{").unwrap();
        assert!(store.get("corrupt").await.is_err());
        assert!(try_claim(&store, "corrupt", expires, None).await.is_err());
        assert_eq!(
            std::fs::read_to_string(dir.join("corrupt.json")).unwrap(),
            "{"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn file_store_reads_back_deeply_nested_values_put_with_a_ttl() {
        let dir = fresh_dir("mpp-file-nested");
        let store = FileStore::new(&dir).unwrap();
        // 127 levels: the deepest value serde_json parses.
        let raw = format!("{}1{}", "[".repeat(126), "]".repeat(126));
        let nested: serde_json::Value = serde_json::from_str(&raw).unwrap();
        store
            .put(
                "nested",
                nested.clone(),
                PutOptions::with_ttl(std::time::Duration::from_secs(60)),
            )
            .await
            .unwrap();
        assert_eq!(store.get("nested").await.unwrap(), Some(nested));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn file_store_drops_a_replay_marker_at_its_expiry() {
        let dir = fresh_dir("mpp-file-marker");
        let store = FileStore::new(&dir).unwrap();
        let expires = atomic::now_ms() as u64 + 150;
        assert!(try_claim(&store, "claim", expires, Some("a"))
            .await
            .unwrap());
        assert!(store.get("claim").await.unwrap().is_some());
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        assert_eq!(store.get("claim").await.unwrap(), None);
        assert!(try_claim(&store, "claim", expires + 60_000, None)
            .await
            .unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Replay keys written by released versions' `put_if_absent` (a plain `true`, or any
    /// other value that isn't a replay marker) count as claimed forever.
    async fn assert_legacy_replay_records_block<S: AtomicStore>(store: &S) {
        let expires = atomic::now_ms() as u64 + 60_000;
        for (key, value) in [
            ("legacy-true", serde_json::json!(true)),
            (
                "legacy-object",
                serde_json::json!({"challengeId": "c", "expires": 1}),
            ),
        ] {
            store
                .put(key, value.clone(), PutOptions::default())
                .await
                .unwrap();
            assert!(
                !try_claim(store, key, expires, None).await.unwrap(),
                "{key} must stay claimed"
            );
            release_claim(store, key, "anyone").await.unwrap();
            assert_eq!(store.get(key).await.unwrap(), Some(value));
        }
    }

    #[tokio::test]
    async fn memory_store_legacy_replay_records_block_claims() {
        assert_legacy_replay_records_block(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn file_store_legacy_replay_records_block_claims() {
        let dir = fresh_dir("mpp-file-legacy");
        let store = FileStore::new(&dir).unwrap();
        assert_legacy_replay_records_block(&store).await;
        // A file exactly as mpp-rs 0.26's `put_if_absent` wrote it (pretty JSON).
        std::fs::write(dir.join("mpp_charge_0xabc.json"), "true").unwrap();
        let expires = atomic::now_ms() as u64 + 60_000;
        assert!(!try_claim(&store, "mpp:charge:0xabc", expires, None)
            .await
            .unwrap());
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

    impl AtomicStore for SlowMemoryStore {
        fn update_raw<'a>(
            &'a self,
            key: &'a str,
            f: &'a mut UpdateFn<'a>,
        ) -> BoxFuture<'a, Result<(), StoreError>> {
            self.inner.update_raw(key, f)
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
    }

    impl AtomicStore for SynchronizedStore {
        fn update_raw<'a>(
            &'a self,
            key: &'a str,
            f: &'a mut UpdateFn<'a>,
        ) -> BoxFuture<'a, Result<(), StoreError>> {
            self.inner.update_raw(key, f)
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
    async fn channel_store_adapter_works_on_file_store() {
        let dir = std::env::temp_dir().join(format!("mpp_adapter_file_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let adapter =
            ChannelStoreAdapter::new(Arc::new(FileStore::new(&dir).unwrap()), "channels:");
        adapter.check_writable().await.unwrap();
        adapter
            .update_channel("ch1", Box::new(|_| Ok(Some(test_channel_state("ch1")))))
            .await
            .unwrap();
        assert_eq!(
            adapter
                .get_channel("ch1")
                .await
                .unwrap()
                .unwrap()
                .channel_id,
            "ch1"
        );
        let _ = std::fs::remove_dir_all(&dir);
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
