//! Atomic read-modify-write and replay claims, as mppx's `AtomicStore`,
//! `Store.tryClaim` and `Store.releaseClaim`.

use std::future::Future;
use std::pin::Pin;

use serde_json::Value;

use super::{Store, StoreError};

/// A boxed, `Send` future, as the [`Store`] traits return.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Attempts an [`AtomicStoreExt::update`] makes on a backend that commits with
/// compare-and-swap before it fails with an update conflict, as mppx's default
/// `maxAttempts`.
pub const DEFAULT_MAX_UPDATE_ATTEMPTS: usize = 32;

/// The outcome of an [`AtomicStoreExt::update`] callback, as mppx's `Store.Change`.
///
/// Every variant carries a `result` that `update` returns to its caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change<V, R = ()> {
    /// Leave the stored value unchanged.
    Noop { result: R },
    /// Write `value` for the key, replacing any value and its expiry.
    Set { value: V, result: R },
    /// Remove the key.
    Delete { result: R },
}

impl<V, R> Change<V, R> {
    /// Leaves the stored value unchanged and returns `result`.
    pub fn noop(result: R) -> Self {
        Self::Noop { result }
    }

    /// Writes `value` and returns `result`.
    pub fn set(value: V, result: R) -> Self {
        Self::Set { value, result }
    }

    /// Removes the key and returns `result`.
    pub fn delete(result: R) -> Self {
        Self::Delete { result }
    }

    /// The result returned to the caller of `update`.
    pub fn result(&self) -> &R {
        match self {
            Self::Noop { result } | Self::Set { result, .. } | Self::Delete { result } => result,
        }
    }

    /// Splits the change into the write to perform and its result.
    pub fn into_parts(self) -> (Change<V>, R) {
        match self {
            Self::Noop { result } => (Change::Noop { result: () }, result),
            Self::Set { value, result } => (Change::Set { value, result: () }, result),
            Self::Delete { result } => (Change::Delete { result: () }, result),
        }
    }
}

/// The callback of [`AtomicStore::update_raw`]: the current value (`None` when
/// missing or expired) to the write to perform.
pub type UpdateFn<'a> = dyn FnMut(Option<Value>) -> Change<Value> + Send + 'a;

/// A [`Store`] with atomic read-modify-write of a single key, as mppx's `AtomicStore`.
///
/// Call [`AtomicStoreExt::update`], which every `AtomicStore` has, and
/// [`try_claim`]/[`release_claim`] for replay keys. Implementors provide
/// [`update_raw`](Self::update_raw), the object-safe form of `update`, so the
/// trait works as `Arc<dyn AtomicStore>`. It is a separate trait so custom
/// [`Store`]s without atomic support keep compiling.
///
/// [`MemoryStore`](super::MemoryStore), [`FileStore`](super::FileStore) and
/// `SqlStore` implement it.
pub trait AtomicStore: Store {
    /// Atomically reads `key`, passes its value (`None` when missing or expired) to
    /// `f` and performs the [`Change`] it returns.
    ///
    /// Backends that commit with compare-and-swap call `f` again on a conflict, after
    /// a jittered backoff, and fail with [`StoreError::UpdateConflict`] after
    /// [`DEFAULT_MAX_UPDATE_ATTEMPTS`] attempts. A `Set` replaces any expiry the key had.
    fn update_raw<'a>(
        &'a self,
        key: &'a str,
        f: &'a mut UpdateFn<'a>,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Records first use of the replay key `key` until `expires` (Unix milliseconds),
    /// the hook behind [`try_claim`]: call that function rather than this method.
    ///
    /// The default writes a [`ReplayMarker`] with [`update`](AtomicStoreExt::update).
    /// Override it only with a single-operation primitive of the backend, and then
    /// override [`release_claim`](Self::release_claim) too, as mppx requires of
    /// stores with their own `tryClaim`.
    fn try_claim<'a>(
        &'a self,
        key: &'a str,
        expires: u64,
        owner: Option<&'a str>,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let claimed = self
                .update(key, move |current| {
                    let now = now_ms();
                    if expires as f64 <= now {
                        return Change::noop(false);
                    }
                    if let Some(current) = current {
                        match ReplayMarker::from_value(&current) {
                            Some(marker) if (marker.expires as f64) <= now => {}
                            _ => return Change::noop(false),
                        }
                    }
                    Change::set(ReplayMarker::new(expires, owner).to_value(), true)
                })
                .await?;
            Ok(claimed && expires as f64 > now_ms())
        })
    }

    /// Deletes the replay claim at `key` only while it belongs to `owner`, the hook
    /// behind [`release_claim`]: call that function rather than this method.
    fn release_claim<'a>(
        &'a self,
        key: &'a str,
        owner: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            self.update(key, move |current| {
                let owned = current
                    .as_ref()
                    .and_then(ReplayMarker::from_value)
                    .is_some_and(|marker| marker.owner.as_deref() == Some(owner));
                if owned {
                    Change::delete(())
                } else {
                    Change::noop(())
                }
            })
            .await
        })
    }
}

/// [`update`](Self::update) for every [`AtomicStore`], including `dyn AtomicStore`.
pub trait AtomicStoreExt: AtomicStore {
    /// Atomic read-modify-write of `key`, as mppx's `AtomicStore.update`.
    ///
    /// `f` receives the current value (`None` when missing or expired) and returns a
    /// [`Change`]; `update` performs it and returns the change's result. `f` may run
    /// more than once, so it must be free of side effects. Fails with
    /// [`StoreError::UpdateConflict`] when other writers win [`DEFAULT_MAX_UPDATE_ATTEMPTS`]
    /// times in a row.
    ///
    /// ```
    /// use mpp::store::{AtomicStoreExt, Change, MemoryStore};
    ///
    /// # async fn run() -> Result<(), mpp::StoreError> {
    /// let store = MemoryStore::new();
    /// let count = store
    ///     .update("count", |current| {
    ///         let next = current.and_then(|v| v.as_u64()).unwrap_or(0) + 1;
    ///         Change::set(next.into(), next)
    ///     })
    ///     .await?;
    /// assert_eq!(count, 1);
    /// # Ok(())
    /// # }
    /// ```
    fn update<'a, R, F>(
        &'a self,
        key: &'a str,
        f: F,
    ) -> impl Future<Output = Result<R, StoreError>> + Send + 'a
    where
        R: Send + 'a,
        F: FnMut(Option<Value>) -> Change<Value, R> + Send + 'a;
}

impl<S: AtomicStore + ?Sized> AtomicStoreExt for S {
    async fn update<'a, R, F>(&'a self, key: &'a str, mut f: F) -> Result<R, StoreError>
    where
        R: Send + 'a,
        F: FnMut(Option<Value>) -> Change<Value, R> + Send + 'a,
    {
        let mut result = None;
        {
            let mut erased = |current: Option<Value>| {
                let (change, value) = f(current).into_parts();
                result = Some(value);
                change
            };
            self.update_raw(key, &mut erased).await?;
        }
        result.ok_or_else(|| {
            StoreError::Internal(format!(
                "Store update of \"{key}\" finished without calling its function."
            ))
        })
    }
}

/// The value [`try_claim`] writes for a replay key, as mppx's `Store.ReplayMarker`:
/// `{"expires": <Unix ms>, "owner"?: <owner>, "type": "mppx:replay"}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayMarker {
    /// When the claim expires, in Unix milliseconds.
    pub expires: u64,
    /// The attempt permitted to release the claim with [`release_claim`].
    pub owner: Option<String>,
}

impl ReplayMarker {
    /// The `type` of a replay marker.
    pub const TYPE: &'static str = "mppx:replay";

    /// A marker that expires at `expires` (Unix milliseconds), optionally owned.
    pub fn new(expires: u64, owner: Option<&str>) -> Self {
        Self {
            expires,
            owner: owner.map(str::to_owned),
        }
    }

    /// Parses a stored value as a replay marker.
    pub fn from_value(value: &Value) -> Option<Self> {
        let object = value.as_object()?;
        if object.get("type")?.as_str()? != Self::TYPE {
            return None;
        }
        let expires = object.get("expires")?.as_f64()?;
        Some(Self {
            // Saturates: a marker from another writer may hold a fractional or huge expiry.
            expires: expires.max(0.0) as u64,
            owner: object
                .get("owner")
                .and_then(Value::as_str)
                .map(str::to_owned),
        })
    }

    /// The JSON value stored for this marker, in mppx's key order.
    pub fn to_value(&self) -> Value {
        let mut object = serde_json::Map::new();
        object.insert("expires".into(), self.expires.into());
        if let Some(owner) = &self.owner {
            object.insert("owner".into(), owner.clone().into());
        }
        object.insert("type".into(), Self::TYPE.into());
        Value::Object(object)
    }
}

/// Atomically records first use of the replay key `key` until `expires`, as mppx's
/// `Store.tryClaim`.
///
/// `expires` is a Unix timestamp in milliseconds. Returns `true` when this call
/// recorded the key and `false` when it was already recorded and unexpired, or
/// `expires` has passed. An `owner` lets [`release_claim`] delete the claim later.
/// Uses the store's own primitive when it has one (`SqlStore` claims in one
/// statement) and otherwise [`AtomicStoreExt::update`].
pub async fn try_claim<S: AtomicStore + ?Sized>(
    store: &S,
    key: &str,
    expires: u64,
    owner: Option<&str>,
) -> Result<bool, StoreError> {
    if expires as f64 <= now_ms() {
        return Ok(false);
    }
    let claimed = store.try_claim(key, expires, owner).await?;
    // The claim's own expiry may have passed while the store recorded it.
    Ok(claimed && expires as f64 > now_ms())
}

/// Releases the replay claim at `key` only while it belongs to `owner`, as mppx's
/// `Store.releaseClaim`. A missing, expired or differently owned key is left as is.
pub async fn release_claim<S: AtomicStore + ?Sized>(
    store: &S,
    key: &str,
    owner: &str,
) -> Result<(), StoreError> {
    store.release_claim(key, owner).await
}

/// The error for an update that lost `attempts` compare-and-swaps in a row, with
/// mppx's message.
#[cfg_attr(not(feature = "sql-store"), allow(dead_code))]
pub(crate) fn update_conflict(store: &str, key: &str, attempts: usize) -> StoreError {
    StoreError::UpdateConflict {
        store: store.to_owned(),
        key: key.to_owned(),
        attempts,
    }
}

/// Milliseconds since the Unix epoch.
pub(crate) fn now_ms() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64() * 1000.0)
        .unwrap_or(0.0)
}
