//! One server-side ledger of replay claims and settlements.
//!
//! Every method that accepts a payment once (a Tempo transaction hash, a Zone
//! withdrawal, a proof, a Stripe PaymentIntent) records the claim in an
//! [`AtomicStore`]. [`ReplayLedger`] is the one place that decides how: key
//! [`Namespace`]s, expiry, who may release a claim, and what a claim whose
//! outcome is not known becomes.
//!
//! A claim moves through [`ClaimState`]s:
//!
//! - [`Pending`](ClaimState::Pending): an attempt holds it (`owner`) while it
//!   settles. Only that owner can [`release`](ReplayLedger::release) it, which
//!   is what a failed attempt does so the payer may retry.
//! - [`Unknown`](ClaimState::Unknown): the attempt may have settled (a
//!   broadcast whose reply was lost). The claim is kept, never released, until
//!   its expiry, and a retry takes it over with [`recover`](ReplayLedger::recover).
//! - [`Committed`](ClaimState::Committed): the payment settled. The claim has
//!   no owner and nothing releases it.
//!
//! Claims are stored as mppx's replay markers
//! (`{"expires", "owner"?, "type": "mppx:replay"}`), so keys written by earlier
//! versions, and by mppx, stay claimed. An unknown outcome adds `"state":
//! "unknown"`, which other readers ignore: the key stays claimed for them.
//! Stripe charges keep mppx's own charge records (see [`LedgerRecord`]), whose
//! pending-outcome record is the ledger's unknown state. Tempo transaction
//! attempts release their claim on any failure, as mppx does.

use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;

use super::atomic::now_ms;
use super::{
    release_claim, try_claim, AtomicStore, AtomicStoreExt, Change, PutOptions, ReplayMarker,
    StoreError, NEVER_EXPIRES,
};

/// A prefix that scopes the keys of one kind of claim, so keys of different
/// kinds do not collide in a shared store. [`Namespace::key`] builds a key from it.
///
/// The built-in namespaces do not collide: their IDs are hashes, challenge IDs
/// and portal and sender tags, never a string that continues another prefix.
/// A key is the prefix followed by the ID with nothing between them, to keep
/// stored keys as released versions and mppx write them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Namespace(&'static str);

impl Namespace {
    /// A Tempo transaction hash (`mpp:charge:0x<hash>`), one payment per hash.
    pub const TEMPO_TRANSACTION: Self = Self("mpp:charge:");
    /// A Zone withdrawal (`mpp:charge:zone:<portal>:<sender tag>`).
    pub const TEMPO_ZONE: Self = Self("mpp:charge:zone:");
    /// The signed transaction bytes a server broadcasts
    /// (`mpp:charge:submission:0x<keccak of the bytes>`), claimed before the send.
    pub const TEMPO_SUBMISSION: Self = Self("mpp:charge:submission:");
    /// A zero-amount proof (`mpp:charge:proof:<challenge id>`), one per challenge.
    pub const TEMPO_PROOF: Self = Self("mpp:charge:proof:");

    /// A namespace with its own prefix, for a method this crate doesn't know.
    ///
    /// The key is the prefix and the ID joined as they are, so end the prefix
    /// with a separator and pick one that no other prefix in the store, and no ID,
    /// continues: `"pay:"` with ID `"card:1"` and `"pay:card:"` with ID `"1"` are one key.
    pub const fn new(prefix: &'static str) -> Self {
        Self(prefix)
    }

    /// The store key of `id` in this namespace.
    pub fn key(&self, id: &str) -> String {
        format!("{}{id}", self.0)
    }
}

/// Where a claim stands, as [`ReplayLedger`] moves it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimState {
    /// An attempt holds the claim while it settles.
    Pending,
    /// The attempt may have settled: the claim is kept for recovery.
    Unknown,
    /// The payment settled.
    Committed,
}

/// What [`ReplayLedger::claim`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimOutcome {
    /// This call recorded the claim.
    Claimed,
    /// The key is already claimed and unexpired, or the expiry has passed.
    Already,
}

impl ClaimOutcome {
    /// Whether this call recorded the claim.
    pub fn is_claimed(self) -> bool {
        self == Self::Claimed
    }
}

/// A record in a claim's store value, for [`ReplayLedger::update`] and the other
/// record-level methods: a method with its own record format (mppx's Stripe
/// charge record) implements it to share the ledger's expiry and release rules.
pub trait LedgerRecord: Sized + Send {
    /// Parses a stored value, or `None` when it isn't this kind of record.
    fn decode(value: &Value) -> Option<Self>;
    /// The value stored for this record.
    fn encode(&self) -> Value;
    /// Where the claim stands: mppx's Stripe record is pending while its request
    /// is in flight, unknown when Stripe's outcome is, and committed once served.
    fn state(&self) -> ClaimState;
    /// When the record expires, in Unix milliseconds.
    fn expires(&self) -> u64;
}

/// The ledger of replay claims in one store.
///
/// Cloning is cheap: clones share the store.
///
/// ```
/// use std::sync::Arc;
/// use mpp::store::{ClaimOutcome, MemoryStore, Namespace, ReplayLedger};
///
/// # async fn run() -> Result<(), mpp::StoreError> {
/// let ledger = ReplayLedger::new(Arc::new(MemoryStore::new()));
/// let hash = "0xabc";
/// let expires = ReplayLedger::NEVER;
/// assert_eq!(
///     ledger.claim(Namespace::TEMPO_TRANSACTION, hash, Some("attempt-1"), expires).await?,
///     ClaimOutcome::Claimed,
/// );
/// assert_eq!(
///     ledger.claim(Namespace::TEMPO_TRANSACTION, hash, Some("attempt-2"), expires).await?,
///     ClaimOutcome::Already,
/// );
/// // The first attempt failed: releasing lets the payer try again.
/// ledger.release(Namespace::TEMPO_TRANSACTION, hash, "attempt-1").await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct ReplayLedger {
    store: Arc<dyn AtomicStore>,
}

impl std::fmt::Debug for ReplayLedger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReplayLedger").finish_non_exhaustive()
    }
}

impl ReplayLedger {
    /// The `expires` of a claim that never expires, as mppx's `never`.
    pub const NEVER: u64 = NEVER_EXPIRES;

    /// A ledger over `store`. Servers with several instances pass a shared store.
    pub fn new(store: Arc<dyn AtomicStore>) -> Self {
        Self { store }
    }

    /// A ledger whose store refuses every operation, for a method that holds a
    /// ledger before its caller has chosen a store: it fails closed instead of
    /// recording claims somewhere nobody chose.
    #[cfg(all(feature = "stripe", feature = "server"))]
    pub(crate) fn unconfigured() -> Self {
        Self::new(Arc::new(UnconfiguredStore))
    }

    /// The store the ledger records in.
    pub fn store(&self) -> &Arc<dyn AtomicStore> {
        &self.store
    }

    /// Records first use of `key` in `namespace` until `expires` (Unix milliseconds,
    /// or [`NEVER`](Self::NEVER)), for `owner` to [`release`](Self::release) or
    /// [`commit`](Self::commit). Without an owner the claim is final.
    ///
    /// Returns [`ClaimOutcome::Already`] for a key that is claimed and unexpired in any
    /// state, [`Unknown`](ClaimState::Unknown) included (see [`recover`](Self::recover)),
    /// and for a claim whose `expires` has passed.
    pub async fn claim(
        &self,
        namespace: Namespace,
        key: &str,
        owner: Option<&str>,
        expires: u64,
    ) -> Result<ClaimOutcome, StoreError> {
        let claimed = try_claim(self.store.as_ref(), &namespace.key(key), expires, owner).await?;
        Ok(if claimed {
            ClaimOutcome::Claimed
        } else {
            ClaimOutcome::Already
        })
    }

    /// Settles `owner`'s pending claim for good: the claim then has no owner, so
    /// nothing releases it, and lasts until `expires` (its own expiry when `None`).
    /// Returns whether `owner` held the claim.
    pub async fn commit(
        &self,
        namespace: Namespace,
        key: &str,
        owner: &str,
        expires: Option<u64>,
    ) -> Result<bool, StoreError> {
        self.transition(namespace, key, move |record| {
            (record.state == ClaimState::Pending && record.owner.as_deref() == Some(owner)).then(
                || {
                    ReplayRecord::new(
                        ClaimState::Committed,
                        expires.unwrap_or(record.expires),
                        None,
                    )
                },
            )
        })
        .await
    }

    /// Releases the claim only while `owner` holds it as pending, so a failed attempt
    /// lets the payer retry. A missing, expired, unknown, committed or differently
    /// owned claim is left as is.
    pub async fn release(
        &self,
        namespace: Namespace,
        key: &str,
        owner: &str,
    ) -> Result<(), StoreError> {
        release_claim(self.store.as_ref(), &namespace.key(key), owner).await
    }

    /// Keeps `owner`'s pending claim, instead of releasing it, because the attempt
    /// may have settled (a broadcast that got no answer): the claim becomes
    /// [`Unknown`](ClaimState::Unknown) until `expires`, with no owner, so it
    /// cannot be released, and only [`recover`](Self::recover) moves it on.
    /// Returns whether `owner` held the claim. An `expires` that has already
    /// passed changes nothing and returns `false`: the claim stays pending, as
    /// an unknown claim that had already lapsed would leave the key free.
    pub async fn mark_unknown(
        &self,
        namespace: Namespace,
        key: &str,
        owner: &str,
        expires: u64,
    ) -> Result<bool, StoreError> {
        self.transition(namespace, key, move |record| {
            (record.state == ClaimState::Pending
                && record.owner.as_deref() == Some(owner)
                && expires as f64 > now_ms())
            .then(|| ReplayRecord::new(ClaimState::Unknown, expires, None))
        })
        .await
    }

    /// Takes over an [`Unknown`](ClaimState::Unknown) claim for `owner`, who then
    /// settles it again and commits, releases or marks it unknown. Returns whether
    /// there was one: a pending or committed claim is not taken, and neither is
    /// one when `expires` has already passed, as [`claim`](Self::claim) refuses it.
    pub async fn recover(
        &self,
        namespace: Namespace,
        key: &str,
        owner: &str,
        expires: u64,
    ) -> Result<bool, StoreError> {
        self.transition(namespace, key, move |record| {
            (record.state == ClaimState::Unknown && expires as f64 > now_ms())
                .then(|| ReplayRecord::new(ClaimState::Pending, expires, Some(owner.to_owned())))
        })
        .await
    }

    /// Where the claim at `key` stands, or `None` when there is none or it expired.
    /// A value another writer left, that is not a replay marker, reads as committed.
    /// Only for keys written as replay markers: records of another format (Stripe
    /// charges) are read with [`update`](Self::update) and their [`LedgerRecord`].
    pub async fn state(
        &self,
        namespace: Namespace,
        key: &str,
    ) -> Result<Option<ClaimState>, StoreError> {
        let value = self.store.get(&namespace.key(key)).await?;
        Ok(value
            .as_ref()
            .and_then(ReplayRecord::live)
            .map(|record| record.state))
    }

    /// Whether `key` is claimed and unexpired, in any state.
    pub async fn is_claimed(&self, namespace: Namespace, key: &str) -> Result<bool, StoreError> {
        Ok(self.state(namespace, key).await?.is_some())
    }

    /// Atomically changes a live replay claim; `change` returns the record to write.
    async fn transition(
        &self,
        namespace: Namespace,
        key: &str,
        mut change: impl FnMut(&ReplayRecord) -> Option<ReplayRecord> + Send,
    ) -> Result<bool, StoreError> {
        self.store
            .update(&namespace.key(key), move |current| {
                match current.as_ref().and_then(ReplayRecord::live) {
                    Some(record) => match change(&record) {
                        Some(next) => Change::set(next.to_value(), true),
                        None => Change::noop(false),
                    },
                    None => Change::noop(false),
                }
            })
            .await
    }

    /// Atomically reads the live record of type `R` at `key` (`None` when missing,
    /// expired or not an `R`) and performs the [`Change`] `f` returns, as
    /// [`AtomicStoreExt::update`]; `f` may run again on a conflict, so it must be pure.
    pub async fn update<R, T, F>(&self, key: &str, mut f: F) -> Result<T, StoreError>
    where
        R: LedgerRecord,
        T: Send,
        F: FnMut(Option<R>) -> Change<R, T> + Send,
    {
        self.store
            .update(key, move |current| {
                let record = current
                    .as_ref()
                    .and_then(R::decode)
                    .filter(|record| record.expires() as f64 > now_ms());
                match f(record) {
                    Change::Noop { result } => Change::noop(result),
                    Change::Set { value, result } => Change::set(value.encode(), result),
                    Change::Delete { result } => Change::delete(result),
                }
            })
            .await
    }

    /// Deletes the live record at `key` when `releasable` says so.
    pub async fn release_where<R, F>(&self, key: &str, mut releasable: F) -> Result<(), StoreError>
    where
        R: LedgerRecord,
        F: FnMut(&R) -> bool + Send,
    {
        self.update::<R, (), _>(key, move |current| match current {
            Some(record) if releasable(&record) => Change::delete(()),
            _ => Change::noop(()),
        })
        .await
    }

    /// Writes `record` at `key` with a store TTL that ends at its expiry, so the
    /// backend can reclaim it. A record that [never](Self::NEVER) expires is written
    /// without a TTL. Does nothing for a record that already expired.
    pub async fn persist<R: LedgerRecord>(&self, key: &str, record: &R) -> Result<(), StoreError> {
        let ttl = record.expires().saturating_sub(now_ms() as u64);
        if ttl == 0 {
            return Ok(());
        }
        // As for a replay marker, no expiry means no TTL: a bounded store would
        // otherwise hold one of its expiry slots for good.
        let options = if record.expires() >= Self::NEVER {
            PutOptions::default()
        } else {
            PutOptions::with_ttl(Duration::from_millis(ttl))
        };
        self.store.put(key, record.encode(), options).await
    }

    /// Deletes the value at `key` when it isn't a live `R`, such as a record that
    /// expired and that its store keeps until it is read again.
    pub async fn delete_lapsed<R: LedgerRecord>(&self, key: &str) -> Result<(), StoreError> {
        self.store
            .update(key, |current| match current {
                Some(value)
                    if R::decode(&value)
                        .is_none_or(|record| record.expires() as f64 <= now_ms()) =>
                {
                    Change::delete(())
                }
                _ => Change::noop(()),
            })
            .await
    }
}

/// The store of [`ReplayLedger::unconfigured`].
#[cfg(all(feature = "stripe", feature = "server"))]
struct UnconfiguredStore;

#[cfg(all(feature = "stripe", feature = "server"))]
impl UnconfiguredStore {
    fn error() -> StoreError {
        StoreError::Internal("no replay store is configured".into())
    }
}

#[cfg(all(feature = "stripe", feature = "server"))]
impl super::Store for UnconfiguredStore {
    fn get(&self, _key: &str) -> super::BoxFuture<'_, Result<Option<Value>, StoreError>> {
        Box::pin(async { Err(Self::error()) })
    }

    fn put(
        &self,
        _key: &str,
        _value: Value,
        _options: PutOptions,
    ) -> super::BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async { Err(Self::error()) })
    }

    fn delete(&self, _key: &str) -> super::BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async { Err(Self::error()) })
    }
}

#[cfg(all(feature = "stripe", feature = "server"))]
impl AtomicStore for UnconfiguredStore {
    fn update_raw<'a>(
        &'a self,
        _key: &'a str,
        _f: &'a mut super::UpdateFn<'a>,
    ) -> super::BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async { Err(Self::error()) })
    }
}

/// The replay marker of a claim, with the ledger's states.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ReplayRecord {
    state: ClaimState,
    expires: u64,
    owner: Option<String>,
}

impl ReplayRecord {
    const STATE_UNKNOWN: &'static str = "unknown";

    fn new(state: ClaimState, expires: u64, owner: Option<String>) -> Self {
        Self {
            state,
            expires,
            owner,
        }
    }

    /// The record `value` holds if it hasn't expired. A value that isn't a replay
    /// marker is a key an earlier version recorded with `put_if_absent`: claimed for good.
    fn live(value: &Value) -> Option<Self> {
        let record = match ReplayMarker::from_value(value) {
            Some(marker) => {
                let unknown =
                    value.get("state").and_then(Value::as_str) == Some(Self::STATE_UNKNOWN);
                let state = match (unknown, &marker.owner) {
                    (true, _) => ClaimState::Unknown,
                    (false, Some(_)) => ClaimState::Pending,
                    (false, None) => ClaimState::Committed,
                };
                Self::new(state, marker.expires, marker.owner)
            }
            None => Self::new(ClaimState::Committed, NEVER_EXPIRES, None),
        };
        (record.expires as f64 > now_ms()).then_some(record)
    }

    fn to_value(&self) -> Value {
        let mut value = ReplayMarker::new(self.expires, self.owner.as_deref()).to_value();
        if self.state == ClaimState::Unknown {
            if let Value::Object(object) = &mut value {
                object.insert("state".into(), Self::STATE_UNKNOWN.into());
            }
        }
        value
    }
}

#[cfg(test)]
mod tests;
