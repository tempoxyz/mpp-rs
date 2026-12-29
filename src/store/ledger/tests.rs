use std::sync::Arc;
use std::time::Duration;

use serde_json::json;

use super::*;
use crate::store::{MemoryStore, Store};

const NS: Namespace = Namespace::TEMPO_SUBMISSION;

fn ledger() -> (ReplayLedger, Arc<MemoryStore>) {
    let store = Arc::new(MemoryStore::new());
    (ReplayLedger::new(store.clone()), store)
}

fn in_ms(ms: u64) -> u64 {
    now_ms() as u64 + ms
}

#[tokio::test]
async fn a_claim_is_held_by_its_first_claimant() {
    let (ledger, _) = ledger();
    let first = ledger
        .claim(NS, "0x01", Some("a"), ReplayLedger::NEVER)
        .await;
    assert_eq!(first.unwrap(), ClaimOutcome::Claimed);
    for owner in [Some("b"), Some("a"), None] {
        let again = ledger.claim(NS, "0x01", owner, ReplayLedger::NEVER).await;
        assert_eq!(again.unwrap(), ClaimOutcome::Already);
    }
    // Other keys and other namespaces are separate claims.
    let other_key = ledger
        .claim(NS, "0x02", Some("b"), ReplayLedger::NEVER)
        .await;
    assert!(other_key.unwrap().is_claimed());
    let other_namespace = ledger
        .claim(
            Namespace::TEMPO_PROOF,
            "0x01",
            Some("b"),
            ReplayLedger::NEVER,
        )
        .await;
    assert!(other_namespace.unwrap().is_claimed());
}

#[tokio::test]
async fn only_the_owner_releases_a_pending_claim() {
    let (ledger, _) = ledger();
    ledger
        .claim(NS, "k", Some("a"), ReplayLedger::NEVER)
        .await
        .unwrap();

    ledger.release(NS, "k", "b").await.unwrap();
    assert_eq!(
        ledger.state(NS, "k").await.unwrap(),
        Some(ClaimState::Pending)
    );

    // The attempt failed: its release lets the payer try again.
    ledger.release(NS, "k", "a").await.unwrap();
    assert_eq!(ledger.state(NS, "k").await.unwrap(), None);
    let retry = ledger.claim(NS, "k", Some("b"), ReplayLedger::NEVER).await;
    assert_eq!(retry.unwrap(), ClaimOutcome::Claimed);
}

#[tokio::test]
async fn a_claim_expires_and_can_be_claimed_again() {
    let (ledger, _) = ledger();
    let claimed = ledger.claim(NS, "k", Some("a"), in_ms(60)).await.unwrap();
    assert!(claimed.is_claimed());
    assert!(ledger.is_claimed(NS, "k").await.unwrap());

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(ledger.state(NS, "k").await.unwrap(), None);
    let after = ledger.claim(NS, "k", Some("b"), ReplayLedger::NEVER).await;
    assert_eq!(after.unwrap(), ClaimOutcome::Claimed);
}

#[tokio::test]
async fn a_claim_that_has_already_expired_is_not_recorded() {
    let (ledger, store) = ledger();
    let outcome = ledger.claim(NS, "k", Some("a"), now_ms() as u64 - 1).await;
    assert_eq!(outcome.unwrap(), ClaimOutcome::Already);
    assert!(store.get(&NS.key("k")).await.unwrap().is_none());
}

#[tokio::test]
async fn commit_ends_the_owners_right_to_release() {
    let (ledger, _) = ledger();
    ledger
        .claim(NS, "k", Some("a"), in_ms(60_000))
        .await
        .unwrap();

    // Only the owner commits.
    assert!(!ledger.commit(NS, "k", "b", None).await.unwrap());
    assert!(ledger
        .commit(NS, "k", "a", Some(ReplayLedger::NEVER))
        .await
        .unwrap());
    assert_eq!(
        ledger.state(NS, "k").await.unwrap(),
        Some(ClaimState::Committed)
    );

    ledger.release(NS, "k", "a").await.unwrap();
    assert_eq!(
        ledger.state(NS, "k").await.unwrap(),
        Some(ClaimState::Committed)
    );
    assert!(!ledger.commit(NS, "k", "a", None).await.unwrap());
    let again = ledger.claim(NS, "k", Some("a"), ReplayLedger::NEVER).await;
    assert_eq!(again.unwrap(), ClaimOutcome::Already);
}

#[tokio::test]
async fn an_unknown_outcome_keeps_the_claim_instead_of_releasing_it() {
    let (ledger, _) = ledger();
    ledger
        .claim(NS, "k", Some("a"), ReplayLedger::NEVER)
        .await
        .unwrap();

    // Only the owner can mark its own attempt unknown.
    assert!(!ledger
        .mark_unknown(NS, "k", "b", in_ms(60_000))
        .await
        .unwrap());
    assert!(ledger
        .mark_unknown(NS, "k", "a", in_ms(60_000))
        .await
        .unwrap());
    assert_eq!(
        ledger.state(NS, "k").await.unwrap(),
        Some(ClaimState::Unknown)
    );

    // Nobody releases it, not even the attempt that marked it, and nobody claims it.
    ledger.release(NS, "k", "a").await.unwrap();
    assert_eq!(
        ledger.state(NS, "k").await.unwrap(),
        Some(ClaimState::Unknown)
    );
    for owner in [Some("a"), Some("b"), None] {
        let again = ledger.claim(NS, "k", owner, ReplayLedger::NEVER).await;
        assert_eq!(again.unwrap(), ClaimOutcome::Already);
    }
    assert!(!ledger.commit(NS, "k", "a", None).await.unwrap());
}

#[tokio::test]
async fn a_retry_recovers_an_unknown_claim_and_settles_it() {
    let (ledger, _) = ledger();
    ledger
        .claim(NS, "k", Some("a"), ReplayLedger::NEVER)
        .await
        .unwrap();
    ledger
        .mark_unknown(NS, "k", "a", in_ms(60_000))
        .await
        .unwrap();

    assert!(ledger
        .recover(NS, "k", "b", ReplayLedger::NEVER)
        .await
        .unwrap());
    assert_eq!(
        ledger.state(NS, "k").await.unwrap(),
        Some(ClaimState::Pending)
    );
    // Taken once: a second retry finds it pending, and the first owner is out.
    assert!(!ledger
        .recover(NS, "k", "c", ReplayLedger::NEVER)
        .await
        .unwrap());
    assert!(!ledger.commit(NS, "k", "a", None).await.unwrap());

    assert!(ledger.commit(NS, "k", "b", None).await.unwrap());
    assert!(!ledger
        .recover(NS, "k", "c", ReplayLedger::NEVER)
        .await
        .unwrap());
}

#[tokio::test]
async fn recovery_finds_nothing_in_a_claim_that_is_not_unknown() {
    let (ledger, _) = ledger();
    assert!(!ledger
        .recover(NS, "k", "a", ReplayLedger::NEVER)
        .await
        .unwrap());
    ledger
        .claim(NS, "k", Some("a"), ReplayLedger::NEVER)
        .await
        .unwrap();
    assert!(!ledger
        .recover(NS, "k", "b", ReplayLedger::NEVER)
        .await
        .unwrap());
    ledger.release(NS, "k", "a").await.unwrap();
    assert_eq!(ledger.state(NS, "k").await.unwrap(), None);
}

#[tokio::test]
async fn recovery_refuses_a_deadline_that_has_passed() {
    let (ledger, _) = ledger();
    ledger
        .claim(NS, "k", Some("a"), ReplayLedger::NEVER)
        .await
        .unwrap();
    ledger
        .mark_unknown(NS, "k", "a", in_ms(60_000))
        .await
        .unwrap();

    // A caller whose deadline is behind it is not told it owns the claim, and
    // the unknown claim is left as it was.
    assert!(!ledger.recover(NS, "k", "b", 1).await.unwrap());
    assert_eq!(
        ledger.state(NS, "k").await.unwrap(),
        Some(ClaimState::Unknown)
    );
    assert!(ledger
        .recover(NS, "k", "b", ReplayLedger::NEVER)
        .await
        .unwrap());
}

#[tokio::test]
async fn marking_unknown_refuses_an_expiry_that_has_passed() {
    let (ledger, _) = ledger();
    ledger
        .claim(NS, "k", Some("a"), ReplayLedger::NEVER)
        .await
        .unwrap();

    // The owner keeps its pending claim, and the key stays claimed.
    assert!(!ledger.mark_unknown(NS, "k", "a", 1).await.unwrap());
    assert_eq!(
        ledger.state(NS, "k").await.unwrap(),
        Some(ClaimState::Pending)
    );
    let again = ledger.claim(NS, "k", Some("b"), ReplayLedger::NEVER).await;
    assert_eq!(again.unwrap(), ClaimOutcome::Already);

    // A deadline still ahead marks it unknown.
    assert!(ledger
        .mark_unknown(NS, "k", "a", in_ms(60_000))
        .await
        .unwrap());
    assert_eq!(
        ledger.state(NS, "k").await.unwrap(),
        Some(ClaimState::Unknown)
    );
}

#[tokio::test]
async fn an_unknown_claim_lapses_with_its_expiry() {
    let (ledger, _) = ledger();
    ledger
        .claim(NS, "k", Some("a"), ReplayLedger::NEVER)
        .await
        .unwrap();
    ledger.mark_unknown(NS, "k", "a", in_ms(60)).await.unwrap();

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(!ledger
        .recover(NS, "k", "b", ReplayLedger::NEVER)
        .await
        .unwrap());
    let after = ledger.claim(NS, "k", Some("b"), ReplayLedger::NEVER).await;
    assert_eq!(after.unwrap(), ClaimOutcome::Claimed);
}

#[tokio::test]
async fn claims_are_stored_as_mppx_replay_markers() {
    let (ledger, store) = ledger();
    let expires = in_ms(60_000);
    ledger.claim(NS, "0xab", Some("a"), expires).await.unwrap();
    let stored = store.get("mpp:charge:submission:0xab").await.unwrap();
    assert_eq!(
        stored,
        Some(json!({ "expires": expires, "owner": "a", "type": "mppx:replay" }))
    );

    ledger.mark_unknown(NS, "0xab", "a", expires).await.unwrap();
    let stored = store.get("mpp:charge:submission:0xab").await.unwrap();
    assert_eq!(
        stored,
        Some(json!({ "expires": expires, "state": "unknown", "type": "mppx:replay" }))
    );
    // Any reader of mppx's marker still sees a live claim.
    let marker = ReplayMarker::from_value(&stored.unwrap()).unwrap();
    assert_eq!(marker.expires, expires);
    assert_eq!(marker.owner, None);
}

#[tokio::test]
async fn a_key_an_earlier_version_recorded_without_a_marker_stays_claimed() {
    let (ledger, store) = ledger();
    store
        .put(
            "mpp:charge:submission:0xcd",
            json!(true),
            Default::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        ledger.state(NS, "0xcd").await.unwrap(),
        Some(ClaimState::Committed)
    );
    let claimed = ledger
        .claim(NS, "0xcd", Some("a"), ReplayLedger::NEVER)
        .await;
    assert_eq!(claimed.unwrap(), ClaimOutcome::Already);
    ledger.release(NS, "0xcd", "a").await.unwrap();
    assert!(ledger.is_claimed(NS, "0xcd").await.unwrap());
}

#[tokio::test]
async fn concurrent_claims_have_one_winner() {
    let (ledger, _) = ledger();
    let mut tasks = Vec::new();
    for owner in 0..16 {
        let ledger = ledger.clone();
        tasks.push(tokio::spawn(async move {
            ledger
                .claim(
                    NS,
                    "k",
                    Some(&format!("attempt-{owner}")),
                    ReplayLedger::NEVER,
                )
                .await
                .unwrap()
        }));
    }
    let mut winners = 0;
    for task in tasks {
        winners += usize::from(task.await.unwrap().is_claimed());
    }
    assert_eq!(winners, 1);
}

/// A custom record that holds only its expiry.
struct ExpiryRecord(u64);

impl LedgerRecord for ExpiryRecord {
    fn decode(value: &Value) -> Option<Self> {
        value.get("until").and_then(Value::as_u64).map(Self)
    }

    fn encode(&self) -> Value {
        json!({ "until": self.0 })
    }

    fn state(&self) -> ClaimState {
        ClaimState::Committed
    }

    fn expires(&self) -> u64 {
        self.0
    }
}

#[tokio::test]
async fn a_persisted_record_that_never_expires_takes_no_expiry_slot() {
    let store = Arc::new(MemoryStore::with_expiring_capacity(1));
    let ledger = ReplayLedger::new(store.clone());
    for key in ["custom:1", "custom:2"] {
        ledger
            .persist(key, &ExpiryRecord(ReplayLedger::NEVER))
            .await
            .unwrap();
        assert!(store.get(key).await.unwrap().is_some());
    }

    // The one slot is still free for a record that expires, and then taken.
    ledger
        .persist("custom:3", &ExpiryRecord(in_ms(60_000)))
        .await
        .unwrap();
    assert!(ledger.claim(NS, "0x01", None, in_ms(60_000)).await.is_err());
}
