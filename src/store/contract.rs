//! Contract tests every [`AtomicStore`] in this crate passes, as mppx's store suite.
//!
//! Each check uses its own keys, so one store instance runs them all.

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;

use super::{
    atomic::now_ms, release_claim, try_claim, AtomicStore, AtomicStoreExt, Change, PutOptions,
    Store,
};

/// Runs every check against `store`.
pub(crate) async fn run<S: AtomicStore + 'static>(store: Arc<S>) {
    base(&*store).await;
    unreadable_values(&*store).await;
    ttl(&*store).await;
    update_changes(&*store).await;
    escaped_values(&*store).await;
    claims(&*store).await;
    concurrent_updates(store.clone()).await;
    concurrent_first_claims(store.clone()).await;
    // Through a trait object too.
    let dynamic: Arc<dyn AtomicStore> = store;
    dyn_update(&*dynamic).await;
}

fn in_ms(ms: u64) -> u64 {
    now_ms() as u64 + ms
}

async fn base(store: &dyn Store) {
    assert_eq!(store.get("base").await.unwrap(), None);
    store
        .put("base", json!({"a": 1}), PutOptions::default())
        .await
        .unwrap();
    assert_eq!(store.get("base").await.unwrap(), Some(json!({"a": 1})));
    store
        .put("base", json!("second"), PutOptions::default())
        .await
        .unwrap();
    assert_eq!(store.get("base").await.unwrap(), Some(json!("second")));
    store.delete("base").await.unwrap();
    assert_eq!(store.get("base").await.unwrap(), None);
    store.delete("base").await.unwrap();
}

/// A value that can't be read back is refused, keeping the one stored before.
async fn unreadable_values(store: &dyn Store) {
    let options = PutOptions::default;
    store.put("unreadable", json!(1), options()).await.unwrap();
    // serde_json reads an object that starts with this key as its `RawValue`.
    let reserved = json!({"$serde_json::private::RawValue": "1", "a": 1});
    assert!(store.put("unreadable", reserved, options()).await.is_err());
    assert_eq!(store.get("unreadable").await.unwrap(), Some(json!(1)));
}

async fn ttl<S: AtomicStore>(store: &S) {
    let ttl = Duration::from_millis(300);
    store
        .put("ttl", json!(1), PutOptions::with_ttl(ttl))
        .await
        .unwrap();
    assert_eq!(store.get("ttl").await.unwrap(), Some(json!(1)));
    assert!(store
        .put("ttl-zero", json!(1), PutOptions::with_ttl(Duration::ZERO))
        .await
        .is_err());
    assert_eq!(store.get("ttl-zero").await.unwrap(), None);

    // A later put or update replaces the value and its expiry.
    store
        .put("ttl-put", json!(1), PutOptions::with_ttl(ttl))
        .await
        .unwrap();
    store
        .put("ttl-put", json!(2), PutOptions::default())
        .await
        .unwrap();
    store
        .put("ttl-update", json!(1), PutOptions::with_ttl(ttl))
        .await
        .unwrap();
    let seen = store
        .update("ttl-update", |current| Change::set(json!(2), current))
        .await
        .unwrap();
    assert_eq!(seen, Some(json!(1)));
    store
        .put(
            "ttl-renew",
            json!(1),
            PutOptions::with_ttl(Duration::from_millis(50)),
        )
        .await
        .unwrap();
    store
        .put(
            "ttl-renew",
            json!(2),
            PutOptions::with_ttl(Duration::from_secs(60)),
        )
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(store.get("ttl").await.unwrap(), None);
    let seen = store.update("ttl", Change::noop).await.unwrap();
    assert_eq!(seen, None, "update sees an expired value as missing");
    assert_eq!(store.get("ttl-put").await.unwrap(), Some(json!(2)));
    assert_eq!(store.get("ttl-update").await.unwrap(), Some(json!(2)));
    assert_eq!(store.get("ttl-renew").await.unwrap(), Some(json!(2)));
}

async fn update_changes<S: AtomicStore>(store: &S) {
    // Set on a missing key, with the result returned.
    let result = store
        .update("update", |current| {
            assert_eq!(current, None);
            Change::set(json!({"n": 1}), "created")
        })
        .await
        .unwrap();
    assert_eq!(result, "created");
    assert_eq!(store.get("update").await.unwrap(), Some(json!({"n": 1})));

    // Noop leaves the value.
    let result = store
        .update("update", |current| {
            Change::noop(current.map(|v| v["n"].clone()))
        })
        .await
        .unwrap();
    assert_eq!(result, Some(json!(1)));
    assert_eq!(store.get("update").await.unwrap(), Some(json!({"n": 1})));

    // Set replaces from the current value.
    store
        .update("update", |current| {
            let n = current.unwrap()["n"].as_u64().unwrap();
            Change::set(json!({"n": n + 1}), ())
        })
        .await
        .unwrap();
    assert_eq!(store.get("update").await.unwrap(), Some(json!({"n": 2})));

    // Delete removes it; deleting a missing key succeeds.
    let result = store
        .update("update", |_| Change::delete(true))
        .await
        .unwrap();
    assert!(result);
    assert_eq!(store.get("update").await.unwrap(), None);
    store
        .update("update", |_| Change::delete(()))
        .await
        .unwrap();
    assert_eq!(store.get("update").await.unwrap(), None);
}

async fn escaped_values<S: AtomicStore>(store: &S) {
    // A value shaped like mppx's expiring record reads back as written.
    let shaped = json!({"expires": 1, "type": "mppx:expiring", "value": 1});
    store
        .put("escaped", shaped.clone(), PutOptions::default())
        .await
        .unwrap();
    assert_eq!(store.get("escaped").await.unwrap(), Some(shaped.clone()));
    store
        .update("escaped-update", |_| Change::set(shaped.clone(), ()))
        .await
        .unwrap();
    assert_eq!(store.get("escaped-update").await.unwrap(), Some(shaped));
}

async fn claims<S: AtomicStore>(store: &S) {
    // First claim wins; a second is refused while live.
    assert!(try_claim(store, "claim", in_ms(60_000), None)
        .await
        .unwrap());
    assert!(!try_claim(store, "claim", in_ms(60_000), None)
        .await
        .unwrap());
    // A permanent value is never claimed over.
    store
        .put("claim-taken", json!(true), PutOptions::default())
        .await
        .unwrap();
    assert!(!try_claim(store, "claim-taken", in_ms(60_000), None)
        .await
        .unwrap());
    // An expiry that already passed is refused and records nothing.
    assert!(!try_claim(store, "claim-past", now_ms() as u64 - 1, None)
        .await
        .unwrap());
    assert!(!try_claim(store, "claim-past", 0, None).await.unwrap());
    assert_eq!(store.get("claim-past").await.unwrap(), None);
    // An expired claim can be claimed again.
    assert!(try_claim(store, "claim-expiring", in_ms(200), None)
        .await
        .unwrap());
    assert!(!try_claim(store, "claim-expiring", in_ms(60_000), None)
        .await
        .unwrap());
    tokio::time::sleep(Duration::from_millis(300)).await;
    // An expired claim reads as missing.
    assert_eq!(store.get("claim-expiring").await.unwrap(), None);
    assert!(try_claim(store, "claim-expiring", in_ms(60_000), None)
        .await
        .unwrap());

    // Release deletes only the owner's claim.
    assert!(try_claim(store, "claim-owned", in_ms(60_000), Some("a"))
        .await
        .unwrap());
    release_claim(store, "claim-owned", "b").await.unwrap();
    assert!(!try_claim(store, "claim-owned", in_ms(60_000), None)
        .await
        .unwrap());
    release_claim(store, "claim-owned", "a").await.unwrap();
    assert!(try_claim(store, "claim-owned", in_ms(60_000), Some("c"))
        .await
        .unwrap());
    // An unowned claim, a plain value and a missing key are left alone.
    release_claim(store, "claim", "a").await.unwrap();
    assert!(!try_claim(store, "claim", in_ms(60_000), None)
        .await
        .unwrap());
    release_claim(store, "claim-taken", "a").await.unwrap();
    assert_eq!(store.get("claim-taken").await.unwrap(), Some(json!(true)));
    release_claim(store, "claim-missing", "a").await.unwrap();
}

async fn concurrent_updates<S: AtomicStore + 'static>(store: Arc<S>) {
    const TASKS: u64 = 8;
    const INCREMENTS: u64 = 8;
    let start = Arc::new(tokio::sync::Barrier::new(TASKS as usize));
    let tasks: Vec<_> = (0..TASKS)
        .map(|_| {
            let store = store.clone();
            let start = start.clone();
            tokio::spawn(async move {
                start.wait().await;
                for _ in 0..INCREMENTS {
                    store
                        .update("counter", |current| {
                            let n = current.and_then(|v| v.as_u64()).unwrap_or(0) + 1;
                            Change::set(json!(n), n)
                        })
                        .await
                        .unwrap();
                }
            })
        })
        .collect();
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(
        store.get("counter").await.unwrap(),
        Some(json!(TASKS * INCREMENTS)),
        "concurrent updates must lose no writes"
    );
}

async fn concurrent_first_claims<S: AtomicStore + 'static>(store: Arc<S>) {
    const TASKS: usize = 16;
    let start = Arc::new(tokio::sync::Barrier::new(TASKS));
    let expires = in_ms(60_000);
    let tasks: Vec<_> = (0..TASKS)
        .map(|i| {
            let store = store.clone();
            let start = start.clone();
            tokio::spawn(async move {
                start.wait().await;
                let owner = format!("owner-{i}");
                try_claim(&*store, "first-claim", expires, Some(&owner))
                    .await
                    .unwrap()
            })
        })
        .collect();
    let mut winners = 0;
    for task in tasks {
        if task.await.unwrap() {
            winners += 1;
        }
    }
    assert_eq!(winners, 1, "exactly one concurrent first claim must win");
}

async fn dyn_update(store: &dyn AtomicStore) {
    let n = store
        .update("dyn", |current| {
            let n = current.and_then(|v| v.as_u64()).unwrap_or(0) + 1;
            Change::set(json!(n), n)
        })
        .await
        .unwrap();
    assert_eq!(n, 1);
    assert!(try_claim(store, "dyn-claim", in_ms(60_000), None)
        .await
        .unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn memory_store_passes_the_contract() {
    run(Arc::new(super::MemoryStore::new())).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_store_passes_the_contract() {
    let dir = std::env::temp_dir().join(format!(
        "mpp-store-contract-{}-{}",
        std::process::id(),
        now_ms() as u64
    ));
    run(Arc::new(super::FileStore::new(&dir).unwrap())).await;
    // A second handle on the same directory, as another process would open it, shares
    // the lock: updates from both lose no writes.
    let a = super::FileStore::new(&dir).unwrap();
    let b = super::FileStore::new(&dir).unwrap();
    let bump = |store: super::FileStore| async move {
        for _ in 0..20 {
            store
                .update("shared", |current| {
                    let n = current.and_then(|v| v.as_u64()).unwrap_or(0) + 1;
                    Change::set(json!(n), ())
                })
                .await
                .unwrap();
        }
    };
    let (x, y) = tokio::join!(tokio::spawn(bump(a)), tokio::spawn(bump(b)));
    x.unwrap();
    y.unwrap();
    let store = super::FileStore::new(&dir).unwrap();
    assert_eq!(store.get("shared").await.unwrap(), Some(json!(40)));
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "sqlite-store")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sqlite_store_passes_the_contract() {
    let connection = rusqlite::Connection::open_in_memory().unwrap();
    run(Arc::new(super::SqlStore::new(Arc::new(
        std::sync::Mutex::new(connection),
    ))))
    .await;
}

#[cfg(feature = "postgres-store")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_store_passes_the_contract() {
    let Ok(url) = std::env::var("MPP_TEST_POSTGRES_URL") else {
        eprintln!("skipping: MPP_TEST_POSTGRES_URL not set");
        return;
    };
    let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .expect("connect to Postgres");
    tokio::spawn(connection);
    let (admin, admin_connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .expect("connect to Postgres");
    tokio::spawn(admin_connection);
    let table = format!("mpp_contract_{}", uuid::Uuid::new_v4().simple());
    run(Arc::new(
        super::SqlStore::new(client).with_table(&table).unwrap(),
    ))
    .await;
    admin
        .batch_execute(&format!("DROP TABLE {table}"))
        .await
        .unwrap();
}
