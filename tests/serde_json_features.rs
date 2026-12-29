//! Cargo unifies features across a build, so a serde_json feature this crate
//! enables applies to every other crate in it.

/// serde_json's `preserve_order` changes the bytes every `Value` in a
/// downstream build serializes to. When this fails, find what enables it with
/// `cargo tree -e features -i serde_json`.
#[test]
fn json_objects_keep_serde_json_default_order() {
    assert_eq!(
        serde_json::json!({"z": 1, "a": 2}).to_string(),
        r#"{"a":2,"z":1}"#
    );
}
