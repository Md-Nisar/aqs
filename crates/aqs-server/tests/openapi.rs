/// The committed specification is what clients generate code from.
#[test]
fn committed_specification_is_current() {
    let now = aqs_server::api::openapi().to_pretty_json().unwrap();
    let committed = include_str!("../../../docs/openapi.json");
    assert_eq!(committed.trim(), now.trim(), "run: cargo run -p aqs-cli -- openapi > docs/openapi.json");
}
