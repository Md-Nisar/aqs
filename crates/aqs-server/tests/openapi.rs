/// The committed specification is what clients generate code from.
#[test]
fn committed_specification_is_current() {
    let now = aqs_server::api::openapi().to_pretty_json().unwrap();
    let committed = include_str!("../../../docs/openapi.json");
    assert_eq!(committed.trim(), now.trim(), "run: cargo run -p aqs-cli -- openapi > docs/openapi.json");
}

/// Clients also generate their error handling from it.
#[test]
fn every_operation_documents_its_errors() {
    let api = serde_json::to_value(aqs_server::api::openapi()).unwrap();
    for (path, operations) in api["paths"].as_object().unwrap() {
        for (method, op) in operations.as_object().unwrap() {
            let has = |status: &str| {
                let r = &op["responses"][status]["content"]["application/json"]["schema"]["$ref"];
                assert_eq!(r, "#/components/schemas/ErrorBody", "{method} {path}: {status}");
            };
            ["401", "403", "429", "500", "503"].into_iter().for_each(has);
            if path.contains('{') {
                ["400", "404"].into_iter().for_each(has);
            }
        }
    }
}
