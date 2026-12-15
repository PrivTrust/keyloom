use serde_json::Value;
#[test]
fn service_error_codes_match_openapi_and_sdk_fixture() {
    let fixture: Value =
        serde_json::from_str(include_str!("../sdk/fixtures/errors-v1.json")).unwrap();
    let openapi: Value = serde_json::from_str(include_str!("../docs/openapi.json")).unwrap();
    assert_eq!(
        serde_json::json!(pqc_service::api::ERROR_CODES),
        fixture["service_codes"]
    );
    let error = &openapi["components"]["schemas"]["Error"]["properties"]["error"];
    assert_eq!(error["type"], "string");
    assert!(error.get("enum").is_none());
    assert_eq!(
        openapi["components"]["schemas"]["Error"]["properties"]["error"]["x-known-values"],
        fixture["service_codes"]
    );
}
