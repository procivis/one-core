use one_core::model::did::{KeyRole, RelatedKey};
use one_core::model::identifier::IdentifierType;
use similar_asserts::assert_eq;

use crate::fixtures::{TestingDidParams, TestingIdentifierParams, TestingKeyParams};
use crate::utils::api_clients::dids::DidFilters;
use crate::utils::context::TestContext;
use crate::utils::field_match::FieldHelpers;

#[tokio::test]
async fn test_get_did_list_filters_deactivated_dids() {
    // GIVEN
    let (context, organisation) = TestContext::new_with_organisation(None).await;
    let expected_did = context
        .db
        .dids
        .create(
            organisation.clone(),
            TestingDidParams {
                deactivated: Some(false),
                ..Default::default()
            },
        )
        .await;
    context
        .db
        .identifiers
        .create(
            &organisation,
            TestingIdentifierParams {
                r#type: Some(IdentifierType::Did),
                did: Some(expected_did.clone()),
                ..Default::default()
            },
        )
        .await;

    let did = context
        .db
        .dids
        .create(
            organisation.clone(),
            TestingDidParams {
                deactivated: Some(true),
                ..Default::default()
            },
        )
        .await;
    context
        .db
        .identifiers
        .create(
            &organisation,
            TestingIdentifierParams {
                r#type: Some(IdentifierType::Did),
                did: Some(did),
                ..Default::default()
            },
        )
        .await;

    // WHEN
    let resp = context
        .api
        .dids
        .list(DidFilters {
            page: 0,
            page_size: 10,
            organisation_id: organisation.id,
            deactivated: Some(false),
            did_methods: None,
            key_algorithms: None,
            key_roles: None,
            key_ids: None,
        })
        .await;

    // THEN
    assert_eq!(resp.status(), 200);

    let resp = resp.json_value().await;
    let values = resp["values"].as_array().unwrap();
    assert_eq!(1, values.len());
    values[0]["id"].assert_eq(&expected_did.id);
}

#[tokio::test]
async fn test_get_did_list_filters_with_key_filtering() {
    // GIVEN
    let (context, organisation) = TestContext::new_with_organisation(None).await;

    let key1 = context
        .db
        .keys
        .create(
            &organisation,
            TestingKeyParams {
                key_type: Some("EDDSA".to_string()),
                ..Default::default()
            },
        )
        .await;

    let key2 = context
        .db
        .keys
        .create(
            &organisation,
            TestingKeyParams {
                key_type: Some("ECDSA".to_string()),
                ..Default::default()
            },
        )
        .await;

    let key3 = context
        .db
        .keys
        .create(
            &organisation,
            TestingKeyParams {
                key_type: Some("EDDSA".to_string()),
                ..Default::default()
            },
        )
        .await;

    let expected_did = context
        .db
        .dids
        .create(
            organisation.clone(),
            TestingDidParams {
                deactivated: Some(false),
                keys: Some(vec![
                    RelatedKey {
                        role: KeyRole::Authentication,
                        key: key1.clone(),
                        reference: "1".to_string(),
                    },
                    RelatedKey {
                        role: KeyRole::AssertionMethod,
                        key: key1,
                        reference: "1".to_string(),
                    },
                ]),
                ..Default::default()
            },
        )
        .await;
    context
        .db
        .identifiers
        .create(
            &organisation,
            TestingIdentifierParams {
                r#type: Some(IdentifierType::Did),
                did: Some(expected_did.clone()),
                ..Default::default()
            },
        )
        .await;

    let did = context
        .db
        .dids
        .create(
            organisation.clone(),
            TestingDidParams {
                deactivated: Some(false),
                keys: Some(vec![RelatedKey {
                    role: KeyRole::Authentication,
                    key: key3,
                    reference: "3".to_string(),
                }]),
                ..Default::default()
            },
        )
        .await;
    context
        .db
        .identifiers
        .create(
            &organisation,
            TestingIdentifierParams {
                r#type: Some(IdentifierType::Did),
                did: Some(did),
                ..Default::default()
            },
        )
        .await;
    let did = context
        .db
        .dids
        .create(
            organisation.clone(),
            TestingDidParams {
                deactivated: Some(false),
                keys: Some(vec![
                    RelatedKey {
                        role: KeyRole::Authentication,
                        key: key2.clone(),
                        reference: "2".to_string(),
                    },
                    RelatedKey {
                        role: KeyRole::AssertionMethod,
                        key: key2,
                        reference: "2".to_string(),
                    },
                ]),
                ..Default::default()
            },
        )
        .await;
    context
        .db
        .identifiers
        .create(
            &organisation,
            TestingIdentifierParams {
                r#type: Some(IdentifierType::Did),
                did: Some(did),
                ..Default::default()
            },
        )
        .await;

    // WHEN
    let resp = context
        .api
        .dids
        .list(DidFilters {
            page: 0,
            page_size: 10,
            organisation_id: organisation.id,
            deactivated: Some(false),
            did_methods: None,
            key_algorithms: vec!["EDDSA".to_string()].into(),
            key_roles: vec!["ASSERTION_METHOD".to_string()].into(),
            key_ids: None,
        })
        .await;

    // THEN
    assert_eq!(resp.status(), 200);

    let resp = resp.json_value().await;
    let values = resp["values"].as_array().unwrap();
    assert_eq!(1, values.len());
    values[0]["id"].assert_eq(&expected_did.id);
}

#[tokio::test]
async fn test_get_did_list_filters_with_did_method_filtering() {
    // GIVEN
    let (context, organisation) = TestContext::new_with_organisation(None).await;

    let expected_did = context
        .db
        .dids
        .create(
            organisation.clone(),
            TestingDidParams {
                did_method: Some("FOO".into()),
                ..Default::default()
            },
        )
        .await;
    context
        .db
        .identifiers
        .create(
            &organisation,
            TestingIdentifierParams {
                r#type: Some(IdentifierType::Did),
                did: Some(expected_did.clone()),
                ..Default::default()
            },
        )
        .await;

    let did = context
        .db
        .dids
        .create(
            organisation.clone(),
            TestingDidParams {
                did_method: Some("BAR".into()),
                ..Default::default()
            },
        )
        .await;
    context
        .db
        .identifiers
        .create(
            &organisation,
            TestingIdentifierParams {
                r#type: Some(IdentifierType::Did),
                did: Some(did),
                ..Default::default()
            },
        )
        .await;

    // WHEN
    let resp = context
        .api
        .dids
        .list(DidFilters {
            page: 0,
            page_size: 10,
            organisation_id: organisation.id,
            deactivated: Some(false),
            did_methods: vec!["FOO".to_string()].into(),
            key_algorithms: None,
            key_roles: None,
            key_ids: None,
        })
        .await;

    // THEN
    assert_eq!(resp.status(), 200);

    let resp = resp.json_value().await;
    let values = resp["values"].as_array().unwrap();
    assert_eq!(1, values.len());
    values[0]["id"].assert_eq(&expected_did.id);
}

#[tokio::test]
async fn test_get_did_list_filters_with_key_id_filtering() {
    // GIVEN
    let (context, organisation) = TestContext::new_with_organisation(None).await;

    let key1 = context
        .db
        .keys
        .create(
            &organisation,
            TestingKeyParams {
                key_type: Some("EDDSA".to_string()),
                ..Default::default()
            },
        )
        .await;

    let key2 = context
        .db
        .keys
        .create(
            &organisation,
            TestingKeyParams {
                key_type: Some("ECDSA".to_string()),
                ..Default::default()
            },
        )
        .await;

    let key3 = context
        .db
        .keys
        .create(
            &organisation,
            TestingKeyParams {
                key_type: Some("EDDSA".to_string()),
                ..Default::default()
            },
        )
        .await;

    let expected_did = context
        .db
        .dids
        .create(
            organisation.clone(),
            TestingDidParams {
                deactivated: Some(false),
                keys: Some(vec![
                    RelatedKey {
                        role: KeyRole::Authentication,
                        key: key1.clone(),
                        reference: "1".to_string(),
                    },
                    RelatedKey {
                        role: KeyRole::AssertionMethod,
                        key: key1.clone(),
                        reference: "1".to_string(),
                    },
                ]),
                ..Default::default()
            },
        )
        .await;
    context
        .db
        .identifiers
        .create(
            &organisation,
            TestingIdentifierParams {
                r#type: Some(IdentifierType::Did),
                did: Some(expected_did.clone()),
                ..Default::default()
            },
        )
        .await;

    let did = context
        .db
        .dids
        .create(
            organisation.clone(),
            TestingDidParams {
                deactivated: Some(false),
                keys: Some(vec![RelatedKey {
                    role: KeyRole::Authentication,
                    key: key3,
                    reference: "3".to_string(),
                }]),
                ..Default::default()
            },
        )
        .await;
    context
        .db
        .identifiers
        .create(
            &organisation,
            TestingIdentifierParams {
                r#type: Some(IdentifierType::Did),
                did: Some(did),
                ..Default::default()
            },
        )
        .await;
    let did = context
        .db
        .dids
        .create(
            organisation.clone(),
            TestingDidParams {
                deactivated: Some(false),
                keys: Some(vec![
                    RelatedKey {
                        role: KeyRole::Authentication,
                        key: key2.clone(),
                        reference: "2".to_string(),
                    },
                    RelatedKey {
                        role: KeyRole::AssertionMethod,
                        key: key2,
                        reference: "2".to_string(),
                    },
                ]),
                ..Default::default()
            },
        )
        .await;
    context
        .db
        .identifiers
        .create(
            &organisation,
            TestingIdentifierParams {
                r#type: Some(IdentifierType::Did),
                did: Some(did),
                ..Default::default()
            },
        )
        .await;

    // WHEN
    let resp = context
        .api
        .dids
        .list(DidFilters {
            page: 0,
            page_size: 10,
            organisation_id: organisation.id,
            deactivated: Some(false),
            did_methods: None,
            key_algorithms: None,
            key_roles: None,
            key_ids: Some(vec![key1.id]),
        })
        .await;

    // THEN
    assert_eq!(resp.status(), 200);

    let resp = resp.json_value().await;
    let values = resp["values"].as_array().unwrap();
    assert_eq!(1, values.len());
    values[0]["id"].assert_eq(&expected_did.id);
}
