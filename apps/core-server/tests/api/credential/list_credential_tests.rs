use std::collections::HashSet;
use std::str::FromStr;

use one_core::model::credential::{
    CredentialListIncludeEntityTypeEnum, CredentialRole, CredentialStateEnum,
};
use one_core::model::did::{KeyRole, RelatedKey};
use one_core::model::identifier::IdentifierType;
use shared_types::{CredentialId, DidValue};
use similar_asserts::assert_eq;
use sql_data_provider::test_utilities::get_dummy_date;
use time::format_description::well_known::Rfc3339;
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::fixtures::sts::{StsSetup, setup_sts};
use crate::fixtures::{
    ClaimData, TestingCredentialParams, TestingDidParams, TestingIdentifierParams,
};
use crate::utils::api_clients::credentials::Filters;
use crate::utils::api_clients::http_client;
use crate::utils::context::TestContext;
use crate::utils::db_clients::credential_schemas::TestingCreateSchemaParams;
use crate::utils::db_clients::organisations::TestingOrganisationParams;
use crate::utils::field_match::FieldHelpers;

const CLAIM_NAME: &str = "CLAIM_NAME";
const CLAIM_VALUE: &str = "CLAIM_VALUE";
const CREDENTIAL_SCHEMA_NAME: &str = "CREDENTIAL_SCHEMA_NAME";

#[tokio::test]
async fn test_get_list_credential_success() {
    // GIVEN
    let (context, organisation, _, identifier, ..) = TestContext::new_with_did(None).await;
    let credential_schema = context
        .db
        .credential_schemas
        .create("test", &organisation, Default::default())
        .await;

    for _ in 1..15 {
        context
            .db
            .credentials
            .create(
                &credential_schema,
                CredentialStateEnum::Accepted,
                &identifier,
                "OPENID4VCI_DRAFT13",
                TestingCredentialParams::default(),
            )
            .await;
    }

    // WHEN
    let resp = context
        .api
        .credentials
        .list(0, 8, &organisation.id, Filters::none(), None)
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let resp = resp.json_value().await;

    assert_eq!(resp["totalItems"], 14);
    assert_eq!(resp["totalPages"], 2);
    assert_eq!(resp["values"].as_array().unwrap().len(), 8);
    assert!(resp["values"][0]["schema"]["layoutProperties"].is_null());
    assert_eq!(resp["values"][0]["protocol"], "OPENID4VCI_DRAFT13");
    assert_eq!(resp["values"][0]["format"], "JWT");
    assert!(resp["values"][0]["expiresAt"].is_null());
}

#[tokio::test]
async fn test_get_list_credential_deleted_schema() {
    // GIVEN
    let (context, organisation, _, identifier, ..) = TestContext::new_with_did(None).await;
    let credential_schema = context
        .db
        .credential_schemas
        .create(
            "test",
            &organisation,
            TestingCreateSchemaParams {
                deleted_at: Some(datetime!(2025-08-11 09:31:29 UTC)),
                ..Default::default()
            },
        )
        .await;

    context
        .db
        .credentials
        .create(
            &credential_schema,
            CredentialStateEnum::Accepted,
            &identifier,
            "OPENID4VCI_DRAFT13",
            TestingCredentialParams::default(),
        )
        .await;

    // WHEN
    let resp = context
        .api
        .credentials
        .list(0, 8, &organisation.id, Filters::none(), None)
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let resp = resp.json_value().await;

    assert_eq!(resp["totalItems"], 1);
    assert_eq!(
        resp["values"][0]["schema"]["deletedAt"],
        "2025-08-11T09:31:29.000Z"
    )
}

#[tokio::test]
async fn test_get_list_credential_deleted_credentials_are_not_returned() {
    // GIVEN
    let (context, organisation, _, identifier, ..) = TestContext::new_with_did(None).await;
    let credential_schema = context
        .db
        .credential_schemas
        .create("test", &organisation, Default::default())
        .await;

    for _ in 1..15 {
        context
            .db
            .credentials
            .create(
                &credential_schema,
                CredentialStateEnum::Created,
                &identifier,
                "OPENID4VCI_DRAFT13",
                TestingCredentialParams::default(),
            )
            .await;
    }

    // WHEN
    let resp = context
        .api
        .credentials
        .list(0, 8, &organisation.id, Filters::none(), None)
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let resp = resp.json_value().await;

    assert_eq!(resp["totalItems"], 14);
    assert_eq!(resp["totalPages"], 2);
    assert_eq!(resp["values"].as_array().unwrap().len(), 8);
}

#[tokio::test]
async fn test_get_list_credential_filter_by_role() {
    // GIVEN
    let (context, organisation, _, identifier, ..) = TestContext::new_with_did(None).await;
    let credential_schema = context
        .db
        .credential_schemas
        .create("test", &organisation, Default::default())
        .await;

    for (number, role, role_enum) in [
        (2, "HOLDER", CredentialRole::Holder),
        (3, "ISSUER", CredentialRole::Issuer),
        (4, "VERIFIER", CredentialRole::Verifier),
    ] {
        for _ in 0..number {
            context
                .db
                .credentials
                .create(
                    &credential_schema,
                    CredentialStateEnum::Created,
                    &identifier,
                    "OPENID4VCI_DRAFT13",
                    TestingCredentialParams {
                        role: Some(role_enum),
                        ..Default::default()
                    },
                )
                .await;
        }

        // WHEN
        let resp = context
            .api
            .credentials
            .list(0, 10, &organisation.id, Filters::roles(&[role]), None)
            .await;

        // THEN
        assert_eq!(resp.status(), 200);
        let credentials = resp.json_value().await;

        assert_eq!(credentials["totalItems"], number);
        assert_eq!(credentials["totalPages"], 1);
        assert_eq!(credentials["values"].as_array().unwrap().len(), number);
        assert!(
            credentials["values"]
                .as_array()
                .unwrap()
                .iter()
                .all(|credential| { credential["role"] == role })
        );
    }
}

#[tokio::test]
async fn test_fail_to_get_list_credential_filter_by_invalid_role() {
    // GIVEN
    let (context, organisation) = TestContext::new_with_organisation(None).await;

    // WHEN
    let resp = context
        .api
        .credentials
        .list(0, 10, &organisation.id, Filters::roles(&["foo"]), None)
        .await;

    // THEN
    assert_eq!(resp.status(), 400);
}

#[tokio::test]
async fn test_get_list_credential_filter_by_name() {
    // GIVEN
    let (context, organisation, _, identifier, ..) = TestContext::new_with_did(None).await;
    let credential_schema1 = context
        .db
        .credential_schemas
        .create("test 1", &organisation, Default::default())
        .await;

    let credential_schema2 = context
        .db
        .credential_schemas
        .create("test 2", &organisation, Default::default())
        .await;

    let credential = context
        .db
        .credentials
        .create(
            &credential_schema1,
            CredentialStateEnum::Created,
            &identifier,
            "OPENID4VCI_DRAFT13",
            Default::default(),
        )
        .await;

    context
        .db
        .credentials
        .create(
            &credential_schema2,
            CredentialStateEnum::Created,
            &identifier,
            "OPENID4VCI_DRAFT13",
            Default::default(),
        )
        .await;

    // WHEN
    let resp = context
        .api
        .credentials
        .list(
            0,
            10,
            &organisation.id,
            Filters {
                name: Some("test 1"),
                ..Default::default()
            },
            None,
        )
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let credentials = resp.json_value().await;

    assert_eq!(credentials["totalItems"], 1);
    assert_eq!(credentials["totalPages"], 1);
    assert_eq!(credentials["values"].as_array().unwrap().len(), 1);
    credentials["values"][0]["id"].assert_eq(&credential.common().id);
}

#[tokio::test]
async fn test_get_list_credential_filter_by_ids() {
    // GIVEN
    let (context, organisation, _, identifier, ..) = TestContext::new_with_did(None).await;
    let credential_schema = context
        .db
        .credential_schemas
        .create("test", &organisation, Default::default())
        .await;

    let mut credentials = vec![];

    for _ in 1..=5 {
        let credential = context
            .db
            .credentials
            .create(
                &credential_schema,
                CredentialStateEnum::Accepted,
                &identifier,
                "OPENID4VCI_DRAFT13",
                TestingCredentialParams::default(),
            )
            .await;

        credentials.push(credential.common().id);
    }

    // WHEN
    let credentials = &credentials[..3];
    let resp = context
        .api
        .credentials
        .list(0, 10, &organisation.id, Filters::ids(credentials), None)
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let json_resp = resp.json_value().await;

    assert_eq!(json_resp["totalItems"], 3);
    assert_eq!(json_resp["totalPages"], 1);

    let expected_credentials: HashSet<_> =
        HashSet::from_iter(credentials.iter().map(ToOwned::to_owned));

    let credentials: HashSet<CredentialId> = json_resp["values"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["id"].parse())
        .collect();

    assert_eq!(credentials.len(), 3);

    assert_eq!(expected_credentials, credentials);
}

#[tokio::test]
async fn test_get_list_credential_include_layout_properties_success() {
    // GIVEN
    let (context, organisation, _, identifier, ..) = TestContext::new_with_did(None).await;
    let credential_schema = context
        .db
        .credential_schemas
        .create("test", &organisation, Default::default())
        .await;

    for _ in 1..15 {
        context
            .db
            .credentials
            .create(
                &credential_schema,
                CredentialStateEnum::Accepted,
                &identifier,
                "OPENID4VCI_DRAFT13",
                TestingCredentialParams::default(),
            )
            .await;
    }

    // WHEN
    let resp = context
        .api
        .credentials
        .list(
            0,
            8,
            &organisation.id,
            Filters::none(),
            Some(vec![CredentialListIncludeEntityTypeEnum::LayoutProperties]),
        )
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let resp = resp.json_value().await;

    assert_eq!(resp["totalItems"], 14);
    assert_eq!(resp["totalPages"], 2);
    assert_eq!(resp["values"].as_array().unwrap().len(), 8);
    assert_eq!(
        resp["values"][0]["schema"]["layoutProperties"]["background"]["color"],
        "#DA2727"
    );
    assert_eq!(
        resp["values"][0]["schema"]["layoutProperties"]["primaryAttribute"],
        "firstName"
    );
    assert_eq!(
        resp["values"][0]["schema"]["layoutProperties"]["secondaryAttribute"],
        "firstName"
    );
    assert_eq!(
        resp["values"][0]["schema"]["layoutProperties"]["logo"]["fontColor"],
        "#DA2727"
    );
}

#[tokio::test]
async fn test_get_list_credential_include_translations_success() {
    // GIVEN
    let (context, organisation, _, identifier, ..) = TestContext::new_with_did(None).await;
    let credential_schema = context
        .db
        .credential_schemas
        .create("test", &organisation, Default::default())
        .await;

    context
        .db
        .credentials
        .create(
            &credential_schema,
            CredentialStateEnum::Accepted,
            &identifier,
            "OPENID4VCI_DRAFT13",
            TestingCredentialParams::default(),
        )
        .await;

    // WHEN
    let resp = context
        .api
        .credentials
        .list(
            0,
            8,
            &organisation.id,
            Filters::none(),
            Some(vec![CredentialListIncludeEntityTypeEnum::Translations]),
        )
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let resp = resp.json_value().await;

    assert_eq!(resp["totalItems"], 1);
    assert_eq!(resp["totalPages"], 1);
    assert_eq!(resp["values"].as_array().unwrap().len(), 1);
    assert_eq!(
        resp["values"][0]["schema"]["translations"]["name"]["en"],
        "test"
    );
}

#[tokio::test]
async fn test_get_list_credential_filter_by_schema_name() {
    // GIVEN
    let (context, organisation, _, identifier, ..) = TestContext::new_with_did(None).await;
    let credential_schema1 = context
        .db
        .credential_schemas
        .create("test 1", &organisation, Default::default())
        .await;

    let credential_schema2 = context
        .db
        .credential_schemas
        .create("test 2", &organisation, Default::default())
        .await;

    let credential = context
        .db
        .credentials
        .create(
            &credential_schema1,
            CredentialStateEnum::Created,
            &identifier,
            "OPENID4VCI_DRAFT13",
            Default::default(),
        )
        .await;

    context
        .db
        .credentials
        .create(
            &credential_schema2,
            CredentialStateEnum::Created,
            &identifier,
            "OPENID4VCI_DRAFT13",
            Default::default(),
        )
        .await;

    // WHEN
    let resp = context
        .api
        .credentials
        .list(
            0,
            10,
            &organisation.id,
            Filters {
                search_text: Some("test 1"),
                search_type: Some(&[CREDENTIAL_SCHEMA_NAME]),
                ..Default::default()
            },
            None,
        )
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let credentials = resp.json_value().await;

    assert_eq!(credentials["totalItems"], 1);
    assert_eq!(credentials["totalPages"], 1);
    assert_eq!(credentials["values"].as_array().unwrap().len(), 1);
    credentials["values"][0]["id"].assert_eq(&credential.common().id);
}

#[tokio::test]
async fn test_get_list_credential_filter_by_claim_name() {
    // GIVEN
    let (context, organisation, _, identifier, ..) = TestContext::new_with_did(None).await;

    let claim_1 = Uuid::new_v4();
    let claim_2 = Uuid::new_v4();

    let credential_schema = context
        .db
        .credential_schemas
        .create_with_claims(
            &Uuid::new_v4(),
            "schema-1",
            &organisation,
            &[
                (claim_1, "super-name-100", false, "STRING", false),
                (claim_2, "super-name-200", false, "STRING", false),
            ],
            "MDOC",
            "schema-id",
        )
        .await;

    let credential_schema1 = context
        .db
        .credential_schemas
        .create("test 1", &organisation, Default::default())
        .await;

    let credential = context
        .db
        .credentials
        .create(
            &credential_schema,
            CredentialStateEnum::Offered,
            &identifier,
            "OPENID4VCI_DRAFT13",
            TestingCredentialParams {
                claims_data: Some(vec![
                    ClaimData {
                        schema_id: claim_1.into(),
                        path: "super-name-100".to_string(),
                        value: Some("extra-value-11".to_string()),
                        selectively_disclosable: false,
                    },
                    ClaimData {
                        schema_id: claim_2.into(),
                        path: "super-name-200".to_string(),
                        value: Some("extra-value-22".to_string()),
                        selectively_disclosable: false,
                    },
                ]),
                ..Default::default()
            },
        )
        .await;

    context
        .db
        .credentials
        .create(
            &credential_schema,
            CredentialStateEnum::Offered,
            &identifier,
            "OPENID4VCI_DRAFT13",
            TestingCredentialParams {
                claims_data: Some(vec![ClaimData {
                    schema_id: claim_2.into(),
                    path: "super-name-200".to_string(),
                    value: Some("extra-value-22".to_string()),
                    selectively_disclosable: false,
                }]),
                ..Default::default()
            },
        )
        .await;

    context
        .db
        .credentials
        .create(
            &credential_schema1,
            CredentialStateEnum::Created,
            &identifier,
            "OPENID4VCI_DRAFT13",
            Default::default(),
        )
        .await;

    // WHEN
    let resp = context
        .api
        .credentials
        .list(
            0,
            10,
            &organisation.id,
            Filters {
                search_text: Some("super-name-100"),
                search_type: Some(&[CLAIM_NAME]),
                ..Default::default()
            },
            None,
        )
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let credentials = resp.json_value().await;

    assert_eq!(credentials["totalItems"], 1);
    assert_eq!(credentials["totalPages"], 1);
    assert_eq!(credentials["values"].as_array().unwrap().len(), 1);
    credentials["values"][0]["id"].assert_eq(&credential.common().id);
}

#[tokio::test]
async fn test_get_list_credential_search_claim_name_sorted_by_schema_name_paginated() {
    // GIVEN
    let (context, organisation, _, identifier, ..) = TestContext::new_with_did(None).await;

    let mut credentials = vec![];
    for schema_name in ["schema-b", "schema-a", "schema-c"] {
        let claim = Uuid::new_v4();
        let credential_schema = context
            .db
            .credential_schemas
            .create_with_claims(
                &Uuid::new_v4(),
                schema_name,
                &organisation,
                &[(claim, "matching-claim", false, "STRING", false)],
                "JWT",
                &format!("schema-id-{schema_name}"),
            )
            .await;

        let credential = context
            .db
            .credentials
            .create(
                &credential_schema,
                CredentialStateEnum::Offered,
                &identifier,
                "OPENID4VCI_DRAFT13",
                TestingCredentialParams {
                    claims_data: Some(vec![ClaimData {
                        schema_id: claim.into(),
                        path: "matching-claim".to_string(),
                        value: Some("value".to_string()),
                        selectively_disclosable: false,
                    }]),
                    ..Default::default()
                },
            )
            .await;
        credentials.push((schema_name, credential.common().id));
    }

    // WHEN
    let resp = context
        .api
        .credentials
        .list(
            1,
            1,
            &organisation.id,
            Filters {
                search_text: Some("matching"),
                search_type: Some(&[CLAIM_NAME]),
                sort: Some("schema.name"),
                sort_direction: Some("DESC"),
                ..Default::default()
            },
            None,
        )
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let body = resp.json_value().await;

    assert_eq!(body["totalItems"], 3);
    assert_eq!(body["totalPages"], 3);
    let values = body["values"].as_array().unwrap();
    assert_eq!(values.len(), 1);
    // descending order is schema-c, schema-b, schema-a
    let (_, expected) = credentials
        .iter()
        .find(|(name, _)| *name == "schema-b")
        .unwrap();
    values[0]["id"].assert_eq(expected);
    assert_eq!(values[0]["schema"]["name"], "schema-b");
}

#[tokio::test]
async fn test_get_list_credential_filter_by_claim_value() {
    // GIVEN
    let (context, organisation, _, identifier, ..) = TestContext::new_with_did(None).await;

    let claim_1 = Uuid::new_v4();
    let claim_2 = Uuid::new_v4();

    let credential_schema = context
        .db
        .credential_schemas
        .create_with_claims(
            &Uuid::new_v4(),
            "schema-1",
            &organisation,
            &[
                (claim_1, "super-name-100", false, "STRING", false),
                (claim_2, "super-name-200", false, "STRING", false),
            ],
            "MDOC",
            "schema-id",
        )
        .await;

    let credential_schema1 = context
        .db
        .credential_schemas
        .create("test 1", &organisation, Default::default())
        .await;

    let credential = context
        .db
        .credentials
        .create(
            &credential_schema,
            CredentialStateEnum::Offered,
            &identifier,
            "OPENID4VCI_DRAFT13",
            TestingCredentialParams {
                claims_data: Some(vec![
                    ClaimData {
                        schema_id: claim_1.into(),
                        path: "super-name-100".to_string(),
                        value: Some("extra-value-11".to_string()),
                        selectively_disclosable: false,
                    },
                    ClaimData {
                        schema_id: claim_2.into(),
                        path: "super-name-200".to_string(),
                        value: Some("extra-value-22".to_string()),
                        selectively_disclosable: false,
                    },
                ]),
                ..Default::default()
            },
        )
        .await;

    context
        .db
        .credentials
        .create(
            &credential_schema,
            CredentialStateEnum::Offered,
            &identifier,
            "OPENID4VCI_DRAFT13",
            TestingCredentialParams {
                claims_data: Some(vec![ClaimData {
                    schema_id: claim_2.into(),
                    path: "super-name-200".to_string(),
                    value: Some("extra-value-33".to_string()),
                    selectively_disclosable: false,
                }]),
                ..Default::default()
            },
        )
        .await;

    context
        .db
        .credentials
        .create(
            &credential_schema1,
            CredentialStateEnum::Created,
            &identifier,
            "OPENID4VCI_DRAFT13",
            Default::default(),
        )
        .await;

    // WHEN
    let resp = context
        .api
        .credentials
        .list(
            0,
            10,
            &organisation.id,
            Filters {
                search_text: Some("extra-value-11"),
                search_type: Some(&[CLAIM_VALUE]),
                ..Default::default()
            },
            None,
        )
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let credentials = resp.json_value().await;

    assert_eq!(credentials["totalItems"], 1);
    assert_eq!(credentials["totalPages"], 1);
    assert_eq!(credentials["values"].as_array().unwrap().len(), 1);
    credentials["values"][0]["id"].assert_eq(&credential.common().id);
}

#[tokio::test]
async fn test_get_list_credential_filter_by_everything() {
    // GIVEN
    let (context, organisation, _, identifier, ..) = TestContext::new_with_did(None).await;

    let claim_1 = Uuid::new_v4();
    let claim_2 = Uuid::new_v4();

    let credential_schema = context
        .db
        .credential_schemas
        .create_with_claims(
            &Uuid::new_v4(),
            "schema-1",
            &organisation,
            &[
                (claim_1, "test 2", false, "STRING", false),
                (claim_2, "super-name-200", false, "STRING", false),
            ],
            "MDOC",
            "schema-id",
        )
        .await;

    let credential_schema1 = context
        .db
        .credential_schemas
        .create("test 1", &organisation, Default::default())
        .await;

    let credential1 = context
        .db
        .credentials
        .create(
            &credential_schema,
            CredentialStateEnum::Offered,
            &identifier,
            "OPENID4VCI_DRAFT13",
            TestingCredentialParams {
                claims_data: Some(vec![
                    ClaimData {
                        schema_id: claim_1.into(),
                        path: "test 2".to_string(),
                        value: Some("extra-value-11".to_string()),
                        selectively_disclosable: false,
                    },
                    ClaimData {
                        schema_id: claim_2.into(),
                        path: "super-name-200".to_string(),
                        value: Some("extra-value-22".to_string()),
                        selectively_disclosable: false,
                    },
                ]),
                ..Default::default()
            },
        )
        .await;

    let credential2 = context
        .db
        .credentials
        .create(
            &credential_schema,
            CredentialStateEnum::Offered,
            &identifier,
            "OPENID4VCI_DRAFT13",
            TestingCredentialParams {
                claims_data: Some(vec![ClaimData {
                    schema_id: claim_2.into(),
                    path: "super-name-200".to_string(),
                    value: Some("test 3".to_string()),
                    selectively_disclosable: false,
                }]),
                ..Default::default()
            },
        )
        .await;

    let credential3 = context
        .db
        .credentials
        .create(
            &credential_schema1,
            CredentialStateEnum::Created,
            &identifier,
            "OPENID4VCI_DRAFT13",
            Default::default(),
        )
        .await;

    // WHEN
    let resp = context
        .api
        .credentials
        .list(
            0,
            10,
            &organisation.id,
            Filters {
                search_text: Some("test"),
                search_type: Some(&[CLAIM_VALUE, CLAIM_NAME, CREDENTIAL_SCHEMA_NAME]),
                ..Default::default()
            },
            None,
        )
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let credentials = resp.json_value().await;

    assert_eq!(credentials["totalItems"], 3);
    assert_eq!(credentials["totalPages"], 1);
    assert_eq!(credentials["values"].as_array().unwrap().len(), 3);
    let ids = credentials["values"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["id"].as_str().unwrap().to_owned())
        .collect::<HashSet<_>>();
    assert_eq!(
        ids,
        HashSet::from_iter([
            credential1.common().id.to_string(),
            credential2.common().id.to_string(),
            credential3.common().id.to_string(),
        ])
    );
}

#[tokio::test]
async fn test_get_list_credential_filter_by_formats() {
    let config = indoc::indoc! {"
        format:
          CUSTOM_JWT:
            type: JWT
            display: Custom JWT
            order: 301
            params:
              public:
                expirationSeconds: 63072000
                leewaySeconds: 60
                embedLayoutProperties: true
                revocationMethod: BITSTRINGSTATUSLIST
    "};
    let (context, organisation, _, identifier, ..) =
        TestContext::new_with_did(Some(config.to_string())).await;
    let credential_schema = context
        .db
        .credential_schemas
        .create(
            "test",
            &organisation,
            TestingCreateSchemaParams {
                formats: Some(vec![
                    ("JWT".into(), "jwt-schema".to_string()),
                    ("CUSTOM_JWT".into(), "custom-jwt-schema".to_string()),
                    ("MDOC".into(), "mdoc-schema".to_string()),
                ]),
                ..Default::default()
            },
        )
        .await;

    // All credentials share a schema, but each has its own format.
    let formats = credential_schema.formats.as_ref().await.unwrap();
    let mut credentials = Vec::new();
    for format in formats.iter() {
        let credential = context
            .db
            .credentials
            .create(
                &credential_schema,
                CredentialStateEnum::Accepted,
                &identifier,
                "OPENID4VCI_DRAFT13",
                TestingCredentialParams {
                    format: Some(format.clone()),
                    ..Default::default()
                },
            )
            .await;
        credentials.push((
            format.format.to_string(),
            credential.common().id.to_string(),
        ));
    }

    let format_id = formats[0].id.to_string();
    for requested_formats in [
        vec!["JWT"],
        vec!["CUSTOM_JWT"],
        vec!["JWT", "MDOC"],
        vec!["JWT", "JWT"],
        vec!["JWT", "UNKNOWN"],
        vec!["UNKNOWN"],
        vec![format_id.as_str()],
    ] {
        let resp = context
            .api
            .credentials
            .list(
                0,
                10,
                &organisation.id,
                Filters {
                    formats: Some(&requested_formats),
                    ..Default::default()
                },
                None,
            )
            .await;

        assert_eq!(resp.status(), 200);
        let response = resp.json_value().await;
        let expected_ids = credentials
            .iter()
            .filter(|(format, _)| requested_formats.contains(&format.as_str()))
            .map(|(_, id)| id.as_str())
            .collect::<HashSet<_>>();
        let values = response["values"].as_array().unwrap();
        let actual_ids = values
            .iter()
            .map(|credential| credential["id"].as_str().unwrap())
            .collect::<HashSet<_>>();
        assert_eq!(actual_ids, expected_ids, "formats: {requested_formats:?}");
        assert_eq!(response["totalItems"], expected_ids.len());
        assert_eq!(values.len(), expected_ids.len());
    }
}

#[tokio::test]
async fn test_get_list_credential_filter_by_profiles() {
    // GIVEN
    let (context, organisation, _, identifier, ..) = TestContext::new_with_did(None).await;
    let credential_schema = context
        .db
        .credential_schemas
        .create("test", &organisation, Default::default())
        .await;

    let profile_1 = "profile-test-1";
    let profile_2 = "profile-test-2";

    // Create credential with profile 1
    let credential_with_profile_1 = context
        .db
        .credentials
        .create(
            &credential_schema,
            CredentialStateEnum::Created,
            &identifier,
            "OPENID4VCI_DRAFT13",
            TestingCredentialParams {
                profile: Some(profile_1.to_string()),
                ..Default::default()
            },
        )
        .await;

    // Create credential with profile 2
    context
        .db
        .credentials
        .create(
            &credential_schema,
            CredentialStateEnum::Created,
            &identifier,
            "OPENID4VCI_DRAFT13",
            TestingCredentialParams {
                profile: Some(profile_2.to_string()),
                ..Default::default()
            },
        )
        .await;

    // Create credential without profile
    context
        .db
        .credentials
        .create(
            &credential_schema,
            CredentialStateEnum::Created,
            &identifier,
            "OPENID4VCI_DRAFT13",
            TestingCredentialParams::default(),
        )
        .await;

    // WHEN - Filter by profile 1
    let resp = context
        .api
        .credentials
        .list(
            0,
            10,
            &organisation.id,
            Filters {
                profiles: Some(&[profile_1]),
                ..Default::default()
            },
            None,
        )
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let credentials = resp.json_value().await;

    assert_eq!(credentials["totalItems"], 1);
    assert_eq!(credentials["totalPages"], 1);
    assert_eq!(credentials["values"].as_array().unwrap().len(), 1);
    credentials["values"][0]["id"].assert_eq(&credential_with_profile_1.common().id);
    credentials["values"][0]["profile"].assert_eq(&profile_1.to_string());

    // WHEN - Filter without profile
    let resp = context
        .api
        .credentials
        .list(0, 10, &organisation.id, Filters::none(), None)
        .await;

    // THEN - All credentials are returned
    assert_eq!(resp.status(), 200);
    let credentials = resp.json_value().await;

    assert_eq!(credentials["totalItems"], 3);
    assert_eq!(credentials["totalPages"], 1);
    assert_eq!(credentials["values"].as_array().unwrap().len(), 3);

    // WHEN - Filter by non-existent profile
    let resp = context
        .api
        .credentials
        .list(
            0,
            10,
            &organisation.id,
            Filters {
                profiles: Some(&["non-existent-profile"]),
                ..Default::default()
            },
            None,
        )
        .await;

    // THEN - No credentials are returned
    assert_eq!(resp.status(), 200);
    let credentials = resp.json_value().await;

    assert_eq!(credentials["totalItems"], 0);
    assert_eq!(credentials["totalPages"], 0);
    assert_eq!(credentials["values"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn test_get_list_credential_filter_by_date() {
    // GIVEN
    let (context, organisation, _, identifier, ..) = TestContext::new_with_did(None).await;
    let credential_schema = context
        .db
        .credential_schemas
        .create("test", &organisation, Default::default())
        .await;

    let accepted_credential = context
        .db
        .credentials
        .create(
            &credential_schema,
            CredentialStateEnum::Accepted,
            &identifier,
            "OPENID4VCI_DRAFT13",
            Default::default(),
        )
        .await;

    let _pending_credential = context
        .db
        .credentials
        .create(
            &credential_schema,
            CredentialStateEnum::Pending,
            &identifier,
            "OPENID4VCI_DRAFT13",
            Default::default(),
        )
        .await;

    let revoked_credential = context
        .db
        .credentials
        .create(
            &credential_schema,
            CredentialStateEnum::Revoked,
            &identifier,
            "OPENID4VCI_DRAFT13",
            Default::default(),
        )
        .await;

    let pivot_date = accepted_credential.common().created_date;

    // matches all credentials
    let resp = context
        .api
        .credentials
        .list(
            0,
            10,
            &organisation.id,
            Filters {
                created_date_after: Some(pivot_date - Duration::seconds(20)),
                created_date_before: Some(pivot_date + Duration::seconds(20)),
                last_modified_after: Some(pivot_date - Duration::seconds(20)),
                last_modified_before: Some(pivot_date + Duration::seconds(20)),
                ..Default::default()
            },
            None,
        )
        .await;

    assert_eq!(resp.status(), 200);
    let credentials = resp.json_value().await;
    assert_eq!(credentials["totalItems"], 3);

    // matches only issued
    let resp = context
        .api
        .credentials
        .list(
            0,
            10,
            &organisation.id,
            Filters {
                issuance_date_after: Some(pivot_date - Duration::seconds(20)),
                issuance_date_before: Some(pivot_date + Duration::seconds(20)),
                ..Default::default()
            },
            None,
        )
        .await;

    assert_eq!(resp.status(), 200);
    let credentials = resp.json_value().await;
    assert_eq!(credentials["totalItems"], 1);
    assert_eq!(
        credentials["values"][0]["id"],
        accepted_credential.common().id.to_string()
    );

    // matches only revoked
    let resp = context
        .api
        .credentials
        .list(
            0,
            10,
            &organisation.id,
            Filters {
                revocation_date_after: Some(pivot_date - Duration::seconds(20)),
                revocation_date_before: Some(pivot_date + Duration::seconds(20)),
                ..Default::default()
            },
            None,
        )
        .await;

    assert_eq!(resp.status(), 200);
    let credentials = resp.json_value().await;
    assert_eq!(credentials["totalItems"], 1);
    assert_eq!(
        credentials["values"][0]["id"],
        revoked_credential.common().id.to_string()
    );
}

#[tokio::test]
async fn test_get_list_credential_filter_by_expires_at() {
    // GIVEN
    let (context, organisation, _, identifier, ..) = TestContext::new_with_did(None).await;
    let credential_schema = context
        .db
        .credential_schemas
        .create("test", &organisation, Default::default())
        .await;

    let pivot_date = get_dummy_date();

    let expiring_credential = context
        .db
        .credentials
        .create(
            &credential_schema,
            CredentialStateEnum::Accepted,
            &identifier,
            "OPENID4VCI_DRAFT13",
            TestingCredentialParams {
                expires_at: Some(pivot_date),
                ..Default::default()
            },
        )
        .await;

    let _non_expiring_credential = context
        .db
        .credentials
        .create(
            &credential_schema,
            CredentialStateEnum::Accepted,
            &identifier,
            "OPENID4VCI_DRAFT13",
            Default::default(),
        )
        .await;

    // WHEN
    let resp = context
        .api
        .credentials
        .list(
            0,
            10,
            &organisation.id,
            Filters {
                expires_at_after: Some(pivot_date - Duration::seconds(20)),
                expires_at_before: Some(pivot_date + Duration::seconds(20)),
                ..Default::default()
            },
            None,
        )
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let credentials = resp.json_value().await;
    assert_eq!(credentials["totalItems"], 1);
    assert_eq!(
        credentials["values"][0]["id"],
        expiring_credential.common().id.to_string()
    );
    let returned_expires_at = OffsetDateTime::parse(
        credentials["values"][0]["expiresAt"].as_str().unwrap(),
        &Rfc3339,
    )
    .unwrap();
    assert_eq!(returned_expires_at, pivot_date);
}

#[tokio::test]
async fn test_get_list_credential_sort_by_expires_at() {
    // GIVEN
    let (context, organisation, _, identifier, ..) = TestContext::new_with_did(None).await;
    let credential_schema = context
        .db
        .credential_schemas
        .create("test", &organisation, Default::default())
        .await;

    let pivot_date = get_dummy_date();

    let mut credential_ids = vec![];
    for offset in [Duration::days(2), Duration::days(0), Duration::days(1)] {
        let credential = context
            .db
            .credentials
            .create(
                &credential_schema,
                CredentialStateEnum::Accepted,
                &identifier,
                "OPENID4VCI_DRAFT13",
                TestingCredentialParams {
                    expires_at: Some(pivot_date + offset),
                    ..Default::default()
                },
            )
            .await;
        credential_ids.push(credential.common().id);
    }

    // WHEN
    let resp = context
        .api
        .credentials
        .list(
            0,
            10,
            &organisation.id,
            Filters {
                sort: Some("expiresAt"),
                sort_direction: Some("ASC"),
                ..Default::default()
            },
            None,
        )
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let credentials = resp.json_value().await;
    assert_eq!(credentials["totalItems"], 3);
    let returned_ids: Vec<String> = credentials["values"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        returned_ids,
        vec![
            credential_ids[1].to_string(),
            credential_ids[2].to_string(),
            credential_ids[0].to_string(),
        ]
    );

    // WHEN sorting descending
    let resp = context
        .api
        .credentials
        .list(
            0,
            10,
            &organisation.id,
            Filters {
                sort: Some("expiresAt"),
                sort_direction: Some("DESC"),
                ..Default::default()
            },
            None,
        )
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let credentials = resp.json_value().await;
    let returned_ids: Vec<String> = credentials["values"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        returned_ids,
        vec![
            credential_ids[0].to_string(),
            credential_ids[2].to_string(),
            credential_ids[1].to_string(),
        ]
    );
}

#[tokio::test]
async fn test_get_list_credential_filter_by_schema_ids() {
    // GIVEN
    let (context, organisation, _, identifier, ..) = TestContext::new_with_did(None).await;
    let credential_schema1 = context
        .db
        .credential_schemas
        .create("test 1", &organisation, Default::default())
        .await;

    let credential_schema2 = context
        .db
        .credential_schemas
        .create("test 2", &organisation, Default::default())
        .await;

    let credential = context
        .db
        .credentials
        .create(
            &credential_schema1,
            CredentialStateEnum::Created,
            &identifier,
            "OPENID4VCI_DRAFT13",
            Default::default(),
        )
        .await;

    context
        .db
        .credentials
        .create(
            &credential_schema2,
            CredentialStateEnum::Created,
            &identifier,
            "OPENID4VCI_DRAFT13",
            Default::default(),
        )
        .await;

    // WHEN
    let resp = context
        .api
        .credentials
        .list(
            0,
            10,
            &organisation.id,
            Filters {
                credential_schema_ids: Some(&[&credential_schema1
                    .single_format()
                    .await
                    .ecosystem_schema_id]),
                ..Default::default()
            },
            None,
        )
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let credentials = resp.json_value().await;

    assert_eq!(credentials["totalItems"], 1);
    assert_eq!(credentials["totalPages"], 1);
    assert_eq!(credentials["values"].as_array().unwrap().len(), 1);
    credentials["values"][0]["id"].assert_eq(&credential.common().id);
}

#[tokio::test]
async fn test_get_list_credential_sorted_by_issuer_paginated() {
    // GIVEN
    let (context, organisation, _, _, key) = TestContext::new_with_did(None).await;
    let credential_schema = context
        .db
        .credential_schemas
        .create("test", &organisation, Default::default())
        .await;

    let mut credentials = vec![];
    for issuer_name in ["issuer-b", "issuer-a"] {
        let did = context
            .db
            .dids
            .create(
                organisation.clone(),
                TestingDidParams {
                    keys: Some(vec![
                        RelatedKey {
                            role: KeyRole::AssertionMethod,
                            key: key.to_owned(),
                            reference: "1".to_string(),
                        },
                        RelatedKey {
                            role: KeyRole::Authentication,
                            key: key.to_owned(),
                            reference: "1".to_string(),
                        },
                    ]),
                    did: Some(DidValue::from_str(&format!("did:key:zDna{issuer_name}")).unwrap()),
                    ..Default::default()
                },
            )
            .await;
        let identifier = context
            .db
            .identifiers
            .create(
                &organisation,
                TestingIdentifierParams {
                    did: Some(did),
                    r#type: Some(IdentifierType::Did),
                    name: Some(issuer_name.to_string()),
                    ..Default::default()
                },
            )
            .await;
        let credential = context
            .db
            .credentials
            .create(
                &credential_schema,
                CredentialStateEnum::Created,
                &identifier,
                "OPENID4VCI_DRAFT13",
                Default::default(),
            )
            .await;
        credentials.push((issuer_name, credential.common().id));
    }

    // WHEN
    let resp = context
        .api
        .credentials
        .list(
            0,
            1,
            &organisation.id,
            Filters {
                sort: Some("issuer"),
                sort_direction: Some("ASC"),
                ..Default::default()
            },
            None,
        )
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let body = resp.json_value().await;

    assert_eq!(body["totalItems"], 2);
    assert_eq!(body["totalPages"], 2);
    let values = body["values"].as_array().unwrap();
    assert_eq!(values.len(), 1);
    let (_, expected) = credentials
        .iter()
        .find(|(name, _)| *name == "issuer-a")
        .unwrap();
    values[0]["id"].assert_eq(expected);
}

#[tokio::test]
async fn test_get_list_credential_filter_by_issuers() {
    // GIVEN
    let (context, organisation, _, identifier, key) = TestContext::new_with_did(None).await;
    let credential_schema = context
        .db
        .credential_schemas
        .create("test", &organisation, Default::default())
        .await;

    let credential = context
        .db
        .credentials
        .create(
            &credential_schema,
            CredentialStateEnum::Created,
            &identifier,
            "OPENID4VCI_DRAFT13",
            Default::default(),
        )
        .await;

    let did2 = context
        .db
        .dids
        .create(
            organisation.clone(),
            TestingDidParams {
                keys: Some(vec![
                    RelatedKey {
                        role: KeyRole::AssertionMethod,
                        key: key.to_owned(),
                        reference: "1".to_string(),
                    },
                    RelatedKey {
                        role: KeyRole::Authentication,
                        key: key.to_owned(),
                        reference: "1".to_string(),
                    },
                ]),
                did: Some(DidValue::from_str("did:key:zDna222").unwrap()),
                ..Default::default()
            },
        )
        .await;
    let identifier2 = context
        .db
        .identifiers
        .create(
            &organisation,
            TestingIdentifierParams {
                did: Some(did2),
                r#type: Some(IdentifierType::Did),
                ..Default::default()
            },
        )
        .await;

    context
        .db
        .credentials
        .create(
            &credential_schema,
            CredentialStateEnum::Created,
            &identifier2,
            "OPENID4VCI_DRAFT13",
            Default::default(),
        )
        .await;

    // WHEN
    let resp = context
        .api
        .credentials
        .list(
            0,
            10,
            &organisation.id,
            Filters {
                issuers: Some(&[identifier.id]),
                ..Default::default()
            },
            None,
        )
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let credentials = resp.json_value().await;

    assert_eq!(credentials["totalItems"], 1);
    assert_eq!(credentials["totalPages"], 1);
    assert_eq!(credentials["values"].as_array().unwrap().len(), 1);
    credentials["values"][0]["id"].assert_eq(&credential.common().id);
}

#[tokio::test]
async fn test_get_list_credential_filter_by_states() {
    // GIVEN
    let (context, organisation, _, identifier, ..) = TestContext::new_with_did(None).await;
    let credential_schema = context
        .db
        .credential_schemas
        .create("test", &organisation, Default::default())
        .await;

    // Create credential with state created
    let credential_with_created_state = context
        .db
        .credentials
        .create(
            &credential_schema,
            CredentialStateEnum::Created,
            &identifier,
            "OPENID4VCI_DRAFT13",
            TestingCredentialParams {
                ..Default::default()
            },
        )
        .await;

    // Create credential with state accepted
    context
        .db
        .credentials
        .create(
            &credential_schema,
            CredentialStateEnum::Accepted,
            &identifier,
            "OPENID4VCI_DRAFT13",
            TestingCredentialParams {
                ..Default::default()
            },
        )
        .await;

    // Create credential with pending state
    context
        .db
        .credentials
        .create(
            &credential_schema,
            CredentialStateEnum::Pending,
            &identifier,
            "OPENID4VCI_DRAFT13",
            TestingCredentialParams::default(),
        )
        .await;

    // WHEN - Filter by single state - CREATED
    let resp = context
        .api
        .credentials
        .list(
            0,
            10,
            &organisation.id,
            Filters {
                states: Some(&["CREATED"]),
                ..Default::default()
            },
            None,
        )
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let credentials = resp.json_value().await;

    assert_eq!(credentials["totalItems"], 1);
    assert_eq!(credentials["totalPages"], 1);
    assert_eq!(credentials["values"].as_array().unwrap().len(), 1);
    credentials["values"][0]["id"].assert_eq(&credential_with_created_state.common().id);
    credentials["values"][0]["state"].assert_eq(&"CREATED".to_string());

    // WHEN - Filter by multiple states - ACCEPTED, PENDING
    let resp = context
        .api
        .credentials
        .list(
            0,
            10,
            &organisation.id,
            Filters {
                states: Some(&["ACCEPTED", "PENDING"]),
                ..Default::default()
            },
            None,
        )
        .await;

    // THEN - two credentials are returned
    assert_eq!(resp.status(), 200);
    let credentials = resp.json_value().await;

    assert_eq!(credentials["totalItems"], 2);
    assert_eq!(credentials["totalPages"], 1);
    assert_eq!(credentials["values"].as_array().unwrap().len(), 2);

    // WHEN - Filter by non-existent state
    let resp = context
        .api
        .credentials
        .list(
            0,
            10,
            &organisation.id,
            Filters {
                states: Some(&["non-existent-state"]),
                ..Default::default()
            },
            None,
        )
        .await;

    // THEN - No credentials are returned
    assert_eq!(resp.status(), 400);
    let error_response = resp.json_value().await;

    assert_eq!(error_response["code"], "BR_0084");
    assert_eq!(error_response["message"], "General input validation error");
}

#[tokio::test]
async fn test_get_list_credential_holder_permission() {
    // GIVEN
    let org_id = Uuid::new_v4();
    let StsSetup {
        config,
        token,
        mock_server: _mock_server,
    } = setup_sts(vec!["HOLDER_CREDENTIAL_LIST"], Some(org_id)).await;

    let context = TestContext::new(Some(config)).await;
    let base_url = &context.config.app.core_base_url;
    context
        .db
        .organisations
        .create_with(TestingOrganisationParams {
            id: Some(org_id.into()),
            ..Default::default()
        })
        .await;

    // WHEN - Filter by Holder role
    let resp = http_client()
        .get(format!(
            "{base_url}/api/credential/v1?page=0&pageSize=1&organisationId={org_id}&roles%5B%5D=HOLDER"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();

    // THEN
    assert_eq!(resp.status(), 200);

    // WHEN - Filter by Holder & Issuer role
    let resp = http_client()
        .get(format!(
            "{base_url}/api/credential/v1?page=0&pageSize=1&organisationId={org_id}&roles%5B%5D=HOLDER&roles%5B%5D=ISSUER"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();

    // THEN
    assert_eq!(resp.status(), 403);

    // WHEN - No role filter
    let resp = http_client()
        .get(format!(
            "{base_url}/api/credential/v1?page=0&pageSize=1&organisationId={org_id}"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();

    // THEN
    assert_eq!(resp.status(), 403);
}
