use std::collections::HashSet;
use std::str::FromStr;

use one_core::model::credential_schema::CredentialSchema;
use one_core::model::did::{KeyRole, RelatedKey};
use one_core::model::identifier::{Identifier, IdentifierType};
use one_core::model::interaction::InteractionType;
use one_core::model::key::Key;
use one_core::model::organisation::Organisation;
use one_core::model::proof::{ProofRole, ProofStateEnum};
use one_core::model::proof_schema::ProofSchema;
use rstest::rstest;
use shared_types::{DidValue, ProofId};
use similar_asserts::assert_eq;
use time::Duration;

use crate::fixtures::{TestingDidParams, TestingIdentifierParams, create_organisation};
use crate::utils::api_clients::proofs::ProofFilters;
use crate::utils::context::TestContext;
use crate::utils::db_clients::proof_schemas::{CreateProofClaim, CreateProofInputSchema};
use crate::utils::db_clients::proofs::TestingProofParams;
use crate::utils::field_match::FieldHelpers;

#[tokio::test]
async fn test_list_proof_success() {
    // GIVEN
    let (context, organisation) = TestContext::new_with_organisation(None).await;

    let verifier_key = context
        .db
        .keys
        .create(&organisation, Default::default())
        .await;

    let verifier_did = context
        .db
        .dids
        .create(
            organisation.clone(),
            TestingDidParams {
                keys: Some(vec![RelatedKey {
                    role: KeyRole::AssertionMethod,
                    key: verifier_key.to_owned(),
                    reference: "1".to_string(),
                }]),
                ..Default::default()
            },
        )
        .await;
    let verifier_identifier = context
        .db
        .identifiers
        .create(
            &organisation,
            TestingIdentifierParams {
                did: Some(verifier_did.clone()),
                r#type: Some(IdentifierType::Did),
                is_remote: Some(false),
                ..Default::default()
            },
        )
        .await;

    let credential_schema = context
        .db
        .credential_schemas
        .create("test", &organisation, Default::default())
        .await;

    let claim_schema = &credential_schema.claim_schemas.as_ref().await.unwrap()[0];

    let proof_schema = context
        .db
        .proof_schemas
        .create(
            "proof-schema-name",
            &organisation,
            vec![CreateProofInputSchema {
                claims: vec![CreateProofClaim {
                    id: claim_schema.id,
                    key: &claim_schema.key,
                    required: true,
                    data_type: &claim_schema.data_type,
                    array: false,
                }],
                credential_schema: &credential_schema,
            }],
        )
        .await;

    let mut proofs = HashSet::new();

    for _ in 1..15 {
        let proof = context
            .db
            .proofs
            .create(
                ProofStateEnum::Requested,
                "OPENID4VP_FINAL1",
                TestingProofParams {
                    verifier_identifier: Some(verifier_identifier.clone()),
                    verifier_key: Some(verifier_key.to_owned()),
                    proof_schema: Some(proof_schema.clone()),
                    engagement: Some("NFC".to_string()),
                    ..Default::default()
                },
            )
            .await;

        proofs.insert(proof.id);
    }

    // WHEN
    let resp = context
        .api
        .proofs
        .list(0, 10, &organisation.id, Default::default())
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let resp = resp.json_value().await;

    assert_eq!(resp["totalItems"], 14);
    assert_eq!(resp["totalPages"], 2);
    assert_eq!(resp["values"].as_array().unwrap().len(), 10);
    for i in 0..9 {
        assert_eq!(resp["values"][i]["engagement"], "NFC");
    }
}

struct ProofListFixture {
    context: TestContext,
    organisation: Organisation,
    verifier_identifier: Identifier,
    verifier_key: Key,
    credential_schema: CredentialSchema,
}

impl ProofListFixture {
    async fn new() -> Self {
        let (context, organisation) = TestContext::new_with_organisation(None).await;
        let verifier_key = context
            .db
            .keys
            .create(&organisation, Default::default())
            .await;
        let verifier_did = context
            .db
            .dids
            .create(
                organisation.clone(),
                TestingDidParams {
                    keys: Some(vec![RelatedKey {
                        role: KeyRole::AssertionMethod,
                        key: verifier_key.clone(),
                        reference: "1".to_string(),
                    }]),
                    ..Default::default()
                },
            )
            .await;
        let verifier_identifier = context
            .db
            .identifiers
            .create(
                &organisation,
                TestingIdentifierParams {
                    did: Some(verifier_did),
                    r#type: Some(IdentifierType::Did),
                    is_remote: Some(false),
                    ..Default::default()
                },
            )
            .await;
        let credential_schema = context
            .db
            .credential_schemas
            .create("test", &organisation, Default::default())
            .await;

        Self {
            context,
            organisation,
            verifier_identifier,
            verifier_key,
            credential_schema,
        }
    }

    async fn create_schema(&self, name: &str) -> ProofSchema {
        let claims = self.credential_schema.claim_schemas.as_ref().await.unwrap();
        let claim = &claims[0];
        self.context
            .db
            .proof_schemas
            .create(
                name,
                &self.organisation,
                vec![CreateProofInputSchema {
                    claims: vec![CreateProofClaim {
                        id: claim.id,
                        key: &claim.key,
                        required: true,
                        data_type: &claim.data_type,
                        array: false,
                    }],
                    credential_schema: &self.credential_schema,
                }],
            )
            .await
    }

    async fn create_proof(
        &self,
        schema: &ProofSchema,
        state: ProofStateEnum,
        verifier: &Identifier,
    ) -> ProofId {
        self.context
            .db
            .proofs
            .create(
                state,
                "OPENID4VP_FINAL1",
                TestingProofParams {
                    verifier_identifier: Some(verifier.clone()),
                    verifier_key: Some(self.verifier_key.clone()),
                    proof_schema: Some(schema.clone()),
                    ..Default::default()
                },
            )
            .await
            .id
    }
}

#[tokio::test]
async fn test_list_proofs_by_ids() {
    let fixture = ProofListFixture::new().await;
    let schema = fixture.create_schema("proof-schema-name").await;
    let mut proofs = vec![];
    for _ in 0..4 {
        proofs.push(
            fixture
                .create_proof(
                    &schema,
                    ProofStateEnum::Requested,
                    &fixture.verifier_identifier,
                )
                .await,
        );
    }

    let resp = fixture
        .context
        .api
        .proofs
        .list(
            0,
            10,
            &fixture.organisation.id,
            ProofFilters {
                ids: Some(&proofs),
                ..Default::default()
            },
        )
        .await;

    assert_eq!(resp.status(), 200);
    let resp = resp.json_value().await;
    assert_eq!(resp["totalItems"], 4);
    assert_eq!(resp["totalPages"], 1);

    let result_proofs: HashSet<ProofId> = resp["values"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["id"].parse())
        .collect();
    assert_eq!(result_proofs.len(), 4);
    assert_eq!(HashSet::from_iter(proofs), result_proofs);
}

#[rstest]
#[case::name((|schema| ProofFilters {
    name: Some(&schema.name),
    ..Default::default()
}) as fn(&ProofSchema) -> ProofFilters<'_>)]
#[case::schema_ids((|schema| ProofFilters {
    proof_schema_ids: Some(std::slice::from_ref(&schema.id)),
    ..Default::default()
}) as fn(&ProofSchema) -> ProofFilters<'_>)]
#[tokio::test]
async fn test_list_proofs_by_schema(#[case] filter: fn(&ProofSchema) -> ProofFilters<'_>) {
    let fixture = ProofListFixture::new().await;
    let matching_schema = fixture.create_schema("proof-schema-name").await;
    let other_schema = fixture.create_schema("other-schema").await;
    let mut proofs = vec![];
    for _ in 0..4 {
        proofs.push(
            fixture
                .create_proof(
                    &matching_schema,
                    ProofStateEnum::Requested,
                    &fixture.verifier_identifier,
                )
                .await,
        );
    }
    fixture
        .create_proof(
            &other_schema,
            ProofStateEnum::Requested,
            &fixture.verifier_identifier,
        )
        .await;

    let resp = fixture
        .context
        .api
        .proofs
        .list(0, 10, &fixture.organisation.id, filter(&matching_schema))
        .await;

    assert_eq!(resp.status(), 200);
    let resp = resp.json_value().await;
    assert_eq!(resp["totalItems"], 4);
    assert_eq!(resp["totalPages"], 1);

    let result_proofs: HashSet<ProofId> = resp["values"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["id"].parse())
        .collect();
    assert_eq!(result_proofs.len(), 4);
    assert_eq!(HashSet::from_iter(proofs), result_proofs);
}

#[tokio::test]
async fn test_list_proofs_by_verifiers() {
    let fixture = ProofListFixture::new().await;
    let schema = fixture.create_schema("proof-schema-name").await;

    let did = fixture
        .context
        .db
        .dids
        .create(
            fixture.organisation.clone(),
            TestingDidParams {
                keys: Some(vec![
                    RelatedKey {
                        role: KeyRole::AssertionMethod,
                        key: fixture.verifier_key.to_owned(),
                        reference: "1".to_string(),
                    },
                    RelatedKey {
                        role: KeyRole::Authentication,
                        key: fixture.verifier_key.to_owned(),
                        reference: "1".to_string(),
                    },
                ]),
                did: Some(DidValue::from_str("did:key:zDna2").unwrap()),
                ..Default::default()
            },
        )
        .await;
    let other_verifier = fixture
        .context
        .db
        .identifiers
        .create(
            &fixture.organisation,
            TestingIdentifierParams {
                did: Some(did),
                r#type: Some(IdentifierType::Did),
                ..Default::default()
            },
        )
        .await;
    let proof_id = fixture
        .create_proof(
            &schema,
            ProofStateEnum::Requested,
            &fixture.verifier_identifier,
        )
        .await;
    fixture
        .create_proof(&schema, ProofStateEnum::Requested, &other_verifier)
        .await;

    let resp = fixture
        .context
        .api
        .proofs
        .list(
            0,
            10,
            &fixture.organisation.id,
            ProofFilters {
                verifiers: Some(&[fixture.verifier_identifier.id]),
                ..Default::default()
            },
        )
        .await;

    assert_eq!(resp.status(), 200);
    let resp = resp.json_value().await;
    assert_eq!(resp["totalItems"], 1);
    assert_eq!(resp["totalPages"], 1);
    assert_eq!(resp["values"].as_array().unwrap().len(), 1);
    resp["values"][0]["id"].assert_eq(&proof_id);
}

#[tokio::test]
async fn test_list_proofs_by_state() {
    let fixture = ProofListFixture::new().await;
    let schema = fixture.create_schema("proof-schema-name").await;
    let mut proofs = vec![];
    for _ in 0..4 {
        proofs.push(
            fixture
                .create_proof(
                    &schema,
                    ProofStateEnum::Requested,
                    &fixture.verifier_identifier,
                )
                .await,
        );
    }
    fixture
        .create_proof(&schema, ProofStateEnum::Error, &fixture.verifier_identifier)
        .await;

    let resp = fixture
        .context
        .api
        .proofs
        .list(
            0,
            10,
            &fixture.organisation.id,
            ProofFilters {
                states: Some(&[ProofStateEnum::Requested]),
                ..Default::default()
            },
        )
        .await;

    assert_eq!(resp.status(), 200);
    let resp = resp.json_value().await;
    assert_eq!(resp["totalItems"], 4);
    assert_eq!(resp["totalPages"], 1);

    let result_proofs: HashSet<ProofId> = resp["values"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["id"].parse())
        .collect();
    assert_eq!(result_proofs.len(), 4);
    assert_eq!(HashSet::from_iter(proofs), result_proofs);
}

#[tokio::test]
async fn test_list_proof_with_retain_date() {
    // GIVEN
    let (context, organisation) = TestContext::new_with_organisation(None).await;

    let verifier_key = context
        .db
        .keys
        .create(&organisation, Default::default())
        .await;

    let verifier_did = context
        .db
        .dids
        .create(
            organisation.clone(),
            TestingDidParams {
                keys: Some(vec![RelatedKey {
                    role: KeyRole::AssertionMethod,
                    key: verifier_key.to_owned(),
                    reference: "1".to_string(),
                }]),
                ..Default::default()
            },
        )
        .await;
    let verifier_identifier = context
        .db
        .identifiers
        .create(
            &organisation,
            TestingIdentifierParams {
                did: Some(verifier_did.clone()),
                r#type: Some(IdentifierType::Did),
                is_remote: Some(false),
                ..Default::default()
            },
        )
        .await;

    let credential_schema = context
        .db
        .credential_schemas
        .create("test", &organisation, Default::default())
        .await;

    let claim_schema = &credential_schema.claim_schemas.as_ref().await.unwrap()[0];

    let proof_schema = context
        .db
        .proof_schemas
        .create(
            "proof-schema-name",
            &organisation,
            vec![CreateProofInputSchema {
                claims: vec![CreateProofClaim {
                    id: claim_schema.id,
                    key: &claim_schema.key,
                    required: true,
                    data_type: &claim_schema.data_type,
                    array: false,
                }],
                credential_schema: &credential_schema,
            }],
        )
        .await;

    context
        .db
        .proofs
        .create(
            ProofStateEnum::Accepted,
            "OPENID4VP_FINAL1",
            TestingProofParams {
                verifier_identifier: Some(verifier_identifier.clone()),
                verifier_key: Some(verifier_key.to_owned()),
                proof_schema: Some(proof_schema.clone()),
                ..Default::default()
            },
        )
        .await;

    // WHEN
    let resp = context
        .api
        .proofs
        .list(0, 10, &organisation.id, Default::default())
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let resp = resp.json_value().await;

    assert_eq!(resp["totalItems"], 1);
    assert_eq!(resp["totalPages"], 1);
    assert_eq!(resp["values"].as_array().unwrap().len(), 1);
    assert!(
        resp["values"]
            .as_array()
            .unwrap()
            .iter()
            .all(|proof| !proof["retainUntilDate"].is_null())
    )
}

#[tokio::test]
async fn test_list_proofs_with_org_by_interaction() {
    // GIVEN
    let (context, organisation, _, identifier, key) = TestContext::new_with_did(None).await;

    let interaction = context
        .db
        .interactions
        .create(
            &organisation,
            InteractionType::Verification,
            Default::default(),
        )
        .await;

    let mut proofs = vec![];
    for _ in 1..5 {
        let proof = context
            .db
            .proofs
            .create(
                ProofStateEnum::Requested,
                "OPENID4VP_FINAL1",
                TestingProofParams {
                    verifier_identifier: Some(identifier.clone()),
                    verifier_key: Some(key.to_owned()),
                    interaction: Some(interaction.clone()),
                    ..Default::default()
                },
            )
            .await;

        proofs.push(proof.id);
    }

    let credential_schema = context
        .db
        .credential_schemas
        .create("test", &organisation, Default::default())
        .await;

    let claim_schema = &credential_schema.claim_schemas.as_ref().await.unwrap()[0];

    let different_org = create_organisation(&context.db.db_conn).await;
    let proof_schema = context
        .db
        .proof_schemas
        .create(
            "proof-schema-name",
            &different_org,
            vec![CreateProofInputSchema {
                claims: vec![CreateProofClaim {
                    id: claim_schema.id,
                    key: &claim_schema.key,
                    required: true,
                    data_type: &claim_schema.data_type,
                    array: false,
                }],
                credential_schema: &credential_schema,
            }],
        )
        .await;

    context
        .db
        .proofs
        .create(
            ProofStateEnum::Error,
            "OPENID4VP_FINAL1",
            TestingProofParams {
                verifier_identifier: Some(identifier.clone()),
                verifier_key: Some(key.to_owned()),
                proof_schema: Some(proof_schema.clone()),
                ..Default::default()
            },
        )
        .await;

    // WHEN
    let resp = context
        .api
        .proofs
        .list(0, 10, &organisation.id, Default::default())
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let resp = resp.json_value().await;

    assert_eq!(resp["totalItems"], 4);
    assert_eq!(resp["totalPages"], 1);

    let result_proofs: HashSet<ProofId> = resp["values"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["id"].parse())
        .collect();
    assert_eq!(result_proofs.len(), 4);
    assert_eq!(HashSet::from_iter(proofs), result_proofs);
}

#[tokio::test]
async fn test_list_proofs_by_role() {
    // GIVEN
    let (context, organisation) = TestContext::new_with_organisation(None).await;

    let verifier_key = context
        .db
        .keys
        .create(&organisation, Default::default())
        .await;

    let verifier_did = context
        .db
        .dids
        .create(
            organisation.clone(),
            TestingDidParams {
                keys: Some(vec![RelatedKey {
                    role: KeyRole::AssertionMethod,
                    key: verifier_key.to_owned(),
                    reference: "1".to_string(),
                }]),
                ..Default::default()
            },
        )
        .await;
    let verifier_identifier = context
        .db
        .identifiers
        .create(
            &organisation,
            TestingIdentifierParams {
                did: Some(verifier_did.clone()),
                r#type: Some(IdentifierType::Did),
                is_remote: Some(false),
                ..Default::default()
            },
        )
        .await;

    let credential_schema = context
        .db
        .credential_schemas
        .create("test", &organisation, Default::default())
        .await;

    let claim_schema = &credential_schema.claim_schemas.as_ref().await.unwrap()[0];
    let proof_schema = context
        .db
        .proof_schemas
        .create(
            "proof-schema-name",
            &organisation,
            vec![CreateProofInputSchema {
                claims: vec![CreateProofClaim {
                    id: claim_schema.id,
                    key: &claim_schema.key,
                    required: true,
                    data_type: &claim_schema.data_type,
                    array: false,
                }],
                credential_schema: &credential_schema,
            }],
        )
        .await;
    let mut proofs = vec![];

    for _ in 1..5 {
        let proof = context
            .db
            .proofs
            .create(
                ProofStateEnum::Requested,
                "OPENID4VP_FINAL1",
                TestingProofParams {
                    verifier_identifier: Some(verifier_identifier.clone()),
                    verifier_key: Some(verifier_key.to_owned()),
                    proof_schema: Some(proof_schema.clone()),
                    ..Default::default()
                },
            )
            .await;

        proofs.push(proof.id);
    }
    let interaction = context
        .db
        .interactions
        .create(
            &organisation,
            InteractionType::Verification,
            Default::default(),
        )
        .await;
    let holder_proof = context
        .db
        .proofs
        .create(
            ProofStateEnum::Error,
            "OPENID4VP_FINAL1",
            TestingProofParams {
                verifier_identifier: Some(verifier_identifier),
                verifier_key: Some(verifier_key),
                interaction: Some(interaction),
                ..Default::default()
            },
        )
        .await;

    // WHEN
    let resp = context
        .api
        .proofs
        .list(
            0,
            10,
            &organisation.id,
            ProofFilters {
                roles: Some(&[ProofRole::Verifier]),
                ..Default::default()
            },
        )
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let resp = resp.json_value().await;

    assert_eq!(resp["totalItems"], 4);
    assert_eq!(resp["totalPages"], 1);

    let result_proofs: HashSet<ProofId> = resp["values"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["id"].parse())
        .collect();
    assert_eq!(result_proofs.len(), 4);
    assert_eq!(HashSet::from_iter(proofs), result_proofs);

    let resp = context
        .api
        .proofs
        .list(
            0,
            10,
            &organisation.id,
            ProofFilters {
                roles: Some(&[ProofRole::Holder]),
                ..Default::default()
            },
        )
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let resp = resp.json_value().await;

    assert_eq!(resp["totalItems"], 1);
    assert_eq!(resp["totalPages"], 1);

    let result_proof = resp["values"].as_array().unwrap().first().cloned().unwrap();
    assert_eq!(result_proof["id"].parse::<ProofId>(), holder_proof.id);
    assert_eq!(
        result_proof["role"],
        holder_proof.role.to_string().to_ascii_uppercase()
    );
}

#[tokio::test]
async fn test_list_proof_with_profile() {
    // GIVEN
    let (context, organisation) = TestContext::new_with_organisation(None).await;

    let verifier_key = context
        .db
        .keys
        .create(&organisation, Default::default())
        .await;

    let verifier_did = context
        .db
        .dids
        .create(
            organisation.clone(),
            TestingDidParams {
                keys: Some(vec![RelatedKey {
                    role: KeyRole::AssertionMethod,
                    key: verifier_key.to_owned(),
                    reference: "1".to_string(),
                }]),
                ..Default::default()
            },
        )
        .await;
    let verifier_identifier = context
        .db
        .identifiers
        .create(
            &organisation,
            TestingIdentifierParams {
                did: Some(verifier_did.clone()),
                r#type: Some(IdentifierType::Did),
                is_remote: Some(false),
                ..Default::default()
            },
        )
        .await;

    let credential_schema = context
        .db
        .credential_schemas
        .create("test", &organisation, Default::default())
        .await;

    let claim_schema = &credential_schema.claim_schemas.as_ref().await.unwrap()[0];

    let proof_schema = context
        .db
        .proof_schemas
        .create(
            "proof-schema-name",
            &organisation,
            vec![CreateProofInputSchema {
                claims: vec![CreateProofClaim {
                    id: claim_schema.id,
                    key: &claim_schema.key,
                    required: true,
                    data_type: &claim_schema.data_type,
                    array: false,
                }],
                credential_schema: &credential_schema,
            }],
        )
        .await;

    let test_profile_1 = "test-proof-profile";
    context
        .db
        .proofs
        .create(
            ProofStateEnum::Requested,
            "OPENID4VP_FINAL1",
            TestingProofParams {
                verifier_identifier: Some(verifier_identifier.clone()),
                verifier_key: Some(verifier_key.to_owned()),
                proof_schema: Some(proof_schema.clone()),
                profile: Some(test_profile_1.to_string()),
                ..Default::default()
            },
        )
        .await;

    let test_profile_2 = "test-proof-profile-2";
    context
        .db
        .proofs
        .create(
            ProofStateEnum::Requested,
            "OPENID4VP_FINAL1",
            TestingProofParams {
                verifier_identifier: Some(verifier_identifier.clone()),
                verifier_key: Some(verifier_key.to_owned()),
                proof_schema: Some(proof_schema.clone()),
                profile: Some(test_profile_2.to_string()),
                ..Default::default()
            },
        )
        .await;

    context
        .db
        .proofs
        .create(
            ProofStateEnum::Requested,
            "OPENID4VP_FINAL1",
            TestingProofParams {
                verifier_identifier: Some(verifier_identifier.clone()),
                verifier_key: Some(verifier_key.to_owned()),
                proof_schema: Some(proof_schema.clone()),
                ..Default::default()
            },
        )
        .await;

    // WHEN - Filter by profile 1
    let resp = context
        .api
        .proofs
        .list(
            0,
            10,
            &organisation.id,
            ProofFilters {
                profiles: Some(&[test_profile_1]),
                ..Default::default()
            },
        )
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let resp = resp.json_value().await;

    assert_eq!(resp["totalItems"], 1);
    assert_eq!(resp["totalPages"], 1);
    assert_eq!(resp["values"].as_array().unwrap().len(), 1);
    assert_eq!(resp["values"][0]["profile"], test_profile_1);

    // WHEN - No profile filter
    let resp = context
        .api
        .proofs
        .list(0, 10, &organisation.id, Default::default())
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let resp = resp.json_value().await;

    assert_eq!(resp["totalItems"], 3);
    assert_eq!(resp["totalPages"], 1);
    assert_eq!(resp["values"].as_array().unwrap().len(), 3);

    // WHEN - Filter by non-existent profile
    let resp = context
        .api
        .proofs
        .list(
            0,
            10,
            &organisation.id,
            ProofFilters {
                profiles: Some(&["non-existent-profile"]),
                ..Default::default()
            },
        )
        .await;

    // THEN
    assert_eq!(resp.status(), 200);
    let resp = resp.json_value().await;
    assert_eq!(resp["totalItems"], 0);
}

#[tokio::test]
async fn test_list_proofs_by_date() {
    // GIVEN
    let (context, organisation) = TestContext::new_with_organisation(None).await;

    let verifier_key = context
        .db
        .keys
        .create(&organisation, Default::default())
        .await;

    let verifier_did = context
        .db
        .dids
        .create(
            organisation.clone(),
            TestingDidParams {
                keys: Some(vec![RelatedKey {
                    role: KeyRole::AssertionMethod,
                    key: verifier_key.to_owned(),
                    reference: "1".to_string(),
                }]),
                ..Default::default()
            },
        )
        .await;
    let verifier_identifier = context
        .db
        .identifiers
        .create(
            &organisation,
            TestingIdentifierParams {
                did: Some(verifier_did.clone()),
                r#type: Some(IdentifierType::Did),
                is_remote: Some(false),
                ..Default::default()
            },
        )
        .await;

    let credential_schema = context
        .db
        .credential_schemas
        .create("test", &organisation, Default::default())
        .await;

    let claim_schema = &credential_schema.claim_schemas.as_ref().await.unwrap()[0];
    let proof_schema = context
        .db
        .proof_schemas
        .create(
            "proof-schema-name",
            &organisation,
            vec![CreateProofInputSchema {
                claims: vec![CreateProofClaim {
                    id: claim_schema.id,
                    key: &claim_schema.key,
                    required: true,
                    data_type: &claim_schema.data_type,
                    array: false,
                }],
                credential_schema: &credential_schema,
            }],
        )
        .await;

    let completed_proof = context
        .db
        .proofs
        .create(
            ProofStateEnum::Accepted,
            "OPENID4VP_FINAL1",
            TestingProofParams {
                verifier_identifier: Some(verifier_identifier.clone()),
                verifier_key: Some(verifier_key.to_owned()),
                proof_schema: Some(proof_schema.clone()),
                ..Default::default()
            },
        )
        .await;

    let requested_proof = context
        .db
        .proofs
        .create(
            ProofStateEnum::Requested,
            "OPENID4VP_FINAL1",
            TestingProofParams {
                verifier_identifier: Some(verifier_identifier.clone()),
                verifier_key: Some(verifier_key.to_owned()),
                proof_schema: Some(proof_schema.clone()),
                ..Default::default()
            },
        )
        .await;

    let _created_proof = context
        .db
        .proofs
        .create(
            ProofStateEnum::Created,
            "OPENID4VP_FINAL1",
            TestingProofParams {
                verifier_identifier: Some(verifier_identifier.clone()),
                verifier_key: Some(verifier_key.to_owned()),
                proof_schema: Some(proof_schema.clone()),
                ..Default::default()
            },
        )
        .await;

    let pivot_date = completed_proof.created_date;

    // match all
    let resp = context
        .api
        .proofs
        .list(
            0,
            10,
            &organisation.id,
            ProofFilters {
                created_date_after: Some(pivot_date - Duration::seconds(20)),
                created_date_before: Some(pivot_date + Duration::seconds(20)),
                last_modified_after: Some(pivot_date - Duration::seconds(20)),
                last_modified_before: Some(pivot_date + Duration::seconds(20)),
                ..Default::default()
            },
        )
        .await;

    assert_eq!(resp.status(), 200);
    let resp = resp.json_value().await;
    assert_eq!(resp["totalItems"], 3);

    // match only completed
    let resp = context
        .api
        .proofs
        .list(
            0,
            10,
            &organisation.id,
            ProofFilters {
                completed_date_after: Some(pivot_date - Duration::seconds(20)),
                completed_date_before: Some(pivot_date + Duration::seconds(20)),
                ..Default::default()
            },
        )
        .await;

    assert_eq!(resp.status(), 200);
    let resp = resp.json_value().await;
    assert_eq!(resp["totalItems"], 1);
    assert_eq!(resp["values"][0]["id"], completed_proof.id.to_string());

    // match requested
    let resp = context
        .api
        .proofs
        .list(
            0,
            10,
            &organisation.id,
            ProofFilters {
                requested_date_after: Some(pivot_date - Duration::seconds(20)),
                requested_date_before: Some(pivot_date + Duration::seconds(20)),
                ..Default::default()
            },
        )
        .await;

    assert_eq!(resp.status(), 200);
    let resp = resp.json_value().await;
    assert_eq!(resp["totalItems"], 2);
    let result_proofs: HashSet<ProofId> = resp["values"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["id"].parse())
        .collect();
    assert_eq!(
        HashSet::from([completed_proof.id, requested_proof.id]),
        result_proofs
    );
}
