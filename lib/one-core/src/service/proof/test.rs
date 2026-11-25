use std::assert_matches;
use std::sync::Arc;

use assert2::let_assert;
use mockall::Sequence;
use mockall::predicate::*;
use rstest::rstest;
use secrecy::SecretSlice;
use shared_types::{
    ClaimSchemaId, CredentialSchemaFormatId, CredentialSchemaId, DidId, HistoryId, IdentifierId,
    InteractionId, KeyId, OrganisationId, ProofId, ProofSchemaId, TransactionDataType,
};
use similar_asserts::assert_eq;
use standardized_types::jwk::{JwkUse, PublicJwk, PublicJwkEc};
use standardized_types::openid4vp::dcql::DcqlQuery;
use standardized_types::openid4vp::{AuthorizationRequest, ClientIdPrefix, DirectPostResponse};
use uuid::Uuid;

use super::ProofService;
use super::dto::{
    CreateProofRequestDTO, ProofClaimValueDTO, ProofFilterParamsDTO, ProposeProofRequestDTO,
    ShareProofRequestDTO,
};
use super::error::ProofServiceError;
use crate::config::core_config::{
    CoreConfig, Fields, FormatType, IdentifierType, KeyStorageType, TransportType,
    VerificationProtocolType,
};
use crate::error::{ErrorCode, ErrorCodeMixin};
use crate::mapper::credential::stored_credential_claims;
use crate::mapper::credential_schema_claim::backfill_default_translations;
use crate::model::claim::Claim;
use crate::model::claim_schema::ClaimSchema;
use crate::model::common::LockType;
use crate::model::credential::{CredentialRole, CredentialStateEnum, CredentialType};
use crate::model::credential_schema::{CredentialSchema, KeyStorageSecurity, WalletAttestation};
use crate::model::credential_schema_format::CredentialSchemaFormat;
use crate::model::did::{Did, DidType, KeyRole, RelatedKey};
use crate::model::history::GetHistoryList;
use crate::model::identifier::{Identifier, IdentifierData};
use crate::model::interaction::{Interaction, InteractionType};
use crate::model::key::{Key, KeyStorage};
use crate::model::proof::{GetProofList, Proof, ProofClaim, ProofRole, ProofStateEnum};
use crate::model::proof_schema::{ProofInputClaimSchema, ProofInputSchema, ProofSchema};
use crate::proto::bluetooth_low_energy::ble_resource::BleWaiter;
use crate::proto::bluetooth_low_energy::low_level::ble_central::MockBleCentral;
use crate::proto::bluetooth_low_energy::low_level::ble_peripheral::MockBlePeripheral;
use crate::proto::bluetooth_low_energy::low_level::dto::DeviceInfo;
use crate::proto::certificate_validator::MockCertificateValidator;
use crate::proto::ecosystem_resolver::EcosystemResolverProto;
use crate::proto::identifier_creator::MockIdentifierCreator;
use crate::proto::nfc::hce::{MockNfcHce, NfcHce};
use crate::proto::notification_scheduler::MockNotificationScheduler;
use crate::proto::openid4vp_proof_validator::{MockOpenId4VpProofValidator, ValidatedProofResult};
use crate::proto::session_provider::test::StaticSessionProvider;
use crate::proto::session_provider::{NoSessionProvider, SessionProvider};
use crate::proto::transaction_manager::NoTransactionManager;
use crate::provider::blob_storage::MockBlobStorage;
use crate::provider::blob_storage::provider::MockBlobStorageProvider;
use crate::provider::credential_formatter::model::FormatterCapabilities;
use crate::provider::credential_formatter::provider::MockCredentialFormatterProvider;
use crate::provider::credential_formatter::{CredentialFormatter, MockCredentialFormatter};
use crate::provider::did_method::provider::MockDidMethodProvider;
use crate::provider::ecosystem::directory::MockEcosystemDirectory;
use crate::provider::key_algorithm::MockKeyAlgorithm;
use crate::provider::key_algorithm::key::{
    KeyHandle, MockSignaturePublicKeyHandle, SignatureKeyHandle,
};
use crate::provider::key_algorithm::provider::MockKeyAlgorithmProvider;
use crate::provider::key_storage::MockKeyStorage;
use crate::provider::key_storage::model::KeyStorageCapabilities;
use crate::provider::key_storage::provider::MockKeyProvider;
use crate::provider::presentation_formatter::provider::MockPresentationFormatterProvider;
use crate::provider::revocation::provider::MockRevocationMethodProvider;
use crate::provider::transaction_data::provider::MockTransactionDataProvider;
use crate::provider::transaction_data::{MockTransactionData, TransactionDataCapabilities};
use crate::provider::verification_protocol::MockVerificationProtocol;
use crate::provider::verification_protocol::dto::{
    ShareResponse, VerificationProtocolCapabilities,
};
use crate::provider::verification_protocol::openid4vp::model::{
    OpenID4VPVerifierDcApiInteractionContent, OpenID4VPVerifierInteractionContent,
    OpenID4VPVerifierStandardInteractionContent,
};
use crate::provider::verification_protocol::openid4vp::proximity_draft00::ble::BLEPeer;
use crate::provider::verification_protocol::openid4vp::proximity_draft00::ble::model::{
    BLEOpenID4VPInteractionDataVerifier, BLEVerifierProtocolData,
};
use crate::provider::verification_protocol::provider::MockVerificationProtocolProvider;
use crate::repository::claim_repository::MockClaimRepository;
use crate::repository::credential_repository::MockCredentialRepository;
use crate::repository::history_repository::MockHistoryRepository;
use crate::repository::identifier_repository::MockIdentifierRepository;
use crate::repository::interaction_repository::MockInteractionRepository;
use crate::repository::key_repository::MockKeyRepository;
use crate::repository::organisation_repository::MockOrganisationRepository;
use crate::repository::proof_repository::MockProofRepository;
use crate::repository::proof_schema_repository::MockProofSchemaRepository;
use crate::service::common_dto::ListQueryDTO;
use crate::service::proof::dto::CreateProofRequestTransactionDataDTO;
use crate::service::test_utilities::{
    CredentialBuilder, claim_schema, claim_with_schema, credential_with_claims, dummy_dcql_query,
    dummy_identifier, dummy_organisation, generic_config, get_dummy_date,
};

#[rstest]
#[case::holder_single(CredentialRole::Holder, CredentialType::Single)]
#[case::issuer_single(CredentialRole::Issuer, CredentialType::Single)]
#[tokio::test]
async fn verifier_proof_rejects_unexpected_credential_variants(
    #[case] role: CredentialRole,
    #[case] credential_type: CredentialType,
    #[values(false, true)] invalid_first: bool,
) {
    use crate::service::test_utilities::{dummy_credential, dummy_proof, verifier_credential};

    let mut invalid = dummy_credential();
    let valid = verifier_credential(invalid.clone());
    invalid = CredentialBuilder {
        role,
        r#type: credential_type,
        ..invalid.into()
    }
    .build();
    let claim = stored_credential_claims(&invalid).await.unwrap()[0].clone();
    let mut credentials = vec![valid, invalid];
    if invalid_first {
        credentials.reverse();
    }
    let mut proof = dummy_proof();
    // Both credentials use the same schema, so validation must happen before grouping.
    proof.claims = credentials
        .into_iter()
        .map(|credential| ProofClaim {
            credential: credential.into(),
            claim: claim.clone(),
        })
        .collect::<Vec<_>>()
        .into();

    let result = super::mapper::get_verifier_proof_detail(
        proof,
        &generic_config().core,
        None,
        &MockCredentialRepository::new(),
        &MockCredentialFormatterProvider::new(),
        &MockEcosystemDirectory::new(),
        &MockHistoryRepository::new(),
    )
    .await;
    assert_matches!(result, Err(ProofServiceError::MappingError(_)));
}

#[derive(Default)]
struct Repositories {
    pub proof_repository: MockProofRepository,
    pub key_provider: MockKeyProvider,
    pub key_algorithm_provider: MockKeyAlgorithmProvider,
    pub proof_schema_repository: MockProofSchemaRepository,
    pub identifier_repository: MockIdentifierRepository,
    pub claim_repository: MockClaimRepository,
    pub credential_repository: MockCredentialRepository,
    pub history_repository: MockHistoryRepository,
    pub interaction_repository: MockInteractionRepository,
    pub key_repository: MockKeyRepository,
    pub credential_formatter_provider: MockCredentialFormatterProvider,
    pub presentation_formatter_provider: MockPresentationFormatterProvider,
    pub protocol_provider: MockVerificationProtocolProvider,
    pub did_method_provider: MockDidMethodProvider,
    pub ble_peripheral: Option<MockBlePeripheral>,
    pub config: CoreConfig,
    pub organisation_repository: MockOrganisationRepository,
    pub certificate_validator: MockCertificateValidator,
    pub blob_storage_provider: MockBlobStorageProvider,
    pub nfc_hce_provider: Option<MockNfcHce>,
    pub session_provider: Option<Arc<dyn SessionProvider>>,
    pub identifier_creator: MockIdentifierCreator,
    pub proof_validator: MockOpenId4VpProofValidator,
    pub notification_scheduler: MockNotificationScheduler,
    pub transaction_data_provider: MockTransactionDataProvider,
    pub ecosystem_provider: MockEcosystemDirectory,
}

fn setup_service(repositories: Repositories) -> ProofService {
    let history_repository = Arc::new(repositories.history_repository);
    let interaction_repository = Arc::new(repositories.interaction_repository);
    let ecosystem_provider = Arc::new(repositories.ecosystem_provider);
    let session_provider = repositories
        .session_provider
        .unwrap_or(Arc::new(NoSessionProvider));
    let ecosystem_resolver = Arc::new(EcosystemResolverProto::new(
        interaction_repository.clone(),
        ecosystem_provider.clone(),
        history_repository.clone(),
        session_provider.clone(),
    ));
    ProofService::new(
        Arc::new(repositories.proof_repository),
        Arc::new(repositories.key_provider),
        Arc::new(repositories.key_algorithm_provider),
        Arc::new(repositories.proof_schema_repository),
        Arc::new(repositories.identifier_repository),
        Arc::new(repositories.claim_repository),
        Arc::new(repositories.credential_repository),
        history_repository,
        interaction_repository,
        Arc::new(repositories.key_repository),
        Arc::new(repositories.credential_formatter_provider),
        Arc::new(repositories.presentation_formatter_provider),
        Arc::new(repositories.protocol_provider),
        Arc::new(repositories.did_method_provider),
        repositories
            .ble_peripheral
            .map(|p| BleWaiter::new(Arc::new(MockBleCentral::new()), Arc::new(p))),
        Arc::new(repositories.config),
        Arc::new(repositories.organisation_repository),
        Arc::new(repositories.certificate_validator),
        Arc::new(repositories.blob_storage_provider),
        repositories.nfc_hce_provider.map(|m| {
            let m: Arc<dyn NfcHce> = Arc::new(m);
            m
        }),
        session_provider,
        Arc::new(repositories.identifier_creator),
        Arc::new(NoTransactionManager),
        Arc::new(repositories.proof_validator),
        Arc::new(repositories.notification_scheduler),
        Arc::new(repositories.transaction_data_provider),
        ecosystem_provider,
        ecosystem_resolver,
        Arc::new(MockRevocationMethodProvider::new()),
    )
}

fn construct_proof_with_state(proof_id: &ProofId, state: ProofStateEnum) -> Proof {
    let requested_date = match state {
        ProofStateEnum::Pending
        | ProofStateEnum::Requested
        | ProofStateEnum::Accepted
        | ProofStateEnum::Rejected
        | ProofStateEnum::Error => Some(crate::clock::now_utc()),
        _ => None,
    };

    let completed_date = match state {
        ProofStateEnum::Accepted | ProofStateEnum::Rejected => Some(crate::clock::now_utc()),
        _ => None,
    };

    let key = Key {
        autogenerated: false,
        id: KeyId::new(),
        created_date: get_dummy_date(),
        last_modified: get_dummy_date(),
        public_key: vec![],
        name: "key".to_string(),
        storage: Some(KeyStorage {
            id: "INTERNAL".into(),
            key_reference: Some(b"reference".into()),
        }),
        key_type: "EDDSA".to_string(),
        organisation: dummy_organisation(None).into(),
    };

    Proof {
        ecosystem: None,
        id: proof_id.to_owned(),
        created_date: crate::clock::now_utc(),
        last_modified: crate::clock::now_utc(),
        protocol: "OPENID4VP_FINAL1".into(),
        transport: Some("HTTP".into()),
        redirect_uri: None,
        state,
        role: ProofRole::Verifier,
        requested_date,
        completed_date,
        schema: Some(
            ProofSchema {
                ecosystem: None,
                id: ProofSchemaId::new(),
                created_date: crate::clock::now_utc(),
                last_modified: crate::clock::now_utc(),
                deleted_at: None,
                name: "".to_string(),
                expire_duration: 0,
                imported_source_url: None,
                organisation: dummy_organisation(None).into(),
                input_schemas: Default::default(),
            }
            .into(),
        ),
        claims: Default::default(),
        verifier_identifier: Some(
            Identifier {
                data: IdentifierData::Did(
                    (Did {
                        deleted_at: None,
                        id: DidId::new(),
                        created_date: crate::clock::now_utc(),
                        last_modified: crate::clock::now_utc(),
                        name: "did".to_string(),
                        organisation: dummy_organisation(None).into(),
                        did: "did:example:123".parse().unwrap(),
                        did_type: DidType::Local,
                        did_method: "KEY".into(),
                        keys: vec![RelatedKey {
                            role: KeyRole::KeyAgreement,
                            key: key.to_owned(),
                            reference: "1".to_string(),
                        }]
                        .into(),
                        deactivated: false,
                        log: None,
                    })
                    .into(),
                ),
                ..dummy_identifier()
            }
            .into(),
        ),
        verifier_key: Some(key.into()),
        verifier_certificate: None,
        interaction: None,
        profile: None,
        proof_blob_id: None,
        engagement: None,
        webhook_url: None,
        subscriber_information: None,
    }
}

/// Organisation owning both the proof schema and the verifier identifier of a created proof
fn verifier_organisation() -> crate::model::organisation::Organisation {
    dummy_organisation(Some(
        Uuid::parse_str("4d1e0a5c-9b7e-4f2a-8c3d-6e5f7a8b9c0d")
            .unwrap()
            .into(),
    ))
}

fn generic_proof_input_schema() -> ProofInputSchema {
    let now = crate::clock::now_utc();

    let credential_schema_id = CredentialSchemaId::new();
    ProofInputSchema {
        formats: vec!["JWT".into()],
        claim_schemas: Default::default(),
        credential_schema: CredentialSchema {
            expiration: None,
            ecosystem: None,
            batch_size: None,
            allow_revocation: false,
            id: credential_schema_id,
            deleted_at: None,
            created_date: now,
            last_modified: now,
            name: "schema".to_string(),
            formats: vec![CredentialSchemaFormat {
                id: CredentialSchemaFormatId::new(),
                created_date: crate::clock::now_utc(),
                last_modified: crate::clock::now_utc(),
                credential_schema_id,
                format: "JWT".into(),
                ecosystem_schema_id: "CredentialSchemaId".to_owned(),
                claim_mappings: Default::default(),
            }]
            .into(),
            wallet_attestation: Default::default(),
            imported_source_url: "CORE_URL".to_string(),
            layout_properties: None,
            claim_schemas: Default::default(),
            organisation: dummy_organisation(None).into(),
            allow_suspension: true,
            transaction_code: None,
            translations: Default::default(),
            embedded_disclosure_policy: None,
        }
        .into(),
    }
}

#[tokio::test]
async fn test_get_proof_exists() {
    let mut proof_repository = MockProofRepository::default();
    let mut history_repository = MockHistoryRepository::default();

    let credential_schema_id = CredentialSchemaId::new();
    let proof = Proof {
        ecosystem: None,
        id: ProofId::new(),
        created_date: crate::clock::now_utc(),
        last_modified: crate::clock::now_utc(),
        protocol: "OPENID4VP_FINAL1".into(),
        transport: Some("HTTP".into()),
        state: ProofStateEnum::Created,
        redirect_uri: None,
        requested_date: None,
        completed_date: None,
        schema: Some(
            ProofSchema {
                ecosystem: None,
                id: ProofSchemaId::new(),
                imported_source_url: Some("CORE_URL".to_string()),
                created_date: crate::clock::now_utc(),
                last_modified: crate::clock::now_utc(),
                deleted_at: None,
                name: "proof schema".to_string(),
                expire_duration: 0,
                organisation: dummy_organisation(None).into(),
                input_schemas: vec![ProofInputSchema {
                    formats: vec!["JWT".into()],
                    claim_schemas: vec![ProofInputClaimSchema {
                        schema: ClaimSchema {
                            id: ClaimSchemaId::new(),
                            key: "key".to_string(),
                            data_type: "STRING".to_string(),
                            created_date: crate::clock::now_utc(),
                            last_modified: crate::clock::now_utc(),
                            array: false,
                            metadata: false,
                            required: true,
                            translations: Default::default(),
                        },
                        required: true,
                        order: 0,
                    }]
                    .into(),
                    credential_schema: backfill_default_translations(
                        CredentialSchema {
                            expiration: None,
                            ecosystem: None,
                            batch_size: None,
                            allow_revocation: false,
                            id: credential_schema_id,
                            deleted_at: None,
                            created_date: crate::clock::now_utc(),
                            wallet_attestation: WalletAttestation {
                                require_instance_attestation: false,
                                key_storage_security_level: Some(KeyStorageSecurity::Basic),
                                preferred_key_storage_attestation_lifetime: None,
                                preferred_instance_attestation_lifetime: None,
                                monitor_credential_lifetime: false,
                            },
                            imported_source_url: "CORE_URL".to_string(),
                            last_modified: crate::clock::now_utc(),
                            name: "credential schema".to_string(),
                            formats: vec![CredentialSchemaFormat {
                                id: CredentialSchemaFormatId::new(),
                                created_date: crate::clock::now_utc(),
                                last_modified: crate::clock::now_utc(),
                                credential_schema_id,
                                format: "JWT".into(),
                                ecosystem_schema_id: "CredentialSchemaId".to_owned(),
                                claim_mappings: Default::default(),
                            }]
                            .into(),
                            claim_schemas: vec![ClaimSchema {
                                id: ClaimSchemaId::new(),
                                key: "ClaimKey".to_owned(),
                                data_type: "STRING".to_owned(),
                                created_date: crate::clock::now_utc(),
                                last_modified: crate::clock::now_utc(),
                                array: false,
                                metadata: false,
                                required: true,
                                translations: Default::default(),
                            }]
                            .into(),
                            organisation: dummy_organisation(None).into(),
                            layout_properties: None,
                            allow_suspension: true,
                            transaction_code: None,
                            translations: Default::default(),
                            embedded_disclosure_policy: None,
                        },
                        "en",
                    )
                    .await
                    .unwrap()
                    .into(),
                }]
                .into(),
            }
            .into(),
        ),
        claims: Default::default(),
        verifier_identifier: Some(
            Identifier {
                data: IdentifierData::Did(
                    (Did {
                        deleted_at: None,
                        id: DidId::new(),
                        created_date: crate::clock::now_utc(),
                        last_modified: crate::clock::now_utc(),
                        name: "did".to_string(),
                        did: "did:example:123".parse().unwrap(),
                        did_type: DidType::Local,
                        did_method: "KEY".into(),
                        organisation: dummy_organisation(None).into(),
                        keys: Default::default(),
                        deactivated: false,
                        log: None,
                    })
                    .into(),
                ),
                ..dummy_identifier()
            }
            .into(),
        ),
        verifier_key: None,
        verifier_certificate: None,
        interaction: None,
        role: ProofRole::Verifier,
        profile: None,
        proof_blob_id: None,
        engagement: None,
        webhook_url: None,
        subscriber_information: None,
    };
    {
        let res_clone = proof.clone();
        proof_repository
            .expect_get_proof()
            .with(eq(proof.id.to_owned()), eq(None))
            .returning(move |_, _| Ok(res_clone.clone()));
    }

    history_repository.expect_get_history_list().returning(|_| {
        Ok(GetHistoryList {
            values: vec![],
            total_pages: Some(1),
            total_items: Some(1),
        })
    });

    let service = setup_service(Repositories {
        proof_repository,
        history_repository,
        config: generic_config().core,
        credential_formatter_provider: mock_formatter_provider(),
        ..Default::default()
    });

    let result = service.get_proof(&proof.id).await;

    assert!(result.is_ok());
    let result = result.unwrap();
    assert_eq!(result.id, proof.id);
    assert_eq!(result.protocol, proof.protocol);
}

async fn proof_detail_with_claims(
    role: ProofRole,
    claim_schemas: Vec<ClaimSchema>,
    claims: Vec<Claim>,
) -> super::dto::ProofDetailResponseDTO {
    let root_schema = claim_schemas[0].clone();
    let mut credential = credential_with_claims("JWT", claim_schemas, claims.clone()).await;
    credential.common_mut().state = CredentialStateEnum::Accepted;
    credential = CredentialBuilder {
        role: CredentialRole::Holder,
        protocol: String::new(),
        key: None,
        ..credential.into()
    }
    .build();
    let credential_schema = credential.common().schema.as_ref().await.unwrap().clone();
    let organisation = credential_schema.organisation.clone();

    let mut proof = crate::service::test_utilities::dummy_proof_with_protocol("OPENID4VP_FINAL1");
    proof.role = role;
    proof.verifier_identifier = Some(
        Identifier {
            organisation: organisation.clone(),
            ..dummy_identifier()
        }
        .into(),
    );
    match role {
        ProofRole::Holder => {
            proof.schema = None;
            proof.interaction = Some(
                Interaction {
                    dpop_key: None,
                    client_attestation_key: None,
                    id: InteractionId::new(),
                    created_date: get_dummy_date(),
                    last_modified: get_dummy_date(),
                    data: None,
                    organisation,
                    interaction_type: InteractionType::Verification,
                    expires_at: None,
                    ecosystem: None,
                    ecosystem_data: Default::default(),
                }
                .into(),
            );
        }
        ProofRole::Verifier => {
            credential = crate::service::test_utilities::verifier_credential(credential);
            proof.schema = Some(
                ProofSchema {
                    organisation,
                    expire_duration: 0,
                    input_schemas: vec![ProofInputSchema {
                        formats: vec!["JWT".into()],
                        // Request the parent; its children must still be rendered.
                        claim_schemas: vec![ProofInputClaimSchema {
                            schema: root_schema,
                            required: true,
                            order: 0,
                        }]
                        .into(),
                        credential_schema: credential_schema.into(),
                    }]
                    .into(),
                    ..crate::service::test_utilities::dummy_proof_schema()
                }
                .into(),
            );
        }
    }
    proof.claims = claims
        .into_iter()
        .map(|claim| ProofClaim {
            claim,
            credential: credential.clone().into(),
        })
        .collect::<Vec<_>>()
        .into();

    let id = proof.id;
    let mut proof_repository = MockProofRepository::default();
    proof_repository
        .expect_get_proof()
        .with(eq(id), eq(None))
        .times(1)
        .return_once(move |_, _| Ok(proof));
    let mut history_repository = MockHistoryRepository::default();
    history_repository.expect_get_history_list().returning(|_| {
        Ok(GetHistoryList {
            values: vec![],
            total_pages: Some(1),
            total_items: Some(1),
        })
    });
    let service = setup_service(Repositories {
        proof_repository,
        history_repository,
        config: generic_config().core,
        credential_formatter_provider: mock_formatter_provider(),
        ..Default::default()
    });
    let result = service.get_proof(&id).await.unwrap();
    assert_eq!(result.id, id);
    assert_eq!(result.proof_inputs.len(), 1);
    assert_eq!(result.proof_inputs[0].claims.len(), 1);
    if role == ProofRole::Holder {
        assert!(result.proof_inputs[0].trust_information.is_some());
    }
    result
}

#[rstest]
#[case::holder(ProofRole::Holder)]
#[case::verifier(ProofRole::Verifier)]
#[tokio::test]
async fn test_get_proof_with_array(#[case] role: ProofRole) {
    let schema = claim_schema("key", "STRING", true);
    let claims = vec![
        claim_with_schema(&schema, "key", None),
        claim_with_schema(&schema, "key/0", Some("foo1")),
        claim_with_schema(&schema, "key/1", Some("foo2")),
    ];
    let result = proof_detail_with_claims(role, vec![schema], claims).await;

    assert_eq!(result.proof_inputs[0].claims[0].path, "key");

    let claims = match &result.proof_inputs[0].claims[0].value {
        Some(ProofClaimValueDTO::Claims(values)) => values,
        _ => panic!("not array field"),
    };

    assert_eq!(claims[0].path, "key/0");
    assert_matches!(
        &claims[0].value,
        Some(ProofClaimValueDTO::Value(val)) if val == "foo1"
    );
    assert_eq!(claims[1].path, "key/1");
    assert_matches!(
        &claims[1].value,
        Some(ProofClaimValueDTO::Value(val)) if val == "foo2"
    );
}

#[rstest]
#[case::holder(ProofRole::Holder)]
#[case::verifier(ProofRole::Verifier)]
#[tokio::test]
async fn test_get_proof_with_array_in_object(#[case] role: ProofRole) {
    let object = claim_schema("key", "OBJECT", false);
    let array = claim_schema("key/address", "STRING", true);
    let claims = vec![
        claim_with_schema(&object, "key", None),
        claim_with_schema(&array, "key/address", None),
        claim_with_schema(&array, "key/address/0", Some("foo1")),
        claim_with_schema(&array, "key/address/1", Some("foo2")),
    ];
    let result = proof_detail_with_claims(role, vec![object, array], claims).await;

    assert_eq!(result.proof_inputs[0].claims[0].path, "key");
    let claims = match &result.proof_inputs[0].claims[0].value {
        Some(ProofClaimValueDTO::Claims(values)) => values,
        _ => panic!("not nested field"),
    };

    assert_eq!(claims[0].path, "key/address");
    let claims = match &claims[0].value {
        Some(ProofClaimValueDTO::Claims(values)) => values,
        _ => panic!("not nested field"),
    };

    assert_eq!(claims[0].path, "key/address/0");
    assert_matches!(
        &claims[0].value,
        Some(ProofClaimValueDTO::Value(val)) if val == "foo1"
    );
    assert_eq!(claims[1].path, "key/address/1");
    assert_matches!(
        &claims[1].value,
        Some(ProofClaimValueDTO::Value(val)) if val == "foo2"
    );
}

#[rstest]
#[case::holder(ProofRole::Holder)]
#[case::verifier(ProofRole::Verifier)]
#[tokio::test]
async fn test_get_proof_with_object_array(#[case] role: ProofRole) {
    let array = claim_schema("key", "OBJECT", true);
    let address = claim_schema("key/address", "STRING", false);
    let claims = vec![
        claim_with_schema(&array, "key", None),
        claim_with_schema(&array, "key/0", None),
        claim_with_schema(&array, "key/1", None),
        claim_with_schema(&address, "key/0/address", Some("foo1")),
        claim_with_schema(&address, "key/1/address", Some("foo2")),
    ];
    let result = proof_detail_with_claims(role, vec![array, address], claims).await;

    assert_eq!(result.proof_inputs[0].claims[0].path, "key");

    let claims = match &result.proof_inputs[0].claims[0].value {
        Some(ProofClaimValueDTO::Claims(values)) => values,
        _ => panic!("not array field"),
    };

    assert_eq!(claims[0].path, "key/0");
    let claim_0 = match &claims[0].value {
        Some(ProofClaimValueDTO::Claims(values)) => values,
        _ => panic!("not array field"),
    };

    assert_eq!(claim_0[0].path, "key/0/address");
    assert_matches!(
        &claim_0[0].value,
        Some(ProofClaimValueDTO::Value(val)) if val == "foo1"
    );

    assert_eq!(claims[1].path, "key/1");
    let claim_1 = match &claims[1].value {
        Some(ProofClaimValueDTO::Claims(values)) => values,
        _ => panic!("not array field"),
    };
    assert_eq!(claim_1[0].path, "key/1/address");
    assert_matches!(
        &claim_1[0].value,
        Some(ProofClaimValueDTO::Value(val)) if val == "foo2"
    );
}

#[tokio::test]
async fn test_get_proof_missing() {
    let mut proof_repository = MockProofRepository::default();
    let proof_id: ProofId = ProofId::new();
    proof_repository
        .expect_get_proof()
        .once()
        .returning(move |_, _| {
            Err(crate::repository::error::DataLayerError::EntityNotFound {
                kind: crate::repository::error::EntityKind::Proof,
                id: proof_id.into(),
            })
        });

    let service = setup_service(Repositories {
        proof_repository,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service.get_proof(&proof_id).await;
    assert_eq!(result.unwrap_err().error_code(), ErrorCode::BR_0012);
}

#[tokio::test]
async fn test_get_proof_list_success() {
    let mut proof_repository = MockProofRepository::default();
    let mut history_repository = MockHistoryRepository::default();

    let proof = Proof {
        ecosystem: None,
        id: ProofId::new(),
        created_date: crate::clock::now_utc(),
        last_modified: crate::clock::now_utc(),
        protocol: "OPENID4VP_FINAL1".into(),
        transport: Some("HTTP".into()),
        redirect_uri: None,
        state: ProofStateEnum::Created,
        role: ProofRole::Verifier,
        requested_date: None,
        completed_date: None,
        schema: Some(
            ProofSchema {
                ecosystem: None,
                imported_source_url: Some("CORE_URL".to_string()),
                id: ProofSchemaId::new(),
                created_date: crate::clock::now_utc(),
                last_modified: crate::clock::now_utc(),
                deleted_at: None,
                name: "proof schema".to_string(),
                expire_duration: 0,
                organisation: dummy_organisation(None).into(),
                input_schemas: Default::default(),
            }
            .into(),
        ),
        claims: Default::default(),
        verifier_identifier: Some(
            Identifier {
                data: IdentifierData::Did(
                    (Did {
                        deleted_at: None,
                        id: DidId::new(),
                        created_date: crate::clock::now_utc(),
                        last_modified: crate::clock::now_utc(),
                        name: "did".to_string(),
                        did: "did:example:123".parse().unwrap(),
                        did_type: DidType::Local,
                        did_method: "KEY".into(),
                        organisation: dummy_organisation(None).into(),
                        keys: Default::default(),
                        deactivated: false,
                        log: None,
                    })
                    .into(),
                ),
                ..dummy_identifier()
            }
            .into(),
        ),
        verifier_key: None,
        verifier_certificate: None,
        interaction: None,
        profile: None,
        proof_blob_id: None,
        engagement: None,
        webhook_url: None,
        subscriber_information: None,
    };
    {
        let res_clone = proof.clone();
        proof_repository
            .expect_get_proof_list()
            .once()
            .returning(move |_| {
                Ok(GetProofList {
                    values: vec![res_clone.to_owned()],
                    total_pages: Some(1),
                    total_items: Some(1),
                })
            });
        history_repository
            .expect_get_history_list()
            .return_once(move |_| {
                Ok(GetHistoryList {
                    values: vec![],
                    total_pages: Some(0),
                    total_items: Some(0),
                })
            });
    }

    let service = setup_service(Repositories {
        history_repository,
        proof_repository,
        config: generic_config().core,
        ..Default::default()
    });

    let organisation_id = OrganisationId::new();
    let result = service
        .get_proof_list(ListQueryDTO {
            page: 0,
            page_size: 1,
            sort: None,
            sort_direction: None,
            filter: ProofFilterParamsDTO {
                name: None,
                exact: None,
                states: None,
                roles: None,
                ids: None,
                proof_schema_ids: None,
                verifier_ids: None,
                profiles: None,
                ecosystems: None,
                organisation_id,
                created_date_after: None,
                created_date_before: None,
                last_modified_after: None,
                last_modified_before: None,
                requested_date_after: None,
                requested_date_before: None,
                completed_date_after: None,
                completed_date_before: None,
            },
            include: None,
        })
        .await;
    assert!(result.is_ok());
    let result = result.unwrap();
    assert_eq!(result.total_items, 1);
    assert_eq!(result.total_pages, 1);
    assert_eq!(result.values.len(), 1);
    let result = &result.values[0];
    assert_eq!(result.id, proof.id);
}

#[tokio::test]
async fn test_create_proof_using_formatter_doesnt_support_did_identifiers() {
    let exchange_type = VerificationProtocolType::OpenId4VpFinal1_0;
    let request = CreateProofRequestDTO {
        proof_schema_id: ProofSchemaId::new(),
        verifier_did_id: Some(DidId::new()),
        verifier_identifier_id: None,
        protocol: exchange_type.to_string().into(),
        redirect_uri: None,
        verifier_key: None,
        verifier_certificate: None,
        iso_mdl_engagement: None,
        transport: None,
        profile: None,
        engagement: None,
        webhook_destination_url: None,
        subscriber_information: None,
        transaction_data: vec![],
        ecosystem: None,
    };

    let mut proof_schema_repository = MockProofSchemaRepository::default();
    proof_schema_repository
        .expect_get_proof_schema()
        .once()
        .withf(move |id| &request.proof_schema_id == id)
        .returning(|id| {
            Ok(ProofSchema {
                ecosystem: None,
                id: id.to_owned(),
                imported_source_url: Some("CORE_URL".to_string()),
                created_date: crate::clock::now_utc(),
                last_modified: crate::clock::now_utc(),
                deleted_at: None,
                name: "proof schema".to_string(),
                expire_duration: 0,
                organisation: dummy_organisation(None).into(),
                input_schemas: vec![generic_proof_input_schema()].into(),
            })
        });

    let mut identifier_repository = MockIdentifierRepository::default();
    identifier_repository
        .expect_get_from_did_id()
        .return_once(|_| Ok(Some(dummy_identifier())));

    let mut formatter = MockCredentialFormatter::default();
    let mut credential_formatter_provider = MockCredentialFormatterProvider::default();
    formatter
        .expect_get_capabilities()
        .times(1)
        .returning(move || FormatterCapabilities {
            proof_exchange_protocols: vec![exchange_type],
            verification_key_storages: vec![KeyStorageType::Internal],
            verification_identifier_types: vec![],
            ..Default::default()
        });

    let formatter: Arc<dyn CredentialFormatter> = Arc::new(formatter);
    credential_formatter_provider
        .expect_get_credential_formatter()
        .times(1)
        .returning(move |_| Ok(formatter.clone()));

    let mut protocol_provider = MockVerificationProtocolProvider::default();
    protocol_provider.expect_get_protocol().return_once(|_| {
        let mut protocol = MockVerificationProtocol::default();

        protocol.expect_get_capabilities().times(1).returning(|| {
            VerificationProtocolCapabilities {
                supported_encryption_algorithms: vec![],
                features: vec![],
                supported_transports: vec![TransportType::Http],
                did_methods: vec![crate::config::core_config::DidType::Key],
                verifier_identifier_types: vec![IdentifierType::Did],
                supported_presentation_definition: vec![],
            }
        });

        Ok(Arc::new(protocol))
    });

    let service = setup_service(Repositories {
        identifier_repository,
        proof_schema_repository,
        credential_formatter_provider,
        protocol_provider,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service.create_proof(request).await;
    assert_matches!(
        result,
        Err(ProofServiceError::IncompatibleVerificationIdentifier)
    );
}

#[tokio::test]
async fn test_create_proof_using_invalid_did_method() {
    let exchange_type = VerificationProtocolType::OpenId4VpFinal1_0;
    let request = CreateProofRequestDTO {
        proof_schema_id: ProofSchemaId::new(),
        verifier_did_id: Some(DidId::new()),
        verifier_identifier_id: None,
        protocol: exchange_type.to_string().into(),
        redirect_uri: None,
        verifier_key: None,
        verifier_certificate: None,
        iso_mdl_engagement: None,
        transport: None,
        profile: None,
        engagement: None,
        webhook_destination_url: None,
        subscriber_information: None,
        transaction_data: vec![],
        ecosystem: None,
    };

    let mut proof_schema_repository = MockProofSchemaRepository::default();
    proof_schema_repository
        .expect_get_proof_schema()
        .once()
        .withf(move |id| &request.proof_schema_id == id)
        .returning(|id| {
            Ok(ProofSchema {
                ecosystem: None,
                id: id.to_owned(),
                imported_source_url: Some("CORE_URL".to_string()),
                created_date: crate::clock::now_utc(),
                last_modified: crate::clock::now_utc(),
                deleted_at: None,
                name: "proof schema".to_string(),
                expire_duration: 0,
                organisation: verifier_organisation().into(),
                input_schemas: vec![generic_proof_input_schema()].into(),
            })
        });

    let verifier_key_id = Uuid::new_v4();

    let request_clone = request.clone();
    let verifier_did = Did {
        deleted_at: None,
        id: request_clone.verifier_did_id.unwrap(),
        created_date: crate::clock::now_utc(),
        last_modified: crate::clock::now_utc(),
        name: "did".to_string(),
        did: "did:example:123".parse().unwrap(),
        did_type: DidType::Local,
        did_method: "INVALID".into(),
        organisation: dummy_organisation(None).into(),
        keys: vec![RelatedKey {
            role: KeyRole::Authentication,
            key: Key {
                autogenerated: false,
                id: verifier_key_id.into(),
                created_date: get_dummy_date(),
                last_modified: get_dummy_date(),
                public_key: vec![],
                name: "key".to_string(),
                storage: Some(KeyStorage {
                    id: "INTERNAL".into(),
                    key_reference: Some(b"reference".into()),
                }),
                key_type: "EDDSA".to_string(),
                organisation: dummy_organisation(None).into(),
            },
            reference: "1".to_string(),
        }]
        .into(),
        deactivated: false,
        log: None,
    };

    let mut identifier_repository = MockIdentifierRepository::default();
    identifier_repository
        .expect_get_from_did_id()
        .return_once(|_| {
            Ok(Some(Identifier {
                data: IdentifierData::Did((verifier_did).into()),
                organisation: verifier_organisation().into(),
                ..dummy_identifier()
            }))
        });

    let mut formatter = MockCredentialFormatter::default();
    let mut credential_formatter_provider = MockCredentialFormatterProvider::default();
    formatter
        .expect_get_capabilities()
        .returning(move || FormatterCapabilities {
            proof_exchange_protocols: vec![exchange_type],
            verification_key_storages: vec![KeyStorageType::Internal],
            verification_identifier_types: vec![IdentifierType::Did],
            ..Default::default()
        });

    let formatter: Arc<dyn CredentialFormatter> = Arc::new(formatter);
    credential_formatter_provider
        .expect_get_credential_formatter()
        .returning(move |_| Ok(formatter.clone()));

    let mut protocol_provider = MockVerificationProtocolProvider::default();
    protocol_provider.expect_get_protocol().return_once(|_| {
        let mut protocol = MockVerificationProtocol::default();

        protocol.expect_get_capabilities().times(1).returning(|| {
            VerificationProtocolCapabilities {
                supported_encryption_algorithms: vec![],
                features: vec![],
                supported_transports: vec![TransportType::Http],
                did_methods: vec![crate::config::core_config::DidType::Key],
                verifier_identifier_types: vec![IdentifierType::Did],
                supported_presentation_definition: vec![],
            }
        });

        Ok(Arc::new(protocol))
    });

    let service = setup_service(Repositories {
        identifier_repository,
        proof_schema_repository,
        credential_formatter_provider,
        protocol_provider,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service.create_proof(request).await;

    assert_eq!(result.unwrap_err().error_code(), ErrorCode::BR_0089);
}

#[tokio::test]
async fn test_create_proof_using_identifier() {
    let exchange_type = VerificationProtocolType::OpenId4VpFinal1_0;
    let request = CreateProofRequestDTO {
        proof_schema_id: ProofSchemaId::new(),
        verifier_did_id: None,
        verifier_identifier_id: Some(IdentifierId::new()),
        protocol: exchange_type.to_string().into(),
        redirect_uri: None,
        verifier_key: None,
        verifier_certificate: None,
        iso_mdl_engagement: None,
        transport: None,
        profile: None,
        engagement: None,
        webhook_destination_url: None,
        subscriber_information: None,
        transaction_data: vec![],
        ecosystem: None,
    };

    let mut proof_schema_repository = MockProofSchemaRepository::default();
    proof_schema_repository
        .expect_get_proof_schema()
        .once()
        .withf(move |id| &request.proof_schema_id == id)
        .returning(|id| {
            Ok(ProofSchema {
                ecosystem: None,
                id: id.to_owned(),
                imported_source_url: Some("CORE_URL".to_string()),
                created_date: crate::clock::now_utc(),
                last_modified: crate::clock::now_utc(),
                deleted_at: None,
                name: "proof schema".to_string(),
                expire_duration: 0,
                organisation: verifier_organisation().into(),
                input_schemas: vec![generic_proof_input_schema()].into(),
            })
        });

    let verifier_did = Did {
        deleted_at: None,
        id: DidId::new(),
        created_date: crate::clock::now_utc(),
        last_modified: crate::clock::now_utc(),
        name: "did".to_string(),
        did: "did:example:123".parse().unwrap(),
        did_type: DidType::Local,
        did_method: "KEY".into(),
        organisation: dummy_organisation(None).into(),
        keys: vec![RelatedKey {
            role: KeyRole::Authentication,
            key: Key {
                autogenerated: false,
                id: KeyId::new(),
                created_date: get_dummy_date(),
                last_modified: get_dummy_date(),
                public_key: vec![],
                name: "key".to_string(),
                storage: Some(KeyStorage {
                    id: "INTERNAL".into(),
                    key_reference: Some(b"reference".into()),
                }),
                key_type: "EDDSA".to_string(),
                organisation: dummy_organisation(None).into(),
            },
            reference: "1".to_string(),
        }]
        .into(),
        deactivated: false,
        log: None,
    };

    let mut identifier_repository = MockIdentifierRepository::default();
    identifier_repository.expect_get().return_once(|_| {
        Ok(Identifier {
            data: IdentifierData::Did((verifier_did).into()),
            organisation: verifier_organisation().into(),
            ..dummy_identifier()
        })
    });

    let mut formatter = MockCredentialFormatter::default();
    let mut credential_formatter_provider = MockCredentialFormatterProvider::default();
    formatter
        .expect_get_capabilities()
        .times(3)
        .returning(move || FormatterCapabilities {
            proof_exchange_protocols: vec![exchange_type],
            verification_key_storages: vec![KeyStorageType::Internal],
            verification_identifier_types: vec![IdentifierType::Did],
            ..Default::default()
        });

    let formatter: Arc<dyn CredentialFormatter> = Arc::new(formatter);
    credential_formatter_provider
        .expect_get_credential_formatter()
        .times(3)
        .returning(move |_| Ok(formatter.clone()));

    let proof_id = ProofId::new();
    let mut proof_repository = MockProofRepository::default();
    proof_repository
        .expect_create_proof()
        .once()
        .withf(move |proof| {
            proof.protocol.as_str() == exchange_type.to_string() && proof.engagement.is_none()
        })
        .returning(move |_| Ok(proof_id));

    let mut protocol_provider = MockVerificationProtocolProvider::default();
    protocol_provider.expect_get_protocol().return_once(|_| {
        let mut protocol = MockVerificationProtocol::default();

        protocol.expect_get_capabilities().times(1).returning(|| {
            VerificationProtocolCapabilities {
                supported_encryption_algorithms: vec![],
                features: vec![],
                supported_transports: vec![TransportType::Http],
                did_methods: vec![crate::config::core_config::DidType::Key],
                verifier_identifier_types: vec![IdentifierType::Did],
                supported_presentation_definition: vec![],
            }
        });

        Ok(Arc::new(protocol))
    });

    let service = setup_service(Repositories {
        proof_repository,
        identifier_repository,
        proof_schema_repository,
        credential_formatter_provider,
        protocol_provider,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service.create_proof(request).await;
    assert_eq!(result.unwrap(), proof_id);
}

#[tokio::test]
async fn test_create_proof_fails_with_verifier_identifier_of_other_organisation() {
    let exchange_type = VerificationProtocolType::OpenId4VpFinal1_0;
    let verifier_identifier_id = IdentifierId::new();
    let request = CreateProofRequestDTO {
        proof_schema_id: ProofSchemaId::new(),
        verifier_did_id: None,
        verifier_identifier_id: Some(verifier_identifier_id),
        protocol: exchange_type.to_string().into(),
        redirect_uri: None,
        verifier_key: None,
        verifier_certificate: None,
        iso_mdl_engagement: None,
        transport: None,
        profile: None,
        engagement: None,
        webhook_destination_url: None,
        subscriber_information: None,
        transaction_data: vec![],
        ecosystem: None,
    };

    let mut proof_schema_repository = MockProofSchemaRepository::default();
    proof_schema_repository
        .expect_get_proof_schema()
        .once()
        .with(eq(request.proof_schema_id))
        .returning(|id| {
            Ok(ProofSchema {
                ecosystem: None,
                id: id.to_owned(),
                imported_source_url: Some("CORE_URL".to_string()),
                created_date: crate::clock::now_utc(),
                last_modified: crate::clock::now_utc(),
                deleted_at: None,
                name: "proof schema".to_string(),
                expire_duration: 0,
                organisation: verifier_organisation().into(),
                input_schemas: vec![generic_proof_input_schema()].into(),
            })
        });

    let mut identifier_repository = MockIdentifierRepository::default();
    identifier_repository
        .expect_get()
        .once()
        .with(eq(verifier_identifier_id))
        .return_once(|_| {
            Ok(Identifier {
                organisation: dummy_organisation(None).into(),
                ..dummy_identifier()
            })
        });

    let mut formatter = MockCredentialFormatter::default();
    formatter
        .expect_get_capabilities()
        .returning(move || FormatterCapabilities {
            proof_exchange_protocols: vec![exchange_type],
            verification_key_storages: vec![KeyStorageType::Internal],
            verification_identifier_types: vec![IdentifierType::Did],
            ..Default::default()
        });
    let formatter: Arc<dyn CredentialFormatter> = Arc::new(formatter);
    let mut credential_formatter_provider = MockCredentialFormatterProvider::default();
    credential_formatter_provider
        .expect_get_credential_formatter()
        .returning(move |_| Ok(formatter.clone()));

    let mut protocol_provider = MockVerificationProtocolProvider::default();
    protocol_provider.expect_get_protocol().return_once(|_| {
        let mut protocol = MockVerificationProtocol::default();
        protocol
            .expect_get_capabilities()
            .returning(|| VerificationProtocolCapabilities {
                supported_encryption_algorithms: vec![],
                features: vec![],
                supported_transports: vec![TransportType::Http],
                did_methods: vec![crate::config::core_config::DidType::Key],
                verifier_identifier_types: vec![IdentifierType::Did],
                supported_presentation_definition: vec![],
            });
        Ok(Arc::new(protocol))
    });

    let service = setup_service(Repositories {
        identifier_repository,
        proof_schema_repository,
        credential_formatter_provider,
        protocol_provider,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service.create_proof(request).await;
    assert_matches!(
        result,
        Err(ProofServiceError::IdentifierOrganisationMismatch)
    );
}

#[tokio::test]
async fn test_create_proof_without_related_key() {
    let exchange_type = VerificationProtocolType::OpenId4VpFinal1_0;
    let request = CreateProofRequestDTO {
        proof_schema_id: ProofSchemaId::new(),
        verifier_did_id: Some(DidId::new()),
        verifier_identifier_id: None,
        protocol: exchange_type.to_string().into(),
        redirect_uri: None,
        verifier_key: None,
        verifier_certificate: None,
        iso_mdl_engagement: None,
        transport: None,
        profile: None,
        engagement: None,
        webhook_destination_url: None,
        subscriber_information: None,
        transaction_data: vec![],
        ecosystem: None,
    };

    let mut proof_schema_repository = MockProofSchemaRepository::default();
    proof_schema_repository
        .expect_get_proof_schema()
        .once()
        .withf(move |id| &request.proof_schema_id == id)
        .returning(|id| {
            Ok(ProofSchema {
                ecosystem: None,
                id: id.to_owned(),
                imported_source_url: Some("CORE_URL".to_string()),
                created_date: crate::clock::now_utc(),
                last_modified: crate::clock::now_utc(),
                deleted_at: None,
                name: "proof schema".to_string(),
                expire_duration: 0,
                organisation: verifier_organisation().into(),
                input_schemas: vec![generic_proof_input_schema()].into(),
            })
        });

    let verifier_key_id = Uuid::new_v4();

    let request_clone = request.clone();

    let verifier_did = Did {
        deleted_at: None,
        id: request_clone.verifier_did_id.unwrap(),
        created_date: crate::clock::now_utc(),
        last_modified: crate::clock::now_utc(),
        name: "did".to_string(),
        did: "did:example:123".parse().unwrap(),
        did_type: DidType::Local,
        did_method: "KEY".into(),
        organisation: dummy_organisation(None).into(),
        keys: vec![RelatedKey {
            role: KeyRole::Authentication,
            key: Key {
                autogenerated: false,
                id: verifier_key_id.into(),
                created_date: get_dummy_date(),
                last_modified: get_dummy_date(),
                public_key: vec![],
                name: "key".to_string(),
                storage: Some(KeyStorage {
                    id: "INTERNAL".into(),
                    key_reference: Some(b"reference".into()),
                }),
                key_type: "EDDSA".to_string(),
                organisation: dummy_organisation(None).into(),
            },
            reference: "1".to_string(),
        }]
        .into(),
        deactivated: false,
        log: None,
    };

    let mut identifier_repository = MockIdentifierRepository::default();
    identifier_repository
        .expect_get_from_did_id()
        .return_once(|_| {
            Ok(Some(Identifier {
                data: IdentifierData::Did((verifier_did).into()),
                organisation: verifier_organisation().into(),
                ..dummy_identifier()
            }))
        });

    let mut formatter = MockCredentialFormatter::default();
    let mut credential_formatter_provider = MockCredentialFormatterProvider::default();
    formatter
        .expect_get_capabilities()
        .times(3)
        .returning(move || FormatterCapabilities {
            proof_exchange_protocols: vec![exchange_type],
            verification_key_storages: vec![KeyStorageType::Internal],
            verification_identifier_types: vec![IdentifierType::Did],
            ..Default::default()
        });

    let formatter: Arc<dyn CredentialFormatter> = Arc::new(formatter);
    credential_formatter_provider
        .expect_get_credential_formatter()
        .times(3)
        .returning(move |_| Ok(formatter.clone()));

    let proof_id = ProofId::new();
    let mut proof_repository = MockProofRepository::default();
    proof_repository
        .expect_create_proof()
        .once()
        .withf(move |proof| proof.protocol.as_str() == exchange_type.to_string())
        .returning(move |_| Ok(proof_id));

    let mut protocol_provider = MockVerificationProtocolProvider::default();
    protocol_provider.expect_get_protocol().return_once(|_| {
        let mut protocol = MockVerificationProtocol::default();

        protocol.expect_get_capabilities().times(1).returning(|| {
            VerificationProtocolCapabilities {
                supported_encryption_algorithms: vec![],
                features: vec![],
                supported_transports: vec![TransportType::Http],
                did_methods: vec![crate::config::core_config::DidType::Key],
                verifier_identifier_types: vec![IdentifierType::Did],
                supported_presentation_definition: vec![],
            }
        });

        Ok(Arc::new(protocol))
    });

    let service = setup_service(Repositories {
        proof_repository,
        identifier_repository,
        proof_schema_repository,
        credential_formatter_provider,
        protocol_provider,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service.create_proof(request).await;
    assert_eq!(result.unwrap(), proof_id);
}

#[tokio::test]
async fn test_create_proof_with_related_key() {
    let exchange_type = VerificationProtocolType::OpenId4VpFinal1_0;
    let verifier_key_id = KeyId::new();
    let request = CreateProofRequestDTO {
        proof_schema_id: ProofSchemaId::new(),
        verifier_did_id: Some(DidId::new()),
        verifier_identifier_id: None,
        protocol: exchange_type.to_string().into(),
        redirect_uri: None,
        verifier_key: Some(verifier_key_id),
        verifier_certificate: None,
        iso_mdl_engagement: None,
        transport: None,
        profile: None,
        engagement: None,
        webhook_destination_url: None,
        subscriber_information: None,
        transaction_data: vec![],
        ecosystem: None,
    };

    let mut proof_schema_repository = MockProofSchemaRepository::default();
    proof_schema_repository
        .expect_get_proof_schema()
        .once()
        .withf(move |id| &request.proof_schema_id == id)
        .returning(|id| {
            Ok(ProofSchema {
                ecosystem: None,
                id: id.to_owned(),
                imported_source_url: Some("CORE_URL".to_string()),
                created_date: crate::clock::now_utc(),
                last_modified: crate::clock::now_utc(),
                deleted_at: None,
                name: "proof schema".to_string(),
                expire_duration: 0,
                organisation: verifier_organisation().into(),
                input_schemas: vec![generic_proof_input_schema()].into(),
            })
        });

    let request_clone = request.clone();
    let verifier_did = Did {
        deleted_at: None,
        id: request_clone.verifier_did_id.unwrap(),
        created_date: crate::clock::now_utc(),
        last_modified: crate::clock::now_utc(),
        name: "did".to_string(),
        did: "did:example:123".parse().unwrap(),
        did_type: DidType::Local,
        did_method: "KEY".into(),
        organisation: dummy_organisation(None).into(),
        keys: vec![RelatedKey {
            role: KeyRole::Authentication,
            key: Key {
                autogenerated: false,
                id: verifier_key_id,
                created_date: get_dummy_date(),
                last_modified: get_dummy_date(),
                public_key: vec![],
                name: "key".to_string(),
                storage: Some(KeyStorage {
                    id: "INTERNAL".into(),
                    key_reference: Some(b"reference".into()),
                }),
                key_type: "EDDSA".to_string(),
                organisation: dummy_organisation(None).into(),
            },
            reference: "1".to_string(),
        }]
        .into(),
        deactivated: false,
        log: None,
    };

    let mut identifier_repository = MockIdentifierRepository::default();
    identifier_repository
        .expect_get_from_did_id()
        .return_once(|_| {
            Ok(Some(Identifier {
                data: IdentifierData::Did((verifier_did).into()),
                organisation: verifier_organisation().into(),
                ..dummy_identifier()
            }))
        });

    let mut formatter = MockCredentialFormatter::default();
    let mut credential_formatter_provider = MockCredentialFormatterProvider::default();
    formatter
        .expect_get_capabilities()
        .times(3)
        .returning(move || FormatterCapabilities {
            proof_exchange_protocols: vec![exchange_type],
            verification_key_storages: vec![KeyStorageType::Internal],
            verification_identifier_types: vec![IdentifierType::Did],
            ..Default::default()
        });

    let formatter: Arc<dyn CredentialFormatter> = Arc::new(formatter);
    credential_formatter_provider
        .expect_get_credential_formatter()
        .times(3)
        .returning(move |_| Ok(formatter.clone()));

    let proof_id = ProofId::new();
    let mut proof_repository = MockProofRepository::default();
    proof_repository
        .expect_create_proof()
        .once()
        .withf(move |proof| proof.protocol.as_str() == exchange_type.to_string())
        .returning(move |_| Ok(proof_id));

    let mut protocol_provider = MockVerificationProtocolProvider::default();
    protocol_provider.expect_get_protocol().return_once(|_| {
        let mut protocol = MockVerificationProtocol::default();

        protocol.expect_get_capabilities().times(1).returning(|| {
            VerificationProtocolCapabilities {
                supported_encryption_algorithms: vec![],
                features: vec![],
                supported_transports: vec![TransportType::Http],
                did_methods: vec![crate::config::core_config::DidType::Key],
                verifier_identifier_types: vec![IdentifierType::Did],
                supported_presentation_definition: vec![],
            }
        });

        Ok(Arc::new(protocol))
    });

    let service = setup_service(Repositories {
        proof_repository,
        identifier_repository,
        proof_schema_repository,
        credential_formatter_provider,
        protocol_provider,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service.create_proof(request).await;
    assert_eq!(result.unwrap(), proof_id);
}

#[tokio::test]
async fn test_create_proof_fail_duplicit_transaction_data() {
    let exchange_type = VerificationProtocolType::OpenId4VpFinal1_0;
    let verifier_key_id = KeyId::new();

    let transaction_data = CreateProofRequestTransactionDataDTO {
        r#type: "transaction-type".into(),
        credential_schema_ids: vec![],
        data: None,
    };
    let request = CreateProofRequestDTO {
        proof_schema_id: ProofSchemaId::new(),
        verifier_did_id: Some(DidId::new()),
        verifier_identifier_id: None,
        protocol: exchange_type.to_string().into(),
        redirect_uri: None,
        verifier_key: Some(verifier_key_id),
        verifier_certificate: None,
        iso_mdl_engagement: None,
        transport: None,
        profile: None,
        engagement: None,
        webhook_destination_url: None,
        subscriber_information: None,
        transaction_data: vec![transaction_data.clone(), transaction_data],
        ecosystem: None,
    };

    let mut proof_schema_repository = MockProofSchemaRepository::default();
    proof_schema_repository
        .expect_get_proof_schema()
        .once()
        .withf(move |id| &request.proof_schema_id == id)
        .return_once(|id| {
            Ok(ProofSchema {
                ecosystem: None,
                id: id.to_owned(),
                imported_source_url: Some("CORE_URL".to_string()),
                created_date: crate::clock::now_utc(),
                last_modified: crate::clock::now_utc(),
                deleted_at: None,
                name: "proof schema".to_string(),
                expire_duration: 0,
                organisation: verifier_organisation().into(),
                input_schemas: vec![generic_proof_input_schema()].into(),
            })
        });

    let verifier_did = Did {
        deleted_at: None,
        id: request.verifier_did_id.unwrap(),
        created_date: crate::clock::now_utc(),
        last_modified: crate::clock::now_utc(),
        name: "did".to_string(),
        did: "did:example:123".parse().unwrap(),
        did_type: DidType::Local,
        did_method: "KEY".into(),
        organisation: dummy_organisation(None).into(),
        keys: vec![RelatedKey {
            role: KeyRole::Authentication,
            key: Key {
                autogenerated: false,
                id: verifier_key_id,
                created_date: get_dummy_date(),
                last_modified: get_dummy_date(),
                public_key: vec![],
                name: "key".to_string(),
                storage: Some(KeyStorage {
                    id: "INTERNAL".into(),
                    key_reference: Some(b"reference".into()),
                }),
                key_type: "EDDSA".to_string(),
                organisation: dummy_organisation(None).into(),
            },
            reference: "1".to_string(),
        }]
        .into(),
        deactivated: false,
        log: None,
    };

    let mut identifier_repository = MockIdentifierRepository::default();
    identifier_repository
        .expect_get_from_did_id()
        .return_once(|_| {
            Ok(Some(Identifier {
                data: IdentifierData::Did((verifier_did).into()),
                organisation: verifier_organisation().into(),
                ..dummy_identifier()
            }))
        });

    let mut formatter = MockCredentialFormatter::default();
    let mut credential_formatter_provider = MockCredentialFormatterProvider::default();
    formatter
        .expect_get_capabilities()
        .times(3)
        .returning(move || FormatterCapabilities {
            proof_exchange_protocols: vec![exchange_type],
            verification_key_storages: vec![KeyStorageType::Internal],
            verification_identifier_types: vec![IdentifierType::Did],
            ..Default::default()
        });

    let formatter: Arc<dyn CredentialFormatter> = Arc::new(formatter);
    credential_formatter_provider
        .expect_get_credential_formatter()
        .times(3)
        .returning(move |_| Ok(formatter.clone()));

    let mut transaction_data_provider = MockTransactionDataProvider::default();
    transaction_data_provider
        .expect_get_transaction_data_by_name()
        .times(2)
        .with(eq::<TransactionDataType>("transaction-type".into()))
        .returning(|_| {
            let mut transaction_data = MockTransactionData::new();
            transaction_data
                .expect_prepare_transaction_data()
                .return_once(|_, _| Ok("encoded".to_string()));
            transaction_data
                .expect_get_capabilities()
                .returning(|| TransactionDataCapabilities {
                    transaction_data_types: vec!["transaction-type".into()],
                    formats: vec![FormatType::Mdoc, FormatType::SdJwtVc],
                    features: vec![],
                });
            Ok(Arc::new(transaction_data))
        });

    let mut protocol_provider = MockVerificationProtocolProvider::default();
    protocol_provider.expect_get_protocol().return_once(|_| {
        let mut protocol = MockVerificationProtocol::default();

        protocol.expect_get_capabilities().times(1).returning(|| {
            VerificationProtocolCapabilities {
                supported_encryption_algorithms: vec![],
                features: vec![],
                supported_transports: vec![TransportType::Http],
                did_methods: vec![crate::config::core_config::DidType::Key],
                verifier_identifier_types: vec![IdentifierType::Did],
                supported_presentation_definition: vec![],
            }
        });

        Ok(Arc::new(protocol))
    });

    let service = setup_service(Repositories {
        transaction_data_provider,
        identifier_repository,
        proof_schema_repository,
        credential_formatter_provider,
        protocol_provider,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service.create_proof(request).await;
    assert_eq!(result.unwrap_err().error_code(), ErrorCode::BR_0458);
}

#[tokio::test]
async fn test_create_proof_fail_unsupported_wallet_storage_type() {
    let exchange_type = VerificationProtocolType::OpenId4VpFinal1_0;
    let request = CreateProofRequestDTO {
        proof_schema_id: ProofSchemaId::new(),
        verifier_did_id: Some(DidId::new()),
        verifier_identifier_id: None,
        protocol: exchange_type.to_string().into(),
        redirect_uri: None,
        verifier_key: None,
        verifier_certificate: None,
        iso_mdl_engagement: None,
        transport: None,
        profile: None,
        engagement: None,
        webhook_destination_url: None,
        subscriber_information: None,
        transaction_data: vec![],
        ecosystem: None,
    };

    let mut proof_input_schema = generic_proof_input_schema();
    proof_input_schema
        .credential_schema
        .as_mut()
        .await
        .unwrap()
        .wallet_attestation
        .key_storage_security_level = Some(KeyStorageSecurity::EnhancedBasic);

    let mut proof_schema_repository = MockProofSchemaRepository::default();
    proof_schema_repository
        .expect_get_proof_schema()
        .once()
        .withf(move |id| &request.proof_schema_id == id)
        .return_once(|id| {
            Ok(ProofSchema {
                ecosystem: None,
                id: id.to_owned(),
                imported_source_url: Some("CORE_URL".to_string()),
                created_date: crate::clock::now_utc(),
                last_modified: crate::clock::now_utc(),
                deleted_at: None,
                name: "proof schema".to_string(),
                expire_duration: 0,
                organisation: dummy_organisation(None).into(),
                input_schemas: vec![proof_input_schema].into(),
            })
        });

    let verifier_did = Did {
        deleted_at: None,
        id: request.verifier_did_id.to_owned().unwrap(),
        created_date: crate::clock::now_utc(),
        last_modified: crate::clock::now_utc(),
        name: "did".to_string(),
        did: "did:example:123".parse().unwrap(),
        did_type: DidType::Local,
        did_method: "KEY".into(),
        organisation: dummy_organisation(None).into(),
        keys: vec![RelatedKey {
            role: KeyRole::Authentication,
            key: Key {
                autogenerated: false,
                id: KeyId::new(),
                created_date: get_dummy_date(),
                last_modified: get_dummy_date(),
                public_key: vec![],
                name: "key".to_string(),
                storage: Some(KeyStorage {
                    id: "INTERNAL".into(),
                    key_reference: Some(b"reference".into()),
                }),
                key_type: "EDDSA".to_string(),
                organisation: dummy_organisation(None).into(),
            },
            reference: "1".to_string(),
        }]
        .into(),
        deactivated: false,
        log: None,
    };

    let mut identifier_repository = MockIdentifierRepository::default();
    identifier_repository
        .expect_get_from_did_id()
        .return_once(|_| {
            Ok(Some(Identifier {
                data: IdentifierData::Did((verifier_did).into()),
                ..dummy_identifier()
            }))
        });

    let mut formatter = MockCredentialFormatter::default();
    let mut credential_formatter_provider = MockCredentialFormatterProvider::default();
    formatter
        .expect_get_capabilities()
        .times(1)
        .returning(move || FormatterCapabilities {
            proof_exchange_protocols: vec![exchange_type],
            verification_key_storages: vec![KeyStorageType::Internal],
            verification_identifier_types: vec![IdentifierType::Did],
            ..Default::default()
        });

    let formatter: Arc<dyn CredentialFormatter> = Arc::new(formatter);
    credential_formatter_provider
        .expect_get_credential_formatter()
        .times(1)
        .returning(move |_| Ok(formatter.clone()));

    let mut protocol_provider = MockVerificationProtocolProvider::default();
    protocol_provider.expect_get_protocol().return_once(|_| {
        let mut protocol = MockVerificationProtocol::default();

        protocol.expect_get_capabilities().times(1).returning(|| {
            VerificationProtocolCapabilities {
                supported_encryption_algorithms: vec![],
                features: vec![],
                supported_transports: vec![TransportType::Http],
                did_methods: vec![crate::config::core_config::DidType::Key],
                verifier_identifier_types: vec![IdentifierType::Did],
                supported_presentation_definition: vec![],
            }
        });

        Ok(Arc::new(protocol))
    });

    let service = setup_service(Repositories {
        identifier_repository,
        proof_schema_repository,
        credential_formatter_provider,
        protocol_provider,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service.create_proof(request).await;
    assert_eq!(result.unwrap_err().error_code(), ErrorCode::BR_0309);
}

#[tokio::test]
async fn test_create_proof_failed_no_key_with_authentication_method_role() {
    let exchange_type = VerificationProtocolType::OpenId4VpFinal1_0;
    let request = CreateProofRequestDTO {
        proof_schema_id: ProofSchemaId::new(),
        verifier_did_id: Some(DidId::new()),
        verifier_identifier_id: None,
        protocol: exchange_type.to_string().into(),
        redirect_uri: None,
        verifier_key: None,
        verifier_certificate: None,
        iso_mdl_engagement: None,
        transport: None,
        profile: None,
        engagement: None,
        webhook_destination_url: None,
        subscriber_information: None,
        transaction_data: vec![],
        ecosystem: None,
    };

    let mut proof_schema_repository = MockProofSchemaRepository::default();
    proof_schema_repository
        .expect_get_proof_schema()
        .once()
        .withf(move |id| &request.proof_schema_id == id)
        .returning(|id| {
            Ok(ProofSchema {
                ecosystem: None,
                id: id.to_owned(),
                imported_source_url: Some("CORE_URL".to_string()),
                created_date: crate::clock::now_utc(),
                last_modified: crate::clock::now_utc(),
                deleted_at: None,
                name: "proof schema".to_string(),
                expire_duration: 0,
                organisation: verifier_organisation().into(),
                input_schemas: vec![generic_proof_input_schema()].into(),
            })
        });

    let request_clone = request.clone();
    let verifier_did = Did {
        deleted_at: None,
        id: request_clone.verifier_did_id.unwrap(),
        created_date: crate::clock::now_utc(),
        last_modified: crate::clock::now_utc(),
        name: "did".to_string(),
        did: "did:example:123".parse().unwrap(),
        did_type: DidType::Local,
        did_method: "KEY".into(),
        organisation: dummy_organisation(None).into(),
        keys: Default::default(),
        deactivated: false,
        log: None,
    };

    let mut identifier_repository = MockIdentifierRepository::default();
    identifier_repository
        .expect_get_from_did_id()
        .return_once(|_| {
            Ok(Some(Identifier {
                data: IdentifierData::Did((verifier_did).into()),
                organisation: verifier_organisation().into(),
                ..dummy_identifier()
            }))
        });

    let mut formatter = MockCredentialFormatter::default();
    let mut credential_formatter_provider = MockCredentialFormatterProvider::default();
    formatter
        .expect_get_capabilities()
        .returning(move || FormatterCapabilities {
            proof_exchange_protocols: vec![exchange_type],
            verification_identifier_types: vec![IdentifierType::Did],
            ..Default::default()
        });
    let formatter = Arc::new(formatter);
    credential_formatter_provider
        .expect_get_credential_formatter()
        .returning(move |_| Ok(formatter.clone()));

    let mut protocol_provider = MockVerificationProtocolProvider::default();
    protocol_provider.expect_get_protocol().return_once(|_| {
        let mut protocol = MockVerificationProtocol::default();

        protocol.expect_get_capabilities().times(1).returning(|| {
            VerificationProtocolCapabilities {
                supported_encryption_algorithms: vec![],
                features: vec![],
                supported_transports: vec![TransportType::Http],
                did_methods: vec![crate::config::core_config::DidType::Key],
                verifier_identifier_types: vec![IdentifierType::Did],
                supported_presentation_definition: vec![],
            }
        });

        Ok(Arc::new(protocol))
    });

    let service = setup_service(Repositories {
        identifier_repository,
        proof_schema_repository,
        credential_formatter_provider,
        protocol_provider,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service.create_proof(request).await;
    assert_eq!(result.unwrap_err().error_code(), ErrorCode::BR_0330);
}

#[tokio::test]
async fn test_create_proof_failed_incompatible_exchange() {
    let exchange = "OPENID4VP_FINAL1".to_string();
    let request = CreateProofRequestDTO {
        proof_schema_id: ProofSchemaId::new(),
        verifier_did_id: Some(DidId::new()),
        verifier_identifier_id: None,
        protocol: exchange.into(),
        redirect_uri: None,
        verifier_key: None,
        verifier_certificate: None,
        iso_mdl_engagement: None,
        transport: None,
        profile: None,
        engagement: None,
        webhook_destination_url: None,
        subscriber_information: None,
        transaction_data: vec![],
        ecosystem: None,
    };

    let mut proof_schema_repository = MockProofSchemaRepository::default();
    proof_schema_repository
        .expect_get_proof_schema()
        .once()
        .withf(move |id| &request.proof_schema_id == id)
        .returning(|id| {
            Ok(ProofSchema {
                ecosystem: None,
                id: id.to_owned(),
                imported_source_url: Some("CORE_URL".to_string()),
                created_date: crate::clock::now_utc(),
                last_modified: crate::clock::now_utc(),
                deleted_at: None,
                name: "proof schema".to_string(),
                expire_duration: 0,
                organisation: dummy_organisation(None).into(),
                input_schemas: vec![generic_proof_input_schema()].into(),
            })
        });

    let mut formatter = MockCredentialFormatter::default();
    let mut credential_formatter_provider = MockCredentialFormatterProvider::default();
    formatter
        .expect_get_capabilities()
        .once()
        .return_once(FormatterCapabilities::default);
    credential_formatter_provider
        .expect_get_credential_formatter()
        .once()
        .return_once(|_| Ok(Arc::new(formatter)));

    let service = setup_service(Repositories {
        proof_schema_repository,
        credential_formatter_provider,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service.create_proof(request).await;
    assert_matches!(
        result.unwrap_err(),
        ProofServiceError::IncompatibleExchangeProtocol
    );
}

#[tokio::test]
async fn test_create_proof_did_deactivated_error() {
    let exchange_type = VerificationProtocolType::OpenId4VpFinal1_0;
    let request = CreateProofRequestDTO {
        proof_schema_id: ProofSchemaId::new(),
        verifier_did_id: Some(DidId::new()),
        verifier_identifier_id: None,
        protocol: exchange_type.to_string().into(),
        redirect_uri: None,
        verifier_key: None,
        verifier_certificate: None,
        iso_mdl_engagement: None,
        transport: None,
        profile: None,
        engagement: None,
        webhook_destination_url: None,
        subscriber_information: None,
        transaction_data: vec![],
        ecosystem: None,
    };

    let mut proof_schema_repository = MockProofSchemaRepository::default();
    proof_schema_repository
        .expect_get_proof_schema()
        .once()
        .withf(move |id| &request.proof_schema_id == id)
        .returning(|id| {
            Ok(ProofSchema {
                ecosystem: None,
                id: id.to_owned(),
                imported_source_url: Some("CORE_URL".to_string()),
                created_date: crate::clock::now_utc(),
                last_modified: crate::clock::now_utc(),
                deleted_at: None,
                name: "proof schema".to_string(),
                expire_duration: 0,
                organisation: verifier_organisation().into(),
                input_schemas: vec![generic_proof_input_schema()].into(),
            })
        });

    let request_clone = request.clone();
    let verifier_did = Did {
        deleted_at: None,
        id: request_clone.verifier_did_id.unwrap(),
        created_date: crate::clock::now_utc(),
        last_modified: crate::clock::now_utc(),
        name: "did".to_string(),
        did: "did:example:123".parse().unwrap(),
        did_type: DidType::Local,
        did_method: "KEY".into(),
        organisation: dummy_organisation(None).into(),
        keys: Default::default(),
        deactivated: true,
        log: None,
    };
    let mut identifier_repository = MockIdentifierRepository::default();
    identifier_repository
        .expect_get_from_did_id()
        .return_once(|_| {
            Ok(Some(Identifier {
                data: IdentifierData::Did((verifier_did).into()),
                organisation: verifier_organisation().into(),
                ..dummy_identifier()
            }))
        });

    let mut formatter = MockCredentialFormatter::default();
    let mut credential_formatter_provider = MockCredentialFormatterProvider::default();
    formatter
        .expect_get_capabilities()
        .once()
        .return_once(move || FormatterCapabilities {
            proof_exchange_protocols: vec![exchange_type],
            verification_identifier_types: vec![IdentifierType::Did],
            ..Default::default()
        });
    credential_formatter_provider
        .expect_get_credential_formatter()
        .once()
        .return_once(|_| Ok(Arc::new(formatter)));

    let mut protocol_provider = MockVerificationProtocolProvider::default();
    protocol_provider.expect_get_protocol().return_once(|_| {
        let mut protocol = MockVerificationProtocol::default();

        protocol.expect_get_capabilities().times(1).returning(|| {
            VerificationProtocolCapabilities {
                supported_encryption_algorithms: vec![],
                features: vec![],
                supported_transports: vec![TransportType::Http],
                did_methods: vec![crate::config::core_config::DidType::Key],
                verifier_identifier_types: vec![IdentifierType::Did],
                supported_presentation_definition: vec![],
            }
        });

        Ok(Arc::new(protocol))
    });

    let service = setup_service(Repositories {
        identifier_repository,
        proof_schema_repository,
        credential_formatter_provider,
        protocol_provider,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service.create_proof(request).await;
    assert_eq!(result.unwrap_err().error_code(), ErrorCode::BR_0330);
}

#[tokio::test]
async fn test_create_proof_schema_deleted() {
    let mut proof_schema_repository = MockProofSchemaRepository::default();
    proof_schema_repository
        .expect_get_proof_schema()
        .once()
        .returning(|id| {
            Ok(ProofSchema {
                ecosystem: None,
                id: id.to_owned(),
                imported_source_url: Some("CORE_URL".to_string()),
                created_date: crate::clock::now_utc(),
                last_modified: crate::clock::now_utc(),
                deleted_at: Some(crate::clock::now_utc()),
                name: "proof schema".to_string(),
                expire_duration: 0,
                organisation: dummy_organisation(None).into(),
                input_schemas: Default::default(),
            })
        });

    let service = setup_service(Repositories {
        proof_schema_repository,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service
        .create_proof(CreateProofRequestDTO {
            proof_schema_id: ProofSchemaId::new(),
            verifier_did_id: Some(DidId::new()),
            verifier_identifier_id: None,
            protocol: "OPENID4VP_FINAL1".into(),
            redirect_uri: None,
            verifier_key: None,
            verifier_certificate: None,
            iso_mdl_engagement: None,
            transport: None,
            profile: None,
            engagement: None,
            webhook_destination_url: None,
            subscriber_information: None,
            transaction_data: vec![],
            ecosystem: None,
        })
        .await;
    assert2::assert!(
        let Err(ProofServiceError::ProofSchemaDeleted(_)) = result
    );
}

#[tokio::test]
async fn test_create_proof_failed_incompatible_verification_key_storage() {
    let exchange_type = VerificationProtocolType::OpenId4VpFinal1_0;
    let request = CreateProofRequestDTO {
        proof_schema_id: ProofSchemaId::new(),
        verifier_did_id: Some(DidId::new()),
        verifier_identifier_id: None,
        protocol: exchange_type.to_string().into(),
        redirect_uri: None,
        verifier_key: None,
        verifier_certificate: None,
        iso_mdl_engagement: None,
        transport: None,
        profile: None,
        engagement: None,
        webhook_destination_url: None,
        subscriber_information: None,
        transaction_data: vec![],
        ecosystem: None,
    };

    let mut proof_schema_repository = MockProofSchemaRepository::default();
    proof_schema_repository
        .expect_get_proof_schema()
        .once()
        .withf(move |id| &request.proof_schema_id == id)
        .returning(|id| {
            Ok(ProofSchema {
                ecosystem: None,
                id: id.to_owned(),
                imported_source_url: Some("CORE_URL".to_string()),
                created_date: crate::clock::now_utc(),
                last_modified: crate::clock::now_utc(),
                deleted_at: None,
                name: "proof schema".to_string(),
                expire_duration: 0,
                organisation: verifier_organisation().into(),
                input_schemas: vec![generic_proof_input_schema()].into(),
            })
        });

    let verifier_key_id = Uuid::new_v4();

    let request_clone = request.clone();
    let verifier_did = Did {
        deleted_at: None,
        id: request_clone.verifier_did_id.unwrap(),
        created_date: crate::clock::now_utc(),
        last_modified: crate::clock::now_utc(),
        name: "did".to_string(),
        did: "did:example:123".parse().unwrap(),
        did_type: DidType::Local,
        did_method: "KEY".into(),
        organisation: dummy_organisation(None).into(),
        keys: vec![RelatedKey {
            role: KeyRole::Authentication,
            key: Key {
                autogenerated: false,
                id: verifier_key_id.into(),
                created_date: get_dummy_date(),
                last_modified: get_dummy_date(),
                public_key: vec![],
                name: "key".to_string(),
                storage: Some(KeyStorage {
                    id: "INTERNAL".into(),
                    key_reference: Some(b"reference".into()),
                }),
                key_type: "EDDSA".to_string(),
                organisation: dummy_organisation(None).into(),
            },
            reference: "1".to_string(),
        }]
        .into(),
        deactivated: false,
        log: None,
    };

    let mut identifier_repository = MockIdentifierRepository::default();
    identifier_repository
        .expect_get_from_did_id()
        .return_once(|_| {
            Ok(Some(Identifier {
                data: IdentifierData::Did((verifier_did).into()),
                organisation: verifier_organisation().into(),
                ..dummy_identifier()
            }))
        });

    let mut formatter = MockCredentialFormatter::default();
    let mut credential_formatter_provider = MockCredentialFormatterProvider::default();
    formatter
        .expect_get_capabilities()
        .returning(move || FormatterCapabilities {
            proof_exchange_protocols: vec![exchange_type],
            verification_key_storages: vec![],
            verification_identifier_types: vec![IdentifierType::Did],
            ..Default::default()
        });

    let formatter: Arc<dyn CredentialFormatter> = Arc::new(formatter);
    credential_formatter_provider
        .expect_get_credential_formatter()
        .returning(move |_| Ok(formatter.clone()));

    let mut protocol_provider = MockVerificationProtocolProvider::default();
    protocol_provider.expect_get_protocol().return_once(|_| {
        let mut protocol = MockVerificationProtocol::default();

        protocol.expect_get_capabilities().times(1).returning(|| {
            VerificationProtocolCapabilities {
                supported_encryption_algorithms: vec![],
                features: vec![],
                supported_transports: vec![TransportType::Http],
                did_methods: vec![crate::config::core_config::DidType::Key],
                verifier_identifier_types: vec![IdentifierType::Did],
                supported_presentation_definition: vec![],
            }
        });

        Ok(Arc::new(protocol))
    });

    let service = setup_service(Repositories {
        identifier_repository,
        proof_schema_repository,
        credential_formatter_provider,
        protocol_provider,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service.create_proof(request).await;
    assert_matches!(result, Err(ProofServiceError::IncompatibleKeyStorage));
}

#[tokio::test]
async fn test_create_proof_failed_invalid_redirect_uri() {
    let service = setup_service(Repositories {
        config: generic_config().core,
        ..Default::default()
    });

    let result = service
        .create_proof(CreateProofRequestDTO {
            proof_schema_id: ProofSchemaId::new(),
            verifier_did_id: Some(DidId::new()),
            verifier_identifier_id: None,
            protocol: "OPENID4VP_FINAL1".into(),
            redirect_uri: Some("invalid://domain.com".to_string()),
            verifier_key: None,
            verifier_certificate: None,
            iso_mdl_engagement: None,
            transport: None,
            profile: None,
            engagement: None,
            webhook_destination_url: None,
            subscriber_information: None,
            transaction_data: vec![],
            ecosystem: None,
        })
        .await;
    assert_matches!(result.unwrap_err(), ProofServiceError::InvalidRedirectUri);
}

#[tokio::test]
async fn test_create_proof_fail_webhook_not_allowed() {
    let exchange_type = VerificationProtocolType::OpenId4VpFinal1_0;
    let request = CreateProofRequestDTO {
        proof_schema_id: ProofSchemaId::new(),
        verifier_did_id: None,
        verifier_identifier_id: Some(IdentifierId::new()),
        protocol: exchange_type.to_string().into(),
        redirect_uri: None,
        verifier_key: None,
        verifier_certificate: None,
        iso_mdl_engagement: None,
        transport: None,
        profile: None,
        engagement: None,
        webhook_destination_url: Some("http://webhook.url".to_string()),
        subscriber_information: None,
        transaction_data: vec![],
        ecosystem: None,
    };

    let service = setup_service(Repositories {
        config: generic_config().core,
        ..Default::default()
    });

    let result = service.create_proof(request).await;
    assert2::assert!(
        let ProofServiceError::NotificationsNotAllowed {..} = result.err().unwrap()
    );
}

#[tokio::test]
async fn test_share_proof_created_success() {
    let proof_id = ProofId::new();
    let proof = construct_proof_with_state(&proof_id, ProofStateEnum::Created);
    let mut protocol = MockVerificationProtocol::default();
    let mut protocol_provider = MockVerificationProtocolProvider::default();

    let mut key_algorithm = MockKeyAlgorithm::new();
    key_algorithm
        .expect_reconstruct_key()
        .return_once(|_, _, _| {
            let mut key_handle = MockSignaturePublicKeyHandle::default();
            key_handle.expect_as_jwk().return_once(|| {
                Ok(PublicJwk::Okp(PublicJwkEc {
                    alg: None,
                    r#use: Some(JwkUse::Encryption),
                    kid: None,
                    crv: "123".to_string(),
                    x: "456".to_string(),
                    y: None,
                }))
            });
            Ok(KeyHandle::SignatureOnly(SignatureKeyHandle::PublicKeyOnly(
                Arc::new(key_handle),
            )))
        });

    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_key_algorithm_from_type()
        .return_once(|_| Ok(Arc::new(key_algorithm)));

    let mut key_provider = MockKeyProvider::new();
    key_provider.expect_get_key_storage().return_once(|_| {
        let mut key_storage = MockKeyStorage::default();
        key_storage
            .expect_get_capabilities()
            .return_once(|| KeyStorageCapabilities {
                features: vec![],
                algorithms: vec![],
            });

        Ok(Arc::new(key_storage))
    });

    let expected_url = "test_url";
    let interaction_id = InteractionId::new();
    let expires_at = crate::clock::now_utc();
    protocol
        .expect_verifier_share_proof()
        .once()
        .returning(move |_, _, _| {
            Ok(ShareResponse {
                url: Some(expected_url.to_owned()),
                dc_api: None,
                interaction_id,
                interaction_data: None,
                expires_at: Some(expires_at),
            })
        });

    let protocol = Arc::new(protocol);

    protocol_provider
        .expect_get_protocol()
        .once()
        .returning(move |_| Ok(protocol.clone()));

    let mut seq = Sequence::new();
    let mut proof_repository = MockProofRepository::default();
    {
        let res_clone = proof.clone();
        proof_repository
            .expect_get_proof()
            .once()
            .in_sequence(&mut seq)
            .withf(move |id, _| id == &proof_id)
            .returning(move |_, _| Ok(res_clone.to_owned()));
    }

    let mut interaction_repository = MockInteractionRepository::new();
    interaction_repository
        .expect_create_interaction()
        .withf(move |interaction| {
            interaction.id == interaction_id && interaction.expires_at.unwrap() == expires_at
        })
        .once()
        .in_sequence(&mut seq)
        .returning(move |_| Ok(interaction_id));

    proof_repository
        .expect_update_proof()
        .once()
        .in_sequence(&mut seq)
        .withf(move |id, update, _| {
            id == &proof_id
                && update.state == Some(ProofStateEnum::Pending)
                && update.interaction == Some(Some(interaction_id))
                && update.engagement == Some(Some("QR_CODE".to_string()))
        })
        .returning(|_, _, _| Ok(()));

    let service = setup_service(Repositories {
        proof_repository,
        protocol_provider,
        interaction_repository,
        key_algorithm_provider,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service
        .share_proof(&proof_id, ShareProofRequestDTO::default())
        .await
        .unwrap();

    assert_eq!(result.url.unwrap(), expected_url);
    assert_eq!(result.expires_at.unwrap(), expires_at);
}

#[tokio::test]
async fn test_share_proof_pending_success() {
    let proof_id = ProofId::new();
    let proof = construct_proof_with_state(&proof_id, ProofStateEnum::Pending);
    let mut protocol = MockVerificationProtocol::default();
    let mut protocol_provider = MockVerificationProtocolProvider::default();

    let mut key_algorithm = MockKeyAlgorithm::new();
    key_algorithm
        .expect_reconstruct_key()
        .return_once(|_, _, _| {
            let mut key_handle = MockSignaturePublicKeyHandle::default();
            key_handle.expect_as_jwk().return_once(|| {
                Ok(PublicJwk::Okp(PublicJwkEc {
                    alg: None,
                    r#use: Some(JwkUse::Encryption),
                    kid: None,
                    crv: "123".to_string(),
                    x: "456".to_string(),
                    y: None,
                }))
            });
            Ok(KeyHandle::SignatureOnly(SignatureKeyHandle::PublicKeyOnly(
                Arc::new(key_handle),
            )))
        });

    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_key_algorithm_from_type()
        .return_once(|_| Ok(Arc::new(key_algorithm)));

    let expected_url = "test_url";
    let interaction_id = InteractionId::new();
    let expires_at = crate::clock::now_utc();
    protocol
        .expect_verifier_share_proof()
        .once()
        .returning(move |_, _, _| {
            Ok(ShareResponse {
                url: Some(expected_url.to_owned()),
                dc_api: None,
                interaction_id,
                interaction_data: None,
                expires_at: Some(expires_at),
            })
        });

    let protocol = Arc::new(protocol);

    protocol_provider
        .expect_get_protocol()
        .once()
        .returning(move |_| Ok(protocol.clone()));

    let mut proof_repository = MockProofRepository::default();
    {
        let res_clone = proof.clone();
        proof_repository
            .expect_get_proof()
            .once()
            .withf(move |id, _| id == &proof_id)
            .returning(move |_, _| Ok(res_clone.to_owned()));
    }

    let mut interaction_repository = MockInteractionRepository::new();
    interaction_repository
        .expect_create_interaction()
        .once()
        .returning(move |_| Ok(interaction_id));

    proof_repository
        .expect_update_proof()
        .once()
        .withf(move |id, update, _| {
            id == &proof_id && update.interaction == Some(Some(interaction_id))
        })
        .returning(|_, _, _| Ok(()));

    let mut history_repository = MockHistoryRepository::new();
    history_repository
        .expect_create_history()
        .returning(|_| Ok(HistoryId::new()));

    let mut key_provider = MockKeyProvider::new();
    key_provider.expect_get_key_storage().return_once(|_| {
        let mut key_storage = MockKeyStorage::default();
        key_storage
            .expect_get_capabilities()
            .return_once(|| KeyStorageCapabilities {
                features: vec![],
                algorithms: vec![],
            });
        Ok(Arc::new(key_storage))
    });

    let service = setup_service(Repositories {
        proof_repository,
        protocol_provider,
        history_repository,
        interaction_repository,
        key_algorithm_provider,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service
        .share_proof(&proof_id, ShareProofRequestDTO::default())
        .await;
    assert!(result.is_ok());
    assert_eq!(result.unwrap().expires_at.unwrap(), expires_at);
}

#[tokio::test]
async fn test_share_proof_interaction_expired_success() {
    let proof_id = ProofId::new();
    let proof = construct_proof_with_state(&proof_id, ProofStateEnum::InteractionExpired);
    let mut protocol = MockVerificationProtocol::default();
    let mut protocol_provider = MockVerificationProtocolProvider::default();

    let mut key_algorithm = MockKeyAlgorithm::new();
    key_algorithm
        .expect_reconstruct_key()
        .return_once(|_, _, _| {
            let mut key_handle = MockSignaturePublicKeyHandle::default();
            key_handle.expect_as_jwk().return_once(|| {
                Ok(PublicJwk::Okp(PublicJwkEc {
                    alg: None,
                    r#use: Some(JwkUse::Encryption),
                    kid: None,
                    crv: "123".to_string(),
                    x: "456".to_string(),
                    y: None,
                }))
            });
            Ok(KeyHandle::SignatureOnly(SignatureKeyHandle::PublicKeyOnly(
                Arc::new(key_handle),
            )))
        });

    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_key_algorithm_from_type()
        .return_once(|_| Ok(Arc::new(key_algorithm)));

    let expected_url = "test_url";
    let interaction_id = InteractionId::new();
    let expires_at = crate::clock::now_utc();
    protocol
        .expect_verifier_share_proof()
        .once()
        .returning(move |_, _, _| {
            Ok(ShareResponse {
                url: Some(expected_url.to_owned()),
                dc_api: None,
                interaction_id,
                interaction_data: None,
                expires_at: Some(expires_at),
            })
        });

    let protocol = Arc::new(protocol);

    protocol_provider
        .expect_get_protocol()
        .once()
        .returning(move |_| Ok(protocol.clone()));

    let mut proof_repository = MockProofRepository::default();
    {
        let res_clone = proof.clone();
        proof_repository
            .expect_get_proof()
            .once()
            .withf(move |id, _| id == &proof_id)
            .returning(move |_, _| Ok(res_clone.to_owned()));
    }

    let mut interaction_repository = MockInteractionRepository::new();
    interaction_repository
        .expect_create_interaction()
        .once()
        .returning(move |_| Ok(interaction_id));

    proof_repository
        .expect_update_proof()
        .once()
        .withf(move |id, update, _| {
            id == &proof_id
                && update.interaction == Some(Some(interaction_id))
                && update.state == Some(ProofStateEnum::Pending)
        })
        .returning(|_, _, _| Ok(()));

    let mut history_repository = MockHistoryRepository::new();
    history_repository
        .expect_create_history()
        .returning(|_| Ok(HistoryId::new()));

    let mut key_provider = MockKeyProvider::new();
    key_provider.expect_get_key_storage().return_once(|_| {
        let mut key_storage = MockKeyStorage::default();
        key_storage
            .expect_get_capabilities()
            .return_once(|| KeyStorageCapabilities {
                features: vec![],
                algorithms: vec![],
            });
        Ok(Arc::new(key_storage))
    });

    let service = setup_service(Repositories {
        proof_repository,
        protocol_provider,
        history_repository,
        interaction_repository,
        key_algorithm_provider,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service
        .share_proof(&proof_id, ShareProofRequestDTO::default())
        .await;
    assert!(result.is_ok());
    assert_eq!(result.unwrap().expires_at.unwrap(), expires_at);
}

#[tokio::test]
async fn test_share_proof_invalid_state() {
    let proof_id = ProofId::new();
    let mut proof_repository = MockProofRepository::default();
    proof_repository
        .expect_get_proof()
        .once()
        .returning(move |_, _| {
            Ok(construct_proof_with_state(
                &proof_id,
                ProofStateEnum::Rejected,
            ))
        });

    let service = setup_service(Repositories {
        proof_repository,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service
        .share_proof(&proof_id, ShareProofRequestDTO::default())
        .await;
    assert_matches!(result, Err(ProofServiceError::InvalidState(_)));
}

#[tokio::test]
async fn test_share_proof_fails_when_engagement_is_present() {
    // given
    let proof_id = ProofId::new();
    let mut proof = construct_proof_with_state(&proof_id, ProofStateEnum::Pending);
    proof.engagement = Some("SOME_ENGAGEMENT".to_string());

    let mut proof_repository = MockProofRepository::default();
    proof_repository
        .expect_get_proof()
        .once()
        .withf(move |id, _| id == &proof_id)
        .returning(move |_, _| Ok(proof.to_owned()));

    let service = setup_service(Repositories {
        proof_repository,
        config: generic_config().core,
        ..Default::default()
    });

    // when
    let result = service
        .share_proof(&proof_id, ShareProofRequestDTO::default())
        .await;

    // then
    let_assert!(Err(ProofServiceError::InvalidEngagement) = result);
}

#[rstest]
#[tokio::test]
async fn test_delete_proof_ok_for_allowed_state(
    #[values(
        ProofStateEnum::Created,
        ProofStateEnum::Pending,
        ProofStateEnum::InteractionExpired
    )]
    state: ProofStateEnum,
) {
    use shared_types::InteractionId;

    let proof_id = ProofId::new();
    let interaction_id = InteractionId::new();

    let mut proof = construct_proof_with_state(&proof_id, state);
    proof.protocol = "OPENID4VP_FINAL1".into();
    proof.transport = Some("HTTP".into());
    proof.interaction = Some(
        Interaction {
            dpop_key: None,
            client_attestation_key: None,
            id: interaction_id,
            created_date: crate::clock::now_utc(),
            last_modified: crate::clock::now_utc(),
            data: Some(vec![]),
            organisation: dummy_organisation(None).into(),
            interaction_type: InteractionType::Verification,
            expires_at: None,
            ecosystem: None,
            ecosystem_data: Default::default(),
        }
        .into(),
    );

    let mut protocol_provider = MockVerificationProtocolProvider::default();
    protocol_provider.expect_get_protocol().return_once(|_| {
        let mut protocol = MockVerificationProtocol::default();
        protocol
            .expect_retract_proof()
            .times(1)
            .returning(|_| Ok(()));

        Ok(Arc::new(protocol))
    });

    let mut proof_repository = MockProofRepository::default();
    proof_repository
        .expect_get_proof()
        .once()
        .withf(move |id, _| id == &proof_id)
        .returning({
            let proof = proof.clone();
            move |_, _| Ok(proof.clone())
        });

    proof_repository
        .expect_delete_proof()
        .once()
        .with(eq(proof_id))
        .returning(|_| Ok(()));

    let mut interaction_repository = MockInteractionRepository::new();

    interaction_repository
        .expect_delete_interaction()
        .once()
        .with(eq(interaction_id))
        .returning(|_| Ok(()));

    let service = setup_service(Repositories {
        proof_repository,
        interaction_repository,
        protocol_provider,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service.delete_proof(proof_id).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_delete_proof_ok_for_requested_state() {
    let proof_id = ProofId::new();
    let interaction_id = InteractionId::new();

    let mut proof = construct_proof_with_state(&proof_id, ProofStateEnum::Requested);
    proof.protocol = "OPENID4VP_FINAL1".into();
    proof.transport = Some("HTTP".into());
    proof.interaction = Some(
        Interaction {
            dpop_key: None,
            client_attestation_key: None,
            id: interaction_id,
            created_date: crate::clock::now_utc(),
            last_modified: crate::clock::now_utc(),
            data: Some(vec![]),
            organisation: dummy_organisation(None).into(),
            interaction_type: InteractionType::Verification,
            expires_at: None,
            ecosystem: None,
            ecosystem_data: Default::default(),
        }
        .into(),
    );

    let mut protocol_provider = MockVerificationProtocolProvider::default();
    protocol_provider.expect_get_protocol().return_once(|_| {
        let mut protocol = MockVerificationProtocol::default();
        protocol
            .expect_retract_proof()
            .times(1)
            .returning(|_| Ok(()));

        Ok(Arc::new(protocol))
    });

    let mut proof_repository = MockProofRepository::default();
    proof_repository
        .expect_get_proof()
        .once()
        .withf(move |id, _| id == &proof_id)
        .returning({
            let proof = proof.clone();
            move |_, _| Ok(proof.clone())
        });

    proof_repository
        .expect_update_proof()
        .once()
        .withf(move |id, update, _| {
            id == &proof_id && update.state == Some(ProofStateEnum::Retracted)
        })
        .returning(|_, _, _| Ok(()));

    let service = setup_service(Repositories {
        proof_repository,
        interaction_repository: MockInteractionRepository::new(),
        protocol_provider,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service.delete_proof(proof_id).await;
    assert!(result.is_ok());
}

#[rstest]
#[tokio::test]
async fn test_delete_proof_fails_for_invalid_state(
    #[values(
        ProofStateEnum::Retracted,
        ProofStateEnum::Accepted,
        ProofStateEnum::Rejected,
        ProofStateEnum::Error
    )]
    state: ProofStateEnum,
) {
    let proof_id = ProofId::new();
    let interaction_id = InteractionId::new();

    let mut proof = construct_proof_with_state(&proof_id, state);
    proof.protocol = "OPENID4VP_FINAL1".into();
    proof.transport = Some("HTTP".into());
    proof.interaction = Some(
        Interaction {
            dpop_key: None,
            client_attestation_key: None,
            id: interaction_id,
            created_date: crate::clock::now_utc(),
            last_modified: crate::clock::now_utc(),
            data: None,
            organisation: dummy_organisation(None).into(),
            interaction_type: InteractionType::Verification,
            expires_at: None,
            ecosystem: None,
            ecosystem_data: Default::default(),
        }
        .into(),
    );

    let mut proof_repository = MockProofRepository::default();

    proof_repository
        .expect_get_proof()
        .once()
        .withf(move |id, _| id == &proof_id)
        .returning({
            let proof = proof.clone();
            move |_, _| Ok(proof.clone())
        });

    let service = setup_service(Repositories {
        proof_repository,
        config: generic_config().core,
        ..Default::default()
    });

    let error = service.delete_proof(proof_id).await.unwrap_err();

    assert_matches!(
        error,
        ProofServiceError::InvalidState(got_state) if got_state == state
    )
}

#[tokio::test]
async fn test_retract_proof_with_bluetooth_ok() {
    let proof_id = ProofId::new();
    let interaction_id = InteractionId::new();

    let device_address = "00000001-5026-444A-9E0E-F6F2450F3A77";

    let mut proof = construct_proof_with_state(&proof_id, ProofStateEnum::Pending);
    proof.protocol = "OPENID4VP_FINAL1".into();
    proof.transport = Some("BLE".into());
    proof.interaction = Some(
        Interaction {
            dpop_key: None,
            client_attestation_key: None,
            id: interaction_id,
            created_date: crate::clock::now_utc(),
            last_modified: crate::clock::now_utc(),
            organisation: dummy_organisation(None).into(),
            data: Some({
                let data = BLEOpenID4VPInteractionDataVerifier {
                    standard: OpenID4VPVerifierStandardInteractionContent {
                        client_id: "did:example:123".to_string(),
                        nonce: "nonce".to_string(),
                        response_uri: None,
                    },
                    task_id: Uuid::new_v4(),
                    peer: BLEPeer::new(
                        DeviceInfo::new(device_address.to_owned(), 123),
                        SecretSlice::from(vec![0; 32]),
                        SecretSlice::from(vec![1; 32]),
                        [2; 12],
                    ),
                    mdoc_generated_nonce: None,
                    protocol_data: BLEVerifierProtocolData::V2 {
                        request: AuthorizationRequest {
                            client_id: "did:example:123".to_string(),
                            state: None,
                            nonce: Some("nonce".to_string()),
                            response_type: None,
                            response_mode: None,
                            response_uri: None,
                            client_metadata: None,
                            dcql_query: DcqlQuery {
                                credentials: vec![],
                                credential_sets: None,
                            },
                            redirect_uri: None,
                            verifier_info: vec![],
                            transaction_data: vec![],
                        },
                        submission: None,
                        dcql_query: DcqlQuery {
                            credentials: vec![],
                            credential_sets: None,
                        },
                    },
                };

                serde_json::to_vec(&data).unwrap()
            }),
            interaction_type: InteractionType::Verification,
            expires_at: None,
            ecosystem: None,
            ecosystem_data: Default::default(),
        }
        .into(),
    );

    let mut protocol_provider = MockVerificationProtocolProvider::default();
    protocol_provider.expect_get_protocol().return_once(|_| {
        let mut protocol = MockVerificationProtocol::default();
        protocol
            .expect_retract_proof()
            .times(1)
            .returning(|_| Ok(()));

        Ok(Arc::new(protocol))
    });

    let mut proof_repository = MockProofRepository::default();
    proof_repository
        .expect_get_proof()
        .once()
        .withf(move |id, _| id == &proof_id)
        .returning({
            let proof = proof.clone();
            move |_, _| Ok(proof.clone())
        });
    proof_repository
        .expect_delete_proof()
        .once()
        .with(eq(proof_id))
        .returning(|_| Ok(()));

    let mut interaction_repository = MockInteractionRepository::new();
    interaction_repository
        .expect_delete_interaction()
        .once()
        .with(eq(interaction_id))
        .returning(|_| Ok(()));

    let mut config = generic_config().core;
    config.transport.insert(
        "BLE".into(),
        Fields {
            r#type: TransportType::Ble,
            display: "".into(),
            order: None,
            priority: None,
            enabled: true,
            capabilities: None,
            params: None,
        },
    );

    let service = setup_service(Repositories {
        proof_repository,
        interaction_repository,
        protocol_provider,
        ble_peripheral: Some(Default::default()),
        config,
        ..Default::default()
    });

    let result = service.delete_proof(proof_id).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_retract_proof_success_holder_iso_mdl() {
    let proof_id = ProofId::new();
    let interaction_id = InteractionId::new();
    let mut proof = construct_proof_with_state(&proof_id, ProofStateEnum::Pending);
    proof.protocol = "ISO_MDL".into();
    proof.schema = None;
    proof.role = ProofRole::Holder;
    proof.interaction = Some(
        Interaction {
            dpop_key: None,
            client_attestation_key: None,
            id: interaction_id,
            created_date: crate::clock::now_utc(),
            last_modified: crate::clock::now_utc(),
            data: None,
            organisation: dummy_organisation(None).into(),
            interaction_type: InteractionType::Verification,
            expires_at: None,
            ecosystem: None,
            ecosystem_data: Default::default(),
        }
        .into(),
    );

    let mut protocol_provider = MockVerificationProtocolProvider::default();
    protocol_provider.expect_get_protocol().return_once(|_| {
        let mut protocol = MockVerificationProtocol::default();
        protocol
            .expect_retract_proof()
            .times(1)
            .returning(|_| Ok(()));

        Ok(Arc::new(protocol))
    });

    let mut proof_repository = MockProofRepository::default();

    proof_repository
        .expect_get_proof()
        .once()
        .withf(move |id, _| id == &proof_id)
        .returning({
            let proof = proof.clone();
            move |_, _| Ok(proof.clone())
        });
    proof_repository
        .expect_delete_proof()
        .once()
        .with(eq(proof_id))
        .returning(|_| Ok(()));
    let mut interaction_repository = MockInteractionRepository::new();
    interaction_repository
        .expect_delete_interaction()
        .once()
        .with(eq(interaction_id))
        .returning(|_| Ok(()));

    let service = setup_service(Repositories {
        proof_repository,
        protocol_provider,
        interaction_repository,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service.delete_proof(proof_id).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_create_proof_session_org_mismatch() {
    let mut proof_schema_repository = MockProofSchemaRepository::default();
    proof_schema_repository
        .expect_get_proof_schema()
        .once()
        .returning(|id| {
            Ok(ProofSchema {
                ecosystem: None,
                id: id.to_owned(),
                imported_source_url: Some("CORE_URL".to_string()),
                created_date: crate::clock::now_utc(),
                last_modified: crate::clock::now_utc(),
                deleted_at: Some(crate::clock::now_utc()),
                name: "proof schema".to_string(),
                expire_duration: 0,
                organisation: dummy_organisation(None).into(),
                input_schemas: Default::default(),
            })
        });
    let service = setup_service(Repositories {
        session_provider: Some(Arc::new(StaticSessionProvider::new_random())),
        proof_schema_repository,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service
        .create_proof(CreateProofRequestDTO {
            proof_schema_id: ProofSchemaId::new(),
            verifier_did_id: Some(DidId::new()),
            verifier_identifier_id: None,
            protocol: "OPENID4VP_FINAL1".into(),
            redirect_uri: None,
            verifier_key: None,
            verifier_certificate: None,
            iso_mdl_engagement: None,
            transport: None,
            profile: None,
            engagement: None,
            webhook_destination_url: None,
            subscriber_information: None,
            transaction_data: vec![],
            ecosystem: None,
        })
        .await;
    assert_eq!(result.unwrap_err().error_code(), ErrorCode::BR_0178);
}

#[tokio::test]
async fn test_list_proof_session_org_mismatch() {
    let service = setup_service(Repositories {
        session_provider: Some(Arc::new(StaticSessionProvider::new_random())),
        ..Default::default()
    });

    let result = service
        .get_proof_list(ListQueryDTO {
            page: 0,
            page_size: 1,
            sort: None,
            sort_direction: None,
            filter: ProofFilterParamsDTO {
                name: None,
                exact: None,
                states: None,
                roles: None,
                ids: None,
                proof_schema_ids: None,
                verifier_ids: None,
                profiles: None,
                ecosystems: None,
                organisation_id: OrganisationId::new(),
                created_date_after: None,
                created_date_before: None,
                last_modified_after: None,
                last_modified_before: None,
                requested_date_after: None,
                requested_date_before: None,
                completed_date_after: None,
                completed_date_before: None,
            },
            include: None,
        })
        .await;
    assert_eq!(result.unwrap_err().error_code(), ErrorCode::BR_0178);
}

#[tokio::test]
async fn test_proof_ops_session_org_mismatch() {
    let proof_id = ProofId::new();
    let proof = construct_proof_with_state(&proof_id, ProofStateEnum::Created);
    let mut proof_repository = MockProofRepository::default();
    proof_repository
        .expect_get_proof()
        .returning(move |_, _| Ok(proof.clone()));
    let mut protocol_provider = MockVerificationProtocolProvider::default();
    protocol_provider
        .expect_get_protocol()
        .returning(|_| Ok(Arc::new(MockVerificationProtocol::default())));
    let service = setup_service(Repositories {
        session_provider: Some(Arc::new(StaticSessionProvider::new_random())),
        protocol_provider,
        proof_repository,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service.get_proof(&proof_id).await;
    assert_eq!(result.unwrap_err().error_code(), ErrorCode::BR_0178);

    let result = service
        .share_proof(&proof_id, ShareProofRequestDTO { params: None })
        .await;
    assert_eq!(result.unwrap_err().error_code(), ErrorCode::BR_0178);

    let result = service.delete_proof(proof_id).await;
    assert_eq!(result.unwrap_err().error_code(), ErrorCode::BR_0178);

    let result = service.delete_proof_claims(proof_id).await;
    assert_eq!(result.unwrap_err().error_code(), ErrorCode::BR_0178);

    let result = service
        .propose_proof(ProposeProofRequestDTO {
            protocol: "exchange".into(),
            organisation_id: OrganisationId::new(),
            engagement: vec![],
            ui_message: None,
            ecosystem: None,
        })
        .await;
    assert_eq!(result.unwrap_err().error_code(), ErrorCode::BR_0178);
}

fn mock_formatter_provider() -> MockCredentialFormatterProvider {
    let mut credential_formatter_provider = MockCredentialFormatterProvider::new();
    credential_formatter_provider
        .expect_get_credential_formatter()
        .returning(|_| {
            let mut formatter = MockCredentialFormatter::new();
            formatter.expect_revocation_method_id().returning(|| None);
            Ok(Arc::new(formatter))
        });
    credential_formatter_provider
}

#[tokio::test]
async fn test_submit_dc_api_response_fails_without_selected_transport() {
    // only OpenID4VP Final 1.0 supports multiple transports, other protocols require a selected transport
    let mut proof = crate::service::test_utilities::dummy_proof_with_protocol("ISO_MDL");
    proof.state = ProofStateEnum::Pending;
    proof.transport = None;
    let proof_id = proof.id;

    let mut proof_repository = MockProofRepository::default();
    proof_repository
        .expect_get_proof()
        .returning(move |_, _| Ok(proof.clone()));

    let service = setup_service(Repositories {
        proof_repository,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service
        .submit_dc_api_response(
            proof_id,
            standardized_types::openid4vp::dc_api::DigitalCredential::OpenID4VpV1Unsigned(
                serde_json::json!({}),
            ),
        )
        .await;

    assert_matches!(result, Err(ProofServiceError::Other(message)) if message == "Transport not selected");
}

#[tokio::test]
async fn test_submit_dc_api_response_multiple_transports_selects_dc_api() {
    let interaction_data = OpenID4VPVerifierInteractionContent {
        standard: Some(OpenID4VPVerifierStandardInteractionContent {
            nonce: "http-nonce".to_string(),
            client_id: "client_id".to_string(),
            response_uri: Some("https://verifier.example.com/response".to_string()),
        }),
        dc_api: Some(OpenID4VPVerifierDcApiInteractionContent {
            nonce: "dc-api-nonce".to_string(),
            client_id: "client_id".to_string(),
            origin: "https://verifier.example.com".to_string(),
        }),
        transport: vec!["HTTP".into(), "DC_API".into()],
        encryption_key: None,
        dcql_query: dummy_dcql_query(true),
        client_id_scheme: Some(ClientIdPrefix::X509SanDns),
        common: Default::default(),
    };
    let interaction = Interaction {
        dpop_key: None,
        client_attestation_key: None,
        id: InteractionId::new(),
        created_date: get_dummy_date(),
        last_modified: get_dummy_date(),
        data: Some(serde_json::to_vec(&interaction_data).unwrap()),
        organisation: dummy_organisation(None).into(),
        interaction_type: InteractionType::Verification,
        expires_at: None,
        ecosystem: None,
        ecosystem_data: Default::default(),
    };

    let mut proof = crate::service::test_utilities::dummy_proof_with_protocol("OPENID4VP_FINAL1");
    proof.state = ProofStateEnum::Pending;
    proof.transport = None;
    proof.interaction = Some(interaction.clone().into());
    let proof_id = proof.id;

    let mut proof_repository = MockProofRepository::default();
    let pending_proof = proof.clone();
    proof_repository
        .expect_get_proof()
        .with(eq(proof_id), eq(None))
        .once()
        .return_once(move |_, _| Ok(proof));
    proof_repository
        .expect_get_proof()
        .with(eq(proof_id), eq(Some(LockType::Update)))
        .once()
        .return_once(move |_, _| Ok(pending_proof));
    proof_repository
        .expect_set_proof_claims()
        .once()
        .returning(|_, _| Ok(()));
    proof_repository
        .expect_update_proof()
        .withf(move |id, update, _| {
            *id == proof_id
                && update.state == Some(ProofStateEnum::Accepted)
                && update.transport == Some("DC_API".into())
        })
        .once()
        .returning(|_, _, _| Ok(()));

    let mut interaction_repository = MockInteractionRepository::new();
    interaction_repository
        .expect_get_interaction()
        .returning(move |_, _| Ok(interaction.clone()));

    let mut blob_storage = MockBlobStorage::new();
    blob_storage.expect_create().once().returning(|_| Ok(()));
    let blob_storage = Arc::new(blob_storage);
    let mut blob_storage_provider = MockBlobStorageProvider::new();
    blob_storage_provider
        .expect_get_blob_storage()
        .returning(move |_| Ok(blob_storage.clone()));

    let mut proof_validator = MockOpenId4VpProofValidator::new();
    proof_validator
        .expect_validate_submission()
        .withf(|_, _, interaction_data, protocol_type, transport_type| {
            interaction_data.dc_api.is_some()
                && *protocol_type == VerificationProtocolType::OpenId4VpFinal1_0
                && *transport_type == TransportType::DcApi
        })
        .once()
        .returning(|_, _, _, _, _| {
            Ok((
                ValidatedProofResult {
                    proved_credentials: vec![],
                    proved_claims: vec![],
                },
                DirectPostResponse { redirect_uri: None },
            ))
        });

    let mut config = generic_config().core;
    config.transport.insert(
        "DC_API".into(),
        Fields {
            r#type: TransportType::DcApi,
            display: "".into(),
            order: None,
            priority: None,
            enabled: true,
            capabilities: None,
            params: None,
        },
    );

    let service = setup_service(Repositories {
        proof_repository,
        interaction_repository,
        blob_storage_provider,
        proof_validator,
        config,
        ..Default::default()
    });

    service
        .submit_dc_api_response(
            proof_id,
            standardized_types::openid4vp::dc_api::DigitalCredential::OpenID4VpV1Signed(
                serde_json::json!({
                    "vp_token": {
                        "a83dabc3-1601-4642-84ec-7a5ad8a70d36": ["presentation"]
                    }
                }),
            ),
        )
        .await
        .unwrap();
}
