use std::assert_matches;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use assert2::let_assert;
use ct_codecs::{Base64UrlSafeNoPadding, Encoder};
use indexmap::IndexMap;
use mockall::predicate::{always, eq};
use one_crypto::Hasher;
use one_crypto::encryption::encrypt_data;
use one_crypto::hasher::sha256::SHA256;
use one_crypto::jwe::{Header, build_jwe, decrypt_jwe_payload};
use secrecy::{SecretSlice, SecretString};
use serde_json::{Value, json};
use shared_types::{
    ClaimId, CredentialFormat, CredentialId, CredentialSchemaFormatClaimSchemaId,
    CredentialSchemaFormatId, EntityId, IdentifierId, InstanceId, InteractionId, KeyId,
    KeyStorageId, ManagedInstanceId, OrganisationId,
};
use similar_asserts::assert_eq;
use standardized_types::etsi_119_472::disclosure_policy::{DisclosurePolicy, PolicyType};
use standardized_types::iana::{EncryptionAlgorithm, EncryptionKeyManagementAlgorithm};
use standardized_types::jwe::CompressionAlgorithm;
use standardized_types::jwk::{Jwks, PublicJwk, PublicJwkEc};
use standardized_types::oauth2::attestation_based_client_auth::OAuthClientAttestationPopCustomClaims;
use standardized_types::oauth2::authorization_server_metadata::AuthorizationServerMetadata;
use standardized_types::oauth2::dpop::{DPOP_JWT_TYPE, DPoPClaims};
use standardized_types::oauth2::token::TokenRequest;
use standardized_types::openid4vci::{
    ClaimDisplay, ClaimMetadata, CredentialConfiguration, CredentialDefinition, CredentialDisplay,
    CredentialIssuerMetadata, CredentialMetadata, CredentialRequest, CredentialRequestEncryption,
    CredentialRequestIdentifier, CredentialResponseEncryption, Image, IssuerDisplay,
    KeyAttestationsRequired, ProofTypeSupported, Proofs, SecurityLevel,
};
use time::Duration;
use url::Url;
use uuid::Uuid;
use wiremock::http::Method;
use wiremock::matchers::{body_json, body_partial_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::OpenID4VCIFinal1_0;
use super::dpop::DpopContext;
use super::model::{
    HolderBinding, HolderCredentialConfiguration, HolderInteractionData,
    OpenID4VCIIssuerInteractionDataDTO, RequestedCredential, TokenRequestAttestationHeaders,
    TransactionCode,
};
use super::service::{build_issuer_display, calculate_mandatory_claims, create_credential_offer};
use super::validator::{TxCodeCheck, tx_code_check, validate_issued_credential_type};
use crate::clock::now_utc;
use crate::config::core_config::{
    CoreConfig, Fields, FormatType, JweConfig, KeyAlgorithmType, KeySecurityLevelType,
};
use crate::error::ErrorCodeMixinExt;
use crate::mapper::credential::stored_credential_claims;
use crate::model::claim::Claim;
use crate::model::claim_schema::ClaimSchema;
use crate::model::credential::{
    Credential, CredentialCommon, CredentialFilterValue, CredentialRole, CredentialStateEnum,
    CredentialType, GetCredentialList,
};
use crate::model::credential_schema::{
    CredentialSchema, GetCredentialSchemaList, KeyStorageSecurity, UpdateCredentialSchemaRequest,
    WalletAttestation,
};
use crate::model::credential_schema_format::CredentialSchemaFormat;
use crate::model::credential_schema_format_claim_schema::CredentialSchemaFormatClaimSchema;
use crate::model::did::{Did, KeyRole, RelatedKey};
use crate::model::history::{HistoryAction, HistoryEntityType, HistorySource};
use crate::model::identifier::{Identifier, IdentifierData, IdentifierState};
use crate::model::instance::{Instance, InstanceRole, InstanceStatus, WalletProviderType};
use crate::model::interaction::{Interaction, InteractionType};
use crate::model::key::{Key, KeyStorage};
use crate::model::localized_text::{LocalizedText, LocalizedTextEntityType, LocalizedTextField};
use crate::model::organisation::{Organisation, OrganisationConfiguration};
use crate::model::relation::Related;
use crate::model::wallet_attestation::AttestationType;
use crate::proto::certificate_validator::{MockCertificateValidator, ParsedCertificate};
use crate::proto::credential_schema::importer::MockCredentialSchemaImporter;
use crate::proto::http_client::reqwest_client::ReqwestClient;
use crate::proto::http_client::{
    Method as HttpMethod, MockHttpClient, Request, RequestBuilder, Response, StatusCode,
};
use crate::proto::identifier_creator::{
    CreateLocalIdentifierRequestType, IdentifierName, IdentifierRole, MockIdentifierCreator,
    RemoteIdentifierRelation,
};
use crate::proto::jwt::Jwt;
use crate::proto::jwt::model::DecomposedJwt;
use crate::proto::session_provider::NoSessionProvider;
use crate::proto::transaction_manager::NoTransactionManager;
use crate::proto::wallet_instance::{
    AttestationCheckResult, IssueWalletAttestationRequest, IssuedWalletUnitAttestations,
    MockHolderWalletUnitProto, StatusCheckResult, WUARequestParams,
};
use crate::provider::blob_storage::provider::MockBlobStorageProvider;
use crate::provider::caching_loader::openid_metadata::MockOpenIDMetadataFetcher;
use crate::provider::credential_formatter::MockCredentialFormatter;
use crate::provider::credential_formatter::model::{
    CredentialClaim, CredentialClaimValue, DetailCredential, IdentifierDetails,
    MockSignatureProvider, ParsedCredential, ParsedCredentialType,
};
use crate::provider::credential_formatter::provider::MockCredentialFormatterProvider;
use crate::provider::did_method::provider::MockDidMethodProvider;
use crate::provider::did_method::{DidCreated, MockDidMethod};
use crate::provider::issuance_protocol::dto::ContinueIssuanceDTO;
use crate::provider::issuance_protocol::mapper::interaction_from_handle_invitation;
use crate::provider::issuance_protocol::model::{
    InvitationResponseEnum, IssuanceRefreshResponse, SubmitIssuerResponse,
};
use crate::provider::issuance_protocol::{
    HolderBindingInput, IssuanceProtocol, IssuanceProtocolError,
};
use crate::provider::key_algorithm::ecdsa::Ecdsa;
use crate::provider::key_algorithm::key::{
    KeyHandle, MockSignaturePrivateKeyHandle, MockSignaturePublicKeyHandle, SignatureKeyHandle,
};
use crate::provider::key_algorithm::model::GeneratedKey;
use crate::provider::key_algorithm::provider::{MockKeyAlgorithmProvider, ParsedKey};
use crate::provider::key_algorithm::{KeyAlgorithm, MockKeyAlgorithm};
use crate::provider::key_security_level::MockKeySecurityLevel;
use crate::provider::key_security_level::dto::KeySecurityLevelCapabilities;
use crate::provider::key_security_level::provider::MockKeySecurityLevelProvider;
use crate::provider::key_storage::MockKeyStorage;
use crate::provider::key_storage::model::{KeyStorageCapabilities, StorageGeneratedKey};
use crate::provider::key_storage::provider::MockKeyProvider;
use crate::provider::provider_directory::InitializationError;
use crate::provider::revocation::provider::MockRevocationMethodProvider;
use crate::repository::credential_repository::MockCredentialRepository;
use crate::repository::credential_schema_repository::MockCredentialSchemaRepository;
use crate::repository::did_repository::MockDidRepository;
use crate::repository::error::DataLayerError;
use crate::repository::history_repository::MockHistoryRepository;
use crate::repository::identifier_repository::MockIdentifierRepository;
use crate::repository::instance_repository::MockInstanceRepository;
use crate::repository::interaction_repository::MockInteractionRepository;
use crate::repository::key_repository::{KeyRepository, MockKeyRepository};
use crate::repository::wallet_attestation_repository::MockWalletAttestationRepository;
use crate::service::certificate::dto::CertificateX509AttributesDTO;
use crate::service::managed_instance::dto::IssueWalletUnitAttestationResponseDTO;
use crate::service::test_utilities::{
    CredentialBuilder, dummy_claim_schema, dummy_did, dummy_identifier, dummy_key,
    dummy_organisation, generic_formatter_capabilities, get_dummy_date,
};
use crate::util::test_utilities::{TestHolderCredentialConfiguration, TestHolderInteractionData};

#[derive(Default)]
struct TestInputs {
    pub credential_repository: MockCredentialRepository,
    pub key_repository: MockKeyRepository,
    pub identifier_creator: MockIdentifierCreator,
    pub metadata_cache: MockOpenIDMetadataFetcher,
    pub credential_schema_repository: MockCredentialSchemaRepository,
    pub credential_schema_importer: Option<MockCredentialSchemaImporter>,
    pub formatter_provider: MockCredentialFormatterProvider,
    pub revocation_provider: MockRevocationMethodProvider,
    pub key_algorithm_provider: MockKeyAlgorithmProvider,
    pub key_provider: MockKeyProvider,
    pub did_method_provider: MockDidMethodProvider,
    pub blob_storage_provider: MockBlobStorageProvider,
    pub key_security_level_provider: MockKeySecurityLevelProvider,
    pub certificate_validator: MockCertificateValidator,
    pub holder_wallet_unit_proto: MockHolderWalletUnitProto,
    pub holder_wallet_unit_repository: MockInstanceRepository,
    pub history_repository: MockHistoryRepository,
    pub interaction_repository: MockInteractionRepository,
    pub identifier_repository: MockIdentifierRepository,
    pub did_repository: MockDidRepository,
    pub wallet_attestation_repository: MockWalletAttestationRepository,
    pub config: CoreConfig,
    pub params: Option<serde_json::Value>,
    pub client: Option<MockHttpClient>,
}

fn setup_protocol(inputs: TestInputs) -> OpenID4VCIFinal1_0 {
    try_setup_protocol(inputs).unwrap()
}

fn try_setup_protocol(inputs: TestInputs) -> Result<OpenID4VCIFinal1_0, InitializationError> {
    OpenID4VCIFinal1_0::new(
        inputs
            .client
            .map(|mock| Arc::new(mock) as _)
            .unwrap_or(Arc::new(ReqwestClient::default())),
        Arc::new(inputs.metadata_cache),
        Arc::new(inputs.credential_repository),
        Arc::new(inputs.key_repository),
        Arc::new(inputs.identifier_creator),
        inputs
            .credential_schema_importer
            .map(|m| Arc::new(m) as _)
            .unwrap_or_else(|| Arc::new(MockCredentialSchemaImporter::new())),
        Arc::new(inputs.credential_schema_repository),
        Arc::new(inputs.formatter_provider),
        Arc::new(inputs.revocation_provider),
        Arc::new(inputs.did_method_provider),
        Arc::new(inputs.key_algorithm_provider),
        Arc::new(inputs.key_provider),
        Arc::new(inputs.key_security_level_provider),
        Arc::new(inputs.blob_storage_provider),
        Some("http://base_url".to_string()),
        Arc::new(inputs.config),
        inputs.params.unwrap_or({
            let mut params = test_params("openid-credential-offer");
            params["credentialOfferByValue"] = json!(false);
            params
        }),
        "OPENID4VCI_FINAL1".into(),
        Arc::new(inputs.holder_wallet_unit_proto),
        Arc::new(inputs.holder_wallet_unit_repository),
        Arc::new(inputs.certificate_validator),
        Arc::new(inputs.history_repository),
        Arc::new(NoSessionProvider),
        Arc::new(inputs.interaction_repository),
        Arc::new(inputs.identifier_repository),
        Arc::new(inputs.did_repository),
        Arc::new(inputs.wallet_attestation_repository),
        Arc::new(NoTransactionManager),
    )
}

fn credential_schema_list(schema: Option<CredentialSchema>) -> GetCredentialSchemaList {
    let values = schema.into_iter().collect::<Vec<_>>();
    GetCredentialSchemaList {
        total_pages: Some(u64::from(!values.is_empty())),
        total_items: Some(values.len() as u64),
        values,
    }
}

fn generic_credential_did() -> Credential {
    let now = crate::clock::now_utc();
    let issuer_did = Did {
        deleted_at: None,
        id: Uuid::from_str("c322aa7f-9803-410d-b891-939b279fb965")
            .unwrap()
            .into(),
        created_date: now,
        last_modified: now,
        name: "did1".to_string(),
        did: "did:example:123".parse().unwrap(),
        did_method: "KEY".into(),
        keys: Default::default(),
        deactivated: false,
        organisation: dummy_organisation(None).into(),
        log: None,
    };
    let issuer_identifier = Identifier {
        id: Uuid::from_str("c322aa7f-9803-410d-b891-939b279fb965")
            .unwrap()
            .into(),
        created_date: now,
        last_modified: now,
        name: "did1".to_string(),
        data: IdentifierData::Did((issuer_did).into()),
        is_remote: true,
        state: IdentifierState::Active,
        deleted_at: None,
        autogenerated: false,
        organisation: dummy_organisation(Some(OrganisationId::new())).into(),
        trust_information: Default::default(),
        logo: None,
        translations: Default::default(),
    };
    generic_credential(issuer_identifier)
}

fn generic_credential_did_with_holder_identifier() -> Credential {
    let now = crate::clock::now_utc();
    let mut credential = generic_credential_did();
    credential = CredentialBuilder {
        holder_identifier: Some(
            Identifier {
                id: Uuid::from_str("a322aa7f-9803-410d-b891-939b279fb965")
                    .unwrap()
                    .into(),
                created_date: now,
                last_modified: now,
                name: "holder identifier".to_string(),
                data: IdentifierData::Key(Related::from(Key {
                    key_type: "ECDSA".to_string(),
                    ..dummy_key()
                })),
                is_remote: true,
                state: IdentifierState::Active,
                deleted_at: None,
                autogenerated: false,
                organisation: dummy_organisation(Some(OrganisationId::new())).into(),
                trust_information: Default::default(),
                logo: None,
                translations: Default::default(),
            }
            .into(),
        ),
        ..credential.into()
    }
    .build();
    credential
}

fn generic_credential_key() -> Credential {
    let now = crate::clock::now_utc();
    let issuer_key = Key {
        autogenerated: false,
        id: Uuid::from_str("c322aa7f-9803-410d-b891-939b279fb965")
            .unwrap()
            .into(),
        created_date: now,
        last_modified: now,
        public_key: vec![
            3, 74, 21, 88, 157, 81, 251, 128, 145, 27, 187, 39, 111, 10, 236, 74, 221, 234, 194,
            44, 131, 73, 67, 110, 216, 155, 241, 212, 248, 141, 174, 74, 68,
        ],
        name: "key1".to_string(),
        storage: None,
        organisation: dummy_organisation(None).into(),
        key_type: "ECDSA".to_string(),
    };
    let issuer_identifier = Identifier {
        id: Uuid::from_str("c322aa7f-9803-410d-b891-939b279fb965")
            .unwrap()
            .into(),
        created_date: now,
        last_modified: now,
        name: "key1".to_string(),
        data: IdentifierData::Key(Related::from(issuer_key)),
        is_remote: true,
        state: IdentifierState::Active,
        deleted_at: None,
        autogenerated: false,
        organisation: dummy_organisation(Some(OrganisationId::new())).into(),
        trust_information: Default::default(),
        logo: None,
        translations: Default::default(),
    };
    let mut credential = generic_credential(issuer_identifier);
    let holder_identifier = Identifier {
        id: Uuid::from_str("a322aa7f-9803-410d-b891-939b279fb965")
            .unwrap()
            .into(),
        created_date: now,
        last_modified: now,
        name: "holder identifier".to_string(),
        data: IdentifierData::Key(Related::from(dummy_key())),
        is_remote: true,
        state: IdentifierState::Active,
        deleted_at: None,
        autogenerated: false,
        organisation: dummy_organisation(Some(OrganisationId::new())).into(),
        trust_information: Default::default(),
        logo: None,
        translations: Default::default(),
    };
    credential = CredentialBuilder {
        holder_identifier: Some(holder_identifier.into()),
        ..credential.into()
    }
    .build();
    credential
}

fn generic_credential(issuer_identifier: Identifier) -> Credential {
    let now = crate::clock::now_utc();

    let claim_schema = ClaimSchema {
        id: Uuid::from_str("c322aa7f-9803-410d-b891-939b279fb965")
            .unwrap()
            .into(),
        key: "NUMBER".to_string(),
        data_type: "NUMBER".to_string(),
        created_date: now,
        last_modified: now,
        array: false,
        metadata: false,
        required: true,
        translations: Default::default(),
    };

    let credential_schema_format_id = CredentialSchemaFormatId::new();
    let claim_schema_mapping = CredentialSchemaFormatClaimSchema {
        id: CredentialSchemaFormatClaimSchemaId::new(),
        created_date: now,
        last_modified: now,
        credential_schema_format_id,
        claim_schema_id: claim_schema.id,
        technical_key: "NUMBER".to_string(),
        namespace: None,
    };

    let credential_id = Uuid::from_str("c322aa7f-9803-410d-b891-939b279fb965")
        .unwrap()
        .into();

    let credential_schema_id = Uuid::from_str("c322aa7f-9803-410d-b891-939b279fb965")
        .unwrap()
        .into();
    let format = CredentialSchemaFormat {
        id: credential_schema_format_id,
        created_date: crate::clock::now_utc(),
        last_modified: crate::clock::now_utc(),
        credential_schema_id,
        format: "JWT".into(),
        ecosystem_schema_id: "CredentialSchemaId".to_owned(),
        claim_mappings: vec![claim_schema_mapping].into(),
    };
    CredentialBuilder {
        protocol: "OPENID4VCI_FINAL1".into(),
        consumed_at: None,
        role: CredentialRole::Issuer,
        r#type: CredentialType::Single,
        claims: vec![Claim {
            id: Uuid::from_str("c322aa7f-9803-410d-b891-939b279fb965")
                .unwrap()
                .into(),
            created_date: now,
            last_modified: now,
            value: Some("123".to_string()),
            path: claim_schema.key.to_owned(),
            selectively_disclosable: false,
            schema: claim_schema.clone().into(),
        }]
        .into(),
        // Callers only pass did/key identifiers (no certificates).
        issuer_certificate: None,
        issuer_identifier: Some(issuer_identifier.into()),
        holder_identifier: None,
        key: None,
        credential_blob_id: None,
        wallet_key_attestation_blob_id: None,
        wallet_instance_attestation_blob_id: None,
        webhook_url: None,
        parent: None,
        embedded_disclosure_policy: None,
        subscriber_information: None,
        common: CredentialCommon {
            expires_at: None,
            ecosystem: None,
            id: credential_id,
            created_date: now,
            issuance_date: None,
            last_modified: now,
            deleted_at: None,
            redirect_uri: None,
            state: CredentialStateEnum::Created,
            state_reason: None,
            schema: CredentialSchema {
                expiration: None,
                ecosystem: None,
                batch_size: None,
                allow_revocation: false,
                id: credential_schema_id,
                deleted_at: None,
                imported_source_url: "CORE_URL".to_string(),
                created_date: now,
                wallet_attestation: WalletAttestation {
                    require_instance_attestation: false,
                    key_storage_security_level: Some(KeyStorageSecurity::Basic),
                    preferred_key_storage_attestation_lifetime: None,
                    preferred_instance_attestation_lifetime: None,
                    monitor_credential_lifetime: false,
                },
                last_modified: now,
                name: "schema".to_string(),
                formats: vec![format.clone()].into(),
                claim_schemas: vec![claim_schema].into(),
                layout_properties: None,
                organisation: dummy_organisation(None).into(),
                allow_suspension: true,
                transaction_code: None,
                translations: Default::default(),
                embedded_disclosure_policy: None,
            }
            .into(),
            interaction: Some(
                Interaction {
                    dpop_key: None,
                    client_attestation_key: None,
                    id: Uuid::from_str("c322aa7f-9803-410d-b891-939b279fb965")
                        .unwrap()
                        .into(),
                    created_date: now,
                    data: Some(vec![1, 2, 3]),
                    last_modified: now,
                    organisation: dummy_organisation(None).into(),
                    interaction_type: InteractionType::Issuance,
                    expires_at: None,
                    ecosystem: None,
                    ecosystem_data: Default::default(),
                }
                .into(),
            ),
            profile: None,
        },
        format: Some(format.into()),
    }
    .build()
}

fn dummy_config() -> CoreConfig {
    let mut config = CoreConfig::default();

    config.format.insert(
        "JWT".into(),
        Fields {
            r#type: FormatType::Jwt,
            display: "display".into(),
            order: None,
            priority: None,
            enabled: true,
            capabilities: None,
            params: None,
        },
    );

    config
}

#[tokio::test]
async fn test_generate_offer() {
    let protocol_base_url = "BASE_URL/ssi/openid4vci/final-1.0".to_string();
    let interaction_id = Uuid::from_str("c322aa7f-9803-410d-b891-939b279fb965").unwrap();
    let credential = generic_credential_did();
    let issuer_identifier_id = credential.issuer().unwrap().data.identifier.id();

    let credential_schema = credential.common().schema.as_ref().await.unwrap();
    let offer = create_credential_offer(
        &protocol_base_url,
        credential.issuance_protocol().unwrap(),
        &interaction_id.to_string(),
        &credential_schema,
        &credential_schema.formats.as_ref().await.unwrap(),
        issuer_identifier_id,
    )
    .unwrap();

    assert_eq!(
        json!(&offer),
        json!({
            "credential_issuer": format!("BASE_URL/ssi/openid4vci/final-1.0/{}/{issuer_identifier_id}/c322aa7f-9803-410d-b891-939b279fb965", credential.issuance_protocol().unwrap()),
            "credential_configuration_ids" : [
                credential.common().schema.as_ref().await.unwrap().single_format().await.ecosystem_schema_id,
            ],
            "grants": {
                "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": "c322aa7f-9803-410d-b891-939b279fb965" }
            }
        })
    )
}

#[test]
fn test_issuer_interaction_data_deserializes_legacy_notification_id() {
    let data: OpenID4VCIIssuerInteractionDataDTO = serde_json::from_value(json!({
        "pre_authorized_code_used": true,
        "access_token_hash": [1, 2, 3],
        "transaction_code": null,
        "notification_id": "notification"
    }))
    .unwrap();

    let_assert!([entry] = data.notification_ids.as_slice());
    assert_eq!(entry.notification_id, "notification");
    assert!(entry.format.is_none());
}

#[rstest::rstest]
#[case::legacy_code(json!("123456"), Some(("123456", 1)))]
#[case::current(json!({"code": "123456", "remaining_attempts": 3}), Some(("123456", 3)))]
#[case::null(json!(null), None)]
fn test_issuer_interaction_data_deserializes_transaction_code(
    #[case] transaction_code: Value,
    #[case] expected: Option<(&str, usize)>,
) {
    let data: OpenID4VCIIssuerInteractionDataDTO = serde_json::from_value(json!({
        "pre_authorized_code_used": false,
        "access_token_hash": [],
        "transaction_code": transaction_code,
    }))
    .unwrap();

    assert_eq!(
        data.transaction_code
            .as_ref()
            .map(|code| (code.code.as_str(), code.remaining_attempts)),
        expected
    );
}

#[test]
fn test_issuer_interaction_data_deserializes_missing_transaction_code() {
    let data: OpenID4VCIIssuerInteractionDataDTO = serde_json::from_value(json!({
        "pre_authorized_code_used": false,
        "access_token_hash": [],
    }))
    .unwrap();

    assert!(data.transaction_code.is_none());
}

#[rstest::rstest]
#[case::correct_code("correct", 3, None)]
#[case::wrong_code_retry("wrong", 3, Some(2))]
#[case::wrong_code_last_attempt("wrong", 1, Some(0))]
#[case::exhausted_wrong_code("wrong", 0, Some(0))]
// a parallel request may have exhausted the attempts in the meantime
#[case::exhausted_correct_code("correct", 0, Some(0))]
fn test_tx_code_check(
    #[case] supplied_code: &str,
    #[case] remaining_attempts: usize,
    #[case] expected_failure_remaining_attempts: Option<usize>,
) {
    let result = tx_code_check(
        Some(&TransactionCode {
            code: "correct".to_string(),
            remaining_attempts,
        }),
        &TokenRequest::PreAuthorizedCode {
            pre_authorized_code: "code".to_string(),
            tx_code: Some(supplied_code.to_string()),
        },
    )
    .unwrap();

    match (result, expected_failure_remaining_attempts) {
        (TxCodeCheck::Passed, None) => {}
        (TxCodeCheck::Failed(code), Some(expected_remaining_attempts)) => {
            assert_eq!(code.code, "correct");
            assert_eq!(code.remaining_attempts, expected_remaining_attempts);
        }
        (TxCodeCheck::Passed, Some(_)) => panic!("expected tx_code check to fail"),
        (TxCodeCheck::Failed(_), None) => panic!("expected tx_code check to pass"),
    }
}

fn typed_configuration(
    format: &str,
    doctype: Option<&str>,
    vct: Option<&str>,
    w3c_types: Option<&[&str]>,
) -> CredentialConfiguration {
    CredentialConfiguration {
        format: format.to_string(),
        doctype: doctype.map(str::to_string),
        vct: vct.map(str::to_string),
        credential_definition: w3c_types.map(|types| CredentialDefinition {
            r#type: types.iter().map(|t| t.to_string()).collect(),
            context: None,
        }),
        ..Default::default()
    }
}

fn w3c_types(types: &[&str]) -> ParsedCredentialType {
    ParsedCredentialType::W3c {
        r#type: types.iter().map(ToString::to_string).collect(),
    }
}

#[rstest::rstest]
#[case::mdoc(typed_configuration("mso_mdoc", Some("org.iso.18013.5.1.mDL"), None, None), ParsedCredentialType::Mdoc {doctype: "org.iso.18013.5.1.mDL".into()})]
#[case::mdoc_type_not_declared(typed_configuration("mso_mdoc", None, None, None), ParsedCredentialType::Mdoc {doctype: "eu.europa.ec.eudi.pid.1".into()})]
#[case::sd_jwt_vc(typed_configuration("dc+sd-jwt", None, Some("urn:eudi:pid:1"), None), ParsedCredentialType::SdJwtVc{vct:"urn:eudi:pid:1".into()})]
#[case::sd_jwt_vc_pre_final_format(typed_configuration("vc+sd-jwt", None, Some("urn:eudi:pid:1"), None), ParsedCredentialType::SdJwtVc{vct:"urn:eudi:pid:1".into()})]
// Procivis One advertises the schema ID as `vct` of W3C SD-JWT configurations
#[case::w3c_sd_jwt_with_vct(typed_configuration("vc+sd-jwt", None, Some("https://schema"), None), w3c_types(&["VerifiableCredential", "Degree"]))]
#[case::w3c_type_order(typed_configuration("jwt_vc_json", None, None, Some(&["VerifiableCredential", "Degree"])), w3c_types(&["Degree", "VerifiableCredential"]))]
#[case::w3c_type_not_declared(typed_configuration("ldp_vc", None, None, None), w3c_types(&["VerifiableCredential", "Degree"]))]
fn test_validate_issued_credential_type_accepts(
    #[case] configuration: CredentialConfiguration,
    #[case] issued: ParsedCredentialType,
) {
    validate_issued_credential_type(&configuration, &issued).unwrap();
}

#[rstest::rstest]
#[case::mdoc_other_doctype(typed_configuration("mso_mdoc", Some("org.iso.18013.5.1.mDL"), None, None), ParsedCredentialType::Mdoc {doctype: "eu.europa.ec.eudi.pid.1".into()})]
#[case::sd_jwt_vc_other_vct(typed_configuration("dc+sd-jwt", None, Some("urn:example:loyalty"), None), ParsedCredentialType::SdJwtVc{vct:"urn:eudi:pid:1".into()})]
#[case::sd_jwt_vc_as_w3c(typed_configuration("dc+sd-jwt", None, Some("urn:eudi:pid:1"), None), w3c_types(&["VerifiableCredential", "Pid"]))]
#[case::sd_jwt_vc_pre_final_format_other_vct(typed_configuration("vc+sd-jwt", None, Some("urn:example:loyalty"), None), ParsedCredentialType::SdJwtVc{vct:"urn:eudi:pid:1".into()})]
#[case::w3c_as_sd_jwt_vc(typed_configuration("vc+sd-jwt", None, None, Some(&["VerifiableCredential", "Degree"])), ParsedCredentialType::SdJwtVc{vct:"urn:eudi:pid:1".into()})]
#[case::w3c_other_type(typed_configuration("jwt_vc_json", None, None, Some(&["VerifiableCredential", "Degree"])), w3c_types(&["VerifiableCredential", "Pid"]))]
#[case::w3c_extra_type(typed_configuration("ldp_vc", None, None, Some(&["VerifiableCredential", "Degree"])), w3c_types(&["VerifiableCredential", "Degree", "Pid"]))]
#[case::w3c_missing_type(typed_configuration("vc+sd-jwt", None, None, Some(&["VerifiableCredential", "Degree"])), w3c_types(&["VerifiableCredential"]))]
fn test_validate_issued_credential_type_rejects(
    #[case] configuration: CredentialConfiguration,
    #[case] issued: ParsedCredentialType,
) {
    let_assert!(
        Err(IssuanceProtocolError::IncorrectCredentialSchemaType(_)) =
            validate_issued_credential_type(&configuration, &issued)
    );
}

#[tokio::test]
async fn test_generate_share_credentials() {
    let mut credential = generic_credential_did();
    credential.common_mut().interaction = None;
    let protocol = setup_protocol(Default::default());

    let result = protocol.issuer_share_credential(&credential).await.unwrap();
    assert_eq!(
        result.url,
        "openid-credential-offer://?credential_offer_uri=http%3A%2F%2Fbase_url%2Fssi%2Fopenid4vci%2Ffinal-1.0%2Fc322aa7f-9803-410d-b891-939b279fb965%2Foffer%2Fc322aa7f-9803-410d-b891-939b279fb965"
    );
}

#[tokio::test]
async fn test_generate_share_credentials_offer_by_value() {
    let mut credential = generic_credential_did();
    credential.common_mut().interaction = None;

    let protocol = setup_protocol(TestInputs {
        params: Some(test_params("openid-credential-offer")),
        ..Default::default()
    });

    let result = protocol.issuer_share_credential(&credential).await.unwrap();
    // Everything except for interaction id is here.
    // Generating token with predictable interaction id is tested somewhere else.
    assert!(
        result.url.starts_with(r#"openid-credential-offer://?credential_offer=%7B%22credential_issuer%22%3A%22http%3A%2F%2Fbase_url%2Fssi%2Fopenid4vci%2Ffinal-1.0%2FOPENID4VCI_FINAL1%2Fc322aa7f-9803-410d-b891-939b279fb965%2Fc322aa7f-9803-410d-b891-939b279fb965%22%2C%22credential_configuration_ids%22%3A%5B%22CredentialSchemaId%22%5D%2C%22grants%22%3A%7B%22urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Apre-authorized_code%22%3A%7B%22pre-authorized_code%22%3A%"#)
    );
}

#[tokio::test]
async fn test_holder_accept_credential_success() {
    let mock_server = MockServer::start().await;
    let mut formatter_provider = MockCredentialFormatterProvider::default();
    let mut key_provider = MockKeyProvider::default();

    let mut credential_schema_repository = MockCredentialSchemaRepository::default();
    let mut interaction_repository = MockInteractionRepository::default();

    let key = dummy_key();
    let mut credential = generic_credential_did_with_holder_identifier();
    credential
        .issuer_credential_mut()
        .unwrap()
        .data
        .holder_identifier
        .as_mut()
        .unwrap()
        .as_mut()
        .await
        .unwrap()
        .data = IdentifierData::Key(Related::from(key.clone()));

    let interaction_data = HolderInteractionData::from(TestHolderInteractionData {
        notification_endpoint: Some(format!("{}/notification", mock_server.uri())),
        credential_configurations: vec![TestHolderCredentialConfiguration {
            credential_configuration_id: credential
                .common()
                .schema
                .as_ref()
                .await
                .unwrap()
                .single_format()
                .await
                .ecosystem_schema_id,
            format: "jwt_vc_json".to_string(),
            cryptographic_binding_methods_supported: Some(vec!["jwk".to_string()]),
            credential_metadata: Some(CredentialMetadata {
                display: Some(vec![CredentialDisplay {
                    name: "Number credential".to_string(),
                    locale: Some("en".to_string()),
                    description: Some("Contains a number".to_string()),
                    ..Default::default()
                }]),
                claims: Some(vec![ClaimMetadata {
                    path: vec!["NUMBER".to_string()].into(),
                    display: Some(vec![ClaimDisplay {
                        name: Some("Number".to_string()),
                        locale: Some("en".to_string()),
                    }]),
                    mandatory: Some(true),
                    additional_values: Default::default(),
                }]),
            }),
            ..Default::default()
        }],
        ..TestHolderInteractionData::mock_issuer(&mock_server.uri())
    });

    let interaction = Interaction {
        dpop_key: None,
        client_attestation_key: None,
        id: Uuid::from_str("c322aa7f-9803-410d-b891-939b279fb965")
            .unwrap()
            .into(),
        created_date: get_dummy_date(),
        last_modified: get_dummy_date(),
        data: Some(serde_json::to_vec(&interaction_data).unwrap()),
        organisation: credential
            .common()
            .schema
            .as_ref()
            .await
            .unwrap()
            .organisation
            .to_owned(),
        interaction_type: InteractionType::Issuance,
        expires_at: None,
        ecosystem: None,
        ecosystem_data: Default::default(),
    };

    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "access_token": "321",
                "token_type": "Bearer",
                "expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
                "refresh_token": "321",
                "refresh_token_expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
            }
        )))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/nonce"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "c_nonce": "123"
            }
        )))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/credential"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "credentials": [{"credential": "credential"}],
                "notification_id": "notification_id"
            }
        )))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/notification"))
        .and(body_json(json!({
            "notification_id": "notification_id",
            "event": "credential_accepted"
        })))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&mock_server)
        .await;

    let mut formatter = MockCredentialFormatter::new();
    formatter
        .expect_get_leeway()
        .return_const(Duration::seconds(1000));
    formatter.expect_parse_credential().returning({
        let clone = credential.clone();
        move |_, _, _| {
            Ok(crate::service::test_utilities::parsed_credential(
                clone.clone(),
            ))
        }
    });
    formatter
        .expect_get_capabilities()
        .return_const(generic_formatter_capabilities());

    let formatter = Arc::new(formatter);
    let formatter_clone = formatter.clone();
    formatter_provider
        .expect_get_credential_formatter()
        .with(eq(CredentialFormat::from("JWT")))
        .returning(move |_| Ok(formatter_clone.clone()));

    let mut schema = credential
        .common()
        .schema
        .as_ref()
        .await
        .unwrap()
        .to_owned();
    // Keep the stored claims independent from the formatter's parsed schema.
    let claim_schemas = schema.claim_schemas.as_ref().await.unwrap().to_owned();
    schema.claim_schemas = claim_schemas.into();
    credential_schema_repository
        .expect_get_credential_schema_list()
        .once()
        .returning(move |_| Ok(credential_schema_list(Some(schema.clone()))));
    credential_schema_repository
        .expect_update_credential_schema()
        .once()
        .withf(|_, request| {
            request.translations.as_ref().is_some_and(|translations| {
                translations.len() == 3
                    && translations.iter().any(|translation| {
                        translation.field == LocalizedTextField::Description
                            && translation.lang == "en"
                            && translation.value == "Contains a number"
                    })
                    && translations.iter().any(|translation| {
                        translation.entity_type == LocalizedTextEntityType::ClaimSchema
                            && translation.field == LocalizedTextField::Name
                            && translation.lang == "en"
                            && translation.value == "Number"
                    })
            })
        })
        .returning(|_, _| Ok(()));

    interaction_repository
        .expect_update_interaction()
        .once()
        .returning(move |_, _| Ok(()));

    key_provider
        .expect_get_signature_provider()
        .returning(move |_, _| {
            let mut mock_signature_provider = MockSignatureProvider::new();
            mock_signature_provider
                .expect_jose_alg()
                .returning(|| Ok("EdDSA".to_string()));

            mock_signature_provider
                .expect_get_key_id()
                .returning(|| Some("key-id".to_string()));

            mock_signature_provider
                .expect_sign()
                .returning(|_| Ok(vec![0; 32]));

            Ok(Box::new(mock_signature_provider))
        });

    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_reconstruct_key()
        .returning(|_, _, _, _| {
            let mut key_handle = MockSignaturePublicKeyHandle::default();
            key_handle.expect_as_jwk().return_once(|| {
                Ok(PublicJwk::Ec(PublicJwkEc {
                    alg: None,
                    r#use: None,
                    kid: None,
                    crv: "P-256".to_string(),
                    x: "igrFmi0whuihKnj9R3Om1SoMph72wUGeFaBbzG2vzns".to_owned(),
                    y: Some("efsX5b10x8yjyrj4ny3pGfLcY7Xby1KzgqOdqnsrJIM".to_owned()),
                }))
            });

            Ok(KeyHandle::SignatureOnly(SignatureKeyHandle::PublicKeyOnly(
                Arc::new(key_handle),
            )))
        });

    let identifier = dummy_identifier();
    let mut identifier_creator = MockIdentifierCreator::new();
    identifier_creator
        .expect_get_or_create_remote_identifier()
        .once()
        .with(
            always(),
            always(),
            eq(IdentifierName::PrefixForId(
                IdentifierRole::Issuer.to_string(),
            )),
            eq(true),
            always(),
            always(),
        )
        .return_once({
            let identifier = identifier.clone();
            move |_, _, _, _, _, _| Ok((identifier, RemoteIdentifierRelation::Key(dummy_key())))
        });

    let mut holder_wallet_unit_repository = MockInstanceRepository::new();
    holder_wallet_unit_repository
        .expect_get_by_role()
        .once()
        .return_once(|_, _| Ok(None));

    let openid_provider = setup_protocol(TestInputs {
        metadata_cache: issuer_metadata_cache(&interaction),
        formatter_provider,
        key_provider,
        key_algorithm_provider,
        identifier_creator,
        credential_schema_repository,
        holder_wallet_unit_repository,
        interaction_repository,
        config: dummy_config(),
        ..Default::default()
    });
    let configuration_ids = configuration_ids(&interaction);
    let issuer_response = openid_provider
        .holder_accept_credential(
            interaction,
            Some(HolderBindingInput {
                identifier: Identifier {
                    data: IdentifierData::Key(Related::from(key.clone())),
                    ..dummy_identifier()
                },
                key,
            }),
            None,
            configuration_ids,
        )
        .await
        .unwrap()
        .issued
        .pop()
        .unwrap();
    assert_eq!(
        issuer_response.main_credential.serialized,
        Some("credential".into())
    );

    assert!(issuer_response.batch_items.is_empty());

    let single_credential = issuer_response.main_credential.credential;
    assert_eq!(single_credential.common().id, credential.common().id);
    assert_eq!(
        single_credential
            .holder()
            .unwrap()
            .data
            .issuer
            .identifier
            .id(),
        identifier.id
    );
    let accepted_schema = single_credential.common().schema.as_ref().await.unwrap();
    let schema_translations = accepted_schema.translations.as_ref().await.unwrap();
    assert_eq!(schema_translations.len(), 2);
    let claim_schemas = accepted_schema.claim_schemas.as_ref().await.unwrap();
    let claim_translations = claim_schemas[0].translations.as_ref().await.unwrap();
    assert_eq!(claim_translations.len(), 1);
    assert_eq!(claim_translations[0].value, "Number");
}

#[tokio::test]
async fn test_holder_accept_credential_rejects_credential_of_other_type_than_offered() {
    let mock_server = MockServer::start().await;
    let key = dummy_key();
    let credential = generic_credential_did_with_holder_identifier();

    let interaction_data = HolderInteractionData::from(TestHolderInteractionData {
        notification_endpoint: Some(format!("{}/notification", mock_server.uri())),
        credential_configurations: vec![TestHolderCredentialConfiguration {
            credential_configuration_id: "degree".to_string(),
            format: "jwt_vc_json".to_string(),
            cryptographic_binding_methods_supported: Some(vec!["jwk".to_string()]),
            credential_definition: Some(CredentialDefinition {
                r#type: vec!["VerifiableCredential".to_string(), "Degree".to_string()],
                context: None,
            }),
            ..Default::default()
        }],
        ..TestHolderInteractionData::mock_issuer(&mock_server.uri())
    });
    let interaction = Interaction {
        dpop_key: None,
        client_attestation_key: None,
        id: InteractionId::new(),
        created_date: get_dummy_date(),
        last_modified: get_dummy_date(),
        data: Some(serde_json::to_vec(&interaction_data).unwrap()),
        organisation: credential
            .common()
            .schema
            .as_ref()
            .await
            .unwrap()
            .organisation
            .to_owned(),
        interaction_type: InteractionType::Issuance,
        expires_at: None,
        ecosystem: None,
        ecosystem_data: Default::default(),
    };

    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "321",
            "token_type": "Bearer",
            "expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
        })))
        .expect(1)
        .mount(&mock_server)
        .await;
    Mock::given(method(Method::POST))
        .and(path("/nonce"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"c_nonce": "123"})))
        .expect(1)
        .mount(&mock_server)
        .await;
    Mock::given(method(Method::POST))
        .and(path("/credential"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "credentials": [{"credential": "credential"}],
            "notification_id": "notification_id"
        })))
        .expect(1)
        .mount(&mock_server)
        .await;
    // the issuer learns why the credential was not accepted
    Mock::given(method(Method::POST))
        .and(path("/notification"))
        .and(body_partial_json(json!({
            "notification_id": "notification_id",
            "event": "credential_failure"
        })))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&mock_server)
        .await;

    let mut formatter = MockCredentialFormatter::new();
    formatter
        .expect_parse_credential()
        .returning(move |_, _, _| {
            // the issuer delivers a credential of another type than the offered `Degree`
            Ok(ParsedCredential {
                r#type: ParsedCredentialType::W3c {
                    r#type: vec!["VerifiableCredential".to_string(), "Pid".to_string()],
                },
                ..crate::service::test_utilities::parsed_credential(credential.clone())
            })
        });
    formatter
        .expect_get_capabilities()
        .return_const(generic_formatter_capabilities());
    let formatter = Arc::new(formatter);
    let mut formatter_provider = MockCredentialFormatterProvider::default();
    formatter_provider
        .expect_get_credential_formatter()
        .returning(move |_| Ok(formatter.clone()));

    let mut key_provider = MockKeyProvider::default();
    key_provider
        .expect_get_signature_provider()
        .returning(move |_, _| {
            let mut signature_provider = MockSignatureProvider::new();
            signature_provider
                .expect_jose_alg()
                .returning(|| Ok("EdDSA".to_string()));
            signature_provider
                .expect_get_key_id()
                .returning(|| Some("key-id".to_string()));
            signature_provider
                .expect_sign()
                .returning(|_| Ok(vec![0; 32]));
            Ok(Box::new(signature_provider))
        });
    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_reconstruct_key()
        .returning(|_, _, _, _| {
            let mut key_handle = MockSignaturePublicKeyHandle::default();
            key_handle.expect_as_jwk().return_once(|| {
                Ok(PublicJwk::Ec(PublicJwkEc {
                    alg: None,
                    r#use: None,
                    kid: None,
                    crv: "P-256".to_string(),
                    x: "igrFmi0whuihKnj9R3Om1SoMph72wUGeFaBbzG2vzns".to_owned(),
                    y: Some("efsX5b10x8yjyrj4ny3pGfLcY7Xby1KzgqOdqnsrJIM".to_owned()),
                }))
            });
            Ok(KeyHandle::SignatureOnly(SignatureKeyHandle::PublicKeyOnly(
                Arc::new(key_handle),
            )))
        });

    // nothing of the rejected credential is stored
    let mut identifier_creator = MockIdentifierCreator::new();
    identifier_creator
        .expect_get_or_create_remote_identifier()
        .never();
    let mut credential_schema_repository = MockCredentialSchemaRepository::default();
    credential_schema_repository
        .expect_get_credential_schema_list()
        .never();

    let mut interaction_repository = MockInteractionRepository::default();
    interaction_repository
        .expect_update_interaction()
        .once()
        .returning(|_, _| Ok(()));
    let mut holder_wallet_unit_repository = MockInstanceRepository::new();
    holder_wallet_unit_repository
        .expect_get_by_role()
        .once()
        .return_once(|_, _| Ok(None));

    let openid_provider = setup_protocol(TestInputs {
        metadata_cache: issuer_metadata_cache(&interaction),
        formatter_provider,
        key_provider,
        key_algorithm_provider,
        identifier_creator,
        credential_schema_repository,
        holder_wallet_unit_repository,
        interaction_repository,
        config: dummy_config(),
        ..Default::default()
    });
    let configuration_ids = configuration_ids(&interaction);
    let result = openid_provider
        .holder_accept_credential(
            interaction,
            Some(HolderBindingInput {
                identifier: Identifier {
                    data: IdentifierData::Key(Related::from(key.clone())),
                    ..dummy_identifier()
                },
                key,
            }),
            None,
            configuration_ids,
        )
        .await
        .unwrap();

    assert!(result.issued.is_empty());
    let [failure] = result.failed.as_slice() else {
        panic!("expected one failed configuration");
    };
    assert_eq!(failure.credential_configuration_id, "degree");
    assert_matches!(
        failure.error,
        IssuanceProtocolError::IncorrectCredentialSchemaType(_)
    );
}

#[tokio::test]
async fn test_holder_accept_credential_none_existing_issuer_key_id_success() {
    let mock_server = MockServer::start().await;
    let mut formatter_provider = MockCredentialFormatterProvider::default();
    let mut key_provider = MockKeyProvider::default();

    let mut credential_schema_repository = MockCredentialSchemaRepository::default();
    let mut interaction_repository = MockInteractionRepository::default();

    let credential = generic_credential_key();

    let interaction_data = HolderInteractionData::from(TestHolderInteractionData {
        credential_configurations: vec![TestHolderCredentialConfiguration {
            credential_configuration_id: credential
                .common()
                .schema
                .as_ref()
                .await
                .unwrap()
                .single_format()
                .await
                .ecosystem_schema_id,
            format: "jwt_vc_json".to_string(),
            cryptographic_binding_methods_supported: Some(vec!["jwk".to_string()]),
            ..Default::default()
        }],
        ..TestHolderInteractionData::mock_issuer(&mock_server.uri())
    });

    let interaction = Interaction {
        dpop_key: None,
        client_attestation_key: None,
        id: Uuid::from_str("c322aa7f-9803-410d-b891-939b279fb965")
            .unwrap()
            .into(),
        created_date: get_dummy_date(),
        last_modified: get_dummy_date(),
        data: Some(serde_json::to_vec(&interaction_data).unwrap()),
        organisation: credential
            .common()
            .schema
            .as_ref()
            .await
            .unwrap()
            .organisation
            .to_owned(),
        interaction_type: InteractionType::Issuance,
        expires_at: None,
        ecosystem: None,
        ecosystem_data: Default::default(),
    };

    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "access_token": "321",
                "token_type": "Bearer",
                "expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
                "refresh_token": "321",
                "refresh_token_expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
            }
        )))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/nonce"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "c_nonce": "123"
            }
        )))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/credential"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "credentials": [{"credential": "credential"}],
                "notification_id": "notification_id"
            }
        )))
        .expect(1)
        .mount(&mock_server)
        .await;

    let mut formatter = MockCredentialFormatter::new();
    formatter
        .expect_get_leeway()
        .return_const(Duration::seconds(1000));
    formatter.expect_parse_credential().returning({
        let clone = credential.clone();
        move |_, _, _| {
            Ok(crate::service::test_utilities::parsed_credential(
                clone.clone(),
            ))
        }
    });
    let formatter = Arc::new(formatter);
    let formatter_clone = formatter.clone();
    formatter_provider
        .expect_get_credential_formatter()
        .with(eq(CredentialFormat::from("JWT")))
        .returning(move |_| Ok(formatter_clone.clone()));

    let schema = credential
        .common()
        .schema
        .as_ref()
        .await
        .unwrap()
        .to_owned();
    credential_schema_repository
        .expect_get_credential_schema_list()
        .once()
        .returning(move |_| Ok(credential_schema_list(Some(schema.clone()))));

    interaction_repository
        .expect_update_interaction()
        .once()
        .returning(move |_, _| Ok(()));

    key_provider
        .expect_get_signature_provider()
        .returning(move |_, _| {
            let mut mock_signature_provider = MockSignatureProvider::new();
            mock_signature_provider
                .expect_jose_alg()
                .returning(|| Ok("EdDSA".to_string()));

            mock_signature_provider
                .expect_get_key_id()
                .returning(|| Some("key-id".to_string()));

            mock_signature_provider
                .expect_sign()
                .returning(|_| Ok(vec![0; 32]));

            Ok(Box::new(mock_signature_provider))
        });

    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider.expect_parse_jwk().returning(|k| {
        let key = Ecdsa.parse_jwk(k).unwrap();
        Ok(ParsedKey {
            key,
            algorithm_type: KeyAlgorithmType::Ecdsa,
        })
    });

    let jwk = PublicJwk::Ec(PublicJwkEc {
        alg: None,
        r#use: None,
        kid: None,
        crv: "P-256".to_string(),
        x: "igrFmi0whuihKnj9R3Om1SoMph72wUGeFaBbzG2vzns".to_owned(),
        y: Some("efsX5b10x8yjyrj4ny3pGfLcY7Xby1KzgqOdqnsrJIM".to_owned()),
    });
    key_algorithm_provider.expect_reconstruct_key().returning({
        let jwk = jwk.clone();
        move |_, _, _, _| {
            let jwk = jwk.clone();
            let mut key_handle = MockSignaturePublicKeyHandle::default();
            key_handle.expect_as_jwk().return_once(|| Ok(jwk));

            Ok(KeyHandle::SignatureOnly(SignatureKeyHandle::PublicKeyOnly(
                Arc::new(key_handle),
            )))
        }
    });

    let mut identifier_creator = MockIdentifierCreator::new();
    identifier_creator
        .expect_get_or_create_remote_identifier()
        .once()
        .with(
            always(),
            eq(IdentifierDetails::Key(jwk)),
            eq(IdentifierName::PrefixForId(
                IdentifierRole::Issuer.to_string(),
            )),
            eq(true),
            always(),
            always(),
        )
        .returning(|_, _, _, _, _, _| {
            Ok((
                dummy_identifier(),
                RemoteIdentifierRelation::Key(dummy_key()),
            ))
        });

    let mut holder_wallet_unit_repository = MockInstanceRepository::new();
    holder_wallet_unit_repository
        .expect_get_by_role()
        .once()
        .return_once(|_, _| Ok(None));

    let openid_provider = setup_protocol(TestInputs {
        metadata_cache: issuer_metadata_cache(&interaction),
        formatter_provider,
        key_provider,
        key_algorithm_provider,
        identifier_creator,
        credential_schema_repository,
        holder_wallet_unit_repository,
        interaction_repository,
        config: dummy_config(),
        ..Default::default()
    });

    let key = Key {
        id: KeyId::new(),
        ..dummy_key()
    };
    let configuration_ids = configuration_ids(&interaction);
    let issuer_response = openid_provider
        .holder_accept_credential(
            interaction,
            Some(HolderBindingInput {
                identifier: Identifier {
                    data: IdentifierData::Did(
                        (Did {
                            keys: vec![RelatedKey {
                                role: KeyRole::Authentication,
                                key: key.to_owned(),
                                reference: "ref".to_string(),
                            }]
                            .into(),
                            ..dummy_did()
                        })
                        .into(),
                    ),
                    ..dummy_identifier()
                },
                key,
            }),
            None,
            configuration_ids,
        )
        .await
        .unwrap()
        .issued
        .pop()
        .unwrap();

    assert_eq!(
        issuer_response.main_credential.serialized,
        Some("credential".into())
    );
    assert!(issuer_response.batch_items.is_empty());

    let single_credential = issuer_response.main_credential.credential;
    assert_eq!(single_credential.common().id, credential.common().id);
}

#[tokio::test]
async fn test_holder_accept_credential_autogenerate_holder_binding() {
    let mock_server = MockServer::start().await;
    let mut formatter_provider = MockCredentialFormatterProvider::default();
    let mut key_provider = MockKeyProvider::default();

    let mut credential_schema_repository = MockCredentialSchemaRepository::default();
    let mut interaction_repository = MockInteractionRepository::default();

    let credential = generic_credential_did_with_holder_identifier();

    let interaction_data = HolderInteractionData::from(TestHolderInteractionData {
        notification_endpoint: Some(format!("{}/notification", mock_server.uri())),
        credential_configurations: vec![TestHolderCredentialConfiguration {
            credential_configuration_id: credential
                .common()
                .schema
                .as_ref()
                .await
                .unwrap()
                .single_format()
                .await
                .ecosystem_schema_id,
            format: "jwt_vc_json".to_string(),
            cryptographic_binding_methods_supported: Some(vec!["jwk".to_string()]),
            ..Default::default()
        }],
        ..TestHolderInteractionData::mock_issuer(&mock_server.uri())
    });

    let interaction = Interaction {
        dpop_key: None,
        client_attestation_key: None,
        id: Uuid::from_str("c322aa7f-9803-410d-b891-939b279fb965")
            .unwrap()
            .into(),
        created_date: get_dummy_date(),
        last_modified: get_dummy_date(),
        data: Some(serde_json::to_vec(&interaction_data).unwrap()),
        organisation: credential
            .common()
            .schema
            .as_ref()
            .await
            .unwrap()
            .organisation
            .to_owned(),
        interaction_type: InteractionType::Issuance,
        expires_at: None,
        ecosystem: None,
        ecosystem_data: Default::default(),
    };

    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "access_token": "321",
                "token_type": "Bearer",
                "expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
                "refresh_token": "321",
                "refresh_token_expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
            }
        )))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/nonce"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "c_nonce": "123"
            }
        )))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/credential"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "credentials": [{"credential": "credential"}],
                "notification_id": "notification_id"
            }
        )))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/notification"))
        .and(body_json(json!({
            "notification_id": "notification_id",
            "event": "credential_accepted"
        })))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&mock_server)
        .await;

    let mut formatter = MockCredentialFormatter::new();
    formatter
        .expect_get_leeway()
        .return_const(Duration::seconds(1000));
    formatter.expect_parse_credential().returning({
        let clone = credential.clone();
        move |_, _, _| {
            Ok(crate::service::test_utilities::parsed_credential(
                clone.clone(),
            ))
        }
    });

    let formatter = Arc::new(formatter);
    let formatter_clone = formatter.clone();
    formatter_provider
        .expect_get_credential_formatter()
        .with(eq(CredentialFormat::from("JWT")))
        .returning(move |_| Ok(formatter_clone.clone()));

    let schema = credential
        .common()
        .schema
        .as_ref()
        .await
        .unwrap()
        .to_owned();
    credential_schema_repository
        .expect_get_credential_schema_list()
        .once()
        .returning(move |_| Ok(credential_schema_list(Some(schema.clone()))));

    interaction_repository
        .expect_update_interaction()
        .once()
        .returning(move |_, _| Ok(()));

    key_provider
        .expect_get_signature_provider()
        .returning(move |_, _| {
            let mut mock_signature_provider = MockSignatureProvider::new();
            mock_signature_provider
                .expect_jose_alg()
                .returning(|| Ok("EdDSA".to_string()));

            mock_signature_provider
                .expect_get_key_id()
                .returning(|| Some("key-id".to_string()));

            mock_signature_provider
                .expect_sign()
                .returning(|_| Ok(vec![0; 32]));

            Ok(Box::new(mock_signature_provider))
        });
    key_provider.expect_get_key_storage().returning(move |_| {
        let mut storage = MockKeyStorage::new();
        storage
            .expect_get_capabilities()
            .returning(|| KeyStorageCapabilities {
                features: vec![],
                algorithms: vec![KeyAlgorithmType::Ecdsa],
            });

        storage.expect_generate().returning(|_, _, _| {
            Ok(StorageGeneratedKey {
                public_key: vec![],
                key_reference: Some(vec![]),
            })
        });

        Ok(Arc::new(storage))
    });

    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_reconstruct_key()
        .returning(|_, _, _, _| {
            let mut key_handle = MockSignaturePublicKeyHandle::default();
            key_handle.expect_as_jwk().return_once(|| {
                Ok(PublicJwk::Ec(PublicJwkEc {
                    alg: None,
                    r#use: None,
                    kid: None,
                    crv: "P-256".to_string(),
                    x: "igrFmi0whuihKnj9R3Om1SoMph72wUGeFaBbzG2vzns".to_owned(),
                    y: Some("efsX5b10x8yjyrj4ny3pGfLcY7Xby1KzgqOdqnsrJIM".to_owned()),
                }))
            });

            Ok(KeyHandle::SignatureOnly(SignatureKeyHandle::PublicKeyOnly(
                Arc::new(key_handle),
            )))
        });
    key_algorithm_provider
        .expect_ordered_by_holder_priority()
        .returning(|| vec![(KeyAlgorithmType::Ecdsa, Arc::new(MockKeyAlgorithm::new()))]);

    let mut key_security_level_provider = MockKeySecurityLevelProvider::new();
    key_security_level_provider
        .expect_ordered_by_priority()
        .once()
        .returning(|| {
            let mut security = MockKeySecurityLevel::new();
            security
                .expect_get_key_storages()
                .return_const(vec!["INTERNAL".into()]);
            vec![(KeySecurityLevelType::Basic, Arc::new(security))]
        });

    let mut key_repository = MockKeyRepository::new();
    key_repository
        .expect_create_key()
        .once()
        .returning(|key| Ok(key.id));

    let mut identifier_creator = MockIdentifierCreator::new();
    identifier_creator
        .expect_create_local_identifier()
        .once()
        .returning(|_, request| {
            let_assert!(CreateLocalIdentifierRequestType::Key(key) = request);
            Ok(Identifier {
                data: IdentifierData::Key(Related::from(key)),
                ..dummy_identifier()
            })
        });

    let issuer_identifier = dummy_identifier();
    identifier_creator
        .expect_get_or_create_remote_identifier()
        .once()
        .with(
            always(),
            always(),
            eq(IdentifierName::PrefixForId(
                IdentifierRole::Issuer.to_string(),
            )),
            eq(true),
            always(),
            always(),
        )
        .return_once({
            let identifier = issuer_identifier.clone();
            move |_, _, _, _, _, _| Ok((identifier, RemoteIdentifierRelation::Key(dummy_key())))
        });

    let mut holder_wallet_unit_repository = MockInstanceRepository::new();
    holder_wallet_unit_repository
        .expect_get_by_role()
        .once()
        .return_once(|_, _| Ok(None));

    let openid_provider = setup_protocol(TestInputs {
        metadata_cache: issuer_metadata_cache(&interaction),
        formatter_provider,
        key_provider,
        key_repository,
        identifier_creator,
        key_algorithm_provider,
        key_security_level_provider,
        credential_schema_repository,
        holder_wallet_unit_repository,
        interaction_repository,
        config: dummy_config(),
        ..Default::default()
    });

    let configuration_ids = configuration_ids(&interaction);
    let issuer_response = openid_provider
        .holder_accept_credential(interaction, None, None, configuration_ids)
        .await
        .unwrap()
        .issued
        .pop()
        .unwrap();

    assert_eq!(
        issuer_response.main_credential.serialized,
        Some("credential".into())
    );
    assert!(issuer_response.batch_items.is_empty());

    let create_credential = issuer_response.main_credential.credential;
    assert_eq!(create_credential.common().id, credential.common().id);
    assert_matches!(create_credential, Credential::HolderSingle { .. });
    assert_eq!(
        create_credential
            .holder()
            .unwrap()
            .data
            .issuer
            .identifier
            .id(),
        issuer_identifier.id
    );
}

/// Offer of a batch of two credentials, to be bound to auto-generated keys
async fn batch_autogenerated_binding_interaction(
    mock_server: &MockServer,
    credential: &Credential,
) -> Interaction {
    let interaction_data = HolderInteractionData::from(TestHolderInteractionData {
        notification_endpoint: Some(format!("{}/notification", mock_server.uri())),
        batch_size: Some(2),
        credential_configurations: vec![TestHolderCredentialConfiguration {
            credential_configuration_id: credential
                .common()
                .schema
                .as_ref()
                .await
                .unwrap()
                .single_format()
                .await
                .ecosystem_schema_id,
            format: "jwt_vc_json".to_string(),
            cryptographic_binding_methods_supported: Some(vec!["jwk".to_string()]),
            ..Default::default()
        }],
        ..TestHolderInteractionData::mock_issuer(&mock_server.uri())
    });

    Interaction {
        dpop_key: None,
        client_attestation_key: None,
        id: Uuid::from_str("c322aa7f-9803-410d-b891-939b279fb965")
            .unwrap()
            .into(),
        created_date: get_dummy_date(),
        last_modified: get_dummy_date(),
        data: Some(serde_json::to_vec(&interaction_data).unwrap()),
        organisation: credential
            .common()
            .schema
            .as_ref()
            .await
            .unwrap()
            .organisation
            .to_owned(),
        interaction_type: InteractionType::Issuance,
        expires_at: None,
        ecosystem: None,
        ecosystem_data: Default::default(),
    }
}

/// Mocks for accepting [`batch_autogenerated_binding_interaction`], the issuer returns
/// `issued_credentials` of the two requested credentials
async fn batch_autogenerated_binding_inputs(
    credential: &Credential,
    issued_credentials: usize,
) -> TestInputs {
    let holder_keys = Arc::new(Mutex::new(vec![]));

    let mut identifier_creator = MockIdentifierCreator::new();
    identifier_creator
        .expect_create_local_identifier()
        .times(2)
        .returning({
            let holder_keys = holder_keys.clone();
            move |_, request| {
                let_assert!(CreateLocalIdentifierRequestType::Key(key) = request);

                let mut guard = holder_keys.lock().unwrap();
                guard.push(key.clone());

                Ok(Identifier {
                    id: IdentifierId::new(),
                    data: IdentifierData::Key(Related::from(key)),
                    ..dummy_identifier()
                })
            }
        });

    let issuer_identifier = credential
        .issuer()
        .unwrap()
        .data
        .identifier
        .as_ref()
        .await
        .unwrap()
        .to_owned();
    identifier_creator
        .expect_get_or_create_remote_identifier()
        .times(issued_credentials)
        .with(
            always(),
            always(),
            eq(IdentifierName::PrefixForId(
                IdentifierRole::Issuer.to_string(),
            )),
            eq(true),
            always(),
            always(),
        )
        .returning({
            let identifier = issuer_identifier.clone();
            move |_, _, _, _, _, _| {
                Ok((
                    identifier.clone(),
                    RemoteIdentifierRelation::Key(dummy_key()),
                ))
            }
        });

    let mut formatter = MockCredentialFormatter::new();
    formatter
        .expect_get_leeway()
        .return_const(Duration::seconds(1000));
    formatter
        .expect_parse_credential()
        .times(issued_credentials)
        .returning({
            let clone = credential.clone();
            let claims = stored_credential_claims(credential).await.unwrap();
            let holder_keys = holder_keys.clone();
            move |_, _, _| {
                let mut guard = holder_keys.lock().unwrap();
                let key = guard.pop().unwrap();

                let id = CredentialId::new();
                let claims = claims
                    .iter()
                    .cloned()
                    .map(|mut claim| {
                        claim.id = ClaimId::new();
                        claim
                    })
                    .collect::<Vec<_>>();
                Ok(crate::service::test_utilities::parsed_credential({
                    let mut updated_credential = clone.clone();
                    updated_credential.common_mut().id = id;
                    updated_credential = CredentialBuilder {
                        claims: claims.into(),
                        holder_identifier: Some(
                            Identifier {
                                data: IdentifierData::Key(Related::from(key)),
                                ..dummy_identifier()
                            }
                            .into(),
                        ),
                        ..updated_credential.into()
                    }
                    .build();
                    updated_credential
                }))
            }
        });

    let formatter = Arc::new(formatter);
    let formatter_clone = formatter.clone();
    let mut formatter_provider = MockCredentialFormatterProvider::default();
    formatter_provider
        .expect_get_credential_formatter()
        .with(eq(CredentialFormat::from("JWT")))
        .returning(move |_| Ok(formatter_clone.clone()));

    // the configuration is accepted once any of its credentials is issued
    let accepted_configurations = usize::from(issued_credentials > 0);
    let schema = credential
        .common()
        .schema
        .as_ref()
        .await
        .unwrap()
        .to_owned();
    let mut credential_schema_repository = MockCredentialSchemaRepository::default();
    credential_schema_repository
        .expect_get_credential_schema_list()
        .times(accepted_configurations)
        .returning(move |_| Ok(credential_schema_list(Some(schema.clone()))));

    let mut interaction_repository = MockInteractionRepository::default();
    interaction_repository
        .expect_update_interaction()
        .times(accepted_configurations)
        .returning(move |_, _| Ok(()));

    let mut key_provider = MockKeyProvider::default();
    key_provider
        .expect_get_signature_provider()
        .returning(move |_, _| {
            let mut mock_signature_provider = MockSignatureProvider::new();
            mock_signature_provider
                .expect_jose_alg()
                .returning(|| Ok("EdDSA".to_string()));

            mock_signature_provider
                .expect_get_key_id()
                .returning(|| Some("key-id".to_string()));

            mock_signature_provider
                .expect_sign()
                .returning(|_| Ok(vec![0; 32]));

            Ok(Box::new(mock_signature_provider))
        });
    key_provider.expect_get_key_storage().returning(move |_| {
        let mut storage = MockKeyStorage::new();
        storage
            .expect_get_capabilities()
            .returning(|| KeyStorageCapabilities {
                features: vec![],
                algorithms: vec![KeyAlgorithmType::Ecdsa],
            });

        storage.expect_generate().returning(|_, _, _| {
            Ok(StorageGeneratedKey {
                public_key: vec![],
                key_reference: Some(vec![]),
            })
        });

        Ok(Arc::new(storage))
    });

    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_reconstruct_key()
        .returning(|_, _, _, _| {
            let mut key_handle = MockSignaturePublicKeyHandle::default();
            key_handle.expect_as_jwk().return_once(|| {
                Ok(PublicJwk::Ec(PublicJwkEc {
                    alg: None,
                    r#use: None,
                    kid: None,
                    crv: "P-256".to_string(),
                    x: "igrFmi0whuihKnj9R3Om1SoMph72wUGeFaBbzG2vzns".to_owned(),
                    y: Some("efsX5b10x8yjyrj4ny3pGfLcY7Xby1KzgqOdqnsrJIM".to_owned()),
                }))
            });

            Ok(KeyHandle::SignatureOnly(SignatureKeyHandle::PublicKeyOnly(
                Arc::new(key_handle),
            )))
        });
    key_algorithm_provider
        .expect_ordered_by_holder_priority()
        .returning(|| vec![(KeyAlgorithmType::Ecdsa, Arc::new(MockKeyAlgorithm::new()))]);

    let mut key_security_level_provider = MockKeySecurityLevelProvider::new();
    key_security_level_provider
        .expect_ordered_by_priority()
        .returning(|| {
            let mut security = MockKeySecurityLevel::new();
            security
                .expect_get_key_storages()
                .return_const(vec!["INTERNAL".into()]);
            vec![(KeySecurityLevelType::Basic, Arc::new(security))]
        });

    let mut key_repository = MockKeyRepository::new();
    key_repository
        .expect_create_key()
        .times(2)
        .returning(|key| Ok(key.id));

    let mut holder_wallet_unit_repository = MockInstanceRepository::new();
    holder_wallet_unit_repository
        .expect_get_by_role()
        .once()
        .return_once(|_, _| Ok(None));

    let mut identifier_repository = MockIdentifierRepository::new();
    identifier_repository
        .expect_has_credential_references()
        .returning(|_| Ok(false));

    TestInputs {
        formatter_provider,
        key_provider,
        key_repository,
        identifier_creator,
        identifier_repository,
        key_algorithm_provider,
        key_security_level_provider,
        credential_schema_repository,
        holder_wallet_unit_repository,
        interaction_repository,
        config: dummy_config(),
        ..Default::default()
    }
}

#[tokio::test]
async fn test_holder_accept_credential_batch_autogenerated_binding() {
    let mock_server = MockServer::start().await;
    let credential = generic_credential_did();
    let interaction = batch_autogenerated_binding_interaction(&mock_server, &credential).await;

    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "access_token": "321",
                "token_type": "Bearer",
                "expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
                "refresh_token": "321",
                "refresh_token_expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
            }
        )))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/nonce"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "c_nonce": "123"
            }
        )))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/credential"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "credentials": [
                    { "credential": "credential1"},
                    { "credential": "credential2"}
                ],
                "notification_id": "notification_id"
            }
        )))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/notification"))
        .and(body_json(json!({
            "notification_id": "notification_id",
            "event": "credential_accepted"
        })))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&mock_server)
        .await;

    let issuer_identifier = credential
        .issuer()
        .unwrap()
        .data
        .identifier
        .as_ref()
        .await
        .unwrap()
        .to_owned();
    let mut inputs = batch_autogenerated_binding_inputs(&credential, 2).await;
    inputs.metadata_cache = issuer_metadata_cache(&interaction);
    let openid_provider = setup_protocol(inputs);

    let configuration_ids = configuration_ids(&interaction);
    let issuer_response = openid_provider
        .holder_accept_credential(interaction, None, None, configuration_ids)
        .await
        .unwrap()
        .issued
        .pop()
        .unwrap();
    let main_credential = &issuer_response.main_credential;
    assert_matches!(
        main_credential.credential,
        Credential::HolderBatchParent { .. }
    );
    assert_eq!(main_credential.serialized, None);
    let mut claim_ids = std::collections::HashSet::new();
    for item in &issuer_response.batch_items {
        let claims = item
            .credential
            .holder()
            .unwrap()
            .data
            .claims
            .as_ref()
            .await
            .unwrap();
        assert_eq!(claims.len(), 1);
        assert!(claim_ids.insert(claims[0].id));
        assert_eq!(claims[0].value.as_deref(), Some("123"));
        assert_eq!(
            claims[0].schema.id(),
            stored_credential_claims(&credential).await.unwrap()[0]
                .schema
                .id()
        );
    }

    let credentials = &issuer_response.batch_items;
    assert_eq!(credentials.len(), 2);
    assert_eq!(credentials[0].serialized, Some("credential1".into()));
    assert_eq!(credentials[1].serialized, Some("credential2".into()));
    assert_matches!(
        credentials[0].credential,
        Credential::HolderBatchItem { .. }
    );
    assert_matches!(
        credentials[1].credential,
        Credential::HolderBatchItem { .. }
    );
    assert_eq!(
        credentials[0]
            .credential
            .holder()
            .unwrap()
            .data
            .issuer
            .identifier
            .id(),
        issuer_identifier.id
    );
    assert_eq!(
        credentials[1]
            .credential
            .holder()
            .unwrap()
            .data
            .issuer
            .identifier
            .id(),
        issuer_identifier.id
    );
}

#[tokio::test]
async fn test_holder_accept_credential_batch_splits_credential_requests() {
    let mock_server = MockServer::start().await;
    let credential = generic_credential_did();
    let interaction = batch_autogenerated_binding_interaction(&mock_server, &credential).await;

    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "access_token": "321",
                "token_type": "Bearer",
                "expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
                "refresh_token": "321",
                "refresh_token_expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
            }
        )))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/nonce"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "c_nonce": "123"
            }
        )))
        .expect(2)
        .mount(&mock_server)
        .await;

    // one credential request per holder binding, each with its own notification id
    for (issued_credential, notification_id) in [
        ("credential1", "notification_1"),
        ("credential2", "notification_2"),
    ] {
        Mock::given(method(Method::POST))
            .and(path("/credential"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!(
                {
                    "credentials": [{ "credential": issued_credential }],
                    "notification_id": notification_id
                }
            )))
            .up_to_n_times(1)
            .expect(1)
            .mount(&mock_server)
            .await;

        Mock::given(method(Method::POST))
            .and(path("/notification"))
            .and(body_json(json!({
                "notification_id": notification_id,
                "event": "credential_accepted"
            })))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&mock_server)
            .await;
    }

    let mut inputs = batch_autogenerated_binding_inputs(&credential, 2).await;
    let mut params = test_params("openid-credential-offer");
    params["holder"]["maxProofsPerCredentialRequest"] = json!(1);
    params["holder"]["maxParallelCredentialRequests"] = json!(2);
    inputs.params = Some(params);
    let mut interaction_repository = MockInteractionRepository::default();
    interaction_repository
        .expect_update_interaction()
        .once()
        .withf(|_, request| {
            let Some(Some(data)) = &request.data else {
                return false;
            };
            let data: HolderInteractionData = serde_json::from_slice(data).unwrap();
            let mut notification_ids = data.state.credential_configurations[0]
                .notification_ids
                .clone();
            notification_ids.sort();
            notification_ids == ["notification_1", "notification_2"]
        })
        .returning(|_, _| Ok(()));
    // dropping the helper's repository mock would fail its unmet expectation
    std::mem::forget(std::mem::replace(
        &mut inputs.interaction_repository,
        interaction_repository,
    ));
    inputs.metadata_cache = issuer_metadata_cache(&interaction);
    let openid_provider = setup_protocol(inputs);

    let configuration_ids = configuration_ids(&interaction);
    let issuer_response = openid_provider
        .holder_accept_credential(interaction, None, None, configuration_ids)
        .await
        .unwrap()
        .issued
        .pop()
        .unwrap();
    assert_matches!(
        issuer_response.main_credential.credential,
        Credential::HolderBatchParent { .. }
    );
    // the mock server answers the concurrent requests in the order they arrive
    let mut credentials: Vec<_> = issuer_response
        .batch_items
        .iter()
        .map(|item| item.serialized.clone())
        .collect();
    credentials.sort();
    assert_eq!(
        credentials,
        [Some("credential1".into()), Some("credential2".into())]
    );
}

#[tokio::test]
async fn test_holder_accept_credential_batch_notifies_a_repeated_notification_id_once() {
    let mock_server = MockServer::start().await;
    let credential = generic_credential_did();
    let interaction = batch_autogenerated_binding_interaction(&mock_server, &credential).await;

    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "access_token": "321",
                "token_type": "Bearer",
                "expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
            }
        )))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/nonce"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "c_nonce": "123"
            }
        )))
        .expect(2)
        .mount(&mock_server)
        .await;

    // the issuer returns the notification id of the format in each credential response
    Mock::given(method(Method::POST))
        .and(path("/credential"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "credentials": [{ "credential": "credential" }],
                "notification_id": "notification_id"
            }
        )))
        .expect(2)
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/notification"))
        .and(body_json(json!({
            "notification_id": "notification_id",
            "event": "credential_accepted"
        })))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&mock_server)
        .await;

    let mut inputs = batch_autogenerated_binding_inputs(&credential, 2).await;
    let mut params = test_params("openid-credential-offer");
    params["holder"]["maxProofsPerCredentialRequest"] = json!(1);
    inputs.params = Some(params);
    inputs.metadata_cache = issuer_metadata_cache(&interaction);
    let openid_provider = setup_protocol(inputs);

    let configuration_ids = configuration_ids(&interaction);
    let issuer_response = openid_provider
        .holder_accept_credential(interaction, None, None, configuration_ids)
        .await
        .unwrap()
        .issued
        .pop()
        .unwrap();
    assert_eq!(issuer_response.batch_items.len(), 2);
}

#[tokio::test]
async fn test_holder_accept_credential_batch_fails_when_one_credential_request_fails() {
    let mock_server = MockServer::start().await;
    let credential = generic_credential_did();
    let interaction = batch_autogenerated_binding_interaction(&mock_server, &credential).await;

    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "access_token": "321",
                "token_type": "Bearer",
                "expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
            }
        )))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/nonce"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "c_nonce": "123"
            }
        )))
        .expect(2)
        .mount(&mock_server)
        .await;

    // the first credential request succeeds, the second one fails
    Mock::given(method(Method::POST))
        .and(path("/credential"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "credentials": [{ "credential": "credential1" }],
                "notification_id": "notification_id"
            }
        )))
        .up_to_n_times(1)
        .expect(1)
        .mount(&mock_server)
        .await;
    Mock::given(method(Method::POST))
        .and(path("/credential"))
        .respond_with(ResponseTemplate::new(500))
        .expect(1)
        .mount(&mock_server)
        .await;

    // the issuer gets a failure notification for the credential of the first request
    Mock::given(method(Method::POST))
        .and(path("/notification"))
        .and(body_partial_json(json!({
            "notification_id": "notification_id",
            "event": "credential_failure"
        })))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&mock_server)
        .await;

    let mut inputs = batch_autogenerated_binding_inputs(&credential, 0).await;
    let mut params = test_params("openid-credential-offer");
    params["holder"]["maxProofsPerCredentialRequest"] = json!(1);
    inputs.params = Some(params);
    inputs
        .identifier_repository
        .expect_hard_delete()
        .times(2)
        .returning(|_| Ok(()));
    inputs
        .key_repository
        .expect_hard_delete()
        .times(2)
        .returning(|_| Ok(()));
    // the failed configuration is recorded in the interaction; mockall skips the helper's
    // exhausted expectation of no update
    inputs
        .interaction_repository
        .expect_update_interaction()
        .once()
        .returning(|_, _| Ok(()));
    inputs.metadata_cache = issuer_metadata_cache(&interaction);
    let openid_provider = setup_protocol(inputs);

    let configuration_ids = configuration_ids(&interaction);
    let result = openid_provider
        .holder_accept_credential(interaction, None, None, configuration_ids)
        .await
        .unwrap();
    assert!(result.issued.is_empty());
    assert_eq!(result.failed.len(), 1);
}

async fn mount_partial_batch_issuance(mock_server: &MockServer) {
    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "access_token": "321",
                "token_type": "Bearer",
                "expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
            }
        )))
        .expect(1)
        .mount(mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/nonce"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "c_nonce": "123"
            }
        )))
        .expect(1)
        .mount(mock_server)
        .await;

    // the issuer issues only one of the two requested credentials
    Mock::given(method(Method::POST))
        .and(path("/credential"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "credentials": [
                    { "credential": "credential1"}
                ],
                "notification_id": "notification_id"
            }
        )))
        .expect(1)
        .mount(mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/notification"))
        .and(body_json(json!({
            "notification_id": "notification_id",
            "event": "credential_accepted"
        })))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(mock_server)
        .await;
}

#[tokio::test]
async fn test_holder_accept_credential_batch_deletes_unused_autogenerated_binding() {
    let mock_server = MockServer::start().await;
    let credential = generic_credential_did();
    let interaction = batch_autogenerated_binding_interaction(&mock_server, &credential).await;

    mount_partial_batch_issuance(&mock_server).await;

    let mut inputs = batch_autogenerated_binding_inputs(&credential, 1).await;
    let deleted_identifier_id = Arc::new(Mutex::new(None));
    inputs
        .identifier_repository
        .expect_hard_delete()
        .once()
        .returning({
            let deleted_identifier_id = deleted_identifier_id.clone();
            move |id| {
                *deleted_identifier_id.lock().unwrap() = Some(*id);
                Ok(())
            }
        });
    let deleted_key_id = Arc::new(Mutex::new(None));
    inputs
        .key_repository
        .expect_hard_delete()
        .once()
        .returning({
            let deleted_key_id = deleted_key_id.clone();
            move |id| {
                *deleted_key_id.lock().unwrap() = Some(*id);
                Ok(())
            }
        });
    inputs.metadata_cache = issuer_metadata_cache(&interaction);
    let openid_provider = setup_protocol(inputs);

    let configuration_ids = configuration_ids(&interaction);
    let issuer_response = openid_provider
        .holder_accept_credential(interaction, None, None, configuration_ids)
        .await
        .unwrap()
        .issued
        .pop()
        .unwrap();
    assert_eq!(
        issuer_response.main_credential.serialized,
        Some("credential1".into())
    );
    assert!(issuer_response.batch_items.is_empty());

    // the binding of the issued credential stays, the other one is deleted
    let issued_credential = &issuer_response.main_credential.credential;
    assert_matches!(issued_credential, Credential::HolderSingle { .. });
    let binding = issued_credential
        .holder()
        .unwrap()
        .data
        .binding
        .as_ref()
        .unwrap();
    let deleted_identifier_id = deleted_identifier_id.lock().unwrap().take().unwrap();
    assert_ne!(deleted_identifier_id, binding.identifier.id());
    let deleted_key_id = deleted_key_id.lock().unwrap().take().unwrap();
    assert_ne!(deleted_key_id, binding.key.id());
}

#[tokio::test]
async fn test_unused_binding_cleanup_preserves_referenced_binding() {
    let binding = || {
        let key = Key {
            id: KeyId::new(),
            ..dummy_key()
        };
        HolderBinding {
            identifier: Identifier {
                id: IdentifierId::new(),
                autogenerated: true,
                data: IdentifierData::Key(key.clone().into()),
                ..dummy_identifier()
            },
            key,
            wua_proof: None,
        }
    };
    let retained = binding();
    let unused = binding();
    let used = binding();
    let mut inputs = TestInputs::default();
    inputs
        .identifier_repository
        .expect_has_credential_references()
        .with(eq(retained.identifier.id))
        .once()
        .returning(|_| Ok(true));
    inputs
        .identifier_repository
        .expect_has_credential_references()
        .with(eq(unused.identifier.id))
        .once()
        .returning(|_| Ok(false));
    inputs
        .identifier_repository
        .expect_hard_delete()
        .with(eq(unused.identifier.id))
        .once()
        .returning(|_| Ok(()));
    inputs
        .key_repository
        .expect_hard_delete()
        .with(eq(unused.key.id))
        .once()
        .returning(|_| Ok(()));

    setup_protocol(inputs)
        .delete_unused_autogenerated_bindings(
            &[retained, unused, used.clone()],
            std::collections::HashSet::from([used.identifier.id]),
        )
        .await;
}

#[tokio::test]
async fn test_holder_accept_credential_succeeds_when_deleting_unused_binding_fails() {
    let mock_server = MockServer::start().await;
    let credential = generic_credential_did();
    let interaction = batch_autogenerated_binding_interaction(&mock_server, &credential).await;

    mount_partial_batch_issuance(&mock_server).await;

    let mut inputs = batch_autogenerated_binding_inputs(&credential, 1).await;
    inputs
        .identifier_repository
        .expect_hard_delete()
        .once()
        .returning(|_| Err(DataLayerError::Db(anyhow::anyhow!("hard delete failed"))));
    inputs.metadata_cache = issuer_metadata_cache(&interaction);
    let openid_provider = setup_protocol(inputs);

    let configuration_ids = configuration_ids(&interaction);
    let issuer_response = openid_provider
        .holder_accept_credential(interaction, None, None, configuration_ids)
        .await
        .unwrap()
        .issued
        .pop()
        .unwrap();
    assert_eq!(
        issuer_response.main_credential.serialized,
        Some("credential1".into())
    );
}

#[tokio::test]
async fn test_holder_accept_credential_deletes_autogenerated_bindings_when_token_request_fails() {
    let mock_server = MockServer::start().await;
    let credential = generic_credential_did();
    let interaction = batch_autogenerated_binding_interaction(&mock_server, &credential).await;

    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!(
            {
                "error": "invalid_grant"
            }
        )))
        .expect(1)
        .mount(&mock_server)
        .await;

    let mut inputs = batch_autogenerated_binding_inputs(&credential, 0).await;
    inputs
        .identifier_repository
        .expect_hard_delete()
        .times(2)
        .returning(|_| Ok(()));
    inputs
        .key_repository
        .expect_hard_delete()
        .times(2)
        .returning(|_| Ok(()));
    inputs.metadata_cache = issuer_metadata_cache(&interaction);
    let openid_provider = setup_protocol(inputs);

    let configuration_ids = configuration_ids(&interaction);
    let result = openid_provider
        .holder_accept_credential(interaction, None, None, configuration_ids)
        .await;
    assert!(result.is_err());
}

#[tokio::test]
async fn test_holder_refresh_credential_preserves_error_when_deleting_unused_binding_fails() {
    let mock_server = MockServer::start().await;
    let credential = generic_credential_did();
    let mut parent = CredentialBuilder {
        role: CredentialRole::Holder,
        r#type: CredentialType::BatchParent,
        ..credential.clone().into()
    }
    .build();
    parent.common_mut().state = CredentialStateEnum::Accepted;
    let item = CredentialBuilder {
        common: CredentialCommon {
            id: CredentialId::new(),
            state: CredentialStateEnum::Accepted,
            ..credential.common().clone()
        },
        role: CredentialRole::Holder,
        r#type: CredentialType::BatchItem,
        parent: Some(parent.clone().into()),
        key: None,
        ..credential.clone().into()
    }
    .build();
    let mut interaction = batch_autogenerated_binding_interaction(&mock_server, &credential).await;
    let mut data: HolderInteractionData =
        serde_json::from_slice(interaction.data.as_ref().unwrap()).unwrap();
    data.state.credential_configurations[0].credential_id = Some(parent.common().id);
    data.state.credential_configurations[0].credential_schema_format_id =
        Some(item.holder().unwrap().data.format.id());

    Mock::given(method(Method::POST))
        .and(path("/nonce"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"c_nonce": "123"})))
        .expect(1)
        .mount(&mock_server)
        .await;
    // The issuer's response fails before any refreshed credential is stored.
    Mock::given(method(Method::POST))
        .and(path("/credential"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&mock_server)
        .await;

    let mut inputs = batch_autogenerated_binding_inputs(&credential, 0).await;
    inputs
        .credential_repository
        .expect_get_credentials_by_interaction_id()
        .once()
        .return_once(move |_| Ok(vec![parent]));
    inputs
        .credential_repository
        .expect_get_credential_list()
        .times(2)
        .returning(move |_| {
            Ok(GetCredentialList {
                values: vec![item.clone()],
                total_items: None,
                total_pages: None,
            })
        });
    inputs
        .identifier_repository
        .expect_hard_delete()
        .once()
        .returning(|_| Err(DataLayerError::Db(anyhow::anyhow!("hard delete failed"))));
    inputs.metadata_cache = issuer_metadata_cache(&interaction);
    let protocol = setup_protocol(inputs);
    data.state.tokens.access_token = Some(
        one_crypto::encryption::encrypt_string(&"access-token".into(), &protocol.params.encryption)
            .unwrap(),
    );
    interaction.data = Some(serde_json::to_vec(&data).unwrap());

    let result = protocol.holder_refresh_credential(&interaction, None).await;

    assert_matches!(
        &result, Err(IssuanceProtocolError::Failed(message)) if message == "Missing credentials",
        "Unexpected refresh result: {result:?}"
    );
}

#[tokio::test]
async fn test_holder_accept_credential_batch_manual_binding() {
    let mock_server = MockServer::start().await;
    let mut formatter_provider = MockCredentialFormatterProvider::default();
    let mut key_provider = MockKeyProvider::default();

    let mut credential_schema_repository = MockCredentialSchemaRepository::default();
    let mut interaction_repository = MockInteractionRepository::default();

    let key = Key {
        storage: Some(KeyStorage {
            id: "INTERNAL".into(),
            key_reference: None,
        }),
        ..dummy_key()
    };
    let mut credential = generic_credential_did_with_holder_identifier();
    credential
        .issuer_credential_mut()
        .unwrap()
        .data
        .holder_identifier
        .as_mut()
        .unwrap()
        .as_mut()
        .await
        .unwrap()
        .data = IdentifierData::Key(Related::from(key.clone()));

    let credential_configuration_id = credential
        .common()
        .schema
        .as_ref()
        .await
        .unwrap()
        .single_format()
        .await
        .ecosystem_schema_id;
    let interaction_data = HolderInteractionData::from(TestHolderInteractionData {
        notification_endpoint: Some(format!("{}/notification", mock_server.uri())),
        batch_size: Some(2),
        credential_configurations: vec![TestHolderCredentialConfiguration {
            credential_configuration_id: credential_configuration_id.clone(),
            format: "jwt_vc_json".to_string(),
            cryptographic_binding_methods_supported: Some(vec!["jwk".to_string()]),
            ..Default::default()
        }],
        ..TestHolderInteractionData::mock_issuer(&mock_server.uri())
    });

    let interaction = Interaction {
        dpop_key: None,
        client_attestation_key: None,
        id: Uuid::from_str("c322aa7f-9803-410d-b891-939b279fb965")
            .unwrap()
            .into(),
        created_date: get_dummy_date(),
        last_modified: get_dummy_date(),
        data: Some(serde_json::to_vec(&interaction_data).unwrap()),
        organisation: credential
            .common()
            .schema
            .as_ref()
            .await
            .unwrap()
            .organisation
            .to_owned(),
        interaction_type: InteractionType::Issuance,
        expires_at: None,
        ecosystem: None,
        ecosystem_data: Default::default(),
    };

    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "access_token": "321",
                "token_type": "Bearer",
                "expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
                "refresh_token": "321",
                "refresh_token_expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
            }
        )))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/nonce"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "c_nonce": "123"
            }
        )))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/credential"))
        .and({
            let credential_configuration_id = credential_configuration_id.clone();
            move |request: &wiremock::Request| {
                let request: CredentialRequest = request.body_json().unwrap();
                let CredentialRequestIdentifier::CredentialConfigurationId(config_id) =
                    &request.credential
                else {
                    panic!("invalid request: {request:?}");
                };
                assert_eq!(config_id, &credential_configuration_id);

                let Proofs::Jwt(proofs) = &request.proofs.as_ref().unwrap() else {
                    panic!("invalid request: {request:?}");
                };
                assert_eq!(proofs.len(), 1);

                true
            }
        })
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "credentials": [{ "credential": "credential1"}],
                "notification_id": "notification_id"
            }
        )))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/notification"))
        .and(body_json(json!({
            "notification_id": "notification_id",
            "event": "credential_accepted"
        })))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&mock_server)
        .await;

    let mut formatter = MockCredentialFormatter::new();
    formatter
        .expect_get_leeway()
        .return_const(Duration::seconds(1000));
    formatter.expect_parse_credential().times(1).returning({
        let clone = credential.clone();
        move |_, _, _| {
            Ok(crate::service::test_utilities::parsed_credential(
                clone.clone(),
            ))
        }
    });

    let formatter = Arc::new(formatter);
    let formatter_clone = formatter.clone();
    formatter_provider
        .expect_get_credential_formatter()
        .with(eq(CredentialFormat::from("JWT")))
        .returning(move |_| Ok(formatter_clone.clone()));

    let schema = credential
        .common()
        .schema
        .as_ref()
        .await
        .unwrap()
        .to_owned();
    credential_schema_repository
        .expect_get_credential_schema_list()
        .once()
        .returning(move |_| Ok(credential_schema_list(Some(schema.clone()))));

    interaction_repository
        .expect_update_interaction()
        .once()
        .returning(move |_, _| Ok(()));

    key_provider
        .expect_get_signature_provider()
        .returning(move |_, _| {
            let mut mock_signature_provider = MockSignatureProvider::new();
            mock_signature_provider
                .expect_jose_alg()
                .returning(|| Ok("EdDSA".to_string()));

            mock_signature_provider
                .expect_get_key_id()
                .returning(|| Some("key-id".to_string()));

            mock_signature_provider
                .expect_sign()
                .returning(|_| Ok(vec![0; 32]));

            Ok(Box::new(mock_signature_provider))
        });
    key_provider.expect_get_key_storage().returning(move |_| {
        let mut storage = MockKeyStorage::new();
        storage
            .expect_get_capabilities()
            .returning(|| KeyStorageCapabilities {
                features: vec![],
                algorithms: vec![KeyAlgorithmType::Ecdsa],
            });

        storage.expect_generate().returning(|_, _, _| {
            Ok(StorageGeneratedKey {
                public_key: vec![],
                key_reference: Some(vec![]),
            })
        });

        Ok(Arc::new(storage))
    });

    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_reconstruct_key()
        .returning(|_, _, _, _| {
            let mut key_handle = MockSignaturePublicKeyHandle::default();
            key_handle.expect_as_jwk().return_once(|| {
                Ok(PublicJwk::Ec(PublicJwkEc {
                    alg: None,
                    r#use: None,
                    kid: None,
                    crv: "P-256".to_string(),
                    x: "igrFmi0whuihKnj9R3Om1SoMph72wUGeFaBbzG2vzns".to_owned(),
                    y: Some("efsX5b10x8yjyrj4ny3pGfLcY7Xby1KzgqOdqnsrJIM".to_owned()),
                }))
            });

            Ok(KeyHandle::SignatureOnly(SignatureKeyHandle::PublicKeyOnly(
                Arc::new(key_handle),
            )))
        });
    key_algorithm_provider
        .expect_ordered_by_holder_priority()
        .returning(|| vec![(KeyAlgorithmType::Ecdsa, Arc::new(MockKeyAlgorithm::new()))]);

    let mut key_security_level_provider = MockKeySecurityLevelProvider::new();
    key_security_level_provider
        .expect_ordered_by_priority()
        .returning(|| {
            let mut security = MockKeySecurityLevel::new();
            security
                .expect_get_key_storages()
                .return_const(vec!["INTERNAL".into()]);
            vec![(KeySecurityLevelType::Basic, Arc::new(security))]
        });

    let mut identifier_creator = MockIdentifierCreator::new();
    let issuer_identifier = dummy_identifier();
    identifier_creator
        .expect_get_or_create_remote_identifier()
        .times(1)
        .with(
            always(),
            always(),
            eq(IdentifierName::PrefixForId(
                IdentifierRole::Issuer.to_string(),
            )),
            eq(true),
            always(),
            always(),
        )
        .returning({
            let identifier = issuer_identifier.clone();
            move |_, _, _, _, _, _| {
                Ok((
                    identifier.clone(),
                    RemoteIdentifierRelation::Key(dummy_key()),
                ))
            }
        });

    let mut holder_wallet_unit_repository = MockInstanceRepository::new();
    holder_wallet_unit_repository
        .expect_get_by_role()
        .once()
        .return_once(|_, _| Ok(None));

    let openid_provider = setup_protocol(TestInputs {
        metadata_cache: issuer_metadata_cache(&interaction),
        formatter_provider,
        key_provider,
        identifier_creator,
        key_algorithm_provider,
        key_security_level_provider,
        credential_schema_repository,
        holder_wallet_unit_repository,
        interaction_repository,
        config: dummy_config(),
        ..Default::default()
    });

    let configuration_ids = configuration_ids(&interaction);
    let issuer_response = openid_provider
        .holder_accept_credential(
            interaction,
            Some(HolderBindingInput {
                identifier: Identifier {
                    data: IdentifierData::Key(Related::from(key.clone())),
                    ..dummy_identifier()
                },
                key,
            }),
            None,
            configuration_ids,
        )
        .await
        .unwrap()
        .issued
        .pop()
        .unwrap();

    assert_eq!(
        issuer_response.main_credential.serialized,
        Some("credential1".into())
    );

    assert!(issuer_response.batch_items.is_empty());
    let main_credential = issuer_response.main_credential.credential;
    assert_eq!(
        main_credential
            .holder()
            .unwrap()
            .data
            .issuer
            .identifier
            .id(),
        issuer_identifier.id
    );
}

#[tokio::test]
async fn test_holder_reject_credential() {
    let mock_server = MockServer::start().await;
    let mut did_method_provider = MockDidMethodProvider::default();
    let mut key_algorithm_provider = MockKeyAlgorithmProvider::default();
    let mut interaction_repository = MockInteractionRepository::default();

    let encryption = SecretSlice::from(vec![0; 32]);

    let credential = {
        let mut credential = generic_credential_did();
        credential.common_mut().state = CredentialStateEnum::Accepted;
        credential = CredentialBuilder {
            key: Some(dummy_key().into()),
            ..credential.into()
        }
        .build();

        let interaction_data = HolderInteractionData::from(TestHolderInteractionData {
            notification_endpoint: Some(format!("{}/notification", mock_server.uri())),
            refresh_token: Some(
                encrypt_data(&SecretSlice::from(vec![0; 32]), &encryption).unwrap(),
            ),
            credential_configurations: vec![TestHolderCredentialConfiguration {
                credential_configuration_id: credential
                    .common()
                    .schema
                    .as_ref()
                    .await
                    .unwrap()
                    .single_format()
                    .await
                    .ecosystem_schema_id,
                format: "jwt_vc_json".to_string(),
                notification_ids: vec!["notification_id".to_string()],
                credential_id: Some(credential.common().id),
                ..Default::default()
            }],
            ..TestHolderInteractionData::mock_issuer(&mock_server.uri())
        });

        credential.common_mut().interaction = Some(
            Interaction {
                dpop_key: None,
                client_attestation_key: None,
                id: Uuid::from_str("c322aa7f-9803-410d-b891-939b279fb965")
                    .unwrap()
                    .into(),
                created_date: get_dummy_date(),
                last_modified: get_dummy_date(),
                data: Some(serde_json::to_vec(&interaction_data).unwrap()),
                organisation: dummy_organisation(None).into(),
                interaction_type: InteractionType::Issuance,
                expires_at: None,
                ecosystem: None,
                ecosystem_data: Default::default(),
            }
            .into(),
        );

        credential
    };

    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "access_token": "321",
                "token_type": "Bearer",
                "expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
                "refresh_token": "321",
                "refresh_token_expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
            }
        )))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/notification"))
        .and(body_json(json!({
            "notification_id": "notification_id",
            "event": "credential_deleted"
        })))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&mock_server)
        .await;

    key_algorithm_provider
        .expect_key_algorithm_from_type()
        .returning(|_| {
            let mut algorithm = MockKeyAlgorithm::new();
            algorithm.expect_generate_key().returning(|| {
                let mut private_key = MockSignaturePrivateKeyHandle::default();

                private_key
                    .expect_sign()
                    .returning(|_| Ok("signature".as_bytes().to_vec()));

                let mut public_key = MockSignaturePublicKeyHandle::default();
                public_key.expect_as_jwk().return_once(|| {
                    Ok(PublicJwk::Ec(PublicJwkEc {
                        alg: None,
                        r#use: None,
                        kid: None,
                        crv: "P-256".to_string(),
                        x: "igrFmi0whuihKnj9R3Om1SoMph72wUGeFaBbzG2vzns".to_owned(),
                        y: Some("efsX5b10x8yjyrj4ny3pGfLcY7Xby1KzgqOdqnsrJIM".to_owned()),
                    }))
                });

                Ok(GeneratedKey {
                    key: KeyHandle::SignatureOnly(SignatureKeyHandle::WithPrivateKey {
                        private: Arc::new(private_key),
                        public: Arc::new(public_key),
                    }),
                    public: vec![],
                    private: vec![].into(),
                })
            });

            algorithm
                .expect_storable_jose_alg_ids()
                .returning(|| vec!["ES256".to_string()]);

            Ok(Arc::new(algorithm))
        });

    did_method_provider.expect_get_did_method().returning(|_| {
        let mut method = MockDidMethod::new();
        method.expect_create().returning(|_, _, _| {
            Ok(DidCreated {
                did: dummy_did().did,
                log: None,
            })
        });
        method
            .expect_get_reference_for_key()
            .return_once(|_| Ok("1".to_string()));
        Ok((Arc::new(method), crate::config::core_config::DidType::Key))
    });

    interaction_repository
        .expect_update_interaction()
        .once()
        .returning(move |_, _| Ok(()));

    let mut holder_wallet_unit_repository = MockInstanceRepository::new();
    holder_wallet_unit_repository
        .expect_get_by_role()
        .once()
        .return_once(|_, _| Ok(None));

    let openid_provider = setup_protocol(TestInputs {
        did_method_provider,
        key_algorithm_provider,
        interaction_repository,
        holder_wallet_unit_repository,
        config: dummy_config(),
        ..Default::default()
    });

    openid_provider
        .holder_reject_credential(credential)
        .await
        .unwrap();
}

#[tokio::test]
async fn test_handle_invitation_credential_by_ref_with_did_success() {
    inner_test_handle_invitation_credential_by_ref_success(
        generic_credential_did(),
        Some("did:example:123".to_string()),
    )
    .await;
}

#[tokio::test]
async fn test_handle_invitation_credential_by_ref_without_did_success() {
    inner_test_handle_invitation_credential_by_ref_success(generic_credential_did(), None).await;
}

async fn inner_test_handle_invitation_credential_by_ref_success(
    credential: Credential,
    issuer_did: Option<String>,
) {
    let mock_server = MockServer::start().await;
    let issuer_url = Url::from_str(&mock_server.uri()).unwrap();

    let credential_schema_id = credential.common().schema.id();
    let credential_issuer = format!("{issuer_url}ssi/openid4vci/final-1.0/{credential_schema_id}");

    let mut credential_offer = json!({
        "credential_issuer": credential_issuer,
        "credential_configuration_ids" : [credential_schema_id],
        "grants": {
            "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": "c322aa7f-9803-410d-b891-939b279fb965" }
        },
        "credential_subject": {
            "keys": {
                "NUMBER": {
                    "value": "123",
                }
            },
        }
    });
    if let Some(ref issuer_did) = issuer_did {
        credential_offer
            .as_object_mut()
            .unwrap()
            .insert("issuer_did".into(), Value::String(issuer_did.to_owned()));
    };

    Mock::given(method(Method::GET))
        .and(path(format!(
            "/ssi/openid4vci/final-1.0/{}/offer/{}",
            credential_schema_id,
            credential.common().id
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(credential_offer))
        .expect(1)
        .mount(&mock_server)
        .await;

    let mut metadata_cache = MockOpenIDMetadataFetcher::new();
    metadata_cache
            .expect_get()
            .with(eq(format!(
                "{issuer_url}.well-known/oauth-authorization-server/ssi/openid4vci/final-1.0/{credential_schema_id}"
            )),
            eq("application/json"),eq(false))
            .once()
            .returning({
                    let credential_issuer = credential_issuer.clone();
                    move |_,_,_| Ok(json!({
                        "authorization_endpoint": format!("{credential_issuer}/authorize"),
                        "grant_types_supported": [
                            "urn:ietf:params:oauth:grant-type:pre-authorized_code"
                        ],
                        "id_token_signing_alg_values_supported": [],
                        "issuer": credential_issuer,
                        "jwks_uri": format!("{credential_issuer}/jwks"),
                        "response_types_supported": [
                            "token"
                        ],
                        "subject_types_supported": [
                            "public"
                        ],
                        "token_endpoint": format!("{credential_issuer}/token")
                    }).to_string().into_bytes())
                });

    // signed metadata not supported
    metadata_cache
        .expect_get()
        .with(always(), eq("application/jwt"), eq(false))
        .returning(|_, _, _| {
            Err(crate::proto::http_client::Error::Timeout
                .error_while("test")
                .into())
        });
    metadata_cache
        .expect_get()
        .with(eq(format!(
            "{issuer_url}.well-known/openid-credential-issuer/ssi/openid4vci/final-1.0/{credential_schema_id}"
        )),
    eq("application/json"),eq(false))
        .once()
        .returning(move |_,_,_| Ok(json!({
            "credential_endpoint": format!("{credential_issuer}/credential"),
            "credential_issuer": credential_issuer,
            "nonce_endpoint": format!("{credential_issuer}/nonce"),
            "credential_configurations_supported": {
                credential_schema_id.to_string(): {
                    "credential_definition": {
                        "type": [
                            "VerifiableCredential"
                        ],
                        "credentialSubject" : {
                            "address": {
                                "value_type": "STRING",
                            }
                        }
                    },
                    "format": "vc+sd-jwt",
                }
            }
        }).to_string().into_bytes()));

    let capture_integration_id = Arc::new(Mutex::new(None));
    let mut interaction_repository = MockInteractionRepository::default();
    interaction_repository
        .expect_create_interaction()
        .times(1)
        .returning({
            let capture_integration_id = capture_integration_id.clone();
            move |i: Interaction| {
                let mut guard = capture_integration_id.lock().unwrap();
                *guard = Some(i.id);
                Ok(i.id)
            }
        });

    let url = Url::parse(&format!("openid-credential-offer://?credential_offer_uri=http%3A%2F%2F{}%2Fssi%2Fopenid4vci%2Ffinal-1.0%2F{}%2Foffer%2F{}", issuer_url.authority(), credential_schema_id, credential.common().id)).unwrap();

    let protocol = setup_protocol(TestInputs {
        metadata_cache,
        interaction_repository,
        ..Default::default()
    });
    let result = protocol
        .holder_handle_invitation(url, dummy_organisation(None), None)
        .await
        .unwrap();

    let InvitationResponseEnum::Credential {
        interaction_id,
        key_storage_security,
        ..
    } = result
    else {
        panic!("Invalid response type");
    };

    assert_eq!(
        capture_integration_id.lock().unwrap().unwrap(),
        interaction_id
    );
    assert_eq!(key_storage_security, None);
}

fn unsigned_metadata_offer_url() -> Url {
    let credential_offer = json!({
        "credential_issuer": "http://issuer.url/issuer",
        "credential_configuration_ids": ["doctype"],
        "grants": {
            "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": "c322aa7f-9803-410d-b891-939b279fb965" }
        }
    });
    Url::parse_with_params(
        "openid-credential-offer://",
        &[("credential_offer", credential_offer.to_string())],
    )
    .unwrap()
}

#[tokio::test]
async fn test_handle_invitation_falls_back_to_unsigned_metadata_when_trust_optional() {
    let mut metadata_cache = MockOpenIDMetadataFetcher::new();
    metadata_cache
        .expect_get()
        .with(
            eq("http://issuer.url/.well-known/openid-credential-issuer/issuer"),
            eq("application/jwt"),
            eq(false),
        )
        .once()
        .returning(|_, _, _| {
            Err(serde_json::from_slice::<Value>(b"not a jwt")
                .unwrap_err()
                .into())
        });
    metadata_cache
        .expect_get()
        .with(
            eq("http://issuer.url/.well-known/openid-credential-issuer/issuer"),
            eq("application/json"),
            eq(false),
        )
        .once()
        .returning(|_, _, _| {
            Ok(json!({
                "credential_endpoint": "http://issuer.url/issuer/credential",
                "credential_issuer": "http://issuer.url/issuer",
                "nonce_endpoint": "http://issuer.url/issuer/nonce",
                "credential_configurations_supported": {
                    "doctype": {
                        "credential_definition": {
                            "type": ["VerifiableCredential"],
                            "credentialSubject": {
                                "address": {
                                    "value_type": "STRING",
                                }
                            }
                        },
                        "format": "vc+sd-jwt",
                    }
                }
            })
            .to_string()
            .into_bytes())
        });
    metadata_cache
        .expect_get()
        .with(
            eq("http://issuer.url/.well-known/oauth-authorization-server/issuer"),
            eq("application/json"),
            eq(false),
        )
        .once()
        .returning(|_, _, _| {
            Ok(json!({
                "issuer": "http://issuer.url/issuer",
                "grant_types_supported": ["urn:ietf:params:oauth:grant-type:pre-authorized_code"],
                "response_types_supported": ["token"],
                "token_endpoint": "http://issuer.url/issuer/token"
            })
            .to_string()
            .into_bytes())
        });

    let mut interaction_repository = MockInteractionRepository::default();
    interaction_repository
        .expect_create_interaction()
        .once()
        .returning(|i: Interaction| Ok(i.id));

    let protocol = setup_protocol(TestInputs {
        metadata_cache,
        interaction_repository,
        ..Default::default()
    });

    let result = protocol
        .holder_handle_invitation(
            unsigned_metadata_offer_url(),
            dummy_organisation(None),
            None,
        )
        .await
        .unwrap();
    assert_matches!(result, InvitationResponseEnum::Credential { .. });
}

/// Protocol whose issuer metadata lookup answers with `profile_version`, or with none at all when
/// `profile_version` is `None`.
fn protocol_for_issuer(
    profile_version: Option<&str>,
    swiyu_mode: bool,
    url_scheme: &str,
) -> OpenID4VCIFinal1_0 {
    let mut issuer_metadata = json!({
        "credential_endpoint": "http://issuer.url/issuer/credential",
        "credential_issuer": "http://issuer.url/issuer",
        "credential_configurations_supported": {}
    });
    if let Some(profile_version) = profile_version {
        issuer_metadata["profile_version"] = json!(profile_version);
    }

    let mut metadata_cache = MockOpenIDMetadataFetcher::new();
    // signed metadata not supported
    metadata_cache
        .expect_get()
        .with(always(), eq("application/jwt"), eq(false))
        .returning(|_, _, _| {
            Err(serde_json::from_slice::<Value>(b"not a jwt")
                .unwrap_err()
                .into())
        });
    metadata_cache
        .expect_get()
        .with(
            eq("http://issuer.url/.well-known/openid-credential-issuer/issuer"),
            eq("application/json"),
            eq(false),
        )
        .returning(move |_, _, _| Ok(issuer_metadata.to_string().into_bytes()));

    let mut params = test_params(url_scheme);
    params["swiyuMode"] = json!(swiyu_mode);

    setup_protocol(TestInputs {
        metadata_cache,
        params: Some(params),
        ..Default::default()
    })
}

#[tokio::test]
async fn test_can_handle_issuance_requires_the_swiss_profile_in_swiyu_mode() {
    let swiss_profile_issuer = protocol_for_issuer(
        Some("swiss-profile-issuance:1.0.0"),
        true,
        "openid-credential-offer",
    );
    assert!(
        swiss_profile_issuer
            .holder_can_handle(&unsigned_metadata_offer_url())
            .await
    );

    let plain_issuer = protocol_for_issuer(None, true, "openid-credential-offer");
    assert!(
        !plain_issuer
            .holder_can_handle(&unsigned_metadata_offer_url())
            .await
    );
}

#[tokio::test]
async fn test_can_handle_issuance_rejects_the_swiss_profile_without_swiyu_mode() {
    let swiss_profile_issuer = protocol_for_issuer(
        Some("swiss-profile-issuance:1.0.0"),
        false,
        "openid-credential-offer",
    );
    assert!(
        !swiss_profile_issuer
            .holder_can_handle(&unsigned_metadata_offer_url())
            .await
    );

    let plain_issuer = protocol_for_issuer(None, false, "openid-credential-offer");
    assert!(
        plain_issuer
            .holder_can_handle(&unsigned_metadata_offer_url())
            .await
    );
}

#[tokio::test]
async fn test_can_handle_issuance_leaves_an_unreachable_issuer_to_the_plain_protocol() {
    // an issuer whose metadata cannot be fetched advertises no profile, so the protocol that does
    // not require one takes the invitation and reports the failure while handling it
    let metadata_cache = || {
        let mut metadata_cache = MockOpenIDMetadataFetcher::new();
        metadata_cache.expect_get().returning(|_, _, _| {
            Err(crate::proto::http_client::Error::Timeout
                .error_while("test")
                .into())
        });
        metadata_cache
    };
    let params = |swiyu_mode| {
        let mut params = test_params("openid-credential-offer");
        params["swiyuMode"] = json!(swiyu_mode);
        Some(params)
    };

    let swiyu = setup_protocol(TestInputs {
        metadata_cache: metadata_cache(),
        params: params(true),
        ..Default::default()
    });
    assert!(
        !swiyu
            .holder_can_handle(&unsigned_metadata_offer_url())
            .await
    );

    let plain = setup_protocol(TestInputs {
        metadata_cache: metadata_cache(),
        params: params(false),
        ..Default::default()
    });
    assert!(
        plain
            .holder_can_handle(&unsigned_metadata_offer_url())
            .await
    );
}

#[tokio::test]
async fn test_can_handle_issuance_accepts_both_swiyu_schemes() {
    // whichever of the two allowed schemes is configured, both must be detected
    for configured_scheme in ["openid-credential-offer", "swiyu"] {
        let protocol = protocol_for_issuer(
            Some("swiss-profile-issuance:1.0.0"),
            true,
            configured_scheme,
        );

        for scheme in ["openid-credential-offer", "swiyu"] {
            let mut url = unsigned_metadata_offer_url();
            url.set_scheme(scheme).unwrap();
            assert!(
                protocol.holder_can_handle(&url).await,
                "`{scheme}` offer not handled by a swiyu instance configured with `{configured_scheme}`"
            );
        }
    }
}

#[tokio::test]
async fn test_can_handle_issuance_rejects_swiyu_scheme_without_swiyu_mode() {
    let protocol = protocol_for_issuer(None, false, "openid-credential-offer");

    let mut url = unsigned_metadata_offer_url();
    url.set_scheme("swiyu").unwrap();
    assert!(!protocol.holder_can_handle(&url).await);
}

#[test]
fn test_swiyu_mode_rejects_a_url_scheme_outside_the_profile() {
    let mut params = test_params("my-custom-scheme");
    params["swiyuMode"] = json!(true);

    let error = try_setup_protocol(TestInputs {
        params: Some(params),
        ..Default::default()
    })
    .err()
    .expect("swiyu mode must not accept a scheme the profile does not allow");

    let_assert!(InitializationError::InvalidParamValue { key, .. } = error);
    assert_eq!(key, "OPENID4VCI_FINAL1.urlScheme");
}

#[tokio::test]
async fn test_can_handle_issuance_rejects_offer_by_reference_in_swiyu_mode() {
    let mut params = test_params("openid-credential-offer");
    params["swiyuMode"] = json!(true);

    // the metadata cache without expectations panics on use: an offer by reference is ruled out
    // for swiyu without looking up the issuer
    let protocol = setup_protocol(TestInputs {
        params: Some(params),
        ..Default::default()
    });

    assert!(
        !protocol
            .holder_can_handle(
                &"openid-credential-offer://?credential_offer_uri=http%3A%2F%2Fissuer.url%2Foffer"
                    .parse()
                    .unwrap()
            )
            .await
    );
}

#[tokio::test]
async fn test_handle_invitation_requires_signed_metadata_when_trust_mandatory() {
    // no "application/json" fallback expected, signed metadata is required
    let mut metadata_cache = MockOpenIDMetadataFetcher::new();
    metadata_cache
        .expect_get()
        .with(
            eq("http://issuer.url/.well-known/openid-credential-issuer/issuer"),
            eq("application/jwt"),
            eq(false),
        )
        .once()
        .returning(|_, _, _| {
            Err(serde_json::from_slice::<Value>(b"not a jwt")
                .unwrap_err()
                .into())
        });

    let protocol = setup_protocol(TestInputs {
        metadata_cache,
        ..Default::default()
    });

    let organisation = Organisation {
        configuration: OrganisationConfiguration {
            enforce_ecosystem_as_holder: true,
            ..Default::default()
        },
        ..dummy_organisation(None)
    };

    protocol
        .holder_handle_invitation(unsigned_metadata_offer_url(), organisation, None)
        .await
        .unwrap_err();
}

#[tokio::test]
async fn test_handle_invitation_signed_metadata() {
    let mut client = MockHttpClient::new();

    let credential_offer = json!({
        "credential_issuer": "http://issuer.url",
        "credential_configuration_ids" : ["doctype"],
        "grants": {
            "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": "c322aa7f-9803-410d-b891-939b279fb965" }
        }
    });

    client
        .expect_get()
        .with(eq("http://issuer.url/offer"))
        .once()
        .return_once(|url| {
            let mut client = MockHttpClient::new();
            client
                .expect_send()
                .once()
                .return_once(move |url, body, headers, method, timeout| {
                    Ok(Response {
                        body: credential_offer.to_string().as_bytes().to_vec(),
                        headers: Default::default(),
                        status: StatusCode(200),
                        request: Request {
                            body,
                            headers: headers.unwrap_or_default(),
                            method,
                            url: url.to_string(),
                            timeout,
                        },
                    })
                });

            RequestBuilder::new(
                Arc::new(client),
                crate::proto::http_client::Method::Get,
                url,
            )
        });

    let mut metadata_cache = MockOpenIDMetadataFetcher::new();

    let access_certificate = "MIIDDDCCArKgAwIBAgIUG8SguUrbgpJUvd6v+07Sp8utLfQwCgYIKoZIzj0EAwIwXDEeMBwGA1UEAwwVUElEIElzc3VlciBDQSAtIFVUIDAyMS0wKwYDVQQKDCRFVURJIFdhbGxldCBSZWZlcmVuY2UgSW1wbGVtZW50YXRpb24xCzAJBgNVBAYTAlVUMB4XDTI1MDQxMDA2NDU1OFoXDTI3MDQxMDA2NDU1N1owVzEdMBsGA1UEAwwURVVESSBSZW1vdGUgVmVyaWZpZXIxCjAIBgNVBAUTATExHTAbBgNVBAoMFEVVREkgUmVtb3RlIFZlcmlmaWVyMQswCQYDVQQGEwJVVDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABOciV42mIT8nQMAN8kW9CHNUTYwkieem5hl1QsLf62kEbbZh6wul5iL28g/A3ZqcTX9XoLnw/nvJ8/HRp3+95eKjggFVMIIBUTAMBgNVHRMBAf8EAjAAMB8GA1UdIwQYMBaAFGLHlEcovQ+iFiCnmsJJlETxAdPHMDkGA1UdEQQyMDCBEm5vLXJlcGx5QGV1ZGl3LmRldoIadmVyaWZpZXItYmFja2VuZC5ldWRpdy5kZXYwEgYDVR0lBAswCQYHKIGMXQUBBjBDBgNVHR8EPDA6MDigNqA0hjJodHRwczovL3ByZXByb2QucGtpLmV1ZGl3LmRldi9jcmwvcGlkX0NBX1VUXzAyLmNybDAdBgNVHQ4EFgQUgAh9KsoYXYK8jndUbFQEtfDsHjYwDgYDVR0PAQH/BAQDAgeAMF0GA1UdEgRWMFSGUmh0dHBzOi8vZ2l0aHViLmNvbS9ldS1kaWdpdGFsLWlkZW50aXR5LXdhbGxldC9hcmNoaXRlY3R1cmUtYW5kLXJlZmVyZW5jZS1mcmFtZXdvcmswCgYIKoZIzj0EAwIDSAAwRQIgDFCgyEjGnJS25n/FfdP7HX0elz7C2q4uUQ/7Zcrl0QYCIQC/rrJpQ5sF1O4aiHejIPPLuO3JjdrLJPZSA+FQH+eIrA==";
    let registration_certificate = "registration-certificate";
    let jwt = {
        let header = json!({
            "typ": "openidvci-issuer-metadata+jwt",
            "alg" : "ES256",
            "x5c": [access_certificate]
        });
        let payload = json!({
            "credential_endpoint": "http://issuer.url/credential",
            "credential_issuer": "http://issuer.url",
            "nonce_endpoint": "http://issuer.url/nonce",
            "display": [{
                "name": "Issuer",
                "logo": { "uri": "data:image/png;base64,aXNzdWVy" }
            }],
            "credential_configurations_supported": {
                "doctype": {
                    "format": "mso_mdoc",
                    "doctype": "doctype",
                    "credential_metadata": {
                        "display": [{
                            "name": "Document",
                            "logo": { "uri": "data:image/png;base64,ZG9jdW1lbnQ=" }
                        }]
                    },
                    "disclosure_policy": {
                        "id": "policy-id",
                        "policy": "none",
                        "url": "https://policy.url"
                    }
                }
            },
            "issuer_info": [{
                "format": "registration_cert",
                "data": registration_certificate
            }]
        });

        let header =
            Base64UrlSafeNoPadding::encode_to_string(header.to_string().as_bytes()).unwrap();
        let payload =
            Base64UrlSafeNoPadding::encode_to_string(payload.to_string().as_bytes()).unwrap();
        format!("{header}.{payload}.c2lnbmF0dXJl")
    };

    metadata_cache
        .expect_get()
        .with(
            eq("http://issuer.url/.well-known/openid-credential-issuer"),
            eq("application/jwt"),
            eq(false),
        )
        .once()
        .return_once(move |_, _, _| Ok(jwt.as_bytes().to_vec()));

    metadata_cache
        .expect_get()
        .with(
            eq("http://issuer.url/.well-known/oauth-authorization-server"),
            eq("application/json"),
            eq(false),
        )
        .once()
        .return_once(|_, _, _| {
            Ok(json!({
                "authorization_endpoint": "http://issuer.url/authorize",
                "grant_types_supported": [
                    "urn:ietf:params:oauth:grant-type:pre-authorized_code"
                ],
                "id_token_signing_alg_values_supported": [],
                "issuer": "http://issuer.url",
                "jwks_uri": "http://issuer.url/jwks",
                "token_endpoint": "http://issuer.url/token",
                "response_types_supported": [
                    "token"
                ],
                "subject_types_supported": [
                    "public"
                ]
            })
            .to_string()
            .as_bytes()
            .to_vec())
        });

    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_key_algorithm_from_jose_alg()
        .with(eq("ES256"))
        .once()
        .return_once(|_| {
            let mut key_algorithm = MockKeyAlgorithm::new();
            key_algorithm
                .expect_algorithm_type()
                .once()
                .return_const(KeyAlgorithmType::Ecdsa);
            Some((KeyAlgorithmType::Ecdsa, Arc::new(key_algorithm)))
        });

    let mut certificate_validator = MockCertificateValidator::new();
    certificate_validator
        .expect_parse_pem_chain()
        .once()
        .return_once(|_, _| {
            let mut signature_handle = MockSignaturePublicKeyHandle::new();
            signature_handle
                .expect_verify()
                .once()
                .return_once(|_, _| Ok(()));

            Ok(ParsedCertificate {
                attributes: CertificateX509AttributesDTO {
                    serial_number: "test".to_string(),
                    not_before: crate::clock::now_utc(),
                    not_after: crate::clock::now_utc(),
                    issuer: "Test Issuer".to_string(),
                    subject: "Test Subject".to_string(),
                    fingerprint: "test".to_string(),
                    extensions: vec![],
                },
                subject_common_name: Some("Test".to_string()),
                subject_key_identifier: None,
                public_key: KeyHandle::SignatureOnly(SignatureKeyHandle::PublicKeyOnly(Arc::new(
                    signature_handle,
                ))),
            })
        });

    let mut interaction_repository = MockInteractionRepository::default();
    interaction_repository
        .expect_create_interaction()
        .withf(move |interaction| {
            let data: HolderInteractionData =
                serde_json::from_slice(interaction.data.as_ref().unwrap()).unwrap();

            // display data is taken from the current metadata when accepting
            assert!(data.issuer_metadata.display.is_none());
            assert!(
                data.issuer_metadata.credential_configurations_supported[0]
                    .credential_metadata
                    .is_none()
            );
            assert_eq!(
                data.issuer_metadata.credential_configurations_supported[0]
                    .disclosure_policy
                    .clone()
                    .unwrap(),
                DisclosurePolicy {
                    id: "policy-id".to_string(),
                    policy: PolicyType::None,
                    description: None,
                    url: Some("https://policy.url".to_string()),
                }
            );
            true
        })
        .once()
        .return_once(|_| Ok(InteractionId::new()));

    let protocol = setup_protocol(TestInputs {
        metadata_cache,
        key_algorithm_provider,
        certificate_validator,
        interaction_repository,
        client: Some(client),
        params: Some(test_params("openid-credential-offer")),
        ..Default::default()
    });

    let url = Url::parse(
        "openid-credential-offer://?credential_offer_uri=http%3A%2F%2Fissuer.url%2Foffer",
    )
    .unwrap();
    let result = protocol
        .holder_handle_invitation(url, dummy_organisation(None), None)
        .await
        .unwrap();

    assert2::assert!(
        let InvitationResponseEnum::Credential {..} = result
    );
}

#[tokio::test]
async fn test_handle_invitation_rejects_unsigned_metadata_of_other_issuer() {
    let mut metadata_cache = MockOpenIDMetadataFetcher::new();
    metadata_cache
        .expect_get()
        .with(
            eq("http://issuer.url/.well-known/openid-credential-issuer/issuer"),
            eq("application/jwt"),
            eq(false),
        )
        .once()
        .returning(|_, _, _| {
            Err(serde_json::from_slice::<Value>(b"not a jwt")
                .unwrap_err()
                .into())
        });

    let other_issuer_metadata = json!({
        "credential_endpoint": "http://other.url/issuer/credential",
        "credential_issuer": "http://other.url/issuer",
        "credential_configurations_supported": {}
    });

    metadata_cache
        .expect_get()
        .with(
            eq("http://issuer.url/.well-known/openid-credential-issuer/issuer"),
            eq("application/json"),
            eq(false),
        )
        .once()
        .returning(move |_, _, _| Ok(other_issuer_metadata.to_string().into_bytes()));

    // rejected before the authorization server metadata is fetched or an interaction is created
    let protocol = setup_protocol(TestInputs {
        metadata_cache,
        ..Default::default()
    });

    let result = protocol
        .holder_handle_invitation(
            unsigned_metadata_offer_url(),
            dummy_organisation(None),
            None,
        )
        .await;
    assert_matches!(result, Err(IssuanceProtocolError::InvalidRequest(_)));
}

#[tokio::test]
async fn test_handle_invitation_rejects_signed_metadata_of_other_issuer() {
    let other_issuer_metadata = json!({
        "credential_endpoint": "http://other.url/issuer/credential",
        "credential_issuer": "http://other.url/issuer",
        "credential_configurations_supported": {}
    });

    let jwt = {
        let header = json!({
            "typ": "openidvci-issuer-metadata+jwt",
            "alg": "ES256",
            "x5c": ["Y2VydGlmaWNhdGU="]
        });
        let header =
            Base64UrlSafeNoPadding::encode_to_string(header.to_string().as_bytes()).unwrap();
        let payload =
            Base64UrlSafeNoPadding::encode_to_string(other_issuer_metadata.to_string().as_bytes())
                .unwrap();
        format!("{header}.{payload}.c2lnbmF0dXJl")
    };

    let mut metadata_cache = MockOpenIDMetadataFetcher::new();
    metadata_cache
        .expect_get()
        .with(
            eq("http://issuer.url/.well-known/openid-credential-issuer/issuer"),
            eq("application/jwt"),
            eq(false),
        )
        .once()
        .return_once(move |_, _, _| Ok(jwt.into_bytes()));

    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_key_algorithm_from_jose_alg()
        .with(eq("ES256"))
        .once()
        .return_once(|_| {
            let mut key_algorithm = MockKeyAlgorithm::new();
            key_algorithm
                .expect_algorithm_type()
                .once()
                .return_const(KeyAlgorithmType::Ecdsa);
            Some((KeyAlgorithmType::Ecdsa, Arc::new(key_algorithm)))
        });

    // the signature of the metadata verifies against the key the JWT names
    let mut certificate_validator = MockCertificateValidator::new();
    certificate_validator
        .expect_parse_pem_chain()
        .once()
        .return_once(|_, _| {
            let mut signature_handle = MockSignaturePublicKeyHandle::new();
            signature_handle
                .expect_verify()
                .once()
                .return_once(|_, _| Ok(()));

            Ok(ParsedCertificate {
                attributes: CertificateX509AttributesDTO {
                    serial_number: "test".to_string(),
                    not_before: crate::clock::now_utc(),
                    not_after: crate::clock::now_utc(),
                    issuer: "Test Issuer".to_string(),
                    subject: "Test Subject".to_string(),
                    fingerprint: "test".to_string(),
                    extensions: vec![],
                },
                subject_common_name: Some("Test".to_string()),
                subject_key_identifier: None,
                public_key: KeyHandle::SignatureOnly(SignatureKeyHandle::PublicKeyOnly(Arc::new(
                    signature_handle,
                ))),
            })
        });

    // rejected before the authorization server metadata is fetched or an interaction is created
    let protocol = setup_protocol(TestInputs {
        metadata_cache,
        key_algorithm_provider,
        certificate_validator,
        ..Default::default()
    });

    let result = protocol
        .holder_handle_invitation(
            unsigned_metadata_offer_url(),
            dummy_organisation(None),
            None,
        )
        .await;
    assert_matches!(result, Err(IssuanceProtocolError::InvalidRequest(_)));
}

#[tokio::test]
async fn test_continue_issuance_with_scope_success() {
    inner_continue_issuance_test(true, false, None).await;
}

#[tokio::test]
async fn test_continue_issuance_with_credential_configuration_ids_success() {
    inner_continue_issuance_test(false, true, None).await;
}

#[tokio::test]
async fn test_continue_issuance_with_scope_and_credential_configuration_ids_success() {
    inner_continue_issuance_test(true, true, None).await;
}

#[tokio::test]
async fn test_continue_issuance_reuses_authorization_dpop_key() {
    inner_continue_issuance_test(true, false, Some(KeyId::new())).await;
}

async fn inner_continue_issuance_test(
    with_scope: bool,
    with_credential_configuration_ids: bool,
    dpop_key: Option<KeyId>,
) {
    let credential = generic_credential_did();

    let credential_schema_id = credential.common().schema.id();
    let credential_issuer =
        format!("http://issuer/ssi/openid4vci/final-1.0/{credential_schema_id}");

    let mut metadata_cache = MockOpenIDMetadataFetcher::new();

    metadata_cache
        .expect_get()
        .with(eq(format!("http://issuer/.well-known/oauth-authorization-server/ssi/openid4vci/final-1.0/{credential_schema_id}")),
    eq("application/json"),eq(false))
        .once()
        .returning({
            let credential_issuer = credential_issuer.clone();
            move |_,_,_| {
                Ok(json!({
                    "authorization_endpoint": format!("{credential_issuer}/authorize"),
                    "grant_types_supported": [
                        "urn:ietf:params:oauth:grant-type:pre-authorized_code"
                    ],
                    "id_token_signing_alg_values_supported": [],
                    "issuer": credential_issuer,
                    "jwks_uri": format!("{credential_issuer}/jwks"),
                    "response_types_supported": [
                        "token"
                    ],
                    "subject_types_supported": [
                        "public"
                    ],
                    "token_endpoint": format!("{credential_issuer}/token")
                })
                .to_string()
                .into_bytes())
            }
        });

    // signed metadata not supported
    metadata_cache
        .expect_get()
        .with(always(), eq("application/jwt"), eq(false))
        .returning(|_, _, _| {
            Err(crate::proto::http_client::Error::Timeout
                .error_while("test")
                .into())
        });
    metadata_cache
        .expect_get()
        .with(eq(format!(
            "http://issuer/.well-known/openid-credential-issuer/ssi/openid4vci/final-1.0/{credential_schema_id}"
        )),
        eq("application/json"),eq(false))
        .once()
        .returning({
            let credential_issuer = credential_issuer.clone();
            move |_,_,_| {
                Ok(json!({
                    "credential_endpoint": format!("{credential_issuer}/credential"),
                    "credential_issuer": credential_issuer,
                    "nonce_endpoint": format!("{credential_issuer}/nonce"),
                    "credential_configurations_supported": {
                        credential_schema_id.to_string(): {
                            "credential_definition": {
                                "type": [
                                    "VerifiableCredential"
                                ],
                                "credentialSubject" : {
                                    "address": {
                                        "value_type": "STRING",
                                    }
                                }
                            },
                            "format": "vc+sd-jwt",
                            "scope": "testScope",
                        }
                  }
                })
                .to_string()
                .into_bytes())
            }
        });

    let capture_interaction_id = Arc::new(Mutex::new(None));
    let mut interaction_repository = MockInteractionRepository::new();
    interaction_repository
        .expect_create_interaction()
        .times(1)
        .returning({
            let capture_interaction_id = capture_interaction_id.clone();
            move |i: Interaction| {
                // the authorization code can only be redeemed with the key it is bound to
                assert_eq!(i.dpop_key.as_ref().map(Related::id), dpop_key);
                let mut guard = capture_interaction_id.lock().unwrap();
                *guard = Some(i.id);
                Ok(i.id)
            }
        });

    // no new DPoP key is generated
    let mut key_repository = MockKeyRepository::new();
    key_repository.expect_create_key().never();

    let protocol = setup_protocol(TestInputs {
        metadata_cache,
        interaction_repository,
        key_repository,
        ..Default::default()
    });

    // when

    let scope = if with_scope {
        vec!["testScope".to_string()]
    } else {
        Vec::new()
    };

    let credential_configuration_ids = if with_credential_configuration_ids {
        vec![credential_schema_id.to_string()]
    } else {
        Vec::new()
    };

    let result = protocol
        .holder_continue_issuance(
            ContinueIssuanceDTO {
                credential_issuer,
                authorization_code: "authorization_code".to_string(),
                client_id: "testClientId".to_string(),
                redirect_uri: None,
                scope,
                credential_configuration_ids,
                code_verifier: None,
                authorization_server: None,
            },
            dummy_organisation(None),
            dpop_key,
        )
        .await
        .unwrap();

    assert_eq!(
        capture_interaction_id.lock().unwrap().unwrap(),
        result.interaction_id
    );
}

fn dpop_authorization_server_metadata(
    dpop_signing_alg_values_supported: Option<Vec<&str>>,
) -> AuthorizationServerMetadata {
    serde_json::from_value(json!({
        "issuer": "https://authorization.server",
        "authorization_endpoint": "https://authorization.server/authorize",
        "dpop_signing_alg_values_supported": dpop_signing_alg_values_supported,
    }))
    .unwrap()
}

#[tokio::test]
async fn test_holder_prepare_authorization_dpop_key() {
    // given
    let mut key_provider = MockKeyProvider::new();
    key_provider
        .expect_get_key_storage()
        .once()
        .with(eq(KeyStorageId::from("INTERNAL")))
        .returning(|_| {
            let mut storage = MockKeyStorage::new();
            storage.expect_generate().once().returning(|_, _, _| {
                Ok(StorageGeneratedKey {
                    public_key: vec![1, 2, 3],
                    key_reference: Some(vec![]),
                })
            });
            Ok(Arc::new(storage))
        });

    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_key_algorithm_from_jose_alg()
        .with(eq("ES256"))
        .returning(|_| Some((KeyAlgorithmType::Ecdsa, Arc::new(MockKeyAlgorithm::new()))));
    key_algorithm_provider
        .expect_reconstruct_key()
        .once()
        .withf(|algorithm, public_key, _, _| {
            *algorithm == KeyAlgorithmType::Ecdsa && public_key == [1, 2, 3]
        })
        .returning(|_, _, _, _| {
            let mut key_handle = MockSignaturePublicKeyHandle::default();
            key_handle.expect_as_jwk().return_once(|| {
                Ok(PublicJwk::Ec(PublicJwkEc {
                    alg: None,
                    r#use: None,
                    kid: None,
                    crv: "P-256".to_string(),
                    x: "igrFmi0whuihKnj9R3Om1SoMph72wUGeFaBbzG2vzns".to_owned(),
                    y: Some("efsX5b10x8yjyrj4ny3pGfLcY7Xby1KzgqOdqnsrJIM".to_owned()),
                }))
            });
            Ok(KeyHandle::SignatureOnly(SignatureKeyHandle::PublicKeyOnly(
                Arc::new(key_handle),
            )))
        });

    let mut key_repository = MockKeyRepository::new();
    key_repository
        .expect_create_key()
        .once()
        .returning(|key| Ok(key.id));

    let mut params = test_params("openid-credential-offer");
    params["holder"]["dpopKeyStorage"] = json!("INTERNAL");
    let protocol = setup_protocol(TestInputs {
        key_provider,
        key_algorithm_provider,
        key_repository,
        params: Some(params),
        ..Default::default()
    });

    // when
    let result = protocol
        .holder_prepare_authorization_dpop_key(
            &dummy_organisation(None),
            &dpop_authorization_server_metadata(Some(vec!["ES256"])),
        )
        .await
        .unwrap()
        .unwrap();

    // then
    assert_eq!(result.key.storage_id().unwrap().as_str(), "INTERNAL");
    assert_eq!(result.key.key_type, "ECDSA");
    assert!(result.key.autogenerated);
    // RFC 7638 JWK SHA-256 thumbprint of the key
    assert_eq!(result.jkt, "u7vrjwUEqr4_WVk1nfCx7nhirx2CrSvP9yUbAN4FNiQ");
}

#[tokio::test]
async fn test_holder_prepare_authorization_dpop_key_without_dpop_support() {
    // given
    let mut key_repository = MockKeyRepository::new();
    key_repository.expect_create_key().never();

    let mut params = test_params("openid-credential-offer");
    params["holder"]["dpopKeyStorage"] = json!("INTERNAL");
    let protocol = setup_protocol(TestInputs {
        key_repository,
        params: Some(params),
        ..Default::default()
    });

    // when
    let result = protocol
        .holder_prepare_authorization_dpop_key(
            &dummy_organisation(None),
            &dpop_authorization_server_metadata(None),
        )
        .await
        .unwrap();

    // then
    assert!(result.is_none());
}

#[tokio::test]
async fn test_can_handle_issuance_success_with_custom_url_scheme() {
    let url_scheme = "my-custom-scheme";

    let protocol = setup_protocol(TestInputs {
        params: Some(test_params(url_scheme)),
        ..Default::default()
    });

    let test_url = format!(
        "{url_scheme}://?credential_offer_uri=http%3A%2F%2Fissuer.com%2Fssi%2Foidc-issuer%2Fv1%2Fc322aa7f-9803-410d-b891-939b279fb965%2Foffer%2Fc322aa7f-9803-410d-b891-939b279fb965",
    );
    assert!(protocol.holder_can_handle(&test_url.parse().unwrap()).await)
}

#[tokio::test]
async fn test_can_handle_issuance_fail_with_custom_url_scheme() {
    let url_scheme = "my-custom-scheme";
    let other_url_scheme = "my-different-scheme";

    let protocol = setup_protocol(TestInputs {
        params: Some(test_params(url_scheme)),
        ..Default::default()
    });

    let test_url = format!(
        "{other_url_scheme}://?credential_offer_uri=http%3A%2F%2Fbase_url%2Fssi%2Foidc-issuer%2Fv1%2Fc322aa7f-9803-410d-b891-939b279fb965%2Foffer%2Fc322aa7f-9803-410d-b891-939b279fb965"
    );
    assert!(!protocol.holder_can_handle(&test_url.parse().unwrap()).await)
}

#[tokio::test]
async fn test_generate_share_credentials_custom_scheme() {
    let mut credential = generic_credential_did();
    credential.common_mut().interaction = None;

    let url_scheme = "my-custom-scheme";
    let protocol = setup_protocol(TestInputs {
        params: Some(test_params(url_scheme)),
        ..Default::default()
    });

    let result = protocol.issuer_share_credential(&credential).await.unwrap();
    assert!(result.url.starts_with(url_scheme));
}

#[tokio::test]
async fn test_holder_accept_credential_fails_without_wallet_unit_id_when_key_attestation_required()
{
    let credential = generic_credential_did();

    let mut proof_types = IndexMap::new();
    proof_types.insert(
        "jwt".to_string(),
        ProofTypeSupported {
            proof_signing_alg_values_supported: vec!["ES256".to_string()],
            key_attestations_required: Some(KeyAttestationsRequired {
                key_storage: vec![SecurityLevel::Basic.into()],
                user_authentication: vec![],
                preferred_key_storage_status_period: None,
            }),
        },
    );

    let interaction_data = HolderInteractionData::from(TestHolderInteractionData {
        credential_configurations: vec![TestHolderCredentialConfiguration {
            credential_configuration_id: credential
                .common()
                .schema
                .as_ref()
                .await
                .unwrap()
                .single_format()
                .await
                .ecosystem_schema_id,
            format: "jwt_vc_json".to_string(),
            proof_types_supported: Some(proof_types),
            ..Default::default()
        }],
        ..TestHolderInteractionData::mock_issuer("http://issuer")
    });

    let interaction = Interaction {
        dpop_key: None,
        client_attestation_key: None,
        id: Uuid::from_str("c322aa7f-9803-410d-b891-939b279fb965")
            .unwrap()
            .into(),
        created_date: get_dummy_date(),
        last_modified: get_dummy_date(),
        data: Some(serde_json::to_vec(&interaction_data).unwrap()),
        organisation: credential
            .common()
            .schema
            .as_ref()
            .await
            .unwrap()
            .organisation
            .to_owned(),
        interaction_type: InteractionType::Issuance,
        expires_at: None,
        ecosystem: None,
        ecosystem_data: Default::default(),
    };

    let mut key_security_level_provider = MockKeySecurityLevelProvider::new();
    key_security_level_provider
        .expect_get_from_type()
        .returning(|_| {
            let mut security = MockKeySecurityLevel::new();
            security
                .expect_get_key_storages()
                .return_const(vec!["INTERNAL".into()]);
            security.expect_get_priority().return_const(0u64);
            security
                .expect_get_capabilities()
                .returning(|| KeySecurityLevelCapabilities {
                    openid_security_level: vec![SecurityLevel::Basic],
                });
            Ok(Arc::new(security))
        });

    let mut holder_wallet_unit_repository = MockInstanceRepository::new();
    holder_wallet_unit_repository
        .expect_get_by_role()
        .once()
        .return_once(|_, _| Ok(None));

    let openid_provider = setup_protocol(TestInputs {
        metadata_cache: issuer_metadata_cache(&interaction),
        key_security_level_provider,
        holder_wallet_unit_repository,
        config: dummy_config(),
        ..Default::default()
    });

    let key = Key {
        storage: Some(KeyStorage {
            id: "INTERNAL".into(),
            key_reference: None,
        }),
        ..dummy_key()
    };
    let configuration_ids = configuration_ids(&interaction);
    let result = openid_provider
        .holder_accept_credential(
            interaction,
            Some(HolderBindingInput {
                identifier: Identifier {
                    data: IdentifierData::Key(Related::from(key.clone())),
                    ..dummy_identifier()
                },
                key,
            }),
            None,
            configuration_ids,
        )
        .await;

    let err = result.unwrap_err();
    assert!(
        err.to_string()
            .contains("key storage attestation requires active holder wallet unit id"),
    );
}

/// Accepting takes the display data from the current issuer metadata, without it the offer is not
/// accepted and the grant is not redeemed.
#[rstest::rstest]
#[case::metadata_unavailable(false, "fetching issuer metadata")]
#[case::configuration_no_longer_offered(true, "is no longer offered by the issuer")]
#[tokio::test]
async fn test_holder_accept_credential_fails_without_current_issuer_metadata(
    #[case] metadata_available: bool,
    #[case] expected_error: &str,
) {
    let mock_server = MockServer::start().await;
    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&mock_server)
        .await;

    let credential = generic_credential_did();
    let interaction_data = HolderInteractionData::from(TestHolderInteractionData {
        credential_configurations: vec![TestHolderCredentialConfiguration {
            credential_configuration_id: "configuration".to_string(),
            format: "jwt_vc_json".to_string(),
            ..Default::default()
        }],
        ..TestHolderInteractionData::mock_issuer(&mock_server.uri())
    });
    let interaction = interaction_for(&credential, &interaction_data).await;

    let mut current_metadata = interaction_data.issuer_metadata.clone();
    current_metadata.credential_configurations_supported.clear();
    let current_metadata = serde_json::to_vec(&current_metadata).unwrap();
    let mut metadata_cache = MockOpenIDMetadataFetcher::new();
    metadata_cache
        .expect_get()
        .returning(move |_, media_type, _| match media_type {
            "application/json" if metadata_available => Ok(current_metadata.clone()),
            _ => Err(crate::proto::http_client::Error::Timeout
                .error_while("test")
                .into()),
        });
    let openid_provider = setup_protocol(TestInputs {
        metadata_cache,
        config: dummy_config(),
        ..Default::default()
    });

    let configuration_ids = configuration_ids(&interaction);
    let result = openid_provider
        .holder_accept_credential(
            interaction,
            Some(holder_binding_input(dummy_key())),
            None,
            configuration_ids,
        )
        .await;

    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains(expected_error), "{error}");
}

#[tokio::test]
async fn test_holder_accept_credential_succeeds_with_wallet_unit_id_when_key_attestation_required()
{
    let mock_server = MockServer::start().await;
    let mut formatter_provider = MockCredentialFormatterProvider::default();
    let mut key_provider = MockKeyProvider::default();

    let mut credential_schema_repository = MockCredentialSchemaRepository::default();
    let mut interaction_repository = MockInteractionRepository::default();

    let key = Key {
        storage: Some(KeyStorage {
            id: "INTERNAL".into(),
            key_reference: None,
        }),
        ..dummy_key()
    };
    let mut credential = generic_credential_did_with_holder_identifier();
    credential
        .issuer_credential_mut()
        .unwrap()
        .data
        .holder_identifier
        .as_mut()
        .unwrap()
        .as_mut()
        .await
        .unwrap()
        .data = IdentifierData::Key(Related::from(key.clone()));

    let mut proof_types = IndexMap::new();
    proof_types.insert(
        "jwt".to_string(),
        ProofTypeSupported {
            proof_signing_alg_values_supported: vec!["ES256".to_string()],
            key_attestations_required: Some(KeyAttestationsRequired {
                key_storage: vec![SecurityLevel::Basic.into()],
                user_authentication: vec![],
                preferred_key_storage_status_period: None,
            }),
        },
    );

    let interaction_data = HolderInteractionData::from(TestHolderInteractionData {
        notification_endpoint: Some(format!("{}/notification", mock_server.uri())),
        credential_configurations: vec![TestHolderCredentialConfiguration {
            credential_configuration_id: credential
                .common()
                .schema
                .as_ref()
                .await
                .unwrap()
                .single_format()
                .await
                .ecosystem_schema_id,
            format: "jwt_vc_json".to_string(),
            cryptographic_binding_methods_supported: Some(vec!["jwk".to_string()]),
            proof_types_supported: Some(proof_types),
            ..Default::default()
        }],
        ..TestHolderInteractionData::mock_issuer(&mock_server.uri())
    });

    let interaction = Interaction {
        dpop_key: None,
        client_attestation_key: None,
        id: Uuid::from_str("c322aa7f-9803-410d-b891-939b279fb965")
            .unwrap()
            .into(),
        created_date: get_dummy_date(),
        last_modified: get_dummy_date(),
        data: Some(serde_json::to_vec(&interaction_data).unwrap()),
        organisation: credential
            .common()
            .schema
            .as_ref()
            .await
            .unwrap()
            .organisation
            .to_owned(),
        interaction_type: InteractionType::Issuance,
        expires_at: None,
        ecosystem: None,
        ecosystem_data: Default::default(),
    };

    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "access_token": "321",
                "token_type": "Bearer",
                "expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
                "refresh_token": "321",
                "refresh_token_expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
            }
        )))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/nonce"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "c_nonce": "123"
            }
        )))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/credential"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            {
                "credentials": [{"credential": "credential"}],
                "notification_id": "notification_id"
            }
        )))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/notification"))
        .and(body_json(json!({
            "notification_id": "notification_id",
            "event": "credential_accepted"
        })))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&mock_server)
        .await;

    let mut formatter = MockCredentialFormatter::new();
    formatter
        .expect_get_leeway()
        .return_const(Duration::seconds(1000));
    formatter.expect_parse_credential().returning({
        let clone = credential.clone();
        move |_, _, _| {
            Ok(crate::service::test_utilities::parsed_credential(
                clone.clone(),
            ))
        }
    });

    let formatter = Arc::new(formatter);
    let formatter_clone = formatter.clone();
    formatter_provider
        .expect_get_credential_formatter()
        .with(eq(CredentialFormat::from("JWT")))
        .returning(move |_| Ok(formatter_clone.clone()));

    let schema = credential
        .common()
        .schema
        .as_ref()
        .await
        .unwrap()
        .to_owned();
    credential_schema_repository
        .expect_get_credential_schema_list()
        .once()
        .returning(move |_| Ok(credential_schema_list(Some(schema.clone()))));

    interaction_repository
        .expect_update_interaction()
        .once()
        .returning(move |_, _| Ok(()));

    key_provider
        .expect_get_signature_provider()
        .returning(move |_, _| {
            let mut mock_signature_provider = MockSignatureProvider::new();
            mock_signature_provider
                .expect_jose_alg()
                .returning(|| Ok("EdDSA".to_string()));

            mock_signature_provider
                .expect_get_key_id()
                .returning(|| Some("key-id".to_string()));

            mock_signature_provider
                .expect_sign()
                .returning(|_| Ok(vec![0; 32]));

            Ok(Box::new(mock_signature_provider))
        });

    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_reconstruct_key()
        .returning(|_, _, _, _| {
            let mut key_handle = MockSignaturePublicKeyHandle::default();
            key_handle.expect_as_jwk().return_once(|| {
                Ok(PublicJwk::Ec(PublicJwkEc {
                    alg: None,
                    r#use: None,
                    kid: None,
                    crv: "P-256".to_string(),
                    x: "igrFmi0whuihKnj9R3Om1SoMph72wUGeFaBbzG2vzns".to_owned(),
                    y: Some("efsX5b10x8yjyrj4ny3pGfLcY7Xby1KzgqOdqnsrJIM".to_owned()),
                }))
            });

            Ok(KeyHandle::SignatureOnly(SignatureKeyHandle::PublicKeyOnly(
                Arc::new(key_handle),
            )))
        });

    let mut key_security_level_provider = MockKeySecurityLevelProvider::new();
    key_security_level_provider
        .expect_get_from_type()
        .returning(|_| {
            let mut security = MockKeySecurityLevel::new();
            security
                .expect_get_key_storages()
                .return_const(vec!["INTERNAL".into()]);
            security.expect_get_priority().return_const(0u64);
            security
                .expect_get_capabilities()
                .returning(|| KeySecurityLevelCapabilities {
                    openid_security_level: vec![SecurityLevel::Basic],
                });
            Ok(Arc::new(security))
        });

    let mut holder_wallet_unit_repository = MockInstanceRepository::new();
    holder_wallet_unit_repository
        .expect_get_by_role()
        .with(eq(InstanceRole::Wallet), always())
        .once()
        .return_once(|_, _| {
            Ok(Some(Instance {
                id: InstanceId::new(),
                created_date: get_dummy_date(),
                last_modified: get_dummy_date(),
                provider_type: WalletProviderType::ProcivisOne,
                role: InstanceRole::Wallet,
                provider_name: "provider".to_string(),
                provider_url: "provider.url".to_string(),
                provider_instance_id: ManagedInstanceId::new(),
                status: InstanceStatus::Active,
                organisation: dummy_organisation(None).into(),
                authentication_key: None,
                wallet_attestations: Default::default(),
                nonce: None,
                user_nonce: None,
            }))
        });

    let mut holder_wallet_unit_proto = MockHolderWalletUnitProto::new();
    holder_wallet_unit_proto
        .expect_issue_wallet_attestations()
        .once()
        .returning(|_, _| {
            Ok(IssuedWalletUnitAttestations {
                provider_response: IssueWalletUnitAttestationResponseDTO {
                    wia: vec![],
                    wua: vec!["wua_attestation_jwt".to_string()],
                },
            })
        });
    holder_wallet_unit_proto
        .expect_check_attestation_status()
        .once()
        .with(
            eq("wua_attestation_jwt"),
            eq(AttestationType::KeyAttestation),
        )
        .returning(|_, _| {
            Ok(AttestationCheckResult {
                status: StatusCheckResult::Active,
                expiration_date: None,
            })
        });

    let mut wallet_attestation_repository = MockWalletAttestationRepository::new();
    wallet_attestation_repository
        .expect_create()
        .once()
        .returning(|attestation| Ok(attestation.id));

    let identifier = dummy_identifier();
    let mut identifier_creator = MockIdentifierCreator::new();
    identifier_creator
        .expect_get_or_create_remote_identifier()
        .once()
        .with(
            always(),
            always(),
            eq(IdentifierName::PrefixForId(
                IdentifierRole::Issuer.to_string(),
            )),
            eq(true),
            always(),
            always(),
        )
        .return_once({
            let identifier = identifier.clone();
            move |_, _, _, _, _, _| Ok((identifier, RemoteIdentifierRelation::Key(dummy_key())))
        });

    let openid_provider = setup_protocol(TestInputs {
        metadata_cache: issuer_metadata_cache(&interaction),
        formatter_provider,
        key_provider,
        key_algorithm_provider,
        identifier_creator,
        key_security_level_provider,
        holder_wallet_unit_proto,
        credential_schema_repository,
        holder_wallet_unit_repository,
        interaction_repository,
        wallet_attestation_repository,
        config: dummy_config(),
        ..Default::default()
    });

    let configuration_ids = configuration_ids(&interaction);
    let issuer_response = openid_provider
        .holder_accept_credential(
            interaction,
            Some(HolderBindingInput {
                identifier: Identifier {
                    data: IdentifierData::Key(Related::from(key.clone())),
                    ..dummy_identifier()
                },
                key,
            }),
            None,
            configuration_ids,
        )
        .await
        .unwrap()
        .issued
        .pop()
        .unwrap();

    assert_eq!(
        issuer_response.main_credential.serialized,
        Some("credential".into())
    );
}

async fn interaction_with_metadata(
    credential: &Credential,
    credential_metadata: CredentialMetadata,
    mock_server_uri: &str,
) -> Interaction {
    let interaction_data = HolderInteractionData::from(TestHolderInteractionData {
        credential_configurations: vec![TestHolderCredentialConfiguration {
            credential_configuration_id: "CredentialSchemaId".to_owned(),
            format: "jwt_vc_json".to_string(),
            cryptographic_binding_methods_supported: Some(vec!["jwk".to_string()]),
            credential_metadata: Some(credential_metadata),
            ..Default::default()
        }],
        ..TestHolderInteractionData::mock_issuer(mock_server_uri)
    });

    Interaction {
        dpop_key: None,
        client_attestation_key: None,
        id: InteractionId::new(),
        created_date: get_dummy_date(),
        last_modified: get_dummy_date(),
        data: Some(serde_json::to_vec(&interaction_data).unwrap()),
        organisation: credential
            .common()
            .schema
            .as_ref()
            .await
            .unwrap()
            .organisation
            .to_owned(),
        interaction_type: InteractionType::Issuance,
        expires_at: None,
        ecosystem: None,
        ecosystem_data: Default::default(),
    }
}

fn capture_credential_schema_update(
    repository: &mut MockCredentialSchemaRepository,
) -> Arc<Mutex<Option<UpdateCredentialSchemaRequest>>> {
    let captured_update = Arc::new(Mutex::new(None));
    let captured_update_clone = captured_update.clone();
    repository
        .expect_update_credential_schema()
        .once()
        .returning(move |_, update| {
            *captured_update_clone.lock().unwrap() = Some(update);
            Ok(())
        });
    captured_update
}

#[tokio::test]
async fn test_holder_accept_credential_stores_all_translations_from_metadata() {
    // GIVEN
    let mock_server = MockServer::start().await;
    let mut formatter_provider = MockCredentialFormatterProvider::default();
    let mut key_provider = MockKeyProvider::default();
    let mut credential_schema_repository = MockCredentialSchemaRepository::default();
    let mut interaction_repository = MockInteractionRepository::default();
    let mut credential_schema_importer = MockCredentialSchemaImporter::new();

    let credential = generic_credential_key();

    let credential_metadata = CredentialMetadata {
        display: Some(vec![
            CredentialDisplay {
                name: "My Credential".to_string(),
                locale: Some("en".to_string()),
                description: Some("English description".to_string()),
                ..Default::default()
            },
            CredentialDisplay {
                name: "Mein Ausweis".to_string(),
                locale: Some("de".to_string()),
                description: None,
                ..Default::default()
            },
        ]),
        claims: None,
    };

    let interaction =
        interaction_with_metadata(&credential, credential_metadata, &mock_server.uri()).await;

    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok",
            "token_type": "Bearer",
            "expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/nonce"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"c_nonce": "nonce"})))
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/credential"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "credentials": [{"credential": "credential"}]
        })))
        .mount(&mock_server)
        .await;

    let mut formatter = MockCredentialFormatter::new();
    formatter
        .expect_get_leeway()
        .return_const(Duration::seconds(1000));
    formatter.expect_parse_credential().returning({
        let clone = credential.clone();
        move |_, _, _| {
            Ok(crate::service::test_utilities::parsed_credential(
                clone.clone(),
            ))
        }
    });

    let formatter = Arc::new(formatter);
    let formatter_clone = formatter.clone();
    formatter_provider
        .expect_get_credential_formatter()
        .returning(move |_| Ok(formatter_clone.clone()));

    credential_schema_repository
        .expect_get_credential_schema_list()
        .once()
        .returning(|_| Ok(credential_schema_list(None)));
    credential_schema_repository
        .expect_update_credential_schema()
        .never();

    let captured_schema: Arc<Mutex<Option<CredentialSchema>>> = Arc::new(Mutex::new(None));
    let captured_schema_clone = captured_schema.clone();

    credential_schema_importer
        .expect_import_credential_schema()
        .once()
        .returning(move |schema| {
            *captured_schema_clone.lock().unwrap() = Some(schema.clone());
            Ok(schema)
        });

    interaction_repository
        .expect_update_interaction()
        .once()
        .returning(|_, _| Ok(()));

    key_provider
        .expect_get_signature_provider()
        .returning(move |_, _| {
            let mut mock_signature_provider = MockSignatureProvider::new();
            mock_signature_provider
                .expect_jose_alg()
                .returning(|| Ok("EdDSA".to_string()));
            mock_signature_provider
                .expect_get_key_id()
                .returning(|| Some("key-id".to_string()));
            mock_signature_provider
                .expect_sign()
                .returning(|_| Ok(vec![0; 32]));
            Ok(Box::new(mock_signature_provider))
        });

    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_reconstruct_key()
        .returning(|_, _, _, _| {
            let mut key_handle = MockSignaturePublicKeyHandle::default();
            key_handle.expect_as_jwk().return_once(|| {
                Ok(PublicJwk::Ec(PublicJwkEc {
                    alg: None,
                    r#use: None,
                    kid: None,
                    crv: "P-256".to_string(),
                    x: "igrFmi0whuihKnj9R3Om1SoMph72wUGeFaBbzG2vzns".to_owned(),
                    y: Some("efsX5b10x8yjyrj4ny3pGfLcY7Xby1KzgqOdqnsrJIM".to_owned()),
                }))
            });
            Ok(KeyHandle::SignatureOnly(SignatureKeyHandle::PublicKeyOnly(
                Arc::new(key_handle),
            )))
        });

    let mut identifier_creator = MockIdentifierCreator::new();
    identifier_creator
        .expect_get_or_create_remote_identifier()
        .once()
        .with(
            always(),
            always(),
            eq(IdentifierName::PrefixForId(
                IdentifierRole::Issuer.to_string(),
            )),
            eq(true),
            always(),
            always(),
        )
        .return_once(|_, _, _, _, _, _| {
            Ok((
                dummy_identifier(),
                RemoteIdentifierRelation::Key(dummy_key()),
            ))
        });

    let mut holder_wallet_unit_repository = MockInstanceRepository::new();
    holder_wallet_unit_repository
        .expect_get_by_role()
        .once()
        .return_once(|_, _| Ok(None));

    let mut config = dummy_config();
    config.global_settings.default_language = "en".to_string();

    let openid_provider = setup_protocol(TestInputs {
        metadata_cache: issuer_metadata_cache(&interaction),
        formatter_provider,
        key_provider,
        key_algorithm_provider,
        identifier_creator,
        credential_schema_repository,
        credential_schema_importer: Some(credential_schema_importer),
        holder_wallet_unit_repository,
        interaction_repository,
        config,
        ..Default::default()
    });

    // WHEN
    let key = dummy_key();
    let configuration_ids = configuration_ids(&interaction);
    openid_provider
        .holder_accept_credential(
            interaction,
            Some(HolderBindingInput {
                identifier: Identifier {
                    data: IdentifierData::Key(Related::from(key.clone())),
                    ..dummy_identifier()
                },
                key,
            }),
            None,
            configuration_ids,
        )
        .await
        .unwrap();

    // THEN
    let schema = captured_schema.lock().unwrap().take().unwrap();
    let translations = schema.translations.as_ref().await.unwrap();
    assert_eq!(
        translations.len(),
        3,
        "expected Name(en), Description(en), Name(de)"
    );

    let en_name = translations
        .iter()
        .find(|t| t.lang == "en" && t.field == LocalizedTextField::Name)
        .expect("en Name translation missing");
    assert_eq!(en_name.value, "My Credential");
    assert_eq!(
        en_name.entity_type,
        LocalizedTextEntityType::CredentialSchema
    );

    let en_desc = translations
        .iter()
        .find(|t| t.lang == "en" && t.field == LocalizedTextField::Description)
        .expect("en Description translation missing");
    assert_eq!(en_desc.value, "English description");

    let de_name = translations
        .iter()
        .find(|t| t.lang == "de" && t.field == LocalizedTextField::Name)
        .expect("de Name translation missing");
    assert_eq!(de_name.value, "Mein Ausweis");
}

#[tokio::test]
async fn test_holder_accept_credential_uses_default_language_for_display_without_locale() {
    // GIVEN
    let mock_server = MockServer::start().await;
    let mut formatter_provider = MockCredentialFormatterProvider::default();
    let mut key_provider = MockKeyProvider::default();
    let mut credential_schema_repository = MockCredentialSchemaRepository::default();
    let mut interaction_repository = MockInteractionRepository::default();
    let mut credential_schema_importer = MockCredentialSchemaImporter::new();

    let credential = generic_credential_key();

    let credential_metadata = CredentialMetadata {
        display: Some(vec![CredentialDisplay {
            name: "Mein Ausweis".to_string(),
            locale: None, // no locale — should fall back to default_language
            description: None,
            ..Default::default()
        }]),
        claims: None,
    };

    let interaction =
        interaction_with_metadata(&credential, credential_metadata, &mock_server.uri()).await;

    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok",
            "token_type": "Bearer",
            "expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/nonce"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"c_nonce": "nonce"})))
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/credential"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "credentials": [{"credential": "credential"}]
        })))
        .mount(&mock_server)
        .await;

    let mut formatter = MockCredentialFormatter::new();
    formatter
        .expect_get_leeway()
        .return_const(Duration::seconds(1000));
    formatter.expect_parse_credential().returning({
        let clone = credential.clone();
        move |_, _, _| {
            Ok(crate::service::test_utilities::parsed_credential(
                clone.clone(),
            ))
        }
    });

    let formatter = Arc::new(formatter);
    let formatter_clone = formatter.clone();
    formatter_provider
        .expect_get_credential_formatter()
        .returning(move |_| Ok(formatter_clone.clone()));

    credential_schema_repository
        .expect_get_credential_schema_list()
        .once()
        .returning(|_| Ok(credential_schema_list(None)));
    credential_schema_repository
        .expect_update_credential_schema()
        .never();

    let captured_schema: Arc<Mutex<Option<CredentialSchema>>> = Arc::new(Mutex::new(None));
    let captured_schema_clone = captured_schema.clone();

    credential_schema_importer
        .expect_import_credential_schema()
        .once()
        .returning(move |schema| {
            *captured_schema_clone.lock().unwrap() = Some(schema.clone());
            Ok(schema)
        });

    interaction_repository
        .expect_update_interaction()
        .once()
        .returning(|_, _| Ok(()));

    key_provider
        .expect_get_signature_provider()
        .returning(move |_, _| {
            let mut mock_signature_provider = MockSignatureProvider::new();
            mock_signature_provider
                .expect_jose_alg()
                .returning(|| Ok("EdDSA".to_string()));
            mock_signature_provider
                .expect_get_key_id()
                .returning(|| Some("key-id".to_string()));
            mock_signature_provider
                .expect_sign()
                .returning(|_| Ok(vec![0; 32]));
            Ok(Box::new(mock_signature_provider))
        });

    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_reconstruct_key()
        .returning(|_, _, _, _| {
            let mut key_handle = MockSignaturePublicKeyHandle::default();
            key_handle.expect_as_jwk().return_once(|| {
                Ok(PublicJwk::Ec(PublicJwkEc {
                    alg: None,
                    r#use: None,
                    kid: None,
                    crv: "P-256".to_string(),
                    x: "igrFmi0whuihKnj9R3Om1SoMph72wUGeFaBbzG2vzns".to_owned(),
                    y: Some("efsX5b10x8yjyrj4ny3pGfLcY7Xby1KzgqOdqnsrJIM".to_owned()),
                }))
            });
            Ok(KeyHandle::SignatureOnly(SignatureKeyHandle::PublicKeyOnly(
                Arc::new(key_handle),
            )))
        });

    let mut identifier_creator = MockIdentifierCreator::new();
    identifier_creator
        .expect_get_or_create_remote_identifier()
        .once()
        .with(
            always(),
            always(),
            eq(IdentifierName::PrefixForId(
                IdentifierRole::Issuer.to_string(),
            )),
            eq(true),
            always(),
            always(),
        )
        .return_once(|_, _, _, _, _, _| {
            Ok((
                dummy_identifier(),
                RemoteIdentifierRelation::Key(dummy_key()),
            ))
        });

    let mut holder_wallet_unit_repository = MockInstanceRepository::new();
    holder_wallet_unit_repository
        .expect_get_by_role()
        .once()
        .return_once(|_, _| Ok(None));

    let mut config = dummy_config();
    config.global_settings.default_language = "fr".to_string(); // custom default language

    let openid_provider = setup_protocol(TestInputs {
        metadata_cache: issuer_metadata_cache(&interaction),
        formatter_provider,
        key_provider,
        key_algorithm_provider,
        identifier_creator,
        credential_schema_repository,
        credential_schema_importer: Some(credential_schema_importer),
        holder_wallet_unit_repository,
        interaction_repository,
        config,
        ..Default::default()
    });

    // WHEN
    let key = dummy_key();
    let configuration_ids = configuration_ids(&interaction);
    openid_provider
        .holder_accept_credential(
            interaction,
            Some(HolderBindingInput {
                identifier: Identifier {
                    data: IdentifierData::Key(Related::from(key.clone())),
                    ..dummy_identifier()
                },
                key,
            }),
            None,
            configuration_ids,
        )
        .await
        .unwrap();

    // THEN
    let schema = captured_schema.lock().unwrap().take().unwrap();
    let translations = schema.translations.as_ref().await.unwrap();
    assert_eq!(translations.len(), 1);

    let translation = &translations[0];
    assert_eq!(
        translation.lang, "fr",
        "locale-less display should use default_language"
    );
    assert_eq!(translation.field, LocalizedTextField::Name);
    assert_eq!(translation.value, "Mein Ausweis");
}

#[tokio::test]
async fn test_holder_accept_credential_stores_claim_schema_translations_from_metadata() {
    // GIVEN
    let mock_server = MockServer::start().await;
    let mut formatter_provider = MockCredentialFormatterProvider::default();
    let mut key_provider = MockKeyProvider::default();
    let mut credential_schema_repository = MockCredentialSchemaRepository::default();
    let mut interaction_repository = MockInteractionRepository::default();
    let mut credential_schema_importer = MockCredentialSchemaImporter::new();

    // generic_credential_key() has a claim schema with key "NUMBER"
    let credential = generic_credential_key();

    let credential_metadata = CredentialMetadata {
        display: Some(vec![CredentialDisplay {
            name: "My Credential".to_string(),
            locale: Some("en".to_string()),
            ..Default::default()
        }]),
        claims: Some(vec![ClaimMetadata {
            path: vec!["NUMBER".to_string()].into(),
            display: Some(vec![
                ClaimDisplay {
                    name: Some("Number".to_string()),
                    locale: Some("en".to_string()),
                },
                ClaimDisplay {
                    name: Some("Nummer".to_string()),
                    locale: Some("de".to_string()),
                },
            ]),
            mandatory: None,
            additional_values: Default::default(),
        }]),
    };

    let interaction =
        interaction_with_metadata(&credential, credential_metadata, &mock_server.uri()).await;

    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok",
            "token_type": "Bearer",
            "expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/nonce"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"c_nonce": "nonce"})))
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/credential"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "credentials": [{"credential": "credential"}]
        })))
        .mount(&mock_server)
        .await;

    let mut formatter = MockCredentialFormatter::new();
    formatter
        .expect_get_leeway()
        .return_const(Duration::seconds(1000));
    formatter.expect_parse_credential().returning({
        let clone = credential.clone();
        move |_, _, _| {
            Ok(crate::service::test_utilities::parsed_credential(
                clone.clone(),
            ))
        }
    });
    formatter
        .expect_get_capabilities()
        .return_const(generic_formatter_capabilities());

    let formatter = Arc::new(formatter);
    let formatter_clone = formatter.clone();
    formatter_provider
        .expect_get_credential_formatter()
        .returning(move |_| Ok(formatter_clone.clone()));

    credential_schema_repository
        .expect_get_credential_schema_list()
        .once()
        .returning(|_| Ok(credential_schema_list(None)));
    credential_schema_repository
        .expect_update_credential_schema()
        .never();

    let captured_schema: Arc<Mutex<Option<CredentialSchema>>> = Arc::new(Mutex::new(None));
    let captured_schema_clone = captured_schema.clone();

    credential_schema_importer
        .expect_import_credential_schema()
        .once()
        .returning(move |schema| {
            *captured_schema_clone.lock().unwrap() = Some(schema.clone());
            Ok(schema)
        });

    interaction_repository
        .expect_update_interaction()
        .once()
        .returning(|_, _| Ok(()));

    key_provider
        .expect_get_signature_provider()
        .returning(move |_, _| {
            let mut mock_signature_provider = MockSignatureProvider::new();
            mock_signature_provider
                .expect_jose_alg()
                .returning(|| Ok("EdDSA".to_string()));
            mock_signature_provider
                .expect_get_key_id()
                .returning(|| Some("key-id".to_string()));
            mock_signature_provider
                .expect_sign()
                .returning(|_| Ok(vec![0; 32]));
            Ok(Box::new(mock_signature_provider))
        });

    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_reconstruct_key()
        .returning(|_, _, _, _| {
            let mut key_handle = MockSignaturePublicKeyHandle::default();
            key_handle.expect_as_jwk().return_once(|| {
                Ok(PublicJwk::Ec(PublicJwkEc {
                    alg: None,
                    r#use: None,
                    kid: None,
                    crv: "P-256".to_string(),
                    x: "igrFmi0whuihKnj9R3Om1SoMph72wUGeFaBbzG2vzns".to_owned(),
                    y: Some("efsX5b10x8yjyrj4ny3pGfLcY7Xby1KzgqOdqnsrJIM".to_owned()),
                }))
            });
            Ok(KeyHandle::SignatureOnly(SignatureKeyHandle::PublicKeyOnly(
                Arc::new(key_handle),
            )))
        });

    let mut identifier_creator = MockIdentifierCreator::new();
    identifier_creator
        .expect_get_or_create_remote_identifier()
        .once()
        .with(
            always(),
            always(),
            eq(IdentifierName::PrefixForId(
                IdentifierRole::Issuer.to_string(),
            )),
            eq(true),
            always(),
            always(),
        )
        .return_once(|_, _, _, _, _, _| {
            Ok((
                dummy_identifier(),
                RemoteIdentifierRelation::Key(dummy_key()),
            ))
        });

    let mut holder_wallet_unit_repository = MockInstanceRepository::new();
    holder_wallet_unit_repository
        .expect_get_by_role()
        .once()
        .return_once(|_, _| Ok(None));

    let mut config = dummy_config();
    config.global_settings.default_language = "en".to_string();

    let openid_provider = setup_protocol(TestInputs {
        metadata_cache: issuer_metadata_cache(&interaction),
        formatter_provider,
        key_provider,
        key_algorithm_provider,
        identifier_creator,
        credential_schema_repository,
        credential_schema_importer: Some(credential_schema_importer),
        holder_wallet_unit_repository,
        interaction_repository,
        config,
        ..Default::default()
    });

    // WHEN
    let key = dummy_key();
    let configuration_ids = configuration_ids(&interaction);
    openid_provider
        .holder_accept_credential(
            interaction,
            Some(HolderBindingInput {
                identifier: Identifier {
                    data: IdentifierData::Key(Related::from(key.clone())),
                    ..dummy_identifier()
                },
                key,
            }),
            None,
            configuration_ids,
        )
        .await
        .unwrap();

    // THEN
    let schema = captured_schema.lock().unwrap().take().unwrap();
    let claim_schemas = schema.claim_schemas.as_ref().await.unwrap();
    let number_claim = claim_schemas
        .iter()
        .find(|cs| cs.key == "NUMBER")
        .expect("NUMBER claim schema missing");

    let claim_translations = number_claim.translations.as_ref().await.unwrap();
    assert_eq!(
        claim_translations.len(),
        2,
        "expected Name(en) and Name(de) for NUMBER claim"
    );

    let en = claim_translations
        .iter()
        .find(|t| t.lang == "en")
        .expect("en translation missing");
    assert_eq!(en.field, LocalizedTextField::Name);
    assert_eq!(en.value, "Number");
    assert_eq!(en.entity_type, LocalizedTextEntityType::ClaimSchema);

    let de = claim_translations
        .iter()
        .find(|t| t.lang == "de")
        .expect("de translation missing");
    assert_eq!(de.field, LocalizedTextField::Name);
    assert_eq!(de.value, "Nummer");
    assert_eq!(de.entity_type, LocalizedTextEntityType::ClaimSchema);
}

#[rstest::rstest]
#[case::all_changed(true, true, true, "en")]
#[case::schema_name_changed(true, false, false, "en")]
#[case::schema_description_changed(false, true, false, "en")]
#[case::claim_name_changed(false, false, true, "en")]
#[case::unchanged(false, false, false, "en")]
#[case::new_language(false, false, false, "de")]
#[tokio::test]
async fn test_holder_accept_credential_updates_only_changed_translations_from_metadata(
    #[case] schema_name_changed: bool,
    #[case] schema_description_changed: bool,
    #[case] claim_name_changed: bool,
    #[case] stored_language: &str,
) {
    // GIVEN
    let mock_server = MockServer::start().await;
    let credential = generic_credential_key();
    let mut stored_schema = credential
        .common()
        .schema
        .as_ref()
        .await
        .unwrap()
        .to_owned();
    let stored_schema_id = stored_schema.id;
    let now = get_dummy_date();
    stored_schema.translations = vec![
        LocalizedText {
            entity_id: stored_schema.id.into(),
            field: LocalizedTextField::Name,
            created_date: now,
            last_modified: now,
            lang: stored_language.to_string(),
            value: if schema_name_changed {
                "Old credential name"
            } else {
                "Updated credential name"
            }
            .to_string(),
            entity_type: LocalizedTextEntityType::CredentialSchema,
        },
        LocalizedText {
            entity_id: stored_schema.id.into(),
            field: LocalizedTextField::Description,
            created_date: now,
            last_modified: now,
            lang: stored_language.to_string(),
            value: if schema_description_changed {
                "Old credential description"
            } else {
                "Updated credential description"
            }
            .to_string(),
            entity_type: LocalizedTextEntityType::CredentialSchema,
        },
    ]
    .into();
    let mut stored_claim_schemas = stored_schema
        .claim_schemas
        .as_ref()
        .await
        .unwrap()
        .to_owned();
    let number_claim = stored_claim_schemas
        .iter_mut()
        .find(|claim_schema| claim_schema.key == "NUMBER")
        .unwrap();
    let number_claim_id = number_claim.id;
    number_claim.translations = vec![LocalizedText {
        entity_id: number_claim.id.into(),
        field: LocalizedTextField::Name,
        created_date: now,
        last_modified: now,
        lang: stored_language.to_string(),
        value: if claim_name_changed {
            "Old number name"
        } else {
            "Updated number name"
        }
        .to_string(),
        entity_type: LocalizedTextEntityType::ClaimSchema,
    }]
    .into();
    stored_schema.claim_schemas = stored_claim_schemas.into();

    let credential_metadata = CredentialMetadata {
        display: Some(vec![CredentialDisplay {
            name: "Updated credential name".to_string(),
            locale: Some("en".to_string()),
            description: Some("Updated credential description".to_string()),
            ..Default::default()
        }]),
        claims: Some(vec![ClaimMetadata {
            path: vec!["NUMBER".to_string()].into(),
            display: Some(vec![ClaimDisplay {
                name: Some("Updated number name".to_string()),
                locale: Some("en".to_string()),
            }]),
            mandatory: None,
            additional_values: Default::default(),
        }]),
    };
    let interaction =
        interaction_with_metadata(&credential, credential_metadata, &mock_server.uri()).await;

    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok",
            "token_type": "Bearer",
            "expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
        })))
        .mount(&mock_server)
        .await;
    Mock::given(method(Method::POST))
        .and(path("/nonce"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"c_nonce": "nonce"})))
        .mount(&mock_server)
        .await;
    Mock::given(method(Method::POST))
        .and(path("/credential"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "credentials": [{"credential": "credential"}]
        })))
        .mount(&mock_server)
        .await;

    let mut credential_schema_repository = MockCredentialSchemaRepository::default();
    credential_schema_repository
        .expect_get_credential_schema_list()
        .once()
        .return_once(move |_| Ok(credential_schema_list(Some(stored_schema))));
    let expected_changes = [
        schema_name_changed || stored_language != "en",
        schema_description_changed || stored_language != "en",
        claim_name_changed || stored_language != "en",
    ];
    let expected_change_count = expected_changes.iter().filter(|changed| **changed).count();
    let captured_update = if expected_change_count > 0 {
        Some(capture_credential_schema_update(
            &mut credential_schema_repository,
        ))
    } else {
        credential_schema_repository
            .expect_update_credential_schema()
            .never();
        None
    };
    let openid_provider =
        provider_for_credential_acceptance(&credential, credential_schema_repository, &interaction)
            .await;

    // WHEN
    let key = dummy_key();
    let configuration_ids = configuration_ids(&interaction);
    let mut response = openid_provider
        .holder_accept_credential(
            interaction,
            Some(holder_binding_input(key)),
            None,
            configuration_ids,
        )
        .await
        .unwrap();

    // THEN
    let accepted_credential = response.issued.pop().unwrap().main_credential.credential;
    assert_eq!(accepted_credential.common().schema.id(), stored_schema_id);
    let accepted_schema = accepted_credential.common().schema.as_ref().await.unwrap();
    let schema_translations = accepted_schema.translations.as_ref().await.unwrap();
    assert_eq!(schema_translations.len(), 2);
    assert_eq!(schema_translations[0].value, "Updated credential name");
    assert_eq!(
        schema_translations[1].value,
        "Updated credential description"
    );
    let claim_schemas = accepted_schema.claim_schemas.as_ref().await.unwrap();
    let claim_translations = claim_schemas[0].translations.as_ref().await.unwrap();
    assert_eq!(claim_translations.len(), 1);
    assert_eq!(claim_translations[0].value, "Updated number name");

    let Some(captured_update) = captured_update else {
        return;
    };
    let update = captured_update.lock().unwrap().take().unwrap();
    assert!(update.claim_schemas.is_none());
    assert!(update.formats.is_none());
    let translations = update.translations.expect("translations not persisted");
    assert_eq!(translations.len(), expected_change_count);
    assert_eq!(
        translations.iter().any(|translation| {
            translation.entity_id == EntityId::from(stored_schema_id)
                && translation.entity_type == LocalizedTextEntityType::CredentialSchema
                && translation.field == LocalizedTextField::Name
                && translation.lang == "en"
                && translation.value == "Updated credential name"
        }),
        expected_changes[0]
    );
    assert_eq!(
        translations.iter().any(|translation| {
            translation.entity_id == EntityId::from(stored_schema_id)
                && translation.entity_type == LocalizedTextEntityType::CredentialSchema
                && translation.field == LocalizedTextField::Description
                && translation.lang == "en"
                && translation.value == "Updated credential description"
        }),
        expected_changes[1]
    );
    assert_eq!(
        translations.iter().any(|translation| {
            translation.entity_id == EntityId::from(number_claim_id)
                && translation.entity_type == LocalizedTextEntityType::ClaimSchema
                && translation.field == LocalizedTextField::Name
                && translation.lang == "en"
                && translation.value == "Updated number name"
        }),
        expected_changes[2]
    );
}

#[tokio::test]
async fn test_holder_accept_credential_stores_disclosure_policy() {
    // GIVEN
    let mock_server = MockServer::start().await;
    let mut formatter_provider = MockCredentialFormatterProvider::default();
    let mut key_provider = MockKeyProvider::default();
    let mut credential_schema_repository = MockCredentialSchemaRepository::default();
    let mut interaction_repository = MockInteractionRepository::default();
    let mut credential_schema_importer = MockCredentialSchemaImporter::new();

    let credential = generic_credential_key();

    let disclosure_policy = DisclosurePolicy {
        id: "policy-id".to_string(),
        policy: PolicyType::None,
        description: None,
        url: Some("https://policy.url".to_string()),
    };

    let mock_server_uri = mock_server.uri();
    let interaction_data = HolderInteractionData::from(TestHolderInteractionData {
        credential_configurations: vec![TestHolderCredentialConfiguration {
            credential_configuration_id: "CredentialSchemaId".to_owned(),
            format: "jwt_vc_json".to_string(),
            cryptographic_binding_methods_supported: Some(vec!["jwk".to_string()]),
            disclosure_policy: Some(disclosure_policy.to_owned()),
            ..Default::default()
        }],
        ..TestHolderInteractionData::mock_issuer(&mock_server_uri)
    });

    let interaction = Interaction {
        dpop_key: None,
        client_attestation_key: None,
        id: InteractionId::new(),
        created_date: get_dummy_date(),
        last_modified: get_dummy_date(),
        data: Some(serde_json::to_vec(&interaction_data).unwrap()),
        organisation: credential
            .common()
            .schema
            .as_ref()
            .await
            .unwrap()
            .organisation
            .to_owned(),
        interaction_type: InteractionType::Issuance,
        expires_at: None,
        ecosystem: None,
        ecosystem_data: Default::default(),
    };

    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok",
            "token_type": "Bearer",
            "expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/nonce"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"c_nonce": "nonce"})))
        .mount(&mock_server)
        .await;

    Mock::given(method(Method::POST))
        .and(path("/credential"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "credentials": [{"credential": "credential"}]
        })))
        .mount(&mock_server)
        .await;

    let mut formatter = MockCredentialFormatter::new();
    formatter
        .expect_get_leeway()
        .return_const(Duration::seconds(1000));
    formatter.expect_parse_credential().returning({
        let clone = credential.clone();
        move |_, _, _| {
            Ok(crate::service::test_utilities::parsed_credential(
                clone.clone(),
            ))
        }
    });

    let formatter = Arc::new(formatter);
    let formatter_clone = formatter.clone();
    formatter_provider
        .expect_get_credential_formatter()
        .returning(move |_| Ok(formatter_clone.clone()));

    credential_schema_repository
        .expect_get_credential_schema_list()
        .once()
        .returning(|_| Ok(credential_schema_list(None)));

    credential_schema_importer
        .expect_import_credential_schema()
        .once()
        .returning(Ok);

    interaction_repository
        .expect_update_interaction()
        .once()
        .returning(|_, _| Ok(()));

    key_provider
        .expect_get_signature_provider()
        .returning(move |_, _| {
            let mut mock_signature_provider = MockSignatureProvider::new();
            mock_signature_provider
                .expect_jose_alg()
                .returning(|| Ok("EdDSA".to_string()));
            mock_signature_provider
                .expect_get_key_id()
                .returning(|| Some("key-id".to_string()));
            mock_signature_provider
                .expect_sign()
                .returning(|_| Ok(vec![0; 32]));
            Ok(Box::new(mock_signature_provider))
        });

    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_reconstruct_key()
        .returning(|_, _, _, _| {
            let mut key_handle = MockSignaturePublicKeyHandle::default();
            key_handle.expect_as_jwk().return_once(|| {
                Ok(PublicJwk::Ec(PublicJwkEc {
                    alg: None,
                    r#use: None,
                    kid: None,
                    crv: "P-256".to_string(),
                    x: "igrFmi0whuihKnj9R3Om1SoMph72wUGeFaBbzG2vzns".to_owned(),
                    y: Some("efsX5b10x8yjyrj4ny3pGfLcY7Xby1KzgqOdqnsrJIM".to_owned()),
                }))
            });
            Ok(KeyHandle::SignatureOnly(SignatureKeyHandle::PublicKeyOnly(
                Arc::new(key_handle),
            )))
        });

    let mut identifier_creator = MockIdentifierCreator::new();
    identifier_creator
        .expect_get_or_create_remote_identifier()
        .once()
        .with(
            always(),
            always(),
            eq(IdentifierName::PrefixForId(
                IdentifierRole::Issuer.to_string(),
            )),
            eq(true),
            always(),
            always(),
        )
        .return_once(|_, _, _, _, _, _| {
            Ok((
                dummy_identifier(),
                RemoteIdentifierRelation::Key(dummy_key()),
            ))
        });

    let mut holder_wallet_unit_repository = MockInstanceRepository::new();
    holder_wallet_unit_repository
        .expect_get_by_role()
        .once()
        .return_once(|_, _| Ok(None));

    let mut config = dummy_config();
    config.global_settings.default_language = "en".to_string();

    let openid_provider = setup_protocol(TestInputs {
        metadata_cache: issuer_metadata_cache(&interaction),
        formatter_provider,
        key_provider,
        key_algorithm_provider,
        identifier_creator,
        credential_schema_repository,
        credential_schema_importer: Some(credential_schema_importer),
        holder_wallet_unit_repository,
        interaction_repository,
        config,
        ..Default::default()
    });

    // WHEN
    let key = dummy_key();
    let configuration_ids = configuration_ids(&interaction);
    let result = openid_provider
        .holder_accept_credential(
            interaction,
            Some(HolderBindingInput {
                identifier: Identifier {
                    data: IdentifierData::Key(Related::from(key.clone())),
                    ..dummy_identifier()
                },
                key,
            }),
            None,
            configuration_ids,
        )
        .await
        .unwrap()
        .issued
        .pop()
        .unwrap();

    // THEN
    let embedded_disclosure_policy: DisclosurePolicy = serde_json::from_str(
        result
            .main_credential
            .credential
            .holder()
            .unwrap()
            .data
            .embedded_disclosure_policy
            .as_ref()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(embedded_disclosure_policy, disclosure_policy);
}

fn test_params(issuance_url_scheme: &str) -> serde_json::Value {
    json!({
        "preAuthorizedCodeExpiresInSeconds": 10,
        "tokenExpiresInSeconds": 10,
        "refreshExpiresInSeconds": 1000,
        "credentialOfferByValue": true,
        "encryption": "0000000000000000000000000000000000000000000000000000000000000000",
        "redirectUri": {
            "enabled": true,
            "allowedSchemes": ["https"]
        },
        "urlScheme": issuance_url_scheme,
        "oauthAttestationLeewaySeconds": 60,
        "keyAttestationLeewaySeconds": 60
    })
}

async fn encryption_interaction_data(
    mock_server: &MockServer,
    credential: &Credential,
    credential_request_encryption: Option<CredentialRequestEncryption>,
    credential_response_encryption: Option<CredentialResponseEncryption>,
) -> HolderInteractionData {
    HolderInteractionData::from(TestHolderInteractionData {
        credential_request_encryption,
        credential_response_encryption,
        credential_configurations: vec![TestHolderCredentialConfiguration {
            credential_configuration_id: credential
                .common()
                .schema
                .as_ref()
                .await
                .unwrap()
                .single_format()
                .await
                .ecosystem_schema_id,
            format: "jwt_vc_json".to_string(),
            cryptographic_binding_methods_supported: Some(vec!["jwk".to_string()]),
            ..Default::default()
        }],
        ..TestHolderInteractionData::mock_issuer(&mock_server.uri())
    })
}

async fn interaction_for(
    credential: &Credential,
    interaction_data: &HolderInteractionData,
) -> Interaction {
    Interaction {
        dpop_key: None,
        client_attestation_key: None,
        id: Uuid::from_str("c322aa7f-9803-410d-b891-939b279fb965")
            .unwrap()
            .into(),
        created_date: get_dummy_date(),
        last_modified: get_dummy_date(),
        data: Some(serde_json::to_vec(interaction_data).unwrap()),
        organisation: credential
            .common()
            .schema
            .as_ref()
            .await
            .unwrap()
            .organisation
            .to_owned(),
        interaction_type: InteractionType::Issuance,
        expires_at: None,
        ecosystem: None,
        ecosystem_data: Default::default(),
    }
}

async fn provider_with_encryption(
    credential: &Credential,
    interaction: &Interaction,
) -> OpenID4VCIFinal1_0 {
    let schema = credential
        .common()
        .schema
        .as_ref()
        .await
        .unwrap()
        .to_owned();
    let mut credential_schema_repository = MockCredentialSchemaRepository::default();
    credential_schema_repository
        .expect_get_credential_schema_list()
        .once()
        .returning(move |_| Ok(credential_schema_list(Some(schema.clone()))));

    provider_for_credential_acceptance(credential, credential_schema_repository, interaction).await
}

async fn provider_for_credential_acceptance(
    credential: &Credential,
    credential_schema_repository: MockCredentialSchemaRepository,
    interaction: &Interaction,
) -> OpenID4VCIFinal1_0 {
    let mut formatter = MockCredentialFormatter::new();
    formatter
        .expect_get_leeway()
        .return_const(Duration::seconds(1000));
    formatter.expect_parse_credential().returning({
        let clone = credential.clone();
        move |_, _, _| {
            Ok(crate::service::test_utilities::parsed_credential(
                clone.clone(),
            ))
        }
    });
    formatter
        .expect_get_capabilities()
        .return_const(generic_formatter_capabilities());
    let formatter = Arc::new(formatter);
    let mut formatter_provider = MockCredentialFormatterProvider::default();
    formatter_provider
        .expect_get_credential_formatter()
        .with(eq(CredentialFormat::from("JWT")))
        .returning(move |_| Ok(formatter.clone()));

    let mut interaction_repository = MockInteractionRepository::default();
    interaction_repository
        .expect_update_interaction()
        .once()
        .returning(move |_, _| Ok(()));

    let mut key_provider = MockKeyProvider::default();
    key_provider
        .expect_get_signature_provider()
        .returning(move |_, _| {
            let mut mock_signature_provider = MockSignatureProvider::new();
            mock_signature_provider
                .expect_jose_alg()
                .returning(|| Ok("EdDSA".to_string()));
            mock_signature_provider
                .expect_get_key_id()
                .returning(|| Some("key-id".to_string()));
            mock_signature_provider
                .expect_sign()
                .returning(|_| Ok(vec![0; 32]));
            Ok(Box::new(mock_signature_provider))
        });

    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    // Delegate JWK parsing (request encryption) to the real ECDSA implementation.
    key_algorithm_provider.expect_parse_jwk().returning(|k| {
        Ok(ParsedKey {
            key: Ecdsa.parse_jwk(k).unwrap(),
            algorithm_type: KeyAlgorithmType::Ecdsa,
        })
    });
    // Ephemeral key generation for both encryption paths uses the real ECDSA.
    key_algorithm_provider
        .expect_key_algorithm_from_type()
        .returning(|_| Ok(Arc::new(Ecdsa)));
    key_algorithm_provider
        .expect_reconstruct_key()
        .returning(|_, _, _, _| {
            let mut key_handle = MockSignaturePublicKeyHandle::default();
            key_handle.expect_as_jwk().return_once(|| {
                Ok(PublicJwk::Ec(PublicJwkEc {
                    alg: None,
                    r#use: None,
                    kid: None,
                    crv: "P-256".to_string(),
                    x: "igrFmi0whuihKnj9R3Om1SoMph72wUGeFaBbzG2vzns".to_owned(),
                    y: Some("efsX5b10x8yjyrj4ny3pGfLcY7Xby1KzgqOdqnsrJIM".to_owned()),
                }))
            });
            Ok(KeyHandle::SignatureOnly(SignatureKeyHandle::PublicKeyOnly(
                Arc::new(key_handle),
            )))
        });

    let mut identifier_creator = MockIdentifierCreator::new();
    identifier_creator
        .expect_get_or_create_remote_identifier()
        .once()
        .with(
            always(),
            always(),
            eq(IdentifierName::PrefixForId(
                IdentifierRole::Issuer.to_string(),
            )),
            eq(true),
            always(),
            always(),
        )
        .return_once(move |_, _, _, _, _, _| {
            Ok((
                dummy_identifier(),
                RemoteIdentifierRelation::Key(dummy_key()),
            ))
        });

    let mut holder_wallet_unit_repository = MockInstanceRepository::new();
    holder_wallet_unit_repository
        .expect_get_by_role()
        .once()
        .return_once(|_, _| Ok(None));

    setup_protocol(TestInputs {
        formatter_provider,
        key_provider,
        key_algorithm_provider,
        identifier_creator,
        credential_schema_repository,
        holder_wallet_unit_repository,
        interaction_repository,
        metadata_cache: issuer_metadata_cache(interaction),
        config: dummy_config(),
        ..Default::default()
    })
}

/// Serves the issuer metadata stored in `interaction` as the current, unsigned issuer metadata
fn issuer_metadata_cache(interaction: &Interaction) -> MockOpenIDMetadataFetcher {
    let data: HolderInteractionData =
        serde_json::from_slice(interaction.data.as_ref().unwrap()).unwrap();
    let metadata = serde_json::to_vec(&data.issuer_metadata).unwrap();
    let mut metadata_cache = MockOpenIDMetadataFetcher::new();
    // signed metadata not supported
    metadata_cache
        .expect_get()
        .with(always(), eq("application/jwt"), always())
        .returning(|_, _, _| {
            Err(crate::proto::http_client::Error::Timeout
                .error_while("test")
                .into())
        });
    metadata_cache
        .expect_get()
        .with(always(), eq("application/json"), always())
        .returning(move |_, _, _| Ok(metadata.clone()));
    metadata_cache
}

fn holder_binding_input(key: Key) -> HolderBindingInput {
    HolderBindingInput {
        identifier: Identifier {
            data: IdentifierData::Key(Related::from(key.clone())),
            ..dummy_identifier()
        },
        key,
    }
}

fn encrypt_credential_response(request_body: &[u8], response_body: &Value) -> String {
    let request: CredentialRequest = serde_json::from_slice(request_body).unwrap();
    let response_encryption = request
        .credential_response_encryption
        .expect("request is missing credential_response_encryption");

    // Fresh issuer-side ephemeral key for ECDH-ES.
    let issuer_ephemeral = Ecdsa.generate_key().unwrap();
    let key_agreement = issuer_ephemeral.key.key_agreement().unwrap();
    let shared_secret = futures::executor::block_on(
        key_agreement
            .private()
            .unwrap()
            .shared_secret(&response_encryption.jwk),
    )
    .unwrap();
    let ephemeral_public_jwk = key_agreement.public().as_jwk().unwrap();

    build_jwe(
        &serde_json::to_vec(response_body).unwrap(),
        Header {
            key_id: None,
            zip: response_encryption.zip,
            partyuinfo_data: None,
            partyvinfo_data: None,
        },
        shared_secret,
        ephemeral_public_jwk,
        response_encryption.enc,
    )
    .unwrap()
}

#[tokio::test]
async fn test_holder_accept_credential_request_encryption() {
    let mock_server = MockServer::start().await;

    let key = dummy_key();
    let mut credential = generic_credential_did_with_holder_identifier();
    credential
        .issuer_credential_mut()
        .unwrap()
        .data
        .holder_identifier
        .as_mut()
        .unwrap()
        .as_mut()
        .await
        .unwrap()
        .data = IdentifierData::Key(Related::from(key.clone()));

    // Issuer key the holder must encrypt the request to.
    let issuer_key = Ecdsa.generate_key().unwrap();
    let issuer_key_agreement = issuer_key.key.key_agreement().unwrap();

    let interaction_data = encryption_interaction_data(
        &mock_server,
        &credential,
        Some(CredentialRequestEncryption {
            jwks: Jwks {
                keys: vec![issuer_key_agreement.public().as_jwk().unwrap()],
            },
            enc_values_supported: vec![EncryptionAlgorithm::A256GCM],
            zip_values_supported: vec![],
            encryption_required: true,
        }),
        None,
    )
    .await;
    let interaction = interaction_for(&credential, &interaction_data).await;

    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "321",
            "token_type": "Bearer",
            "expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
        })))
        .expect(1)
        .mount(&mock_server)
        .await;
    Mock::given(method(Method::POST))
        .and(path("/nonce"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "c_nonce": "123" })))
        .expect(1)
        .mount(&mock_server)
        .await;
    // The encrypted request is posted as `application/jwt`; respond in plaintext
    // (no response encryption was requested).
    Mock::given(method(Method::POST))
        .and(path("/credential"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "credentials": [{ "credential": "credential" }],
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let openid_provider = provider_with_encryption(&credential, &interaction).await;
    let configuration_ids = configuration_ids(&interaction);
    let issuer_response = openid_provider
        .holder_accept_credential(
            interaction,
            Some(holder_binding_input(key)),
            None,
            configuration_ids,
        )
        .await
        .unwrap()
        .issued
        .pop()
        .unwrap();
    assert_eq!(
        issuer_response.main_credential.serialized,
        Some("credential".into())
    );

    // Verify the credential request was actually encrypted to the issuer key.
    let requests = mock_server.received_requests().await.unwrap();
    let credential_request = requests
        .iter()
        .find(|r| r.url.path().ends_with("/credential"))
        .expect("no credential request recorded");
    assert_eq!(
        credential_request
            .headers
            .get("Content-Type")
            .unwrap()
            .to_str()
            .unwrap(),
        "application/jwt"
    );

    let jwe = String::from_utf8(credential_request.body.clone()).unwrap();
    let decrypted = decrypt_jwe_payload(
        &jwe,
        issuer_key_agreement.private().unwrap().as_ref(),
        JweConfig::default().max_decompressed_payload_size,
    )
    .await
    .unwrap();
    let decrypted_request: CredentialRequest = serde_json::from_slice(&decrypted).unwrap();
    let_assert!(
        CredentialRequestIdentifier::CredentialConfigurationId(config_id) =
            &decrypted_request.credential
    );
    assert_eq!(
        config_id,
        &interaction_data.state.credential_configurations[0].credential_configuration_id
    );
    let_assert!(Some(Proofs::Jwt(proofs)) = &decrypted_request.proofs);
    assert_eq!(proofs.len(), 1);
}

#[tokio::test]
async fn test_holder_accept_credential_response_encryption() {
    let mock_server = MockServer::start().await;

    let key = dummy_key();
    let mut credential = generic_credential_did_with_holder_identifier();
    credential
        .issuer_credential_mut()
        .unwrap()
        .data
        .holder_identifier
        .as_mut()
        .unwrap()
        .as_mut()
        .await
        .unwrap()
        .data = IdentifierData::Key(Related::from(key.clone()));

    let interaction_data = encryption_interaction_data(
        &mock_server,
        &credential,
        None,
        Some(CredentialResponseEncryption {
            alg_values_supported: vec![EncryptionKeyManagementAlgorithm::EcdhEs],
            enc_values_supported: vec![EncryptionAlgorithm::A256GCM],
            zip_values_supported: vec![],
            encryption_required: true,
        }),
    )
    .await;
    let interaction = interaction_for(&credential, &interaction_data).await;

    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "321",
            "token_type": "Bearer",
            "expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
        })))
        .expect(1)
        .mount(&mock_server)
        .await;
    Mock::given(method(Method::POST))
        .and(path("/nonce"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "c_nonce": "123" })))
        .expect(1)
        .mount(&mock_server)
        .await;
    // Encrypt the response to the holder's ephemeral key found in the request.
    Mock::given(method(Method::POST))
        .and(path("/credential"))
        .respond_with(|req: &wiremock::Request| {
            let jwe = encrypt_credential_response(
                &req.body,
                &json!({ "credentials": [{ "credential": "credential" }] }),
            );
            ResponseTemplate::new(200).set_body_raw(jwe.into_bytes(), "application/jwt")
        })
        .expect(1)
        .mount(&mock_server)
        .await;

    let openid_provider = provider_with_encryption(&credential, &interaction).await;
    let configuration_ids = configuration_ids(&interaction);
    let issuer_response = openid_provider
        .holder_accept_credential(
            interaction,
            Some(holder_binding_input(key)),
            None,
            configuration_ids,
        )
        .await
        .unwrap()
        .issued
        .pop()
        .unwrap();

    // The credential could only be returned if the encrypted response decrypted.
    assert_eq!(
        issuer_response.main_credential.serialized,
        Some("credential".into())
    );
}

#[tokio::test]
async fn test_holder_accept_credential_request_and_response_encryption_with_compression() {
    let mock_server = MockServer::start().await;

    let key = dummy_key();
    let mut credential = generic_credential_did_with_holder_identifier();
    credential
        .issuer_credential_mut()
        .unwrap()
        .data
        .holder_identifier
        .as_mut()
        .unwrap()
        .as_mut()
        .await
        .unwrap()
        .data = IdentifierData::Key(Related::from(key.clone()));

    let issuer_key = Ecdsa.generate_key().unwrap();
    let issuer_key_agreement = issuer_key.key.key_agreement().unwrap();

    let interaction_data = encryption_interaction_data(
        &mock_server,
        &credential,
        Some(CredentialRequestEncryption {
            jwks: Jwks {
                keys: vec![issuer_key_agreement.public().as_jwk().unwrap()],
            },
            enc_values_supported: vec![EncryptionAlgorithm::A256GCM],
            zip_values_supported: vec![CompressionAlgorithm::DEF],
            encryption_required: true,
        }),
        Some(CredentialResponseEncryption {
            alg_values_supported: vec![EncryptionKeyManagementAlgorithm::EcdhEs],
            enc_values_supported: vec![EncryptionAlgorithm::A256GCM],
            zip_values_supported: vec![CompressionAlgorithm::DEF],
            encryption_required: true,
        }),
    )
    .await;
    let interaction = interaction_for(&credential, &interaction_data).await;

    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "321",
            "token_type": "Bearer",
            "expires_in": crate::clock::now_utc().unix_timestamp() + 3600,
        })))
        .expect(1)
        .mount(&mock_server)
        .await;
    Mock::given(method(Method::POST))
        .and(path("/nonce"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "c_nonce": "123" })))
        .expect(1)
        .mount(&mock_server)
        .await;
    // Decrypt the compressed, encrypted request, then respond with a compressed,
    // encrypted response.
    let issuer_private = issuer_key
        .key
        .key_agreement()
        .unwrap()
        .private()
        .unwrap()
        .clone();
    Mock::given(method(Method::POST))
        .and(path("/credential"))
        .respond_with(move |req: &wiremock::Request| {
            let jwe = String::from_utf8(req.body.clone()).unwrap();
            let decrypted = futures::executor::block_on(decrypt_jwe_payload(
                &jwe,
                issuer_private.as_ref(),
                JweConfig::default().max_decompressed_payload_size,
            ))
            .unwrap();
            // Round-trip the request through decryption to prove it was encrypted
            // and compressed correctly.
            let request: CredentialRequest = serde_json::from_slice(&decrypted).unwrap();
            assert_matches!(request.proofs, Some(Proofs::Jwt(_)));
            let response_jwe = encrypt_credential_response(
                &decrypted,
                &json!({ "credentials": [{ "credential": "credential" }] }),
            );
            ResponseTemplate::new(200).set_body_raw(response_jwe.into_bytes(), "application/jwt")
        })
        .expect(1)
        .mount(&mock_server)
        .await;

    let openid_provider = provider_with_encryption(&credential, &interaction).await;
    let configuration_ids = configuration_ids(&interaction);
    let issuer_response = openid_provider
        .holder_accept_credential(
            interaction,
            Some(holder_binding_input(key)),
            None,
            configuration_ids,
        )
        .await
        .unwrap()
        .issued
        .pop()
        .unwrap();

    assert_eq!(
        issuer_response.main_credential.serialized,
        Some("credential".into())
    );
}

#[test]
fn test_parse_eudi_issuer_metadata() {
    // Taken from https://issuer.eudiw.dev/.well-known/openid-credential-issuer on 03.07.2026
    let metadata = include_str!("fixtures/eudi_issuer_metadata.json");
    assert!(serde_json::from_str::<CredentialIssuerMetadata>(metadata).is_ok());
}

fn configuration_ids(interaction: &Interaction) -> Vec<String> {
    let data: HolderInteractionData =
        serde_json::from_slice(interaction.data.as_ref().unwrap()).unwrap();
    data.state
        .credential_configurations
        .into_iter()
        .map(|c| c.credential_configuration_id)
        .collect()
}

#[tokio::test]
async fn test_prepare_wallet_attestations_attests_each_key_once() {
    let mut key_security_level_provider = MockKeySecurityLevelProvider::new();
    key_security_level_provider
        .expect_get_from_type()
        .returning(|_| {
            let mut security = MockKeySecurityLevel::new();
            security
                .expect_get_key_storages()
                .return_const(vec!["INTERNAL".into()]);
            security.expect_get_priority().return_const(0u64);
            security
                .expect_get_capabilities()
                .returning(|| KeySecurityLevelCapabilities {
                    openid_security_level: vec![SecurityLevel::Basic],
                });
            Ok(Arc::new(security))
        });
    let mut holder_wallet_unit_repository = MockInstanceRepository::new();
    holder_wallet_unit_repository
        .expect_get_by_role()
        .with(eq(InstanceRole::Wallet), always())
        .once()
        .return_once(|_, _| {
            Ok(Some(Instance {
                id: InstanceId::new(),
                created_date: get_dummy_date(),
                last_modified: get_dummy_date(),
                provider_type: WalletProviderType::ProcivisOne,
                role: InstanceRole::Wallet,
                provider_name: "provider".to_string(),
                provider_url: "provider.url".to_string(),
                provider_instance_id: ManagedInstanceId::new(),
                status: InstanceStatus::Active,
                organisation: dummy_organisation(None).into(),
                authentication_key: None,
                wallet_attestations: Default::default(),
                nonce: None,
                user_nonce: None,
            }))
        });
    let mut holder_wallet_unit_proto = MockHolderWalletUnitProto::new();
    holder_wallet_unit_proto
        .expect_issue_wallet_attestations()
        .once()
        .withf(|_, request| {
            // one key, shared by the configurations requiring key attestation
            matches!(
                request,
                IssueWalletAttestationRequest::Wua(WUARequestParams { attested_keys })
                    if attested_keys.len() == 1
                        && attested_keys[0].1 == SecurityLevel::Basic
            )
        })
        .returning(|_, _| {
            Ok(IssuedWalletUnitAttestations {
                provider_response: IssueWalletUnitAttestationResponseDTO {
                    wia: vec![],
                    wua: vec!["wua".to_string()],
                },
            })
        });
    holder_wallet_unit_proto
        .expect_check_attestation_status()
        .times(3)
        .with(eq("wua"), eq(AttestationType::KeyAttestation))
        .returning(|_, _| {
            Ok(AttestationCheckResult {
                status: StatusCheckResult::Active,
                expiration_date: None,
            })
        });

    let mut wallet_attestation_repository = MockWalletAttestationRepository::new();
    wallet_attestation_repository
        .expect_create()
        .times(3)
        .returning(|attestation| Ok(attestation.id));

    let protocol = setup_protocol(TestInputs {
        key_security_level_provider,
        holder_wallet_unit_repository,
        holder_wallet_unit_proto,
        wallet_attestation_repository,
        ..Default::default()
    });

    let configuration = |id: &str, key_storage: Option<Vec<_>>| TestHolderCredentialConfiguration {
        credential_configuration_id: id.to_string(),
        format: "jwt_vc_json".to_string(),
        proof_types_supported: Some(IndexMap::from([(
            "jwt".to_string(),
            ProofTypeSupported {
                proof_signing_alg_values_supported: vec!["ES256".to_string()],
                key_attestations_required: key_storage.map(|key_storage| KeyAttestationsRequired {
                    key_storage,
                    user_authentication: vec![],
                    preferred_key_storage_status_period: None,
                }),
            },
        )])),
        ..Default::default()
    };
    let key = Key {
        storage: Some(KeyStorage {
            id: "INTERNAL".into(),
            key_reference: None,
        }),
        ..dummy_key()
    };
    let configurations = vec![
        configuration("a", Some(vec![SecurityLevel::Basic.into()])),
        configuration("b", None),
        configuration("c", Some(vec![SecurityLevel::Basic.into()])),
        configuration("d", Some(vec![])),
    ];
    let mut requested_credentials: Vec<_> = configurations
        .iter()
        .map(|configuration| RequestedCredential {
            configuration: configuration.clone().into(),
            holder_bindings: vec![HolderBinding {
                identifier: dummy_identifier(),
                key: key.clone(),
                wua_proof: None,
            }],
        })
        .collect();
    let interaction_data = HolderInteractionData::from(TestHolderInteractionData {
        issuer_url: "http://issuer".to_string(),
        credential_endpoint: "http://issuer/credential".to_string(),
        credential_configurations: configurations,
        ..Default::default()
    });

    let (interaction, _) = dpop_offer(None);
    let wia_tokens = protocol
        .prepare_wallet_attestations(
            &interaction,
            &interaction_data,
            &mut requested_credentials,
            &[AttestationType::KeyAttestation],
            None,
        )
        .await
        .unwrap();

    assert!(wia_tokens.is_none());
    assert_eq!(
        requested_credentials
            .iter()
            .flat_map(|requested| &requested.holder_bindings)
            .map(|binding| binding.wua_proof.clone())
            .collect::<Vec<_>>(),
        vec![
            Some("wua".to_string()),
            None,
            Some("wua".to_string()),
            Some("wua".to_string()),
        ]
    );
}

fn text(field: LocalizedTextField, lang: &str, value: &str) -> LocalizedText {
    let now = now_utc();
    LocalizedText {
        entity_id: EntityId::new(),
        field,
        created_date: now,
        last_modified: now,
        lang: lang.to_owned(),
        value: value.to_owned(),
        entity_type: LocalizedTextEntityType::Identifier,
    }
}

#[test]
fn required_child_of_optional_parent_is_not_always_present() {
    let optional_parent = claim_schema("optionalParent", "CUSTOM_OBJECT", false);
    let optional_parent_child = claim_schema("optionalParent/requiredChild", "STRING", true);
    let required_parent = claim_schema("requiredParent", "CUSTOM_OBJECT", true);
    let required_parent_child = claim_schema("requiredParent/requiredChild", "STRING", true);
    let claim_schemas = vec![
        optional_parent,
        optional_parent_child,
        required_parent,
        required_parent_child,
    ];
    let mandatory_by_claim_id = calculate_mandatory_claims(&claim_schemas);

    assert!(!mandatory_by_claim_id[&claim_schemas[0].id]);
    assert!(!mandatory_by_claim_id[&claim_schemas[1].id]);
    assert!(mandatory_by_claim_id[&claim_schemas[2].id]);
    assert!(mandatory_by_claim_id[&claim_schemas[3].id]);
}

#[test]
fn required_parent_with_optional_children_is_always_present() {
    let required_parent = claim_schema("requiredParent", "CUSTOM_OBJECT", true);
    let optional_child = claim_schema("requiredParent/optionalChild", "CUSTOM_OBJECT", false);
    let optional_grandchild = claim_schema(
        "requiredParent/optionalChild/optionalGrandchild",
        "STRING",
        false,
    );
    let claim_schemas = vec![required_parent, optional_child, optional_grandchild];
    let mandatory_by_claim_id = calculate_mandatory_claims(&claim_schemas);

    assert!(mandatory_by_claim_id[&claim_schemas[0].id]);
    assert!(!mandatory_by_claim_id[&claim_schemas[1].id]);
    assert!(!mandatory_by_claim_id[&claim_schemas[2].id]);
}

fn claim_schema(key: &str, data_type: &str, required: bool) -> ClaimSchema {
    ClaimSchema {
        key: key.to_string(),
        data_type: data_type.to_string(),
        required,
        ..dummy_claim_schema()
    }
}

#[test]
fn falls_back_to_default_language_when_no_name_translations() {
    let result = build_issuer_display("Plain name", &[], Some("data:image/png;base64,AAAA"), "en");

    assert_eq!(
        result,
        vec![IssuerDisplay {
            name: Some("Plain name".to_string()),
            locale: Some("en".to_string()),
            logo: Some(Image {
                uri: "data:image/png;base64,AAAA".to_string(),
                alt_text: None,
            }),
        }]
    );
}

#[test]
fn one_entry_per_name_language_with_logo_and_matching_alt_text() {
    // Match the language/field order returned by persistence.
    let translations = vec![
        text(LocalizedTextField::LogoAltText, "de", "Logo Beschreibung"),
        text(LocalizedTextField::Name, "de", "Deutscher Name"),
        text(LocalizedTextField::Name, "en", "English name"),
    ];

    let result = build_issuer_display("Plain", &translations, Some("https://logo"), "en");

    assert_eq!(
        result,
        vec![
            IssuerDisplay {
                name: Some("Deutscher Name".to_string()),
                locale: Some("de".to_string()),
                logo: Some(Image {
                    uri: "https://logo".to_string(),
                    alt_text: Some("Logo Beschreibung".to_string()),
                }),
            },
            IssuerDisplay {
                name: Some("English name".to_string()),
                locale: Some("en".to_string()),
                logo: Some(Image {
                    uri: "https://logo".to_string(),
                    alt_text: None,
                }),
            },
        ]
    );
}

#[test]
fn no_logo_when_identifier_has_none() {
    let translations = vec![text(LocalizedTextField::Name, "en", "Name")];

    let result = build_issuer_display("Plain", &translations, None, "en");

    assert_eq!(result.len(), 1);
    assert!(result[0].logo.is_none());
}

fn holder_interaction_data(configurations: Value) -> HolderInteractionData {
    HolderInteractionData::from(TestHolderInteractionData {
        credential_configurations: serde_json::from_value(configurations).unwrap(),
        ..Default::default()
    })
}

fn accepted_batch_parent() -> Credential {
    {
        let mut updated_credential = generic_credential_did();
        updated_credential.common_mut().id = CredentialId::new();
        updated_credential.common_mut().state = CredentialStateEnum::Accepted;
        updated_credential = CredentialBuilder {
            role: CredentialRole::Holder,
            r#type: CredentialType::BatchParent,
            format: None,
            ..updated_credential.into()
        }
        .build();
        updated_credential
    }
}

#[tokio::test]
async fn refresh_history_records_each_parent_once_per_operation() {
    let organisation = dummy_organisation(None);
    let first_parent = accepted_batch_parent();
    let second_parent = accepted_batch_parent();
    let item = |parent: &Credential| {
        let mut updated_credential = generic_credential_did();
        updated_credential.common_mut().id = CredentialId::new();
        updated_credential = CredentialBuilder {
            r#type: CredentialType::BatchItem,
            parent: Some(parent.clone().into()),
            ..updated_credential.into()
        }
        .build();
        updated_credential
    };
    let refreshed = vec![
        IssuanceRefreshResponse {
            credential_configuration_id: "first".to_string(),
            credentials: vec![item(&first_parent), item(&first_parent)],
        },
        IssuanceRefreshResponse {
            credential_configuration_id: "second".to_string(),
            credentials: vec![item(&first_parent)],
        },
        IssuanceRefreshResponse {
            credential_configuration_id: "third".to_string(),
            credentials: vec![item(&second_parent)],
        },
    ];
    let histories = Arc::new(Mutex::new(vec![]));
    let mut history_repository = MockHistoryRepository::new();
    history_repository
        .expect_create_history()
        .times(4)
        .returning({
            let histories = histories.clone();
            let organisation_id = organisation.id;
            move |history| {
                assert_eq!(history.action, HistoryAction::Refreshed);
                assert_eq!(history.entity_type, HistoryEntityType::Credential);
                assert_eq!(history.source, HistorySource::Core);
                assert_eq!(history.organisation_id, Some(organisation_id));
                let id = history.id;
                histories.lock().unwrap().push(history);
                Ok(id)
            }
        });
    let protocol = setup_protocol(TestInputs {
        history_repository,
        ..Default::default()
    });

    for _ in 0..2 {
        protocol
            .record_batch_refresh_history(&refreshed, organisation.id)
            .await
            .unwrap();
    }
    protocol
        .record_batch_refresh_history(&[], organisation.id)
        .await
        .unwrap();

    let histories = histories.lock().unwrap();
    assert_eq!(
        histories
            .iter()
            .map(|history| history.entity_id)
            .collect::<Vec<_>>(),
        [
            first_parent.common().id,
            second_parent.common().id,
            first_parent.common().id,
            second_parent.common().id
        ]
        .map(|id| Some(id.into()))
    );
    assert_eq!(
        histories
            .iter()
            .map(|history| history.id)
            .collect::<std::collections::HashSet<_>>()
            .len(),
        4
    );
}

#[tokio::test]
async fn refresh_selects_all_refreshable_configurations() {
    let parent = accepted_batch_parent();
    let jwt_item = {
        let mut updated_credential = generic_credential_did_with_holder_identifier();
        updated_credential.common_mut().expires_at = Some(now_utc() + Duration::days(1));
        updated_credential = CredentialBuilder {
            role: CredentialRole::Holder,
            r#type: CredentialType::BatchItem,
            parent: Some(parent.clone().into()),
            key: Some(dummy_key().into()),
            ..updated_credential.into()
        }
        .build();
        updated_credential
    };
    let mdoc_item = CredentialBuilder {
        role: CredentialRole::Holder,
        r#type: CredentialType::BatchItem,
        parent: Some(parent.clone().into()),
        key: None,
        ..generic_credential_did().into()
    }
    .build();
    let fixed_without_expiry = CredentialBuilder {
        role: CredentialRole::Holder,
        r#type: CredentialType::BatchItem,
        parent: Some(parent.clone().into()),
        ..generic_credential_did_with_holder_identifier().into()
    }
    .build();
    let rejected = {
        let mut updated_credential = accepted_batch_parent();
        updated_credential.common_mut().state = CredentialStateEnum::Rejected;
        updated_credential
    };
    let deleted = {
        let mut updated_credential = accepted_batch_parent();
        updated_credential.common_mut().deleted_at = Some(get_dummy_date());
        updated_credential
    };
    let single = CredentialBuilder {
        role: CredentialRole::Holder,
        key: None,
        ..generic_credential_did().into()
    }
    .build();
    let data = holder_interaction_data(json!([
        {"credential_configuration_id": "jwt", "format": "jwt_vc_json", "credential_id": parent.common().id, "credential_schema_format_id": jwt_item.holder().unwrap().data.format.id()},
        {"credential_configuration_id": "mdoc", "format": "mso_mdoc", "credential_id": parent.common().id, "credential_schema_format_id": mdoc_item.holder().unwrap().data.format.id()},
        {"credential_configuration_id": "fixed_without_expiry", "format": "jwt_vc_json", "credential_id": parent.common().id, "credential_schema_format_id": fixed_without_expiry.holder().unwrap().data.format.id()},
        {"credential_configuration_id": "failed", "format": "jwt_vc_json"},
        {"credential_configuration_id": "skipped", "format": "jwt_vc_json"},
        {"credential_configuration_id": "rejected", "format": "jwt_vc_json", "credential_id": rejected.common().id},
        {"credential_configuration_id": "deleted", "format": "jwt_vc_json", "credential_id": deleted.common().id},
        {"credential_configuration_id": "single", "format": "jwt_vc_json", "credential_id": single.common().id}
    ]));
    let interaction = interaction_for(&parent, &data).await;
    let mut repository = MockCredentialRepository::new();
    repository
        .expect_get_credentials_by_interaction_id()
        .once()
        .return_once(move |_| Ok(vec![parent, rejected, deleted, single]));
    repository
        .expect_get_credential_list()
        .times(6)
        .returning(move |query| {
            let item = [&jwt_item, &mdoc_item, &fixed_without_expiry]
                .into_iter()
                .find(|item| {
                    query.filtering.as_ref().unwrap().contains(&|filter| {
                        matches!(filter, CredentialFilterValue::FormatIds(ids) if ids == &[item.holder().unwrap().data.format.id()])
                    })
                })
                .expect("Refresh must select the item of the configuration's exact format");
            Ok(GetCredentialList {
                values: vec![item.clone()],
                total_items: None,
                total_pages: None,
            })
        });
    let protocol = setup_protocol(TestInputs {
        credential_repository: repository,
        ..Default::default()
    });

    let configurations = protocol
        .select_refresh_configurations(&interaction, &data, None)
        .await
        .unwrap();

    // A fixed binding without expiry must not prevent the other formats from refreshing.
    assert_eq!(
        configurations
            .iter()
            .map(|c| c.configuration.id())
            .collect::<Vec<_>>(),
        ["jwt", "mdoc"]
    );
}

#[rstest::rstest]
#[case::fixed_without_expiry(false, None)]
#[case::fixed_with_expiry(false, Some(Duration::days(1)))]
#[case::fixed_expired(false, Some(Duration::days(-1)))]
#[case::autogenerated_without_expiry(true, None)]
#[case::autogenerated_with_expiry(true, Some(Duration::days(1)))]
#[tokio::test]
async fn refresh_respects_holder_binding_and_item_expiry(
    #[case] autogenerated: bool,
    #[case] expiry: Option<Duration>,
) {
    let parent = accepted_batch_parent();
    let mut item = {
        let mut updated_credential = generic_credential_did_with_holder_identifier();
        updated_credential.common_mut().expires_at = expiry.map(|duration| now_utc() + duration);
        updated_credential = CredentialBuilder {
            role: CredentialRole::Holder,
            r#type: CredentialType::BatchItem,
            parent: Some(parent.clone().into()),
            key: Some(dummy_key().into()),
            ..updated_credential.into()
        }
        .build();
        updated_credential
    };
    let holder = item.holder_mut().unwrap();
    let binding = holder.data.binding.as_mut().unwrap();
    binding.identifier.as_mut().await.unwrap().autogenerated = autogenerated;
    let identifier_id = binding.identifier.id();
    let key_id = binding.key.id();
    let format_id = holder.data.format.id();
    let data = holder_interaction_data(json!([{
        "credential_configuration_id": "jwt", "format": "jwt_vc_json",
        "credential_id": parent.common().id,
        "credential_schema_format_id": format_id,
    }]));
    let interaction = interaction_for(&parent, &data).await;
    let mut repository = MockCredentialRepository::new();
    repository
        .expect_get_credentials_by_interaction_id()
        .once()
        .return_once(move |_| Ok(vec![parent]));
    repository
        .expect_get_credential_list()
        .times(2)
        .returning(move |_| {
            Ok(GetCredentialList {
                values: vec![item.clone()],
                total_items: None,
                total_pages: None,
            })
        });
    let protocol = setup_protocol(TestInputs {
        credential_repository: repository,
        ..Default::default()
    });

    let result = protocol
        .select_refresh_configurations(&interaction, &data, None)
        .await;

    if !autogenerated && expiry.is_none() {
        let_assert!(Err(error) = result);
        assert_matches!(error, IssuanceProtocolError::RefreshNotSupported);
    } else {
        let configurations = result.unwrap();
        let_assert!([selected] = configurations.as_slice());
        assert_eq!(
            selected.configuration.state.credential_schema_format_id,
            Some(format_id)
        );
        if autogenerated {
            assert!(selected.holder_binding.is_none());
        } else {
            let binding = selected.holder_binding.as_ref().unwrap();
            assert_eq!(binding.identifier.id, identifier_id);
            assert_eq!(binding.key.id, key_id);
        }
    }
}

#[rstest::rstest]
#[case::accepted(CredentialStateEnum::Accepted)]
#[case::rejected(CredentialStateEnum::Rejected)]
#[tokio::test]
async fn mso_refresh_selects_the_configuration_matching_the_items_format_id(
    #[case] state: CredentialStateEnum,
) {
    let parent = accepted_batch_parent();
    let mut item = {
        let mut updated_credential = generic_credential_did_with_holder_identifier();
        updated_credential.common_mut().id = CredentialId::new();
        updated_credential.common_mut().state = state;
        updated_credential = CredentialBuilder {
            role: CredentialRole::Holder,
            r#type: CredentialType::BatchItem,
            parent: Some(parent.clone().into()),
            key: Some(dummy_key().into()),
            ..updated_credential.into()
        }
        .build();
        updated_credential
    };
    item.holder_mut()
        .unwrap()
        .data
        .format
        .as_mut()
        .await
        .unwrap()
        .format = "MDOC".into();
    let format_id = item.holder().unwrap().data.format.id();
    let data = holder_interaction_data(json!([
        {"credential_configuration_id": "other", "format": "mso_mdoc", "credential_id": parent.common().id, "credential_schema_format_id": Uuid::new_v4()},
        {"credential_configuration_id": "selected", "format": "mso_mdoc", "credential_id": parent.common().id, "credential_schema_format_id": format_id}
    ]));
    let interaction = interaction_for(&parent, &data).await;
    let protocol = setup_protocol(TestInputs::default());

    let result = protocol
        .select_refresh_configurations(&interaction, &data, Some(&item))
        .await;
    if state == CredentialStateEnum::Rejected {
        let_assert!(Err(error) = result);
        assert_matches!(error, super::IssuanceProtocolError::RefreshNotPossible);
        return;
    }
    let configurations = result.unwrap();

    let_assert!([selected] = configurations.as_slice());
    assert_eq!(selected.configuration.id(), "selected");
    assert_eq!(
        selected.configuration.state.credential_schema_format_id,
        Some(format_id)
    );
    assert_eq!(
        selected.holder_binding.as_ref().unwrap().identifier.id,
        item.holder()
            .unwrap()
            .data
            .binding
            .as_ref()
            .unwrap()
            .identifier
            .id()
    );
}

#[rstest::rstest]
#[case::offered_doctype(Some("org.iso.18013.5.1.mDL"), "credential configuration")]
// without a declared doctype, the stored doctype still pins the type
#[case::stored_doctype(None, "stored doctype")]
#[tokio::test]
async fn mso_refresh_rejects_credential_of_other_doctype(
    #[case] offered_doctype: Option<&str>,
    #[case] expected_reason: &str,
) {
    let mut credential = CredentialBuilder {
        role: CredentialRole::Holder,
        ..generic_credential_did_with_holder_identifier().into()
    }
    .build();
    {
        let mut format = credential
            .holder_mut()
            .unwrap()
            .data
            .format
            .as_mut()
            .await
            .unwrap();
        format.format = "MDOC".into();
        format.ecosystem_schema_id = "org.iso.18013.5.1.mDL".to_string();
    }
    let configuration = HolderCredentialConfiguration::from(TestHolderCredentialConfiguration {
        credential_configuration_id: "mdl".to_string(),
        format: "mso_mdoc".to_string(),
        ..Default::default()
    });
    let configuration = HolderCredentialConfiguration {
        metadata: CredentialConfiguration {
            doctype: offered_doctype.map(str::to_string),
            ..configuration.metadata
        },
        ..configuration
    };

    let mut formatter = MockCredentialFormatter::new();
    formatter
        .expect_extract_credentials()
        .once()
        .returning(|_, _, _| {
            // the issuer renews the MSO of the mDL as another document type
            Ok(DetailCredential {
                issuance_date: None,
                valid_from: None,
                valid_until: Some(now_utc() + Duration::days(1)),
                update_at: None,
                invalid_before: None,
                issuer: IdentifierDetails::Did("did:example:issuer".parse().unwrap()),
                subject: None,
                claims: [(
                    "doctype".to_string(),
                    CredentialClaim {
                        selectively_disclosable: false,
                        metadata: true,
                        value: CredentialClaimValue::String("eu.europa.ec.eudi.pid.1".to_string()),
                    },
                )]
                .into(),
                status: None,
                r#type: ParsedCredentialType::Mdoc {
                    doctype: "CredentialSchemaId".to_string(),
                },
            })
        });
    let formatter = Arc::new(formatter);
    let mut formatter_provider = MockCredentialFormatterProvider::default();
    formatter_provider
        .expect_get_credential_formatter()
        .with(eq(CredentialFormat::from("MDOC")))
        .returning(move |_| Ok(formatter.clone()));

    // the stored credential is left unchanged, so no blob or credential update is expected
    let protocol = setup_protocol(TestInputs {
        formatter_provider,
        config: dummy_config(),
        ..Default::default()
    });
    let organisation = dummy_organisation(None);
    let interaction = interaction_for(
        &credential,
        &HolderInteractionData::from(TestHolderInteractionData::default()),
    )
    .await;

    let result = protocol
        .holder_process_refresh(
            &configuration,
            vec![],
            SubmitIssuerResponse {
                credentials: vec!["refreshed".into()],
                ..Default::default()
            },
            &organisation,
            Some(credential),
            &interaction,
        )
        .await;

    let_assert!(Err(IssuanceProtocolError::IncorrectCredentialSchemaType(reason)) = result);
    assert!(reason.contains(expected_reason), "{reason}");
}

#[tokio::test]
async fn refresh_resolves_the_issued_format_independently_of_schema_order() {
    let mut item = generic_credential_did();
    item = CredentialBuilder {
        role: CredentialRole::Holder,
        r#type: CredentialType::BatchItem,
        ..item.into()
    }
    .build();
    let issued_format = item
        .holder()
        .unwrap()
        .data
        .format
        .as_ref()
        .await
        .unwrap()
        .to_owned();
    let mut unrelated_format = issued_format.clone();
    unrelated_format.id = CredentialSchemaFormatId::new();
    unrelated_format.format = "MDOC".into();
    let mut schema = item.common().schema.as_ref().await.unwrap().to_owned();
    // The first schema format is deliberately not the issued format.
    schema.formats = vec![unrelated_format, issued_format.clone()].into();
    let parent = {
        let mut updated_credential = accepted_batch_parent();
        updated_credential.common_mut().schema = schema.into();
        updated_credential
    };
    let configuration = HolderCredentialConfiguration::from(TestHolderCredentialConfiguration {
        credential_configuration_id: "jwt".to_string(),
        format: "jwt_vc_json".to_string(),
        credential_id: Some(parent.common().id),
        credential_schema_format_id: Some(issued_format.id),
        ..Default::default()
    });
    let protocol = setup_protocol(TestInputs {
        config: dummy_config(),
        ..Default::default()
    });

    let format = protocol
        .get_batch_schema_format(&parent, &configuration, FormatType::Jwt)
        .await
        .unwrap();

    assert_eq!(format.id, issued_format.id);
}

#[rstest::rstest]
#[case::both_notifications_succeed(204)]
#[case::first_notification_fails(400)]
#[tokio::test]
async fn rejection_notifies_every_associated_configuration(#[case] first_status: u16) {
    let server = MockServer::start().await;
    let mut parent = accepted_batch_parent();
    let mut data = holder_interaction_data(json!([
        {"credential_configuration_id": "first", "format": "jwt_vc_json", "credential_id": parent.common().id, "notification_ids": ["first"]},
        {"credential_configuration_id": "second", "format": "mso_mdoc", "credential_id": parent.common().id, "notification_ids": ["second"]},
        {"credential_configuration_id": "failed", "format": "jwt_vc_json", "notification_ids": ["failed"]},
        {"credential_configuration_id": "other", "format": "jwt_vc_json", "credential_id": Uuid::new_v4(), "notification_ids": ["other"]}
    ]));
    data.issuer_metadata.notification_endpoint = Some(format!("{}/notification", server.uri()));
    data.state.tokens.access_token = Some(
        encrypt_data(
            &SecretSlice::from(b"token".to_vec()),
            &SecretSlice::from(vec![0; 32]),
        )
        .unwrap(),
    );
    parent.common_mut().interaction = Some(interaction_for(&parent, &data).await.into());
    for (id, status) in [("first", first_status), ("second", 204)] {
        Mock::given(method(Method::POST))
            .and(path("/notification"))
            .and(body_json(
                json!({"notification_id": id, "event": "credential_deleted"}),
            ))
            .respond_with(ResponseTemplate::new(status))
            .expect(1)
            .mount(&server)
            .await;
    }
    let protocol = setup_protocol(TestInputs::default());

    let result = protocol.holder_reject_credential(parent).await;

    // Attempt both associated notifications, including when the first one fails.
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
    assert_eq!(result.is_ok(), first_status == 204);
    if let Err(error) = result {
        assert!(error.to_string().contains("first"));
    }
}

/// A DPoP context signing with a stub key, as [`OpenID4VCIFinal1_0::dpop_context`] builds it from
/// the binding key of an interaction.
fn dpop_context(nonce: Option<&str>) -> DpopContext {
    let mut signature_provider = MockSignatureProvider::new();
    signature_provider
        .expect_jose_alg()
        .returning(|| Ok("ES256".to_string()));
    signature_provider
        .expect_sign()
        .returning(|_| Ok(vec![0; 64]));

    DpopContext::new(
        KeyId::new(),
        Box::new(signature_provider),
        PublicJwk::Ec(PublicJwkEc {
            alg: None,
            r#use: None,
            kid: None,
            crv: "P-256".to_string(),
            x: "igrFmi0whuihKnj9R3Om1SoMph72wUGeFaBbzG2vzns".to_owned(),
            y: Some("efsX5b10x8yjyrj4ny3pGfLcY7Xby1KzgqOdqnsrJIM".to_owned()),
        }),
        nonce.map(ToOwned::to_owned),
    )
}

fn sent_dpop_proofs(requests: &[wiremock::Request]) -> Vec<DecomposedJwt<DPoPClaims>> {
    requests
        .iter()
        .map(|request| {
            let proof = request
                .headers
                .get("DPoP")
                .expect("request carries a DPoP proof")
                .to_str()
                .unwrap();
            Jwt::<DPoPClaims>::decompose_token(proof).unwrap()
        })
        .collect()
}

#[tokio::test]
async fn test_dpop_request_is_repeated_with_the_nonce_demanded_by_the_issuer() {
    let mock_server = MockServer::start().await;

    Mock::given(method(Method::POST))
        .and(path("/credential"))
        .respond_with(
            ResponseTemplate::new(401)
                .insert_header("DPoP-Nonce", "fresh-nonce")
                .insert_header("WWW-Authenticate", r#"DPoP error="use_dpop_nonce""#),
        )
        .up_to_n_times(1)
        .expect(1)
        .mount(&mock_server)
        .await;
    Mock::given(method(Method::POST))
        .and(path("/credential"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
        .expect(1)
        .mount(&mock_server)
        .await;

    let protocol = setup_protocol(TestInputs::default());
    let context = dpop_context(None);
    let access_token = SecretString::from("access-token");
    let url = format!("{}/credential?query=ignored", mock_server.uri());

    let response = protocol
        .send_authorized_request(
            Some(&context),
            HttpMethod::Post,
            &url,
            Some(&access_token),
            |request| request.json(json!({"credential": "configuration"})),
        )
        .await
        .unwrap();

    assert!(response.status.is_success());
    // the nonce of the retry is kept for the requests that follow
    assert_eq!(Some("fresh-nonce".to_string()), context.nonce());

    let requests = mock_server.received_requests().await.unwrap();
    assert_eq!(2, requests.len());
    for request in &requests {
        assert_eq!(
            "DPoP access-token",
            request.headers.get("Authorization").unwrap()
        );
    }

    let proofs = sent_dpop_proofs(&requests);
    for proof in &proofs {
        assert_eq!(Some(DPOP_JWT_TYPE), proof.header.r#type.as_deref());
        assert_eq!("ES256", proof.header.algorithm);
        assert!(proof.header.jwk.is_some());
        assert!(proof.payload.jwt_id.is_some());
        assert!(proof.payload.issued_at.is_some());
        assert_eq!("POST", proof.payload.custom.htm);
        // the `htu` claim carries no query
        assert_eq!(
            format!("{}/credential", mock_server.uri()),
            proof.payload.custom.htu.to_string()
        );
        assert_eq!(
            Some(SHA256.hash_base64_url(b"access-token").unwrap()),
            proof.payload.custom.ath
        );
    }
    assert_eq!(None, proofs[0].payload.custom.nonce);
    assert_eq!(
        Some("fresh-nonce".to_string()),
        proofs[1].payload.custom.nonce
    );
    assert_ne!(proofs[0].payload.jwt_id, proofs[1].payload.jwt_id);
}

#[tokio::test]
async fn test_dpop_request_is_not_repeated_without_a_new_nonce() {
    let mock_server = MockServer::start().await;

    // the issuer asks for a nonce but provides none, so repeating the request is pointless
    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({"error": "use_dpop_nonce"})))
        .expect(1)
        .mount(&mock_server)
        .await;

    let protocol = setup_protocol(TestInputs::default());
    let context = dpop_context(Some("known-nonce"));

    let response = protocol
        .send_authorized_request(
            Some(&context),
            HttpMethod::Post,
            &format!("{}/token", mock_server.uri()),
            None,
            |request| request.json(json!({})),
        )
        .await
        .unwrap();

    assert_eq!(400, response.status.0);
    assert_eq!(Some("known-nonce".to_string()), context.nonce());

    let requests = mock_server.received_requests().await.unwrap();
    assert_eq!(1, requests.len());
    let proof = sent_dpop_proofs(&requests).pop().unwrap();
    assert_eq!(Some("known-nonce".to_string()), proof.payload.custom.nonce);
    // without an access token the proof does not bind one
    assert_eq!(None, proof.payload.custom.ath);
    assert!(requests[0].headers.get("Authorization").is_none());
}

#[tokio::test]
async fn test_request_without_dpop_uses_the_bearer_scheme() {
    let mock_server = MockServer::start().await;
    Mock::given(method(Method::POST))
        .and(path("/credential"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&mock_server)
        .await;

    let protocol = setup_protocol(TestInputs::default());
    protocol
        .send_authorized_request(
            None,
            HttpMethod::Post,
            &format!("{}/credential", mock_server.uri()),
            Some(&SecretString::from("access-token")),
            |request| request.json(json!({})),
        )
        .await
        .unwrap();

    let requests = mock_server.received_requests().await.unwrap();
    assert_eq!(
        "Bearer access-token",
        requests[0].headers.get("Authorization").unwrap()
    );
    assert!(requests[0].headers.get("DPoP").is_none());
}

#[tokio::test]
async fn test_swiyu_dpop_nonce_is_fetched_from_the_nonce_endpoint_before_the_first_proof() {
    let mock_server = MockServer::start().await;
    Mock::given(method(Method::POST))
        .and(path("/nonce"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("DPoP-Nonce", "endpoint-nonce")
                .set_body_json(json!({"c_nonce": "c-nonce"})),
        )
        .expect(1)
        .mount(&mock_server)
        .await;
    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(2)
        .mount(&mock_server)
        .await;

    let protocol = setup_protocol(TestInputs::default());
    // the nonce stored from a previous flow is outdated
    let context = dpop_context(Some("stored-nonce")).with_swiyu_nonce_endpoint(
        Arc::new(ReqwestClient::default()),
        format!("{}/nonce", mock_server.uri()),
    );

    for _ in 0..2 {
        protocol
            .send_authorized_request(
                Some(&context),
                HttpMethod::Post,
                &format!("{}/token", mock_server.uri()),
                None,
                |request| request.json(json!({})),
            )
            .await
            .unwrap();
    }

    let requests = mock_server.received_requests().await.unwrap();
    assert_eq!(
        vec!["/nonce", "/token", "/token"],
        requests
            .iter()
            .map(|request| request.url.path())
            .collect::<Vec<_>>()
    );
    // the nonce endpoint is called only once per flow
    for proof in sent_dpop_proofs(&requests[1..]) {
        assert_eq!(
            Some("endpoint-nonce".to_string()),
            proof.payload.custom.nonce
        );
    }
}

#[tokio::test]
async fn test_swiyu_dpop_nonce_is_not_fetched_again_after_the_nonce_endpoint_was_called() {
    let mock_server = MockServer::start().await;
    Mock::given(method(Method::POST))
        .and(path("/nonce"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("DPoP-Nonce", "endpoint-nonce")
                .set_body_json(json!({"c_nonce": "c-nonce"})),
        )
        .expect(1)
        .mount(&mock_server)
        .await;
    Mock::given(method(Method::POST))
        .and(path("/credential"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&mock_server)
        .await;

    let protocol = setup_protocol(TestInputs::default());
    let nonce_endpoint = format!("{}/nonce", mock_server.uri());
    let context = dpop_context(None)
        .with_swiyu_nonce_endpoint(Arc::new(ReqwestClient::default()), nonce_endpoint.clone());

    // the credential request fetches its `c_nonce` first, which seeds the DPoP nonce as well
    let c_nonce = protocol
        .holder_fetch_nonce(Some(&nonce_endpoint), Some(&context))
        .await
        .unwrap();
    assert_eq!(Some("c-nonce".to_string()), c_nonce);

    protocol
        .send_authorized_request(
            Some(&context),
            HttpMethod::Post,
            &format!("{}/credential", mock_server.uri()),
            Some(&SecretString::from("access-token")),
            |request| request.json(json!({})),
        )
        .await
        .unwrap();

    let requests = mock_server.received_requests().await.unwrap();
    assert_eq!(2, requests.len());
    let proof = sent_dpop_proofs(&requests[1..]).pop().unwrap();
    assert_eq!(
        Some("endpoint-nonce".to_string()),
        proof.payload.custom.nonce
    );
}

/// An offer the holder has not accepted yet, carrying the DPoP signing algorithms the
/// authorization server advertised.
fn dpop_offer(dpop_signing_algs: Option<&[&str]>) -> (Interaction, HolderInteractionData) {
    let interaction_data = HolderInteractionData::from(TestHolderInteractionData {
        issuer_url: "https://issuer.example.com/".to_string(),
        dpop_signing_alg_values_supported: dpop_signing_algs
            .map(|algs| algs.iter().map(ToString::to_string).collect()),
        ..Default::default()
    });

    let interaction = interaction_from_handle_invitation(
        Some(serde_json::to_vec(&interaction_data).unwrap()),
        get_dummy_date(),
        dummy_organisation(None),
    );
    (interaction, interaction_data)
}

fn dpop_params() -> serde_json::Value {
    let mut params = test_params("openid-credential-offer");
    params["holder"]["dpopKeyStorage"] = json!("INTERNAL");
    params
}

#[tokio::test]
async fn test_dpop_binding_key_is_created_on_accept_and_attached_to_the_interaction() {
    let (interaction, interaction_data) = dpop_offer(Some(&["ES256"]));

    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_key_algorithm_from_jose_alg()
        .returning(|alg| (alg == "ES256").then(|| (KeyAlgorithmType::Ecdsa, Arc::new(Ecdsa) as _)));

    let mut key_provider = MockKeyProvider::new();
    key_provider
        .expect_get_key_storage()
        .once()
        .returning(|storage_type| {
            assert_eq!("INTERNAL", storage_type.as_str());
            let mut key_storage = MockKeyStorage::new();
            key_storage
                .expect_generate()
                .once()
                .returning(|_, algorithm, _| {
                    assert_eq!(KeyAlgorithmType::Ecdsa, algorithm);
                    Ok(StorageGeneratedKey {
                        public_key: vec![1; 32],
                        key_reference: Some(vec![2; 32]),
                    })
                });
            Ok(Arc::new(key_storage))
        });

    let mut key_repository = MockKeyRepository::new();
    key_repository
        .expect_create_key()
        .once()
        .returning(|key| Ok(key.id));

    let attached_key_id = Arc::new(std::sync::Mutex::new(None));
    let interaction_id = interaction.id;
    let attached = attached_key_id.clone();
    let mut interaction_repository = MockInteractionRepository::new();
    interaction_repository
        .expect_update_interaction()
        .once()
        .returning(move |id, request| {
            assert_eq!(interaction_id, id);
            *attached.lock().unwrap() = request.dpop_key.flatten();
            Ok(())
        });

    let protocol = setup_protocol(TestInputs {
        key_algorithm_provider,
        key_provider,
        key_repository,
        interaction_repository,
        params: Some(dpop_params()),
        ..Default::default()
    });

    let key = protocol
        .create_dpop_binding_key(&interaction, &interaction_data)
        .await
        .unwrap()
        .expect("issuance is DPoP bound");

    assert_eq!(Some(key.id), *attached_key_id.lock().unwrap());
    assert_eq!("INTERNAL", key.storage_id().unwrap().as_str());
    assert_eq!(KeyAlgorithmType::Ecdsa.to_string(), key.key_type);
    assert!(key.autogenerated);
}

#[tokio::test]
async fn test_no_dpop_binding_key_without_advertised_signing_algorithms() {
    let (interaction, interaction_data) = dpop_offer(None);

    // the mocks expect no call: generating or storing a key would fail the test
    let protocol = setup_protocol(TestInputs {
        params: Some(dpop_params()),
        ..Default::default()
    });

    assert!(
        protocol
            .create_dpop_binding_key(&interaction, &interaction_data)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn test_no_dpop_binding_key_without_configured_key_storage() {
    let (interaction, interaction_data) = dpop_offer(Some(&["ES256"]));

    let protocol = setup_protocol(TestInputs::default());

    assert!(
        protocol
            .create_dpop_binding_key(&interaction, &interaction_data)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn test_no_dpop_binding_key_for_unsupported_signing_algorithms() {
    let (interaction, interaction_data) = dpop_offer(Some(&["ES256"]));

    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_key_algorithm_from_jose_alg()
        .returning(|_| None);

    let protocol = setup_protocol(TestInputs {
        key_algorithm_provider,
        params: Some(dpop_params()),
        ..Default::default()
    });

    assert!(
        protocol
            .create_dpop_binding_key(&interaction, &interaction_data)
            .await
            .unwrap()
            .is_none()
    );
}

fn client_attestation_offer() -> (Interaction, HolderInteractionData) {
    let (interaction, mut interaction_data) = dpop_offer(Some(&["ES256"]));
    interaction_data
        .authorization_server_metadata
        .client_attestation_pop_signing_alg_values_supported = Some(vec!["ES256".to_string()]);
    (interaction, interaction_data)
}

fn es256_key_algorithm_provider() -> MockKeyAlgorithmProvider {
    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_key_algorithm_from_jose_alg()
        .returning(|alg| (alg == "ES256").then(|| (KeyAlgorithmType::Ecdsa, Arc::new(Ecdsa) as _)));
    key_algorithm_provider
}

fn client_attestation_key_params() -> serde_json::Value {
    let mut params = dpop_params();
    params["holder"]["clientAttestationKeyStorage"] = json!("INTERNAL");
    params
}

/// Captures the client attestation key the interaction is updated with
fn expect_client_attestation_key_update(
    interaction_id: InteractionId,
) -> (
    MockInteractionRepository,
    Arc<std::sync::Mutex<Option<KeyId>>>,
) {
    let attached_key_id = Arc::new(std::sync::Mutex::new(None));
    let attached = attached_key_id.clone();
    let mut interaction_repository = MockInteractionRepository::new();
    interaction_repository
        .expect_update_interaction()
        .once()
        .returning(move |id, request| {
            assert_eq!(interaction_id, id);
            *attached.lock().unwrap() = request.client_attestation_key.flatten();
            Ok(())
        });
    (interaction_repository, attached_key_id)
}

#[tokio::test]
async fn test_dpop_key_is_used_as_client_attestation_key() {
    let (interaction, interaction_data) = client_attestation_offer();
    let dpop_key = Key {
        key_type: KeyAlgorithmType::Ecdsa.to_string(),
        ..dummy_key()
    };
    let (interaction_repository, attached_key_id) =
        expect_client_attestation_key_update(interaction.id);

    // no key is generated: the key provider and key repository mocks expect no call
    let protocol = setup_protocol(TestInputs {
        key_algorithm_provider: es256_key_algorithm_provider(),
        interaction_repository,
        params: Some(client_attestation_key_params()),
        ..Default::default()
    });

    let key = protocol
        .client_attestation_key(&interaction, &interaction_data, Some(&dpop_key))
        .await
        .unwrap();

    assert_eq!(dpop_key.id, key.id);
    assert_eq!(Some(dpop_key.id), *attached_key_id.lock().unwrap());
}

#[tokio::test]
async fn test_client_attestation_key_is_generated_for_unsupported_dpop_key_algorithm() {
    let (interaction, interaction_data) = client_attestation_offer();
    // EdDSA, while the issuer supports ES256 client attestation PoPs only
    let dpop_key = dummy_key();
    let (interaction_repository, attached_key_id) =
        expect_client_attestation_key_update(interaction.id);

    let mut key_provider = MockKeyProvider::new();
    key_provider
        .expect_get_key_storage()
        .once()
        .returning(|storage_type| {
            assert_eq!("INTERNAL", storage_type.as_str());
            let mut key_storage = MockKeyStorage::new();
            key_storage
                .expect_generate()
                .once()
                .returning(|_, algorithm, _| {
                    assert_eq!(KeyAlgorithmType::Ecdsa, algorithm);
                    Ok(StorageGeneratedKey {
                        public_key: vec![1; 32],
                        key_reference: Some(vec![2; 32]),
                    })
                });
            Ok(Arc::new(key_storage))
        });
    let mut key_repository = MockKeyRepository::new();
    key_repository
        .expect_create_key()
        .once()
        .returning(|key| Ok(key.id));

    let protocol = setup_protocol(TestInputs {
        key_algorithm_provider: es256_key_algorithm_provider(),
        key_provider,
        key_repository,
        interaction_repository,
        params: Some(client_attestation_key_params()),
        ..Default::default()
    });

    let key = protocol
        .client_attestation_key(&interaction, &interaction_data, Some(&dpop_key))
        .await
        .unwrap();

    assert_ne!(dpop_key.id, key.id);
    assert_eq!(Some(key.id), *attached_key_id.lock().unwrap());
    assert_eq!("INTERNAL", key.storage_id().unwrap().as_str());
    assert_eq!(KeyAlgorithmType::Ecdsa.to_string(), key.key_type);
    assert!(key.autogenerated);
}

#[tokio::test]
async fn test_client_attestation_key_requires_key_storage_without_dpop_key() {
    let (interaction, interaction_data) = client_attestation_offer();

    let protocol = setup_protocol(TestInputs {
        key_algorithm_provider: es256_key_algorithm_provider(),
        params: Some(dpop_params()),
        ..Default::default()
    });

    assert!(
        protocol
            .client_attestation_key(&interaction, &interaction_data, None)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn test_client_attestation_key_of_the_interaction_is_reused() {
    let (mut interaction, interaction_data) = client_attestation_offer();
    let stored_key = Key {
        key_type: KeyAlgorithmType::Ecdsa.to_string(),
        ..dummy_key()
    };
    let mut stored_key_repository = MockKeyRepository::new();
    stored_key_repository.expect_get_key().once().return_once({
        let stored_key = stored_key.clone();
        move |_| Ok(stored_key)
    });
    let stored_key_repository: Arc<dyn KeyRepository> = Arc::new(stored_key_repository);
    interaction.client_attestation_key = Some(Related::new(stored_key.id, stored_key_repository));
    let dpop_key = Key {
        key_type: KeyAlgorithmType::Ecdsa.to_string(),
        ..dummy_key()
    };

    // the key the tokens were issued with is used, even if the DPoP key could serve: no key is
    // generated nor the interaction updated
    let protocol = setup_protocol(TestInputs {
        key_algorithm_provider: es256_key_algorithm_provider(),
        params: Some(client_attestation_key_params()),
        ..Default::default()
    });

    let key = protocol
        .client_attestation_key(&interaction, &interaction_data, Some(&dpop_key))
        .await
        .unwrap();

    assert_eq!(stored_key.id, key.id);
}

/// Wallet attestation headers in normal mode, with a Client Attestation PoP carrying no challenge.
fn token_request_attestation_headers(
    wallet_attestation_pop: Option<&str>,
) -> TokenRequestAttestationHeaders {
    let encode =
        |value: Value| Base64UrlSafeNoPadding::encode_to_string(value.to_string()).unwrap();
    let wallet_attestation = format!(
        "{}.{}.c2lnbmF0dXJl",
        encode(json!({"alg": "ES256", "typ": "oauth-client-attestation+jwt"})),
        encode(json!({"sub": "wallet-client-id"})),
    );
    TokenRequestAttestationHeaders {
        wallet_attestation,
        wallet_attestation_pop: wallet_attestation_pop.map(ToOwned::to_owned),
        client_attestation_key: dummy_key(),
    }
}

fn protocol_signing_client_attestation_pops() -> OpenID4VCIFinal1_0 {
    let mut key_provider = MockKeyProvider::new();
    key_provider
        .expect_get_signature_provider()
        .returning(|_, _| {
            let mut signature_provider = MockSignatureProvider::new();
            signature_provider
                .expect_jose_alg()
                .returning(|| Ok("ES256".to_string()));
            signature_provider.expect_get_key_id().returning(|| None);
            signature_provider
                .expect_sign()
                .returning(|_| Ok(vec![0; 64]));
            Ok(Box::new(signature_provider))
        });
    setup_protocol(TestInputs {
        key_provider,
        ..Default::default()
    })
}

fn use_attestation_challenge_response(challenge: &str) -> ResponseTemplate {
    ResponseTemplate::new(400)
        .insert_header("OAuth-Client-Attestation-Challenge", challenge)
        .set_body_json(json!({"error": "use_attestation_challenge"}))
}

fn sent_client_attestation_pops(
    requests: &[wiremock::Request],
) -> Vec<DecomposedJwt<OAuthClientAttestationPopCustomClaims>> {
    requests
        .iter()
        .map(|request| {
            let pop = request
                .headers
                .get("OAuth-Client-Attestation-PoP")
                .expect("request carries a Client Attestation PoP")
                .to_str()
                .unwrap();
            Jwt::<OAuthClientAttestationPopCustomClaims>::decompose_token(pop).unwrap()
        })
        .collect()
}

#[tokio::test]
async fn test_token_request_is_repeated_with_the_attestation_challenge_demanded_by_the_issuer() {
    let mock_server = MockServer::start().await;
    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(use_attestation_challenge_response("fresh-challenge"))
        .up_to_n_times(1)
        .expect(1)
        .mount(&mock_server)
        .await;
    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&mock_server)
        .await;

    let protocol = protocol_signing_client_attestation_pops();
    let interaction_data = holder_interaction_data(json!([]));
    let wallet_attestation = token_request_attestation_headers(Some("stale-pop"));

    let response = protocol
        .send_token_request(
            &interaction_data,
            &format!("{}/token", mock_server.uri()),
            None,
            &TokenRequest::PreAuthorizedCode {
                pre_authorized_code: "code".to_string(),
                tx_code: None,
            },
            Some(&wallet_attestation),
        )
        .await
        .unwrap();

    assert!(response.status.is_success());
    let requests = mock_server.received_requests().await.unwrap();
    assert_eq!(2, requests.len());
    for request in &requests {
        assert_eq!(
            wallet_attestation.wallet_attestation.as_str(),
            request.headers.get("OAuth-Client-Attestation").unwrap()
        );
    }
    assert_eq!(
        "stale-pop",
        requests[0]
            .headers
            .get("OAuth-Client-Attestation-PoP")
            .unwrap()
    );
    let renewed_pops = sent_client_attestation_pops(&requests[1..]);
    let_assert!([renewed_pop] = renewed_pops.as_slice());
    assert_eq!(
        Some("fresh-challenge".to_string()),
        renewed_pop.payload.custom.challenge
    );
    assert_eq!(
        Some("wallet-client-id".to_string()),
        renewed_pop.payload.issuer
    );
    assert_eq!(
        Some(vec![interaction_data.issuer_url().to_owned()]),
        renewed_pop.payload.audience
    );
}

#[tokio::test]
async fn test_token_request_is_repeated_only_once_for_an_attestation_challenge() {
    let mock_server = MockServer::start().await;
    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(use_attestation_challenge_response("fresh-challenge"))
        .expect(2)
        .mount(&mock_server)
        .await;

    let protocol = protocol_signing_client_attestation_pops();
    let response = protocol
        .send_token_request(
            &holder_interaction_data(json!([])),
            &format!("{}/token", mock_server.uri()),
            None,
            &TokenRequest::PreAuthorizedCode {
                pre_authorized_code: "code".to_string(),
                tx_code: None,
            },
            Some(&token_request_attestation_headers(Some("stale-pop"))),
        )
        .await
        .unwrap();

    assert_eq!(400, response.status.0);
}

#[tokio::test]
async fn test_token_request_is_not_repeated_for_an_attestation_challenge_in_dpop_combined_mode() {
    let mock_server = MockServer::start().await;
    Mock::given(method(Method::POST))
        .and(path("/token"))
        .respond_with(use_attestation_challenge_response("fresh-challenge"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let protocol = setup_protocol(TestInputs::default());
    let response = protocol
        .send_token_request(
            &holder_interaction_data(json!([])),
            &format!("{}/token", mock_server.uri()),
            None,
            &TokenRequest::PreAuthorizedCode {
                pre_authorized_code: "code".to_string(),
                tx_code: None,
            },
            Some(&token_request_attestation_headers(None)),
        )
        .await
        .unwrap();

    assert_eq!(400, response.status.0);
}
