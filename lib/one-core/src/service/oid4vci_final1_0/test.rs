use std::assert_matches;
use std::str::FromStr;
use std::sync::Arc;

use assert2::let_assert;
use mockall::predicate::eq;
use one_crypto::Hasher;
use one_crypto::hasher::sha256::SHA256;
use secrecy::ExposeSecret;
use serde_json::json;
use shared_types::{
    BlobId, ClaimSchemaId, CredentialFormat, CredentialId, CredentialSchemaFormatClaimSchemaId,
    CredentialSchemaFormatId, CredentialSchemaId, DidId, IdentifierId, InteractionId,
};
use similar_asserts::assert_eq;
use standardized_types::jwk::{PublicJwk, PublicJwkEc};
use standardized_types::oauth2::TokenType;
use standardized_types::oauth2::token::TokenRequest;
use standardized_types::openid4vci::*;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::OID4VCIFinal1_0Service;
use super::error::{OID4VCIFinal1_0ServiceError, WalletAttestationError};
use super::mapper::allocate_notification_ids;
use super::validator::validate_credential_issuable;
use crate::clock::now_utc;
use crate::config::core_config::{
    BlobStorageType, CoreConfig, Fields, FormatType, KeyAlgorithmType, Params,
};
use crate::error::{ErrorCode, ErrorCodeMixin};
use crate::model::blob::BlobType;
use crate::model::claim_schema::ClaimSchema;
use crate::model::credential::{
    Credential, CredentialCommon, CredentialRole, CredentialStateEnum, CredentialType,
    GetCredentialList,
};
use crate::model::credential_schema::{CredentialSchema, KeyStorageSecurity, WalletAttestation};
use crate::model::credential_schema_format::CredentialSchemaFormat;
use crate::model::credential_schema_format_claim_schema::CredentialSchemaFormatClaimSchema;
use crate::model::did::Did;
use crate::model::identifier::{Identifier, IdentifierType};
use crate::model::interaction::{Interaction, InteractionType};
use crate::model::localized_text::{LocalizedText, LocalizedTextEntityType, LocalizedTextField};
use crate::model::organisation::Organisation;
use crate::proto::certificate_validator::MockCertificateValidator;
use crate::proto::credential_schema::importer::MockCredentialSchemaImporter;
use crate::proto::dpop_handler::MockDpopHandler;
use crate::proto::ecosystem_resolver::EcosystemResolverProto;
use crate::proto::http_client::MockHttpClient;
use crate::proto::identifier_creator::{MockIdentifierCreator, RemoteIdentifierRelation};
use crate::proto::session_provider::{MockSessionProvider, NoSessionProvider};
use crate::proto::transaction_manager::NoTransactionManager;
use crate::proto::wallet_instance::MockHolderWalletUnitProto;
use crate::provider::blob_storage::MockBlobStorage;
use crate::provider::blob_storage::provider::MockBlobStorageProvider;
use crate::provider::caching_loader::openid_metadata::MockOpenIDMetadataFetcher;
use crate::provider::credential_formatter::MockCredentialFormatter;
use crate::provider::credential_formatter::model::FormatterCapabilities;
use crate::provider::credential_formatter::provider::MockCredentialFormatterProvider;
use crate::provider::did_method::model::{DidDocument, DidVerificationMethod};
use crate::provider::did_method::provider::MockDidMethodProvider;
use crate::provider::ecosystem::directory::MockEcosystemDirectory;
use crate::provider::issuance_protocol::MockIssuanceProtocol;
use crate::provider::issuance_protocol::error::{IssuanceProtocolError, OpenID4VCIError};
use crate::provider::issuance_protocol::model::IssuedCredential;
use crate::provider::issuance_protocol::openid4vci_final1_0::OpenID4VCIFinal1_0;
use crate::provider::issuance_protocol::openid4vci_final1_0::model::{
    FormatNotification, OpenID4VCIIssuerInteractionDataDTO, SwissProfileHeader,
};
use crate::provider::issuance_protocol::provider::MockIssuanceProtocolProvider;
use crate::provider::key_algorithm::key::{
    KeyHandle, MockSignaturePublicKeyHandle, SignatureKeyHandle,
};
use crate::provider::key_algorithm::model::{
    Features as KeyAlgorithmFeatures, KeyAlgorithmCapabilities,
};
use crate::provider::key_algorithm::provider::MockKeyAlgorithmProvider;
use crate::provider::key_algorithm::{KeyAlgorithm, MockKeyAlgorithm};
use crate::provider::key_security_level::provider::MockKeySecurityLevelProvider;
use crate::provider::key_storage::provider::MockKeyProvider;
use crate::provider::revocation::provider::MockRevocationMethodProvider;
use crate::repository::credential_repository::MockCredentialRepository;
use crate::repository::credential_schema_repository::MockCredentialSchemaRepository;
use crate::repository::did_repository::MockDidRepository;
use crate::repository::error::DataLayerError;
use crate::repository::history_repository::MockHistoryRepository;
use crate::repository::identifier_repository::MockIdentifierRepository;
use crate::repository::instance_repository::MockInstanceRepository;
use crate::repository::interaction_repository::MockInteractionRepository;
use crate::repository::key_repository::MockKeyRepository;
use crate::repository::revocation_list_repository::MockRevocationListRepository;
use crate::repository::wallet_attestation_repository::MockWalletAttestationRepository;
use crate::service::oid4vci_final1_0::dto::{
    CredentialRequestPayload, CredentialResponsePayload, OID4VCIFinal1_0IssuerMetadataResponseEnum,
    OID4VCIFinal1_0MetadataResponseTypeEnum,
};
use crate::service::oid4vci_final1_0::resolver::MockIssuerMetadataFetcher;
use crate::service::test_utilities::{self, CredentialBuilder, *};

#[derive(Default)]
struct Mocks {
    pub credential_schema_repository: MockCredentialSchemaRepository,
    pub credential_repository: MockCredentialRepository,
    pub interaction_repository: MockInteractionRepository,
    pub identifier_repository: MockIdentifierRepository,
    pub revocation_list_repository: MockRevocationListRepository,
    pub config: CoreConfig,
    pub exchange_provider: MockIssuanceProtocolProvider,
    pub did_method_provider: MockDidMethodProvider,
    pub key_algorithm_provider: MockKeyAlgorithmProvider,
    pub key_provider: MockKeyProvider,
    pub revocation_method_provider: MockRevocationMethodProvider,
    pub certificate_validator: MockCertificateValidator,
    pub blob_storage_provider: MockBlobStorageProvider,
    pub identifier_creator: MockIdentifierCreator,
    pub credential_issuer_metadata_cache: MockIssuerMetadataFetcher<SwissProfileHeader>,
    pub formatter_provider: MockCredentialFormatterProvider,
    pub ecosystem_provider: MockEcosystemDirectory,
    pub history_repository: MockHistoryRepository,
    pub dpop_handler: MockDpopHandler,
}

fn setup_service(mocks: Mocks) -> OID4VCIFinal1_0Service {
    let interaction_repository = Arc::new(mocks.interaction_repository);
    OID4VCIFinal1_0Service::new(
        Some("http://127.0.0.1:3000".to_string()),
        Arc::new(mocks.credential_schema_repository),
        Arc::new(mocks.credential_repository),
        interaction_repository.clone(),
        Arc::new(mocks.identifier_repository),
        Arc::new(mocks.revocation_list_repository),
        Arc::new(mocks.config),
        Arc::new(mocks.exchange_provider),
        Arc::new(mocks.did_method_provider),
        Arc::new(mocks.key_algorithm_provider),
        Arc::new(mocks.key_provider),
        Arc::new(mocks.revocation_method_provider),
        Arc::new(mocks.certificate_validator),
        Arc::new(mocks.blob_storage_provider),
        Arc::new(NoTransactionManager),
        Arc::new(mocks.identifier_creator),
        Arc::new(mocks.credential_issuer_metadata_cache),
        Arc::new(mocks.formatter_provider),
        Arc::new(EcosystemResolverProto::new(
            interaction_repository,
            Arc::new(mocks.ecosystem_provider),
            Arc::new(mocks.history_repository),
            Arc::new(NoSessionProvider),
        )),
        Arc::new(mocks.dpop_handler),
    )
}

#[derive(Default)]
pub struct ProtocolMocks {
    pub client: MockHttpClient,
    pub metadata_cache: MockOpenIDMetadataFetcher,
    pub credential_repository: MockCredentialRepository,
    pub key_repository: MockKeyRepository,
    pub identifier_creator: MockIdentifierCreator,
    pub credential_schema_importer: MockCredentialSchemaImporter,
    pub credential_schema_repository: MockCredentialSchemaRepository,
    pub formatter_provider: MockCredentialFormatterProvider,
    pub revocation_provider: MockRevocationMethodProvider,
    pub did_method_provider: MockDidMethodProvider,
    pub key_algorithm_provider: MockKeyAlgorithmProvider,
    pub key_provider: MockKeyProvider,
    pub key_security_level_provider: MockKeySecurityLevelProvider,
    pub blob_storage_provider: MockBlobStorageProvider,
    pub holder_wallet_unit_proto: MockHolderWalletUnitProto,
    pub holder_wallet_unit_repository: MockInstanceRepository,
    pub certificate_validator: MockCertificateValidator,
    pub history_repository: MockHistoryRepository,
    pub session_provider: MockSessionProvider,
    pub interaction_repository: MockInteractionRepository,
    pub identifier_repository: MockIdentifierRepository,
    pub did_repository: MockDidRepository,
    pub wallet_attestation_repository: MockWalletAttestationRepository,
}

fn setup_protocol(protocol_mocks: ProtocolMocks) -> OpenID4VCIFinal1_0 {
    OpenID4VCIFinal1_0::new(
        Arc::new(protocol_mocks.client),
        Arc::new(protocol_mocks.metadata_cache),
        Arc::new(protocol_mocks.credential_repository),
        Arc::new(protocol_mocks.key_repository),
        Arc::new(protocol_mocks.identifier_creator),
        Arc::new(protocol_mocks.credential_schema_importer),
        Arc::new(protocol_mocks.credential_schema_repository),
        Arc::new(protocol_mocks.formatter_provider),
        Arc::new(protocol_mocks.revocation_provider),
        Arc::new(protocol_mocks.did_method_provider),
        Arc::new(protocol_mocks.key_algorithm_provider),
        Arc::new(protocol_mocks.key_provider),
        Arc::new(protocol_mocks.key_security_level_provider),
        Arc::new(protocol_mocks.blob_storage_provider),
        Some("http://127.0.0.1:3000".to_string()),
        Arc::new(generic_config().core),
        json!({
            "preAuthorizedCodeExpiresInSeconds": 0,
            "tokenExpiresInSeconds": 0,
            "refreshExpiresInSeconds": 0,
            "encryption": "93d9182795f0d1bec61329fc2d18c4b4c1b7e65e69e20ec30a2101a9875fff7e",
            "redirectUri": {
                "enabled": false,
                "allowedSchemes": []
            },
            "oauthAttestationLeewaySeconds": 0,
            "keyAttestationLeewaySeconds": 0,
        }),
        "configId".into(),
        Arc::new(protocol_mocks.holder_wallet_unit_proto),
        Arc::new(protocol_mocks.holder_wallet_unit_repository),
        Arc::new(protocol_mocks.certificate_validator),
        Arc::new(protocol_mocks.history_repository),
        Arc::new(protocol_mocks.session_provider),
        Arc::new(protocol_mocks.interaction_repository),
        Arc::new(protocol_mocks.identifier_repository),
        Arc::new(protocol_mocks.did_repository),
        Arc::new(protocol_mocks.wallet_attestation_repository),
        Arc::new(NoTransactionManager),
    )
    .unwrap()
}

fn generic_organisation() -> Organisation {
    let now = crate::clock::now_utc();
    Organisation {
        created_date: now,
        last_modified: now,
        ..dummy_organisation(None)
    }
}

fn generic_credential_schema() -> CredentialSchema {
    let now = crate::clock::now_utc();
    let credential_schema_id = CredentialSchemaId::new();

    let claim_schemas = {
        let claim_schema_id = ClaimSchemaId::new();
        vec![ClaimSchema {
            array: false,
            created_date: get_dummy_date(),
            last_modified: get_dummy_date(),
            data_type: "STRING".to_string(),
            key: "key".to_string(),
            id: claim_schema_id,
            metadata: false,
            required: true,
            translations: vec![LocalizedText {
                entity_id: claim_schema_id.into(),
                field: LocalizedTextField::Name,
                created_date: get_dummy_date(),
                last_modified: get_dummy_date(),
                lang: "en".to_string(),
                value: "key".to_string(),
                entity_type: LocalizedTextEntityType::ClaimSchema,
            }]
            .into(),
        }]
    };

    let format_id = CredentialSchemaFormatId::new();
    CredentialSchema {
        expiration: None,
        ecosystem: None,
        batch_size: None,
        allow_revocation: false,
        id: credential_schema_id,
        deleted_at: None,
        imported_source_url: "CORE_URL".to_string(),
        created_date: now,
        last_modified: now,
        name: "SchemaName".to_string(),
        wallet_attestation: WalletAttestation {
            require_instance_attestation: false,
            key_storage_security_level: Some(KeyStorageSecurity::Basic),
            preferred_key_storage_attestation_lifetime: None,
            preferred_instance_attestation_lifetime: None,
            monitor_credential_lifetime: false,
        },
        formats: vec![CredentialSchemaFormat {
            id: format_id,
            created_date: crate::clock::now_utc(),
            last_modified: crate::clock::now_utc(),
            credential_schema_id,
            format: "JWT".into(),
            ecosystem_schema_id: "CredentialSchemaId".to_owned(),
            claim_mappings: claim_schemas
                .iter()
                .map(|cs| CredentialSchemaFormatClaimSchema {
                    id: CredentialSchemaFormatClaimSchemaId::new(),
                    created_date: get_dummy_date(),
                    last_modified: get_dummy_date(),
                    credential_schema_format_id: format_id,
                    claim_schema_id: cs.id,
                    technical_key: cs.key.to_owned(),
                    namespace: None,
                })
                .collect::<Vec<_>>()
                .into(),
        }]
        .into(),
        claim_schemas: claim_schemas.into(),
        organisation: dummy_organisation(None).into(),
        layout_properties: None,
        allow_suspension: true,
        transaction_code: None,
        translations: Default::default(),
        embedded_disclosure_policy: None,
    }
}

fn dummy_interaction(
    id: Option<InteractionId>,
    pre_authorized_code: bool,
    access_token_expires_at: Option<&str>,
    refresh_token: Option<&str>,
    refresh_token_expires_at: Option<&str>,
) -> Interaction {
    let mut data = json!({
        "pre_authorized_code_used": pre_authorized_code,
        "access_token_hash": id.map(|id| SHA256.hash(format!("{id}.asdfasdfasdf").as_bytes()).unwrap()).unwrap_or_default(),
        "access_token_expires_at": access_token_expires_at.unwrap_or("2099-10-28T07:03:38.4404734Z"),
    });

    if let Some(refresh_token) = refresh_token {
        data.as_object_mut().unwrap().insert(
            "refresh_token_hash".to_string(),
            json!(SHA256.hash(refresh_token.as_bytes()).unwrap()),
        );
    }

    if let Some(refresh_token_expires_at) = refresh_token_expires_at {
        data.as_object_mut().unwrap().insert(
            "refresh_token_expires_at".to_string(),
            json!(refresh_token_expires_at),
        );
    }

    Interaction {
        dpop_key: None,
        client_attestation_key: None,
        id: id.unwrap_or(InteractionId::new()),
        created_date: crate::clock::now_utc(),
        last_modified: crate::clock::now_utc(),
        data: Some(data.to_string().into_bytes()),
        organisation: dummy_organisation(None).into(),
        interaction_type: InteractionType::Issuance,
        expires_at: None,
        ecosystem: None,
        ecosystem_data: Default::default(),
    }
}

/// Adds the notification ids allocated per offered format when issuing the token
async fn with_notification_ids(
    mut interaction: Interaction,
    schema: &CredentialSchema,
) -> Interaction {
    let mut data: serde_json::Value =
        serde_json::from_slice(interaction.data.as_ref().unwrap()).unwrap();
    data["notification_ids"] = schema
        .formats
        .as_ref()
        .await
        .unwrap()
        .iter()
        .map(|format| json!({ "notification_id": notification_id(format.id), "format": format.id }))
        .collect();
    interaction.data = Some(data.to_string().into_bytes());
    interaction
}

fn notification_id(format_id: CredentialSchemaFormatId) -> String {
    format!("notification-{format_id}")
}

fn dummy_credential(
    protocol: &str,
    state: CredentialStateEnum,
    pre_authorized_code: bool,
    schema: CredentialSchema,
    r#type: CredentialType,
) -> Credential {
    let credential = CredentialBuilder {
        protocol: protocol.into(),
        common: CredentialCommon {
            expires_at: None,
            ecosystem: None,
            id: CredentialId::new(),
            created_date: crate::clock::now_utc(),
            issuance_date: None,
            last_modified: crate::clock::now_utc(),
            deleted_at: None,
            redirect_uri: None,
            state,
            state_reason: None,
            schema: schema.into(),
            interaction: Some(
                dummy_interaction(None, pre_authorized_code, None, None, None).into(),
            ),
            profile: None,
        },
        consumed_at: None,
        role: CredentialRole::Issuer,
        r#type,
        claims: Default::default(),
        issuer_identifier: Some(dummy_identifier().into()),
        issuer_certificate: None,
        holder_identifier: None,
        key: Some(crate::service::test_utilities::dummy_key().into()),
        credential_blob_id: Some(BlobId::new()),
        wallet_key_attestation_blob_id: None,
        wallet_instance_attestation_blob_id: None,
        webhook_url: None,
        parent: None,
        embedded_disclosure_policy: None,
        subscriber_information: None,
        format: None,
    }
    .build();
    if r#type == CredentialType::BatchParent {
        crate::service::test_utilities::issuer_credential(credential)
    } else {
        credential
    }
}

/// The issued credential is stored in the existing DB blob, or a new one if there is none
fn expect_credential_blob_stored(
    blob_storage_provider: &mut MockBlobStorageProvider,
    existing_blob_id: Option<BlobId>,
) {
    let mut storage = MockBlobStorage::new();
    match existing_blob_id {
        Some(blob_id) => {
            storage
                .expect_update()
                .once()
                .withf(move |id, request| {
                    *id == blob_id && request.value.as_deref() == Some(b"xyz".as_slice())
                })
                .returning(|_, _| Ok(()));
        }
        None => {
            storage
                .expect_create()
                .once()
                .withf(|blob| blob.r#type == BlobType::Credential && blob.value == b"xyz")
                .returning(|_| Ok(()));
        }
    }
    let storage = Arc::new(storage);
    blob_storage_provider
        .expect_get_blob_storage()
        .with(eq(BlobStorageType::Db))
        .returning(move |_| Ok(storage.clone()));
}

/// What the issuance protocol returns: the credential accepted and bound to the holder.
/// The reserved status list entry shares the id of the credential, see `expect_revocation_entries_linked`.
fn issued_credential(
    mut credential: Credential,
    holder_identifier: Identifier,
    serialized_credential: &str,
) -> IssuedCredential {
    credential.common_mut().state = CredentialStateEnum::Accepted;
    credential
        .issuer_credential_mut()
        .unwrap()
        .data
        .holder_identifier = Some(holder_identifier.into());
    let revocation_entry_id = Uuid::from(credential.common().id).into();
    IssuedCredential {
        credential,
        serialized_credential: serialized_credential.into(),
        unlinked_revocation_entries: vec![revocation_entry_id],
    }
}

/// Each status list entry reserved by `issued_credential` is linked to its own credential
fn expect_revocation_entries_linked(
    revocation_list_repository: &mut MockRevocationListRepository,
    entries: usize,
) {
    revocation_list_repository
        .expect_link_credential_entries()
        .once()
        .withf(move |links| {
            links.len() == entries
                && links.iter().all(|(entry_id, credential_id)| {
                    Uuid::from(*credential_id) == Uuid::from(*entry_id)
                })
        })
        .returning(|_| Ok(()));
}

fn mock_key_algorithm() -> Arc<dyn KeyAlgorithm> {
    let mut algorithm = MockKeyAlgorithm::new();
    algorithm
        .expect_algorithm_type()
        .returning(|| KeyAlgorithmType::Eddsa);
    algorithm.expect_parse_jwk().returning(|_| {
        let mut handle = MockSignaturePublicKeyHandle::new();
        handle.expect_verify().returning(|_, _| Ok(()));
        Ok(KeyHandle::SignatureOnly(SignatureKeyHandle::PublicKeyOnly(
            Arc::new(handle),
        )))
    });
    Arc::new(algorithm)
}

/// Answers the key algorithm capability lookup done while assembling the issuer metadata, so that
/// `credential_response_encryption` is advertised.
fn expect_key_agreement_capability(key_algorithm_provider: &mut MockKeyAlgorithmProvider) {
    let mut algorithm = MockKeyAlgorithm::new();
    algorithm
        .expect_get_capabilities()
        .returning(|| KeyAlgorithmCapabilities {
            features: vec![KeyAlgorithmFeatures::KeyAgreement],
        });
    algorithm.expect_enabled().returning(|| true);
    let algorithm: Arc<dyn KeyAlgorithm> = Arc::new(algorithm);
    key_algorithm_provider
        .expect_key_algorithm_from_type()
        .returning({
            let algorithm = algorithm.clone();
            move |_| Ok(algorithm.clone())
        });
    key_algorithm_provider
        .expect_algorithms()
        .returning(move || vec![(KeyAlgorithmType::Eddsa, algorithm.clone())]);
}

#[tokio::test]
async fn test_oauth_authorization_server_metadata_contains_signed_metadata() {
    let schema = generic_credential_schema();
    let identifier = dummy_identifier();
    let identifier_id = identifier.id;

    let mut credential_schema_repository = MockCredentialSchemaRepository::default();
    {
        let schema = schema.clone();
        credential_schema_repository
            .expect_get_credential_schema()
            .once()
            .with(eq(schema.id))
            .returning(move |_| Ok(schema.clone()));
    }

    let mut identifier_repository = MockIdentifierRepository::default();
    identifier_repository
        .expect_get()
        .once()
        .with(eq(identifier_id))
        .returning(move |_| Ok(identifier.clone()));

    let mut issuer_metadata_cache = MockIssuerMetadataFetcher::default();
    issuer_metadata_cache
        .expect_get_authorization_server_metadata_jwt()
        .once()
        .withf(
            move |protocol_id,
                  credential_schema_id,
                  identifier,
                  metadata,
                  custom_header: &SwissProfileHeader| {
                protocol_id.as_str() == "OPENID4VCI_FINAL1"
                && credential_schema_id == &schema.id
                && identifier.id == identifier_id
                // the JWT must not contain the `signed_metadata` claim itself
                && metadata.signed_metadata.is_none()
                // no ecosystem profile marker outside of swiyu mode
                && custom_header.profile_version.is_none()
                && metadata.issuer.as_str().ends_with(&format!(
                    "/OPENID4VCI_FINAL1/{identifier_id}/{}",
                    credential_schema_id
                ))
            },
        )
        .return_once(|_, _, _, _, _| Ok("signed.metadata.jwt".to_string()));

    let issuance_protocol = setup_protocol(ProtocolMocks::default());
    let mut issuance_protocol_provider = MockIssuanceProtocolProvider::default();
    issuance_protocol_provider
        .expect_get_protocol()
        .return_once(|_| Ok(Arc::new(issuance_protocol)));

    let service = setup_service(Mocks {
        credential_schema_repository,
        identifier_repository,
        credential_issuer_metadata_cache: issuer_metadata_cache,
        exchange_provider: issuance_protocol_provider,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service
        .oauth_authorization_server(&"OPENID4VCI_FINAL1".into(), &identifier_id, &schema.id)
        .await
        .unwrap();

    assert_eq!(
        Some("signed.metadata.jwt".to_string()),
        result.signed_metadata
    );
}

#[tokio::test]
async fn test_oauth_authorization_server_metadata_omits_signed_metadata_without_signing_key() {
    let schema = generic_credential_schema();
    let identifier = dummy_identifier();
    let identifier_id = identifier.id;

    let mut credential_schema_repository = MockCredentialSchemaRepository::default();
    {
        let schema = schema.clone();
        credential_schema_repository
            .expect_get_credential_schema()
            .once()
            .returning(move |_| Ok(schema.clone()));
    }

    let mut identifier_repository = MockIdentifierRepository::default();
    identifier_repository
        .expect_get()
        .once()
        .returning(move |_| Ok(identifier.clone()));

    let mut issuer_metadata_cache = MockIssuerMetadataFetcher::default();
    issuer_metadata_cache
        .expect_get_authorization_server_metadata_jwt()
        .once()
        .return_once(move |_, _, _, _, _| {
            Err(OID4VCIFinal1_0ServiceError::MissingAuthenticationCapableKey(identifier_id))
        });

    let issuance_protocol = setup_protocol(ProtocolMocks::default());
    let mut issuance_protocol_provider = MockIssuanceProtocolProvider::default();
    issuance_protocol_provider
        .expect_get_protocol()
        .return_once(|_| Ok(Arc::new(issuance_protocol)));

    let service = setup_service(Mocks {
        credential_schema_repository,
        identifier_repository,
        credential_issuer_metadata_cache: issuer_metadata_cache,
        exchange_provider: issuance_protocol_provider,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service
        .oauth_authorization_server(&"OPENID4VCI_FINAL1".into(), &identifier_id, &schema.id)
        .await
        .unwrap();

    assert!(result.signed_metadata.is_none());
    assert!(result.token_endpoint.is_some());
}

#[tokio::test]
async fn test_get_issuer_metadata_jwt() {
    let mut did_method_provider = MockDidMethodProvider::default();
    did_method_provider
        .expect_supported_method_names()
        .return_once(|| vec!["key".to_string()]);
    let mut key_algorithm_provider = MockKeyAlgorithmProvider::default();
    key_algorithm_provider
        .expect_supported_storable_jose_alg_ids()
        .return_once(|| vec!["ES256".to_string()]);

    let mut key_algorithm = MockKeyAlgorithm::default();
    key_algorithm
        .expect_storable_jose_alg_ids()
        .return_once(|| vec!["ES256".to_string()]);

    key_algorithm_provider
        .expect_key_algorithm_from_type()
        .with(eq(KeyAlgorithmType::Ecdsa))
        .return_once(move |_| Ok(Arc::new(key_algorithm)));
    expect_key_agreement_capability(&mut key_algorithm_provider);

    let mut formatter = MockCredentialFormatter::default();
    formatter
        .expect_get_capabilities()
        .return_once(|| FormatterCapabilities {
            signing_key_algorithms: vec![KeyAlgorithmType::Ecdsa],
            holder_identifier_types: vec![IdentifierType::Did.into()],
            ..Default::default()
        });

    let mut formatter_provider = MockCredentialFormatterProvider::default();
    formatter_provider
        .expect_get_credential_formatter()
        .with(eq(CredentialFormat::from("JWT")))
        .return_once(move |_| Ok(Arc::new(formatter)));

    let mut credential_schema_repository = MockCredentialSchemaRepository::default();
    let mut schema = generic_credential_schema();
    schema.organisation = generic_organisation().into();

    {
        let clone = schema.clone();
        credential_schema_repository
            .expect_get_credential_schema()
            .times(1)
            .with(eq(schema.id.to_owned()))
            .returning(move |_| Ok(clone.clone()));
    }

    let issuance_protocol = setup_protocol(ProtocolMocks {
        credential_schema_repository,
        did_method_provider,
        key_algorithm_provider,
        formatter_provider,
        ..Default::default()
    });

    let identifier = Identifier {
        organisation: schema.organisation.clone(),
        ..dummy_identifier()
    };
    let identifier_id = identifier.id;

    let mut identifier_repository = MockIdentifierRepository::default();
    identifier_repository
        .expect_get()
        .returning(move |_| Ok(identifier.clone()));

    let mut issuance_protocol_provider = MockIssuanceProtocolProvider::default();
    issuance_protocol_provider
        .expect_get_protocol()
        .return_once(|_| Ok(Arc::new(issuance_protocol)));

    let service = setup_service(Mocks {
        exchange_provider: issuance_protocol_provider,
        config: generic_config().core,
        identifier_repository,
        ..Default::default()
    });
    let result = service
        .get_issuer_metadata(
            &"OPENID4VCI_FINAL1".into(),
            &identifier_id,
            &schema.id,
            OID4VCIFinal1_0MetadataResponseTypeEnum::Model,
        )
        .await;
    assert!(result.is_ok());
    let result = result.unwrap();

    let OID4VCIFinal1_0IssuerMetadataResponseEnum::Model(model) = result else {
        panic!("assertion failed: Expected an IssuerMetadataResponseEnum::Model")
    };

    assert_eq!(
        model.display.unwrap().first().unwrap().name.as_deref(),
        Some("identifier")
    );

    let credential_configuration = model.credential_configurations_supported[0].to_owned();
    assert_eq!("jwt_vc_json".to_string(), credential_configuration.format);
    assert_eq!(
        schema.name,
        credential_configuration
            .credential_metadata
            .as_ref()
            .unwrap()
            .display
            .as_ref()
            .unwrap()[0]
            .name
    );
    assert_eq!(
        credential_configuration
            .cryptographic_binding_methods_supported
            .unwrap(),
        vec!["did:key".to_string()]
    );
    assert_eq!(
        credential_configuration
            .proof_types_supported
            .unwrap()
            .get("jwt")
            .unwrap()
            .proof_signing_alg_values_supported,
        vec!["ES256".to_string()]
    );
    assert_eq!(
        credential_configuration
            .credential_signing_alg_values_supported
            .unwrap(),
        vec![SigningAlgValue::String("ES256".to_string())]
    );

    assert!(credential_configuration.vct.is_none());

    // Check that credential_metadata is properly structured
    if let Some(metadata) = &credential_configuration.credential_metadata {
        // For JWT format, claims should be in metadata
        assert!(metadata.claims.is_some());
    }
}

#[tokio::test]
async fn test_get_issuer_metadata_sd_jwt() {
    let mut credential_schema_repository = MockCredentialSchemaRepository::default();
    let mut did_method_provider = MockDidMethodProvider::default();
    did_method_provider
        .expect_supported_method_names()
        .return_once(|| vec!["key".to_string()]);
    let mut key_algorithm_provider = MockKeyAlgorithmProvider::default();
    key_algorithm_provider
        .expect_supported_storable_jose_alg_ids()
        .return_once(|| vec!["ES256".to_string()]);

    let mut key_algorithm = MockKeyAlgorithm::default();
    key_algorithm
        .expect_storable_jose_alg_ids()
        .return_once(|| vec!["ES256".to_string()]);

    key_algorithm_provider
        .expect_key_algorithm_from_type()
        .with(eq(KeyAlgorithmType::Ecdsa))
        .return_once(move |_| Ok(Arc::new(key_algorithm)));
    expect_key_agreement_capability(&mut key_algorithm_provider);

    let mut formatter = MockCredentialFormatter::default();
    formatter
        .expect_get_capabilities()
        .return_once(|| FormatterCapabilities {
            signing_key_algorithms: vec![KeyAlgorithmType::Ecdsa],
            holder_identifier_types: vec![IdentifierType::Did.into(), IdentifierType::Key.into()],
            ..Default::default()
        });

    let mut formatter_provider = MockCredentialFormatterProvider::default();
    formatter_provider
        .expect_get_credential_formatter()
        .with(eq(CredentialFormat::from("SD_JWT")))
        .return_once(move |_| Ok(Arc::new(formatter)));

    let mut schema = generic_credential_schema();
    schema.organisation = generic_organisation().into();
    {
        let mut formats = schema.formats.as_mut().await.unwrap();
        let format = formats.first_mut().unwrap();
        format.format = "SD_JWT".into();
        format.ecosystem_schema_id = "test-vct".to_string();
    }

    {
        let clone = schema.clone();
        credential_schema_repository
            .expect_get_credential_schema()
            .times(1)
            .with(eq(schema.id.to_owned()))
            .returning(move |_| Ok(clone.clone()));
    }

    let issuance_protocol = setup_protocol(ProtocolMocks {
        credential_schema_repository,
        did_method_provider,
        key_algorithm_provider,
        formatter_provider,
        ..Default::default()
    });

    let identifier = Identifier {
        organisation: schema.organisation.clone(),
        ..dummy_identifier()
    };
    let identifier_id = identifier.id;

    let mut identifier_repository = MockIdentifierRepository::default();
    identifier_repository
        .expect_get()
        .returning(move |_| Ok(identifier.clone()));

    let mut issuance_protocol_provider = MockIssuanceProtocolProvider::default();
    issuance_protocol_provider
        .expect_get_protocol()
        .return_once(|_| Ok(Arc::new(issuance_protocol)));

    let service = setup_service(Mocks {
        exchange_provider: issuance_protocol_provider,
        config: generic_config().core,
        identifier_repository,
        ..Default::default()
    });
    let result = service
        .get_issuer_metadata(
            &"OPENID4VCI_FINAL1".into(),
            &identifier_id,
            &schema.id,
            OID4VCIFinal1_0MetadataResponseTypeEnum::Model,
        )
        .await
        .unwrap();

    let OID4VCIFinal1_0IssuerMetadataResponseEnum::Model(model) = result else {
        panic!("assertion failed: Expected an IssuerMetadataResponseEnum::Model")
    };

    let credential = model.credential_configurations_supported[0].to_owned();
    assert_eq!("vc+sd-jwt".to_string(), credential.format);
    assert_eq!(
        schema.name,
        credential
            .credential_metadata
            .as_ref()
            .unwrap()
            .display
            .as_ref()
            .unwrap()[0]
            .name
    );
    // SD-JWT format should not have doctype (which is mdoc-specific)
    assert!(credential.doctype.is_none());
    assert_eq!(
        credential.cryptographic_binding_methods_supported.unwrap(),
        vec!["jwk".to_string(), "did:key".to_string()]
    );
    assert_eq!(
        credential
            .proof_types_supported
            .unwrap()
            .get("jwt")
            .unwrap()
            .proof_signing_alg_values_supported,
        vec!["ES256".to_string()]
    );
    assert_eq!(
        credential.credential_signing_alg_values_supported.unwrap(),
        vec![SigningAlgValue::String("ES256".to_string())]
    );
    // For SD-JWT, check vct field instead of credential_definition
    assert_eq!(credential.vct.unwrap(), "test-vct");
}

#[tokio::test]
async fn test_get_issuer_metadata_mdoc() {
    let mut credential_schema_repository = MockCredentialSchemaRepository::default();
    let mut did_method_provider = MockDidMethodProvider::default();
    did_method_provider
        .expect_supported_method_names()
        .return_once(|| vec!["key".to_string()]);
    let mut key_algorithm_provider = MockKeyAlgorithmProvider::default();
    key_algorithm_provider
        .expect_supported_storable_jose_alg_ids()
        .return_once(|| vec!["ES256".to_string()]);

    let mut key_algorithm = MockKeyAlgorithm::default();
    key_algorithm
        .expect_storable_jose_alg_ids()
        .return_once(|| vec!["ES256".to_string()]);

    key_algorithm_provider
        .expect_key_algorithm_from_type()
        .with(eq(KeyAlgorithmType::Ecdsa))
        .return_once(move |_| Ok(Arc::new(key_algorithm)));
    expect_key_agreement_capability(&mut key_algorithm_provider);

    let mut formatter = MockCredentialFormatter::default();
    formatter
        .expect_get_capabilities()
        .return_once(|| FormatterCapabilities {
            signing_key_algorithms: vec![KeyAlgorithmType::Ecdsa],
            holder_identifier_types: vec![IdentifierType::Did.into(), IdentifierType::Key.into()],
            ..Default::default()
        });

    let mut formatter_provider = MockCredentialFormatterProvider::default();
    formatter_provider
        .expect_get_credential_formatter()
        .with(eq(CredentialFormat::from("MDOC")))
        .return_once(move |_| Ok(Arc::new(formatter)));

    let mut schema = generic_credential_schema();
    schema.organisation = generic_organisation().into();
    let now = crate::clock::now_utc();
    let claim_schema_id = ClaimSchemaId::new();
    schema.claim_schemas = vec![ClaimSchema {
        id: claim_schema_id,
        key: "X".to_string(),
        data_type: "STRING".to_string(),
        created_date: now,
        last_modified: now,
        array: false,
        metadata: false,
        required: true,
        translations: vec![LocalizedText {
            entity_id: claim_schema_id.into(),
            field: LocalizedTextField::Name,
            created_date: now,
            last_modified: now,
            lang: "en".to_string(),
            value: "X".to_string(),
            entity_type: LocalizedTextEntityType::ClaimSchema,
        }]
        .into(),
    }]
    .into();

    let format_id = CredentialSchemaFormatId::new();
    schema.formats = vec![CredentialSchemaFormat {
        id: format_id,
        created_date: crate::clock::now_utc(),
        last_modified: crate::clock::now_utc(),
        credential_schema_id: schema.id,
        format: "MDOC".into(),
        ecosystem_schema_id: "doctype".to_owned(),
        claim_mappings: vec![CredentialSchemaFormatClaimSchema {
            id: CredentialSchemaFormatClaimSchemaId::new(),
            created_date: get_dummy_date(),
            last_modified: get_dummy_date(),
            credential_schema_format_id: format_id,
            claim_schema_id,
            technical_key: "X".to_string(),
            namespace: Some("namespace".to_string()),
        }]
        .into(),
    }]
    .into();

    {
        let clone = schema.clone();
        credential_schema_repository
            .expect_get_credential_schema()
            .times(1)
            .with(eq(schema.id.to_owned()))
            .returning(move |_| Ok(clone.clone()));
    }
    let issuance_protocol = setup_protocol(ProtocolMocks {
        credential_schema_repository,
        did_method_provider,
        key_algorithm_provider,
        formatter_provider,
        ..Default::default()
    });

    let identifier = Identifier {
        organisation: schema.organisation.clone(),
        ..dummy_identifier()
    };
    let identifier_id = identifier.id;

    let mut identifier_repository = MockIdentifierRepository::default();
    identifier_repository
        .expect_get()
        .returning(move |_| Ok(identifier.clone()));

    let mut issuance_protocol_provider = MockIssuanceProtocolProvider::default();
    issuance_protocol_provider
        .expect_get_protocol()
        .return_once(|_| Ok(Arc::new(issuance_protocol)));

    let service = setup_service(Mocks {
        exchange_provider: issuance_protocol_provider,
        config: generic_config().core,
        identifier_repository,
        ..Default::default()
    });
    let result = service
        .get_issuer_metadata(
            &"OPENID4VCI_FINAL1".into(),
            &identifier_id,
            &schema.id,
            OID4VCIFinal1_0MetadataResponseTypeEnum::Model,
        )
        .await
        .unwrap();
    let OID4VCIFinal1_0IssuerMetadataResponseEnum::Model(model) = result else {
        panic!("assertion failed: Expected an IssuerMetadataResponseEnum::Model")
    };

    let credential = model.credential_configurations_supported[0].to_owned();
    assert_eq!("mso_mdoc".to_string(), credential.format);
    assert_eq!(
        schema.name,
        credential
            .credential_metadata
            .as_ref()
            .unwrap()
            .display
            .as_ref()
            .unwrap()[0]
            .name
    );
    assert_eq!(
        credential.cryptographic_binding_methods_supported.unwrap(),
        vec!["cose_key".to_string()]
    );
    assert_eq!(
        credential
            .proof_types_supported
            .unwrap()
            .get("jwt")
            .unwrap()
            .proof_signing_alg_values_supported,
        vec!["ES256".to_string()]
    );

    assert_eq!(credential.doctype.unwrap(), "doctype");
    assert!(credential.vct.is_none()); // vct is not used for mdoc

    let claims = credential.credential_metadata.unwrap().claims.unwrap();
    assert_eq!(claims.len(), 1);
    assert_eq!(
        claims[0].path,
        vec!["namespace".to_string(), "X".to_string()].into()
    );
    assert_eq!(claims[0].mandatory, Some(true));
}

#[tokio::test]
async fn test_get_issuer_metadata_includes_schema_translations() {
    let mut did_method_provider = MockDidMethodProvider::default();
    did_method_provider
        .expect_supported_method_names()
        .return_once(|| vec!["key".to_string()]);
    let mut key_algorithm_provider = MockKeyAlgorithmProvider::default();
    key_algorithm_provider
        .expect_supported_storable_jose_alg_ids()
        .return_once(|| vec!["ES256".to_string()]);

    let mut key_algorithm = MockKeyAlgorithm::default();
    key_algorithm
        .expect_storable_jose_alg_ids()
        .return_once(|| vec!["ES256".to_string()]);

    key_algorithm_provider
        .expect_key_algorithm_from_type()
        .with(eq(KeyAlgorithmType::Ecdsa))
        .return_once(move |_| Ok(Arc::new(key_algorithm)));
    expect_key_agreement_capability(&mut key_algorithm_provider);

    let mut formatter = MockCredentialFormatter::default();
    formatter
        .expect_get_capabilities()
        .return_once(|| FormatterCapabilities {
            signing_key_algorithms: vec![KeyAlgorithmType::Ecdsa],
            holder_identifier_types: vec![IdentifierType::Did.into()],
            ..Default::default()
        });

    let mut formatter_provider = MockCredentialFormatterProvider::default();
    formatter_provider
        .expect_get_credential_formatter()
        .with(eq(CredentialFormat::from("JWT")))
        .return_once(move |_| Ok(Arc::new(formatter)));

    let mut credential_schema_repository = MockCredentialSchemaRepository::default();
    let mut schema = generic_credential_schema();
    schema.organisation = generic_organisation().into();

    let now = crate::clock::now_utc();
    schema.translations = vec![
        LocalizedText {
            entity_id: schema.id.into(),
            field: LocalizedTextField::Name,
            created_date: now,
            last_modified: now,
            lang: "en".to_string(),
            value: "English Name".to_string(),
            entity_type: LocalizedTextEntityType::CredentialSchema,
        },
        LocalizedText {
            entity_id: schema.id.into(),
            field: LocalizedTextField::Name,
            created_date: now,
            last_modified: now,
            lang: "de".to_string(),
            value: "German Name".to_string(),
            entity_type: LocalizedTextEntityType::CredentialSchema,
        },
        LocalizedText {
            entity_id: schema.id.into(),
            field: LocalizedTextField::Description,
            created_date: now,
            last_modified: now,
            lang: "de".to_string(),
            value: "German Description".to_string(),
            entity_type: LocalizedTextEntityType::CredentialSchema,
        },
    ]
    .into();

    {
        let clone = schema.clone();
        credential_schema_repository
            .expect_get_credential_schema()
            .times(1)
            .with(eq(schema.id.to_owned()))
            .returning(move |_| Ok(clone.clone()));
    }

    let issuance_protocol = setup_protocol(ProtocolMocks {
        credential_schema_repository,
        did_method_provider,
        key_algorithm_provider,
        formatter_provider,
        ..Default::default()
    });

    let identifier = Identifier {
        organisation: schema.organisation.clone(),
        ..dummy_identifier()
    };
    let identifier_id = identifier.id;

    let mut identifier_repository = MockIdentifierRepository::default();
    identifier_repository
        .expect_get()
        .returning(move |_| Ok(identifier.clone()));

    let mut issuance_protocol_provider = MockIssuanceProtocolProvider::default();
    issuance_protocol_provider
        .expect_get_protocol()
        .return_once(|_| Ok(Arc::new(issuance_protocol)));

    let service = setup_service(Mocks {
        exchange_provider: issuance_protocol_provider,
        config: generic_config().core,
        identifier_repository,
        ..Default::default()
    });

    let result = service
        .get_issuer_metadata(
            &"OPENID4VCI_FINAL1".into(),
            &identifier_id,
            &schema.id,
            OID4VCIFinal1_0MetadataResponseTypeEnum::Model,
        )
        .await
        .unwrap();

    let OID4VCIFinal1_0IssuerMetadataResponseEnum::Model(model) = result else {
        panic!("assertion failed: Expected an IssuerMetadataResponseEnum::Model")
    };

    let credential_configuration = model.credential_configurations_supported[0].to_owned();
    let displays = credential_configuration
        .credential_metadata
        .unwrap()
        .display
        .unwrap();

    assert_eq!(2, displays.len());

    let en_display = displays
        .iter()
        .find(|d| d.locale.as_deref() == Some("en"))
        .unwrap();
    assert_eq!("English Name", en_display.name);
    assert!(en_display.description.is_none());

    let de_display = displays
        .iter()
        .find(|d| d.locale.as_deref() == Some("de"))
        .unwrap();
    assert_eq!("German Name", de_display.name);
    assert_eq!(
        Some("German Description"),
        de_display.description.as_deref()
    );
}

#[tokio::test]
async fn test_get_issuer_metadata_includes_claim_translations() {
    let mut did_method_provider = MockDidMethodProvider::default();
    did_method_provider
        .expect_supported_method_names()
        .return_once(|| vec!["key".to_string()]);
    let mut key_algorithm_provider = MockKeyAlgorithmProvider::default();
    key_algorithm_provider
        .expect_supported_storable_jose_alg_ids()
        .return_once(|| vec!["ES256".to_string()]);

    let mut key_algorithm = MockKeyAlgorithm::default();
    key_algorithm
        .expect_storable_jose_alg_ids()
        .return_once(|| vec!["ES256".to_string()]);

    key_algorithm_provider
        .expect_key_algorithm_from_type()
        .with(eq(KeyAlgorithmType::Ecdsa))
        .return_once(move |_| Ok(Arc::new(key_algorithm)));
    expect_key_agreement_capability(&mut key_algorithm_provider);

    let mut formatter = MockCredentialFormatter::default();
    formatter
        .expect_get_capabilities()
        .return_once(|| FormatterCapabilities {
            signing_key_algorithms: vec![KeyAlgorithmType::Ecdsa],
            holder_identifier_types: vec![IdentifierType::Did.into()],
            ..Default::default()
        });

    let mut formatter_provider = MockCredentialFormatterProvider::default();
    formatter_provider
        .expect_get_credential_formatter()
        .with(eq(CredentialFormat::from("JWT")))
        .return_once(move |_| Ok(Arc::new(formatter)));

    let mut credential_schema_repository = MockCredentialSchemaRepository::default();
    let mut schema = generic_credential_schema();
    schema.organisation = generic_organisation().into();

    let now = crate::clock::now_utc();
    let claim_schema_id = schema
        .claim_schemas
        .as_ref()
        .await
        .unwrap()
        .first()
        .unwrap()
        .id;

    schema.claim_schemas = vec![ClaimSchema {
        array: false,
        created_date: get_dummy_date(),
        last_modified: get_dummy_date(),
        data_type: "STRING".to_string(),
        key: "key".to_string(),
        id: claim_schema_id,
        metadata: false,
        required: true,
        translations: vec![
            LocalizedText {
                entity_id: claim_schema_id.into(),
                field: LocalizedTextField::Name,
                created_date: now,
                last_modified: now,
                lang: "en".to_string(),
                value: "English Claim".to_string(),
                entity_type: LocalizedTextEntityType::ClaimSchema,
            },
            LocalizedText {
                entity_id: claim_schema_id.into(),
                field: LocalizedTextField::Name,
                created_date: now,
                last_modified: now,
                lang: "fr".to_string(),
                value: "French Claim".to_string(),
                entity_type: LocalizedTextEntityType::ClaimSchema,
            },
        ]
        .into(),
    }]
    .into();

    {
        let clone = schema.clone();
        credential_schema_repository
            .expect_get_credential_schema()
            .times(1)
            .with(eq(schema.id.to_owned()))
            .returning(move |_| Ok(clone.clone()));
    }

    let issuance_protocol = setup_protocol(ProtocolMocks {
        credential_schema_repository,
        did_method_provider,
        key_algorithm_provider,
        formatter_provider,
        ..Default::default()
    });

    let identifier = Identifier {
        organisation: schema.organisation.clone(),
        ..dummy_identifier()
    };
    let identifier_id = identifier.id;

    let mut identifier_repository = MockIdentifierRepository::default();
    identifier_repository
        .expect_get()
        .returning(move |_| Ok(identifier.clone()));

    let mut issuance_protocol_provider = MockIssuanceProtocolProvider::default();
    issuance_protocol_provider
        .expect_get_protocol()
        .return_once(|_| Ok(Arc::new(issuance_protocol)));

    let service = setup_service(Mocks {
        exchange_provider: issuance_protocol_provider,
        config: generic_config().core,
        identifier_repository,
        ..Default::default()
    });

    let result = service
        .get_issuer_metadata(
            &"OPENID4VCI_FINAL1".into(),
            &identifier_id,
            &schema.id,
            OID4VCIFinal1_0MetadataResponseTypeEnum::Model,
        )
        .await
        .unwrap();

    let OID4VCIFinal1_0IssuerMetadataResponseEnum::Model(model) = result else {
        panic!("assertion failed: Expected an IssuerMetadataResponseEnum::Model")
    };

    let credential_configuration = model.credential_configurations_supported[0].to_owned();
    let claims = credential_configuration
        .credential_metadata
        .unwrap()
        .claims
        .unwrap();

    assert_eq!(1, claims.len());
    let claim_displays = claims[0].display.as_ref().unwrap();
    assert_eq!(2, claim_displays.len());

    let en_display = claim_displays
        .iter()
        .find(|d| d.locale.as_deref() == Some("en"))
        .unwrap();
    assert_eq!(Some("English Claim"), en_display.name.as_deref());

    let fr_display = claim_displays
        .iter()
        .find(|d| d.locale.as_deref() == Some("fr"))
        .unwrap();
    assert_eq!(Some("French Claim"), fr_display.name.as_deref());
}

#[tokio::test]
async fn test_create_token() {
    let mut repository = MockCredentialSchemaRepository::default();
    let mut credential_repository = MockCredentialRepository::default();
    let mut interaction_repository = MockInteractionRepository::default();

    let schema = generic_credential_schema();

    let clone = schema.clone();
    repository
        .expect_get_credential_schema()
        .times(1)
        .with(eq(schema.id.to_owned()))
        .returning(move |_| Ok(clone.clone()));

    let credential = dummy_credential(
        "OPENID4VCI_FINAL1",
        CredentialStateEnum::Pending,
        false,
        schema.clone(),
        CredentialType::Single,
    );
    let interaction_id = credential.common().interaction.as_ref().unwrap().id();
    let interaction = credential
        .common()
        .interaction
        .as_ref()
        .unwrap()
        .as_ref()
        .await
        .unwrap()
        .to_owned();
    credential_repository
        .expect_get_credentials_by_interaction_id()
        .once()
        .return_once(move |_| Ok(vec![credential]));

    credential_repository
        .expect_update_credential()
        .once()
        .return_once(|_, _| Ok(()));

    interaction_repository
        .expect_get_interaction()
        .once()
        .return_once(|_, _| Ok(interaction));

    let format_id = schema.formats.as_ref().await.unwrap()[0].id;
    interaction_repository
        .expect_update_interaction()
        .once()
        .withf(move |_, request| {
            let data: OpenID4VCIIssuerInteractionDataDTO =
                serde_json::from_slice(request.data.as_ref().unwrap().as_ref().unwrap()).unwrap();
            // one notification id per offered format, allocated with the token
            data.notification_ids.len() == 1 && data.notification_ids[0].format == Some(format_id)
        })
        .return_once(|_, _| Ok(()));

    let service = setup_service(Mocks {
        credential_schema_repository: repository,
        credential_repository,
        interaction_repository,
        config: generic_config().core,
        ..Default::default()
    });
    let result = service
        .create_token(
            &schema.id,
            TokenRequest::PreAuthorizedCode {
                pre_authorized_code: "c62f4237-3c74-42f2-a5ff-c72489e025f7".to_string(),
                tx_code: None,
            },
            None,
            None,
            None,
        )
        .await;

    assert!(result.is_ok());

    let (result_content, _) = result.unwrap();
    assert_eq!(TokenType::Bearer, result_content.token_type);
    assert!(
        result_content
            .access_token
            .expose_secret()
            .starts_with(&format!("{interaction_id}."))
    );

    assert!(result_content.refresh_token.is_none());
    assert!(result_content.refresh_token_expires_in.is_none());
}

#[tokio::test]
async fn test_allocate_notification_ids_keeps_ids_across_token_refresh() {
    let schema = generic_credential_schema();
    let formats = schema.formats.as_ref().await.unwrap().to_owned();

    let allocated = allocate_notification_ids(vec![], &formats);
    assert_eq!(allocated.len(), 1);
    assert_eq!(allocated[0].format, Some(formats[0].id));

    let refreshed = allocate_notification_ids(
        vec![
            allocated[0].clone(),
            // entries without format are only resolved by the credential endpoint, not carried over
            FormatNotification {
                notification_id: "legacy".to_string(),
                format: None,
            },
        ],
        &formats,
    );
    assert_eq!(refreshed.len(), 1);
    assert_eq!(refreshed[0].notification_id, allocated[0].notification_id);
}

#[tokio::test]
async fn test_create_token_empty_pre_authorized_code() {
    let mut credential_schema_repository = MockCredentialSchemaRepository::default();

    let schema = generic_credential_schema();
    {
        let clone = schema.clone();
        credential_schema_repository
            .expect_get_credential_schema()
            .times(1)
            .with(eq(schema.id.to_owned()))
            .returning(move |_| Ok(clone.clone()));
    }

    let service = setup_service(Mocks {
        config: generic_config().core,
        credential_schema_repository,
        ..Default::default()
    });
    let result = service
        .create_token(
            &schema.id,
            TokenRequest::PreAuthorizedCode {
                pre_authorized_code: "".to_string(),
                tx_code: None,
            },
            None,
            None,
            None,
        )
        .await;

    assert!(result.is_err());
    assert_matches!(
        result,
        Err(OID4VCIFinal1_0ServiceError::OpenID4VCIError(
            OpenID4VCIError::InvalidRequest { .. }
        ))
    );
}

#[tokio::test]
async fn test_create_token_pre_authorized_code_used() {
    let mut repository = MockCredentialSchemaRepository::default();
    let mut credential_repository = MockCredentialRepository::default();
    let mut interaction_repository = MockInteractionRepository::default();

    let schema = generic_credential_schema();
    let clone = schema.clone();
    repository
        .expect_get_credential_schema()
        .times(1)
        .with(eq(schema.id.to_owned()))
        .returning(move |_| Ok(clone.clone()));

    let clone = schema.clone();
    let credential = dummy_credential(
        "OPENID4VCI_FINAL1",
        CredentialStateEnum::Pending,
        true,
        clone,
        CredentialType::Single,
    );
    let interaction = credential
        .common()
        .interaction
        .as_ref()
        .unwrap()
        .as_ref()
        .await
        .unwrap()
        .to_owned();
    credential_repository
        .expect_get_credentials_by_interaction_id()
        .once()
        .return_once(move |_| Ok(vec![credential]));

    interaction_repository
        .expect_get_interaction()
        .once()
        .return_once(|_, _| Ok(interaction));

    let service = setup_service(Mocks {
        credential_schema_repository: repository,
        credential_repository,
        interaction_repository,
        config: generic_config().core,
        ..Default::default()
    });
    let result = service
        .create_token(
            &schema.id,
            TokenRequest::PreAuthorizedCode {
                pre_authorized_code: "c62f4237-3c74-42f2-a5ff-c72489e025f7".to_string(),
                tx_code: None,
            },
            None,
            None,
            None,
        )
        .await;

    assert!(result.is_err());
    assert_matches!(
        result,
        Err(OID4VCIFinal1_0ServiceError::OpenID4VCIError(
            OpenID4VCIError::InvalidGrant { .. }
        ))
    );
}

#[tokio::test]
async fn test_create_token_wrong_credential_state() {
    let mut repository = MockCredentialSchemaRepository::default();
    let mut credential_repository = MockCredentialRepository::default();
    let mut interaction_repository = MockInteractionRepository::default();

    let schema = generic_credential_schema();

    let clone = schema.clone();
    repository
        .expect_get_credential_schema()
        .times(1)
        .with(eq(schema.id.to_owned()))
        .returning(move |_| Ok(clone.clone()));

    let clone = schema.clone();
    let credential = dummy_credential(
        "OPENID4VCI_FINAL1",
        CredentialStateEnum::Offered,
        false,
        clone,
        CredentialType::Single,
    );
    let interaction = credential
        .common()
        .interaction
        .as_ref()
        .unwrap()
        .as_ref()
        .await
        .unwrap()
        .to_owned();
    credential_repository
        .expect_get_credentials_by_interaction_id()
        .once()
        .return_once(move |_| Ok(vec![credential]));
    interaction_repository
        .expect_get_interaction()
        .once()
        .return_once(|_, _| Ok(interaction));

    let service = setup_service(Mocks {
        credential_schema_repository: repository,
        credential_repository,
        interaction_repository,
        config: generic_config().core,
        ..Default::default()
    });
    let result = service
        .create_token(
            &schema.id,
            TokenRequest::PreAuthorizedCode {
                pre_authorized_code: "c62f4237-3c74-42f2-a5ff-c72489e025f7".to_string(),
                tx_code: None,
            },
            None,
            None,
            None,
        )
        .await;

    assert!(result.is_err());
    assert_matches!(
        result,
        Err(OID4VCIFinal1_0ServiceError::InvalidCredentialState(_))
    );
}

#[tokio::test]
async fn test_create_token_fails_when_related_credential_is_expiring() {
    let mut repository = MockCredentialSchemaRepository::default();
    let mut credential_repository = MockCredentialRepository::default();
    let interaction_repository = MockInteractionRepository::default();

    let schema = generic_credential_schema();

    let clone = schema.clone();
    repository
        .expect_get_credential_schema()
        .times(1)
        .with(eq(schema.id.to_owned()))
        .returning(move |_| Ok(clone.clone()));

    let batch_parent = dummy_credential(
        "OPENID4VCI_FINAL1",
        CredentialStateEnum::Expiring,
        false,
        schema.clone(),
        CredentialType::BatchParent,
    );
    let batch_item = dummy_credential(
        "OPENID4VCI_FINAL1",
        CredentialStateEnum::Accepted,
        false,
        schema.clone(),
        CredentialType::BatchItem,
    );
    credential_repository
        .expect_get_credentials_by_interaction_id()
        .once()
        .return_once(move |_| Ok(vec![batch_parent, batch_item]));

    // no interaction is loaded since the request is rejected before entering the transaction
    let service = setup_service(Mocks {
        credential_schema_repository: repository,
        credential_repository,
        interaction_repository,
        config: generic_config().core,
        ..Default::default()
    });
    let result = service
        .create_token(
            &schema.id,
            TokenRequest::PreAuthorizedCode {
                pre_authorized_code: "c62f4237-3c74-42f2-a5ff-c72489e025f7".to_string(),
                tx_code: None,
            },
            None,
            None,
            None,
        )
        .await;

    assert_matches!(
        result,
        Err(OID4VCIFinal1_0ServiceError::InvalidCredentialState(
            CredentialStateEnum::Expiring
        ))
    );
}

// const NONCE: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE3NTgyNjU2NDMsImV4cCI6MTk1ODI2NTY0MywiaXNzIjoiaHR0cDovLzEyNy4wLjAuMTozMDAwIiwianRpIjoiYTRiMTQ5NzYtYzQ2MS00OWNkLWEyODItYzBmZjcyMGY3YTYyIiwiY29udGV4dCI6Imlzc3VhbmNlLW9wZW5pZHZjaS1maW5hbC0xLjAtbm9uY2UifQ.Am8B0y5QqsiJluim9Q6Ov-4Po3VLkLcxAg2L0vDXNu8";
const PROOF_JWT: &str = "eyJhbGciOiJFZERTQSIsImtpZCI6ImRpZDprZXk6ejZNa3NXcnBvWXRkRjVka1VzZnhpZXZMc0oxaWpkcGtZdm9KcXliVUVjWXllTVJlI2tleS0xIiwidHlwIjoib3BlbmlkNHZjaS1wcm9vZitqd3QifQ.eyJpYXQiOjE3NDE3NzM2OTksImF1ZCI6Imh0dHBzOi8vZXhhbXBsZS5jb20iLCJub25jZSI6ImV5SmhiR2NpT2lKSVV6STFOaUlzSW5SNWNDSTZJa3BYVkNKOS5leUpwWVhRaU9qRTNOVGd5TmpVMk5ETXNJbVY0Y0NJNk1UazFPREkyTlRZME15d2lhWE56SWpvaWFIUjBjRG92THpFeU55NHdMakF1TVRvek1EQXdJaXdpYW5ScElqb2lZVFJpTVRRNU56WXRZelEyTVMwME9XTmtMV0V5T0RJdFl6Qm1aamN5TUdZM1lUWXlJaXdpWTI5dWRHVjRkQ0k2SW1semMzVmhibU5sTFc5d1pXNXBaSFpqYVMxbWFXNWhiQzB4TGpBdGJtOXVZMlVpZlEuQW04QjB5NVFxc2lKbHVpbTlRNk92LTRQbzNWTGtMY3hBZzJMMHZEWE51OCJ9.9or3jJO7ZKVfajqQa3ef21v45IdFuBsICzW6f2UA-dfPXWlyZToW6NYeMGofo2dxoY7CrkuX5vrCVPNMlaSZBw";

#[rstest::rstest]
#[case::single(CredentialType::Single, true, true)]
#[case::batch(CredentialType::BatchParent, true, true)]
#[case::single_missing_wia(CredentialType::Single, false, true)]
#[case::batch_missing_wia(CredentialType::BatchParent, false, true)]
#[case::single_mismatched_issuer(CredentialType::Single, true, false)]
#[case::batch_mismatched_issuer(CredentialType::BatchParent, true, false)]
#[tokio::test]
async fn test_create_credential_with_instance_attestation(
    #[case] credential_type: CredentialType,
    #[case] has_wia: bool,
    #[case] matching_issuer: bool,
) {
    use crate::model::blob::Blob;
    use crate::proto::jwt::model::JWTPayload;
    use crate::proto::jwt::{Jwt, JwtPublicKeyInfo};
    use crate::provider::issuance_protocol::openid4vci_final1_0::model::OpenID4VCIFinal1Params;
    use crate::service::credential::dto::WalletInstanceAttestationDTO;
    use crate::util;
    use crate::util::nonce::NonceContext;

    let succeeds = has_wia && matching_issuer;
    let config = generic_config().core;
    let params: OpenID4VCIFinal1Params = config.issuance_protocol.get("OPENID4VCI_FINAL1").unwrap();
    let nonce_params = params.nonce.unwrap();
    let nonce = util::nonce::generate_nonce(
        nonce_params.expiration_seconds,
        nonce_params.signing_key,
        Some("http://127.0.0.1:3000".into()),
        NonceContext::OpenID4VCINonce,
    )
    .await
    .unwrap();
    let jwk = PublicJwk::Okp(PublicJwkEc {
        alg: None,
        r#use: None,
        kid: None,
        crv: "Ed25519".into(),
        x: "whP_b7GlegxzU0Q1J6fNV3XDxYuPMkdt7oIA-1dnkE0".into(),
        y: None,
    });
    // Signature verification is mocked; use real JWT parsing and attestation validation.
    let key_attestation = Jwt::new(
        "key-attestation+jwt".into(),
        "EdDSA".into(),
        None,
        Some(JwtPublicKeyInfo::Jwk(jwk.clone())),
        JWTPayload {
            issued_at: Some(crate::clock::now_utc()),
            expires_at: Some(crate::clock::now_utc() + Duration::minutes(5)),
            custom: json!({ "key_storage": ["iso_18045_basic"], "attested_keys": [jwk] }),
            ..Default::default()
        },
    )
    .tokenize(None)
    .await
    .unwrap();
    let mut wia_jwk = jwk.clone();
    if !matching_issuer {
        let PublicJwk::Okp(key) = &mut wia_jwk else {
            unreachable!()
        };
        key.x = "different-wallet-provider-key".into();
    }
    let wia = Jwt::new(
        "oauth-client-attestation+jwt".into(),
        "EdDSA".into(),
        None,
        Some(JwtPublicKeyInfo::Jwk(wia_jwk)),
        JWTPayload {
            custom: json!({}),
            ..Default::default()
        },
    )
    .tokenize(None)
    .await
    .unwrap();
    let wia_blob = Blob::new(
        serde_json::to_vec(&WalletInstanceAttestationDTO {
            name: "Wallet".into(),
            link: "https://example.com/wallet".into(),
            attestation: wia,
        })
        .unwrap(),
        BlobType::WalletInstanceAttestation,
    );
    let wia_blob_id = wia_blob.id;
    let proof = Jwt::new_with_attestation(
        "openid4vci-proof+jwt".into(),
        "EdDSA".into(),
        None,
        Some(JwtPublicKeyInfo::Jwk(jwk)),
        Some(key_attestation),
        JWTPayload {
            custom: json!({ "nonce": nonce }),
            ..Default::default()
        },
    )
    .tokenize(None)
    .await
    .unwrap();

    let mut schema = generic_credential_schema();
    schema.wallet_attestation.require_instance_attestation = true;
    schema.batch_size = (credential_type == CredentialType::BatchParent).then_some(2);
    let credential = CredentialBuilder {
        wallet_instance_attestation_blob_id: has_wia.then_some(wia_blob_id),
        ..dummy_credential(
            "OPENID4VCI_FINAL1",
            CredentialStateEnum::Offered,
            true,
            schema.clone(),
            credential_type,
        )
        .into()
    }
    .build();
    let mut mocks = Mocks {
        config,
        ..Default::default()
    };
    mocks
        .credential_schema_repository
        .expect_get_credential_schema()
        .return_once({
            let schema = schema.clone();
            move |_| Ok(schema)
        });
    mocks
        .credential_repository
        .expect_get_credentials_by_interaction_id()
        .return_once({
            let credential = credential.clone();
            move |_| Ok(vec![credential])
        });
    if succeeds {
        // single: the credential, batch: the parent, locked and loaded before persisting
        mocks
            .credential_repository
            .expect_lock_credential()
            .once()
            .with(eq(credential.common().id))
            .returning({
                let credential = credential.clone();
                move |_| Ok(credential.clone())
            });
    }
    mocks
        .interaction_repository
        .expect_get_interaction()
        .once()
        .returning({
            let interaction_id = Uuid::from_str("3fa85f64-5717-4562-b3fc-2c963f66afa6")
                .unwrap()
                .into();
            let interaction = with_notification_ids(
                dummy_interaction(Some(interaction_id), true, None, None, None),
                &schema,
            )
            .await;
            move |_, _| Ok(interaction.clone())
        });
    let mut protocol = MockIssuanceProtocol::new();
    if succeeds {
        protocol
            .expect_issuer_issue_credential()
            .once()
            .returning(|credential, _, holder, _| {
                Ok(issued_credential(credential, holder, "issued-credential"))
            });
    }
    let protocol = Arc::new(protocol);
    mocks
        .exchange_provider
        .expect_get_protocol()
        .returning(move |_| Ok(protocol.clone()));
    let algorithm = mock_key_algorithm();
    mocks
        .key_algorithm_provider
        .expect_key_algorithm_from_jose_alg()
        .returning({
            let algorithm = algorithm.clone();
            move |_| Some((KeyAlgorithmType::Eddsa, algorithm.clone()))
        });
    mocks
        .key_algorithm_provider
        .expect_key_algorithm_from_type()
        .returning(move |_| Ok(algorithm.clone()));
    if has_wia {
        let mut storage = MockBlobStorage::new();
        storage
            .expect_get()
            .once()
            .with(eq(wia_blob_id))
            .return_once(move |_| Ok(Some(wia_blob)));
        if succeeds {
            storage
                .expect_create()
                .once()
                .withf(|blob| blob.r#type == BlobType::WalletUnitAttestation)
                .returning(|_| Ok(()));
            // the single credential already has a blob, a batch item gets a new one
            if credential_type == CredentialType::Single {
                storage.expect_update().once().returning(|_, _| Ok(()));
            } else {
                storage
                    .expect_create()
                    .once()
                    .withf(|blob| blob.r#type == BlobType::Credential)
                    .returning(|_| Ok(()));
            }
        }
        let storage = Arc::new(storage);
        mocks
            .blob_storage_provider
            .expect_get_blob_storage()
            .with(eq(BlobStorageType::Db))
            .returning(move |_| Ok(storage.clone()));
    }
    if succeeds {
        mocks
            .identifier_creator
            .expect_get_or_create_remote_identifier()
            .once()
            .returning(|_, _, _, _, _, _| {
                Ok((
                    dummy_identifier(),
                    RemoteIdentifierRelation::Key(dummy_key()),
                ))
            });
        mocks
            .interaction_repository
            .expect_mark_nonces_as_used()
            .once()
            .returning(|_, _| Ok(()));
        let mut formatter = MockCredentialFormatter::new();
        formatter
            .expect_get_default_expiration()
            .return_const(Duration::days(30));
        mocks
            .formatter_provider
            .expect_get_credential_formatter()
            .return_once(move |_| Ok(Arc::new(formatter)));
        // single: the issued credential, batch: the accepted parent
        mocks
            .credential_repository
            .expect_update_credential()
            .once()
            .returning(|_, _| Ok(()));
        expect_revocation_entries_linked(&mut mocks.revocation_list_repository, 1);
        if credential_type == CredentialType::BatchParent {
            mocks
                .credential_repository
                .expect_get_credential_list()
                .returning(|_| {
                    Ok(GetCredentialList {
                        values: vec![],
                        total_pages: None,
                        total_items: None,
                    })
                });
            mocks
                .credential_repository
                .expect_create_credentials()
                .once()
                .withf(|items| {
                    matches!(
                        items.as_slice(),
                        [Credential::IssuerBatchItem { credential, .. }]
                            if credential.credential_blob_id.is_some()
                                && credential.wallet_key_attestation_blob_id.is_some()
                    )
                })
                .returning(|items| Ok(items.iter().map(|item| item.common().id).collect()));
        }
    }
    let service = setup_service(mocks);
    let result = service
        .create_credential(
            &schema.id,
            "3fa85f64-5717-4562-b3fc-2c963f66afa6.asdfasdfasdf",
            None,
            CredentialRequestPayload::Plain(Box::new(CredentialRequest {
                credential: CredentialRequestIdentifier::CredentialConfigurationId(
                    schema.single_format().await.ecosystem_schema_id,
                ),
                proofs: Some(Proofs::Jwt(vec![proof])),
                credential_response_encryption: None,
            })),
        )
        .await;
    if !has_wia {
        assert_matches!(
            result,
            Err(OID4VCIFinal1_0ServiceError::OpenID4VCIError(
                OpenID4VCIError::InvalidOrMissingProof
            )),
            "{result:?}"
        );
    } else if !matching_issuer {
        assert_matches!(
            result,
            Err(OID4VCIFinal1_0ServiceError::WalletAttestation(
                WalletAttestationError::WiaKaIssuerMismatch
            )),
            "{result:?}"
        );
    } else {
        let_assert!((CredentialResponsePayload::Plain(response), _) = result.unwrap());
        assert_eq!(
            response.standard.credentials.unwrap()[0].credential,
            "issued-credential"
        );
    }
}

#[rstest::rstest]
#[case::notification_id_allocated_with_token(true)]
#[case::legacy_token_without_notification_id(false)]
#[tokio::test]
async fn test_create_credential_success(#[case] notification_id_allocated: bool) {
    let mut repository = MockCredentialSchemaRepository::default();
    let mut credential_repository = MockCredentialRepository::default();
    let mut interaction_repository = MockInteractionRepository::default();
    let mut exchange_provider = MockIssuanceProtocolProvider::default();

    let mut schema = generic_credential_schema();
    schema.wallet_attestation.key_storage_security_level = None;
    let credential = dummy_credential(
        "OPENID4VCI_FINAL1",
        CredentialStateEnum::Offered,
        true,
        schema.clone(),
        CredentialType::Single,
    );
    let holder_did_id: DidId = DidId::new();
    let mut blob_storage_provider = MockBlobStorageProvider::new();
    expect_credential_blob_stored(
        &mut blob_storage_provider,
        credential
            .issuer_credential()
            .unwrap()
            .data
            .credential_blob_id,
    );
    {
        let clone = schema.clone();
        repository
            .expect_get_credential_schema()
            .times(1)
            .with(eq(schema.id.to_owned()))
            .returning(move |_| Ok(clone.clone()));

        let clone = credential.clone();
        credential_repository
            .expect_get_credentials_by_interaction_id()
            .once()
            .return_once(move |_| Ok(vec![clone]));

        credential_repository
            .expect_lock_credential()
            .once()
            .with(eq(credential.common().id))
            .return_once({
                let clone = credential.clone();
                move |_| Ok(clone)
            });

        let interaction_id = Uuid::from_str("3fa85f64-5717-4562-b3fc-2c963f66afa6")
            .unwrap()
            .into();
        let interaction = dummy_interaction(Some(interaction_id), true, None, None, None);

        if notification_id_allocated {
            let interaction = with_notification_ids(interaction, &schema).await;
            interaction_repository
                .expect_get_interaction()
                .once()
                .returning(move |_, _| Ok(interaction.clone()));
        } else {
            interaction_repository
                .expect_get_interaction()
                // once for the request, once for allocating the notification id
                .times(2)
                .returning(move |_, _| Ok(interaction.clone()));

            interaction_repository
                .expect_update_interaction()
                .once()
                .withf(move |id, request| {
                    let data: OpenID4VCIIssuerInteractionDataDTO =
                        serde_json::from_slice(request.data.as_ref().unwrap().as_ref().unwrap())
                            .unwrap();
                    *id == interaction_id && data.notification_ids.len() == 1
                })
                .returning(|_, _| Ok(()));
        }

        interaction_repository
            .expect_mark_nonces_as_used()
            .return_once(|_, _| Ok(()));

        let mut issuance_protocol = MockIssuanceProtocol::default();
        issuance_protocol
            .expect_issuer_issue_credential()
            .once()
            .return_once(|credential, _, holder, _| {
                Ok(issued_credential(credential, holder, "xyz"))
            });
        // once for the response encryption validation, once for the actual issuance
        let issuance_protocol = Arc::new(issuance_protocol);
        exchange_provider
            .expect_get_protocol()
            .times(2)
            .returning(move |_| Ok(issuance_protocol.clone()));

        credential_repository
            .expect_update_credential()
            .once()
            .withf(move |id, request| {
                *id == credential.common().id
                    && request.state == Some(CredentialStateEnum::Accepted)
                    && request.holder_identifier_id == Some(Uuid::from(holder_did_id).into())
                    && request.credential_blob_id.is_some()
                    && request.issuance_date.is_some()
            })
            .returning(move |_, _| Ok(()));
    }

    let key_algorithm = mock_key_algorithm();
    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_key_algorithm_from_jose_alg()
        .with(eq("EdDSA"))
        .once()
        .returning({
            let key_algorithm = key_algorithm.clone();
            move |_| Some((KeyAlgorithmType::Eddsa, key_algorithm.clone()))
        });
    key_algorithm_provider
        .expect_key_algorithm_from_type()
        .with(eq(KeyAlgorithmType::Eddsa))
        .once()
        .returning({
            let key_algorithm = key_algorithm.clone();
            move |_| Ok(key_algorithm.clone())
        });
    let mut did_method_provider = MockDidMethodProvider::new();
    did_method_provider
        .expect_resolve()
        .once()
        .returning(move |did_value| {
            Ok(DidDocument {
                context: serde_json::Value::Null,
                id: did_value.clone(),
                verification_method: vec![DidVerificationMethod {
                    id: format!("{did_value}#key-1"),
                    r#type: "".to_string(),
                    controller: did_value.to_string(),
                    // proof.jwt did key
                    public_key_jwk: PublicJwk::Okp(PublicJwkEc {
                        alg: None,
                        r#use: None,
                        kid: None,
                        crv: "Ed25519".to_string(),
                        x: "whP_b7GlegxzU0Q1J6fNV3XDxYuPMkdt7oIA-1dnkE0".to_string(),
                        y: None,
                    }),
                }],
                authentication: Some(vec![format!("{did_value}#key-1")]),
                assertion_method: None,
                key_agreement: None,
                capability_invocation: None,
                capability_delegation: None,
                also_known_as: None,
                service: None,
            })
        });

    let mut identifier_creator = MockIdentifierCreator::new();
    identifier_creator
        .expect_get_or_create_remote_identifier()
        .once()
        .returning(move |_, _, _, _, _, _| {
            Ok((
                Identifier {
                    id: Uuid::from(holder_did_id).into(),
                    ..dummy_identifier()
                },
                RemoteIdentifierRelation::Did(Did {
                    id: holder_did_id,
                    ..dummy_did()
                }),
            ))
        });

    let mut formatter = MockCredentialFormatter::default();
    formatter
        .expect_get_default_expiration()
        .return_const(Duration::days(30));
    let mut formatter_provider = MockCredentialFormatterProvider::default();
    formatter_provider
        .expect_get_credential_formatter()
        .with(eq(CredentialFormat::from("JWT")))
        .return_once(move |_| Ok(Arc::new(formatter)));

    let mut revocation_list_repository = MockRevocationListRepository::new();
    expect_revocation_entries_linked(&mut revocation_list_repository, 1);

    let service = setup_service(Mocks {
        blob_storage_provider,
        revocation_list_repository,
        credential_schema_repository: repository,
        credential_repository,
        interaction_repository,
        config: generic_config().core,
        exchange_provider,
        identifier_creator,
        key_algorithm_provider,
        did_method_provider,
        formatter_provider,
        ..Default::default()
    });

    let result = service
        .create_credential(
            &schema.id,
            "3fa85f64-5717-4562-b3fc-2c963f66afa6.asdfasdfasdf",
            None,
            CredentialRequestPayload::Plain(Box::new(CredentialRequest {
                credential: CredentialRequestIdentifier::CredentialConfigurationId(
                    schema.single_format().await.ecosystem_schema_id.to_owned(),
                ),
                proofs: Some(Proofs::Jwt(vec![PROOF_JWT.to_string()])),
                credential_response_encryption: None,
            })),
        )
        .await;

    let_assert!((CredentialResponsePayload::Plain(result), _) = result.unwrap());
    assert_eq!(
        result
            .standard
            .credentials
            .unwrap()
            .first()
            .unwrap()
            .credential,
        "xyz",
    );
    let notification_id_returned = result.standard.notification_id.unwrap();
    if notification_id_allocated {
        let format_id = schema.formats.as_ref().await.unwrap()[0].id;
        assert_eq!(notification_id_returned, notification_id(format_id));
    }
}

#[tokio::test]
async fn test_create_credential_success_sd_jwt_vc() {
    let mut repository = MockCredentialSchemaRepository::default();
    let mut credential_repository = MockCredentialRepository::default();
    let mut interaction_repository = MockInteractionRepository::default();
    let mut exchange_provider = MockIssuanceProtocolProvider::default();

    let mut schema = generic_credential_schema();
    schema.formats = vec![CredentialSchemaFormat {
        id: CredentialSchemaFormatId::new(),
        created_date: crate::clock::now_utc(),
        last_modified: crate::clock::now_utc(),
        credential_schema_id: schema.id,
        format: "SD_JWT_VC".into(),
        ecosystem_schema_id: "CredentialSchemaId".to_owned(),
        claim_mappings: Default::default(),
    }]
    .into();
    schema.wallet_attestation.key_storage_security_level = None;
    let credential = dummy_credential(
        "OPENID4VCI_FINAL1",
        CredentialStateEnum::Offered,
        true,
        schema.clone(),
        CredentialType::Single,
    );
    let holder_did_id: DidId = DidId::new();
    let mut blob_storage_provider = MockBlobStorageProvider::new();
    expect_credential_blob_stored(
        &mut blob_storage_provider,
        credential
            .issuer_credential()
            .unwrap()
            .data
            .credential_blob_id,
    );
    {
        let clone = schema.clone();
        repository
            .expect_get_credential_schema()
            .times(1)
            .with(eq(schema.id.to_owned()))
            .returning(move |_| Ok(clone.clone()));

        let clone = credential.clone();
        credential_repository
            .expect_get_credentials_by_interaction_id()
            .once()
            .return_once(move |_| Ok(vec![clone]));

        credential_repository
            .expect_lock_credential()
            .once()
            .with(eq(credential.common().id))
            .return_once({
                let clone = credential.clone();
                move |_| Ok(clone)
            });

        let interaction_id = Uuid::from_str("3fa85f64-5717-4562-b3fc-2c963f66afa6")
            .unwrap()
            .into();
        let interaction = with_notification_ids(
            dummy_interaction(Some(interaction_id), true, None, None, None),
            &schema,
        )
        .await;
        interaction_repository
            .expect_get_interaction()
            .once()
            .returning(move |_, _| Ok(interaction.clone()));
        interaction_repository
            .expect_mark_nonces_as_used()
            .return_once(|_, _| Ok(()));

        let mut issuance_protocol = MockIssuanceProtocol::default();
        issuance_protocol
            .expect_issuer_issue_credential()
            .once()
            .return_once(|credential, _, holder, _| {
                Ok(issued_credential(credential, holder, "xyz"))
            });
        // once for the response encryption validation, once for the actual issuance
        let issuance_protocol = Arc::new(issuance_protocol);
        exchange_provider
            .expect_get_protocol()
            .times(2)
            .returning(move |_| Ok(issuance_protocol.clone()));

        credential_repository
            .expect_update_credential()
            .once()
            .withf(move |id, request| {
                *id == credential.common().id
                    && request.state == Some(CredentialStateEnum::Accepted)
                    && request.holder_identifier_id == Some(Uuid::from(holder_did_id).into())
                    && request.credential_blob_id.is_some()
                    && request.issuance_date.is_some()
            })
            .returning(move |_, _| Ok(()));
    }

    let key_algorithm = mock_key_algorithm();
    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_key_algorithm_from_jose_alg()
        .with(eq("EdDSA"))
        .once()
        .returning({
            let key_algorithm = key_algorithm.clone();
            move |_| Some((KeyAlgorithmType::Eddsa, key_algorithm.clone()))
        });
    key_algorithm_provider
        .expect_key_algorithm_from_type()
        .with(eq(KeyAlgorithmType::Eddsa))
        .once()
        .returning({
            let key_algorithm = key_algorithm.clone();
            move |_| Ok(key_algorithm.clone())
        });
    let mut did_method_provider = MockDidMethodProvider::new();
    did_method_provider
        .expect_resolve()
        .once()
        .returning(move |did_value| {
            Ok(DidDocument {
                context: serde_json::Value::Null,
                id: did_value.clone(),
                verification_method: vec![DidVerificationMethod {
                    id: format!("{did_value}#key-1"),
                    r#type: "".to_string(),
                    controller: did_value.to_string(),
                    // proof.jwt did key
                    public_key_jwk: PublicJwk::Okp(PublicJwkEc {
                        alg: None,
                        r#use: None,
                        kid: None,
                        crv: "Ed25519".to_string(),
                        x: "whP_b7GlegxzU0Q1J6fNV3XDxYuPMkdt7oIA-1dnkE0".to_string(),
                        y: None,
                    }),
                }],
                authentication: Some(vec![format!("{did_value}#key-1")]),
                assertion_method: None,
                key_agreement: None,
                capability_invocation: None,
                capability_delegation: None,
                also_known_as: None,
                service: None,
            })
        });

    let mut identifier_creator = MockIdentifierCreator::new();
    identifier_creator
        .expect_get_or_create_remote_identifier()
        .once()
        .returning(move |_, _, _, _, _, _| {
            Ok((
                Identifier {
                    id: Uuid::from(holder_did_id).into(),
                    ..dummy_identifier()
                },
                RemoteIdentifierRelation::Did(Did {
                    id: holder_did_id,
                    ..dummy_did()
                }),
            ))
        });

    let mut formatter = MockCredentialFormatter::default();
    formatter
        .expect_get_default_expiration()
        .return_const(Duration::days(30));
    let mut formatter_provider = MockCredentialFormatterProvider::default();
    formatter_provider
        .expect_get_credential_formatter()
        .with(eq(CredentialFormat::from("SD_JWT_VC")))
        .return_once(move |_| Ok(Arc::new(formatter)));

    let mut revocation_list_repository = MockRevocationListRepository::new();
    expect_revocation_entries_linked(&mut revocation_list_repository, 1);

    let service = setup_service(Mocks {
        blob_storage_provider,
        revocation_list_repository,
        credential_schema_repository: repository,
        credential_repository,
        interaction_repository,
        config: generic_config().core,
        exchange_provider,
        identifier_creator,
        key_algorithm_provider,
        did_method_provider,
        formatter_provider,
        ..Default::default()
    });

    let result = service
        .create_credential(
            &schema.id,
            "3fa85f64-5717-4562-b3fc-2c963f66afa6.asdfasdfasdf",
            None,
            CredentialRequestPayload::Plain(Box::new(CredentialRequest {
                credential: CredentialRequestIdentifier::CredentialConfigurationId(
                    schema.single_format().await.ecosystem_schema_id.to_owned(),
                ),
                proofs: Some(Proofs::Jwt(vec![PROOF_JWT.to_string()])),
                credential_response_encryption: None,
            })),
        )
        .await;

    let_assert!((CredentialResponsePayload::Plain(result), _) = result.unwrap());
    assert_eq!(
        result
            .standard
            .credentials
            .unwrap()
            .first()
            .unwrap()
            .credential,
        "xyz",
    );
}

#[tokio::test]
async fn test_create_credential_success_mdoc() {
    let mut credential_schema_repository = MockCredentialSchemaRepository::default();
    let mut credential_repository = MockCredentialRepository::default();
    let mut interaction_repository = MockInteractionRepository::default();
    let mut exchange_provider = MockIssuanceProtocolProvider::default();

    let format_id: CredentialSchemaFormatId = CredentialSchemaFormatId::new();
    let schema = CredentialSchema {
        formats: vec![CredentialSchemaFormat {
            id: format_id,
            created_date: crate::clock::now_utc(),
            last_modified: crate::clock::now_utc(),
            credential_schema_id: CredentialSchemaId::new(),
            format: "MDOC".into(),
            ecosystem_schema_id: "test.doctype".to_owned(),
            claim_mappings: Default::default(),
        }]
        .into(),
        wallet_attestation: Default::default(),
        ..generic_credential_schema()
    };
    let credential = dummy_credential(
        "OPENID4VCI_FINAL1",
        CredentialStateEnum::Offered,
        true,
        schema.clone(),
        CredentialType::BatchParent,
    );
    let holder_identifier_id = IdentifierId::new();
    let holder_did_id: DidId = DidId::new();
    {
        let clone = schema.clone();
        credential_schema_repository
            .expect_get_credential_schema()
            .times(1)
            .with(eq(schema.id.to_owned()))
            .returning(move |_| Ok(clone.clone()));

        credential_repository
            .expect_get_credentials_by_interaction_id()
            .once()
            .return_once({
                let clone = credential.clone();
                move |_| Ok(vec![clone])
            });
        // the parent is reloaded under the lock to prepare the batch item again
        credential_repository
            .expect_lock_credential()
            .once()
            .with(eq(credential.common().id))
            .return_once({
                let clone = credential.clone();
                move |_| Ok(clone)
            });

        interaction_repository
            .expect_get_interaction()
            .once()
            .returning({
                let interaction = with_notification_ids(
                    dummy_interaction(
                        Some(
                            Uuid::from_str("3fa85f64-5717-4562-b3fc-2c963f66afa6")
                                .unwrap()
                                .into(),
                        ),
                        true,
                        None,
                        None,
                        None,
                    ),
                    &schema,
                )
                .await;
                move |_, _| Ok(interaction.clone())
            });
        interaction_repository
            .expect_mark_nonces_as_used()
            .return_once(|_, _| Ok(()));

        let mut issuance_protocol = MockIssuanceProtocol::default();
        issuance_protocol
            .expect_issuer_issue_credential()
            .once()
            .return_once(|credential, _, holder, _| {
                Ok(issued_credential(credential, holder, "xyz"))
            });
        // once for the response encryption validation, once for the actual issuance
        let issuance_protocol = Arc::new(issuance_protocol);
        exchange_provider
            .expect_get_protocol()
            .times(2)
            .returning(move |_| Ok(issuance_protocol.clone()));

        credential_repository
            .expect_update_credential()
            .once()
            .withf({
                let parent_id = credential.common().id;
                move |id, request| {
                    *id == parent_id && request.state == Some(CredentialStateEnum::Accepted)
                }
            })
            .returning(|_, _| Ok(()));

        // no batch items issued yet
        credential_repository
            .expect_get_credential_list()
            .times(2)
            .returning(|_| {
                Ok(GetCredentialList {
                    values: vec![],
                    total_pages: Some(0),
                    total_items: Some(0),
                })
            });

        // the item is only persisted once issued
        credential_repository
            .expect_create_credentials()
            .once()
            .withf(move |requests| {
                let [request] = requests.as_slice() else {
                    return false;
                };
                matches!(
                    request,
                    Credential::IssuerBatchItem { credential, .. }
                        if credential.format.id() == format_id
                            && credential.holder_identifier.as_ref().map(|h| h.id()) == Some(holder_identifier_id)
                            && credential.credential_blob_id.is_some()
                ) && request.common().state == CredentialStateEnum::Accepted
                    && request.common().expires_at.is_some()
                    && request.common().issuance_date.is_some()
            })
            .returning(|requests| Ok(requests.iter().map(|r| r.common().id).collect()));
    }
    let mut blob_storage_provider = MockBlobStorageProvider::new();
    expect_credential_blob_stored(&mut blob_storage_provider, None);

    let key_algorithm = mock_key_algorithm();
    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_key_algorithm_from_jose_alg()
        .with(eq("EdDSA"))
        .once()
        .returning({
            let key_algorithm = key_algorithm.clone();
            move |_| Some((KeyAlgorithmType::Eddsa, key_algorithm.clone()))
        });
    key_algorithm_provider
        .expect_key_algorithm_from_type()
        .with(eq(KeyAlgorithmType::Eddsa))
        .once()
        .returning({
            let key_algorithm = key_algorithm.clone();
            move |_| Ok(key_algorithm.clone())
        });
    let mut did_method_provider = MockDidMethodProvider::new();
    did_method_provider
        .expect_resolve()
        .once()
        .returning(move |did_value| {
            Ok(DidDocument {
                context: serde_json::Value::Null,
                id: did_value.clone(),
                verification_method: vec![DidVerificationMethod {
                    id: format!("{did_value}#key-1"),
                    r#type: "".to_string(),
                    controller: did_value.to_string(),
                    // proof.jwt did key
                    public_key_jwk: PublicJwk::Okp(PublicJwkEc {
                        alg: None,
                        r#use: None,
                        kid: None,
                        crv: "Ed25519".to_string(),
                        x: "whP_b7GlegxzU0Q1J6fNV3XDxYuPMkdt7oIA-1dnkE0".to_string(),
                        y: None,
                    }),
                }],
                authentication: Some(vec![format!("{did_value}#key-1")]),
                assertion_method: None,
                key_agreement: None,
                capability_invocation: None,
                capability_delegation: None,
                also_known_as: None,
                service: None,
            })
        });

    let mut identifier_creator = MockIdentifierCreator::new();
    identifier_creator
        .expect_get_or_create_remote_identifier()
        .once()
        .returning(move |_, _, _, _, _, _| {
            Ok((
                Identifier {
                    id: holder_identifier_id,
                    ..dummy_identifier()
                },
                RemoteIdentifierRelation::Did(Did {
                    id: holder_did_id,
                    ..dummy_did()
                }),
            ))
        });

    let mut formatter = MockCredentialFormatter::default();
    formatter
        .expect_get_default_expiration()
        .return_const(Duration::days(30));
    let mut formatter_provider = MockCredentialFormatterProvider::default();
    formatter_provider
        .expect_get_credential_formatter()
        .with(eq(CredentialFormat::from("MDOC")))
        .return_once(move |_| Ok(Arc::new(formatter)));

    let mut revocation_list_repository = MockRevocationListRepository::new();
    expect_revocation_entries_linked(&mut revocation_list_repository, 1);

    let service = setup_service(Mocks {
        blob_storage_provider,
        revocation_list_repository,
        credential_schema_repository,
        credential_repository,
        interaction_repository,
        config: generic_config().core,
        exchange_provider,
        identifier_creator,
        key_algorithm_provider,
        did_method_provider,
        formatter_provider,
        ..Default::default()
    });

    let result = service
        .create_credential(
            &schema.id,
            "3fa85f64-5717-4562-b3fc-2c963f66afa6.asdfasdfasdf",
            None,
            CredentialRequestPayload::Plain(Box::new(CredentialRequest {
                credential: CredentialRequestIdentifier::CredentialConfigurationId(
                    schema.single_format().await.ecosystem_schema_id.to_owned(),
                ),
                proofs: Some(Proofs::Jwt(vec![PROOF_JWT.to_string()])),
                credential_response_encryption: None,
            })),
        )
        .await;

    assert!(result.is_ok());
    let_assert!((CredentialResponsePayload::Plain(result), _) = result.unwrap());
    assert_eq!(
        result
            .standard
            .credentials
            .unwrap()
            .first()
            .unwrap()
            .credential,
        "xyz",
    );
}

#[tokio::test]
async fn test_create_credential_configuration_id_invalid() {
    let mut repository = MockCredentialSchemaRepository::default();
    let mut credential_repository = MockCredentialRepository::default();
    let mut interaction_repository = MockInteractionRepository::default();

    let schema = generic_credential_schema();
    let interaction_id: InteractionId = Uuid::from_str("3fa85f64-5717-4562-b3fc-2c963f66afa6")
        .unwrap()
        .into();
    {
        let clone = schema.clone();
        repository
            .expect_get_credential_schema()
            .times(1)
            .with(eq(schema.id.to_owned()))
            .returning(move |_| Ok(clone.clone()));
    }

    interaction_repository
        .expect_get_interaction()
        .once()
        .returning(move |_, _| {
            Ok(dummy_interaction(
                Some(interaction_id),
                true,
                None,
                None,
                None,
            ))
        });

    let credential = dummy_credential(
        "OPENID4VCI_FINAL1",
        CredentialStateEnum::Pending,
        true,
        schema.clone(),
        CredentialType::Single,
    );
    credential_repository
        .expect_get_credentials_by_interaction_id()
        .once()
        .return_once(move |_| Ok(vec![credential]));

    let service = setup_service(Mocks {
        credential_schema_repository: repository,
        credential_repository,
        interaction_repository,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service
        .create_credential(
            &schema.id,
            "3fa85f64-5717-4562-b3fc-2c963f66afa6.asdfasdfasdf",
            None,
            CredentialRequestPayload::Plain(Box::new(CredentialRequest {
                credential: CredentialRequestIdentifier::CredentialConfigurationId(
                    "invalid".to_string(),
                ),
                proofs: Some(Proofs::Jwt(vec![PROOF_JWT.to_string()])),
                credential_response_encryption: None,
            })),
        )
        .await;

    assert!(result.is_err());
    assert_matches!(
        result,
        Err(OID4VCIFinal1_0ServiceError::OpenID4VCIError(
            OpenID4VCIError::UnsupportedCredentialType
        ))
    );
}

#[tokio::test]
async fn test_create_credential_format_invalid_bearer_token() {
    let mut repository = MockCredentialSchemaRepository::default();

    let schema = generic_credential_schema();
    {
        let clone = schema.clone();
        repository
            .expect_get_credential_schema()
            .times(1)
            .with(eq(schema.id.to_owned()))
            .returning(move |_| Ok(clone.clone()));
    }
    let service = setup_service(Mocks {
        credential_schema_repository: repository,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service
        .create_credential(
            &schema.id,
            "3fa85f64-5717-4562-b3fc-2c963f66afa6",
            None,
            CredentialRequestPayload::Plain(Box::new(CredentialRequest {
                credential: CredentialRequestIdentifier::CredentialConfigurationId(
                    schema.single_format().await.ecosystem_schema_id.to_owned(),
                ),
                proofs: Some(Proofs::Jwt(vec![PROOF_JWT.to_string()])),
                credential_response_encryption: None,
            })),
        )
        .await;

    assert!(result.is_err());
    assert_matches!(
        result,
        Err(OID4VCIFinal1_0ServiceError::OpenID4VCIError(
            OpenID4VCIError::InvalidToken
        ))
    );
}

#[tokio::test]
async fn test_create_credential_pre_authorized_code_not_used() {
    let mut repository = MockCredentialSchemaRepository::default();
    let credential_repository = MockCredentialRepository::default();
    let mut interaction_repository = MockInteractionRepository::default();
    let exchange_provider = MockIssuanceProtocolProvider::default();

    let schema = generic_credential_schema();
    {
        let clone = schema.clone();
        repository
            .expect_get_credential_schema()
            .times(1)
            .with(eq(schema.id.to_owned()))
            .returning(move |_| Ok(clone.clone()));

        interaction_repository
            .expect_get_interaction()
            .once()
            .return_once(|_, _| Ok(dummy_interaction(None, false, None, None, None)));
    }
    let service = setup_service(Mocks {
        credential_schema_repository: repository,
        credential_repository,
        interaction_repository,
        config: generic_config().core,
        exchange_provider,
        ..Default::default()
    });

    let result = service
        .create_credential(
            &schema.id,
            "3fa85f64-5717-4562-b3fc-2c963f66afa6.asdfasdfasdf",
            None,
            CredentialRequestPayload::Plain(Box::new(CredentialRequest {
                credential: CredentialRequestIdentifier::CredentialConfigurationId(
                    schema.single_format().await.ecosystem_schema_id.to_owned(),
                ),
                proofs: Some(Proofs::Jwt(vec![PROOF_JWT.to_string()])),
                credential_response_encryption: None,
            })),
        )
        .await;

    assert!(result.is_err());
    assert_matches!(
        result,
        Err(OID4VCIFinal1_0ServiceError::OpenID4VCIError(
            OpenID4VCIError::InvalidToken
        ))
    );
}

#[tokio::test]
async fn test_create_credential_interaction_data_invalid() {
    let mut repository = MockCredentialSchemaRepository::default();
    let credential_repository = MockCredentialRepository::default();
    let mut interaction_repository = MockInteractionRepository::default();
    let exchange_provider = MockIssuanceProtocolProvider::default();

    let schema = generic_credential_schema();
    {
        let clone = schema.clone();
        repository
            .expect_get_credential_schema()
            .times(1)
            .with(eq(schema.id.to_owned()))
            .returning(move |_| Ok(clone.clone()));

        interaction_repository
            .expect_get_interaction()
            .once()
            .return_once(|_, _| Ok(dummy_interaction(None, true, None, None, None)));
    }
    let service = setup_service(Mocks {
        credential_schema_repository: repository,
        credential_repository,
        interaction_repository,
        config: generic_config().core,
        exchange_provider,
        ..Default::default()
    });

    let result = service
        .create_credential(
            &schema.id,
            "3fa85f64-5717-4562-b3fc-2c963f66afa6.123",
            None,
            CredentialRequestPayload::Plain(Box::new(CredentialRequest {
                credential: CredentialRequestIdentifier::CredentialConfigurationId(
                    schema.single_format().await.ecosystem_schema_id.to_owned(),
                ),
                proofs: Some(Proofs::Jwt(vec![PROOF_JWT.to_string()])),
                credential_response_encryption: None,
            })),
        )
        .await;

    assert!(result.is_err());
    assert_matches!(
        result,
        Err(OID4VCIFinal1_0ServiceError::OpenID4VCIError(
            OpenID4VCIError::InvalidToken
        ))
    );
}

#[tokio::test]
async fn test_create_credential_access_token_expired() {
    let mut repository = MockCredentialSchemaRepository::default();
    let credential_repository = MockCredentialRepository::default();
    let mut interaction_repository = MockInteractionRepository::default();
    let exchange_provider = MockIssuanceProtocolProvider::default();

    let schema = generic_credential_schema();
    {
        let clone = schema.clone();
        repository
            .expect_get_credential_schema()
            .times(1)
            .with(eq(schema.id.to_owned()))
            .returning(move |_| Ok(clone.clone()));

        interaction_repository
            .expect_get_interaction()
            .once()
            .return_once(|_, _| {
                Ok(dummy_interaction(
                    None,
                    true,
                    Some("2022-10-28T07:03:38.4404734Z"),
                    None,
                    None,
                ))
            });
    }
    let service = setup_service(Mocks {
        credential_schema_repository: repository,
        credential_repository,
        interaction_repository,
        config: generic_config().core,
        exchange_provider,
        ..Default::default()
    });

    let result = service
        .create_credential(
            &schema.id,
            "3fa85f64-5717-4562-b3fc-2c963f66afa6.asdfasdfasdf",
            None,
            CredentialRequestPayload::Plain(Box::new(CredentialRequest {
                credential: CredentialRequestIdentifier::CredentialConfigurationId(
                    schema.single_format().await.ecosystem_schema_id.to_owned(),
                ),
                proofs: Some(Proofs::Jwt(vec![PROOF_JWT.to_string()])),
                credential_response_encryption: None,
            })),
        )
        .await;

    assert!(result.is_err());
    assert_matches!(
        result,
        Err(OID4VCIFinal1_0ServiceError::OpenID4VCIError(
            OpenID4VCIError::InvalidToken
        ))
    );
}

#[tokio::test]
async fn test_create_credential_fails_when_credential_is_expiring() {
    let mut repository = MockCredentialSchemaRepository::default();
    let mut credential_repository = MockCredentialRepository::default();
    let mut interaction_repository = MockInteractionRepository::default();

    let schema = generic_credential_schema();
    let interaction_id: InteractionId = Uuid::from_str("3fa85f64-5717-4562-b3fc-2c963f66afa6")
        .unwrap()
        .into();

    let clone = schema.clone();
    repository
        .expect_get_credential_schema()
        .times(1)
        .with(eq(schema.id.to_owned()))
        .returning(move |_| Ok(clone.clone()));

    interaction_repository
        .expect_get_interaction()
        .once()
        .returning(move |_, _| {
            Ok(dummy_interaction(
                Some(interaction_id),
                true,
                None,
                None,
                None,
            ))
        });

    let credential = dummy_credential(
        "OPENID4VCI_FINAL1",
        CredentialStateEnum::Expiring,
        true,
        schema.clone(),
        CredentialType::BatchParent,
    );
    credential_repository
        .expect_get_credentials_by_interaction_id()
        .once()
        .return_once(move |_| Ok(vec![credential]));

    let service = setup_service(Mocks {
        credential_schema_repository: repository,
        credential_repository,
        interaction_repository,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service
        .create_credential(
            &schema.id,
            "3fa85f64-5717-4562-b3fc-2c963f66afa6.asdfasdfasdf",
            None,
            CredentialRequestPayload::Plain(Box::new(CredentialRequest {
                credential: CredentialRequestIdentifier::CredentialConfigurationId(
                    schema.single_format().await.ecosystem_schema_id.to_owned(),
                ),
                proofs: Some(Proofs::Jwt(vec![PROOF_JWT.to_string()])),
                credential_response_encryption: None,
            })),
        )
        .await;

    assert_matches!(
        result,
        Err(OID4VCIFinal1_0ServiceError::InvalidCredentialState(
            CredentialStateEnum::Expiring
        ))
    );
}

#[rstest::rstest]
#[case::still_offered(CredentialStateEnum::Offered, true)]
// a parallel request issued the credential in the meantime, it must stay accepted
#[case::issued_in_parallel(CredentialStateEnum::Accepted, false)]
#[tokio::test]
async fn test_create_credential_issuer_failed(
    #[case] current_state: CredentialStateEnum,
    #[case] marked_as_error: bool,
) {
    let mut repository = MockCredentialSchemaRepository::default();
    let mut credential_repository = MockCredentialRepository::default();
    let mut interaction_repository = MockInteractionRepository::default();
    let mut exchange_provider = MockIssuanceProtocolProvider::default();

    let mut schema = generic_credential_schema();
    schema.wallet_attestation.key_storage_security_level = None;
    let credential = dummy_credential(
        "OPENID4VCI_FINAL1",
        CredentialStateEnum::Offered,
        true,
        schema.clone(),
        CredentialType::Single,
    );
    let holder_did_id: DidId = DidId::new();
    {
        let clone = schema.clone();
        repository
            .expect_get_credential_schema()
            .times(1)
            .with(eq(schema.id.to_owned()))
            .returning(move |_| Ok(clone.clone()));

        let clone = credential.clone();
        credential_repository
            .expect_get_credentials_by_interaction_id()
            .once()
            .return_once(move |_| Ok(vec![clone]));

        // signing fails before persisting, the credential is neither locked nor reloaded

        let interaction_id = Uuid::from_str("3fa85f64-5717-4562-b3fc-2c963f66afa6")
            .unwrap()
            .into();
        let interaction = with_notification_ids(
            dummy_interaction(Some(interaction_id), true, None, None, None),
            &schema,
        )
        .await;
        interaction_repository
            .expect_get_interaction()
            .once()
            .returning(move |_, _| Ok(interaction.clone()));
        interaction_repository
            .expect_mark_nonces_as_used()
            .return_once(|_, _| Ok(()));

        let mut issuance_protocol = MockIssuanceProtocol::default();
        issuance_protocol
            .expect_issuer_issue_credential()
            .once()
            .return_once(|_, _, _, _| {
                Err(IssuanceProtocolError::Failed("issuing failed".to_string()))
            });
        // once for the response encryption validation, once for the actual issuance
        let issuance_protocol = Arc::new(issuance_protocol);
        exchange_provider
            .expect_get_protocol()
            .times(2)
            .returning(move |_| Ok(issuance_protocol.clone()));

        // the current state is checked under the lock before marking it as failed
        credential_repository
            .expect_lock_credential()
            .once()
            .with(eq(credential.common().id))
            .return_once({
                let mut current = credential.clone();
                current.common_mut().state = current_state;
                move |_| Ok(current)
            });
        credential_repository
            .expect_update_credential()
            .times(usize::from(marked_as_error))
            .withf(move |id, request| {
                *id == credential.common().id
                    && request.state == Some(CredentialStateEnum::Error)
                    && request.error_info.as_ref().is_some_and(|error| {
                        error.error_code == ErrorCode::BR_0062
                            && error.message.contains("issuing credential")
                            && error.message.contains("issuing failed")
                    })
            })
            .returning(move |_, _| Ok(()));
    }

    let key_algorithm = mock_key_algorithm();
    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_key_algorithm_from_jose_alg()
        .with(eq("EdDSA"))
        .once()
        .returning({
            let key_algorithm = key_algorithm.clone();
            move |_| Some((KeyAlgorithmType::Eddsa, key_algorithm.clone()))
        });
    key_algorithm_provider
        .expect_key_algorithm_from_type()
        .with(eq(KeyAlgorithmType::Eddsa))
        .once()
        .returning({
            let key_algorithm = key_algorithm.clone();
            move |_| Ok(key_algorithm.clone())
        });
    let mut did_method_provider = MockDidMethodProvider::new();
    did_method_provider
        .expect_resolve()
        .once()
        .returning(move |did_value| {
            Ok(DidDocument {
                context: serde_json::Value::Null,
                id: did_value.clone(),
                verification_method: vec![DidVerificationMethod {
                    id: format!("{did_value}#key-1"),
                    r#type: "".to_string(),
                    controller: did_value.to_string(),
                    // proof.jwt did key
                    public_key_jwk: PublicJwk::Okp(PublicJwkEc {
                        alg: None,
                        r#use: None,
                        kid: None,
                        crv: "Ed25519".to_string(),
                        x: "whP_b7GlegxzU0Q1J6fNV3XDxYuPMkdt7oIA-1dnkE0".to_string(),
                        y: None,
                    }),
                }],
                authentication: Some(vec![format!("{did_value}#key-1")]),
                assertion_method: None,
                key_agreement: None,
                capability_invocation: None,
                capability_delegation: None,
                also_known_as: None,
                service: None,
            })
        });

    let mut identifier_creator = MockIdentifierCreator::new();
    identifier_creator
        .expect_get_or_create_remote_identifier()
        .once()
        .returning(move |_, _, _, _, _, _| {
            Ok((
                Identifier {
                    id: Uuid::from(holder_did_id).into(),
                    ..dummy_identifier()
                },
                RemoteIdentifierRelation::Did(Did {
                    id: holder_did_id,
                    ..dummy_did()
                }),
            ))
        });

    let mut formatter = MockCredentialFormatter::default();
    formatter
        .expect_get_default_expiration()
        .return_const(Duration::days(30));
    let mut formatter_provider = MockCredentialFormatterProvider::default();
    formatter_provider
        .expect_get_credential_formatter()
        .with(eq(CredentialFormat::from("JWT")))
        .return_once(move |_| Ok(Arc::new(formatter)));

    // nothing is stored when issuing fails
    let mut blob_storage_provider = MockBlobStorageProvider::new();
    blob_storage_provider
        .expect_get_blob_storage()
        .returning(|_| Ok(Arc::new(MockBlobStorage::new())));

    let service = setup_service(Mocks {
        blob_storage_provider,
        credential_schema_repository: repository,
        credential_repository,
        interaction_repository,
        config: generic_config().core,
        exchange_provider,
        key_algorithm_provider,
        did_method_provider,
        identifier_creator,
        formatter_provider,
        ..Default::default()
    });

    let result = service
        .create_credential(
            &schema.id,
            "3fa85f64-5717-4562-b3fc-2c963f66afa6.asdfasdfasdf",
            None,
            CredentialRequestPayload::Plain(Box::new(CredentialRequest {
                credential: CredentialRequestIdentifier::CredentialConfigurationId(
                    schema.single_format().await.ecosystem_schema_id.to_owned(),
                ),
                proofs: Some(Proofs::Jwt(vec![PROOF_JWT.to_string()])),
                credential_response_encryption: None,
            })),
        )
        .await;

    assert_eq!(result.unwrap_err().error_code(), ErrorCode::BR_0062);
}

#[tokio::test]
async fn test_create_credential_nonce_reused() {
    let mut repository = MockCredentialSchemaRepository::default();
    let mut credential_repository = MockCredentialRepository::default();
    let mut interaction_repository = MockInteractionRepository::default();

    let mut schema = generic_credential_schema();
    schema.wallet_attestation.key_storage_security_level = None;
    let credential = dummy_credential(
        "OPENID4VCI_FINAL1",
        CredentialStateEnum::Offered,
        true,
        schema.clone(),
        CredentialType::Single,
    );

    {
        let clone = schema.clone();
        repository
            .expect_get_credential_schema()
            .times(1)
            .with(eq(schema.id.to_owned()))
            .returning(move |_| Ok(clone.clone()));

        let clone = credential.clone();
        credential_repository
            .expect_get_credentials_by_interaction_id()
            .once()
            .return_once(move |_| Ok(vec![clone]));

        interaction_repository
            .expect_get_interaction()
            .once()
            .return_once(|_, _| {
                Ok(dummy_interaction(
                    Some(
                        Uuid::from_str("3fa85f64-5717-4562-b3fc-2c963f66afa6")
                            .unwrap()
                            .into(),
                    ),
                    true,
                    None,
                    None,
                    None,
                ))
            });
        interaction_repository
            .expect_mark_nonces_as_used()
            .return_once(|_, _| {
                Err(DataLayerError::AlreadyExists(anyhow::anyhow!(
                    "test repository error"
                )))
            });
    }

    let key_algorithm = mock_key_algorithm();
    let mut key_algorithm_provider = MockKeyAlgorithmProvider::new();
    key_algorithm_provider
        .expect_key_algorithm_from_jose_alg()
        .with(eq("EdDSA"))
        .once()
        .returning({
            let key_algorithm = key_algorithm.clone();
            move |_| Some((KeyAlgorithmType::Eddsa, key_algorithm.clone()))
        });
    key_algorithm_provider
        .expect_key_algorithm_from_type()
        .with(eq(KeyAlgorithmType::Eddsa))
        .once()
        .returning({
            let key_algorithm = key_algorithm.clone();
            move |_| Ok(key_algorithm.clone())
        });
    let mut did_method_provider = MockDidMethodProvider::new();
    did_method_provider
        .expect_resolve()
        .once()
        .returning(move |did_value| {
            Ok(DidDocument {
                context: serde_json::Value::Null,
                id: did_value.clone(),
                verification_method: vec![DidVerificationMethod {
                    id: format!("{did_value}#key-1"),
                    r#type: "".to_string(),
                    controller: did_value.to_string(),
                    // proof.jwt did key
                    public_key_jwk: PublicJwk::Okp(PublicJwkEc {
                        alg: None,
                        r#use: None,
                        kid: None,
                        crv: "Ed25519".to_string(),
                        x: "whP_b7GlegxzU0Q1J6fNV3XDxYuPMkdt7oIA-1dnkE0".to_string(),
                        y: None,
                    }),
                }],
                authentication: Some(vec![format!("{did_value}#key-1")]),
                assertion_method: None,
                key_agreement: None,
                capability_invocation: None,
                capability_delegation: None,
                also_known_as: None,
                service: None,
            })
        });

    let mut identifier_creator = MockIdentifierCreator::new();
    identifier_creator
        .expect_get_or_create_remote_identifier()
        .returning(|_, _, _, _, _, _| {
            let holder_did_id: DidId = DidId::new();
            Ok((
                Identifier {
                    id: Uuid::from(holder_did_id).into(),
                    ..dummy_identifier()
                },
                RemoteIdentifierRelation::Did(Did {
                    id: holder_did_id,
                    ..dummy_did()
                }),
            ))
        });

    let mut exchange_provider = MockIssuanceProtocolProvider::default();
    exchange_provider
        .expect_get_protocol()
        .return_once(|_| Ok(Arc::new(MockIssuanceProtocol::default())));

    let service = setup_service(Mocks {
        credential_schema_repository: repository,
        credential_repository,
        interaction_repository,
        config: generic_config().core,
        exchange_provider,
        key_algorithm_provider,
        did_method_provider,
        identifier_creator,
        ..Default::default()
    });

    let result = service
        .create_credential(
            &schema.id,
            "3fa85f64-5717-4562-b3fc-2c963f66afa6.asdfasdfasdf",
            None,
            CredentialRequestPayload::Plain(Box::new(CredentialRequest {
                credential: CredentialRequestIdentifier::CredentialConfigurationId(
                    schema.single_format().await.ecosystem_schema_id.to_owned(),
                ),
                proofs: Some(Proofs::Jwt(vec![PROOF_JWT.to_string()])),
                credential_response_encryption: None,
            })),
        )
        .await;

    assert_matches!(
        result,
        Err(OID4VCIFinal1_0ServiceError::OpenID4VCIError(
            OpenID4VCIError::InvalidNonce
        ))
    );
}

#[tokio::test]
async fn test_for_mdoc_schema_pre_authorized_grant_type_creates_refresh_token() {
    let mut credential_schema_repository = MockCredentialSchemaRepository::default();
    let mut credential_repository = MockCredentialRepository::default();
    let mut interaction_repository = MockInteractionRepository::default();

    let mut schema = generic_credential_schema();
    schema.formats = vec![CredentialSchemaFormat {
        id: CredentialSchemaFormatId::new(),
        created_date: crate::clock::now_utc(),
        last_modified: crate::clock::now_utc(),
        credential_schema_id: schema.id,
        format: "MDOC".into(),
        ecosystem_schema_id: "CredentialSchemaId".to_owned(),
        claim_mappings: Default::default(),
    }]
    .into();

    credential_schema_repository
        .expect_get_credential_schema()
        .once()
        .with(eq(schema.id.to_owned()))
        .return_once({
            let schema = schema.clone();
            move |_| Ok(schema)
        });

    let credential = dummy_credential(
        "OPENID4VCI_FINAL1",
        CredentialStateEnum::Pending,
        false,
        schema.clone(),
        CredentialType::Single,
    );
    let interaction_id = credential.common().interaction.as_ref().unwrap().id();
    let interaction = credential
        .common()
        .interaction
        .as_ref()
        .unwrap()
        .as_ref()
        .await
        .unwrap()
        .to_owned();
    credential_repository
        .expect_get_credentials_by_interaction_id()
        .once()
        .return_once(move |_| Ok(vec![credential]));

    credential_repository
        .expect_update_credential()
        .once()
        .return_once(|_, _| Ok(()));

    interaction_repository
        .expect_get_interaction()
        .once()
        .return_once(|_, _| Ok(interaction));
    interaction_repository
        .expect_update_interaction()
        .once()
        .return_once(|_, _| Ok(()));

    let service = setup_service(Mocks {
        credential_schema_repository,
        credential_repository,
        interaction_repository,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service
        .create_token(
            &schema.id,
            TokenRequest::PreAuthorizedCode {
                pre_authorized_code: "c62f4237-3c74-42f2-a5ff-c72489e025f7".to_string(),
                tx_code: None,
            },
            None,
            None,
            None,
        )
        .await;

    let (result, _) = result.unwrap();
    assert_eq!(TokenType::Bearer, result.token_type);
    assert!(
        result
            .access_token
            .expose_secret()
            .starts_with(&format!("{interaction_id}."))
    );

    assert!(
        result
            .refresh_token
            .unwrap()
            .expose_secret()
            .starts_with("c62f4237-3c74-42f2-a5ff-c72489e025f7.")
    );

    assert!(result.refresh_token_expires_in.is_some());
}

#[tokio::test]
async fn test_valid_refresh_token_grant_type_creates_refresh_and_tokens() {
    let mut credential_schema_repository = MockCredentialSchemaRepository::default();
    let mut credential_repository = MockCredentialRepository::default();
    let mut interaction_repository = MockInteractionRepository::default();

    let schema = generic_credential_schema();

    credential_schema_repository
        .expect_get_credential_schema()
        .once()
        .with(eq(schema.id.to_owned()))
        .return_once({
            let schema = schema.clone();
            move |_| Ok(schema)
        });

    let interaction_id = Uuid::from_str("c62f4237-3c74-42f2-a5ff-c72489e025f7")
        .unwrap()
        .into();
    let refresh_token = "c62f4237-3c74-42f2-a5ff-c72489e025f7.AAAAA";
    let refresh_token_expires_at = "2077-10-28T07:03:38.4404734Z";
    let interaction = dummy_interaction(
        Some(interaction_id),
        false,
        None,
        Some(refresh_token),
        Some(refresh_token_expires_at),
    );
    let credential = {
        let mut updated_credential = dummy_credential(
            "OPENID4VCI_FINAL1",
            CredentialStateEnum::Accepted,
            false,
            schema.clone(),
            CredentialType::Single,
        );
        updated_credential.common_mut().interaction = Some(interaction.clone().into());
        updated_credential
    };

    credential_repository
        .expect_get_credentials_by_interaction_id()
        .withf(move |interaction_id_| *interaction_id_ == interaction_id)
        .once()
        .return_once(move |_| Ok(vec![credential]));

    interaction_repository
        .expect_get_interaction()
        .once()
        .return_once(|_, _| Ok(interaction));
    interaction_repository
        .expect_update_interaction()
        .once()
        .return_once(|_, _| Ok(()));

    let service = setup_service(Mocks {
        credential_schema_repository,
        credential_repository,
        interaction_repository,
        config: generic_config().core,
        ..Default::default()
    });

    let (result, _) = service
        .create_token(
            &schema.id,
            TokenRequest::RefreshToken {
                refresh_token: refresh_token.to_string(),
            },
            None,
            None,
            None,
        )
        .await
        .unwrap();

    assert_eq!(TokenType::Bearer, result.token_type);
    assert!(
        result
            .access_token
            .expose_secret()
            .starts_with("c62f4237-3c74-42f2-a5ff-c72489e025f7.")
    );

    assert!(
        result
            .refresh_token
            .unwrap()
            .expose_secret()
            .starts_with("c62f4237-3c74-42f2-a5ff-c72489e025f7.")
    );

    assert!(result.refresh_token_expires_in.is_some());
}

#[tokio::test]
async fn test_refresh_token_request_fails_if_refresh_token_is_expired() {
    let mut credential_schema_repository = MockCredentialSchemaRepository::default();
    let mut credential_repository = MockCredentialRepository::default();
    let mut interaction_repository = MockInteractionRepository::default();

    let schema = generic_credential_schema();

    credential_schema_repository
        .expect_get_credential_schema()
        .once()
        .with(eq(schema.id.to_owned()))
        .return_once({
            let schema = schema.clone();
            move |_| Ok(schema)
        });

    let interaction_id = Uuid::from_str("c62f4237-3c74-42f2-a5ff-c72489e025f7")
        .unwrap()
        .into();
    let refresh_token = "c62f4237-3c74-42f2-a5ff-c72489e025f7.AAAAA";
    // expired refresh token
    let refresh_token_expires_at = "2023-10-28T07:03:38.4404734Z";
    let interaction = dummy_interaction(
        Some(interaction_id),
        false,
        None,
        Some(refresh_token),
        Some(refresh_token_expires_at),
    );
    let credential = {
        let mut updated_credential = dummy_credential(
            "OPENID4VCI_FINAL1",
            CredentialStateEnum::Accepted,
            false,
            schema.clone(),
            CredentialType::Single,
        );
        updated_credential.common_mut().interaction = Some(interaction.clone().into());
        updated_credential
    };

    interaction_repository
        .expect_get_interaction()
        .return_once(|_, _| Ok(interaction));

    credential_repository
        .expect_get_credentials_by_interaction_id()
        .withf(move |interaction_id_| *interaction_id_ == interaction_id)
        .once()
        .return_once(move |_| Ok(vec![credential]));

    let service = setup_service(Mocks {
        credential_schema_repository,
        credential_repository,
        interaction_repository,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service
        .create_token(
            &schema.id,
            TokenRequest::RefreshToken {
                refresh_token: refresh_token.to_string(),
            },
            None,
            None,
            None,
        )
        .await
        .err()
        .unwrap();

    assert2::assert!(let OID4VCIFinal1_0ServiceError::OpenID4VCIError(OpenID4VCIError::InvalidToken) = result);
}

#[tokio::test]
async fn test_create_token_eudi_compliant_without_attestation_fails() {
    let mut credential_schema_repository = MockCredentialSchemaRepository::default();

    let mut schema = generic_credential_schema();
    schema.wallet_attestation.require_instance_attestation = true;

    credential_schema_repository
        .expect_get_credential_schema()
        .once()
        .with(eq(schema.id.to_owned()))
        .return_once({
            let schema = schema.clone();
            move |_| Ok(schema)
        });

    let mut credential_repository = MockCredentialRepository::default();
    let credential = dummy_credential(
        "OPENID4VCI_FINAL1",
        CredentialStateEnum::Pending,
        false,
        schema.clone(),
        CredentialType::Single,
    );
    credential_repository
        .expect_get_credentials_by_interaction_id()
        .once()
        .return_once(|_| Ok(vec![credential]));

    let service = setup_service(Mocks {
        credential_schema_repository,
        credential_repository,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service
        .create_token(
            &schema.id,
            TokenRequest::PreAuthorizedCode {
                pre_authorized_code: "c62f4237-3c74-42f2-a5ff-c72489e025f7".to_string(),
                tx_code: None,
            },
            None,
            None,
            None,
        )
        .await;

    assert!(result.is_err());
    assert_matches!(
        result,
        Err(OID4VCIFinal1_0ServiceError::WalletAttestation(
            WalletAttestationError::WiaMalformed(_)
        ))
    );
}

#[tokio::test]
async fn test_create_token_eudi_compliant_with_only_attestation_fails() {
    let mut credential_schema_repository = MockCredentialSchemaRepository::default();

    let mut schema = generic_credential_schema();
    schema.wallet_attestation.require_instance_attestation = true;

    credential_schema_repository
        .expect_get_credential_schema()
        .once()
        .with(eq(schema.id.to_owned()))
        .return_once({
            let schema = schema.clone();
            move |_| Ok(schema)
        });

    let mut credential_repository = MockCredentialRepository::default();
    let credential = dummy_credential(
        "OPENID4VCI_FINAL1",
        CredentialStateEnum::Pending,
        false,
        schema.clone(),
        CredentialType::Single,
    );
    credential_repository
        .expect_get_credentials_by_interaction_id()
        .once()
        .return_once(|_| Ok(vec![credential]));

    let service = setup_service(Mocks {
        credential_schema_repository,
        credential_repository,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service
        .create_token(
            &schema.id,
            TokenRequest::PreAuthorizedCode {
                pre_authorized_code: "c62f4237-3c74-42f2-a5ff-c72489e025f7".to_string(),
                tx_code: None,
            },
            Some("attestation_token"),
            None,
            None,
        )
        .await;

    assert!(result.is_err());
    assert_matches!(
        result,
        Err(OID4VCIFinal1_0ServiceError::WalletAttestation(
            WalletAttestationError::WiaMalformed(_)
        ))
    );
}

#[tokio::test]
async fn test_create_token_non_eudi_with_attestation_fails() {
    let mut credential_schema_repository = MockCredentialSchemaRepository::default();

    let schema = generic_credential_schema();

    credential_schema_repository
        .expect_get_credential_schema()
        .once()
        .with(eq(schema.id.to_owned()))
        .return_once({
            let schema = schema.clone();
            move |_| Ok(schema)
        });

    let mut credential_repository = MockCredentialRepository::default();
    let credential = dummy_credential(
        "OPENID4VCI_FINAL1",
        CredentialStateEnum::Pending,
        false,
        schema.clone(),
        CredentialType::Single,
    );
    credential_repository
        .expect_get_credentials_by_interaction_id()
        .once()
        .return_once(|_| Ok(vec![credential]));

    let service = setup_service(Mocks {
        credential_schema_repository,
        credential_repository,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service
        .create_token(
            &schema.id,
            TokenRequest::PreAuthorizedCode {
                pre_authorized_code: "c62f4237-3c74-42f2-a5ff-c72489e025f7".to_string(),
                tx_code: None,
            },
            Some("attestation_token"),
            Some("pop_token"),
            None,
        )
        .await;

    assert!(result.is_err());
    assert_matches!(
        result,
        Err(OID4VCIFinal1_0ServiceError::WalletAttestation(
            WalletAttestationError::WiaMalformed(_)
        ))
    );
}

#[rstest::rstest]
#[case::pre_authorized_code(TokenRequest::PreAuthorizedCode {
    pre_authorized_code: "c62f4237-3c74-42f2-a5ff-c72489e025f7".to_string(),
    tx_code: None,
})]
#[case::refresh_token(TokenRequest::RefreshToken {
    refresh_token: "c62f4237-3c74-42f2-a5ff-c72489e025f7.AAAAA".to_string(),
})]
#[tokio::test]
async fn test_create_token_fails_credential_schema_mismatch(#[case] request: TokenRequest) {
    let interaction_schema = generic_credential_schema();
    let credential = dummy_credential(
        "OPENID4VCI_FINAL1",
        CredentialStateEnum::Pending,
        false,
        interaction_schema,
        CredentialType::Single,
    );

    let endpoint_schema = generic_credential_schema();
    let mut credential_schema_repository = MockCredentialSchemaRepository::default();
    credential_schema_repository
        .expect_get_credential_schema()
        .once()
        .with(eq(endpoint_schema.id))
        .return_once({
            let schema = endpoint_schema.clone();
            move |_| Ok(schema)
        });

    let interaction_id: InteractionId = Uuid::from_str("c62f4237-3c74-42f2-a5ff-c72489e025f7")
        .unwrap()
        .into();
    let mut credential_repository = MockCredentialRepository::default();
    credential_repository
        .expect_get_credentials_by_interaction_id()
        .once()
        .with(eq(interaction_id))
        .return_once(|_| Ok(vec![credential]));

    // rejected before the interaction is loaded, so no token is issued and no credential is updated
    let service = setup_service(Mocks {
        credential_schema_repository,
        credential_repository,
        config: generic_config().core,
        ..Default::default()
    });

    let result = service
        .create_token(&endpoint_schema.id, request, None, None, None)
        .await;

    assert_matches!(
        result,
        Err(OID4VCIFinal1_0ServiceError::OpenID4VCIError(
            OpenID4VCIError::InvalidRequest { .. }
        ))
    );
}

fn issuable_check_config() -> CoreConfig {
    let mut config = CoreConfig::default();
    config.format.insert(
        "MDOC".into(),
        Fields {
            r#type: FormatType::Mdoc,
            display: "display".into(),
            order: None,
            priority: None,
            enabled: true,
            capabilities: None,
            params: Some(Params {
                public: Some(json!({
                    "msoExpectedUpdateInSeconds": Duration::days(3).whole_seconds(),
                    "msoMinimumRefreshSeconds": Duration::days(3).whole_seconds(),
                    "expirationSeconds": 10,
                    "leewaySeconds": 5,
                })),
                private: None,
            }),
        },
    );
    config
}

fn credential_in_state(state: CredentialStateEnum, last_modified: OffsetDateTime) -> Credential {
    let mut credential = test_utilities::dummy_credential();
    credential.common_mut().state = state;
    credential.common_mut().last_modified = last_modified;
    credential
}

#[rstest::rstest]
#[case::initial_issuance(CredentialStateEnum::Offered, FormatType::Jwt, false)]
#[case::initial_mdoc_issuance(CredentialStateEnum::Offered, FormatType::Mdoc, false)]
#[case::batch_reissuance(CredentialStateEnum::Accepted, FormatType::Jwt, true)]
#[case::mdoc_batch_reissuance(CredentialStateEnum::Accepted, FormatType::Mdoc, true)]
#[case::mdoc_refresh_after_minimum_refresh_time(
    CredentialStateEnum::Accepted,
    FormatType::Mdoc,
    false
)]
fn test_validate_credential_issuable_ok(
    #[case] state: CredentialStateEnum,
    #[case] format_type: FormatType,
    #[case] supports_batch_issuance: bool,
) {
    let credential = credential_in_state(state, now_utc() - Duration::days(4));

    validate_credential_issuable(
        &credential,
        &"MDOC".into(),
        format_type,
        supports_batch_issuance,
        &issuable_check_config(),
    )
    .unwrap();
}

#[test]
fn test_validate_credential_issuable_mdoc_refresh_too_soon() {
    let credential = credential_in_state(CredentialStateEnum::Accepted, now_utc());

    assert_matches!(
        validate_credential_issuable(
            &credential,
            &"MDOC".into(),
            FormatType::Mdoc,
            false,
            &issuable_check_config(),
        ),
        Err(OID4VCIFinal1_0ServiceError::RefreshTooSoon)
    );
}

#[test]
fn test_validate_credential_issuable_suspended_mdoc() {
    let credential = credential_in_state(
        CredentialStateEnum::Suspended {
            suspend_end_date: None,
        },
        now_utc() - Duration::days(4),
    );

    assert_matches!(
        validate_credential_issuable(
            &credential,
            &"MDOC".into(),
            FormatType::Mdoc,
            false,
            &issuable_check_config(),
        ),
        Err(OID4VCIFinal1_0ServiceError::CredentialSuspended)
    );
}

#[test]
fn test_validate_credential_issuable_accepted_non_mdoc_without_batch() {
    let credential = credential_in_state(CredentialStateEnum::Accepted, now_utc());

    let_assert!(
        Err(OID4VCIFinal1_0ServiceError::FormatRefreshNotSupported(
            format
        )) = validate_credential_issuable(
            &credential,
            &"JWT".into(),
            FormatType::Jwt,
            false,
            &issuable_check_config(),
        )
    );
    assert_eq!(format, "JWT".into());
    assert_eq!(
        OID4VCIFinal1_0ServiceError::FormatRefreshNotSupported(format).error_code(),
        ErrorCode::BR_0483
    );
}

#[test]
fn test_validate_credential_issuable_invalid_state() {
    let credential = credential_in_state(CredentialStateEnum::Pending, now_utc());

    assert_matches!(
        validate_credential_issuable(
            &credential,
            &"JWT".into(),
            FormatType::Jwt,
            false,
            &issuable_check_config(),
        ),
        Err(OID4VCIFinal1_0ServiceError::InvalidCredentialState(
            CredentialStateEnum::Pending
        ))
    );
}
