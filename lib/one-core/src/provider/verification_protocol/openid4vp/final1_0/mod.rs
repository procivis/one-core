use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use futures::future::BoxFuture;
use indexmap::IndexMap;
use mappers::{create_openid4vp_final1_0_authorization_request, encode_client_id_with_scheme};
use model::Params;
use one_crypto::jwe::Header as JweHeader;
use one_crypto::utilities;
use one_dto_mapper::convert_inner;
use proc_macros::Provider;
use shared_types::{
    InteractionId, ProofId, TransactionDataId, TransactionDataType, TransportId,
    VerificationProtocolId,
};
use standardized_types::iana::EncryptionAlgorithm;
use standardized_types::jwk::PublicJwk;
use standardized_types::openid4vp::dc_api::{
    DigitalCredential, DigitalCredentialGetRequest, DigitalCredentialRequestOptions,
    JWSCompactSerialized, SignedAuthorizationRequestPayload, UnsignedAuthorizationRequest,
};
use standardized_types::openid4vp::dcql::{CredentialQueryId, DcqlQuery};
use standardized_types::openid4vp::{
    ClientIdPrefix, ClientMetadata, DirectPostResponse, ResponseMode, VpTokenResponse,
};
use time::{Duration, OffsetDateTime};
use tokio::sync::Mutex;
use url::Url;

use super::dcql::get_presentation_definition_v2;
use super::final1_0::dcql::create_dcql_query;
use super::final1_0::mappers::{
    create_open_id_for_vp_client_metadata_final1_0, decode_client_id_with_scheme,
    transaction_data_from_interaction,
};
use super::mapper::{
    format_authorization_request_client_id_scheme_did,
    format_authorization_request_client_id_scheme_x509, format_to_type, unencrypted_params,
};
use super::mdoc::mdoc_presentation_context;
use super::model::{
    CommonVerifierInteractionContent, HolderTxData, JwePayload, OpenID4VPHolderInteractionData,
    OpenID4VPVerifierDcApiInteractionContent, OpenID4VPVerifierInteractionContent,
    OpenID4VPVerifierStandardInteractionContent, TransactionDataRequest, TransportSpecificData,
    ValidatedHolderTxData,
};
use super::validator::{
    validate_did_request_token, validate_request_token_timestamps,
    validate_x509_hash_request_token, validate_x509_san_dns_token,
};
use super::{VerificationProtocolError, get_client_id_scheme};
use crate::config::core_config::{CoreConfig, DidType, FormatType, IdentifierType, TransportType};
use crate::error::ContextWithErrorCode;
use crate::mapper::x509::fingerprint_into_sha256_thumbprint;
use crate::model::did::Did;
use crate::model::identifier::{Identifier, IdentifierData};
use crate::model::interaction::Interaction;
use crate::model::organisation::Organisation;
use crate::model::proof::{Proof, UpdateProofRequest};
use crate::model::relation::{OptionalRelatedExt, Related};
use crate::proto::certificate_validator::CertificateValidator;
use crate::proto::http_client::HttpClient;
use crate::proto::jwt::Jwt;
use crate::proto::native_credential_manager::NativeDcApiResponseHandler;
use crate::proto::wrp_validator::WRPValidator;
use crate::provider::blob_storage::provider::BlobStorageProvider;
use crate::provider::credential_formatter::model::IdentifierDetails;
use crate::provider::credential_formatter::provider::CredentialFormatterProvider;
use crate::provider::did_method::provider::DidMethodProvider;
use crate::provider::ecosystem::directory::EcosystemDirectory;
use crate::provider::ecosystem::model::ProtocolArtifact;
use crate::provider::key_algorithm::provider::KeyAlgorithmProvider;
use crate::provider::key_storage::provider::KeyProvider;
use crate::provider::presentation_formatter::model::{CredentialToPresent, FormatPresentationCtx};
use crate::provider::presentation_formatter::mso_mdoc::session_transcript::Handover;
use crate::provider::presentation_formatter::mso_mdoc::session_transcript::openid4vp_dc_api::OID4VPDcApiHandover;
use crate::provider::presentation_formatter::mso_mdoc::session_transcript::openid4vp_final1_0::OID4VPFinal1_0Handover;
use crate::provider::presentation_formatter::provider::PresentationFormatterProvider;
use crate::provider::provider_directory::InitializationError;
use crate::provider::transaction_data::processed_transaction_data::ProcessedTransactionData;
use crate::provider::transaction_data::provider::TransactionDataProvider;
use crate::provider::transaction_data::{
    Features, agreed_hash_algorithm, assign_entries_to_distinct_credentials,
};
use crate::provider::verification_protocol::dto::{
    Feature, FormattedCredentialPresentation, InvitationRequest, InvitationResponseDTO,
    PresentationDefinitionV2ResponseDTO, PresentationDefinitionVersion, ShareResponse,
    VerificationProtocolCapabilities,
};
use crate::provider::verification_protocol::mapper::{
    gather_registration_certificates, interaction_from_handle_invitation,
    proof_from_handle_invitation,
};
use crate::provider::verification_protocol::{
    VerificationProtocol, deserialize_interaction_data, serialize_interaction_data,
};
use crate::repository::credential_repository::CredentialRepository;
use crate::repository::credential_schema_repository::CredentialSchemaRepository;
use crate::repository::interaction_repository::InteractionRepository;
use crate::repository::proof_repository::ProofRepository;
use crate::service::oid4vp_final1_0::proof_request::{
    generate_authorization_request_params_final1_0, select_key_agreement_key_from_proof,
};
use crate::service::proof::dto::{CreateProofInteractionData, ShareProofRequestParamsDTO};
use crate::util::jwe::{build_jwe, select_recipient_jwk};
use crate::validator::x509::is_dns_name_matching;

pub(super) mod dcql;
pub mod mappers;
pub mod model;
#[cfg(test)]
mod test;
mod utils;

const DCQL_QUERY_VALUE_QUERY_PARAM_KEY: &str = "dcql_query";
const REQUEST_URI_QUERY_PARAM_KEY: &str = "request_uri";
const REQUEST_QUERY_PARAM_KEY: &str = "request";
const CLIENT_ID_SCHEME_QUERY_PARAM_KEY: &str = "client_id_scheme";
const PROXIMITY_QUERY_PARAM_KEY: &str = "key";

#[derive(Provider)]
pub(crate) struct OpenID4VPFinal1_0 {
    config_id: VerificationProtocolId,
    client: Arc<dyn HttpClient>,
    credential_formatter_provider: Arc<dyn CredentialFormatterProvider>,
    presentation_formatter_provider: Arc<dyn PresentationFormatterProvider>,
    did_method_provider: Arc<dyn DidMethodProvider>,
    key_algorithm_provider: Arc<dyn KeyAlgorithmProvider>,
    key_provider: Arc<dyn KeyProvider>,
    certificate_validator: Arc<dyn CertificateValidator>,
    credential_repository: Arc<dyn CredentialRepository>,
    credential_schema_repository: Arc<dyn CredentialSchemaRepository>,
    interaction_repository: Arc<dyn InteractionRepository>,
    proof_repository: Arc<dyn ProofRepository>,
    wrp_validator: Arc<dyn WRPValidator>,
    ecosystem_directory: Arc<dyn EcosystemDirectory>,
    transaction_data_provider: Arc<dyn TransactionDataProvider>,
    blob_storage_provider: Arc<dyn BlobStorageProvider>,
    base_url: Option<String>,
    params: Params,
    config: Arc<CoreConfig>,

    /// active DC-API handlers (only available during DC-API flow)
    dc_api_response_handler: Mutex<HashMap<ProofId, Arc<dyn NativeDcApiResponseHandler>>>,
}

struct EncryptionInfo {
    verifier_key: PublicJwk,
    supported_algorithms: Vec<EncryptionAlgorithm>,
}

impl OpenID4VPFinal1_0 {
    #[expect(clippy::too_many_arguments)]
    pub(crate) fn new(
        config_id: VerificationProtocolId,
        base_url: Option<String>,
        credential_formatter_provider: Arc<dyn CredentialFormatterProvider>,
        presentation_formatter_provider: Arc<dyn PresentationFormatterProvider>,
        did_method_provider: Arc<dyn DidMethodProvider>,
        key_algorithm_provider: Arc<dyn KeyAlgorithmProvider>,
        key_provider: Arc<dyn KeyProvider>,
        certificate_validator: Arc<dyn CertificateValidator>,
        credential_repository: Arc<dyn CredentialRepository>,
        credential_schema_repository: Arc<dyn CredentialSchemaRepository>,
        interaction_repository: Arc<dyn InteractionRepository>,
        proof_repository: Arc<dyn ProofRepository>,
        wrp_validator: Arc<dyn WRPValidator>,
        ecosystem_directory: Arc<dyn EcosystemDirectory>,
        transaction_data_provider: Arc<dyn TransactionDataProvider>,
        blob_storage_provider: Arc<dyn BlobStorageProvider>,
        client: Arc<dyn HttpClient>,
        params: serde_json::Value,
        config: Arc<CoreConfig>,
    ) -> Result<Self, InitializationError> {
        let params =
            serde_json::from_value(params).map_err(|err| InitializationError::InvalidParams {
                key: config_id.to_string(),
                source: err,
            })?;

        Ok(Self {
            config_id,
            base_url,
            credential_formatter_provider,
            presentation_formatter_provider,
            did_method_provider,
            key_algorithm_provider,
            key_provider,
            certificate_validator,
            credential_repository,
            credential_schema_repository,
            interaction_repository,
            proof_repository,
            wrp_validator,
            client,
            params,
            config,
            ecosystem_directory,
            transaction_data_provider,
            blob_storage_provider,
            dc_api_response_handler: Default::default(),
        })
    }

    async fn encryption_info_from_metadata(
        &self,
        interaction_data: &OpenID4VPHolderInteractionData,
    ) -> Result<Option<EncryptionInfo>, VerificationProtocolError> {
        let Some(mut client_metadata) = interaction_data.client_metadata.clone() else {
            return Err(VerificationProtocolError::InvalidRequest(
                "failed to parse interaction_data".to_string(),
            ));
        };

        // https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#name-encrypted-responses
        // When a response_mode requires encryption (direct_post.jwt),
        // this MUST be present for anything other than the default single value of A128GCM.
        // Otherwise, this SHOULD be absent.
        let supported_encryption_algs = client_metadata
            .encrypted_response_enc_values_supported
            .clone()
            .unwrap_or(vec![EncryptionAlgorithm::A128GCM]);

        if client_metadata
            .jwks
            .as_ref()
            .map(|jwks| jwks.keys.is_empty())
            .unwrap_or(true)
            && let Some(ref uri) = client_metadata.jwks_uri
        {
            let jwks = async { self.client.get(uri).send().await?.error_for_status() }
                .await
                .error_while("fetching JWKs")?;

            client_metadata.jwks = jwks.json().error_while("parsing JWKs")?;
        }
        let Some(verifier_key) = select_recipient_jwk(
            client_metadata.jwks.into_iter().flat_map(|jwks| jwks.keys),
            self.key_algorithm_provider.as_ref(),
        ) else {
            return Ok(None);
        };
        Ok(Some(EncryptionInfo {
            verifier_key,
            supported_algorithms: supported_encryption_algs,
        }))
    }

    async fn dcql_submission_data(
        &self,
        credential_presentations: Vec<FormattedCredentialPresentation>,
        interaction_data: &OpenID4VPHolderInteractionData,
    ) -> Result<(VpTokenResponse, Option<EncryptionInfo>), VerificationProtocolError> {
        let mut vp_token = HashMap::new();

        // As per https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-8.3.1
        // the response should be encrypted only if the response type is direct_post.jwt
        // Also per https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#appendix-A.2
        // when response type is dc_api.jwt
        let encryption_info = match &interaction_data.response_mode {
            None | Some(ResponseMode::DirectPost | ResponseMode::DcApi) => None,
            Some(ResponseMode::DirectPostJwt | ResponseMode::DcApiJwt) => Some(
                self.encryption_info_from_metadata(interaction_data)
                    .await?
                    .ok_or(VerificationProtocolError::InvalidRequest(
                        "direct_post.jwt/dc_api.jwt requires encryption, but no verifier keys are available"
                            .to_string(),
                    ))?,
            ),
        };

        // May contain more entries than `credential_presentations`: presentations carrying
        // conflicting transaction data are duplicated (and appended) if the verifier accepts
        // multiple presentations for the given credential query.
        let presentations_with_tx_data = assign_transaction_data(
            credential_presentations,
            interaction_data,
            &*self.transaction_data_provider,
        )?;

        // For DCQL each credential gets a presentation individually
        for PresentationWithTxData {
            credential_presentation,
            transaction_data,
        } in presentations_with_tx_data
        {
            let credential_query_id = credential_presentation.credential_query_id.clone();

            // Look up the credential query to check require_cryptographic_holder_binding
            let require_holder_binding = interaction_data
                .dcql_query
                .credentials
                .iter()
                .find(|cq| cq.id == credential_query_id)
                .map(|cq| cq.require_cryptographic_holder_binding)
                .unwrap_or(true);

            if require_holder_binding {
                let credential_format =
                    format_to_type(&credential_presentation, &self.config).await?;
                let presentation_format = match credential_format {
                    FormatType::SdJwt => FormatType::SdJwt,
                    FormatType::SdJwtVc => FormatType::SdJwtVc,
                    FormatType::JsonLdClassic | FormatType::JsonLdBbsPlus => {
                        FormatType::JsonLdClassic
                    }
                    FormatType::Mdoc => FormatType::Mdoc,
                    FormatType::Jwt => FormatType::Jwt,
                };

                let (_, presentation_formatter) = self
                    .presentation_formatter_provider
                    .get_presentation_formatter_by_type(presentation_format)
                    .ok_or_else(|| {
                        VerificationProtocolError::Failed("Formatter not found".to_string())
                    })?;

                let auth_fn = self.key_provider.get_signature_provider(
                    &credential_presentation.key,
                    credential_presentation.jwk_key_id,
                    self.key_algorithm_provider.clone(),
                )?;
                let mut aggregated_tx_data = None;
                if !transaction_data.is_empty() {
                    // the entries share one Key Binding JWT claim, so one algorithm is
                    // agreed for all of them before any is hashed
                    let hash_algorithm = agreed_hash_algorithm(
                        transaction_data.iter().map(|tx_data| tx_data.data.as_str()),
                    )
                    .error_while("agreeing on a transaction data hash algorithm")?;

                    for tx_data in transaction_data {
                        let data = self
                            .transaction_data_provider
                            .get_transaction_data_by_name(&tx_data.r#type)?;
                        let processed = data
                            .process_transaction_data(
                                &tx_data.data,
                                credential_format,
                                hash_algorithm,
                            )
                            .await
                            .error_while("processing transaction data")?;
                        let Some(existing) = aggregated_tx_data.as_mut() else {
                            aggregated_tx_data = Some(processed);
                            continue;
                        };
                        existing
                            .merge(processed)
                            .error_while("merging transaction data")?;
                    }
                }

                let credentials = CredentialToPresent {
                    credential_token: credential_presentation.presentation,
                    credential_format,
                };
                let formatted_presentation = presentation_formatter
                    .format_presentation(
                        vec![credentials],
                        auth_fn,
                        format_presentation_context(
                            interaction_data,
                            presentation_format,
                            credential_presentation.holder_did,
                            aggregated_tx_data,
                            encryption_info.as_ref(),
                        )?,
                    )
                    .await
                    .error_while("formatting presentation")?;

                vp_token
                    .entry(credential_query_id.to_string())
                    .and_modify(|presentations: &mut Vec<String>| {
                        presentations.push(formatted_presentation.vp_token.to_owned())
                    })
                    .or_insert(vec![formatted_presentation.vp_token]);
            } else {
                // No holder binding — send bare credential tokens without VP wrapper
                let tokens = vp_token.entry(credential_query_id.to_string()).or_default();
                tokens.push(credential_presentation.presentation);
            }
        }
        Ok((VpTokenResponse { vp_token }, encryption_info))
    }

    async fn handle_url_invitation(
        &self,
        url: Url,
    ) -> Result<OpenID4VPHolderInteractionData, VerificationProtocolError> {
        let query = url
            .query()
            .ok_or(VerificationProtocolError::InvalidRequest(
                "Query cannot be empty".to_string(),
            ))?;

        let (authorization_request, verifier_details) =
            self.request_from_openid4vp_query(query).await?;

        let mut interaction_data: OpenID4VPHolderInteractionData =
            authorization_request.try_into()?;

        interaction_data.verifier_details = verifier_details;

        if let Some(predefined_metadata) = &self.params.predefined_vp_formats_supported
            && let Some(metadata) = interaction_data.client_metadata.as_mut()
        {
            metadata.vp_formats_supported = predefined_metadata.clone();
        }

        Ok(interaction_data)
    }

    async fn handle_dc_api_invitation(
        &self,
        request_json: &str,
        origin: String,
    ) -> Result<OpenID4VPHolderInteractionData, VerificationProtocolError> {
        let DigitalCredentialRequestOptions { requests } = serde_json::from_str(request_json)?;
        let request =
            requests
                .into_iter()
                .next()
                .ok_or(VerificationProtocolError::InvalidRequest(
                    "Missing request".to_string(),
                ))?;

        let interaction_data = match request {
            DigitalCredentialGetRequest::OpenID4VpV1Unsigned(request) => {
                OpenID4VPHolderInteractionData {
                    transport: TransportSpecificData::DcApiUnsigned { origin },
                    response_type: request.response_type,
                    nonce: request.nonce,
                    client_metadata: request.client_metadata,
                    response_mode: Some(request.response_mode),
                    dcql_query: request.dcql_query,
                    transaction_data: HolderTxData::Unvalidated(request.transaction_data),
                    verifier_info: vec![], // verifier info ignored since it cannot be validated
                    verifier_details: None,
                }
            }
            DigitalCredentialGetRequest::OpenID4VpV1Signed(jwscompact_serialized) => {
                let jwt = Jwt::<SignedAuthorizationRequestPayload>::decompose_token(
                    &jwscompact_serialized.request,
                )
                .error_while("parsing signed request")?;
                validate_request_token_timestamps(
                    &jwt,
                    self.params.holder.authorization_request_leeway_seconds,
                )?;

                if !jwt.payload.custom.expected_origins.contains(&origin) {
                    return Err(VerificationProtocolError::InvalidRequest(format!(
                        "Unexpected origin: `{origin}`"
                    )));
                }

                let (client_id_without_prefix, client_id_scheme) =
                    decode_client_id_with_scheme(&jwt.payload.custom.client_id)?;

                self.validate_supported_client_id_scheme(client_id_scheme)?;

                let verifier_details = match client_id_scheme {
                    ClientIdPrefix::VerifierAttestation | ClientIdPrefix::RedirectUri => {
                        return Err(VerificationProtocolError::InvalidRequest(format!(
                            "Invalid client_id_scheme: `{client_id_scheme}`"
                        )));
                    }
                    ClientIdPrefix::X509SanDns => {
                        let certificate = validate_x509_san_dns_token(
                            &jwt,
                            &client_id_without_prefix,
                            &*self.certificate_validator,
                        )
                        .await?;

                        let origin = Url::parse(&origin).map_err(|e| {
                            VerificationProtocolError::InvalidRequest(e.to_string())
                        })?;

                        // The origin must match client_id
                        if !origin.domain().is_some_and(|origin_domain| {
                            client_id_without_prefix == origin_domain
                                || is_dns_name_matching(
                                    &format!("*.{client_id_without_prefix}"),
                                    origin_domain,
                                )
                        }) {
                            return Err(VerificationProtocolError::Failed(
                                "origin client_id mismatch".to_string(),
                            ));
                        }

                        Some(IdentifierDetails::Certificate(certificate))
                    }
                    ClientIdPrefix::X509Hash => {
                        let certificate = validate_x509_hash_request_token(
                            &jwt,
                            &client_id_without_prefix,
                            &*self.certificate_validator,
                        )
                        .await?;
                        Some(IdentifierDetails::Certificate(certificate))
                    }
                    ClientIdPrefix::DecentralizedIdentifier => {
                        let verifier_did = validate_did_request_token(
                            &jwt,
                            &client_id_without_prefix,
                            self.did_method_provider.as_ref(),
                            self.key_algorithm_provider.as_ref(),
                        )
                        .await?;
                        Some(IdentifierDetails::Did(verifier_did))
                    }
                };

                OpenID4VPHolderInteractionData {
                    transport: TransportSpecificData::DcApiSigned { origin },
                    response_type: jwt.payload.custom.common.response_type,
                    nonce: jwt.payload.custom.common.nonce,
                    client_metadata: jwt.payload.custom.common.client_metadata,
                    response_mode: Some(jwt.payload.custom.common.response_mode),
                    dcql_query: jwt.payload.custom.common.dcql_query,
                    transaction_data: HolderTxData::Unvalidated(
                        jwt.payload.custom.common.transaction_data,
                    ),
                    verifier_info: jwt.payload.custom.common.verifier_info,
                    verifier_details,
                }
            }
            DigitalCredentialGetRequest::OrgIsoMdoc(_) => {
                return Err(VerificationProtocolError::InvalidRequest(
                    "ISO mdoc request".to_string(),
                ));
            }
        };

        if !matches!(
            interaction_data.response_mode,
            Some(ResponseMode::DcApi | ResponseMode::DcApiJwt)
        ) {
            return Err(VerificationProtocolError::InvalidRequest(
                "Invalid response_mode".to_string(),
            ));
        }

        Ok(interaction_data)
    }

    fn process_transaction_data(
        &self,
        holder_interaction_data: &mut OpenID4VPHolderInteractionData,
    ) -> Result<(), VerificationProtocolError> {
        if let HolderTxData::Unvalidated(transaction_data) =
            &holder_interaction_data.transaction_data
        {
            let mut validated_tx_data = IndexMap::with_capacity(transaction_data.len());
            for (idx, tx_data) in transaction_data.iter().enumerate() {
                let (transaction_data_type, data) = self
                    .transaction_data_provider
                    .get_transaction_data(tx_data)?;
                let validated = data
                    .validate_transaction_data(tx_data)
                    .error_while("validating transaction data")?;

                for credential_query_id in &validated.credential_ids {
                    let Some(query) = holder_interaction_data
                        .dcql_query
                        .credentials
                        .iter()
                        .find(|c| &c.id == credential_query_id)
                    else {
                        return Err(VerificationProtocolError::InvalidRequest(format!(
                            "Invalid transaction data at index {idx}: credential query id `{}` not found in DCQL query",
                            credential_query_id
                        )));
                    };
                    if !query.require_cryptographic_holder_binding {
                        return Err(VerificationProtocolError::InvalidRequest(format!(
                            "Invalid transaction data at index {idx}: referenced credential query `{}` does not require cryptographic holder binding",
                            credential_query_id
                        )));
                    }
                }

                validated_tx_data.insert(
                    TransactionDataId::new(),
                    ValidatedHolderTxData {
                        raw: tx_data.clone(),
                        credential_query_ids: convert_inner(validated.credential_ids),
                        transaction_data_type,
                    },
                );
            }
            holder_interaction_data.transaction_data = HolderTxData::Validated(validated_tx_data);
        }
        Ok(())
    }

    async fn verifier_extract_client_id_without_prefix(
        &self,
        proof: &Proof,
        client_id_scheme: ClientIdPrefix,
        response_uri: Option<&String>,
        transport_type: TransportType,
        params: Option<&ShareProofRequestParamsDTO>,
    ) -> Result<String, VerificationProtocolError> {
        Ok(match client_id_scheme {
            ClientIdPrefix::RedirectUri | ClientIdPrefix::VerifierAttestation => {
                if transport_type != TransportType::Http {
                    return Err(
                        VerificationProtocolError::ClientIdSchemeTransportCombination(
                            client_id_scheme,
                            transport_type,
                        ),
                    );
                }

                response_uri
                    .ok_or(VerificationProtocolError::Failed("Missing base_url".into()))?
                    .to_owned()
            }
            ClientIdPrefix::X509SanDns => {
                let verifier_url = match transport_type {
                    TransportType::Http => self
                        .base_url
                        .as_ref()
                        .ok_or(VerificationProtocolError::Failed("Missing base_url".into()))?,
                    TransportType::DcApi => {
                        let Some(ShareProofRequestParamsDTO {
                            dc_api_origin: Some(origin),
                            ..
                        }) = params
                        else {
                            return Err(VerificationProtocolError::MissingDcApiOrigin);
                        };

                        origin
                    }
                    _ => {
                        return Err(
                            VerificationProtocolError::ClientIdSchemeTransportCombination(
                                client_id_scheme,
                                transport_type,
                            ),
                        );
                    }
                };

                Url::parse(verifier_url)
                    .map_err(|e| VerificationProtocolError::Failed(e.to_string()))?
                    .domain()
                    .ok_or(VerificationProtocolError::Failed(format!(
                        "Invalid verifier_url: {verifier_url}"
                    )))?
                    .to_string()
            }
            ClientIdPrefix::X509Hash => {
                let verifier_certificate = proof
                    .verifier_certificate
                    .as_ref()
                    .ok_or(VerificationProtocolError::Failed(
                        "verifier_certificate is None".to_string(),
                    ))?
                    .as_ref()
                    .await?;

                fingerprint_into_sha256_thumbprint(&verifier_certificate.fingerprint)
                    .error_while("computing x509_hash client_id")?
            }
            ClientIdPrefix::DecentralizedIdentifier => {
                let verifier_identifier = proof
                    .verifier_identifier
                    .as_ref()
                    .ok_or(VerificationProtocolError::Failed(
                        "verifier_identifier is None".to_string(),
                    ))?
                    .as_ref()
                    .await?;

                let Identifier {
                    data: IdentifierData::Did(verifier_did),
                    ..
                } = verifier_identifier.as_ref()
                else {
                    return Err(VerificationProtocolError::Failed(
                        "proof is missing verifier DID, required for did client_id_scheme"
                            .to_string(),
                    ));
                };

                verifier_did.as_ref().await?.did.to_string()
            }
        })
    }

    #[expect(clippy::too_many_arguments)]
    async fn sharing_response_http(
        &self,
        proof: &Proof,
        client_id_without_prefix: String,
        client_id_scheme: ClientIdPrefix,
        dcql_query: DcqlQuery,
        response_uri: String,
        client_metadata: ClientMetadata,
        base_url: &str,
        interaction_id: &InteractionId,
        expires_at: Option<OffsetDateTime>,
    ) -> Result<(String, OpenID4VPVerifierStandardInteractionContent), VerificationProtocolError>
    {
        let nonce = utilities::generate_alphanumeric(32);
        let authorization_request = generate_authorization_request_params_final1_0(
            nonce.clone(),
            dcql_query,
            vec![],
            encode_client_id_with_scheme(client_id_without_prefix.clone(), client_id_scheme),
            response_uri.clone(),
            interaction_id,
            client_metadata,
            vec![],
        )?;

        let interaction_content = OpenID4VPVerifierStandardInteractionContent {
            nonce,
            client_id: authorization_request.client_id.clone(),
            response_uri: Some(response_uri),
        };

        let authorization_request = create_openid4vp_final1_0_authorization_request(
            base_url,
            &self.params,
            client_id_without_prefix,
            proof,
            client_id_scheme,
            &self.key_algorithm_provider,
            &*self.key_provider,
            authorization_request,
            expires_at,
        )
        .await?;

        let encoded_authorization_request = serde_urlencoded::to_string(authorization_request)?;

        let url = format!(
            "{}://?{encoded_authorization_request}",
            self.params.url_scheme
        );
        Ok((url, interaction_content))
    }

    #[expect(clippy::too_many_arguments)]
    async fn sharing_response_dc_api(
        &self,
        proof: &Proof,
        client_id_without_prefix: String,
        client_id_scheme: ClientIdPrefix,
        dcql_query: DcqlQuery,
        client_metadata: ClientMetadata,
        encryption_key: Option<PublicJwk>,
        params: Option<&ShareProofRequestParamsDTO>,
        expires_at: Option<OffsetDateTime>,
        transaction_data: Vec<TransactionDataRequest>,
    ) -> Result<
        (
            DigitalCredentialGetRequest,
            OpenID4VPVerifierDcApiInteractionContent,
        ),
        VerificationProtocolError,
    > {
        let Some(ShareProofRequestParamsDTO {
            dc_api_origin: Some(origin),
            ..
        }) = params
        else {
            return Err(VerificationProtocolError::MissingDcApiOrigin);
        };

        let response_mode = if encryption_key.is_some() {
            ResponseMode::DcApiJwt
        } else {
            ResponseMode::DcApi
        };
        let client_id = encode_client_id_with_scheme(client_id_without_prefix, client_id_scheme);
        let verifier_info = {
            let verifier_identifier = proof.verifier_identifier.as_required_ref().await?;
            gather_registration_certificates(&verifier_identifier, &*self.blob_storage_provider)
                .await
                .error_while("generating verifier_info object")?
                .into_iter()
                .map(|(_, attestation)| attestation)
                .collect()
        };

        let nonce = utilities::generate_alphanumeric(32);

        let request = SignedAuthorizationRequestPayload {
            client_id: client_id.clone(),
            expected_origins: vec![origin.clone()],
            common: UnsignedAuthorizationRequest {
                response_type: Some("vp_token".to_string()),
                response_mode,
                nonce: Some(nonce.clone()),
                client_metadata: Some(client_metadata),
                dcql_query: dcql_query.clone(),
                verifier_info,
                transaction_data: transaction_data
                    .into_iter()
                    .map(|request| request.encoded)
                    .collect(),
            },
        };

        let interaction_content = OpenID4VPVerifierDcApiInteractionContent {
            nonce,
            client_id,
            origin: origin.clone(),
        };

        let request = match client_id_scheme {
            ClientIdPrefix::RedirectUri | ClientIdPrefix::VerifierAttestation => {
                return Err(
                    VerificationProtocolError::ClientIdSchemeTransportCombination(
                        client_id_scheme,
                        TransportType::DcApi,
                    ),
                );
            }
            ClientIdPrefix::X509SanDns | ClientIdPrefix::X509Hash => {
                format_authorization_request_client_id_scheme_x509(
                    proof,
                    &self.key_algorithm_provider,
                    &*self.key_provider,
                    request,
                    expires_at,
                )
                .await?
            }
            ClientIdPrefix::DecentralizedIdentifier => {
                format_authorization_request_client_id_scheme_did(
                    proof,
                    &self.key_algorithm_provider,
                    &*self.key_provider,
                    request,
                    expires_at,
                )
                .await?
            }
        };

        Ok((
            DigitalCredentialGetRequest::OpenID4VpV1Signed(JWSCompactSerialized { request }),
            interaction_content,
        ))
    }
}

#[async_trait::async_trait]
impl VerificationProtocol for OpenID4VPFinal1_0 {
    async fn retract_proof(&self, _proof: &Proof) -> Result<(), VerificationProtocolError> {
        Ok(())
    }

    fn holder_can_handle(&self, request: &InvitationRequest) -> bool {
        if !self.params.swiyu_mode
            && let InvitationRequest::OpenID4VpDcApi { request_json, .. } = &request
            && let Ok(DigitalCredentialRequestOptions { requests }) =
                serde_json::from_str(request_json)
            && let Some(request) = requests.first()
        {
            let response_mode = match request {
                DigitalCredentialGetRequest::OpenID4VpV1Unsigned(
                    unsigned_authorization_request,
                ) => unsigned_authorization_request.response_mode,
                DigitalCredentialGetRequest::OpenID4VpV1Signed(signed_request) => {
                    let Ok(request) = Jwt::<SignedAuthorizationRequestPayload>::decompose_token(
                        &signed_request.request,
                    ) else {
                        return false;
                    };
                    request.payload.custom.common.response_mode
                }
                DigitalCredentialGetRequest::OrgIsoMdoc(_) => {
                    return false;
                }
            };

            return match response_mode {
                ResponseMode::DcApi => !self.params.holder.requires_encrypted_response,
                ResponseMode::DcApiJwt => true,
                _ => false,
            };
        }

        let InvitationRequest::Url(url) = request else {
            return false;
        };

        let query_has_key = |name| url.query_pairs().any(|(key, _)| name == key);

        self.params.url_scheme == url.scheme()
            && !query_has_key(PROXIMITY_QUERY_PARAM_KEY) // Ensure we do not match proximity URLs
            && (!query_has_key(CLIENT_ID_SCHEME_QUERY_PARAM_KEY)
            || query_has_key(DCQL_QUERY_VALUE_QUERY_PARAM_KEY)
            || query_has_key(REQUEST_URI_QUERY_PARAM_KEY)
            || query_has_key(REQUEST_QUERY_PARAM_KEY))
    }

    fn get_capabilities(&self) -> VerificationProtocolCapabilities {
        let did_methods = vec![
            DidType::Key,
            DidType::Jwk,
            DidType::Web,
            DidType::Tdw,
            DidType::Webvh,
        ];
        let mut verifier_identifier_types = HashSet::new();
        let schemes = &self.params.verifier.supported_client_id_schemes;
        let mut features = vec![];

        if self.params.common.webhook_task.is_some() {
            features.push(Feature::SupportsWebhooks);
        }

        if [
            ClientIdPrefix::DecentralizedIdentifier,
            ClientIdPrefix::RedirectUri,
            ClientIdPrefix::VerifierAttestation,
        ]
        .iter()
        .any(|scheme| schemes.contains(scheme))
        {
            verifier_identifier_types.insert(IdentifierType::Did);
        }

        if schemes.contains(&ClientIdPrefix::X509SanDns)
            || schemes.contains(&ClientIdPrefix::X509Hash)
        {
            verifier_identifier_types.insert(IdentifierType::Certificate);
        }

        let mut supported_transports = vec![TransportType::Http];
        if !self.params.swiyu_mode {
            supported_transports.push(TransportType::DcApi);
        }

        VerificationProtocolCapabilities {
            features,
            supported_transports,
            did_methods,
            verifier_identifier_types: verifier_identifier_types.into_iter().collect(),
            supported_presentation_definition: vec![PresentationDefinitionVersion::V2],
            supported_encryption_algorithms: vec![
                EncryptionAlgorithm::A128GCM,
                EncryptionAlgorithm::A256GCM,
                EncryptionAlgorithm::A128CBCHS256,
                EncryptionAlgorithm::A256CBCHS512,
            ],
        }
    }

    async fn holder_handle_invitation<'a>(
        &self,
        request: InvitationRequest,
        organisation: Organisation,
        transport: TransportId,
    ) -> Result<InvitationResponseDTO<'a>, VerificationProtocolError> {
        if !self.holder_can_handle(&request) {
            return Err(VerificationProtocolError::Failed(
                "No OpenID4VC query params detected".to_string(),
            ));
        }

        let (mut interaction_data, dc_api_response_handler) = match request {
            InvitationRequest::Url(url) => (self.handle_url_invitation(url).await?, None),
            InvitationRequest::OpenID4VpDcApi {
                origin,
                request_json,
                response_handler,
            } => (
                self.handle_dc_api_invitation(&request_json, origin).await?,
                Some(response_handler),
            ),
            InvitationRequest::IsoDcApi { .. } => {
                return Err(VerificationProtocolError::Failed(
                    "Invalid request".to_string(),
                ));
            }
        };

        self.validate_interaction_data(&interaction_data)?;
        self.process_transaction_data(&mut interaction_data)?;
        let data = serialize_interaction_data(&interaction_data)?;

        let interaction =
            create_and_store_interaction(self.interaction_repository.as_ref(), data, organisation)
                .await?;
        let interaction_id = interaction.id;

        let proof_id = ProofId::new();
        let proof = proof_from_handle_invitation(
            proof_id,
            self.config_name(),
            None,
            interaction,
            transport,
        );

        if let Some(response_handler) = dc_api_response_handler {
            self.dc_api_response_handler
                .lock()
                .await
                .insert(proof_id, response_handler);
        }

        Ok(InvitationResponseDTO {
            interaction_id,
            proof,
            ecosystem_artifact: ProtocolArtifact::HolderProof {
                verifier_details: interaction_data.verifier_details,
                dcql_query: interaction_data.dcql_query,
                verifier_info: interaction_data.verifier_info,
                proof_id,
            },
        })
    }

    async fn holder_reject_proof(&self, proof: &Proof) -> Result<(), VerificationProtocolError> {
        let interaction = proof
            .interaction
            .as_ref()
            .ok_or(VerificationProtocolError::Failed(
                "interaction is None".to_string(),
            ))?
            .as_ref()
            .await?;

        let interaction_data: OpenID4VPHolderInteractionData =
            deserialize_interaction_data(interaction.data.as_ref())?;

        match interaction_data.transport {
            TransportSpecificData::Http(_) => {
                // Rejection not supported and handled as no-op on holder side
            }
            TransportSpecificData::DcApiUnsigned { .. }
            | TransportSpecificData::DcApiSigned { .. } => {
                let response_handler = self
                    .dc_api_response_handler
                    .lock()
                    .await
                    .remove(&proof.id)
                    .ok_or(VerificationProtocolError::Failed(
                        "missing DC-API response handler".to_string(),
                    ))?;
                response_handler
                    .on_reject()
                    .error_while("calling DC-API on_reject")?;
            }
        }

        Ok(())
    }

    async fn holder_submit_proof(
        &self,
        proof: &Proof,
        credential_presentations: Vec<FormattedCredentialPresentation>,
    ) -> Result<(), VerificationProtocolError> {
        let interaction = proof.interaction.as_required_ref().await?;

        let interaction_data: OpenID4VPHolderInteractionData =
            deserialize_interaction_data(interaction.data.as_ref())?;
        let holder_nonce = utilities::generate_alphanumeric(32);

        let (submission_data, encryption_info) = self
            .dcql_submission_data(credential_presentations, &interaction_data)
            .await?;

        match &interaction_data.transport {
            TransportSpecificData::Http(http_data) => {
                let params = if let Some(EncryptionInfo {
                    verifier_key,
                    supported_algorithms,
                }) = encryption_info
                {
                    encrypted_params(
                        &interaction_data,
                        submission_data,
                        &holder_nonce,
                        verifier_key,
                        supported_algorithms,
                        &*self.key_algorithm_provider,
                    )
                    .await?
                } else {
                    unencrypted_params(&submission_data, http_data.state.clone())?
                };

                let redirect_uri = match interaction_data.response_mode {
                    // defaults to fragment (combined with redirect_uri client_id_scheme)
                    // https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-5.6-2.2
                    None => {
                        let mut redirect_uri = http_data.response_uri.to_owned();
                        let fragment = serde_urlencoded::to_string(params)
                            .map_err(|e| VerificationProtocolError::Failed(e.to_string()))?;
                        redirect_uri.set_fragment(Some(&fragment));
                        Some(redirect_uri.to_string())
                    }
                    Some(ResponseMode::DirectPost | ResponseMode::DirectPostJwt) => {
                        let response = async {
                            self.client
                                .post(http_data.response_uri.as_str())
                                .form(&params)?
                                .send()
                                .await?
                                .error_for_status()
                        }
                        .await
                        .error_while("posting submission")?;

                        let response: Result<DirectPostResponse, _> = response.json();
                        response.ok().and_then(|response| response.redirect_uri)
                    }
                    _ => {
                        return Err(VerificationProtocolError::Failed(
                            "Invalid response_mode".to_string(),
                        ));
                    }
                };

                if proof.redirect_uri != redirect_uri {
                    self.proof_repository
                        .update_proof(
                            &proof.id,
                            UpdateProofRequest {
                                redirect_uri: Some(redirect_uri),
                                ..Default::default()
                            },
                            None,
                        )
                        .await
                        .error_while("updating proof")?;
                }
            }
            transport @ (TransportSpecificData::DcApiUnsigned { .. }
            | TransportSpecificData::DcApiSigned { .. }) => {
                let response_data = if let Some(EncryptionInfo {
                    verifier_key,
                    supported_algorithms,
                }) = encryption_info
                {
                    serde_json::to_value(
                        encrypted_params(
                            &interaction_data,
                            submission_data,
                            &holder_nonce,
                            verifier_key,
                            supported_algorithms,
                            &*self.key_algorithm_provider,
                        )
                        .await?,
                    )?
                } else {
                    serde_json::to_value(submission_data)?
                };

                let response = match transport {
                    TransportSpecificData::DcApiUnsigned { .. } => {
                        DigitalCredential::OpenID4VpV1Unsigned(response_data)
                    }
                    TransportSpecificData::DcApiSigned { .. } => {
                        DigitalCredential::OpenID4VpV1Signed(response_data)
                    }
                    TransportSpecificData::Http(_) => {
                        return Err(VerificationProtocolError::Failed(
                            "Invalid transport".to_string(),
                        ));
                    }
                };
                let response_json = serde_json::to_string(&response)?;

                let response_handler = self
                    .dc_api_response_handler
                    .lock()
                    .await
                    .remove(&proof.id)
                    .ok_or(VerificationProtocolError::Failed(
                        "missing DC-API response handler".to_string(),
                    ))?;
                response_handler
                    .on_submit(response_json)
                    .error_while("calling DC-API on_submit")?;
            }
        };

        Ok(())
    }

    async fn verifier_share_proof(
        &self,
        proof: &Proof,
        _callback: Option<BoxFuture<'static, ()>>,
        params: Option<ShareProofRequestParamsDTO>,
    ) -> Result<ShareResponse, VerificationProtocolError> {
        let transport = match &proof.transport {
            Some(transport_id) => vec![transport_id.to_owned()],
            None => {
                let interaction = proof.interaction.as_required_ref().await?;
                let data: CreateProofInteractionData =
                    deserialize_interaction_data(interaction.data.as_ref())?;
                if data.transport.is_empty() {
                    return Err(VerificationProtocolError::Failed(
                        "Missing transport".to_string(),
                    ));
                }
                data.transport
            }
        };

        let verifier_identifier = proof.verifier_identifier.as_required_ref().await?;

        let client_id_scheme = get_client_id_scheme(
            params.as_ref(),
            &self.params.verifier.supported_client_id_schemes,
            &verifier_identifier,
        )?;

        if !self
            .params
            .verifier
            .supported_client_id_schemes
            .contains(&client_id_scheme)
        {
            return Err(VerificationProtocolError::InvalidRequest(
                "Unsupported client_id_scheme".into(),
            ));
        }

        let proof_schema = proof.schema.as_required_ref().await?;

        let key_agreement_key =
            select_key_agreement_key_from_proof(proof, self.params.swiyu_mode, &*self.key_provider)
                .await?;

        let dcql_query = create_dcql_query(
            &proof_schema,
            self.config.as_ref(),
            &*self.credential_formatter_provider,
        )
        .await?;
        let client_metadata = create_open_id_for_vp_client_metadata_final1_0(
            &dcql_query,
            key_agreement_key,
            self.get_capabilities().supported_encryption_algorithms,
        )?;
        let encryption_key = client_metadata
            .jwks
            .as_ref()
            .and_then(|jwks| jwks.keys.first())
            .cloned();

        let interaction_id = InteractionId::new();
        let expires_at = self
            .params
            .verifier
            .interaction_expires_in_seconds
            .map(|interaction_expires_in| crate::clock::now_utc() + interaction_expires_in);

        let transaction_data = transaction_data_from_interaction(proof).await?;
        let mut interaction_data = OpenID4VPVerifierInteractionContent {
            common: CommonVerifierInteractionContent {
                transaction_data: transaction_data.clone(),
            },
            dcql_query: dcql_query.clone(),
            client_id_scheme: Some(client_id_scheme),
            standard: None,
            dc_api: None,
            encryption_key: encryption_key.clone(),
            transport: transport.clone(),
        };

        let mut response = ShareResponse {
            url: None,
            dc_api: None,
            interaction_id,
            interaction_data: None,
            expires_at,
        };

        let response_uri = self
            .base_url
            .as_ref()
            .map(|base_url| format!("{base_url}/ssi/openid4vp/final-1.0/response"));

        for transport in transport {
            let transport_type = self
                .config
                .transport
                .get_type(&transport)
                .error_while("parsing transport")?;

            let client_id_without_prefix = self
                .verifier_extract_client_id_without_prefix(
                    proof,
                    client_id_scheme,
                    response_uri.as_ref(),
                    transport_type,
                    params.as_ref(),
                )
                .await?;

            match (transport_type, self.params.swiyu_mode) {
                (TransportType::Http, _) => {
                    let (url, interaction_content) = self
                        .sharing_response_http(
                            proof,
                            client_id_without_prefix,
                            client_id_scheme,
                            dcql_query.clone(),
                            response_uri
                                .clone()
                                .ok_or(VerificationProtocolError::Failed(
                                    "Missing base_url".into(),
                                ))?,
                            client_metadata.clone(),
                            self.base_url
                                .as_ref()
                                .ok_or(VerificationProtocolError::Failed(
                                    "Missing base_url".into(),
                                ))?,
                            &interaction_id,
                            expires_at,
                        )
                        .await?;

                    interaction_data.standard = Some(interaction_content);
                    response.url = Some(url);
                }
                (TransportType::DcApi, false) => {
                    let (request, interaction_content) = self
                        .sharing_response_dc_api(
                            proof,
                            client_id_without_prefix,
                            client_id_scheme,
                            dcql_query.clone(),
                            client_metadata.clone(),
                            encryption_key.clone(),
                            params.as_ref(),
                            expires_at,
                            transaction_data.clone(),
                        )
                        .await?;

                    interaction_data.dc_api = Some(interaction_content);
                    response.dc_api = Some(request);
                }
                _ => {
                    return Err(VerificationProtocolError::Failed(format!(
                        "Unsupported transport: {}",
                        transport
                    )));
                }
            }
        }

        Ok(ShareResponse {
            interaction_data: Some(serialize_interaction_data(&interaction_data)?),
            ..response
        })
    }

    async fn holder_get_presentation_definition_v2(
        &self,
        proof: &Proof,
        submitted_credential_ids: &[shared_types::CredentialId],
    ) -> Result<PresentationDefinitionV2ResponseDTO, VerificationProtocolError> {
        let interaction = proof.interaction.as_required_ref().await?;
        let interaction_data: OpenID4VPHolderInteractionData =
            deserialize_interaction_data(interaction.data.as_ref())?;

        get_presentation_definition_v2(
            interaction_data.dcql_query,
            proof,
            &*self.credential_repository,
            &*self.credential_schema_repository,
            &*self.credential_formatter_provider,
            &*self.ecosystem_directory,
            &*self.wrp_validator,
            &self.config,
            interaction_data.verifier_details.as_ref(),
            &interaction_data.verifier_info,
            Some(interaction_data.transaction_data.validated()?),
            submitted_credential_ids,
        )
        .await
    }

    fn config_name(&self) -> &VerificationProtocolId {
        &self.config_id
    }
}

fn format_presentation_context(
    interaction_data: &OpenID4VPHolderInteractionData,
    presentation_format: FormatType,
    holder_did: Option<Did>,
    transaction_data: Option<ProcessedTransactionData>,
    encryption_info: Option<&EncryptionInfo>,
) -> Result<FormatPresentationCtx, VerificationProtocolError> {
    let verifier_nonce =
        interaction_data
            .nonce
            .clone()
            .ok_or(VerificationProtocolError::Failed(
                "nonce is None".to_string(),
            ))?;

    Ok(if presentation_format == FormatType::Mdoc {
        let encryption_key = encryption_info.map(|info| &info.verifier_key);

        let handover = match &interaction_data.transport {
            TransportSpecificData::Http(http_data) => Handover::OID4VPFinal1_0(
                OID4VPFinal1_0Handover::compute(
                    &encode_client_id_with_scheme(
                        http_data.client_id.clone(),
                        http_data.client_id_scheme,
                    ),
                    http_data.response_uri.as_str(),
                    &verifier_nonce,
                    encryption_key,
                )
                .error_while("computing handover")?,
            ),
            TransportSpecificData::DcApiUnsigned { origin }
            | TransportSpecificData::DcApiSigned { origin } => Handover::OID4VPDcApi(
                OID4VPDcApiHandover::compute(origin, &verifier_nonce, encryption_key)
                    .error_while("computing handover")?,
            ),
        };

        mdoc_presentation_context(handover, transaction_data)?
    } else {
        let audience = match &interaction_data.transport {
            TransportSpecificData::Http(http_data) => encode_client_id_with_scheme(
                http_data.client_id.clone(),
                http_data.client_id_scheme,
            ),
            TransportSpecificData::DcApiUnsigned { origin }
            | TransportSpecificData::DcApiSigned { origin } => {
                // https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#appendix-A.4-6
                format!("origin:{origin}")
            }
        };

        FormatPresentationCtx {
            nonce: Some(verifier_nonce),
            audience: Some(audience),
            holder_did: holder_did.map(|did| did.did),
            transaction_data,
            ..Default::default()
        }
    })
}

async fn encrypted_params(
    interaction_data: &OpenID4VPHolderInteractionData,
    submission_data: VpTokenResponse,
    holder_nonce: &str,
    verifier_key: PublicJwk,
    encryption_algorithms: Vec<EncryptionAlgorithm>,
    key_algorithm_provider: &dyn KeyAlgorithmProvider,
) -> Result<HashMap<String, String>, VerificationProtocolError> {
    let aud = match &interaction_data.transport {
        TransportSpecificData::Http(http_data) => http_data.response_uri.clone(),
        TransportSpecificData::DcApiUnsigned { origin }
        | TransportSpecificData::DcApiSigned { origin } => Url::parse(&format!("origin:{origin}"))
            .map_err(|e| VerificationProtocolError::Failed(e.to_string()))?,
    };

    let state = match &interaction_data.transport {
        TransportSpecificData::Http(http_data) => http_data.state.to_owned(),
        TransportSpecificData::DcApiUnsigned { .. } | TransportSpecificData::DcApiSigned { .. } => {
            None
        }
    };

    let verifier_nonce =
        interaction_data
            .nonce
            .clone()
            .ok_or(VerificationProtocolError::Failed(
                "nonce is None".to_string(),
            ))?;
    let payload = JwePayload {
        aud: Some(aud),
        exp: Some(crate::clock::now_utc() + Duration::minutes(10)),
        submission_data,
        state,
    };

    // All algorithms defined in the AuthorizationEncryptedResponseContentEncryptionAlgorithm enum are supported
    // we pick the first one
    let selected_encryption_alg =
        encryption_algorithms
            .first()
            .cloned()
            .ok_or(VerificationProtocolError::Failed(
                "metadata contains no encrypted_response_enc_values_supported entries".to_string(),
            ))?;

    let payload = payload
        .try_into_json()
        .map_err(VerificationProtocolError::Other)?;

    let response = build_jwe(
        &payload,
        &verifier_key,
        JweHeader {
            key_id: verifier_key.kid().map(String::from),
            zip: None,
            partyuinfo_data: Some(holder_nonce.as_bytes().to_vec()),
            partyvinfo_data: Some(verifier_nonce.as_bytes().to_vec()),
        },
        selected_encryption_alg,
        key_algorithm_provider,
    )
    .await?;
    Ok(HashMap::from_iter([("response".to_owned(), response)]))
}

async fn create_and_store_interaction(
    interaction_repository: &dyn InteractionRepository,
    data: Vec<u8>,
    organisation: impl Into<Related<Organisation>>,
) -> Result<Interaction, VerificationProtocolError> {
    let now = crate::clock::now_utc();

    let interaction = interaction_from_handle_invitation(Some(data), now, organisation);

    interaction_repository
        .create_interaction(interaction.clone())
        .await
        .error_while("creating interaction")?;

    Ok(interaction)
}

struct PresentationWithTxData {
    credential_presentation: FormattedCredentialPresentation,
    transaction_data: Vec<AssignedTransactionData>,
}

impl PresentationWithTxData {
    fn duplicate(&self, transaction_data: AssignedTransactionData) -> PresentationWithTxData {
        Self {
            credential_presentation: self.credential_presentation.clone(),
            transaction_data: vec![transaction_data],
        }
    }

    fn has_tx_data_of_type(&self, r#type: &TransactionDataType) -> bool {
        self.transaction_data.iter().any(|tx| &tx.r#type == r#type)
    }

    fn has_pinned_tx_data_of_type(&self, r#type: &TransactionDataType) -> bool {
        self.transaction_data
            .iter()
            .any(|tx| &tx.r#type == r#type && tx.manually_assigned)
    }
}

struct AssignedTransactionData {
    data: String,
    r#type: TransactionDataType,
    query_ids: Vec<CredentialQueryId>,
    manually_assigned: bool,
}

impl From<ValidatedHolderTxData> for AssignedTransactionData {
    fn from(tx_data: ValidatedHolderTxData) -> Self {
        Self {
            data: tx_data.raw,
            r#type: tx_data.transaction_data_type,
            query_ids: tx_data.credential_query_ids,
            manually_assigned: false,
        }
    }
}

fn assign_transaction_data(
    credential_presentations: Vec<FormattedCredentialPresentation>,
    interaction_data: &OpenID4VPHolderInteractionData,
    transaction_data_provider: &dyn TransactionDataProvider,
) -> Result<Vec<PresentationWithTxData>, VerificationProtocolError> {
    let mut transaction_data = interaction_data.transaction_data.validated()?;

    // Assign transaction data entries to credential presentations. Explicit
    // client selections (across all credentials) are honored first, then any
    // remaining entries are auto-assigned to the first applicable credential.
    // Entries whose evidence would clash with an already assigned entry of the
    // same type are moved onto a duplicate of the presentation (only possible
    // if DCQL multiple is true).
    let mut assignments: Vec<_> = credential_presentations
        .into_iter()
        .map(|credential_presentation| PresentationWithTxData {
            credential_presentation,
            transaction_data: vec![],
        })
        .collect();
    let mut presentation_duplicates = vec![];

    // explicit transaction data selections
    for credential_presentation in assignments
        .iter_mut()
        .filter(|p| !p.credential_presentation.transaction_data_ids.is_empty())
    {
        let presentation = &credential_presentation.credential_presentation;
        for tx_id in &presentation.transaction_data_ids {
            let Some(tx_data) = transaction_data.shift_remove(tx_id) else {
                return Err(VerificationProtocolError::InvalidTransactionDataAssignment(
                    format!("unknown or already-selected transaction data id {tx_id}"),
                ));
            };
            if !tx_data
                .credential_query_ids
                .contains(&presentation.credential_query_id)
            {
                return Err(VerificationProtocolError::InvalidTransactionDataAssignment(
                    format!(
                        "transaction data {tx_id} is not applicable to the selected credential"
                    ),
                ));
            }

            let conflict_free = conflict_free_tx_data_type(transaction_data_provider, &tx_data)?;
            let mut data: AssignedTransactionData = tx_data.into();
            data.manually_assigned = true;
            if conflict_free || !credential_presentation.has_tx_data_of_type(&data.r#type) {
                // No conflict of transaction data evidence
                credential_presentation.transaction_data.push(data);
            } else if dcql_multiple(interaction_data, presentation) {
                // There is a conflict, but verifiers allows multiple -> duplicate presentation
                presentation_duplicates.push(credential_presentation.duplicate(data));
            } else {
                return Err(VerificationProtocolError::InvalidTransactionDataAssignment(
                    format!(
                        "only one transaction data entry of type {} can be assigned to credential query {}",
                        data.r#type, presentation.credential_query_id
                    ),
                ));
            }
        }
    }
    // append already, so that the duplicates can be used to auto assign other conflicting tx data
    assignments.append(&mut presentation_duplicates);

    // auto-assign remaining transaction data entries
    for (id, tx_data) in transaction_data {
        let conflict_free = conflict_free_tx_data_type(transaction_data_provider, &tx_data)?;

        // Attaching to an existing presentation is preferred over duplicating one. It is
        // possible, if the presentation is applicable to the transaction data and either
        // * the transaction data does not clash with data of the same type (i.e. is conflict free)
        // * or no transaction data of the given type is assigned to the presentation yet
        if let Some(assignment) = assignments.iter_mut().find(|p| {
            applicable(&tx_data, p)
                && (conflict_free || !p.has_tx_data_of_type(&tx_data.transaction_data_type))
        }) {
            assignment.transaction_data.push(tx_data.into());
        }
        // Try to make room by moving other tx_data assignments around
        else if let Some(slot) = reshuffle_existing_assignments(
            &tx_data.credential_query_ids,
            &tx_data.transaction_data_type,
            &mut assignments,
        ) && let Some(assignment) = assignments.get_mut(slot)
        {
            assignment.transaction_data.push(tx_data.into());
        }
        // Otherwise the transaction data conflicts with all applicable presentations and can
        // only be assigned by duplicating one, which the verifier must accept via the DCQL
        // `multiple` flag.
        else if let Some(assignment) = assignments.iter().find(|p| {
            applicable(&tx_data, p) && dcql_multiple(interaction_data, &p.credential_presentation)
        }) {
            assignments.push(assignment.duplicate(tx_data.into()));
        } else {
            return Err(VerificationProtocolError::InvalidTransactionDataAssignment(
                format!(
                    "no valid presentation to assign transaction data {id} of type `{}`",
                    tx_data.transaction_data_type
                ),
            ));
        }
    }
    Ok(assignments)
}

/// Reshuffle existing assignments to different presentations, so that an additional entry of
/// `data_type`, applicable to the credential queries listed in `query_ids`, can be placed.
///
/// Reshuffling happens between presentations (identified by their index in `assignments`),
/// not between credential queries: a query without a submitted credential is no place to put
/// an entry, and several presentations may answer the same credential query. Presentations
/// carrying a pinned entry of `data_type` are excluded entirely, as they can neither give up
/// their entry nor take another one.
///
/// Returns the index of the presentation the new entry can be assigned to, or `None` if no
/// arrangement gives every entry a presentation of its own (in which case `assignments`
/// remains untouched).
fn reshuffle_existing_assignments(
    query_ids: &[CredentialQueryId],
    data_type: &TransactionDataType,
    assignments: &mut [PresentationWithTxData],
) -> Option<usize> {
    // presentations able to carry an entry of `data_type`, with their credential query id
    let slots: Vec<(usize, CredentialQueryId)> = assignments
        .iter()
        .enumerate()
        .filter(|(_, p)| !p.has_pinned_tx_data_of_type(data_type))
        .map(|(slot, p)| {
            (
                slot,
                p.credential_presentation.credential_query_id.to_owned(),
            )
        })
        .collect();
    let applicable_slots = |query_ids: &[CredentialQueryId]| -> Vec<usize> {
        slots
            .iter()
            .filter(|(_, query_id)| query_ids.contains(query_id))
            .map(|(slot, _)| *slot)
            .collect()
    };

    // The entries to be moved around, at most one per slot. All of them are auto-assigned,
    // as presentations with a pinned entry of this type are not eligible slots.
    let mut movable = Vec::with_capacity(slots.len());
    let mut applicable_credentials = Vec::with_capacity(slots.len() + 1);
    for (slot, _) in &slots {
        if let Some(presentation) = assignments.get(*slot)
            && let Some((entry, tx_data)) = presentation
                .transaction_data
                .iter()
                .enumerate()
                .find(|(_, tx)| &tx.r#type == data_type)
        {
            movable.push((*slot, entry));
            applicable_credentials.push(applicable_slots(&tx_data.query_ids));
        }
    }
    // last element is the new entry
    applicable_credentials.push(applicable_slots(query_ids));

    let new_assignments = assign_entries_to_distinct_credentials(&applicable_credentials)?;

    // retrieve the slot of the new entry (which is the last one, see above)
    let result = new_assignments.last().copied();

    // Move the other ones, if necessary. Removing before inserting keeps the entry indices
    // valid: each presentation gives up at most one entry, and received ones are appended.
    let mut moved = Vec::with_capacity(movable.len());
    for ((slot, entry), new_slot) in movable.into_iter().zip(new_assignments) {
        if slot != new_slot
            && let Some(presentation) = assignments.get_mut(slot)
            && entry < presentation.transaction_data.len()
        {
            moved.push((new_slot, presentation.transaction_data.remove(entry)));
        }
    }
    for (slot, tx_data) in moved {
        if let Some(presentation) = assignments.get_mut(slot) {
            presentation.transaction_data.push(tx_data);
        }
    }

    result
}

fn applicable(tx_data: &ValidatedHolderTxData, presentation: &PresentationWithTxData) -> bool {
    tx_data
        .credential_query_ids
        .contains(&presentation.credential_presentation.credential_query_id)
}

fn conflict_free_tx_data_type(
    transaction_data_provider: &dyn TransactionDataProvider,
    tx_data: &ValidatedHolderTxData,
) -> Result<bool, VerificationProtocolError> {
    let provider =
        transaction_data_provider.get_transaction_data_by_name(&tx_data.transaction_data_type)?;
    let conflict_free = provider
        .get_capabilities()
        .features
        .contains(&Features::SupportsMultipleTxDataPerPresentation);
    Ok(conflict_free)
}

/// Whether the relevant DCQL credential query has the `multiple` flag set to true.
fn dcql_multiple(
    interaction_data: &OpenID4VPHolderInteractionData,
    presentation: &FormattedCredentialPresentation,
) -> bool {
    interaction_data
        .dcql_query
        .credentials
        .iter()
        .find(|cq| cq.id == presentation.credential_query_id)
        .is_some_and(|cq| cq.multiple)
}
