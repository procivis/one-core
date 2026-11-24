use std::collections::HashMap;
use std::sync::Arc;

use futures::FutureExt;
use futures::future::BoxFuture;
use key_agreement_key::KeyAgreementKey;
use mqtt::oidc_mqtt_verifier::MqttVerifier;
use proc_macros::Provider;
use serde::Deserialize;
use serde_json::Value;
use serde_with::{DurationSeconds, serde_as};
use shared_types::{
    CredentialId, InteractionId, KeyId, ProofId, TransportId, VerificationProtocolId,
};
use standardized_types::openid4vp::VpTokenResponse;
use standardized_types::openid4vp::dcql::DcqlQuery;
use time::Duration;
use url::Url;

use super::dcql::get_presentation_definition_v2;
use super::final1_0::dcql::create_dcql_query;
use super::mapper::format_to_type;
use super::mdoc::mdoc_presentation_context;
use super::model::{default_authorization_request_leeway, default_presentation_url_scheme};
use super::proximity_draft00::async_verifier_flow::{
    AsyncVerifierFlowParams, VerifierIdentifier, verifier_flow,
};
use super::proximity_draft00::ble::oidc_ble_holder::BleHolderTransport;
use super::proximity_draft00::ble::oidc_ble_verifier::{
    retract_proof_ble, schedule_ble_verifier_flow,
};
use super::proximity_draft00::holder_flow::{
    HolderCommonVPInteractionData, ProximityHolderTransport, handle_invitation_with_transport,
    submit_proof_with_transport,
};
use super::proximity_draft00::mqtt::MqttHolderTransport;
use crate::config::core_config::{
    ConfigExt, CoreConfig, DidType, FormatType, IdentifierType, TransportConfig, TransportType,
};
use crate::error::ContextWithErrorCode;
use crate::model::did::{Did, KeyRole};
use crate::model::identifier::{Identifier, IdentifierData};
use crate::model::interaction::{Interaction, InteractionType};
use crate::model::organisation::Organisation;
use crate::model::proof::Proof;
use crate::model::relation::OptionalRelatedExt;
use crate::proto::bluetooth_low_energy::ble_resource::BleWaiter;
use crate::proto::certificate_validator::CertificateValidator;
use crate::proto::identifier_creator::IdentifierCreator;
use crate::proto::key_verification::KeyVerification;
use crate::proto::mqtt_client::MqttClient;
use crate::proto::wrp_validator::WRPValidator;
use crate::provider::blob_storage::provider::BlobStorageProvider;
use crate::provider::credential_formatter::model::AuthenticationFn;
use crate::provider::credential_formatter::provider::CredentialFormatterProvider;
use crate::provider::did_method::provider::DidMethodProvider;
use crate::provider::ecosystem::directory::EcosystemDirectory;
use crate::provider::key_algorithm::provider::KeyAlgorithmProvider;
use crate::provider::key_storage::provider::KeyProvider;
use crate::provider::presentation_formatter::model::{CredentialToPresent, FormatPresentationCtx};
use crate::provider::presentation_formatter::mso_mdoc::session_transcript::Handover;
use crate::provider::presentation_formatter::mso_mdoc::session_transcript::openid4vp_final1_0::OID4VPFinal1_0Handover;
use crate::provider::presentation_formatter::provider::PresentationFormatterProvider;
use crate::provider::provider_directory::InitializationError;
use crate::provider::verification_protocol::dto::{
    Feature, FormattedCredentialPresentation, InvitationRequest, InvitationResponseDTO,
    PresentationDefinitionV2ResponseDTO, PresentationDefinitionVersion, ShareResponse,
    VerificationProtocolCapabilities,
};
use crate::provider::verification_protocol::error::VerificationProtocolError;
use crate::provider::verification_protocol::mapper::proof_from_handle_invitation;
use crate::provider::verification_protocol::model::CommonParams;
use crate::provider::verification_protocol::{
    VerificationProtocol, deserialize_interaction_data, serialize_interaction_data,
};
use crate::repository::credential_repository::CredentialRepository;
use crate::repository::credential_schema_repository::CredentialSchemaRepository;
use crate::repository::interaction_repository::InteractionRepository;
use crate::repository::proof_repository::ProofRepository;
use crate::service::proof::dto::{CreateProofInteractionData, ShareProofRequestParamsDTO};
use crate::util::key_selection::KeyFilter;

mod async_verifier_flow;
pub mod ble;
mod dto;
mod holder_flow;
mod key_agreement_key;
pub mod mqtt;
mod peer_encryption;

#[derive(Debug, Deserialize, Clone)]
struct OpenID4VPProximityDraft00Params {
    #[serde(default = "default_presentation_url_scheme")]
    pub url_scheme: String,
    #[serde(default)]
    pub verifier: Option<OpenID4VPProximityDraft00PresentationVerifierParams>,
    #[serde(default)]
    pub holder: OpenID4VPProximityDraft00HolderParams,

    #[serde(flatten)]
    pub common: CommonParams,
}

#[serde_as]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OpenID4VPProximityDraft00HolderParams {
    /// Allowed clock skew when validating timestamps of the received authorization request
    #[serde(default = "default_authorization_request_leeway")]
    #[serde_as(as = "DurationSeconds<i64>")]
    pub authorization_request_leeway_seconds: Duration,
}

impl Default for OpenID4VPProximityDraft00HolderParams {
    fn default() -> Self {
        Self {
            authorization_request_leeway_seconds: default_authorization_request_leeway(),
        }
    }
}

#[serde_as]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OpenID4VPProximityDraft00PresentationVerifierParams {
    #[serde(default)]
    #[serde_as(as = "Option<DurationSeconds<i64>>")]
    pub interaction_expires_in_seconds: Option<Duration>,
}

#[derive(Provider)]
pub struct OpenID4VPProximityDraft00 {
    config_id: VerificationProtocolId,
    ble: Option<BleWaiter>,
    ble_holder_transport: Option<BleHolderTransport>,
    mqtt_holder_transport: Option<MqttHolderTransport>,
    /// one verifier per enabled MQTT transport config entry
    mqtt_verifiers: HashMap<TransportId, MqttVerifier>,
    did_method_provider: Arc<dyn DidMethodProvider>,
    key_algorithm_provider: Arc<dyn KeyAlgorithmProvider>,
    credential_formatter_provider: Arc<dyn CredentialFormatterProvider>,
    presentation_formatter_provider: Arc<dyn PresentationFormatterProvider>,
    key_provider: Arc<dyn KeyProvider>,
    credential_repository: Arc<dyn CredentialRepository>,
    credential_schema_repository: Arc<dyn CredentialSchemaRepository>,
    interaction_repository: Arc<dyn InteractionRepository>,
    proof_repository: Arc<dyn ProofRepository>,
    certificate_validator: Arc<dyn CertificateValidator>,
    wrp_validator: Arc<dyn WRPValidator>,
    identifier_creator: Arc<dyn IdentifierCreator>,
    ecosystem_provider: Arc<dyn EcosystemDirectory>,
    blob_storage_provider: Arc<dyn BlobStorageProvider>,
    config: Arc<CoreConfig>,
    params: OpenID4VPProximityDraft00Params,
}

impl OpenID4VPProximityDraft00 {
    #[expect(clippy::too_many_arguments)]
    pub(crate) fn new(
        config_id: VerificationProtocolId,
        mqtt_client: Option<Arc<dyn MqttClient>>,
        config: Arc<CoreConfig>,
        params: serde_json::Value,
        credential_repository: Arc<dyn CredentialRepository>,
        credential_schema_repository: Arc<dyn CredentialSchemaRepository>,
        interaction_repository: Arc<dyn InteractionRepository>,
        proof_repository: Arc<dyn ProofRepository>,
        key_algorithm_provider: Arc<dyn KeyAlgorithmProvider>,
        credential_formatter_provider: Arc<dyn CredentialFormatterProvider>,
        presentation_formatter_provider: Arc<dyn PresentationFormatterProvider>,
        did_method_provider: Arc<dyn DidMethodProvider>,
        key_provider: Arc<dyn KeyProvider>,
        certificate_validator: Arc<dyn CertificateValidator>,
        wrp_validator: Arc<dyn WRPValidator>,
        identifier_creator: Arc<dyn IdentifierCreator>,
        ecosystem_provider: Arc<dyn EcosystemDirectory>,
        blob_storage_provider: Arc<dyn BlobStorageProvider>,
        ble: Option<BleWaiter>,
    ) -> Result<Self, InitializationError> {
        let params: OpenID4VPProximityDraft00Params =
            serde_json::from_value(params).map_err(|err| InitializationError::InvalidParams {
                key: config_id.to_string(),
                source: err,
            })?;

        let url_scheme = params.url_scheme.clone();
        let ble_holder_transport = ble
            .clone()
            .map(|ble| BleHolderTransport::new(url_scheme.clone(), ble));
        let (mqtt_verifiers, mqtt_holder_transport) = match mqtt_client {
            Some(mqtt_client)
                if config
                    .transport
                    .get_enabled_transport_type(TransportType::Mqtt)
                    .is_ok() =>
            {
                (
                    create_mqtt_verifiers(&mqtt_client, &config.transport),
                    Some(MqttHolderTransport::new(url_scheme, mqtt_client)),
                )
            }
            _ => (HashMap::new(), None),
        };

        Ok(Self {
            config_id,
            ble,
            mqtt_verifiers,
            mqtt_holder_transport,
            ble_holder_transport,
            did_method_provider,
            key_algorithm_provider,
            key_provider,
            credential_formatter_provider,
            presentation_formatter_provider,
            credential_repository,
            credential_schema_repository,
            interaction_repository,
            proof_repository,
            certificate_validator,
            wrp_validator,
            identifier_creator,
            ecosystem_provider,
            blob_storage_provider,
            config,
            params,
        })
    }

    async fn holder_handle_invitation_inner<'a, T: Send + Sync + 'static>(
        &self,
        url: Url,
        organisation: Organisation,
        holder_transport: &dyn ProximityHolderTransport<Context = T>,
        transport_id: TransportId,
    ) -> Result<InvitationResponseDTO<'a>, VerificationProtocolError> {
        if !holder_transport.can_handle(&url) {
            return Err(VerificationProtocolError::Failed(
                "No OpenID4VC query params detected".to_string(),
            ));
        };
        let verification_fn = Box::new(KeyVerification {
            did_method_provider: self.did_method_provider.clone(),
            key_algorithm_provider: self.key_algorithm_provider.clone(),
            key_role: KeyRole::AssertionMethod,
            certificate_validator: self.certificate_validator.clone(),
        });
        handle_invitation_with_transport(
            url,
            organisation,
            self.interaction_repository.as_ref(),
            self.identifier_creator.as_ref(),
            holder_transport,
            &self.config_id,
            transport_id,
            verification_fn,
            self.certificate_validator.as_ref(),
            self.params.holder.authorization_request_leeway_seconds,
        )
        .await
    }

    fn transport_type(
        &self,
        transport: Option<&TransportId>,
    ) -> Result<TransportType, VerificationProtocolError> {
        let transport = transport.ok_or_else(|| {
            VerificationProtocolError::Failed("Transport not selected".to_string())
        })?;
        Ok(self
            .config
            .transport
            .get_type(transport)
            .error_while("getting transport type")?)
    }

    fn parse_interaction_data(
        &self,
        context: Value,
        transport: TransportType,
    ) -> Result<HolderCommonVPInteractionData, VerificationProtocolError> {
        match transport {
            TransportType::Ble => self
                .ble_holder_transport
                .as_ref()
                .ok_or(VerificationProtocolError::Failed(
                    "BLE transport not configured".to_string(),
                ))?
                .parse_interaction_data(context),
            TransportType::Mqtt => self
                .mqtt_holder_transport
                .as_ref()
                .ok_or(VerificationProtocolError::Failed(
                    "MQTT transport not configured".to_string(),
                ))?
                .parse_interaction_data(context),
            _ => Err(VerificationProtocolError::Failed(
                "Unsupported transport type".to_string(),
            )),
        }
    }
}

#[async_trait::async_trait]
impl VerificationProtocol for OpenID4VPProximityDraft00 {
    fn holder_can_handle(&self, request: &InvitationRequest) -> bool {
        let InvitationRequest::Url(url) = request else {
            return false;
        };

        self.ble_holder_transport
            .as_ref()
            .is_some_and(|ble| ble.can_handle(url))
            || self
                .mqtt_holder_transport
                .as_ref()
                .is_some_and(|mqtt| mqtt.can_handle(url))
    }

    async fn holder_handle_invitation<'a>(
        &self,
        request: InvitationRequest,
        organisation: Organisation,
        transport: TransportId,
    ) -> Result<InvitationResponseDTO<'a>, VerificationProtocolError> {
        let InvitationRequest::Url(url) = request else {
            return Err(VerificationProtocolError::Failed(
                "Invalid request".to_string(),
            ));
        };

        let transport_type = self
            .config
            .transport
            .get_type(&transport)
            .error_while("getting transport type")?;

        match transport_type {
            TransportType::Ble => {
                if !self.config.transport.ble_enabled_for(&transport) {
                    return Err(VerificationProtocolError::Disabled(
                        "BLE transport is disabled".to_string(),
                    ));
                }

                let holder_transport = self.ble_holder_transport.as_ref().ok_or_else(|| {
                    VerificationProtocolError::Failed("BLE not available".to_string())
                })?;
                self.holder_handle_invitation_inner(url, organisation, holder_transport, transport)
                    .await
            }
            TransportType::Mqtt => {
                if !self.config.transport.mqtt_enabled_for(&transport) {
                    return Err(VerificationProtocolError::Disabled(
                        "MQTT transport is disabled".to_string(),
                    ));
                }
                let holder_transport = self.mqtt_holder_transport.as_ref().ok_or_else(|| {
                    VerificationProtocolError::Failed("MQTT client not configured".to_string())
                })?;
                self.holder_handle_invitation_inner(url, organisation, holder_transport, transport)
                    .await
            }
            _ => Err(VerificationProtocolError::Failed(
                "Unsupported transport type".to_string(),
            )),
        }
    }

    async fn holder_reject_proof(&self, proof: &Proof) -> Result<(), VerificationProtocolError> {
        let transport = self.transport_type(proof.transport.as_ref())?;

        let interaction_data = interaction_data_from_proof(proof).await?;
        match transport {
            TransportType::Ble => {
                let ble = self.ble_holder_transport.as_ref().ok_or_else(|| {
                    VerificationProtocolError::Failed("BLE transport not configured".to_string())
                })?;
                ble.reject_proof(interaction_data).await
            }
            TransportType::Mqtt => {
                let mqtt_transport = self.mqtt_holder_transport.as_ref().ok_or_else(|| {
                    VerificationProtocolError::Failed("MQTT transport not configured".to_string())
                })?;
                mqtt_transport.reject_proof(interaction_data).await
            }
            _ => Err(VerificationProtocolError::Failed(
                "Unsupported transport type".to_string(),
            )),
        }
    }

    async fn holder_submit_proof(
        &self,
        proof: &Proof,
        credential_presentations: Vec<FormattedCredentialPresentation>,
    ) -> Result<(), VerificationProtocolError> {
        let transport = self.transport_type(proof.transport.as_ref())?;

        let interaction_data = interaction_data_from_proof(proof).await?;

        let params = CreatePresentationParams {
            credential_presentations,
            presentation_formatter_provider: &*self.presentation_formatter_provider,
            key_algorithm_provider: self.key_algorithm_provider.clone(),
            key_provider: &*self.key_provider,
            config: self.config.clone(),
            // Will be filled in later using holder transport
            client_id: "",
            nonce: "",
        };

        match transport {
            TransportType::Ble => {
                let ble_transport = self.ble_holder_transport.as_ref().ok_or_else(|| {
                    VerificationProtocolError::Failed("BLE transport not configured".to_string())
                })?;
                submit_proof_with_transport(ble_transport, interaction_data, params).await
            }
            TransportType::Mqtt => {
                let mqtt_transport = self.mqtt_holder_transport.as_ref().ok_or_else(|| {
                    VerificationProtocolError::Failed("MQTT transport not configured".to_string())
                })?;
                submit_proof_with_transport(mqtt_transport, interaction_data, params).await
            }
            _ => Err(VerificationProtocolError::Failed(
                "Unsupported transport type".to_string(),
            )),
        }
    }

    async fn verifier_share_proof(
        &self,
        proof: &Proof,
        on_submission_callback: Option<BoxFuture<'static, ()>>,
        _params: Option<ShareProofRequestParamsDTO>,
    ) -> Result<ShareResponse, VerificationProtocolError> {
        let transports = get_transports(proof, &self.config.transport).await?;
        let transport: Vec<TransportType> = transports.iter().map(|(_, r#type)| *r#type).collect();
        let on_submission_callback = on_submission_callback.map(|fut| fut.shared());

        let key_id = proof.verifier_key.as_ref().map(|key| key.id()).ok_or(
            VerificationProtocolError::Failed("Missing verifier key".to_string()),
        )?;

        let interaction_id = InteractionId::new();
        let key_agreement =
            KeyAgreementKey::generate().map_err(VerificationProtocolError::Other)?;

        let (dcql_query, verifier, auth_fn_ble, auth_fn_mqtt) =
            prepare_proof_share(ProofShareParams {
                proof,
                key_id,
                config: self.config.as_ref(),
                formatter_provider: &*self.credential_formatter_provider,
                key_provider: &*self.key_provider,
                key_algorithm_provider: self.key_algorithm_provider.clone(),
            })
            .await?;

        let expires_at = self.params.verifier.as_ref().and_then(|verifier| {
            verifier
                .interaction_expires_in_seconds
                .map(|interaction_expires_in| crate::clock::now_utc() + interaction_expires_in)
        });

        let params = AsyncVerifierFlowParams {
            proof_id: proof.id,
            dcql_query,
            verifier,
            interaction_id,
            proof_repository: self.proof_repository.clone(),
            interaction_repository: self.interaction_repository.clone(),
            blob_storage_provider: self.blob_storage_provider.clone(),
            key_agreement: key_agreement.clone(),
            // notification to cancel the other flow (if any) when one is selected
            cancellation_token: Default::default(),
            transport_ids: transports
                .iter()
                .map(|(id, r#type)| (*r#type, id.clone()))
                .collect(),
            expires_at,
        };

        match transport.as_slice() {
            [TransportType::Ble] => {
                let ble = self.ble.as_ref().ok_or_else(|| {
                    VerificationProtocolError::Failed("BLE transport not configured".to_string())
                })?;
                schedule_ble_verifier_flow(
                    ble,
                    &key_agreement,
                    &self.params.url_scheme,
                    interaction_id,
                    self.interaction_repository.clone(),
                    |verifier_transport| {
                        verifier_flow(
                            params,
                            auth_fn_ble,
                            on_submission_callback,
                            verifier_transport,
                        )
                        .boxed()
                    },
                )
                .await
                .map(|url| ShareResponse {
                    url: Some(url.to_string()),
                    dc_api: None,
                    interaction_id,
                    interaction_data: None,
                    expires_at,
                })
            }
            [TransportType::Http] => Err(VerificationProtocolError::Failed(
                "HTTP transport not supported".to_string(),
            )),
            [TransportType::Mqtt] => {
                let mqtt = select_mqtt_verifier(&self.mqtt_verifiers, &transports)?;
                mqtt.schedule_verifier_flow(
                    &key_agreement,
                    &self.params.url_scheme,
                    interaction_id,
                    proof.id,
                    |verifier_transport| {
                        verifier_flow(
                            params,
                            auth_fn_mqtt,
                            on_submission_callback,
                            verifier_transport,
                        )
                        .boxed()
                    },
                )
                .await
                .map(|url| ShareResponse {
                    url: Some(url.to_string()),
                    dc_api: None,
                    interaction_id,
                    interaction_data: None,
                    expires_at,
                })
            }

            [TransportType::Ble, TransportType::Mqtt]
            | [TransportType::Mqtt, TransportType::Ble] => {
                let mqtt = select_mqtt_verifier(&self.mqtt_verifiers, &transports)?;
                let ble = self.ble.as_ref().ok_or_else(|| {
                    VerificationProtocolError::Failed("BLE transport not configured".to_string())
                })?;

                let ble_params = params.clone();
                let ble_callback = on_submission_callback.clone();
                let ble_url = schedule_ble_verifier_flow(
                    ble,
                    &key_agreement,
                    &self.params.url_scheme,
                    interaction_id,
                    self.interaction_repository.clone(),
                    |verifier_transport| {
                        verifier_flow(ble_params, auth_fn_ble, ble_callback, verifier_transport)
                            .boxed()
                    },
                )
                .await?;
                let mqtt_url = mqtt
                    .schedule_verifier_flow(
                        &key_agreement,
                        &self.params.url_scheme,
                        interaction_id,
                        proof.id,
                        |verifier_transport| {
                            verifier_flow(
                                params,
                                auth_fn_mqtt,
                                on_submission_callback,
                                verifier_transport,
                            )
                            .boxed()
                        },
                    )
                    .await?;

                let url = merge_query_params(mqtt_url, ble_url);
                Ok(ShareResponse {
                    url: Some(url.to_string()),
                    dc_api: None,
                    interaction_id,
                    interaction_data: Some(serialize_interaction_data(
                        &CreateProofInteractionData {
                            transport: transports.into_iter().map(|(id, _)| id).collect(),
                            common: Default::default(),
                        },
                    )?),
                    expires_at,
                })
            }
            other => Err(VerificationProtocolError::Failed(format!(
                "Invalid transport selection: {other:?}",
            ))),
        }
    }

    async fn retract_proof(&self, proof: &Proof) -> Result<(), VerificationProtocolError> {
        for (transport_id, transport) in get_transports(proof, &self.config.transport).await? {
            match transport {
                TransportType::Http | TransportType::DcApi => {}
                TransportType::Ble => {
                    let ble = self.ble.as_ref().ok_or_else(|| {
                        VerificationProtocolError::Failed(
                            "BLE not configured for retract proof".to_string(),
                        )
                    })?;
                    retract_proof_ble(ble).await;
                }
                TransportType::Mqtt => {
                    self.mqtt_verifiers
                        .get(&transport_id)
                        .ok_or_else(|| {
                            VerificationProtocolError::Failed(format!(
                                "MQTT transport `{transport_id}` not configured for retract proof"
                            ))
                        })?
                        .retract_proof(proof)
                        .await?;
                }
            }
        }

        Ok(())
    }

    fn get_capabilities(&self) -> VerificationProtocolCapabilities {
        let did_methods = vec![
            DidType::Key,
            DidType::Jwk,
            DidType::Web,
            DidType::Tdw,
            DidType::Webvh,
        ];
        let mut features = vec![];

        if self.params.common.webhook_task.is_some() {
            features.push(Feature::SupportsWebhooks);
        }

        VerificationProtocolCapabilities {
            features,
            supported_transports: vec![TransportType::Ble, TransportType::Mqtt],
            did_methods,
            verifier_identifier_types: vec![IdentifierType::Certificate, IdentifierType::Did],
            supported_presentation_definition: vec![PresentationDefinitionVersion::V2],
            supported_encryption_algorithms: vec![],
        }
    }

    async fn holder_get_presentation_definition_v2(
        &self,
        proof: &Proof,
        submitted_credential_ids: &[CredentialId],
    ) -> Result<PresentationDefinitionV2ResponseDTO, VerificationProtocolError> {
        let transport = self.transport_type(proof.transport.as_ref())?;

        let interaction = proof.interaction.as_required_ref().await?;
        let interaction_data = deserialize_interaction_data(interaction.data.as_ref())?;
        let interaction_data = self.parse_interaction_data(interaction_data, transport)?;

        get_presentation_definition_v2(
            interaction_data.dcql_query,
            proof,
            &*self.credential_repository,
            &*self.credential_schema_repository,
            &*self.credential_formatter_provider,
            &*self.ecosystem_provider,
            &*self.wrp_validator,
            &self.config,
            None,
            &[],
            None,
            submitted_credential_ids,
        )
        .await
    }

    fn config_name(&self) -> &VerificationProtocolId {
        &self.config_id
    }
}

async fn interaction_data_from_proof(proof: &Proof) -> Result<Value, VerificationProtocolError> {
    let interaction = proof
        .interaction
        .as_ref()
        .ok_or(VerificationProtocolError::Failed(
            "missing interaction".to_string(),
        ))?
        .as_ref()
        .await?;
    let interaction_data_bytes =
        interaction
            .data
            .as_ref()
            .ok_or(VerificationProtocolError::Failed(
                "missing interaction data".to_string(),
            ))?;
    let interaction_data = serde_json::from_slice(interaction_data_bytes)?;
    Ok(interaction_data)
}

async fn get_transports(
    proof: &Proof,
    config: &TransportConfig,
) -> Result<Vec<(TransportId, TransportType)>, VerificationProtocolError> {
    let transport = if let Some(transport) = &proof.transport {
        vec![transport.clone()]
    } else {
        // multiple transports offered, none selected yet
        let interaction = proof.interaction.as_required_ref().await?;
        let interaction_data =
            interaction
                .data
                .as_ref()
                .ok_or(VerificationProtocolError::Failed(
                    "Missing interaction data".to_string(),
                ))?;

        let data: CreateProofInteractionData = serde_json::from_slice(interaction_data)?;

        data.transport
    };

    transport
        .into_iter()
        .map(|id| {
            let r#type = config.get_type(&id).error_while("getting transport type")?;
            Ok((id, r#type))
        })
        .collect()
}

/// Creates a verifier for each enabled MQTT transport config entry, entries with invalid params
/// are skipped
fn create_mqtt_verifiers(
    mqtt_client: &Arc<dyn MqttClient>,
    config: &TransportConfig,
) -> HashMap<TransportId, MqttVerifier> {
    config
        .iter_enabled()
        .filter(|(_, fields)| fields.r#type == TransportType::Mqtt)
        .filter_map(|(id, _)| match config.get(id) {
            Ok(params) => Some((id.clone(), MqttVerifier::new(mqtt_client.clone(), params))),
            Err(err) => {
                tracing::warn!("Invalid params of MQTT transport `{id}`: {err}");
                None
            }
        })
        .collect()
}

/// Verifier of the MQTT transport selected for the proof
fn select_mqtt_verifier<'a>(
    mqtt_verifiers: &'a HashMap<TransportId, MqttVerifier>,
    transports: &[(TransportId, TransportType)],
) -> Result<&'a MqttVerifier, VerificationProtocolError> {
    let transport_id = transports
        .iter()
        .find_map(|(id, r#type)| (*r#type == TransportType::Mqtt).then_some(id))
        .ok_or_else(|| {
            VerificationProtocolError::Failed("MQTT transport not selected".to_string())
        })?;

    mqtt_verifiers.get(transport_id).ok_or_else(|| {
        VerificationProtocolError::Failed(format!("MQTT transport `{transport_id}` not configured"))
    })
}

fn merge_query_params(mut first: Url, second: Url) -> Url {
    let mut query_params: HashMap<_, _> = second.query_pairs().into_owned().collect();

    query_params.extend(first.query_pairs().into_owned());

    first.query_pairs_mut().clear();

    first.query_pairs_mut().extend_pairs(query_params);

    first
}

pub(super) async fn create_interaction_and_proof(
    interaction_data: Option<Vec<u8>>,
    organisation: Organisation,
    verifier_identifier: Option<Identifier>,
    protocol_id: &VerificationProtocolId,
    transport: TransportId,
    interaction_repository: &dyn InteractionRepository,
) -> Result<(InteractionId, Proof), VerificationProtocolError> {
    let now = crate::clock::now_utc();
    let interaction = Interaction {
        dpop_key: None,
        client_attestation_key: None,
        id: InteractionId::new(),
        created_date: now,
        last_modified: now,
        data: interaction_data,
        organisation: organisation.into(),
        interaction_type: InteractionType::Verification,
        expires_at: None,
        ecosystem: None,
        ecosystem_data: Default::default(),
    };

    let interaction_id = interaction_repository
        .create_interaction(interaction.clone())
        .await
        .error_while("creating interaction")?;

    let proof_id: ProofId = ProofId::new();
    Ok((
        interaction_id,
        proof_from_handle_invitation(
            proof_id,
            protocol_id,
            verifier_identifier,
            interaction,
            transport,
        ),
    ))
}

pub(super) struct CreatePresentationParams<'a> {
    credential_presentations: Vec<FormattedCredentialPresentation>,

    client_id: &'a str,
    nonce: &'a str,

    presentation_formatter_provider: &'a dyn PresentationFormatterProvider,
    key_algorithm_provider: Arc<dyn KeyAlgorithmProvider>,
    key_provider: &'a dyn KeyProvider,

    config: Arc<CoreConfig>,
}

pub(super) async fn create_presentation(
    params: CreatePresentationParams<'_>,
) -> Result<VpTokenResponse, VerificationProtocolError> {
    let mut vp_token = HashMap::new();

    // For DCQL each credential gets a presentation individually
    for credential_presentation in &params.credential_presentations {
        let credential_format = format_to_type(credential_presentation, &params.config).await?;
        let presentation_format = match credential_format {
            FormatType::SdJwt => FormatType::SdJwt,
            FormatType::SdJwtVc => FormatType::SdJwtVc,
            FormatType::JsonLdClassic | FormatType::JsonLdBbsPlus => FormatType::JsonLdClassic,
            FormatType::Mdoc => FormatType::Mdoc,
            FormatType::Jwt => FormatType::Jwt,
        };

        let (_, presentation_formatter) = params
            .presentation_formatter_provider
            .get_presentation_formatter_by_type(presentation_format)
            .ok_or_else(|| VerificationProtocolError::Failed("Formatter not found".to_string()))?;

        let auth_fn = params.key_provider.get_signature_provider(
            &credential_presentation.key,
            credential_presentation.jwk_key_id.to_owned(),
            params.key_algorithm_provider.clone(),
        )?;

        let credentials = CredentialToPresent {
            credential_token: credential_presentation.presentation.to_owned(),
            credential_format,
        };
        let formatted_presentation = presentation_formatter
            .format_presentation(
                vec![credentials],
                auth_fn,
                format_presentation_context(
                    &params,
                    presentation_format,
                    &credential_presentation.holder_did,
                )?,
            )
            .await
            .error_while("formatting presentation")?;
        let credential_query_id = credential_presentation.credential_query_id.to_string();
        vp_token
            .entry(credential_query_id)
            .and_modify(|presentations: &mut Vec<String>| {
                presentations.push(formatted_presentation.vp_token.to_owned())
            })
            .or_insert(vec![formatted_presentation.vp_token]);
    }

    Ok(VpTokenResponse { vp_token })
}

pub(super) struct ProofShareParams<'a> {
    proof: &'a Proof,
    key_id: KeyId,

    config: &'a CoreConfig,

    formatter_provider: &'a dyn CredentialFormatterProvider,
    key_provider: &'a dyn KeyProvider,
    key_algorithm_provider: Arc<dyn KeyAlgorithmProvider>,
}

async fn prepare_proof_share(
    params: ProofShareParams<'_>,
) -> Result<
    (
        DcqlQuery,
        VerifierIdentifier,
        AuthenticationFn,
        AuthenticationFn,
    ),
    VerificationProtocolError,
> {
    let proof_schema = params
        .proof
        .schema
        .as_ref()
        .ok_or(VerificationProtocolError::Failed(
            "missing proof schema".to_string(),
        ))?
        .as_ref()
        .await?;

    let dcql_query =
        create_dcql_query(&proof_schema, params.config, params.formatter_provider).await?;

    let verifier_identifier = params
        .proof
        .verifier_identifier
        .as_ref()
        .ok_or(VerificationProtocolError::InvalidRequest(
            "Missing verifier identifier".to_string(),
        ))?
        .as_ref()
        .await?;

    let (verifier, verifier_key, verifier_jwk_key_id) = match &verifier_identifier.data {
        IdentifierData::Did(verifier_did) => {
            let verifier_did = verifier_did.as_ref().await?;

            let Ok(verifier_key) = verifier_did
                .find_key(
                    &params.key_id,
                    &KeyFilter::did_role(KeyRole::Authentication),
                )
                .await
            else {
                return Err(VerificationProtocolError::InvalidRequest(format!(
                    "Verifier key {} not found for proof {}",
                    params.key_id,
                    { params.proof.id }
                )));
            };

            let verifier_jwk_key_id = verifier_did.verification_method_id(&verifier_key);
            (
                VerifierIdentifier::Did(verifier_did.did.to_owned()),
                verifier_key.key,
                Some(verifier_jwk_key_id),
            )
        }
        IdentifierData::Certificate(_) => {
            let verifier_certificate = params
                .proof
                .verifier_certificate
                .as_ref()
                .ok_or(VerificationProtocolError::Failed(
                    "verifier_certificate is None".to_string(),
                ))?
                .as_ref()
                .await?;
            let verifier_key = params
                .proof
                .verifier_key
                .as_ref()
                .ok_or(VerificationProtocolError::Failed(
                    "verifier_key is None".to_string(),
                ))?
                .as_ref()
                .await?;
            (
                VerifierIdentifier::certificate(&verifier_certificate)?,
                verifier_key.to_owned(),
                None,
            )
        }
        IdentifierData::Key(_) | IdentifierData::CertificateAuthority(_) => {
            return Err(VerificationProtocolError::InvalidRequest(format!(
                "Invalid verifier identifier type {} for proof {}",
                verifier_identifier.data.r#type(),
                params.proof.id
            )));
        }
    };

    let auth_fn_ble = params.key_provider.get_signature_provider(
        &verifier_key,
        verifier_jwk_key_id.clone(),
        params.key_algorithm_provider.clone(),
    )?;
    let auth_fn_mqtt = params.key_provider.get_signature_provider(
        &verifier_key,
        verifier_jwk_key_id,
        params.key_algorithm_provider,
    )?;

    Ok((dcql_query, verifier, auth_fn_ble, auth_fn_mqtt))
}

fn format_presentation_context(
    params: &CreatePresentationParams<'_>,
    presentation_format: FormatType,
    holder_did: &Option<Did>,
) -> Result<FormatPresentationCtx, VerificationProtocolError> {
    let ctx = if presentation_format == FormatType::Mdoc {
        mdoc_presentation_context(
            Handover::OID4VPFinal1_0(
                OID4VPFinal1_0Handover::compute(
                    params.client_id,
                    params.client_id,
                    params.nonce,
                    None,
                )
                .error_while("computing handover")?,
            ),
            None,
        )?
    } else {
        FormatPresentationCtx {
            nonce: Some(params.nonce.to_owned()),
            audience: Some(params.client_id.to_owned()),
            holder_did: holder_did.as_ref().map(|did| did.did.to_owned()),
            ..Default::default()
        }
    };
    Ok(ctx)
}

#[cfg(test)]
mod test {
    use similar_asserts::assert_eq;

    use super::*;
    use crate::config::core_config::{Fields, Params};
    use crate::model::interaction::{Interaction, InteractionType};
    use crate::proto::mqtt_client::MockMqttClient;
    use crate::service::test_utilities::{dummy_organisation, dummy_proof};

    /// config entry names deliberately differ from the transport type names
    fn transport_config() -> TransportConfig {
        let mut config = TransportConfig::default();
        for (name, r#type) in [
            ("BLE_ENTRY", TransportType::Ble),
            ("MQTT_ENTRY", TransportType::Mqtt),
        ] {
            config.insert(
                name.into(),
                Fields {
                    r#type,
                    display: "".into(),
                    order: None,
                    priority: None,
                    enabled: true,
                    capabilities: None,
                    params: None,
                },
            );
        }
        config
    }

    fn interaction(data: Option<Vec<u8>>) -> Interaction {
        Interaction {
            dpop_key: None,
            client_attestation_key: None,
            id: InteractionId::new(),
            created_date: crate::clock::now_utc(),
            last_modified: crate::clock::now_utc(),
            data,
            organisation: dummy_organisation(None).into(),
            interaction_type: InteractionType::Verification,
            expires_at: None,
            ecosystem: None,
            ecosystem_data: Default::default(),
        }
    }

    #[tokio::test]
    async fn test_get_transports_selected_transport() {
        let mut proof = dummy_proof();
        proof.transport = Some("MQTT_ENTRY".into());

        let transports = get_transports(&proof, &transport_config()).await.unwrap();

        assert_eq!(
            transports,
            vec![(TransportId::from("MQTT_ENTRY"), TransportType::Mqtt)]
        );
    }

    #[tokio::test]
    async fn test_get_transports_not_selected_reads_interaction_data() {
        let data = serde_json::to_vec(&CreateProofInteractionData {
            transport: vec!["BLE_ENTRY".into(), "MQTT_ENTRY".into()],
            common: Default::default(),
        })
        .unwrap();
        let mut proof = dummy_proof();
        proof.transport = None;
        proof.interaction = Some(interaction(Some(data)).into());

        let transports = get_transports(&proof, &transport_config()).await.unwrap();

        assert_eq!(
            transports,
            vec![
                (TransportId::from("BLE_ENTRY"), TransportType::Ble),
                (TransportId::from("MQTT_ENTRY"), TransportType::Mqtt),
            ]
        );
    }

    #[tokio::test]
    async fn test_get_transports_not_selected_without_interaction_data_fails() {
        let mut proof = dummy_proof();
        proof.transport = None;
        proof.interaction = Some(interaction(None).into());

        let result = get_transports(&proof, &transport_config()).await;

        assert!(result.is_err());
    }

    fn mqtt_entry(broker_url: Option<&str>, enabled: bool) -> Fields<TransportType> {
        Fields {
            r#type: TransportType::Mqtt,
            display: "".into(),
            order: None,
            priority: None,
            enabled,
            capabilities: None,
            params: Some(Params {
                public: Some(serde_json::json!({ "brokerUrl": broker_url })),
                private: None,
            }),
        }
    }

    #[test]
    fn test_create_mqtt_verifiers_for_enabled_valid_entries() {
        let mut config = transport_config();
        config.insert(
            "MQTT_2".into(),
            mqtt_entry(Some("mqtt://broker-2:1883"), true),
        );
        config.insert(
            "MQTT_3".into(),
            mqtt_entry(Some("mqtt://broker-3:1883"), false),
        );
        config.insert("MQTT_INVALID".into(), mqtt_entry(None, true));
        config.insert(
            "MQTT_ENTRY".into(),
            mqtt_entry(Some("mqtt://broker-1:1883"), true),
        );
        let mqtt_client: Arc<dyn MqttClient> = Arc::new(MockMqttClient::default());

        let verifiers = create_mqtt_verifiers(&mqtt_client, &config);

        let mut ids: Vec<_> = verifiers.keys().map(ToString::to_string).collect();
        ids.sort();
        assert_eq!(ids, vec!["MQTT_2", "MQTT_ENTRY"]);
    }

    #[test]
    fn test_select_mqtt_verifier_uses_selected_transport() {
        let mqtt_client: Arc<dyn MqttClient> = Arc::new(MockMqttClient::default());
        let mut config = TransportConfig::default();
        config.insert(
            "MQTT_1".into(),
            mqtt_entry(Some("mqtt://broker-1:1883"), true),
        );
        config.insert(
            "MQTT_2".into(),
            mqtt_entry(Some("mqtt://broker-2:1883"), true),
        );
        let verifiers = create_mqtt_verifiers(&mqtt_client, &config);

        let selected = select_mqtt_verifier(
            &verifiers,
            &[
                (TransportId::from("BLE_ENTRY"), TransportType::Ble),
                (TransportId::from("MQTT_2"), TransportType::Mqtt),
            ],
        )
        .unwrap();

        assert!(std::ptr::eq(
            selected,
            &verifiers[&TransportId::from("MQTT_2")]
        ));
    }

    #[test]
    fn test_select_mqtt_verifier_fails_without_mqtt_transport_or_verifier() {
        let mqtt_client: Arc<dyn MqttClient> = Arc::new(MockMqttClient::default());
        let mut config = TransportConfig::default();
        config.insert(
            "MQTT_1".into(),
            mqtt_entry(Some("mqtt://broker-1:1883"), true),
        );
        let verifiers = create_mqtt_verifiers(&mqtt_client, &config);

        assert!(
            select_mqtt_verifier(
                &verifiers,
                &[(TransportId::from("BLE_ENTRY"), TransportType::Ble)],
            )
            .is_err()
        );
        assert!(
            select_mqtt_verifier(
                &verifiers,
                &[(TransportId::from("MQTT_UNKNOWN"), TransportType::Mqtt)],
            )
            .is_err()
        );
    }
}
