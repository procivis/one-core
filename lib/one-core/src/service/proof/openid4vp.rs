use std::borrow::Cow;

use shared_types::EcosystemId;
use standardized_types::openid4vp::DirectPostResponse;

use super::ProofService;
use super::error::ProofServiceError;
use crate::config::core_config::{BlobStorageType, TransportType};
use crate::error::ContextWithErrorCode;
use crate::model::blob::{Blob, BlobType};
use crate::model::proof::Proof;
use crate::model::relation::OptionalRelatedExt;
use crate::proto::openid4vp_proof_validator::ValidatedProofResult;
use crate::provider::ecosystem::model::ProtocolArtifact;
use crate::provider::verification_protocol::deserialize_interaction_data;
use crate::provider::verification_protocol::openid4vp::error::OpenID4VCError;
use crate::provider::verification_protocol::openid4vp::model::{
    OpenID4VPVerifierInteractionContent, SubmissionRequestData, VpSubmissionData,
};
use crate::service::oid4vp_final1_0::service::{DecryptedResponse, decrypt_response};
use crate::service::proof::mapper::mark_proof_as_failed;
use crate::util::openid4vp::persist_accepted_proof;

impl ProofService {
    pub(super) async fn handle_openid4vp_dc_api_response(
        &self,
        proof: Proof,
        submission: VpSubmissionData,
    ) -> Result<(), ProofServiceError> {
        let interaction_id = proof
            .interaction
            .id_opt()
            .ok_or(ProofServiceError::MappingError(
                "Missing proof interaction".to_string(),
            ))?;

        let submission = match submission {
            VpSubmissionData::Unencrypted(submission) => SubmissionRequestData {
                submission,
                interaction_id,
                mdoc_generated_nonce: None,
                encryption_key: None,
            },
            VpSubmissionData::Encrypted(encrypted_response) => {
                let DecryptedResponse {
                    payload,
                    encryption_key,
                    mdoc_generated_nonce,
                } = decrypt_response(
                    encrypted_response,
                    self.key_provider.as_ref(),
                    self.key_repository.as_ref(),
                    self.config
                        .global_settings
                        .jwe
                        .max_decompressed_payload_size,
                )
                .await
                .error_while("decrypting response")?;

                SubmissionRequestData {
                    submission: payload.submission_data,
                    interaction_id,
                    mdoc_generated_nonce,
                    encryption_key: Some(encryption_key.id),
                }
            }
        };

        self.verify_submission(proof, submission, TransportType::DcApi)
            .await
            .map_err(|error| ProofServiceError::InvalidSubmission(error.to_string()))?;

        Ok(())
    }

    pub(super) async fn verify_submission(
        &self,
        proof: Proof,
        unpacked_request: SubmissionRequestData,
        transport_type: TransportType,
    ) -> Result<DirectPostResponse, ProofServiceError> {
        let proof_schema = proof.schema.as_required_ref().await?;

        let interaction = proof.interaction.as_required_ref().await?;

        let interaction_data: OpenID4VPVerifierInteractionContent =
            deserialize_interaction_data(interaction.data.as_ref())
                .error_while("parsing interaction data")?;

        if let Some(used_key_id) = unpacked_request.encryption_key {
            let verifier_key =
                proof
                    .verifier_key
                    .as_ref()
                    .ok_or(ProofServiceError::MappingError(
                        "missing verifier_key".to_string(),
                    ))?;

            if used_key_id != verifier_key.id() {
                tracing::info!("Proof encrypted with an incorrect key");
                return Err(OpenID4VCError::ValidationError(
                    "Proof encrypted with an incorrect key".to_string(),
                )
                .into());
            }
        }

        let blob_storage = self
            .blob_storage_provider
            .get_blob_storage(BlobStorageType::Db)?;

        let blob_value = serde_json::to_string(&unpacked_request.submission).map_err(|e| {
            ProofServiceError::MappingError(format!("failed to serialize proof blob data: {e}"))
        })?;

        let blob = Blob::new(blob_value, BlobType::Proof);
        let proof_blob_id = blob.id;
        blob_storage
            .create(blob)
            .await
            .error_while("creating proof blob")?;

        let protocol_type = self
            .config
            .verification_protocol
            .get_type(&proof.protocol)
            .error_while("getting verification protocol type")?;

        let update_transport = if proof.transport.is_none() {
            interaction_data
                .transport
                .iter()
                .find(|transport| {
                    self.config
                        .transport
                        .get_type(*transport)
                        .is_ok_and(|t| transport_type == t)
                })
                .cloned()
        } else {
            None
        };

        let validation_result: Result<
            (
                ValidatedProofResult,
                Option<EcosystemId>,
                DirectPostResponse,
            ),
            ProofServiceError,
        > = async {
            let (mut proof_result, response) = self
                .proof_validator
                .validate_submission(
                    unpacked_request,
                    &proof,
                    interaction_data,
                    protocol_type,
                    transport_type,
                )
                .await?;

            let ecosystems = {
                let artifacts = proof_result
                    .proved_credentials
                    .iter()
                    .map(|proved_credential| ProtocolArtifact::VerifierSubmission {
                        credential_id: proved_credential.common.id,
                        claims: Cow::Borrowed(&proved_credential.claims),
                        format: Cow::Borrowed(&proved_credential.format),
                        issuer_details: Cow::Borrowed(&proved_credential.issuer_details),
                        proof_id: proof.id,
                    })
                    .collect::<Vec<_>>();

                self.ecosystem_resolver
                    .resolve(interaction.id, &artifacts, None)
                    .await
                    .error_while("resolving ecosystems")?
            };

            for (proved_credential, ecosystem) in proof_result
                .proved_credentials
                .iter_mut()
                .zip(ecosystems.per_credential)
            {
                proved_credential.common.ecosystem = ecosystem;
            }

            Ok((proof_result, ecosystems.ecosystem, response))
        }
        .await;

        match validation_result {
            Ok((accept_proof_result, ecosystem, response)) => {
                persist_accepted_proof(
                    &proof,
                    accept_proof_result,
                    &proof_schema.organisation,
                    proof_blob_id,
                    Some(ecosystem),
                    update_transport,
                    &*self.proof_repository,
                    &*self.credential_repository,
                    &*self.transaction_manager,
                    &*self.identifier_creator,
                )
                .await
                .error_while("persisting accepted proof")?;

                Ok(response)
            }
            Err(err) => {
                tracing::info!(%err, "Proof validation failed");
                mark_proof_as_failed(
                    &proof.id,
                    Some(proof_blob_id),
                    (&err).into(),
                    &*self.transaction_manager,
                    &*self.proof_repository,
                )
                .await;
                Err(err)
            }
        }
    }
}
