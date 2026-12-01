use std::collections::BTreeMap;
use std::sync::Arc;

use futures::FutureExt;
use one_crypto::encryption::EncryptionError;
use shared_types::{CredentialId, CredentialSchemaId, RevocationMethodId};
use time::OffsetDateTime;

use crate::config::core_config::{BlobStorageType, CoreConfig, FormatType};
use crate::error::{
    ContextWithErrorCode, ErrorCode, ErrorCodeMixin, ErrorCodeMixinExt, NestedError,
};
use crate::model::credential::{
    Credential, CredentialFilterValue, CredentialRole, CredentialStateEnum, CredentialStateReason,
    CredentialType, CredentialView, HolderCredentialData, UpdateCredentialRequest,
};
use crate::model::credential_schema::CredentialSchema;
use crate::model::identifier::{Identifier, IdentifierData};
use crate::model::interaction::Interaction;
use crate::model::list_filter::ListFilterValue;
use crate::model::list_query::ListQuery;
use crate::model::relation::Related;
use crate::model::revocation_list::UpdateRevocationListEntryId;
use crate::proto::credential_validity_manager::dto::ChangeCredentialState;
use crate::proto::session_provider::SessionProvider;
use crate::proto::transaction_manager::TransactionManager;
use crate::provider::blob_storage::provider::BlobStorageProvider;
use crate::provider::credential_formatter::CredentialFormatter;
use crate::provider::credential_formatter::model::{
    CertificateDetails, DetailCredential, IdentifierDetails,
};
use crate::provider::credential_formatter::provider::CredentialFormatterProvider;
use crate::provider::issuance_protocol::deserialize_interaction_data;
use crate::provider::issuance_protocol::openid4vci_final1_0::model::HolderInteractionData;
use crate::provider::issuance_protocol::provider::IssuanceProtocolProvider;
use crate::provider::revocation::error::RevocationError;
use crate::provider::revocation::mapper::revocation_state_from_credential_state;
use crate::provider::revocation::model::RevocationState;
use crate::provider::revocation::provider::RevocationMethodProvider;
use crate::repository::credential_repository::CredentialRepository;
use crate::service::error::EntityNotFoundError;
use crate::validator::{
    throw_if_credential_schema_not_in_session_org, throw_if_org_id_not_matching_session,
};

pub mod dto;
mod mapper;
mod mdoc;
#[cfg(test)]
mod test;

#[cfg_attr(any(test, feature = "mock"), mockall::automock)]
#[async_trait::async_trait]
pub trait CredentialValidityManager: Send + Sync {
    async fn change_credential_state(
        &self,
        credential_id: &CredentialId,
        change_credential_state: ChangeCredentialState,
        state_reason: Option<CredentialStateReason>,
    ) -> Result<(), Error>;

    async fn check_holder_credential_validity(
        &self,
        credential_id: CredentialId,
        force_refresh: bool,
    ) -> Result<CredentialValidityCheckResult, Error>;
}

#[derive(Clone, Debug)]
pub struct CredentialValidityCheckResult {
    pub credential_id: CredentialId,
    pub status: CredentialStateEnum,
    pub success: bool,
    pub reason: Option<String>,
}

#[derive(Debug, thiserror::Error)]
#[expect(clippy::enum_variant_names)]
pub enum Error {
    #[error("Mapping error: `{0}`")]
    MappingError(String),
    #[error("Json error: {0}")]
    JsonError(#[from] serde_json::Error),
    #[error("No revocation method configured on credential schema {0}")]
    NoRevocationMethod(CredentialSchemaId),
    #[error("Suspension not supported by revocation method `{revocation_method}`")]
    SuspensionNotSupported { revocation_method: String },
    #[error(
        "Invalid credential state transition from state `{current_state}` to `{target_state}` for type `{current_type}`"
    )]
    InvalidCredentialStateTransition {
        current_state: CredentialStateEnum,
        target_state: CredentialStateEnum,
        current_type: CredentialType,
    },
    #[error("Incompatible issuer identifier")]
    IncompatibleIssuerIdentifier,
    #[error("Invalid credential role `{role}`, credential id: {credential_id}")]
    InvalidCredentialRole {
        role: CredentialRole,
        credential_id: CredentialId,
    },
    #[error("Invalid credential type: {0}")]
    InvalidCredentialType(CredentialType),
    #[error("Encryption error: {0}")]
    EncryptionError(#[from] EncryptionError),
    #[error(transparent)]
    Nested(#[from] NestedError),
}

impl ErrorCodeMixin for Error {
    fn error_code(&self) -> ErrorCode {
        match self {
            Self::MappingError(_) => ErrorCode::BR_0047,
            Self::JsonError(_) => ErrorCode::BR_0189,
            Self::NoRevocationMethod(_) => ErrorCode::BR_0098,
            Self::SuspensionNotSupported { .. } => ErrorCode::BR_0162,
            Self::InvalidCredentialStateTransition { .. } => ErrorCode::BR_0366,
            Self::IncompatibleIssuerIdentifier => ErrorCode::BR_0218,
            Self::InvalidCredentialRole { .. } => ErrorCode::BR_0197,
            Self::InvalidCredentialType(_) => ErrorCode::BR_0442,
            Self::EncryptionError(_) => ErrorCode::BR_0368,
            Self::Nested(nested_error) => nested_error.error_code(),
        }
    }
}

pub struct CredentialValidityManagerImpl {
    credential_repository: Arc<dyn CredentialRepository>,
    issuance_protocol_provider: Arc<dyn IssuanceProtocolProvider>,
    revocation_method_provider: Arc<dyn RevocationMethodProvider>,
    formatter_provider: Arc<dyn CredentialFormatterProvider>,
    blob_storage_provider: Arc<dyn BlobStorageProvider>,
    session_provider: Arc<dyn SessionProvider>,
    tx_manager: Arc<dyn TransactionManager>,
    config: Arc<CoreConfig>,
}

impl CredentialValidityManagerImpl {
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        credential_repository: Arc<dyn CredentialRepository>,
        issuance_protocol_provider: Arc<dyn IssuanceProtocolProvider>,
        revocation_method_provider: Arc<dyn RevocationMethodProvider>,
        formatter_provider: Arc<dyn CredentialFormatterProvider>,
        blob_storage_provider: Arc<dyn BlobStorageProvider>,
        session_provider: Arc<dyn SessionProvider>,
        tx_manager: Arc<dyn TransactionManager>,
        config: Arc<CoreConfig>,
    ) -> Self {
        Self {
            credential_repository,
            issuance_protocol_provider,
            revocation_method_provider,
            formatter_provider,
            blob_storage_provider,
            session_provider,
            tx_manager,
            config,
        }
    }

    /// Moves `credential` to the requested state and brings its batch items along.
    ///
    /// Items follow it, except those that cannot:
    /// items in a terminal state (`Revoked`, `Expired`, ...) or not issued yet
    /// (`Created`, `Pending`, `Offered`) keep the state they have.
    async fn apply_state_change(
        &self,
        credential: Credential,
        credential_schema: CredentialSchema,
        change: ChangeCredentialState,
        state_reason: Option<&CredentialStateReason>,
    ) -> Result<(), Error> {
        let target_state = CredentialStateEnum::from(change);
        // a batch parent can already have the target state, with only its items left to follow
        let state_changes = credential.common().state != target_state;

        let revocation_state = match change.revocation_state() {
            // `Expiring` is a flag on the batch parent alone - a batch item can never hold that
            // state, so raising the flag leaves the items untouched
            None => {
                if state_changes {
                    self.set_credential_state(credential.common().id, target_state, state_reason)
                        .await?;
                }
                return Ok(());
            }
            // ... and clearing it again is parent-only for the same reason: the items were never
            // marked when it was raised, so there is nothing to restore on them
            Some(RevocationState::Valid)
                if credential.common().state == CredentialStateEnum::Expiring =>
            {
                return self
                    .set_credential_state(credential.common().id, target_state, state_reason)
                    .await;
            }
            Some(revocation_state) => revocation_state,
        };

        match &credential {
            Credential::IssuerSingle { .. }
            | Credential::HolderSingle { .. }
            | Credential::Verifier { .. } => {
                self.change_revocation_state(
                    &credential,
                    &credential_schema,
                    revocation_state,
                    state_reason,
                )
                .await?;
            }
            Credential::IssuerBatchItem { parent, .. }
            | Credential::HolderBatchItem { parent, .. } => {
                let parent = parent.as_ref().await?;
                // `None` when the parent carries a state with no revocation equivalent -
                // `Expiring` (a deliberate flag, cleared only by an explicit transition back to
                // `Accepted`) or the terminal `Expired`. Those aren't aggregations of the items'
                // revocation states, so the parent is left untouched instead of being recomputed
                // from them.
                let parent_status = revocation_state_from_credential_state(parent.common().state);

                self.tx_manager
                    .tx(async {
                        self.change_revocation_state(
                            &credential,
                            &credential_schema,
                            revocation_state,
                            state_reason,
                        )
                        .await?;

                        // update parent state if needed
                        if parent_status.is_some_and(|status| status != revocation_state) {
                            let batch_items = self.batch_items(parent.common().id).await?;

                            self.update_batch_parent_state(
                                &parent,
                                &item_revocation_states(&batch_items),
                            )
                            .await?;
                        }

                        Ok::<_, Error>(())
                    }
                    .boxed())
                    .await
                    .error_while("changing batch item state")??;
            }
            Credential::IssuerBatchParent { .. } | Credential::HolderBatchParent { .. } => {
                // the items follow the parent, as far as they still can; terminal items
                // (`Revoked`, `Expired`, ...) and items that are not issued yet keep the state they
                // have.
                let batch_items_to_update: Vec<_> = self
                    .batch_items(credential.common().id)
                    .await?
                    .into_iter()
                    .filter(|batch_item| {
                        can_follow_parent(batch_item.common().state)
                            && batch_item.common().state != target_state
                    })
                    .collect();

                self.tx_manager
                    .tx(async {
                        let mut all_items_not_supported = true;
                        let mut items_error = None;
                        // Items that do not support the state are skipped (the error is kept in
                        // case no item supports it), any other error fails the whole batch
                        let mut skip_unsupported = |err: Error, item_ids: &[CredentialId]| {
                            if !is_unsupported_revocation_state(&err) {
                                tracing::info!(%err, "Updating batch items ({item_ids:?}) state failed");
                                return Err(err);
                            }
                            tracing::debug!(%err, "Batch items ({item_ids:?}) do not support revocation state {revocation_state}");
                            items_error = Some(err);
                            Ok(())
                        };

                        // One revocation method call per method, in method order: each call locks
                        // its lists (in id order) until the transaction ends, so concurrent bulk
                        // changes lock lists in the same global order and cannot deadlock.
                        let mut items_per_revocation_method: BTreeMap<
                            RevocationMethodId,
                            Vec<CredentialId>,
                        > = BTreeMap::new();
                        for batch_item in &batch_items_to_update {
                            match self
                                .revocation_method_id(
                                    batch_item,
                                    &credential_schema,
                                    &revocation_state,
                                )
                                .await
                            {
                                Ok(revocation_method_id) => items_per_revocation_method
                                    .entry(revocation_method_id)
                                    .or_default()
                                    .push(batch_item.common().id),
                                Err(err) => skip_unsupported(err, &[batch_item.common().id])?,
                            }
                        }

                        for (revocation_method_id, batch_item_ids) in items_per_revocation_method {
                            match self
                                .publish_revocation_state(
                                    &revocation_method_id,
                                    &batch_item_ids,
                                    revocation_state,
                                    // the reason belongs to the patched credential, the parent
                                    None,
                                )
                                .await
                            {
                                Ok(_) => all_items_not_supported = false,
                                Err(err) => skip_unsupported(err, &batch_item_ids)?,
                            }
                        }

                        if all_items_not_supported && let Some(items_error) = items_error {
                            tracing::info!("No batch item supports revocation state {revocation_state}");
                            return Err(items_error.error_while("changing batch items state").into());
                        }

                        // batch parent not linked directly with any technical credential, only update state
                        if state_changes {
                            self.update_credential_state(
                                credential.common().id,
                                revocation_state,
                                state_reason,
                            )
                            .await?;
                        }

                        Ok::<_, Error>(())
                    }
                    .boxed())
                    .await
                    .error_while("changing batch parent state")??;
            }
        };

        Ok(())
    }

    /// Non-deleted items of a batch parent.
    async fn batch_items(&self, parent_id: CredentialId) -> Result<Vec<Credential>, Error> {
        Ok(self
            .credential_repository
            .get_credential_list(ListQuery {
                include_count: false,
                filtering: Some(
                    CredentialFilterValue::ParentCredential(parent_id).condition()
                        & CredentialFilterValue::Deleted(false),
                ),
                ..Default::default()
            })
            .await
            .error_while("getting batch items")?
            .values)
    }

    /// Writes the credential's state without publishing anything to a revocation method - used
    /// for the batch-parent-only `Expiring` flag, which no revocation list can express.
    async fn set_credential_state(
        &self,
        credential_id: CredentialId,
        state: CredentialStateEnum,
        state_reason: Option<&CredentialStateReason>,
    ) -> Result<(), Error> {
        self.credential_repository
            .update_credential(
                credential_id,
                UpdateCredentialRequest {
                    state: Some(state),
                    state_reason: state_reason.cloned(),
                    ..Default::default()
                },
            )
            .await
            .error_while("updating credential")?;
        Ok(())
    }

    async fn change_revocation_state(
        &self,
        credential: &Credential,
        credential_schema: &CredentialSchema,
        revocation_state: RevocationState,
        state_reason: Option<&CredentialStateReason>,
    ) -> Result<(), Error> {
        let revocation_method_id = self
            .revocation_method_id(credential, credential_schema, &revocation_state)
            .await?;
        self.publish_revocation_state(
            &revocation_method_id,
            &[credential.issuer_credential()?.common.id],
            revocation_state,
            state_reason,
        )
        .await
    }

    /// The revocation method of an issued credential, if it supports `revocation_state`
    async fn revocation_method_id(
        &self,
        credential: &Credential,
        credential_schema: &CredentialSchema,
        revocation_state: &RevocationState,
    ) -> Result<RevocationMethodId, Error> {
        let issuer = credential.issuer_credential()?;
        let format = issuer.data.format.as_ref().await?;
        let formatter = self
            .formatter_provider
            .get_credential_formatter(&format.format)?;

        let revocation_method_id = credential_schema
            .revocation_method_id(formatter.as_ref())
            .ok_or(Error::NoRevocationMethod(credential_schema.id))?;
        verify_suspension_support(credential_schema, revocation_method_id, revocation_state)?;
        Ok(revocation_method_id.to_owned())
    }

    /// Publishes the state of the given issued credentials, all using `revocation_method_id`, in
    /// a single revocation method call, and stores it on the credentials
    async fn publish_revocation_state(
        &self,
        revocation_method_id: &RevocationMethodId,
        credential_ids: &[CredentialId],
        revocation_state: RevocationState,
        state_reason: Option<&CredentialStateReason>,
    ) -> Result<(), Error> {
        let revocation_method = self
            .revocation_method_provider
            .get_revocation_method(revocation_method_id)?;

        revocation_method
            .set_entries_state(
                credential_ids
                    .iter()
                    .copied()
                    .map(UpdateRevocationListEntryId::Credential)
                    .collect(),
                revocation_state.to_owned(),
            )
            .await
            .error_while("marking credential status")?;

        for credential_id in credential_ids {
            self.update_credential_state(*credential_id, revocation_state, state_reason)
                .await?;
        }

        Ok(())
    }

    async fn update_credential_state(
        &self,
        credential_id: CredentialId,
        revocation_state: RevocationState,
        state_reason: Option<&CredentialStateReason>,
    ) -> Result<(), Error> {
        self.credential_repository
            .update_credential(
                credential_id,
                UpdateCredentialRequest {
                    state: Some(revocation_state.into()),
                    state_reason: state_reason.cloned(),
                    ..Default::default()
                },
            )
            .await
            .error_while("updating credential")?;
        Ok(())
    }

    async fn check_holder_single_validity(
        &self,
        credential: &Credential,
        force_refresh: bool,
    ) -> Result<CredentialValidityCheckResult, Error> {
        if let Some(result) = check_invalid_or_terminal_state(credential) {
            return Ok(result);
        }

        let holder = credential.holder()?;
        let schema = holder.common.schema.as_ref().await?;
        let format = holder.data.format.as_ref().await?;
        let format_type = self
            .config
            .format
            .get_fields(&format.format)
            .error_while("getting credential format type")?
            .r#type;
        let result = self
            .check_status_for_single_credential(credential, &schema, force_refresh)
            .await?;

        // For single MDOC credentials we also update the MSO, if possible.
        if result.success
            && result.status == CredentialStateEnum::Accepted
            && format_type == FormatType::Mdoc
        {
            return self
                .update_single_mdoc(&holder, &schema, force_refresh)
                .await;
        }
        Ok(result)
    }

    async fn check_holder_batch_parent_validity(
        &self,
        credential: &Credential,
        force_refresh: bool,
    ) -> Result<CredentialValidityCheckResult, Error> {
        if let Some(result) = check_invalid_or_terminal_state(credential) {
            return Ok(result);
        }

        let common = credential.common();
        let schema = common.schema.as_ref().await?;
        let batch_items = self.batch_items(common.id).await?;
        if batch_items.is_empty() {
            return Ok(CredentialValidityCheckResult {
                credential_id: common.id,
                status: common.state,
                success: false,
                reason: Some("No batch items found".to_owned()),
            });
        }

        let mut item_states = vec![];
        for batch_item in batch_items {
            let batch_item = self
                .credential_repository
                .get_credential(&batch_item.common().id)
                .await
                .error_while("getting batch item")?;
            let result = self
                .check_status_for_single_credential(&batch_item, &schema, force_refresh)
                .await?;
            if !result.success {
                return Ok(CredentialValidityCheckResult {
                    credential_id: common.id,
                    status: common.state,
                    ..result
                });
            }

            if result.status != CredentialStateEnum::Expired {
                item_states.push(
                    revocation_state_from_credential_state(result.status)
                        .ok_or_else(|| {
                            RevocationError::MappingError(format!(
                                "Invalid credential state: {}",
                                result.status
                            ))
                        })
                        .error_while("parsing status")?,
                );
            }
        }

        let interaction = match &common.interaction {
            Some(interaction) => Some(interaction.as_ref().await?.to_owned()),
            None => None,
        };
        let status = self
            .finalize_batch_parent_state(credential, interaction.as_ref(), &item_states)
            .await?;
        Ok(CredentialValidityCheckResult {
            credential_id: common.id,
            status,
            success: true,
            reason: None,
        })
    }

    async fn check_holder_batch_item_validity(
        &self,
        credential: &Credential,
        parent: &Related<Credential>,
        force_refresh: bool,
    ) -> Result<CredentialValidityCheckResult, Error> {
        if let Some(result) = check_invalid_or_terminal_state(credential) {
            return Ok(result);
        }

        let common = credential.common();
        let schema = common.schema.as_ref().await?;
        let result = self
            .check_status_for_single_credential(credential, &schema, force_refresh)
            .await?;
        if result.success {
            let parent = parent.as_ref().await?;
            if matches!(
                *parent,
                Credential::IssuerBatchParent { .. } | Credential::HolderBatchParent { .. }
            ) {
                let batch_items = self.batch_items(parent.common().id).await?;
                let item_states = item_revocation_states(&batch_items);
                let interaction = match &common.interaction {
                    Some(interaction) => Some(interaction.as_ref().await?.to_owned()),
                    None => None,
                };
                self.finalize_batch_parent_state(&parent, interaction.as_ref(), &item_states)
                    .await?;
            }
        }
        Ok(result)
    }

    async fn check_status_for_single_credential(
        &self,
        credential: &Credential,
        credential_schema: &CredentialSchema,
        force_refresh: bool,
    ) -> Result<CredentialValidityCheckResult, Error> {
        if let Some(result) = check_invalid_or_terminal_state(credential) {
            return Ok(result);
        }

        let holder = credential.holder()?;
        let common = holder.common;
        if common
            .expires_at
            .is_some_and(|expires_at| expires_at < crate::clock::now_utc())
        {
            self.credential_repository
                .update_credential(
                    common.id,
                    UpdateCredentialRequest {
                        state: Some(CredentialStateEnum::Expired),
                        ..Default::default()
                    },
                )
                .await
                .error_while("updating credential")?;

            return Ok(CredentialValidityCheckResult {
                credential_id: common.id,
                status: CredentialStateEnum::Expired,
                success: true,
                reason: None,
            });
        }

        let (formatter, detail_credential) = self
            .extract_holder_credential(&holder, credential_schema)
            .await?;

        let Some(credential_status) = detail_credential.status else {
            // no credential status -> credential is irrevocable
            return Ok(CredentialValidityCheckResult {
                credential_id: common.id,
                status: CredentialStateEnum::Accepted,
                success: true,
                reason: None,
            });
        };

        let current_state = common.state;
        let revocation_method = match credential_schema.revocation_method_id(formatter.as_ref()) {
            Some(method_id) => self
                .revocation_method_provider
                .get_revocation_method(method_id)?,
            None => {
                return Ok(CredentialValidityCheckResult {
                    credential_id: common.id,
                    status: current_state,
                    success: false,
                    reason: Some("No revocation method specified for credential".to_owned()),
                });
            }
        };

        let issuer_identifier = holder.data.issuer.identifier.as_ref().await?;
        let issuer = issuer_details(&issuer_identifier).await?;

        let detected_state = match revocation_method
            .check_credential_revocation_status(&credential_status, &issuer, force_refresh)
            .await
        {
            Err(error) => {
                return Ok(CredentialValidityCheckResult {
                    credential_id: common.id,
                    status: current_state,
                    success: false,
                    reason: Some(error.to_string()),
                });
            }
            Ok(state) => state.into(),
        };

        // update local credential state if change detected
        if current_state != detected_state {
            self.credential_repository
                .update_credential(
                    common.id,
                    UpdateCredentialRequest {
                        state: Some(detected_state),
                        ..Default::default()
                    },
                )
                .await
                .error_while("updating credential")?;
        }

        Ok(CredentialValidityCheckResult {
            credential_id: common.id,
            status: detected_state,
            success: true,
            reason: None,
        })
    }

    async fn extract_holder_credential(
        &self,
        holder: &CredentialView<'_, HolderCredentialData>,
        schema: &CredentialSchema,
    ) -> Result<(Arc<dyn CredentialFormatter>, DetailCredential), Error> {
        let credential_blob_id = holder
            .data
            .credential_blob_id
            .ok_or_else(|| Error::MappingError("no credential blob_id".to_string()))?;
        let blob_storage = self
            .blob_storage_provider
            .get_blob_storage(BlobStorageType::Db)?;
        let blob = blob_storage
            .get(&credential_blob_id)
            .await
            .error_while("getting credential blob")?
            .ok_or_else(|| Error::MappingError("credential blob is None".to_string()))?;
        let credential_str = String::from_utf8(blob.value)
            .map_err(|e| Error::MappingError(e.to_string()))?
            .into();
        let format = holder
            .data
            .format
            .as_ref()
            .await
            .error_while("getting format")?;
        let formatter = self
            .formatter_provider
            .get_credential_formatter(&format.format)?;
        let detail = formatter
            .extract_credentials_unverified(&credential_str, Some(schema))
            .await
            .error_while("extracting credential")?;
        Ok((formatter, detail))
    }

    async fn update_batch_parent_state(
        &self,
        credential: &Credential,
        item_states: &[RevocationState],
    ) -> Result<(), Error> {
        if item_states.is_empty() {
            tracing::warn!("Empty batch parent");
            return Ok(());
        }

        // a parent whose state has no revocation equivalent (`Expiring`, `Expired`) is not an
        // aggregation of its items - see `apply_state_change`
        if revocation_state_from_credential_state(credential.common().state).is_none() {
            return Ok(());
        }

        let best_state = get_best_state(item_states);

        // update parent credential state if change detected (use the best state among the items)
        if credential.common().state != best_state.into() {
            self.credential_repository
                .update_credential(
                    credential.common().id,
                    UpdateCredentialRequest {
                        state: Some(best_state.into()),
                        ..Default::default()
                    },
                )
                .await
                .error_while("updating batch parent credential")?;
        }

        Ok(())
    }

    /// Aggregates per-item states into the batch parent's state. A batch parent is only ever
    /// EXPIRED once its own business-level `expires_at` has passed, or sooner if the shared
    /// OAuth refresh token has already expired - `expires_at` is authoritative regardless of
    /// item states, and a still-valid refresh token past `expires_at` does not keep the batch
    /// alive. Otherwise, the parent's state is the best-state aggregation among its items.
    async fn finalize_batch_parent_state(
        &self,
        parent: &Credential,
        interaction: Option<&Interaction>,
        item_revocation_states: &[RevocationState],
    ) -> Result<CredentialStateEnum, Error> {
        if is_batch_parent_expired(parent, interaction, crate::clock::now_utc())? {
            if !parent.common().state.is_terminal() {
                self.credential_repository
                    .update_credential(
                        parent.common().id,
                        UpdateCredentialRequest {
                            state: Some(CredentialStateEnum::Expired),
                            ..Default::default()
                        },
                    )
                    .await
                    .error_while("updating batch parent credential")?;
            }
            return Ok(CredentialStateEnum::Expired);
        }

        // `Expiring` is a deliberate flag on the parent, not an aggregation of its items - it is
        // only ever cleared by an explicit transition back to `Accepted`
        if parent.common().state == CredentialStateEnum::Expiring {
            return Ok(parent.common().state);
        }

        if item_revocation_states.is_empty() {
            return Ok(parent.common().state);
        }

        self.update_batch_parent_state(parent, item_revocation_states)
            .await?;
        Ok(get_best_state(item_revocation_states).into())
    }
}

pub(crate) fn is_batch_parent_expired(
    parent: &Credential,
    interaction: Option<&Interaction>,
    now: OffsetDateTime,
) -> Result<bool, Error> {
    if parent
        .common()
        .expires_at
        .is_some_and(|expires_at| expires_at < now)
    {
        return Ok(true);
    }
    let Some(interaction) = interaction else {
        return Ok(false);
    };
    let refresh_token_expires_at = match parent.role() {
        CredentialRole::Holder => {
            let data: HolderInteractionData =
                deserialize_interaction_data(interaction.data.as_ref())
                    .error_while("parsing holder interaction data")?;
            data.state.tokens.refresh_token_expires_at
        }
        CredentialRole::Issuer => {
            let data: IssuerRefreshTokenInteractionData =
                deserialize_interaction_data(interaction.data.as_ref())
                    .error_while("parsing issuer interaction data")?;
            data.refresh_token_expires_at
        }
        CredentialRole::Verifier => None,
    };

    Ok(refresh_token_expires_at.is_some_and(|expires_at| expires_at < now))
}

/// Only the `refresh_token_expires_at` field is relevant here, so we deserialize into this
/// minimal shape instead of the full issuer interaction data, which carries fields not needed
/// here that older interactions may lack.
#[derive(serde::Deserialize)]
struct IssuerRefreshTokenInteractionData {
    #[serde(default, with = "time::serde::rfc3339::option")]
    refresh_token_expires_at: Option<OffsetDateTime>,
}

#[async_trait::async_trait]
impl CredentialValidityManager for CredentialValidityManagerImpl {
    async fn change_credential_state(
        &self,
        credential_id: &CredentialId,
        change_credential_state: ChangeCredentialState,
        state_reason: Option<CredentialStateReason>,
    ) -> Result<(), Error> {
        let credential = self
            .credential_repository
            .get_credential(credential_id)
            .await
            .error_while("getting credential")?;

        if credential.common().deleted_at.is_some() {
            return Err(EntityNotFoundError::Credential(*credential_id)
                .error_while("validating credential")
                .into());
        }
        if credential.role() != CredentialRole::Issuer {
            return Err(Error::InvalidCredentialRole {
                role: credential.role(),
                credential_id: credential.common().id,
            });
        }

        let credential_schema = credential.common().schema.as_ref().await?.clone();

        throw_if_org_id_not_matching_session(
            credential_schema.organisation.id_ref(),
            &*self.session_provider,
        )
        .error_while("verifying organisation")?;

        validate_transition(
            credential.common().state,
            credential.r#type(),
            change_credential_state,
        )?;

        // Re-applying the same state, including its suspension date, is a no-op.
        // Batch parents still need to bring any differing items into the requested state.
        if credential.common().state == CredentialStateEnum::from(change_credential_state)
            && !matches!(
                credential,
                Credential::IssuerBatchParent { .. } | Credential::HolderBatchParent { .. }
            )
        {
            return Ok(());
        }

        self.apply_state_change(
            credential,
            credential_schema,
            change_credential_state,
            state_reason.as_ref(),
        )
        .await
    }

    async fn check_holder_credential_validity(
        &self,
        credential_id: CredentialId,
        force_refresh: bool,
    ) -> Result<CredentialValidityCheckResult, Error> {
        let credential = self
            .credential_repository
            .get_credential(&credential_id)
            .await
            .error_while("getting credential")?;
        throw_if_credential_schema_not_in_session_org(&credential, &*self.session_provider)
            .await
            .error_while("verifying credential schema organisation")?;

        if credential.common().deleted_at.is_some() {
            return Err(EntityNotFoundError::Credential(credential_id)
                .error_while("validating credential")
                .into());
        }
        let result = match &credential {
            Credential::HolderSingle { .. } => {
                self.check_holder_single_validity(&credential, force_refresh)
                    .await
            }
            Credential::HolderBatchParent { .. } => {
                self.check_holder_batch_parent_validity(&credential, force_refresh)
                    .await
            }
            Credential::HolderBatchItem { parent, .. } => {
                self.check_holder_batch_item_validity(&credential, parent, force_refresh)
                    .await
            }
            other => Err(Error::InvalidCredentialRole {
                role: other.role(),
                credential_id,
            }),
        };

        Ok(match result {
            Ok(result) => result,
            Err(error) => {
                tracing::warn!(%error, "Validity check failure, credential: {credential_id}");
                CredentialValidityCheckResult {
                    credential_id,
                    status: credential.common().state,
                    success: false,
                    reason: Some(error.to_string()),
                }
            }
        })
    }
}

/// Errors for which a batch item is skipped: it has no revocation method, or the method does not
/// support the requested state
fn is_unsupported_revocation_state(err: &Error) -> bool {
    matches!(err.error_code(), ErrorCode::BR_0162 | ErrorCode::BR_0098)
}

fn verify_suspension_support(
    credential_schema: &CredentialSchema,
    revocation_method: &RevocationMethodId,
    revocation_state: &RevocationState,
) -> Result<(), Error> {
    if !credential_schema.allow_suspension
        && matches!(revocation_state, RevocationState::Suspended { .. })
    {
        return Err(Error::SuspensionNotSupported {
            revocation_method: revocation_method.to_string(),
        });
    }
    Ok(())
}

async fn issuer_details(issuer_identifier: &Identifier) -> Result<IdentifierDetails, Error> {
    Ok(match &issuer_identifier.data {
        IdentifierData::Did(issuer_did) => {
            let issuer_did = issuer_did.as_ref().await?;

            IdentifierDetails::Did(issuer_did.did.clone())
        }
        IdentifierData::Certificate(certificates) => {
            let certificate = certificates
                .as_ref()
                .await?
                .first()
                .ok_or(Error::MappingError(
                    "issuer certificate is missing".to_string(),
                ))?
                .to_owned();

            IdentifierDetails::Certificate(CertificateDetails {
                chain: certificate.chain,
                fingerprint: certificate.fingerprint,
                expiry: certificate.expiry_date,
                subject_common_name: None,
                x5_references: Default::default(),
            })
        }
        _ => {
            return Err(Error::IncompatibleIssuerIdentifier);
        }
    })
}

/// The state machine for issuer-driven state changes.
///
/// `Expiring` is not terminal: an expiring batch parent can still be suspended or revoked, and
/// re-applying a state a credential already has is accepted. Single credentials and batch items
/// skip unchanged states; batch parents still reconcile their items.
///
/// `Expired` is deliberately absent as both source and target: expiry is applied by the
/// lifecycle-check task and the holder validity check, which write the state directly.
fn validate_transition(
    current_state: CredentialStateEnum,
    current_type: CredentialType,
    change: ChangeCredentialState,
) -> Result<(), Error> {
    let valid = matches!(
        current_state,
        CredentialStateEnum::Accepted
            | CredentialStateEnum::Suspended { .. }
            | CredentialStateEnum::Expiring
    ) || (matches!(change, ChangeCredentialState::Revoked)
        && current_state == CredentialStateEnum::Revoked);
    if !valid {
        return Err(Error::InvalidCredentialStateTransition {
            current_state,
            target_state: change.into(),
            current_type,
        });
    }

    // checked after the states, so that an impossible transition is reported as such even on a
    // credential type that could never be flagged as expiring in the first place
    if matches!(change, ChangeCredentialState::Expiring)
        && current_type != CredentialType::BatchParent
    {
        return Err(Error::InvalidCredentialType(current_type));
    }

    Ok(())
}

/// Whether a batch item in this state can follow a state change made on its parent. Items in a
/// terminal state (`Revoked`, `Expired`, `Error`, ...) or not issued yet (`Created`, `Pending`,
/// `Offered`) keep the state they have.
fn can_follow_parent(item_state: CredentialStateEnum) -> bool {
    matches!(
        item_state,
        CredentialStateEnum::Accepted | CredentialStateEnum::Suspended { .. }
    )
}

/// Revocation states of the batch items that have one. Items in a state with no revocation
/// equivalent (`Expired`, `Created`, ...) take no part in the parent's aggregated state.
fn item_revocation_states(batch_items: &[Credential]) -> Vec<RevocationState> {
    batch_items
        .iter()
        .filter_map(|item| revocation_state_from_credential_state(item.common().state))
        .collect()
}

/// Give result if it can be determined based on the current state itself
fn check_invalid_or_terminal_state(
    credential: &Credential,
) -> Option<CredentialValidityCheckResult> {
    match credential.common().state {
        CredentialStateEnum::Accepted | CredentialStateEnum::Suspended { .. } => {
            // continue flow
            None
        }
        CredentialStateEnum::Revoked => {
            // credential already revoked, no need to check further
            Some(CredentialValidityCheckResult {
                credential_id: credential.common().id,
                status: CredentialStateEnum::Revoked,
                success: true,
                reason: None,
            })
        }
        CredentialStateEnum::Expired => {
            // credential already expired, no need to check further (refresh is not possible)
            Some(CredentialValidityCheckResult {
                credential_id: credential.common().id,
                status: CredentialStateEnum::Expired,
                success: true,
                reason: None,
            })
        }
        status => {
            // cannot check pending/offered credentials etc
            Some(CredentialValidityCheckResult {
                credential_id: credential.common().id,
                status,
                success: false,
                reason: Some(format!("Invalid credential state: {status}")),
            })
        }
    }
}

fn get_best_state(states: &[RevocationState]) -> RevocationState {
    let mut best_state = RevocationState::Revoked;

    for state in states {
        match state {
            RevocationState::Valid => {
                return RevocationState::Valid;
            }
            RevocationState::Suspended {
                suspend_end_date: parsed_suspend_end_date,
            } => {
                best_state = if let RevocationState::Suspended {
                    suspend_end_date: Some(current_best_suspend_end_date),
                } = best_state
                {
                    if let Some(parsed_suspend_end_date) = parsed_suspend_end_date {
                        RevocationState::Suspended {
                            suspend_end_date: Some(
                                current_best_suspend_end_date.min(*parsed_suspend_end_date),
                            ),
                        }
                    } else {
                        best_state
                    }
                } else {
                    *state
                };
            }
            RevocationState::Revoked => {
                // try next
            }
        };
    }

    best_state
}
