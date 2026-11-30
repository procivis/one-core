use std::collections::HashMap;

use serde_json::json;
use shared_types::{DidId, DidValue, KeyId};

use super::DidService;
use super::dto::{
    CreateDidRequestDTO, CreateDidRequestKeysDTO, DidFilterParamsDTO, DidPatchRequestDTO,
    DidResponseDTO, GetDidListResponseDTO,
};
use super::error::DidServiceError;
use super::mapper::{
    did_update_to_update_request, get_did_type, list_response_from_model,
    map_did_model_to_did_web_response, map_did_to_did_keys, response_from_did,
};
use super::validator::validate_deactivation_request;
use crate::config::core_config::{KeyAlgorithmType, KeyStorageConfig, KeyStorageType};
use crate::error::{ContextWithErrorCode, ErrorCodeMixinExt};
use crate::model::did::{RelatedKey, SortableDidColumn};
use crate::model::identifier::{IdentifierData, IdentifierState, UpdateIdentifierRequest};
use crate::model::key::{Key, KeyStorage};
use crate::model::organisation::Organisation;
use crate::model::relation::Related;
use crate::proto::identifier_creator::{
    CreateLocalIdentifierRequestParams, CreateLocalIdentifierRequestType,
};
use crate::provider::did_method::DidKeys;
use crate::provider::did_method::common::jwk_verification_method;
use crate::provider::did_method::dto::DidDocumentDTO;
use crate::provider::key_storage::provider::KeyProvider;
use crate::repository::error::DataLayerError;
use crate::service::common_dto::ListQueryDTO;
use crate::validator::throw_if_org_id_not_matching_session;

impl DidService {
    /// Returns did document for did:web
    ///
    /// # Arguments
    ///
    /// * `id` - Did uuid
    pub async fn get_did_web_document(
        &self,
        id: &DidId,
    ) -> Result<DidDocumentDTO, DidServiceError> {
        let did = self
            .did_repository
            .get_did(id, None)
            .await
            .map_err(|error| match error {
                DataLayerError::EntityNotFound { .. } => DidServiceError::NotFound(*id),
                error => error.error_while("getting did").into(),
            })?;

        if did.deleted_at.is_some() {
            return Err(DidServiceError::NotFound(*id));
        }

        if did.did.method() != "web" {
            return Err(DidServiceError::InvalidMethod {
                method: did.did_method,
            });
        }

        if did.deactivated {
            return Err(DidServiceError::Deactivated(did.id));
        }

        let mut grouped_key: HashMap<KeyId, RelatedKey> = HashMap::new();
        let keys = did.keys.as_ref().await?;
        for key in &keys {
            grouped_key.insert(key.key.id, key.to_owned());
        }
        map_did_model_to_did_web_response(
            &did,
            &keys,
            &grouped_key
                .into_iter()
                .map(|(key_id, key)| {
                    let key_type = key
                        .key
                        .key_algorithm_type()
                        .error_while("getting key algorithm")?;

                    let jwk = self
                        .key_algorithm_provider
                        .reconstruct_key(key_type, &key.key.public_key, None, None)
                        .error_while("reconstructing key")?
                        .public_key_as_jwk()
                        .error_while("creating JWK")?;
                    Ok((
                        key_id,
                        jwk_verification_method(did.verification_method_id(&key), &did.did, jwk)
                            .into(),
                    ))
                })
                .collect::<Result<HashMap<_, _>, DidServiceError>>()?,
        )
    }

    /// Returns did log for did:webvh(did:tdw)
    ///
    /// # Arguments
    ///
    /// * `id` - Did uuid
    pub async fn get_did_webvh_log(&self, id: &DidId) -> Result<String, DidServiceError> {
        let did = self
            .did_repository
            .get_did(id, None)
            .await
            .map_err(|error| match error {
                DataLayerError::EntityNotFound { .. } => DidServiceError::NotFound(*id),
                error => error.error_while("getting did").into(),
            })?;

        if did.deleted_at.is_some() {
            return Err(DidServiceError::NotFound(*id));
        }

        let Some(log) = did.log else {
            return Err(DidServiceError::InvalidMethod {
                method: did.did_method,
            });
        };
        Ok(log)
    }

    /// Returns details of a did
    ///
    /// # Arguments
    ///
    /// * `id` - Did uuid
    pub async fn get_did(&self, id: &DidId) -> Result<DidResponseDTO, DidServiceError> {
        let did = self
            .did_repository
            .get_did(id, None)
            .await
            .map_err(|error| match error {
                DataLayerError::EntityNotFound { .. } => DidServiceError::NotFound(*id),
                error => error.error_while("getting did").into(),
            })?;

        if did.deleted_at.is_some() {
            return Err(DidServiceError::NotFound(*id));
        }
        throw_if_org_id_not_matching_session(did.organisation.id_ref(), &*self.session_provider)
            .error_while("checking session")?;

        let did_type = get_did_type(&did, &*self.identifier_repository).await?;
        response_from_did(did, did_type).await
    }

    /// Returns list of dids according to query
    ///
    /// # Arguments
    ///
    /// * `query` - query parameters
    pub async fn get_did_list(
        &self,
        filter_params: ListQueryDTO<SortableDidColumn, DidFilterParamsDTO>,
    ) -> Result<GetDidListResponseDTO, DidServiceError> {
        throw_if_org_id_not_matching_session(
            &filter_params.filter.organisation_id,
            &*self.session_provider,
        )
        .error_while("checking session")?;
        let result = self
            .did_repository
            .get_did_list(filter_params.into())
            .await
            .and_then(|list| list.require_count())
            .error_while("getting dids")?;
        list_response_from_model(result, &*self.identifier_repository).await
    }

    /// Creates a new did with data provided in arguments
    ///
    /// # Arguments
    ///
    /// * `request` - did data
    pub async fn create_did(&self, request: CreateDidRequestDTO) -> Result<DidId, DidServiceError> {
        throw_if_org_id_not_matching_session(&request.organisation_id, &*self.session_provider)
            .error_while("checking session")?;
        let organisation = self
            .organisation_repository
            .get_organisation(&request.organisation_id)
            .await
            .error_while("getting organisation")?;

        if organisation.deactivated_at.is_some() {
            return Err(DidServiceError::OrganisationDeactivated(
                request.organisation_id,
            ));
        }

        let identifier = self
            .identifier_creator
            .create_local_identifier(
                CreateLocalIdentifierRequestParams {
                    name: request.name.to_owned(),
                    organisation_id: request.organisation_id,
                    now: crate::clock::now_utc(),
                    autogenerated: false,
                    logo: None,
                    translations: None,
                },
                CreateLocalIdentifierRequestType::Did(request),
            )
            .await
            .error_while("creating local did identifier")?;

        let IdentifierData::Did(did) = &identifier.data else {
            return Err(DidServiceError::MappingError("Did not found".to_string()));
        };
        let did = did.as_ref().await?;

        tracing::info!(
            "Created did `{}` ({}): did method `{}`",
            did.name,
            did.id,
            did.did_method
        );
        Ok(did.id)
    }

    pub async fn update_did(
        &self,
        id: &DidId,
        request: DidPatchRequestDTO,
    ) -> Result<(), DidServiceError> {
        let did = self
            .did_repository
            .get_did(id, None)
            .await
            .error_while("getting did")?;

        throw_if_org_id_not_matching_session(did.organisation.id_ref(), &*self.session_provider)
            .error_while("checking session")?;

        let did_method_key = &did.did_method;
        let (did_method, _) = self.did_method_provider.get_did_method(did_method_key)?;

        if let Some(deactivated) = request.deactivated {
            validate_deactivation_request(
                &did,
                did_method.as_ref(),
                deactivated,
                &*self.identifier_repository,
            )
            .await?;
            let keys = map_did_to_did_keys(&did).await?;
            let update = did_method
                .deactivate(did.id, keys, did.log)
                .await
                .error_while("deactivating DID")?;
            self.did_repository
                .update_did(&did.id, did_update_to_update_request(update))
                .await
                .error_while("updating did")?;

            let identifier = self
                .identifier_repository
                .get_from_did_id(did.id)
                .await
                .error_while("getting identifier")?
                .ok_or(DidServiceError::MappingError(
                    "No identifier for this did exists".to_string(),
                ))?;

            let new_state = if deactivated {
                IdentifierState::Deactivated
            } else {
                IdentifierState::Active
            };
            self.identifier_repository
                .update(
                    &identifier.id,
                    UpdateIdentifierRequest {
                        state: Some(new_state),
                        ..Default::default()
                    },
                )
                .await
                .error_while("updating identifier")?;

            // Success log is only written if update request was not empty
            tracing::info!(
                "Updated did `{}` ({}): new state `{:?}`",
                did.name,
                did.id,
                new_state
            );
        }
        Ok(())
    }

    pub async fn resolve_did(&self, did: &DidValue) -> Result<DidDocumentDTO, DidServiceError> {
        Ok(self
            .did_method_provider
            .resolve(did)
            .await
            .error_while("resolving DID")?
            .into())
    }
}

pub(crate) fn build_keys_request(
    request: &CreateDidRequestKeysDTO,
    keys: Vec<Key>,
) -> Result<DidKeys, DidServiceError> {
    let mut create_keys = DidKeys {
        authentication: vec![],
        assertion_method: vec![],
        key_agreement: vec![],
        capability_invocation: vec![],
        capability_delegation: vec![],
        update_keys: None,
    };

    for key in keys {
        let mut in_any = false;
        let key_id = key.id;
        if request.authentication.contains(&key_id) {
            create_keys.authentication.push(key.clone());
            in_any = true;
        }

        if request.assertion_method.contains(&key_id) {
            create_keys.assertion_method.push(key.clone());
            in_any = true;
        }

        if request.key_agreement.contains(&key_id) {
            create_keys.key_agreement.push(key.clone());
            in_any = true;
        }

        if request.capability_delegation.contains(&key_id) {
            create_keys.capability_delegation.push(key.clone());
            in_any = true;
        }

        if request.capability_invocation.contains(&key_id) {
            create_keys.capability_invocation.push(key);
            in_any = true;
        }

        if !in_any {
            return Err(DidServiceError::MissingKey(key_id));
        }
    }

    Ok(create_keys)
}

pub(crate) async fn generate_update_key(
    organisation: Related<Organisation>,
    update_key_type: KeyAlgorithmType,
    key_provider: &dyn KeyProvider,
    key_storage_config: &KeyStorageConfig,
) -> Result<Key, DidServiceError> {
    let key_storage_id = key_storage_config
        .get_enabled_key_by_type(KeyStorageType::Internal)
        .error_while("getting internal key storage")?;
    let key_storage = key_provider.get_key_storage(&key_storage_id)?;

    let key_id = KeyId::new();
    let key = key_storage
        .generate(key_id, update_key_type, json!({}))
        .await
        .error_while("generating key")?;
    let key = Key {
        id: key_id,
        created_date: crate::clock::now_utc(),
        last_modified: crate::clock::now_utc(),
        public_key: key.public_key,
        name: key_id.to_string(),
        storage: Some(KeyStorage {
            id: key_storage_id,
            key_reference: key.key_reference,
        }),
        key_type: update_key_type.to_string(),
        autogenerated: true,
        organisation,
    };

    Ok(key)
}
