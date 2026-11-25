use std::str::FromStr;

use shared_types::{HistoryId, KeyId};
use standardized_types::jwk::PrivateJwk;

use super::KeyService;
use super::dto::{GetKeyListResponseDTO, KeyFilterParamsDTO, KeyRequestDTO};
use crate::config::core_config::KeyAlgorithmType;
use crate::error::{ContextWithErrorCode, ErrorCodeMixinExt};
use crate::model::history::{History, HistoryAction, HistoryEntityType, HistorySource};
use crate::model::key::SortableKeyColumn;
use crate::proto::session_provider::SessionExt;
use crate::repository::error::DataLayerError;
use crate::service::common_dto::ListQueryDTO;
use crate::service::error::ServiceError;
use crate::service::key::dto::{
    KeyGenerateCSRRequestDTO, KeyGenerateCSRResponseDTO, KeyResponseDTO,
};
use crate::service::key::error::KeyServiceError;
use crate::service::key::mapper::from_create_request;
use crate::service::key::validator::validate_generate_request;
use crate::util::logging::quoted_opt_provider;
use crate::validator::throw_if_org_id_not_matching_session;

impl KeyService {
    /// Returns details of a key
    ///
    /// # Arguments
    ///
    /// * `KeyId` - Id of an existing key
    pub async fn get_key(&self, key_id: &KeyId) -> Result<KeyResponseDTO, KeyServiceError> {
        let key = self
            .key_repository
            .get_key(key_id)
            .await
            .error_while("loading key")?;
        throw_if_org_id_not_matching_session(key.organisation.id_ref(), &*self.session_provider)
            .error_while("validating organisation")?;

        Ok(key.into())
    }

    /// Generates a new random key with data provided in arguments
    ///
    /// # Arguments
    ///
    /// * `request` - key data
    pub async fn create_key(&self, request: KeyRequestDTO) -> Result<KeyId, KeyServiceError> {
        throw_if_org_id_not_matching_session(&request.organisation_id, &*self.session_provider)
            .error_while("validating organisation")?;
        validate_generate_request(&request.key_type, &*self.key_algorithm_provider)?;

        let organisation = self
            .organisation_repository
            .get_organisation(&request.organisation_id)
            .await
            .error_while("loading organisation from repository")?;

        if organisation.deactivated_at.is_some() {
            return Err(KeyServiceError::OrganisationDeactivated(
                request.organisation_id,
            ));
        }

        let provider = self.key_provider.get_key_storage(&request.storage_type)?;

        let key_type = KeyAlgorithmType::from_str(&request.key_type)
            .map_err(|_| KeyServiceError::InvalidKeyAlgorithm(request.key_type.to_string()))?;

        if !provider.get_capabilities().algorithms.contains(&key_type) {
            return Err(KeyServiceError::UnsupportedKeyType { key_type });
        }
        let (request, jwk) = extract_jwk(request).error_while("extracting jwk")?;
        let key_id = KeyId::new();
        let key = match jwk {
            None => provider
                .generate(key_id, key_type, request.storage_params.clone())
                .await
                .error_while("generating key")?,
            Some(jwk) => provider
                .import(key_id, key_type, jwk)
                .await
                .error_while("importing key")?,
        };

        let key_entity = from_create_request(key_id, request, organisation, key);

        let uuid = self
            .key_repository
            .create_key(key_entity.to_owned())
            .await
            .map_err(|err| match err {
                DataLayerError::AlreadyExists(_) => KeyServiceError::KeyAlreadyExists,
                err => err.error_while("creating key").into(),
            })?;

        tracing::info!(
            "Created key `{}` ({uuid}): storage provider `{}`, algorithm `{}`",
            key_entity.name,
            quoted_opt_provider(&key_entity.storage.map(|s| s.id)),
            key_entity.key_type
        );
        Ok(uuid)
    }

    /// Returns list of keys according to query
    ///
    /// # Arguments
    ///
    /// * `filter_params` - query parameters
    pub async fn get_key_list(
        &self,
        filter_params: ListQueryDTO<SortableKeyColumn, KeyFilterParamsDTO>,
    ) -> Result<GetKeyListResponseDTO, KeyServiceError> {
        throw_if_org_id_not_matching_session(
            &filter_params.filter.organisation_id,
            &*self.session_provider,
        )
        .error_while("validating organisation")?;

        let result = self
            .key_repository
            .get_key_list(filter_params.into())
            .await
            .and_then(|list| list.require_count())
            .error_while("loading keys")?;

        Ok(result.into())
    }

    /// Returns x509 CSR of given key
    ///
    /// # Arguments
    ///
    /// * `KeyId` - Id of an existing key
    pub async fn generate_csr(
        &self,
        key_id: &KeyId,
        request: KeyGenerateCSRRequestDTO,
    ) -> Result<KeyGenerateCSRResponseDTO, KeyServiceError> {
        let key = self
            .key_repository
            .get_key(key_id)
            .await
            .error_while("loading key")?;
        throw_if_org_id_not_matching_session(key.organisation.id_ref(), &*self.session_provider)
            .error_while("validating organisation")?;

        let content = self
            .csr_creator
            .create_csr(key.clone(), request.into())
            .await
            .error_while("creating csr")?;

        tracing::info!("Created CSR for key `{}` ({})", key.name, key.id);

        let result = self
            .history_repository
            .create_history(History {
                id: HistoryId::new(),
                created_date: crate::clock::now_utc(),
                action: HistoryAction::CsrGenerated,
                name: key.name,
                source: HistorySource::Core,
                target: None,
                entity_id: Some(key.id.into()),
                entity_type: HistoryEntityType::Key,
                metadata: None,
                metadata_blob_id: None,
                organisation_id: Some(key.organisation.id()),
                user: self.session_provider.session().user(),
            })
            .await;

        if let Err(err) = result {
            tracing::warn!("failed to insert key history event: {err:?}");
        }

        Ok(KeyGenerateCSRResponseDTO { content })
    }
}

fn extract_jwk(
    mut request: KeyRequestDTO,
) -> Result<(KeyRequestDTO, Option<PrivateJwk>), ServiceError> {
    let Some(raw_jwk) = request
        .storage_params
        .as_object_mut()
        .and_then(|obj| obj.remove("jwk"))
    else {
        return Ok((request, None));
    };

    serde_json::from_value::<PrivateJwk>(raw_jwk)
        .map(|jwk| (request, Some(jwk)))
        .map_err(|err| ServiceError::MappingError(format!("failed to decode jwk: {err}")))
}
