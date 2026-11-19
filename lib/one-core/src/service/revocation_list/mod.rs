use std::sync::Arc;

use crate::config::core_config;
use crate::provider::blob_storage::provider::BlobStorageProvider;
use crate::provider::revocation::provider::RevocationMethodProvider;
use crate::repository::revocation_list_repository::RevocationListRepository;

pub mod dto;
pub mod error;
mod mapper;
pub mod service;

#[derive(Clone)]
pub struct RevocationListService {
    revocation_list_repository: Arc<dyn RevocationListRepository>,
    blob_storage_provider: Arc<dyn BlobStorageProvider>,
    revocation_method_provider: Arc<dyn RevocationMethodProvider>,
    config: Arc<core_config::CoreConfig>,
}

impl RevocationListService {
    pub(crate) fn new(
        revocation_list_repository: Arc<dyn RevocationListRepository>,
        blob_storage_provider: Arc<dyn BlobStorageProvider>,
        revocation_method_provider: Arc<dyn RevocationMethodProvider>,
        config: Arc<core_config::CoreConfig>,
    ) -> Self {
        Self {
            revocation_list_repository,
            blob_storage_provider,
            revocation_method_provider,
            config,
        }
    }
}

#[cfg(test)]
mod test;
