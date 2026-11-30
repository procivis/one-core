use std::sync::Arc;

use crate::config::core_config::CoreConfig;
use crate::provider::credential_formatter::provider::CredentialFormatterProvider;
use crate::repository::backup_repository::BackupRepository;
use crate::repository::credential_repository::CredentialRepository;
use crate::repository::history_repository::HistoryRepository;
use crate::repository::identifier_repository::IdentifierRepository;
use crate::repository::organisation_repository::OrganisationRepository;

pub mod dto;
pub mod error;
mod mapper;
pub mod service;
mod utils;

#[derive(Clone)]
pub struct BackupService {
    backup_repository: Arc<dyn BackupRepository>,
    history_repository: Arc<dyn HistoryRepository>,
    organisation_repository: Arc<dyn OrganisationRepository>,
    credential_repository: Arc<dyn CredentialRepository>,
    identifier_repository: Arc<dyn IdentifierRepository>,
    formatter_provider: Arc<dyn CredentialFormatterProvider>,
    config: Arc<CoreConfig>,
}

impl BackupService {
    pub fn new(
        backup_repository: Arc<dyn BackupRepository>,
        history_repository: Arc<dyn HistoryRepository>,
        organisation_repository: Arc<dyn OrganisationRepository>,
        credential_repository: Arc<dyn CredentialRepository>,
        identifier_repository: Arc<dyn IdentifierRepository>,
        formatter_provider: Arc<dyn CredentialFormatterProvider>,
        config: Arc<CoreConfig>,
    ) -> Self {
        Self {
            backup_repository,
            history_repository,
            organisation_repository,
            config,
            credential_repository,
            identifier_repository,
            formatter_provider,
        }
    }
}

#[cfg(test)]
mod test;
