pub mod dto;
pub mod error;
pub mod mapper;
pub mod service;
pub(crate) mod validator;

use std::sync::Arc;

use crate::config::core_config;
use crate::proto::credential_schema::importer::CredentialSchemaImporter;
use crate::proto::credential_schema::parser::CredentialSchemaImportParser;
use crate::proto::session_provider::SessionProvider;
use crate::provider::credential_formatter::provider::CredentialFormatterProvider;
use crate::provider::ecosystem::directory::EcosystemDirectory;
use crate::provider::revocation::provider::RevocationMethodProvider;
use crate::repository::credential_repository::CredentialRepository;
use crate::repository::credential_schema_repository::CredentialSchemaRepository;
use crate::repository::history_repository::HistoryRepository;
use crate::repository::organisation_repository::OrganisationRepository;
use crate::repository::remote_entity_cache_repository::RemoteEntityCacheRepository;

pub struct CredentialSchemaService {
    credential_schema_repository: Arc<dyn CredentialSchemaRepository>,
    credential_repository: Arc<dyn CredentialRepository>,
    history_repository: Arc<dyn HistoryRepository>,
    organisation_repository: Arc<dyn OrganisationRepository>,
    remote_entity_cache_repository: Arc<dyn RemoteEntityCacheRepository>,
    formatter_provider: Arc<dyn CredentialFormatterProvider>,
    revocation_method_provider: Arc<dyn RevocationMethodProvider>,
    config: Arc<core_config::CoreConfig>,
    core_base_url: Option<String>,
    session_provider: Arc<dyn SessionProvider>,
    import_parser: Arc<dyn CredentialSchemaImportParser>,
    importer_proto: Arc<dyn CredentialSchemaImporter>,
    ecosystem_provider: Arc<dyn EcosystemDirectory>,
}

impl CredentialSchemaService {
    #[expect(clippy::too_many_arguments)]
    pub(crate) fn new(
        core_base_url: Option<String>,
        repository: Arc<dyn CredentialSchemaRepository>,
        credential_repository: Arc<dyn CredentialRepository>,
        history_repository: Arc<dyn HistoryRepository>,
        organisation_repository: Arc<dyn OrganisationRepository>,
        remote_entity_cache_repository: Arc<dyn RemoteEntityCacheRepository>,
        formatter_provider: Arc<dyn CredentialFormatterProvider>,
        revocation_method_provider: Arc<dyn RevocationMethodProvider>,
        config: Arc<core_config::CoreConfig>,
        session_provider: Arc<dyn SessionProvider>,
        credential_schema_import_parser: Arc<dyn CredentialSchemaImportParser>,
        credential_schema_importer: Arc<dyn CredentialSchemaImporter>,
        ecosystem_provider: Arc<dyn EcosystemDirectory>,
    ) -> Self {
        Self {
            credential_schema_repository: repository,
            credential_repository,
            history_repository,
            organisation_repository,
            remote_entity_cache_repository,
            formatter_provider,
            revocation_method_provider,
            config,
            core_base_url,
            session_provider,
            import_parser: credential_schema_import_parser,
            importer_proto: credential_schema_importer,
            ecosystem_provider,
        }
    }
}

#[cfg(test)]
mod test;
