//! Implementation of ISO mDL (ISO/IEC 18013-5:2021).
//! https://www.iso.org/standard/69084.html

use std::sync::Arc;

use futures::FutureExt;
use num_traits::ToPrimitive;
use proc_macros::Provider;
use serde::{Deserialize, Serialize};
use serde_with::DurationSeconds;
use shared_types::{BlobId, RevocationListEntryId, RevocationListId, RevocationMethodId, SignerId};
use standardized_types::x509::CertificateSerial;
use time::OffsetDateTime;

use super::model::{CredentialRevocationInfo, Operation, ReservedEntries};
use super::utils::{
    NewRevocationList, create_revocation_list, get_formatted_list, lock_revocation_lists,
    store_formatted_list,
};
use crate::config::core_config::BlobStorageType;
use crate::error::{ContextWithErrorCode, ErrorCode, ErrorCodeMixin};
use crate::mapper::x509::SigningKeyAdapter;
use crate::model::blob::Blob;
use crate::model::certificate::Certificate;
use crate::model::credential::Credential;
use crate::model::identifier::Identifier;
use crate::model::list_filter::ListFilterValue;
use crate::model::list_query::ListQuery;
use crate::model::managed_instance_attestation::ManagedInstanceAttestation;
use crate::model::relation::OptionalRelatedExt;
use crate::model::revocation_list::{
    RevocationList, RevocationListEntityId, RevocationListEntityInfo,
    RevocationListEntryFilterValue, RevocationListEntryState, RevocationListPurpose,
    StatusListCredentialFormat, UpdateRevocationListEntryId,
};
use crate::proto::certificate_validator::parse::extract_leaf_pem_from_chain;
use crate::proto::transaction_manager::TransactionManager;
use crate::provider::blob_storage::BlobStorage;
use crate::provider::blob_storage::provider::BlobStorageProvider;
use crate::provider::credential_formatter::model::{CredentialStatus, IdentifierDetails};
use crate::provider::key_storage::provider::KeyProvider;
use crate::provider::provider_directory::InitializationError;
use crate::provider::revocation::RevocationMethod;
use crate::provider::revocation::error::RevocationError;
use crate::provider::revocation::model::{RevocationMethodCapabilities, RevocationState};
use crate::provider::revocation::utils::update_entries_state;
use crate::repository::revocation_list_repository::RevocationListRepository;

#[cfg(test)]
mod test;

#[serde_with::serde_as]
#[derive(Deserialize, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct Params {
    #[serde_as(as = "DurationSeconds<i64>")]
    pub refresh_interval_seconds: time::Duration,
}

#[derive(Provider)]
pub struct CRLRevocation {
    config_id: RevocationMethodId,
    core_base_url: Option<String>,
    revocation_list_repository: Arc<dyn RevocationListRepository>,
    blob_storage_provider: Arc<dyn BlobStorageProvider>,
    transaction_manager: Arc<dyn TransactionManager>,
    key_provider: Arc<dyn KeyProvider>,
    params: Params,
}

impl CRLRevocation {
    pub fn new(
        config_id: RevocationMethodId,
        core_base_url: Option<String>,
        revocation_list_repository: Arc<dyn RevocationListRepository>,
        blob_storage_provider: Arc<dyn BlobStorageProvider>,
        transaction_manager: Arc<dyn TransactionManager>,
        key_provider: Arc<dyn KeyProvider>,
        params: serde_json::Value,
    ) -> Result<Self, InitializationError> {
        let params =
            serde_json::from_value(params).map_err(|err| InitializationError::InvalidParams {
                key: config_id.to_string(),
                source: err,
            })?;

        Ok(Self {
            config_id,
            core_base_url,
            revocation_list_repository,
            blob_storage_provider,
            transaction_manager,
            key_provider,
            params,
        })
    }
}

#[async_trait::async_trait]
impl RevocationMethod for CRLRevocation {
    fn can_check_status(&self, credential_status: &CredentialStatus) -> bool {
        matches!(credential_status, CredentialStatus::CRL(_))
    }

    async fn reserve_credential_entries(
        &self,
        _credential: &Credential,
    ) -> Result<ReservedEntries, RevocationError> {
        Err(RevocationError::OperationNotSupported(
            "CRL: credential revocation not supported".to_string(),
        ))
    }

    async fn check_credential_revocation_status(
        &self,
        _credential_status: &CredentialStatus,
        _issuer_details: &IdentifierDetails,
        _force_refresh: bool,
    ) -> Result<RevocationState, RevocationError> {
        Err(RevocationError::OperationNotSupported(
            "CRL: credential revocation not supported".to_string(),
        ))
    }

    async fn add_issued_attestation<'a>(
        &self,
        _attestation: &ManagedInstanceAttestation,
        _issuer: &'a Identifier,
        _certificate: Option<&'a Certificate>,
    ) -> Result<CredentialRevocationInfo, RevocationError> {
        Err(RevocationError::OperationNotSupported(
            "CRL: attestation revocation not supported".to_string(),
        ))
    }

    async fn add_signature<'a>(
        &self,
        signature_type: SignerId,
        issuer: &'a Identifier,
        certificate: Option<&'a Certificate>,
    ) -> Result<(RevocationListEntryId, CredentialRevocationInfo), RevocationError> {
        let base_url = self
            .core_base_url
            .as_ref()
            .ok_or(RevocationError::MappingError(
                "Missing core_base_url".to_string(),
            ))?;

        let certificate = certificate.as_ref().ok_or(RevocationError::MappingError(
            "Missing certificate".to_string(),
        ))?;

        let list_id = self
            .transaction_manager
            .tx(async {
                let current_list = self
                    .revocation_list_repository
                    .get_latest_list_by_issuer(
                        issuer.id,
                        Some(certificate.id),
                        RevocationListPurpose::Revocation,
                        &self.config_id,
                    )
                    .await
                    .error_while("getting revocation list")?;

                Ok(match current_list {
                    Some(list) => list.id,
                    None => self
                        .start_new_list(issuer, certificate)
                        .await
                        .error_while("starting new revocation list")?,
                })
            }
            .boxed())
            .await
            .error_while("finding revocation list")
            .flatten();

        let list_id = match list_id {
            Ok(list_id) => list_id,
            Err(error) if error.error_code() == ErrorCode::BR_0357 => {
                // this means the transaction failed, and a new list was created in parallel
                // fetch the newly created list instead
                self.revocation_list_repository
                    .get_latest_list_by_issuer(
                        issuer.id,
                        Some(certificate.id),
                        RevocationListPurpose::Revocation,
                        &self.config_id,
                    )
                    .await
                    .error_while("getting revocation list")?
                    .ok_or(RevocationError::MappingError(
                        "No revocation list found".to_string(),
                    ))?
                    .id
            }
            Err(e) => {
                return Err(e.into());
            }
        };

        let serial = CertificateSerial::new_random();
        let entry_id = self
            .revocation_list_repository
            .create_entry(
                list_id,
                RevocationListEntityId::Signature(signature_type, Some(serial.to_owned())),
                None,
            )
            .await
            .error_while("creating revocation list entry")?;

        let crl_url = format!("{base_url}/ssi/revocation/v1/crl/{list_id}")
            .parse()
            .map_err(|e| RevocationError::ValidationError(format!("Failed to parse URL: `{e}`")))?;

        Ok((
            entry_id,
            CredentialRevocationInfo {
                credential_status: CredentialStatus::CRL(crl_url),
                serial: Some(serial),
            },
        ))
    }

    async fn set_entries_state(
        &self,
        entries: Vec<UpdateRevocationListEntryId>,
        new_state: RevocationState,
    ) -> Result<(), RevocationError> {
        if let Some(entry) = entries
            .iter()
            .find(|entry| !matches!(entry, UpdateRevocationListEntryId::Id(_)))
        {
            return Err(RevocationError::OperationNotSupported(format!(
                "CRL: entry lookup not supported: {entry:?}"
            )));
        }

        let blob_storage = self.blob_storage()?;
        self.transaction_manager
            .tx(async move {
                let lists = update_entries_state(
                    &*self.revocation_list_repository,
                    &*blob_storage,
                    entries,
                    new_state,
                )
                .await?;

                for list in lists {
                    let previous_list = get_formatted_list(&*blob_storage, &list).await?;
                    self.update_list(&*blob_storage, list, &previous_list.value)
                        .await?;
                }
                Ok::<_, RevocationError>(())
            }
            .boxed())
            .await
            .error_while("updating revocation list entries")?
    }

    async fn get_updated_list(
        &self,
        list_id: RevocationListId,
    ) -> Result<Vec<u8>, RevocationError> {
        let blob_storage = self.blob_storage()?;
        let list = self
            .revocation_list_repository
            .get_revocation_list(&list_id)
            .await
            .error_while("getting revocation list")?;

        let formatted_list = get_formatted_list(&*blob_storage, &list).await?;
        if !self.needs_refresh(&formatted_list) {
            return Ok(formatted_list.value);
        }

        self.transaction_manager
            .tx(async move {
                // Lock the list so that the refresh is serialized with concurrent revocations:
                // otherwise it could overwrite one (dropping it until the next refresh) and reuse
                // its CRL number.
                let list = lock_revocation_lists(
                    &*self.revocation_list_repository,
                    &*blob_storage,
                    &[list_id],
                )
                .await?
                .pop()
                .ok_or(RevocationError::MappingError(
                    "No revocation list found".to_string(),
                ))?;

                // A concurrent change may have re-rendered the list while we waited for the lock.
                let formatted_list = get_formatted_list(&*blob_storage, &list).await?;
                if !self.needs_refresh(&formatted_list) {
                    return Ok(formatted_list.value);
                }

                self.update_list(&*blob_storage, list, &formatted_list.value)
                    .await
            }
            .boxed())
            .await
            .error_while("refreshing revocation list")?
    }

    fn get_capabilities(&self) -> RevocationMethodCapabilities {
        RevocationMethodCapabilities {
            operations: vec![Operation::Revoke],
        }
    }

    fn config_name(&self) -> &RevocationMethodId {
        &self.config_id
    }
}

impl CRLRevocation {
    fn blob_storage(&self) -> Result<Arc<dyn BlobStorage>, RevocationError> {
        Ok(self
            .blob_storage_provider
            .get_blob_storage(BlobStorageType::Db)?)
    }

    fn needs_refresh(&self, formatted_list: &Blob) -> bool {
        formatted_list.last_modified + self.params.refresh_interval_seconds
            <= crate::clock::now_utc()
    }

    #[tracing::instrument(level = "debug", skip_all, err(level = "warn"))]
    async fn start_new_list(
        &self,
        issuer: &Identifier,
        certificate: &Certificate,
    ) -> Result<RevocationListId, RevocationError> {
        let formatted_list = self.format_list(0, certificate, vec![]).await?;

        let now = crate::clock::now_utc();
        create_revocation_list(
            &*self.revocation_list_repository,
            &*self.blob_storage()?,
            NewRevocationList {
                list: RevocationList {
                    id: RevocationListId::new(),
                    created_date: now,
                    last_modified: now,
                    formatted_list_blob_id: BlobId::new(),
                    format: StatusListCredentialFormat::X509Crl,
                    r#type: self.config_id.to_owned(),
                    purpose: RevocationListPurpose::Revocation,
                    issuer_identifier: issuer.to_owned().into(),
                    issuer_certificate: Some(certificate.to_owned().into()),
                    sequence_number: 0,
                    params: None,
                },
                formatted_list,
            },
        )
        .await
    }

    #[tracing::instrument(level = "debug", skip_all, err(level = "warn"))]
    async fn update_list(
        &self,
        blob_storage: &dyn BlobStorage,
        list: RevocationList,
        previous_list: &[u8],
    ) -> Result<Vec<u8>, RevocationError> {
        let issuer_certificate =
            list.issuer_certificate
                .as_ref()
                .ok_or(RevocationError::MappingError(
                    "Missing issuer_certificate".to_string(),
                ))?;

        let revoked_certificates = self
            .revocation_list_repository
            .get_entries(ListQuery {
                include_count: false,
                filtering: Some(
                    RevocationListEntryFilterValue::List(list.id).condition()
                        & RevocationListEntryFilterValue::States(vec![
                            RevocationListEntryState::Revoked,
                        ]),
                ),
                ..Default::default()
            })
            .await
            .error_while("getting revocation list entries")?
            .values
            .into_iter()
            .filter_map(|entry| {
                if let RevocationListEntityInfo::Signature(_, Some(serial)) = entry.entity_info {
                    Some((serial, entry.last_modified))
                } else {
                    None
                }
            })
            .collect();

        let next_crl_number = match x509_parser::parse_x509_crl(previous_list) {
            Ok((_, previous_crl)) => {
                if let Some(previous_crl_number) =
                    previous_crl.crl_number().and_then(|n| n.to_u64())
                {
                    previous_crl_number + 1
                } else {
                    tracing::warn!("Previous CRL does not contain a valid CRL number");
                    0
                }
            }
            Err(e) => {
                tracing::warn!(%e, "Failed to parse previous CRL");
                0
            }
        };

        let formatted_list = self
            .format_list(
                next_crl_number,
                issuer_certificate.as_ref().await?.as_ref(),
                revoked_certificates,
            )
            .await?;

        store_formatted_list(
            &*self.revocation_list_repository,
            blob_storage,
            &list,
            formatted_list.to_owned(),
            None,
        )
        .await?;

        Ok(formatted_list)
    }

    async fn format_list(
        &self,
        crl_number: u64,
        ca_certificate: &Certificate,
        revoked_certificates: Vec<(CertificateSerial, OffsetDateTime)>,
    ) -> Result<Vec<u8>, RevocationError> {
        let key = ca_certificate.key.as_required_ref().await?;

        let signing_key = SigningKeyAdapter::new(&key, self.key_provider.as_ref())
            .map_err(|e| RevocationError::ValidationError(e.to_string()))?;

        let pem = extract_leaf_pem_from_chain(ca_certificate.chain.as_bytes())
            .map_err(|e| RevocationError::ValidationError(e.to_string()))?;

        let ca_certificate = pem
            .parse_x509()
            .map_err(|e| RevocationError::ValidationError(e.to_string()))?;

        let key_identifier_method = ca_certificate
            .iter_extensions()
            .find_map(|ext| match ext.parsed_extension() {
                x509_parser::extensions::ParsedExtension::SubjectKeyIdentifier(key_id) => {
                    Some(rcgen::KeyIdMethod::PreSpecified(key_id.0.into()))
                }
                _ => None,
            })
            .unwrap_or(rcgen::KeyIdMethod::Sha256);

        let pem_str = pem::encode_config(
            &pem::Pem::new(pem.label, pem.contents),
            pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF),
        );

        let now = crate::clock::now_utc();
        let crl_params = rcgen::CertificateRevocationListParams {
            this_update: now,
            next_update: now + self.params.refresh_interval_seconds,
            crl_number: crl_number.into(),
            issuing_distribution_point: None,
            revoked_certs: revoked_certificates
                .into_iter()
                .map(|(serial, revocation_time)| rcgen::RevokedCertParams {
                    serial_number: Vec::<u8>::from(serial).into(),
                    revocation_time,
                    reason_code: None,
                    invalidity_date: None,
                })
                .collect(),
            key_identifier_method,
        };

        let crl_issuer = rcgen::Issuer::from_ca_cert_pem(&pem_str, signing_key)
            .map_err(|e| RevocationError::ValidationError(e.to_string()))?;

        let crl = crl_params.signed_by(&crl_issuer)?;

        Ok(crl.der().to_vec())
    }
}
