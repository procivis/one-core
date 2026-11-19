use std::sync::Arc;

use assert2::let_assert;
use serde_json::json;
use shared_types::{BlobId, RevocationListEntryId, RevocationListId};
use similar_asserts::assert_eq;
use time::Duration;

use crate::model::identifier::{Identifier, IdentifierData};
use crate::model::revocation_list::{
    RevocationList, RevocationListEntityId, RevocationListEntryList, StatusListCredentialFormat,
};
use crate::proto::certificate_validator::MockCertificateValidator;
use crate::proto::http_client::MockHttpClient;
use crate::proto::transaction_manager::NoTransactionManager;
use crate::provider::blob_storage::MockBlobStorage;
use crate::provider::blob_storage::provider::MockBlobStorageProvider;
use crate::provider::credential_formatter::model::CredentialStatus;
use crate::provider::credential_formatter::provider::MockCredentialFormatterProvider;
use crate::provider::did_method::provider::MockDidMethodProvider;
use crate::provider::key_algorithm::provider::MockKeyAlgorithmProvider;
use crate::provider::key_storage::provider::MockKeyProvider;
use crate::provider::remote_entity_storage::{MockRemoteEntityStorage, RemoteEntityType};
use crate::provider::revocation::RevocationMethod;
use crate::provider::revocation::bitstring_status_list::BitstringStatusList;
use crate::provider::revocation::bitstring_status_list::resolver::StatusListCachingLoader;
use crate::provider::revocation::model::ReservedEntries;
use crate::repository::revocation_list_repository::MockRevocationListRepository;
use crate::service::test_utilities::{
    CredentialBuilder, dummy_credential, dummy_did, dummy_identifier,
};

#[tokio::test]
async fn test_check_revocation_status_as_issuer_suspension_allowed() {
    let ReservedEntries {
        entry_ids,
        revocation_info: status,
    } = revocation_status(true).await;

    // one entry each on the revocation and the suspension list
    assert_eq!(entry_ids.len(), 2);

    let_assert!(CredentialStatus::W3C(statuses) = status.credential_status);
    assert!(
        statuses
            .iter()
            .any(|s| s.status_purpose.as_deref() == Some("suspension"))
    );
}

#[tokio::test]
async fn test_check_revocation_status_as_issuer_suspension_forbidden() {
    let ReservedEntries {
        entry_ids,
        revocation_info: status,
    } = revocation_status(false).await;

    assert_eq!(entry_ids.len(), 1);

    let_assert!(CredentialStatus::W3C(statuses) = status.credential_status);
    assert!(
        !statuses
            .iter()
            .any(|s| s.status_purpose.as_deref() == Some("suspension"))
    );
}

async fn revocation_status(suspension: bool) -> ReservedEntries {
    let key_algorithm_provider = MockKeyAlgorithmProvider::default();
    let did_method_provider = MockDidMethodProvider::default();
    let key_provider = MockKeyProvider::default();
    let storage = MockRemoteEntityStorage::default();
    let client = Arc::new(MockHttpClient::new());
    let caching_loader = StatusListCachingLoader::new(
        RemoteEntityType::StatusListCredential,
        Arc::new(storage),
        10,
        Duration::hours(1),
        Duration::hours(1),
    );
    let formatter_provider = MockCredentialFormatterProvider::default();

    let issuer_identifier = Identifier {
        data: IdentifierData::Did((dummy_did()).into()),
        ..dummy_identifier()
    };
    let mut revocation_list_repository = MockRevocationListRepository::new();
    revocation_list_repository
        .expect_get_latest_list_by_issuer()
        .returning({
            let issuer_identifier = issuer_identifier.clone();
            move |_, _, purpose, r#type| {
                Ok(Some(RevocationList {
                    id: RevocationListId::new(),
                    created_date: crate::clock::now_utc(),
                    last_modified: crate::clock::now_utc(),
                    formatted_list_blob_id: BlobId::new(),
                    format: StatusListCredentialFormat::Jwt,
                    r#type: r#type.to_owned(),
                    purpose,
                    issuer_identifier: issuer_identifier.clone().into(),
                    issuer_certificate: None,
                    sequence_number: 0,
                    params: None,
                }))
            }
        });
    revocation_list_repository
        .expect_get_entries()
        .returning(|_| {
            Ok(RevocationListEntryList {
                values: vec![],
                total_pages: None,
                total_items: None,
            })
        });
    // reserved without a link to the credential, which is not persisted yet
    revocation_list_repository
        .expect_create_entry()
        .withf(|_, entity_id, _| *entity_id == RevocationListEntityId::Credential(None))
        .returning(|_, _, _| Ok(RevocationListEntryId::new()));

    // the latest list is used, no list gets created
    let mut blob_storage_provider = MockBlobStorageProvider::new();
    blob_storage_provider
        .expect_get_blob_storage()
        .returning(|_| Ok(Arc::new(MockBlobStorage::new())));

    let revocation_list = BitstringStatusList::new(
        "BITSTRINGSTATUSLIST".into(),
        Some("".into()),
        Arc::new(key_algorithm_provider),
        Arc::new(did_method_provider),
        Arc::new(key_provider),
        caching_loader,
        Arc::new(formatter_provider),
        Arc::new(MockCertificateValidator::default()),
        Arc::new(revocation_list_repository),
        Arc::new(blob_storage_provider),
        Arc::new(NoTransactionManager),
        client,
        json!({}),
    )
    .unwrap();

    let mut credential = dummy_credential();
    credential = CredentialBuilder {
        issuer_identifier: Some(issuer_identifier.into()),
        ..credential.into()
    }
    .build();
    {
        let mut schema = credential.common_mut().schema.as_mut().await.unwrap();
        schema.allow_suspension = suspension;
    }

    revocation_list
        .reserve_credential_entries(&credential)
        .await
        .unwrap()
}
