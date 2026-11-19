use std::sync::Arc;

use mockall::predicate::eq;
use shared_types::{BlobId, RevocationListId};
use similar_asserts::assert_eq;

use crate::config::core_config::{BlobStorageType, RevocationType};
use crate::model::blob::{Blob, BlobType};
use crate::model::revocation_list::{
    RevocationList, RevocationListPurpose, StatusListCredentialFormat,
};
use crate::provider::blob_storage::MockBlobStorage;
use crate::provider::blob_storage::provider::MockBlobStorageProvider;
use crate::provider::revocation::provider::MockRevocationMethodProvider;
use crate::repository::revocation_list_repository::MockRevocationListRepository;
use crate::service::revocation_list::RevocationListService;
use crate::service::revocation_list::dto::RevocationListResponseDTO;
use crate::service::test_utilities::{dummy_identifier, generic_config};

#[derive(Default)]
struct Repositories {
    pub revocation_list_repository: MockRevocationListRepository,
    pub blob_storage_provider: MockBlobStorageProvider,
    pub revocation_method_provider: MockRevocationMethodProvider,
}

fn setup_service(repositories: Repositories) -> RevocationListService {
    RevocationListService::new(
        Arc::new(repositories.revocation_list_repository),
        Arc::new(repositories.blob_storage_provider),
        Arc::new(repositories.revocation_method_provider),
        Arc::new(generic_config().core),
    )
}

#[tokio::test]
async fn test_get_revocation_list() {
    let mut revocation_list_repository = MockRevocationListRepository::default();

    let revocation_id = RevocationListId::new();
    let blob_id = BlobId::new();
    {
        let revocation = RevocationList {
            id: revocation_id,
            created_date: crate::clock::now_utc(),
            last_modified: crate::clock::now_utc(),
            formatted_list_blob_id: blob_id,
            purpose: RevocationListPurpose::Revocation,
            issuer_identifier: dummy_identifier().into(),
            format: StatusListCredentialFormat::Jwt,
            r#type: "BITSTRINGSTATUSLIST".into(),
            issuer_certificate: None,
            sequence_number: 0,
            params: None,
        };

        revocation_list_repository
            .expect_get_revocation_list()
            .times(1)
            .with(eq(revocation_id))
            .returning(move |_| Ok(revocation.clone()));
    }

    let mut blob_storage = MockBlobStorage::new();
    blob_storage
        .expect_get()
        .once()
        .with(eq(blob_id))
        .return_once(move |_| {
            Ok(Some(Blob {
                id: blob_id,
                created_date: crate::clock::now_utc(),
                last_modified: crate::clock::now_utc(),
                value: b"revocation-list-credential".to_vec(),
                r#type: BlobType::RevocationList,
            }))
        });
    let mut blob_storage_provider = MockBlobStorageProvider::new();
    blob_storage_provider
        .expect_get_blob_storage()
        .once()
        .with(eq(BlobStorageType::Db))
        .return_once(move |_| Ok(Arc::new(blob_storage)));

    let service = setup_service(Repositories {
        revocation_list_repository,
        blob_storage_provider,
        ..Default::default()
    });

    let result = service
        .get_revocation_list_by_id(&revocation_id.to_owned())
        .await;

    assert!(result.is_ok());
    let result = result.unwrap();

    assert_eq!(
        result,
        RevocationListResponseDTO {
            revocation_list: b"revocation-list-credential".to_vec(),
            format: StatusListCredentialFormat::Jwt,
            r#type: RevocationType::BitstringStatusList
        }
    );
}
