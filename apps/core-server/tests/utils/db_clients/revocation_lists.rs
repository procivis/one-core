use std::sync::Arc;

use one_core::model::blob::{Blob, BlobType};
use one_core::model::certificate::Certificate;
use one_core::model::identifier::Identifier;
use one_core::model::list_filter::ListFilterValue;
use one_core::model::list_query::ListQuery;
use one_core::model::revocation_list::{
    RevocationList, RevocationListEntityId, RevocationListEntry, RevocationListEntryFilterValue,
    RevocationListEntryState, RevocationListPurpose, StatusListCredentialFormat,
    UpdateRevocationListEntryId, UpdateRevocationListEntryRequest,
};
use one_core::repository::blob_repository::BlobRepository;
use one_core::repository::revocation_list_repository::RevocationListRepository;
use one_dto_mapper::convert_inner;
use shared_types::{
    BlobId, CredentialId, IdentifierId, RevocationListEntryId, RevocationListId, RevocationMethodId,
};
use sql_data_provider::test_utilities::get_dummy_date;
use time::OffsetDateTime;

pub struct RevocationListsDB {
    repository: Arc<dyn RevocationListRepository>,
    blob_repository: Arc<dyn BlobRepository>,
}

#[derive(Debug, Default)]
pub struct TestingRevocationListParams {
    pub id: Option<RevocationListId>,
    pub created_date: Option<OffsetDateTime>,
    pub last_modified: Option<OffsetDateTime>,
    pub formatted_list: Option<Vec<u8>>,
    pub issuer_certificate: Option<Certificate>,
    pub purpose: Option<RevocationListPurpose>,
    pub format: Option<StatusListCredentialFormat>,
    pub r#type: Option<RevocationMethodId>,
    pub params: Option<Vec<u8>>,
    pub sequence_number: Option<usize>,
}

impl RevocationListsDB {
    pub fn new(
        repository: Arc<dyn RevocationListRepository>,
        blob_repository: Arc<dyn BlobRepository>,
    ) -> Self {
        Self {
            repository,
            blob_repository,
        }
    }

    pub async fn create(
        &self,
        issuer_identifier: Identifier,
        params: Option<TestingRevocationListParams>,
    ) -> RevocationList {
        let params = params.unwrap_or_default();
        let created_date = params.created_date.unwrap_or(get_dummy_date());
        let last_modified = params.last_modified.unwrap_or(get_dummy_date());

        let formatted_list_blob_id = BlobId::new();
        self.blob_repository
            .create(Blob {
                id: formatted_list_blob_id,
                created_date,
                last_modified,
                value: params.formatted_list.unwrap_or_default(),
                r#type: BlobType::RevocationList,
            })
            .await
            .unwrap();

        let revocation_list = RevocationList {
            id: params.id.unwrap_or(RevocationListId::new()),
            created_date,
            last_modified,
            formatted_list_blob_id,
            purpose: params.purpose.unwrap_or(RevocationListPurpose::Revocation),
            issuer_identifier: issuer_identifier.into(),
            format: params.format.unwrap_or(StatusListCredentialFormat::Jwt),
            r#type: params.r#type.unwrap_or("BITSTRINGSTATUSLIST".into()),
            issuer_certificate: convert_inner(params.issuer_certificate),
            sequence_number: params.sequence_number.unwrap_or_default(),
            params: params.params,
        };

        self.repository
            .create_revocation_list(revocation_list.to_owned())
            .await
            .unwrap();

        revocation_list
    }

    pub async fn get(&self, id: RevocationListId) -> RevocationList {
        self.repository.get_revocation_list(&id).await.unwrap()
    }

    /// The published content of the list, `last_modified` is when it was last published
    pub async fn get_formatted_list(&self, id: RevocationListId) -> Blob {
        let list = self.get(id).await;
        self.blob_repository
            .get(&list.formatted_list_blob_id)
            .await
            .unwrap()
            .unwrap()
    }

    pub async fn get_latest_list_by_issuer(
        &self,
        issuer_identifier_id: IdentifierId,
        purpose: RevocationListPurpose,
        status_list_type: &RevocationMethodId,
    ) -> Option<RevocationList> {
        self.repository
            .get_latest_list_by_issuer(issuer_identifier_id, None, purpose, status_list_type)
            .await
            .unwrap()
    }

    pub async fn create_credential_entry(
        &self,
        list_id: RevocationListId,
        credential_id: CredentialId,
        index_on_status_list: usize,
    ) {
        self.create_entry(
            list_id,
            RevocationListEntityId::Credential(Some(credential_id)),
            Some(index_on_status_list),
        )
        .await;
    }

    pub async fn create_entry(
        &self,
        list_id: RevocationListId,
        entity_id: RevocationListEntityId,
        index_on_status_list: Option<usize>,
    ) -> RevocationListEntryId {
        self.repository
            .create_entry(list_id, entity_id, index_on_status_list)
            .await
            .unwrap()
    }

    pub async fn update_entry(
        &self,
        list_id: RevocationListId,
        index_on_status_list: usize,
        state: Option<RevocationListEntryState>,
    ) {
        self.repository
            .update_entry(
                UpdateRevocationListEntryId::Index(list_id, index_on_status_list),
                UpdateRevocationListEntryRequest {
                    state,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
    }

    pub async fn get_entries(&self, list_id: RevocationListId) -> Vec<RevocationListEntry> {
        self.repository
            .get_entries(ListQuery {
                filtering: Some(RevocationListEntryFilterValue::List(list_id).condition()),
                ..Default::default()
            })
            .await
            .unwrap()
            .values
    }
}
