use std::io::{self, Read, Write};

use flate2::write::GzEncoder;
use shared_types::RevocationListId;

use crate::error::ContextWithErrorCode;
use crate::model::blob::{Blob, BlobType, UpdateBlobRequest};
use crate::model::revocation_list::{
    RevocationList, RevocationListEntityId, UpdateRevocationListEntryId,
    UpdateRevocationListEntryRequest,
};
use crate::provider::blob_storage::BlobStorage;
use crate::provider::revocation::error::RevocationError;
use crate::provider::revocation::model::RevocationState;
use crate::repository::revocation_list_repository::RevocationListRepository;

pub(super) fn gzip_compress(input: Vec<u8>) -> Result<Vec<u8>, std::io::Error> {
    let mut encoder = GzEncoder::new(Vec::new(), Default::default());
    encoder.write_all(&input)?;
    encoder.finish()
}

pub(super) fn default_max_decompressed_list_size() -> usize {
    16 * 1024 * 1024 // 16MiB
}

/// Returns the byte at `byte_offset` of the decompressed list, or `None` if the list ends before.
/// Anything beyond `max_decompressed_size` bytes is treated as the end of the list.
pub(super) fn read_decompressed_byte(
    decoder: impl Read,
    byte_offset: usize,
    max_decompressed_size: usize,
) -> io::Result<Option<u8>> {
    let mut decoder = decoder.take(max_decompressed_size as u64);
    // streams can't seek: decompress and discard everything before the target byte
    io::copy(
        &mut (&mut decoder).take(byte_offset as u64),
        &mut io::sink(),
    )?;

    let mut byte = [0u8];
    match decoder.read_exact(&mut byte) {
        Ok(()) => Ok(Some(byte[0])),
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(err) => Err(err),
    }
}

pub(super) fn status_purpose_to_revocation_state(
    status_purpose: Option<&String>,
) -> Result<RevocationState, RevocationError> {
    match status_purpose
        .ok_or(RevocationError::ValidationError(
            "Missing status purpose ".to_string(),
        ))?
        .as_str()
    {
        "revocation" => Ok(RevocationState::Revoked),
        "suspension" => Ok(RevocationState::Suspended {
            suspend_end_date: None,
        }),
        value => Err(RevocationError::ValidationError(format!(
            "Invalid status purpose: {value}",
        ))),
    }
}

/// A list not stored yet, with its initial formatted content.
#[derive(Clone)]
pub(super) struct NewRevocationList {
    pub list: RevocationList,
    pub formatted_list: Vec<u8>,
}

/// Stores a new list together with the blob holding its formatted content. Call this inside a
/// transaction, so that neither is stored without the other.
pub(super) async fn create_revocation_list(
    revocation_list_repository: &dyn RevocationListRepository,
    blob_storage: &dyn BlobStorage,
    new_list: NewRevocationList,
) -> Result<RevocationListId, RevocationError> {
    let NewRevocationList {
        list,
        formatted_list,
    } = new_list;
    blob_storage
        .create(Blob {
            id: list.formatted_list_blob_id,
            created_date: list.created_date,
            last_modified: list.last_modified,
            value: formatted_list,
            r#type: BlobType::RevocationList,
        })
        .await
        .error_while("creating revocation list blob")?;
    Ok(revocation_list_repository
        .create_revocation_list(list)
        .await
        .error_while("creating revocation list")?)
}

/// Returns the blob holding the formatted content of the list. Its `last_modified` is when the
/// list was last published.
pub(super) async fn get_formatted_list(
    blob_storage: &dyn BlobStorage,
    list: &RevocationList,
) -> Result<Blob, RevocationError> {
    blob_storage
        .get(&list.formatted_list_blob_id)
        .await
        .error_while("getting revocation list blob")?
        .ok_or_else(|| {
            RevocationError::MappingError(format!(
                "Formatted list blob {} of revocation list {} not found",
                list.formatted_list_blob_id, list.id
            ))
        })
}

/// Locks the publication of the given lists until the end of the transaction and returns the
/// lists, ordered by id.
///
/// Take this lock before reading the entries or the formatted content of a list to re-render it,
/// so that concurrent changes to the same list are serialized and none of them is lost. Only the
/// formatted list blobs get locked, so adding entries to a locked list does not wait for the lock.
///
/// The lists themselves are read before taking the lock: their rows only ever change by
/// [`store_formatted_list`] storing parameters derived from the configuration where none were
/// stored before, which concurrent publishers derive alike.
pub(super) async fn lock_revocation_lists(
    revocation_list_repository: &dyn RevocationListRepository,
    blob_storage: &dyn BlobStorage,
    ids: &[RevocationListId],
) -> Result<Vec<RevocationList>, RevocationError> {
    let lists = revocation_list_repository
        .get_revocation_lists(ids)
        .await
        .error_while("getting revocation lists")?;

    let blob_ids: Vec<_> = lists
        .iter()
        .map(|list| list.formatted_list_blob_id)
        .collect();
    blob_storage
        .lock(&blob_ids)
        .await
        .error_while("locking revocation lists")?;

    Ok(lists)
}

/// Stores the re-rendered content of a list, along with the method specific parameters it was
/// rendered with. Call this while holding the lock of [`lock_revocation_lists`].
///
/// The parameters are only written if they changed: that locks the list row, which makes adding
/// entries to the list wait until the end of the transaction.
pub(super) async fn store_formatted_list(
    revocation_list_repository: &dyn RevocationListRepository,
    blob_storage: &dyn BlobStorage,
    list: &RevocationList,
    formatted_list: Vec<u8>,
    params: Option<Vec<u8>>,
) -> Result<(), RevocationError> {
    blob_storage
        .update(
            &list.formatted_list_blob_id,
            UpdateBlobRequest {
                value: Some(formatted_list),
            },
        )
        .await
        .error_while("updating revocation list blob")?;

    if let Some(params) = params
        && list.params.as_ref() != Some(&params)
    {
        revocation_list_repository
            .update_params(&list.id, params)
            .await
            .error_while("updating revocation list params")?;
    }
    Ok(())
}

/// Sets the state of the given entries and returns every list containing at least one of them,
/// each list once, ordered by id, so that the caller can republish them.
///
/// The affected lists are locked (see [`lock_revocation_lists`]) before any entry changes, and
/// stay locked until the end of the transaction. Call this inside a transaction and re-render the
/// returned lists within it. Otherwise two concurrent changes on the same list can each render
/// the list without the other's change, and the one saved last drops it from the published list.
pub(super) async fn update_entries_state(
    revocation_list_repository: &dyn RevocationListRepository,
    blob_storage: &dyn BlobStorage,
    entries: Vec<UpdateRevocationListEntryId>,
    new_state: RevocationState,
) -> Result<Vec<RevocationList>, RevocationError> {
    let mut list_ids: Vec<RevocationListId> = vec![];
    for entry in &entries {
        match entry {
            UpdateRevocationListEntryId::Credential(credential_id) => list_ids.extend(
                revocation_list_repository
                    .get_revocation_lists_by_entity(RevocationListEntityId::Credential(Some(
                        *credential_id,
                    )))
                    .await
                    .error_while("getting revocation lists")?
                    .into_iter()
                    .map(|list| list.id),
            ),
            UpdateRevocationListEntryId::Id(entry_id) => list_ids.push(
                revocation_list_repository
                    .get_revocation_list_by_entry_id(*entry_id)
                    .await
                    .error_while("getting revocation list")?
                    .id,
            ),
            UpdateRevocationListEntryId::Index(list_id, _) => list_ids.push(*list_id),
        }
    }
    list_ids.sort();
    list_ids.dedup();

    // The entries and the formatted lists (e.g. the previous CRL number) are read only once the
    // lists are locked, so they reflect every change committed before this one.
    let lists = lock_revocation_lists(revocation_list_repository, blob_storage, &list_ids).await?;

    for entry in entries {
        revocation_list_repository
            .update_entry(
                entry,
                UpdateRevocationListEntryRequest {
                    state: Some(new_state.into()),
                    ..Default::default()
                },
            )
            .await
            .error_while("updating revocation list entry")?;
    }
    Ok(lists)
}

#[cfg(test)]
mod test {
    use mockall::Sequence;
    use mockall::predicate::eq;
    use shared_types::{BlobId, CredentialId, RevocationListEntryId, RevocationListId};
    use similar_asserts::assert_eq;
    use uuid::Uuid;

    use super::*;
    use crate::model::revocation_list::{
        RevocationListEntryState, RevocationListPurpose, StatusListCredentialFormat,
    };
    use crate::provider::blob_storage::MockBlobStorage;
    use crate::repository::revocation_list_repository::MockRevocationListRepository;
    use crate::service::test_utilities::dummy_identifier;

    #[test]
    fn test_read_decompressed_byte_stops_at_max_decompressed_size() {
        // an endless stream, as produced by a zip bomb: reading must stop at the limit
        assert_eq!(
            read_decompressed_byte(io::repeat(1), 1023, 1024).unwrap(),
            Some(1)
        );
        assert_eq!(
            read_decompressed_byte(io::repeat(1), 1024, 1024).unwrap(),
            None
        );
        assert_eq!(
            read_decompressed_byte(io::repeat(1), usize::MAX, 1024).unwrap(),
            None
        );
    }

    /// The blob id is derived from the list id, so it is known to both
    fn blob_id(list_id: RevocationListId) -> BlobId {
        BlobId::from(Uuid::from(list_id))
    }

    fn dummy_list(id: RevocationListId) -> RevocationList {
        RevocationList {
            id,
            created_date: crate::clock::now_utc(),
            last_modified: crate::clock::now_utc(),
            formatted_list_blob_id: blob_id(id),
            format: StatusListCredentialFormat::Jwt,
            r#type: "TOKENSTATUSLIST".into(),
            purpose: RevocationListPurpose::Revocation,
            issuer_identifier: dummy_identifier().into(),
            issuer_certificate: None,
            sequence_number: 0,
            params: None,
        }
    }

    #[tokio::test]
    async fn test_update_entries_state_locks_each_affected_list_once_before_updating() {
        let credential_id = CredentialId::new();
        let entry_id = RevocationListEntryId::new();
        let list_1 = RevocationListId::new();
        let list_2 = RevocationListId::new();
        let list_3 = RevocationListId::new();

        let mut seq = Sequence::new();
        let mut repository = MockRevocationListRepository::new();
        repository
            .expect_get_revocation_lists_by_entity()
            .once()
            .with(eq(RevocationListEntityId::Credential(Some(credential_id))))
            .return_once(move |_| Ok(vec![dummy_list(list_1), dummy_list(list_2)]));
        repository
            .expect_get_revocation_list_by_entry_id()
            .once()
            .with(eq(entry_id))
            .return_once(move |_| Ok(dummy_list(list_3)));
        let mut sorted_ids = vec![list_1, list_2, list_3];
        sorted_ids.sort();
        repository
            .expect_get_revocation_lists()
            .once()
            .in_sequence(&mut seq)
            .withf({
                let sorted_ids = sorted_ids.clone();
                move |ids| ids == sorted_ids.as_slice()
            })
            .return_once(|ids| Ok(ids.iter().copied().map(dummy_list).collect()));
        let mut blob_storage = MockBlobStorage::new();
        blob_storage
            .expect_lock()
            .once()
            .in_sequence(&mut seq)
            .withf({
                let blob_ids: Vec<_> = sorted_ids.iter().copied().map(blob_id).collect();
                move |ids| ids == blob_ids.as_slice()
            })
            .return_once(|_| Ok(()));
        repository
            .expect_update_entry()
            .times(3)
            .in_sequence(&mut seq)
            .withf(|_, request| {
                request
                    == &UpdateRevocationListEntryRequest {
                        state: Some(RevocationListEntryState::Revoked),
                        credential_id: None,
                    }
            })
            .returning(|_, _| Ok(()));

        let lists = update_entries_state(
            &repository,
            &blob_storage,
            vec![
                UpdateRevocationListEntryId::Credential(credential_id),
                UpdateRevocationListEntryId::Index(list_1, 5),
                UpdateRevocationListEntryId::Id(entry_id),
            ],
            RevocationState::Revoked,
        )
        .await
        .unwrap();

        assert_eq!(
            lists.iter().map(|list| list.id).collect::<Vec<_>>(),
            sorted_ids
        );
    }

    #[tokio::test]
    async fn test_store_formatted_list_keeps_unchanged_params() {
        let list = RevocationList {
            params: Some(vec![1]),
            ..dummy_list(RevocationListId::new())
        };

        let mut blob_storage = MockBlobStorage::new();
        blob_storage
            .expect_update()
            .once()
            .with(
                eq(list.formatted_list_blob_id),
                eq(UpdateBlobRequest {
                    value: Some(vec![2]),
                }),
            )
            .return_once(|_, _| Ok(()));
        // no update_params expected: that would lock the list row
        let repository = MockRevocationListRepository::new();

        store_formatted_list(&repository, &blob_storage, &list, vec![2], Some(vec![1]))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_store_formatted_list_stores_changed_params() {
        let list = dummy_list(RevocationListId::new());

        let mut blob_storage = MockBlobStorage::new();
        blob_storage
            .expect_update()
            .once()
            .return_once(|_, _| Ok(()));
        let mut repository = MockRevocationListRepository::new();
        repository
            .expect_update_params()
            .once()
            .with(eq(list.id), eq(vec![1]))
            .return_once(|_, _| Ok(()));

        store_formatted_list(&repository, &blob_storage, &list, vec![2], Some(vec![1]))
            .await
            .unwrap();
    }
}
