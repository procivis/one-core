use std::ops::Add;
use std::sync::{Arc, Mutex};

use assert2::let_assert;
use mockall::Sequence;
use mockall::predicate::{always, eq};
use rstest::rstest;
use serde_json::json;
use shared_types::{
    BlobId, CertificateId, RevocationListEntryId, RevocationListId, RevocationMethodId,
};
use similar_asserts::assert_eq;
use standardized_types::x509::CertificateSerial;
use time::{Duration, OffsetDateTime};

use super::CRLRevocation;
use crate::model::blob::{Blob, BlobType};
use crate::model::certificate::{Certificate, CertificateState};
use crate::model::identifier::Identifier;
use crate::model::key::{Key, KeyStorage};
use crate::model::revocation_list::{
    RevocationList, RevocationListEntityId, RevocationListEntityInfo, RevocationListEntry,
    RevocationListEntryList, RevocationListEntryState, RevocationListPurpose,
    StatusListCredentialFormat, UpdateRevocationListEntryId, UpdateRevocationListEntryRequest,
};
use crate::proto::transaction_manager::NoTransactionManager;
use crate::provider::blob_storage::MockBlobStorage;
use crate::provider::blob_storage::provider::MockBlobStorageProvider;
use crate::provider::credential_formatter::model::CredentialStatus;
use crate::provider::key_algorithm::key::{
    KeyHandle, MockSignaturePrivateKeyHandle, MockSignaturePublicKeyHandle, SignatureKeyHandle,
};
use crate::provider::key_storage::MockKeyStorage;
use crate::provider::key_storage::provider::MockKeyProvider;
use crate::provider::revocation::RevocationMethod;
use crate::provider::revocation::model::RevocationState;
use crate::repository::revocation_list_repository::MockRevocationListRepository;
use crate::service::test_utilities::{dummy_identifier, dummy_key, dummy_organisation};

// Note: if this tests starts failing / times out, but works if number of worker threads is increased,
// then the async -> sync -> async sandwich in one_core::mapper::x509::SigningKeyAdapter::sign
// has been broken. Do not change unless you know exactly what you're doing.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn test_add_signature_new_list() {
    let issuer = dummy_identifier();
    let certificate = dummy_ca_certificate(&issuer);

    let mut revocation_list_repository = MockRevocationListRepository::new();
    revocation_list_repository
        .expect_get_latest_list_by_issuer()
        .once()
        .with(
            eq(issuer.id),
            eq(Some(certificate.id)),
            eq(RevocationListPurpose::Revocation),
            eq::<RevocationMethodId>("CRL".into()),
        )
        .return_once(|_, _, _, _| Ok(None));

    let mut seq = Sequence::new();
    let blob: Arc<Mutex<Option<Blob>>> = Arc::new(Mutex::new(None));
    let mut blob_storage = MockBlobStorage::new();
    blob_storage
        .expect_create()
        .once()
        .in_sequence(&mut seq)
        .return_once({
            let blob = blob.clone();
            move |created| {
                *blob.lock().unwrap() = Some(created);
                Ok(())
            }
        });

    let list_id: Arc<Mutex<Option<RevocationListId>>> = Arc::new(Mutex::new(None));
    revocation_list_repository
        .expect_create_revocation_list()
        .once()
        .in_sequence(&mut seq)
        .withf({
            let blob = blob.clone();
            move |request| {
                blob.lock().unwrap().as_ref().map(|blob| blob.id)
                    == Some(request.formatted_list_blob_id)
            }
        })
        .return_once({
            let list_id = list_id.clone();
            move |request| {
                *list_id.lock().unwrap() = Some(request.id);
                Ok(request.id)
            }
        });

    let serial: Arc<Mutex<Option<CertificateSerial>>> = Arc::new(Mutex::new(None));
    revocation_list_repository
        .expect_create_entry()
        .once()
        .with(always(), always(), eq(None))
        .withf({
            let list_id = list_id.clone();
            let serial = serial.clone();
            move |id, entity, _| {
                let RevocationListEntityId::Signature(_, Some(s)) = entity else {
                    return false;
                };
                *serial.lock().unwrap() = Some(s.to_owned());

                list_id.lock().unwrap().unwrap() == *id
            }
        })
        .return_once(|_, _, _| Ok(RevocationListEntryId::new()));

    let refresh_interval = Duration::seconds(10);
    let revocation_method = CRLRevocation::new(
        "CRL".into(),
        Some("http://base.url".to_string()),
        Arc::new(revocation_list_repository),
        Arc::new(blob_storage_provider(blob_storage)),
        Arc::new(NoTransactionManager),
        Arc::new(signing_key_provider()),
        json!({ "refreshIntervalSeconds": refresh_interval.whole_seconds() }),
    )
    .unwrap();

    let before_adding = crate::clock::now_utc().replace_millisecond(0).unwrap();

    let (_, info) = revocation_method
        .add_signature("signature_type".into(), &issuer, Some(&certificate))
        .await
        .unwrap();

    let after_adding = crate::clock::now_utc().replace_millisecond(999).unwrap();

    let list_id = list_id.lock().unwrap().unwrap();
    let serial = serial.lock().unwrap().take().unwrap();
    let blob = blob.lock().unwrap().take().unwrap();

    assert_eq!(info.serial, Some(serial));
    let_assert!(CredentialStatus::CRL(crl_url) = info.credential_status);
    assert_eq!(
        crl_url.to_string(),
        format!("http://base.url/ssi/revocation/v1/crl/{list_id}")
    );

    assert_eq!(blob.r#type, BlobType::RevocationList);
    let (_, crl) = x509_parser::parse_x509_crl(&blob.value).unwrap();
    let last_update = crl.last_update().to_datetime();
    assert!(last_update >= before_adding);
    assert!(last_update <= after_adding);
    let next_update = crl.next_update().unwrap().to_datetime();
    assert!(next_update >= before_adding + refresh_interval);
    assert!(next_update <= after_adding + refresh_interval);

    assert_eq!(crl.iter_revoked_certificates().next(), None);
    assert_eq!(crl.crl_number(), Some(&0u32.into()));
}

#[rstest]
#[tokio::test(flavor = "multi_thread")]
async fn test_revoke_signature(#[values(false, true)] deleted: bool) {
    let mut certificate = dummy_ca_certificate(&dummy_identifier());
    certificate.deleted_at = deleted.then(crate::clock::now_utc);

    let signature_id = RevocationListEntryId::new();
    let list_id = RevocationListId::new();
    let blob_id = BlobId::new();
    let list = dummy_crl_list(list_id, &certificate, blob_id);

    let mut seq = Sequence::new();
    let mut revocation_list_repository = MockRevocationListRepository::new();
    let mut blob_storage = MockBlobStorage::new();
    revocation_list_repository
        .expect_get_revocation_list_by_entry_id()
        .once()
        .in_sequence(&mut seq)
        .with(eq(signature_id))
        .return_once({
            let list = list.clone();
            move |_| Ok(list)
        });
    revocation_list_repository
        .expect_get_revocation_lists()
        .once()
        .in_sequence(&mut seq)
        .withf(move |ids| ids == [list_id])
        .return_once({
            let list = list.clone();
            move |_| Ok(vec![list])
        });
    blob_storage
        .expect_lock()
        .once()
        .in_sequence(&mut seq)
        .withf(move |ids| ids == [blob_id])
        .return_once(|_| Ok(()));
    revocation_list_repository
        .expect_update_entry()
        .once()
        .in_sequence(&mut seq)
        .with(
            eq(UpdateRevocationListEntryId::Id(signature_id)),
            eq(UpdateRevocationListEntryRequest {
                state: Some(RevocationListEntryState::Revoked),
                ..Default::default()
            }),
        )
        .returning(|_, _| Ok(()));
    blob_storage
        .expect_get()
        .once()
        .in_sequence(&mut seq)
        .with(eq(blob_id))
        .return_once(move |_| {
            Ok(Some(dummy_crl_blob(
                blob_id,
                crate::clock::now_utc(),
                empty_crl(),
            )))
        });

    let serial = CertificateSerial::new_random();
    let revocation_time = crate::clock::now_utc().replace_millisecond(0).unwrap();
    revocation_list_repository
        .expect_get_entries()
        .once()
        .in_sequence(&mut seq)
        .return_once({
            let serial = serial.clone();
            move |_| {
                Ok(RevocationListEntryList {
                    values: vec![RevocationListEntry {
                        id: signature_id,
                        created_date: revocation_time,
                        last_modified: revocation_time,
                        entity_info: RevocationListEntityInfo::Signature(
                            "type".into(),
                            Some(serial),
                        ),
                        index: None,
                        state: RevocationListEntryState::Revoked,
                    }],
                    total_pages: None,
                    total_items: None,
                })
            }
        });

    let formatted_list: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    blob_storage
        .expect_update()
        .once()
        .in_sequence(&mut seq)
        .with(eq(blob_id), always())
        .return_once({
            let formatted_list = formatted_list.clone();
            move |_, update| {
                *formatted_list.lock().unwrap() = update.value;
                Ok(())
            }
        });
    // no update_params expected: CRLs have no params

    let refresh_interval = Duration::seconds(10);
    let revocation_method = CRLRevocation::new(
        "CRL".into(),
        Some("http://base.url".to_string()),
        Arc::new(revocation_list_repository),
        Arc::new(blob_storage_provider(blob_storage)),
        Arc::new(NoTransactionManager),
        Arc::new(signing_key_provider()),
        json!({ "refreshIntervalSeconds": refresh_interval.whole_seconds() }),
    )
    .unwrap();

    let before_revocation = crate::clock::now_utc().replace_millisecond(0).unwrap();

    revocation_method
        .set_entries_state(
            vec![UpdateRevocationListEntryId::Id(signature_id)],
            RevocationState::Revoked,
        )
        .await
        .unwrap();

    let after_revocation = crate::clock::now_utc().replace_millisecond(999).unwrap();

    let formatted_list = formatted_list.lock().unwrap().take().unwrap();

    let (_, crl) = x509_parser::parse_x509_crl(&formatted_list).unwrap();
    let last_update = crl.last_update().to_datetime();
    assert!(last_update >= before_revocation);
    assert!(last_update <= after_revocation);
    let next_update = crl.next_update().unwrap().to_datetime();
    assert!(next_update >= before_revocation + refresh_interval);
    assert!(next_update <= after_revocation + refresh_interval);

    let mut revoked_certificates = crl.iter_revoked_certificates();
    let revoked_entry = revoked_certificates.next().unwrap();
    assert_eq!(
        revoked_entry.serial().to_bytes_be(),
        Vec::<u8>::from(serial)
    );
    assert_eq!(revoked_entry.revocation_date.to_datetime(), revocation_time);
    assert_eq!(revoked_certificates.next(), None);
    assert_eq!(crl.crl_number(), Some(&1u32.into()));
}

#[tokio::test]
async fn test_get_updated_list_no_update() {
    let certificate = dummy_ca_certificate(&dummy_identifier());

    let list_id = RevocationListId::new();
    let blob_id = BlobId::new();

    let formatted_list = empty_crl();
    let mut revocation_list_repository = MockRevocationListRepository::new();
    revocation_list_repository
        .expect_get_revocation_list()
        .once()
        .with(eq(list_id))
        .return_once(move |_| Ok(dummy_crl_list(list_id, &certificate, blob_id)));
    let mut blob_storage = MockBlobStorage::new();
    blob_storage
        .expect_get()
        .once()
        .with(eq(blob_id))
        .return_once({
            let formatted_list = formatted_list.clone();
            move |_| {
                Ok(Some(dummy_crl_blob(
                    blob_id,
                    crate::clock::now_utc(),
                    formatted_list,
                )))
            }
        });

    let refresh_interval = Duration::seconds(10);
    let revocation_method = CRLRevocation::new(
        "CRL".into(),
        Some("http://base.url".to_string()),
        Arc::new(revocation_list_repository),
        Arc::new(blob_storage_provider(blob_storage)),
        Arc::new(NoTransactionManager),
        Arc::new(MockKeyProvider::new()),
        json!({ "refreshIntervalSeconds": refresh_interval.whole_seconds() }),
    )
    .unwrap();

    let list = revocation_method.get_updated_list(list_id).await.unwrap();

    assert_eq!(list, formatted_list);
}

#[tokio::test(flavor = "multi_thread")]
async fn test_get_updated_list_with_update() {
    let certificate = dummy_ca_certificate(&dummy_identifier());

    let list_id = RevocationListId::new();
    let blob_id = BlobId::new();
    let list = dummy_crl_list(list_id, &certificate, blob_id);

    let old_list = empty_crl();
    let one_hour_ago = crate::clock::now_utc() - Duration::hours(1);
    let stale_blob = dummy_crl_blob(blob_id, one_hour_ago, old_list.clone());

    let mut seq = Sequence::new();
    let mut revocation_list_repository = MockRevocationListRepository::new();
    let mut blob_storage = MockBlobStorage::new();
    revocation_list_repository
        .expect_get_revocation_list()
        .once()
        .in_sequence(&mut seq)
        .with(eq(list_id))
        .return_once({
            let list = list.clone();
            move |_| Ok(list)
        });
    blob_storage
        .expect_get()
        .once()
        .in_sequence(&mut seq)
        .with(eq(blob_id))
        .return_once({
            let stale_blob = stale_blob.clone();
            move |_| Ok(Some(stale_blob))
        });
    revocation_list_repository
        .expect_get_revocation_lists()
        .once()
        .in_sequence(&mut seq)
        .withf(move |ids| ids == [list_id])
        .return_once(move |_| Ok(vec![list]));
    blob_storage
        .expect_lock()
        .once()
        .in_sequence(&mut seq)
        .withf(move |ids| ids == [blob_id])
        .return_once(|_| Ok(()));
    blob_storage
        .expect_get()
        .once()
        .in_sequence(&mut seq)
        .with(eq(blob_id))
        .return_once(move |_| Ok(Some(stale_blob)));

    revocation_list_repository
        .expect_get_entries()
        .once()
        .in_sequence(&mut seq)
        .return_once(|_| {
            Ok(RevocationListEntryList {
                values: vec![],
                total_pages: None,
                total_items: None,
            })
        });

    blob_storage
        .expect_update()
        .once()
        .in_sequence(&mut seq)
        .withf(move |id, update| *id == blob_id && update.value.is_some())
        .return_once(|_, _| Ok(()));

    let refresh_interval = Duration::seconds(10);
    let revocation_method = CRLRevocation::new(
        "CRL".into(),
        Some("http://base.url".to_string()),
        Arc::new(revocation_list_repository),
        Arc::new(blob_storage_provider(blob_storage)),
        Arc::new(NoTransactionManager),
        Arc::new(signing_key_provider()),
        json!({ "refreshIntervalSeconds": refresh_interval.whole_seconds() }),
    )
    .unwrap();

    let list = revocation_method.get_updated_list(list_id).await.unwrap();

    assert_ne!(list, old_list);
}

#[tokio::test]
async fn test_get_updated_list_refreshed_concurrently() {
    let certificate = dummy_ca_certificate(&dummy_identifier());

    let list_id = RevocationListId::new();
    let blob_id = BlobId::new();
    let list = dummy_crl_list(list_id, &certificate, blob_id);

    let one_hour_ago = crate::clock::now_utc() - Duration::hours(1);
    let stale_blob = dummy_crl_blob(blob_id, one_hour_ago, empty_crl());
    // re-rendered by a concurrent change while waiting for the lock
    let refreshed_crl = vec![0x01, 0x02, 0x03];
    let refreshed_blob = dummy_crl_blob(blob_id, crate::clock::now_utc(), refreshed_crl.clone());

    let mut seq = Sequence::new();
    let mut revocation_list_repository = MockRevocationListRepository::new();
    let mut blob_storage = MockBlobStorage::new();
    revocation_list_repository
        .expect_get_revocation_list()
        .once()
        .in_sequence(&mut seq)
        .with(eq(list_id))
        .return_once({
            let list = list.clone();
            move |_| Ok(list)
        });
    blob_storage
        .expect_get()
        .once()
        .in_sequence(&mut seq)
        .with(eq(blob_id))
        .return_once(move |_| Ok(Some(stale_blob)));
    revocation_list_repository
        .expect_get_revocation_lists()
        .once()
        .in_sequence(&mut seq)
        .withf(move |ids| ids == [list_id])
        .return_once(move |_| Ok(vec![list]));
    blob_storage
        .expect_lock()
        .once()
        .in_sequence(&mut seq)
        .withf(move |ids| ids == [blob_id])
        .return_once(|_| Ok(()));
    blob_storage
        .expect_get()
        .once()
        .in_sequence(&mut seq)
        .with(eq(blob_id))
        .return_once(move |_| Ok(Some(refreshed_blob)));
    // no get_entries / blob update expected: the list must not be re-rendered again

    let refresh_interval = Duration::seconds(10);
    let revocation_method = CRLRevocation::new(
        "CRL".into(),
        Some("http://base.url".to_string()),
        Arc::new(revocation_list_repository),
        Arc::new(blob_storage_provider(blob_storage)),
        Arc::new(NoTransactionManager),
        Arc::new(MockKeyProvider::new()),
        json!({ "refreshIntervalSeconds": refresh_interval.whole_seconds() }),
    )
    .unwrap();

    let list = revocation_method.get_updated_list(list_id).await.unwrap();

    assert_eq!(list, refreshed_crl);
}

fn blob_storage_provider(blob_storage: MockBlobStorage) -> MockBlobStorageProvider {
    let blob_storage = Arc::new(blob_storage);
    let mut provider = MockBlobStorageProvider::new();
    provider
        .expect_get_blob_storage()
        .returning(move |_| Ok(blob_storage.clone()));
    provider
}

fn signing_key_provider() -> MockKeyProvider {
    let mut key_provider = MockKeyProvider::new();
    key_provider.expect_get_key_storage().returning(|_| {
        let mut key_storage = MockKeyStorage::new();
        key_storage.expect_key_handle().returning(|_| {
            let mut private = MockSignaturePrivateKeyHandle::new();
            private.expect_sign().return_once(|_| Ok(vec![0xab; 32]));

            Ok(KeyHandle::SignatureOnly(
                SignatureKeyHandle::WithPrivateKey {
                    private: Arc::new(private),
                    public: Arc::new(MockSignaturePublicKeyHandle::new()),
                },
            ))
        });

        Ok(Arc::new(key_storage))
    });
    key_provider
}

fn dummy_crl_list(
    list_id: RevocationListId,
    certificate: &Certificate,
    formatted_list_blob_id: BlobId,
) -> RevocationList {
    RevocationList {
        id: list_id,
        created_date: crate::clock::now_utc(),
        last_modified: crate::clock::now_utc(),
        formatted_list_blob_id,
        format: StatusListCredentialFormat::X509Crl,
        r#type: "CRL".into(),
        purpose: RevocationListPurpose::Revocation,
        issuer_identifier: dummy_identifier().into(),
        issuer_certificate: Some(certificate.to_owned().into()),
        sequence_number: 0,
        params: None,
    }
}

fn dummy_crl_blob(id: BlobId, last_modified: OffsetDateTime, value: Vec<u8>) -> Blob {
    Blob {
        id,
        created_date: last_modified,
        last_modified,
        value,
        r#type: BlobType::RevocationList,
    }
}

fn dummy_ca_certificate(issuer: &Identifier) -> Certificate {
    Certificate {
        id: CertificateId::new(),
        identifier_id: issuer.id,
        organisation: dummy_organisation(None).into(),
        created_date: crate::clock::now_utc(),
        last_modified: crate::clock::now_utc(),
        deleted_at: None,
        expiry_date: crate::clock::now_utc().add(Duration::minutes(10)),
        name: "test cert".to_string(),
        chain: r#"-----BEGIN CERTIFICATE-----
MIIC6jCCApCgAwIBAgIULOnT9JtSjwzSk5XUCy4lzAXgzsMwCgYIKoZIzj0EAwQw
gZYxHDAaBgNVBAMME2NhLmRldi5tZGwtcGx1cy5jb20xCzAJBgNVBAYTAkNIMQ8w
DQYDVQQHDAZadXJpY2gxFDASBgNVBAoMC1Byb2NpdmlzIEFHMR4wHAYDVQQLDBVD
ZXJ0aWZpY2F0ZSBBdXRob3JpdHkxIjAgBgkqhkiG9w0BCQEWE3N1cHBvcnRAcHJv
Y2l2aXMuY2gwHhcNMjUwMzEzMTQzNzAwWhcNMzUwMzExMTQzNzAwWjCBljEcMBoG
A1UEAwwTY2EuZGV2Lm1kbC1wbHVzLmNvbTELMAkGA1UEBhMCQ0gxDzANBgNVBAcM
Blp1cmljaDEUMBIGA1UECgwLUHJvY2l2aXMgQUcxHjAcBgNVBAsMFUNlcnRpZmlj
YXRlIEF1dGhvcml0eTEiMCAGCSqGSIb3DQEJARYTc3VwcG9ydEBwcm9jaXZpcy5j
aDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABC8hfYMdzhP87J1EnaaIInDNqGeb
PugTdzANq8kd2no4Xav/cyHsOVCe6FL7yYHButVR7xrmCbQip/0ctE0cdrejgbkw
gbYwDgYDVR0PAQH/BAQDAgEGMDAGA1UdHwQpMCcwJaAjoCGGH2h0dHA6Ly9jYS5k
ZXYubWRsLXBsdXMuY29tL2NybC8wHgYDVR0SBBcwFYITY2EuZGV2Lm1kbC1wbHVz
LmNvbTASBgNVHRMBAf8ECDAGAQH/AgEAMB0GA1UdDgQWBBTlL0m2S8gpkPlLfxPs
QM9qwqL4cDAfBgNVHSMEGDAWgBTlL0m2S8gpkPlLfxPsQM9qwqL4cDAKBggqhkjO
PQQDBANIADBFAiAwMs/rQEDwt0HbrAt4lvAwT3jrtqqR4BzZDQhqqh8zyAIhAKTY
qzmSNPsC3TZzs4uCBIsS3LKDZHCktmj3La1PCGSS
-----END CERTIFICATE-----
"#
        .to_string(),
        fingerprint: "fingerprint".to_string(),
        state: CertificateState::Active,
        roles: vec![],
        key: Some(
            Key {
                storage: Some(KeyStorage {
                    id: "INTERNAL".into(),
                    key_reference: Some(b"reference".into()),
                }),
                ..dummy_key()
            }
            .into(),
        ),
    }
}

fn empty_crl() -> Vec<u8> {
    hex_literal::hex!(
        "3082011f3081f2020101300506032b6570308196311c301a06035504030c1363612e6465762e6d646c2d706c75732e636f6d310b3009060355040613024348310f300d06035504070c065a757269636831143012060355040a0c0b50726f6369766973204147311e301c060355040b0c15436572746966696361746520417574686f726974793122302006092a864886f70d0109011613737570706f72744070726f63697669732e6368170d3236303132313130343835355a170d3236303132313130343930355aa02f302d301f0603551d23041830168014e52f49b64bc82990f94b7f13ec40cf6ac2a2f870300a0603551d140403020100300506032b6570032100abababababababababababababababababababababababababababababababab"
    ).to_vec()
}
