use std::fmt::{Display, Formatter};

use async_trait::async_trait;
use proc_macros::provider_mock;
use shared_types::BlobId;

use crate::config::core_config::BlobStorageType;
use crate::model::blob::{Blob, UpdateBlobRequest};
use crate::provider::Provider;
use crate::provider::blob_storage::error::BlobStorageError;

mod db;
mod decorators;
pub mod error;
pub mod provider;

#[provider_mock]
#[async_trait]
pub trait BlobStorage: Provider + Send + Sync {
    async fn create(&self, blob: Blob) -> Result<(), BlobStorageError>;

    async fn get(&self, id: &BlobId) -> Result<Option<Blob>, BlobStorageError>;

    async fn update(&self, id: &BlobId, update: UpdateBlobRequest) -> Result<(), BlobStorageError>;

    async fn delete(&self, id: &BlobId) -> Result<(), BlobStorageError>;

    async fn delete_many(&self, ids: &[BlobId]) -> Result<(), BlobStorageError>;

    /// Locks the given blobs until the end of the current transaction.
    ///
    /// Take this lock before reading whatever the new content of a blob is computed from, so
    /// that concurrent updates of the same blob are serialized and none of them is lost. Blobs
    /// are locked in id order, so callers locking overlapping sets of blobs cannot deadlock.
    /// Fails if any of the blobs does not exist.
    ///
    /// The lock is only meaningful for storage that takes part in the database transaction
    /// (`BlobStorageType::Db`): it is released when that transaction ends. A storage outside the
    /// database has no transaction to tie the lock to, so adding one requires redesigning this
    /// operation (and how its callers scope the lock) instead of implementing it as a no-op.
    async fn lock(&self, ids: &[BlobId]) -> Result<(), BlobStorageError>;

    fn config_type(&self) -> BlobStorageType;
}

impl Display for dyn BlobStorage {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "Blob storage `{}`", self.config_type())
    }
}
