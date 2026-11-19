use async_trait::async_trait;
use shared_types::BlobId;

use crate::model::blob::{Blob, UpdateBlobRequest};
use crate::repository::error::DataLayerError;

#[async_trait]
pub trait BlobRepository: Send + Sync {
    async fn create(&self, blob: Blob) -> Result<(), DataLayerError>;

    async fn get(&self, id: &BlobId) -> Result<Option<Blob>, DataLayerError>;

    async fn update(&self, id: &BlobId, update: UpdateBlobRequest) -> Result<(), DataLayerError>;

    async fn delete(&self, id: &BlobId) -> Result<(), DataLayerError>;

    async fn delete_many(&self, ids: &[BlobId]) -> Result<(), DataLayerError>;

    /// Locks the given blobs for update until the end of the current transaction, in id order.
    ///
    /// Fails if any of the blobs does not exist.
    async fn lock(&self, ids: &[BlobId]) -> Result<(), DataLayerError>;
}
