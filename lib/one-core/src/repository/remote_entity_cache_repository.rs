use shared_types::RemoteEntityCacheEntryId;

use super::error::DataLayerError;
use crate::model::list_filter::ListFilterCondition;
use crate::model::remote_entity_cache::{
    CacheType, RemoteEntityCacheEntry, RemoteEntityCacheEntryFilterValue,
};

#[cfg_attr(any(test, feature = "mock"), mockall::automock)]
#[async_trait::async_trait]
pub trait RemoteEntityCacheRepository: Send + Sync {
    async fn create(
        &self,
        request: RemoteEntityCacheEntry,
    ) -> Result<RemoteEntityCacheEntryId, DataLayerError>;

    async fn delete_expired_or_least_used(
        &self,
        r#type: CacheType,
        target_max_size: u32,
    ) -> Result<(), DataLayerError>;

    async fn delete_all(&self, r#type: Option<Vec<CacheType>>) -> Result<(), DataLayerError>;

    async fn delete_entries(
        &self,
        filter: ListFilterCondition<RemoteEntityCacheEntryFilterValue>,
    ) -> Result<(), DataLayerError>;

    async fn get_by_id(
        &self,
        id: &RemoteEntityCacheEntryId,
    ) -> Result<RemoteEntityCacheEntry, DataLayerError>;

    async fn get_by_key(&self, key: &str)
    -> Result<Option<RemoteEntityCacheEntry>, DataLayerError>;

    async fn get_repository_size(&self, r#type: CacheType) -> Result<u32, DataLayerError>;

    async fn update(&self, request: RemoteEntityCacheEntry) -> Result<(), DataLayerError>;
}
