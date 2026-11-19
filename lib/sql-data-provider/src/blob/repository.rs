use std::collections::HashSet;

use async_trait::async_trait;
use autometrics::autometrics;
use one_core::model::blob::{Blob, UpdateBlobRequest};
use one_core::model::common::LockType;
use one_core::repository::blob_repository::BlobRepository;
use one_core::repository::error::{DataLayerError, EntityKind};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect, Set, Unchanged};
use shared_types::BlobId;

use crate::blob::BlobProvider;
use crate::entity::blob;
use crate::mapper::{map_lock_type, to_data_layer_error, to_update_data_layer_error};

#[autometrics]
#[async_trait]
impl BlobRepository for BlobProvider {
    async fn create(&self, blob: Blob) -> Result<(), DataLayerError> {
        blob::Entity::insert::<blob::ActiveModel>(blob.into())
            .exec(&self.db)
            .await
            .map_err(to_data_layer_error)?;
        Ok(())
    }

    async fn get(&self, id: &BlobId) -> Result<Option<Blob>, DataLayerError> {
        let result = blob::Entity::find_by_id(id)
            .one(&self.db)
            .await
            .map_err(to_data_layer_error)?
            .map(Blob::from);

        return Ok(result);
    }

    async fn update(&self, id: &BlobId, update: UpdateBlobRequest) -> Result<(), DataLayerError> {
        let update_model = blob::ActiveModel {
            id: Unchanged(*id),
            last_modified: Set(one_core::clock::now_utc()),
            value: update.value.map(Set).unwrap_or_default(),
            ..Default::default()
        };

        blob::Entity::update(update_model)
            .exec_without_returning(&self.db)
            .await
            .map_err(to_update_data_layer_error)?;

        Ok(())
    }

    async fn delete(&self, id: &BlobId) -> Result<(), DataLayerError> {
        blob::Entity::delete_by_id(id)
            .exec(&self.db)
            .await
            .map_err(to_data_layer_error)?;

        Ok(())
    }

    async fn delete_many(&self, ids: &[BlobId]) -> Result<(), DataLayerError> {
        blob::Entity::delete_many()
            .filter(blob::Column::Id.is_in(ids))
            .exec(&self.db)
            .await
            .map_err(to_data_layer_error)?;

        Ok(())
    }

    async fn lock(&self, ids: &[BlobId]) -> Result<(), DataLayerError> {
        let locked: HashSet<BlobId> = blob::Entity::find()
            .select_only()
            .column(blob::Column::Id)
            .filter(blob::Column::Id.is_in(ids.iter().copied()))
            .order_by_asc(blob::Column::Id)
            .lock(map_lock_type(LockType::Update))
            .into_tuple()
            .all(&self.db)
            .await
            .map_err(to_data_layer_error)?
            .into_iter()
            .collect();

        if let Some(missing) = ids.iter().find(|id| !locked.contains(id)) {
            return Err(DataLayerError::EntityNotFound {
                kind: EntityKind::Blob,
                id: (*missing).into(),
            });
        }

        Ok(())
    }
}
