use autometrics::autometrics;
use migration::supported_db_type::WithSupportedDbType;
use one_core::model::common::LockType;
use one_core::model::did::{
    Did, DidFilterValue, DidListQuery, GetDidList, RelatedKey, SortableDidColumn, UpdateDidRequest,
};
use one_core::repository::did_repository::DidRepository;
use one_core::repository::error::{DataLayerError, EntityKind};
use sea_orm::{
    ColumnTrait, EntityTrait, JoinType, QueryFilter, QueryOrder, QuerySelect, RelationTrait,
    Select, Set, Unchanged,
};
use shared_types::{DidId, DidValue, OrganisationId};

use super::DidProvider;
use super::mapper::{did_from_model, did_hash};
use crate::common::list_query_with_custom_model;
use crate::entity::{did, identifier, key_did};
use crate::list_query_generic::{SelectWithFilterJoin, SelectWithListQuery};
use crate::mapper::{map_lock_type, to_data_layer_error, to_update_data_layer_error};

/// The DID type is derived from `identifier.is_remote`, so the related identifier (via
/// `identifier.did_id`) must be joined when filtering or sorting by type.
fn with_identifier_join(
    mut query: Select<did::Entity>,
    query_params: &DidListQuery,
) -> Select<did::Entity> {
    let sorted_by_is_remote = query_params
        .sorting
        .as_ref()
        .is_some_and(|sorting| sorting.column == SortableDidColumn::IsRemote);
    let filtered_by_is_remote = query_params.filtering.as_ref().is_some_and(|filter| {
        filter.contains(&|value| matches!(value, DidFilterValue::IsRemote(_)))
    });

    if sorted_by_is_remote || filtered_by_is_remote {
        query = query.join(JoinType::LeftJoin, identifier::Relation::Did.def().rev());
    }

    if sorted_by_is_remote {
        // With DISTINCT (key filters), Postgres and MySQL reject an ORDER BY column unless selected
        query = query.column_as(identifier::Column::IsRemote, "identifier_is_remote");
    }

    query
}

#[autometrics]
#[async_trait::async_trait]
impl DidRepository for DidProvider {
    async fn get_did(&self, id: &DidId, lock: Option<LockType>) -> Result<Did, DataLayerError> {
        let select = did::Entity::find_by_id(id);
        let select = match lock {
            None => select,
            Some(lock) => select.lock(map_lock_type(lock)),
        };
        let did = select
            .one(&self.db)
            .await
            .map_err(|e| DataLayerError::Db(e.into()))?
            .ok_or_else(|| DataLayerError::EntityNotFound {
                kind: EntityKind::Did,
                id: (*id).into(),
            })?;

        Ok(did_from_model(
            did,
            &self.db,
            &self.organisation_repository,
            &self.key_repository,
        ))
    }

    async fn get_did_by_value(
        &self,
        value: &DidValue,
        organisation: Option<Option<OrganisationId>>,
    ) -> Result<Option<Did>, DataLayerError> {
        let mut query = did::Entity::find()
            .filter(did::Column::DidHash.eq(did_hash(value)))
            .filter(did::Column::DeletedAt.is_null());

        if let Some(organisation_filter) = organisation {
            query = match organisation_filter {
                Some(organisation_id) => {
                    query.filter(did::Column::OrganisationId.eq(organisation_id))
                }
                None => query.filter(did::Column::OrganisationId.is_null()),
            }
        }

        let did = query
            .one(&self.db)
            .await
            .map_err(|e| DataLayerError::Db(e.into()))?;

        Ok(did.map(|did| {
            did_from_model(
                did,
                &self.db,
                &self.organisation_repository,
                &self.key_repository,
            )
        }))
    }

    async fn get_did_list(&self, query_params: DidListQuery) -> Result<GetDidList, DataLayerError> {
        let query = did::Entity::find().filter(did::Column::DeletedAt.is_null());
        let query = with_identifier_join(query, &query_params)
            .with_filter_join(&query_params)
            .with_list_query(&query_params, self.db.supported_db_type())
            .order_by_desc(did::Column::CreatedDate)
            .order_by_desc(did::Column::Id);

        list_query_with_custom_model(query, query_params, &self.db, |did| {
            Ok(did_from_model(
                did,
                &self.db,
                &self.organisation_repository,
                &self.key_repository,
            ))
        })
        .await
    }

    #[tracing::instrument(level = "debug", skip_all, err(level = "warn"))]
    async fn create_did(&self, request: Did) -> Result<DidId, DataLayerError> {
        let did_id = request.id;
        let keys = request.keys.to_owned();

        self.db
            .tx(async {
                did::Entity::insert(did::ActiveModel::from(request))
                    .exec_without_returning(&self.db)
                    .await
                    .map_err(to_data_layer_error)?;

                let keys = keys.as_ref().await?;
                if !keys.is_empty() {
                    key_did::Entity::insert_many(
                        keys.into_iter()
                            .map(|key| key_did::ActiveModel {
                                did_id: Set(did_id),
                                key_id: Set(key.key.id),
                                role: Set(key.role.into()),
                                reference: Set(key.reference.to_owned()),
                            })
                            .collect::<Vec<_>>(),
                    )
                    .exec(&self.db)
                    .await
                    .map_err(to_data_layer_error)?;
                }

                Ok::<_, DataLayerError>(())
            })
            .await??;

        Ok(did_id)
    }

    #[tracing::instrument(level = "debug", skip_all, err(level = "warn"))]
    async fn update_did(
        &self,
        id: &DidId,
        request: UpdateDidRequest,
    ) -> Result<(), DataLayerError> {
        let UpdateDidRequest { deactivated, log } = request;

        let did: did::ActiveModel = did::ActiveModel {
            id: Unchanged(*id),
            deactivated: deactivated.map(Set).unwrap_or_default(),
            log: log.map(Set).unwrap_or_default(),
            ..Default::default()
        };

        did::Entity::update(did)
            .exec_without_returning(&self.db)
            .await
            .map_err(to_update_data_layer_error)?;

        Ok(())
    }

    #[tracing::instrument(level = "debug", skip_all, err(level = "warn"))]
    async fn update_did_keys(
        &self,
        id: &DidId,
        keys: Vec<RelatedKey>,
    ) -> Result<(), DataLayerError> {
        self.db
            .tx(async {
                did::Entity::update(did::ActiveModel {
                    id: Unchanged(*id),
                    last_modified: Set(one_core::clock::now_utc()),
                    ..Default::default()
                })
                .exec_without_returning(&self.db)
                .await
                .map_err(to_update_data_layer_error)?;

                key_did::Entity::delete_many()
                    .filter(key_did::Column::DidId.eq(*id))
                    .exec(&self.db)
                    .await
                    .map_err(to_update_data_layer_error)?;

                if !keys.is_empty() {
                    key_did::Entity::insert_many(keys.into_iter().map(|key| {
                        key_did::ActiveModel {
                            did_id: Set(*id),
                            key_id: Set(key.key.id),
                            role: Set(key.role.into()),
                            reference: Set(key.reference),
                        }
                    }))
                    .exec(&self.db)
                    .await
                    .map_err(to_update_data_layer_error)?;
                }
                Ok::<_, DataLayerError>(())
            })
            .await?
    }

    async fn delete_did(&self, did: &Did) -> Result<(), DataLayerError> {
        let now = one_core::clock::now_utc();

        let update_model = did::ActiveModel {
            id: Unchanged(did.id),
            deleted_at: Set(Some(now)),
            ..Default::default()
        };

        did::Entity::update(update_model)
            .validate()
            .map_err(to_update_data_layer_error)?
            .filter(did::Column::DeletedAt.is_null())
            .exec_without_returning(&self.db)
            .await
            .map(|_| ())
            .map_err(to_update_data_layer_error)
    }

    async fn hard_delete(&self, id: &DidId) -> Result<(), DataLayerError> {
        self.db
            .tx(async {
                key_did::Entity::delete_many()
                    .filter(key_did::Column::DidId.eq(*id))
                    .exec(&self.db)
                    .await
                    .map_err(to_update_data_layer_error)?;
                did::Entity::delete_by_id(*id)
                    .exec(&self.db)
                    .await
                    .map_err(to_update_data_layer_error)?;
                Ok::<_, DataLayerError>(())
            })
            .await?
    }
}
