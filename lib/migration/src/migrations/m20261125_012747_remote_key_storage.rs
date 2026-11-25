use sea_orm_migration::prelude::*;
use sea_orm_migration::schema::string_null;
use sea_orm_migration_sqlite::{SchemaManagerExt, TableExt};

use crate::migrations::m20260417_150300_initial::Key;
use crate::supported_db_type::{SupportedDbType, WithSupportedDbType};

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        match manager.supported_db_type() {
            SupportedDbType::Sqlite => {
                manager
                    .recreate_table(
                        Table::recreate()
                            .table(Key::Table)
                            .modify_column(string_null(Key::StorageType))
                            .to_owned(),
                    )
                    .await?;
            }
            r#type @ (SupportedDbType::MySql | SupportedDbType::Postgres) => {
                manager
                    .alter_table(
                        Table::alter()
                            .table(Key::Table)
                            .modify_column(string_null(Key::StorageType))
                            .to_owned(),
                    )
                    .await?;
                if r#type == SupportedDbType::MySql {
                    // MODIFY COLUMN on a nullable column implicitly adds `DEFAULT NULL`
                    manager
                        .get_connection()
                        .execute_unprepared(
                            "ALTER TABLE `key` ALTER COLUMN `storage_type` DROP DEFAULT",
                        )
                        .await?;
                }
            }
        }

        manager
            .exec_stmt(
                Query::update()
                    .table(Key::Table)
                    .value(Key::StorageType, Option::<String>::None)
                    .and_where(Expr::col(Key::KeyReference).is_null())
                    .to_owned(),
            )
            .await?;

        Ok(())
    }
}
