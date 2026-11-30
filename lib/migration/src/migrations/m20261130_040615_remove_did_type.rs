use sea_orm_migration::prelude::*;

use crate::migrations::m20260417_150300_initial::{Did, Identifier};

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Did::Table)
                    .drop_column(Did::Type)
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name("index-Identifier-DidId-Unique")
                    .unique()
                    .table(Identifier::Table)
                    .col(Identifier::DidId)
                    .to_owned(),
            )
            .await
    }
}
