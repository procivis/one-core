//! Moves the published content of revocation lists (`formatted_list`) to the blob storage.
//!
//! Adding a list entry checks its foreign key with a shared lock on the `revocation_list` row.
//! Publishing locks and updates the list's blob instead, which only the list row references, so
//! adding entries and publishing a list never wait for each other.
//!
//! The blobs of existing lists reuse the id of their list.
//!
//! Also indexes list entries by list and state: rendering a list reads only its revoked and
//! suspended entries, and does so while holding the publication lock.

use sea_orm_migration::prelude::*;
use sea_orm_migration_sqlite::{SchemaManagerExt, TableExt};

use crate::datatype::{uuid_char, uuid_char_null};
use crate::foreign_key::{disable_foreign_key_checks, enable_foreign_key_checks};
use crate::migrations::m20260417_150300_initial::BlobStorage;
use crate::supported_db_type::{SupportedDbType, WithSupportedDbType};

const ENTRY_STATE_INDEX: &str = "index-RevocationListEntry-RevocationListId-State";
const FK_FORMATTED_LIST_BLOB: &str = "fk_revocation_list_formatted_list_blob_id";
const REVOCATION_LIST_BLOB_TYPE: &str = "REVOCATION_LIST";

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if !manager
            .has_index("revocation_list_entry", ENTRY_STATE_INDEX)
            .await?
        {
            manager
                .create_index(
                    Index::create()
                        .name(ENTRY_STATE_INDEX)
                        .table(RevocationListEntry::Table)
                        .col(RevocationListEntry::RevocationListId)
                        .col(RevocationListEntry::State)
                        .to_owned(),
                )
                .await?;
        }

        if !manager
            .has_column("revocation_list", "formatted_list")
            .await?
        {
            return Ok(());
        }

        copy_formatted_lists_to_blobs(manager).await?;

        if manager.supported_db_type() == SupportedDbType::Sqlite {
            up_sqlite(manager).await
        } else {
            up_sane(manager).await
        }
    }
}

async fn copy_formatted_lists_to_blobs(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    let already_copied = Query::select()
        .expr(Expr::value(1))
        .from(BlobStorage::Table)
        .and_where(
            Expr::col((BlobStorage::Table, BlobStorage::Id))
                .equals((RevocationList::Table, RevocationList::Id)),
        )
        .to_owned();

    manager
        .exec_stmt(
            Query::insert()
                .into_table(BlobStorage::Table)
                .columns([
                    BlobStorage::Id,
                    BlobStorage::CreatedDate,
                    BlobStorage::LastModified,
                    BlobStorage::Type,
                    BlobStorage::Value,
                ])
                .select_from(
                    Query::select()
                        .columns([
                            (RevocationList::Table, RevocationList::Id),
                            (RevocationList::Table, RevocationList::CreatedDate),
                            (RevocationList::Table, RevocationList::LastModified),
                        ])
                        .expr(Expr::value(REVOCATION_LIST_BLOB_TYPE))
                        .column((RevocationList::Table, RevocationList::FormattedList))
                        .from(RevocationList::Table)
                        .and_where(Expr::exists(already_copied).not())
                        .to_owned(),
                )
                .map_err(|error| DbErr::Migration(error.to_string()))?
                .to_owned(),
        )
        .await
}

fn formatted_list_blob_foreign_key() -> ForeignKeyCreateStatement {
    ForeignKey::create()
        .name(FK_FORMATTED_LIST_BLOB)
        .from_tbl(RevocationList::Table)
        .from_col(RevocationList::FormattedListBlobId)
        .to_tbl(BlobStorage::Table)
        .to_col(BlobStorage::Id)
        .to_owned()
}

async fn up_sane(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    if !manager
        .has_column("revocation_list", "formatted_list_blob_id")
        .await?
    {
        manager
            .alter_table(
                Table::alter()
                    .table(RevocationList::Table)
                    .add_column(uuid_char_null(RevocationList::FormattedListBlobId))
                    .to_owned(),
            )
            .await?;
    }

    manager
        .exec_stmt(
            Query::update()
                .table(RevocationList::Table)
                .value(
                    RevocationList::FormattedListBlobId,
                    Expr::col(RevocationList::Id),
                )
                .and_where(Expr::col(RevocationList::FormattedListBlobId).is_null())
                .to_owned(),
        )
        .await?;

    manager
        .alter_table(
            Table::alter()
                .table(RevocationList::Table)
                .modify_column(uuid_char(RevocationList::FormattedListBlobId))
                .to_owned(),
        )
        .await?;

    manager
        .alter_table(
            Table::alter()
                .table(RevocationList::Table)
                .add_foreign_key(formatted_list_blob_foreign_key().get_foreign_key())
                .to_owned(),
        )
        .await?;

    manager
        .alter_table(
            Table::alter()
                .table(RevocationList::Table)
                .drop_column(RevocationList::FormattedList)
                .to_owned(),
        )
        .await
}

async fn up_sqlite(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    disable_foreign_key_checks(manager).await?;

    manager
        .recreate_table(
            Table::recreate()
                .table(RevocationList::Table)
                .add_column_with_value(
                    uuid_char(RevocationList::FormattedListBlobId),
                    Expr::col(RevocationList::Id),
                )
                .add_foreign_key(formatted_list_blob_foreign_key())
                .drop_column(RevocationList::FormattedList)
                .to_owned(),
        )
        .await?;

    enable_foreign_key_checks(manager).await
}

#[derive(DeriveIden)]
enum RevocationList {
    Table,
    Id,
    CreatedDate,
    LastModified,
    FormattedList,
    FormattedListBlobId,
}

#[derive(DeriveIden)]
enum RevocationListEntry {
    Table,
    RevocationListId,
    State,
}
