use std::ffi::OsStr;
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

use one_crypto::hasher::sha256::SHA256;
use shared_types::{HistoryId, OrganisationId};
use zip::write::SimpleFileOptions;

use super::dto::MetadataDTO;
use super::error::BackupServiceError;
use crate::model::history::{
    History, HistoryAction, HistoryEntityType, HistoryMetadata, HistorySource,
};

const DB_FILE: &str = "database.sqlite3";
const METADATA_FILE: &str = "metadata.json";

const MAX_DB_FILE_SIZE: u64 = 250 * 1024 * 1024; // 250MiB
const MAX_METADATA_FILE_SIZE: u64 = 64 * 1024; // 64KiB

pub(super) fn hash_reader<T: Read + Seek>(reader: &mut T) -> Result<String, BackupServiceError> {
    let hash = SHA256::hash_reader(reader)?;
    let hash = hex::encode(hash);

    reader.seek(SeekFrom::Start(0))?;

    Ok(hash)
}

pub(super) fn build_metadata_file_content<T: Read + Seek>(
    db_file: &mut T,
    db_version: String,
) -> Result<MetadataDTO, BackupServiceError> {
    Ok(MetadataDTO {
        db_version,
        db_hash: hash_reader(db_file)?,
        created_at: crate::clock::now_utc(),
    })
}

fn add_to_zip<T: Write + Seek>(
    name: &str,
    content: &mut impl Read,
    archive: &mut zip::ZipWriter<T>,
) -> Result<(), BackupServiceError> {
    archive.start_file(name, SimpleFileOptions::default())?;
    io::copy(content, archive)?;
    Ok(())
}

pub(super) fn create_zip<T: Write + Seek>(
    mut db_file: impl Read,
    metadata: MetadataDTO,
    zip_file: T,
) -> Result<T, BackupServiceError> {
    let mut archive = zip::ZipWriter::new(zip_file);

    add_to_zip(DB_FILE, &mut db_file, &mut archive)?;
    add_to_zip(
        METADATA_FILE,
        &mut Cursor::new(serde_json::to_vec(&metadata)?),
        &mut archive,
    )?;

    let mut writer = archive.finish()?;
    writer.seek(SeekFrom::Start(0))?;

    Ok(writer)
}

/// Fails once the decompressed entry exceeds `max_size`, regardless of the size the archive declares
fn extract_from_zip<T: Read + Seek>(
    archive: &mut zip::ZipArchive<T>,
    name: &'static str,
    max_size: u64,
    output: &mut impl Write,
) -> Result<(), BackupServiceError> {
    let entry = archive.by_name(name)?;
    let copied = io::copy(&mut entry.take(max_size + 1), output)?;
    if copied > max_size {
        return Err(BackupServiceError::FileTooLarge { name, max_size });
    }
    Ok(())
}

pub(super) fn get_metadata_from_zip<T: Read + Seek>(
    zip_file: &mut T,
) -> Result<MetadataDTO, BackupServiceError> {
    let mut archive = zip::ZipArchive::new(zip_file)?;

    let mut metadata = vec![];
    extract_from_zip(
        &mut archive,
        METADATA_FILE,
        MAX_METADATA_FILE_SIZE,
        &mut metadata,
    )?;
    let metadata = serde_json::from_slice(&metadata)?;

    archive.into_inner().seek(SeekFrom::Start(0))?;

    Ok(metadata)
}

pub(super) fn load_db_from_zip<T: Read + Seek, K: Write + Seek>(
    zip_file: T,
    output_file: &mut K,
) -> Result<(), BackupServiceError> {
    let mut archive = zip::ZipArchive::new(zip_file)?;

    extract_from_zip(&mut archive, DB_FILE, MAX_DB_FILE_SIZE, output_file)?;
    output_file.seek(SeekFrom::Start(0))?;

    Ok(())
}

pub(super) fn create_backup_history_event(
    organisation_id: OrganisationId,
    name: String,
    action: HistoryAction,
    metadata: Option<HistoryMetadata>,
) -> History {
    History {
        id: HistoryId::new(),
        created_date: crate::clock::now_utc(),
        action,
        name,
        source: HistorySource::Core,
        target: None,
        entity_id: None,
        entity_type: HistoryEntityType::Backup,
        metadata,
        metadata_blob_id: None,
        organisation_id: Some(organisation_id),
        user: None,
    }
}

pub(super) fn dir_path_from_file_path<T: ?Sized + AsRef<OsStr>>(
    file_path: &T,
) -> Result<PathBuf, BackupServiceError> {
    let file_path = PathBuf::from(file_path);
    Ok(file_path
        .parent()
        .ok_or(BackupServiceError::InvalidPath(
            "Failed to find parent directory".to_string(),
        ))?
        .to_path_buf())
}

#[cfg(test)]
mod test {
    use std::assert_matches;

    use similar_asserts::assert_eq;

    use super::*;

    fn zip_with_entry(name: &str, content: &[u8]) -> zip::ZipArchive<Cursor<Vec<u8>>> {
        let mut writer = zip::ZipWriter::new(Cursor::new(vec![]));
        writer
            .start_file(name, SimpleFileOptions::default())
            .unwrap();
        writer.write_all(content).unwrap();
        zip::ZipArchive::new(writer.finish().unwrap()).unwrap()
    }

    #[test]
    fn test_extract_from_zip_within_limit() {
        let mut archive = zip_with_entry(DB_FILE, &[0; 1024]);

        let mut output = vec![];
        extract_from_zip(&mut archive, DB_FILE, 1024, &mut output).unwrap();
        assert_eq!(output, vec![0; 1024]);
    }

    #[test]
    fn test_extract_from_zip_exceeding_limit() {
        let mut archive = zip_with_entry(DB_FILE, &[0; 1025]);

        let result = extract_from_zip(&mut archive, DB_FILE, 1024, &mut io::sink());
        assert_matches!(
            result,
            Err(BackupServiceError::FileTooLarge {
                name: DB_FILE,
                max_size: 1024
            })
        );
    }
}
