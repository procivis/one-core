use one_dto_mapper::{From, Into};
use shared_types::RemoteEntityCacheEntryId;
use strum::EnumIter;
use time::OffsetDateTime;

use super::list_filter::ListFilterValue;
use crate::model::list_filter::StringMatch;
use crate::provider::remote_entity_storage::RemoteEntityType;

#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "mock"), derive(PartialEq))]
pub struct RemoteEntityCacheEntry {
    pub id: RemoteEntityCacheEntryId,

    pub created_date: OffsetDateTime,
    pub last_modified: OffsetDateTime,
    pub last_used: OffsetDateTime,
    pub expiration_date: Option<OffsetDateTime>,

    pub key: String,
    pub value: Vec<u8>,

    pub r#type: CacheType,
    pub media_type: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, From, Into, EnumIter)]
#[from(RemoteEntityType)]
#[into(RemoteEntityType)]
pub enum CacheType {
    DidDocument,
    JsonLdContext,
    StatusListCredential,
    VctMetadata,
    JsonSchema,
    TrustList,
    X509Crl,
    AndroidAttestationCrl,
    OpenIdMetadataHolder,
    OpenIdMetadataIssuer,
    WalletProviderMetadata,
    RemoteTrustCollection,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RemoteEntityCacheEntryFilterValue {
    Key(StringMatch),
    Types(Vec<CacheType>),
}

impl ListFilterValue for RemoteEntityCacheEntryFilterValue {}
