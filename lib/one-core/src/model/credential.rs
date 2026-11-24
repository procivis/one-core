use proc_macros::Model;
use shared_types::{
    BlobId, CertificateId, CredentialFormat, CredentialId, CredentialSchemaFormatId,
    CredentialSchemaId, EcosystemId, IdentifierId, InteractionId, IssuanceProtocolId, KeyId,
    OrganisationId, VerificationProtocolId,
};
use strum::{Display, EnumString, IntoStaticStr};
use time::OffsetDateTime;

use super::claim::Claim;
use super::common::GetListResponse;
use super::credential_schema::CredentialSchema;
use super::identifier::Identifier;
use super::interaction::Interaction;
use super::key::Key;
use super::list_query::ListQuery;
use crate::error::{ErrorCode, ErrorCodeMixin, ErrorCodeMixinExt, NestedError};
use crate::model::certificate::Certificate;
use crate::model::credential_schema_format::CredentialSchemaFormat;
use crate::model::history::HistoryErrorMetadata;
use crate::model::list_filter::{ListFilterValue, StringMatch, ValueComparison};
use crate::model::relation::{Related, RelatedVec};

#[derive(Clone, Debug, Model, IntoStaticStr)]
#[cfg_attr(any(test, feature = "mock"), derive(PartialEq))]
pub enum Credential {
    IssuerSingle {
        #[model(nested)]
        common: CredentialCommon,
        issuer: IssuerData,
        webhook_url: Option<String>,
        /// Optional, opaque metadata to allow external clients to store metadata on credentials.
        /// Shared by an entire issuance: batch items read it through their parent.
        subscriber_information: Option<String>,
        claims: RelatedVec<Claim>,
        credential: IssuerCredentialData,
        wallet_instance_attestation_blob_id: Option<BlobId>,
    },
    IssuerBatchParent {
        #[model(nested)]
        common: CredentialCommon,
        issuer: IssuerData,
        webhook_url: Option<String>,
        /// Optional, opaque metadata to allow external clients to store metadata on credentials.
        /// Shared by an entire issuance: batch items read it through their parent.
        subscriber_information: Option<String>,
        claims: RelatedVec<Claim>,
        /// Shared by the batch; items read the instance attestation through their parent.
        wallet_instance_attestation_blob_id: Option<BlobId>,
    },
    IssuerBatchItem {
        #[model(nested)]
        common: CredentialCommon,
        issuer: IssuerData,
        parent: Related<Credential>,
        credential: IssuerCredentialData,
    },
    HolderSingle {
        #[model(nested)]
        common: CredentialCommon,
        credential: HolderCredentialData,
    },
    HolderBatchParent {
        #[model(nested)]
        common: CredentialCommon,
        /// issuance protocol the batch was received with
        protocol: IssuanceProtocolId,
    },
    HolderBatchItem {
        #[model(nested)]
        common: CredentialCommon,
        parent: Related<Credential>,
        credential: HolderCredentialData,
        consumed_at: Option<OffsetDateTime>,
    },
    Verifier {
        #[model(nested)]
        common: CredentialCommon,
        verifier_data: VerifierCredentialData,
    },
}

#[derive(Clone, Debug, Model)]
#[cfg_attr(any(test, feature = "mock"), derive(PartialEq))]
pub struct CredentialCommon {
    #[model(id)]
    pub id: CredentialId,
    pub created_date: OffsetDateTime,
    pub last_modified: OffsetDateTime,
    pub deleted_at: Option<OffsetDateTime>,
    pub issuance_date: Option<OffsetDateTime>,
    pub expires_at: Option<OffsetDateTime>,
    pub interaction: Option<Related<Interaction>>,
    pub redirect_uri: Option<String>,
    pub profile: Option<String>,
    pub ecosystem: Option<EcosystemId>,
    pub schema: Related<CredentialSchema>,
    pub state: CredentialStateEnum,
    pub state_reason: Option<CredentialStateReason>,
}

#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "mock"), derive(PartialEq))]
pub struct IssuerData {
    /// issuance protocol the credential is issued with
    pub protocol: IssuanceProtocolId,
    pub identifier: Related<Identifier>,
    pub certificate: Option<Related<Certificate>>,
    pub signing_key: Related<Key>,
}

#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "mock"), derive(PartialEq))]
pub struct IssuerCredentialData {
    pub format: Related<CredentialSchemaFormat>,
    pub holder_identifier: Option<Related<Identifier>>,
    pub credential_blob_id: Option<BlobId>,
    pub wallet_key_attestation_blob_id: Option<BlobId>,
}

#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "mock"), derive(PartialEq))]
pub struct HolderCredentialData {
    /// issuance protocol the credential was received with
    pub protocol: IssuanceProtocolId,
    pub issuer: IssuerIdentity,
    pub format: Related<CredentialSchemaFormat>,
    pub claims: RelatedVec<Claim>,
    /// Optional local binding; identifier and key are always supplied together.
    pub binding: Option<HolderBinding>,
    pub credential_blob_id: Option<BlobId>,
    pub embedded_disclosure_policy: Option<String>,
}

#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "mock"), derive(PartialEq))]
pub struct HolderBinding {
    pub identifier: Related<Identifier>,
    pub key: Related<Key>,
}

#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "mock"), derive(PartialEq))]
pub struct VerifierCredentialData {
    /// verification protocol the credential was presented with
    pub protocol: VerificationProtocolId,
    pub issuer: IssuerIdentity,
    pub format: Related<CredentialSchemaFormat>,
    pub claims: RelatedVec<Claim>,
    // Optional for legacy reasons only, ISO proximity did not record holder identifiers until v1.88
    pub holder_identifier: Option<Related<Identifier>>,
}

#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "mock"), derive(PartialEq))]
pub struct IssuerIdentity {
    pub identifier: Related<Identifier>,
    pub certificate: Option<Related<Certificate>>,
}

/// Protocol a credential was exchanged with, depending on its role
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialProtocol {
    /// issuer and holder credentials
    Issuance(IssuanceProtocolId),
    /// verifier credentials
    Verification(VerificationProtocolId),
}

impl std::fmt::Display for CredentialProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Issuance(protocol) => protocol.fmt(f),
            Self::Verification(protocol) => protocol.fmt(f),
        }
    }
}

/// Serialized as the plain protocol id. Deserialization needs the credential role to pick the
/// variant, see `CredentialDetailResponseDTO::with_typed_protocol`.
impl serde::Serialize for CredentialProtocol {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl From<CredentialProtocol> for String {
    fn from(value: CredentialProtocol) -> Self {
        value.to_string()
    }
}

/// A credential's common fields and one of its variant-specific data groups.
#[derive(Debug, Clone)]
pub struct CredentialView<'a, T> {
    pub common: &'a CredentialCommon,
    pub data: &'a T,
}

/// Disjoint mutable borrows of a credential's common fields and a data group.
#[derive(Debug)]
pub struct CredentialViewMut<'a, T> {
    pub common: &'a mut CredentialCommon,
    pub data: &'a mut T,
}

#[derive(Debug, thiserror::Error)]
pub enum CredentialModelError {
    #[error("Expected {expected}, got {actual}")]
    UnexpectedVariant {
        expected: &'static str,
        actual: &'static str,
    },
}

impl ErrorCodeMixin for CredentialModelError {
    fn error_code(&self) -> ErrorCode {
        ErrorCode::BR_0047
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Display)]
pub enum CredentialStateEnum {
    Created,
    Pending,
    Offered,
    Accepted,
    Rejected,
    Revoked,
    Suspended {
        suspend_end_date: Option<OffsetDateTime>,
    },
    Error,
    InteractionExpired,
    Expiring,
    Expired,
}

pub type CredentialStateReason = serde_json::Map<String, serde_json::Value>;

impl Credential {
    /// Issuer identity and signing key, including issuer batch parents.
    pub fn issuer(&self) -> Result<CredentialView<'_, IssuerData>, NestedError> {
        match self {
            Self::IssuerSingle { common, issuer, .. }
            | Self::IssuerBatchParent { common, issuer, .. }
            | Self::IssuerBatchItem { common, issuer, .. } => Ok(CredentialView {
                common,
                data: issuer,
            }),
            other => Err(other.unexpected_variant("an issuer credential")),
        }
    }

    pub fn issuer_mut(&mut self) -> Result<CredentialViewMut<'_, IssuerData>, NestedError> {
        match self {
            Self::IssuerSingle { common, issuer, .. }
            | Self::IssuerBatchParent { common, issuer, .. }
            | Self::IssuerBatchItem { common, issuer, .. } => Ok(CredentialViewMut {
                common,
                data: issuer,
            }),
            other => Err(other.unexpected_variant("an issuer credential")),
        }
    }

    /// Concrete issuer credential data; batch parents have no credential data.
    pub fn issuer_credential(
        &self,
    ) -> Result<CredentialView<'_, IssuerCredentialData>, NestedError> {
        match self {
            Self::IssuerSingle {
                common, credential, ..
            }
            | Self::IssuerBatchItem {
                common, credential, ..
            } => Ok(CredentialView {
                common,
                data: credential,
            }),
            other => Err(other.unexpected_variant("a concrete issuer credential")),
        }
    }

    pub fn issuer_credential_mut(
        &mut self,
    ) -> Result<CredentialViewMut<'_, IssuerCredentialData>, NestedError> {
        match self {
            Self::IssuerSingle {
                common, credential, ..
            }
            | Self::IssuerBatchItem {
                common, credential, ..
            } => Ok(CredentialViewMut {
                common,
                data: credential,
            }),
            other => Err(other.unexpected_variant("a concrete issuer credential")),
        }
    }

    /// Concrete holder credential data; holder batch parents have no credential data.
    pub fn holder(&self) -> Result<CredentialView<'_, HolderCredentialData>, NestedError> {
        match self {
            Self::HolderSingle { common, credential }
            | Self::HolderBatchItem {
                common, credential, ..
            } => Ok(CredentialView {
                common,
                data: credential,
            }),
            other => Err(other.unexpected_variant("a concrete holder credential")),
        }
    }

    pub fn holder_mut(
        &mut self,
    ) -> Result<CredentialViewMut<'_, HolderCredentialData>, NestedError> {
        match self {
            Self::HolderSingle { common, credential }
            | Self::HolderBatchItem {
                common, credential, ..
            } => Ok(CredentialViewMut {
                common,
                data: credential,
            }),
            other => Err(other.unexpected_variant("a concrete holder credential")),
        }
    }

    pub fn verifier(&self) -> Result<CredentialView<'_, VerifierCredentialData>, NestedError> {
        match self {
            Self::Verifier {
                common,
                verifier_data,
            } => Ok(CredentialView {
                common,
                data: verifier_data,
            }),
            other => Err(other.unexpected_variant("a verifier credential")),
        }
    }

    pub fn verifier_mut(
        &mut self,
    ) -> Result<CredentialViewMut<'_, VerifierCredentialData>, NestedError> {
        match self {
            Self::Verifier {
                common,
                verifier_data,
            } => Ok(CredentialViewMut {
                common,
                data: verifier_data,
            }),
            other => Err(other.unexpected_variant("a verifier credential")),
        }
    }

    fn unexpected_variant(&self, expected: &'static str) -> NestedError {
        CredentialModelError::UnexpectedVariant {
            expected,
            actual: self.into(),
        }
        .error_while("accessing credential data")
    }

    pub fn common(&self) -> &CredentialCommon {
        match self {
            Self::IssuerSingle { common, .. }
            | Self::IssuerBatchParent { common, .. }
            | Self::IssuerBatchItem { common, .. }
            | Self::HolderSingle { common, .. }
            | Self::HolderBatchParent { common, .. }
            | Self::HolderBatchItem { common, .. }
            | Self::Verifier { common, .. } => common,
        }
    }

    pub fn common_mut(&mut self) -> &mut CredentialCommon {
        match self {
            Self::IssuerSingle { common, .. }
            | Self::IssuerBatchParent { common, .. }
            | Self::IssuerBatchItem { common, .. }
            | Self::HolderSingle { common, .. }
            | Self::HolderBatchParent { common, .. }
            | Self::HolderBatchItem { common, .. }
            | Self::Verifier { common, .. } => common,
        }
    }

    /// Protocol the credential was exchanged with: the issuance protocol for issuer and holder
    /// credentials, the verification protocol for verifier credentials.
    pub fn protocol(&self) -> CredentialProtocol {
        match self {
            Self::IssuerSingle { issuer, .. }
            | Self::IssuerBatchParent { issuer, .. }
            | Self::IssuerBatchItem { issuer, .. } => {
                CredentialProtocol::Issuance(issuer.protocol.clone())
            }
            Self::HolderSingle { credential, .. } | Self::HolderBatchItem { credential, .. } => {
                CredentialProtocol::Issuance(credential.protocol.clone())
            }
            Self::HolderBatchParent { protocol, .. } => {
                CredentialProtocol::Issuance(protocol.clone())
            }
            Self::Verifier { verifier_data, .. } => {
                CredentialProtocol::Verification(verifier_data.protocol.clone())
            }
        }
    }

    /// Issuance protocol of issuer and holder credentials
    pub fn issuance_protocol(&self) -> Result<&IssuanceProtocolId, NestedError> {
        match self {
            Self::IssuerSingle { issuer, .. }
            | Self::IssuerBatchParent { issuer, .. }
            | Self::IssuerBatchItem { issuer, .. } => Ok(&issuer.protocol),
            Self::HolderSingle { credential, .. } | Self::HolderBatchItem { credential, .. } => {
                Ok(&credential.protocol)
            }
            Self::HolderBatchParent { protocol, .. } => Ok(protocol),
            Self::Verifier { .. } => Err(self.unexpected_variant("an issuer or holder credential")),
        }
    }

    /// Role used when mapping a credential to an API or storage model.
    pub fn role(&self) -> CredentialRole {
        match self {
            Self::IssuerSingle { .. }
            | Self::IssuerBatchParent { .. }
            | Self::IssuerBatchItem { .. } => CredentialRole::Issuer,
            Self::HolderSingle { .. }
            | Self::HolderBatchParent { .. }
            | Self::HolderBatchItem { .. } => CredentialRole::Holder,
            Self::Verifier { .. } => CredentialRole::Verifier,
        }
    }

    /// Type used when mapping a credential to an API or storage model.
    pub fn r#type(&self) -> CredentialType {
        match self {
            Self::IssuerSingle { .. } | Self::HolderSingle { .. } | Self::Verifier { .. } => {
                CredentialType::Single
            }
            Self::IssuerBatchParent { .. } | Self::HolderBatchParent { .. } => {
                CredentialType::BatchParent
            }
            Self::IssuerBatchItem { .. } | Self::HolderBatchItem { .. } => {
                CredentialType::BatchItem
            }
        }
    }

    /// The credential that holds the relevant ecosystem history events.
    /// Points to the batch parent for credentials of type [CredentialType::BatchItem]
    pub(crate) fn ecosystem_history_id(&self) -> CredentialId {
        match self {
            Self::IssuerBatchItem { parent, .. } | Self::HolderBatchItem { parent, .. } => {
                parent.id()
            }
            _ => self.common().id,
        }
    }

    pub(crate) fn is_available_for_presentation(&self, now: OffsetDateTime) -> bool {
        let common = self.common();
        if common.deleted_at.is_some()
            || common.state != CredentialStateEnum::Accepted
            || common.expires_at.is_some_and(|expiry| expiry <= now)
        {
            return false;
        }
        match self {
            Self::HolderSingle { .. } => true,
            Self::HolderBatchItem { consumed_at, .. } => consumed_at.is_none(),
            _ => false,
        }
    }
}

impl CredentialStateEnum {
    pub fn suspend_end_date(&self) -> Option<OffsetDateTime> {
        match self {
            Self::Suspended { suspend_end_date } => *suspend_end_date,
            _ => None,
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Rejected | Self::Revoked | Self::Error | Self::InteractionExpired | Self::Expired
        )
    }

    /// State values for repository filters, which match variants regardless of their payload.
    /// Use `is_terminal` to classify a credential's actual state.
    pub fn non_terminal_states() -> &'static [Self] {
        &[
            CredentialStateEnum::Expiring,
            CredentialStateEnum::Created,
            CredentialStateEnum::Pending,
            CredentialStateEnum::Offered,
            CredentialStateEnum::Accepted,
            CredentialStateEnum::Suspended {
                suspend_end_date: None,
            },
        ]
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SortableCredentialColumn {
    CreatedDate,
    SchemaName,
    Issuer,
    State,
    ExpiresAt,
}

pub type GetCredentialList<Count = Option<u64>> = GetListResponse<Credential, Count>;
pub type CredentialListQuery =
    ListQuery<SortableCredentialColumn, CredentialFilterValue, CredentialListIncludeEntityTypeEnum>;

/// Partial repository update. Only fields represented by the stored credential variant may
/// be patched.
#[derive(Clone, Debug, Default)]
#[cfg_attr(any(test, feature = "mock"), derive(PartialEq))]
pub struct UpdateCredentialRequest {
    pub issuer_identifier_id: Option<IdentifierId>,
    pub issuer_certificate_id: Option<CertificateId>,
    pub issuance_date: Option<OffsetDateTime>,
    pub holder_identifier_id: Option<IdentifierId>,
    pub interaction: Option<InteractionId>,
    pub key: Option<KeyId>,
    pub redirect_uri: Option<Option<String>>,
    pub state: Option<CredentialStateEnum>,
    /// Additional context for the `state` update, persisted on the credential.
    /// Ignored if `state` is `None`.
    /// If set to `None` during a state update, the field is cleared.
    pub state_reason: Option<CredentialStateReason>,
    /// Failure context for the history event when transitioning to Error.
    /// Consumed by the history decorator; not stored on the credential.
    pub error_info: Option<HistoryErrorMetadata>,
    pub expires_at: Option<OffsetDateTime>,
    pub consumed_at: Clearable<Option<OffsetDateTime>>,
    pub wallet_key_attestation_blob_id: Option<BlobId>,
    pub wallet_instance_attestation_blob_id: Option<BlobId>,

    pub credential_blob_id: Option<BlobId>,
    pub format: Option<CredentialSchemaFormatId>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Display)]
pub enum CredentialRole {
    Holder,
    Issuer,
    Verifier,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Display)]
pub enum CredentialType {
    Single,
    BatchParent,
    BatchItem,
}

#[derive(Clone, Debug, Eq, PartialEq, Default)]
pub enum Clearable<T> {
    ForceSet(T),
    #[default]
    DontTouch,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CredentialFilterValue {
    ClaimName(StringMatch),
    ClaimValue(StringMatch),
    CredentialSchemaName(StringMatch),
    OrganisationId(OrganisationId),
    Roles(Vec<CredentialRole>),
    CredentialIds(Vec<CredentialId>),
    ParentCredential(CredentialId),
    ParentCredentials(Vec<CredentialId>),
    Consumed(bool),
    CredentialSchemaIds(Vec<CredentialSchemaId>),
    Ecosystems(Vec<EcosystemId>),
    SchemaId(String),
    IssuerIds(Vec<IdentifierId>),
    /// Matches state variants, ignoring suspension dates. Use `SuspendEndDate` to filter dates.
    States(Vec<CredentialStateEnum>),
    Types(Vec<CredentialType>),
    SuspendEndDate(ValueComparison<OffsetDateTime>),
    Profiles(Vec<String>),
    CreatedDate(ValueComparison<OffsetDateTime>),
    LastModified(ValueComparison<OffsetDateTime>),
    IssuanceDate(ValueComparison<OffsetDateTime>),
    RevocationDate(ValueComparison<OffsetDateTime>),
    ExpiresAt(ValueComparison<OffsetDateTime>),
    FormatIds(Vec<CredentialSchemaFormatId>),
    Formats(Vec<CredentialFormat>),
    HasUnconsumedBatchItems(bool),
    /// The accepted, non-deleted, unconsumed item with the earliest expiry per parent and format.
    /// Items without an expiry sort last; ties are broken by descending ID.
    EarliestExpiringBatchItemPerFormat,
    Deleted(bool),
    /// Matches the `monitor_credential_lifetime` wallet attestation flag of the credential schema.
    WuaMonitorCredentialLifetime(bool),
}

impl ListFilterValue for CredentialFilterValue {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExactCredentialFilterColumn {
    Name,
}

#[derive(Clone, Debug, Eq, PartialEq, EnumString, Display)]
#[strum(serialize_all = "camelCase")]
pub enum CredentialListIncludeEntityTypeEnum {
    LayoutProperties,
    Translations,
}
