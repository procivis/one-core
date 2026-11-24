use std::collections::HashMap;

use one_core::model::proof::{
    ExactProofFilterColumn, ProofRole, ProofStateEnum, SortableProofColumn,
};
use one_core::provider::transaction_data::{
    TransactionDataDisplayAttribute, TransactionDataDisplayValue,
};
use one_core::provider::verification_protocol::dto::{
    ApplicableCredential, CredentialDetailClaimExtResponseDTO,
    CredentialQueryFailureHintResponseDTO, CredentialQueryFailureReasonEnum,
    CredentialQueryResponseDTO, CredentialSetResponseDTO, DisclosurePolicyViolation,
    PresentationDefinitionV2ResponseDTO,
};
use one_core::service::error::ServiceError;
use one_core::service::proof::dto::{
    CreateProofRequestDTO, CreateProofRequestTransactionDataDTO, ProofClaimDTO, ProofClaimValueDTO,
    ProofDetailResponseDTO, ProofFilterParamsDTO, ProofInputDTO, ProofListItemResponseDTO,
    ShareProofRequestDTO, ShareProofRequestParamsDTO,
};
use one_dto_mapper::{
    From, Into, TryFrom, TryInto, convert_inner, convert_inner_of_inner, try_convert_inner,
};
use proc_macros::{ModifySchema, options_not_nullable};
use serde::{Deserialize, Serialize};
use shared_types::{
    CertificateId, CredentialSchemaId, DidId, EcosystemId, I18nString, IdentifierId, KeyId,
    OrganisationId, ProofId, ProofSchemaId, TransactionDataId, TransportId, VerificationProtocolId,
};
use standardized_types::openid4vp::ClientIdPrefix;
use standardized_types::openid4vp::dcql::CredentialQueryId;
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};

use crate::deserialize::deserialize_timestamp;
use crate::dto::common::ListQueryParamsRest;
use crate::dto::common::ecosystem::EcosystemErrorsRestDTO;
use crate::dto::common::trust_detail::{
    EudiTrustInformationResponseRestDTO, TrustInformationDetailResponseRestEnum,
};
use crate::dto::mapper::fallback_organisation_id_from_session;
use crate::endpoint::certificate::dto::CertificateResponseRestDTO;
use crate::endpoint::credential::dto::{
    CredentialDetailClaimResponseRestDTO, CredentialDetailClaimValueResponseRestDTO,
    GetCredentialResponseRestDTO, TrustInformationRestDTO,
};
use crate::endpoint::credential_schema::dto::{
    CredentialClaimSchemaResponseRestDTO, CredentialSchemaListItemResponseRestDTO,
    CredentialSchemaResponseRestDTO,
};
use crate::endpoint::identifier::dto::GetIdentifierListItemResponseRestDTO;
use crate::endpoint::proof_schema::dto::{
    GetProofSchemaListItemResponseRestDTO, ProofClaimSchemaResponseRestDTO,
};
use crate::mapper::MapperError;
use crate::serialize::{front_time, front_time_option};

/// The state representation of the proof request in the system.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize, ToSchema, From, Into)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[from(ProofStateEnum)]
#[into(ProofStateEnum)]
pub(crate) enum ProofStateRestEnum {
    Created,
    Pending,
    Requested,
    Accepted,
    Rejected,
    Retracted,
    Error,
    InteractionExpired,
}

/// The role the system has in relation to the proof.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize, ToSchema, From, Into)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[from(ProofRole)]
#[into(ProofRole)]
pub(crate) enum ProofRoleRestEnum {
    Holder,
    Verifier,
}

#[options_not_nullable(skip_serializing_none = false)]
#[derive(Clone, Debug, Deserialize, ToSchema, Into, ModifySchema)]
#[into(CreateProofRequestDTO)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CreateProofRequestRestDTO {
    /// Choose a proof schema to use.
    pub proof_schema_id: ProofSchemaId,
    #[into(rename = "verifier_did_id")]
    #[schema(
        example = "<uuid; did identifier>",
        deprecated = true,
        value_type = Option<Uuid>
    )]
    /// Choose a DID to use as an identifier.
    pub verifier_did: Option<DidId>,
    #[into(rename = "verifier_identifier_id")]
    #[schema(example = "<uuid; identifier id>")]
    /// Choose an identifier to use when making the request.
    pub verifier: Option<IdentifierId>,
    /// Specify the verification protocol to use for credential exchange. Check
    /// the `verificationProtocol` object of the configuration for supported options and
    /// reference the configuration instance.
    #[modify_schema(field = verification_protocol)]
    pub protocol: VerificationProtocolId,
    /// When a shared proof is accepted, the holder will be redirected to
    /// the resource specified here, if redirects are enabled in the system
    /// configuration. The URI must use a scheme (for example `https`, `myapp`)
    /// that is allowed by the system configuration.
    pub redirect_uri: Option<String>,
    /// If multiple keys are specified for the authentication method of the
    /// DID, use this value to specify which key should be used as the
    /// authentication method for this proof request. If a key isn't
    /// specified here, the first key listed during DID creation will be
    /// used.
    pub verifier_key: Option<KeyId>,
    /// If multiple active certificates are available under the verifier,
    /// use this value to specify which certificate should be used
    /// for this proof request. If a certificate isn't specified here,
    /// an active certificate will be used.
    pub verifier_certificate: Option<CertificateId>,
    /// Not for use via the API; for ISO mDL verification over BLE using the
    /// SDK.
    #[into(with_fn = convert_inner)]
    pub iso_mdl_engagement: Option<String>,
    /// Specify the transport protocol to use for credential exchange. Check
    /// the `transport` object of the configuration for supported options and
    /// reference the configuration instance.
    #[into(with_fn = convert_inner)]
    #[modify_schema(field = transport)]
    pub transport: Option<Vec<TransportId>>,
    /// Optional profile to associate with this proof request.
    pub profile: Option<String>,
    /// Not for use via the API; for mobile configurations to specify device
    /// engagement type.
    #[into(with_fn = convert_inner)]
    pub engagement: Option<String>,
    /// Set a webhook URL or MQTT topic to receive notifications of
    /// proof request state changes. See
    /// [Webhooks](https://docs.procivis.ch/webhooks) for configuration.
    pub webhook_destination_url: Option<String>,
    /// Optional subscriber information associated with this proof request.
    pub subscriber_information: Option<String>,
    /// Transaction data for the holder to review and approve, such as a QES
    /// approval or a payment confirmation. The approval is cryptographically
    /// bound to the presented credential. For OpenID4VP verification
    /// protocols only. See
    /// [Transaction Authorization](https://docs.procivis.ch/verify/transaction-authorization).
    #[serde(default)]
    #[into(with_fn = convert_inner)]
    pub transaction_data: Vec<ProofRequestTransactionDataRestDTO>,
    /// Enforce an ecosystem, such as `EUDI`, for this proof request. The
    /// request must meet the ecosystem's constraints, and every presented
    /// credential must resolve as `TRUSTED` under it for the proof request
    /// to reach `ACCEPTED`. If omitted, presented credentials are checked
    /// against all ecosystems available to the organization, without
    /// blocking acceptance. Required if the organization sets
    /// `enforceEcosystemAsVerifier`. See
    /// [Enforcing an Ecosystem as a Verifier](https://docs.procivis.ch/verify/ecosystem-enforcement).
    #[modify_schema(field = ecosystem)]
    pub ecosystem: Option<EcosystemId>,
}

/// Transaction data to include in a proof request.
#[derive(Clone, Debug, Deserialize, ToSchema, Into, ModifySchema)]
#[into(CreateProofRequestTransactionDataDTO)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ProofRequestTransactionDataRestDTO {
    /// The transaction data provider to use.
    #[modify_schema(field = transaction_data_provider)]
    pub r#type: String,
    /// The credential schemas (of the given proof schema) the transaction data
    /// applies to.
    pub credential_schema_ids: Vec<CredentialSchemaId>,
    /// Type-specific transaction data content. Structure varies based on the `type`
    /// value; parameters are given in camelCase.
    #[schema(value_type = Option<Object>)]
    pub data: Option<serde_json::Value>,
}

// list endpoint
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, ToSchema, Into)]
#[serde(rename_all = "camelCase")]
#[into(SortableProofColumn)]
pub(crate) enum SortableProofColumnRestEnum {
    #[serde(rename = "schema.name")]
    SchemaName,
    Verifier,
    CreatedDate,
    State,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, IntoParams, TryInto)]
#[into_params(parameter_in = Query)]
#[serde(rename_all = "camelCase")] // No deny_unknown_fields because of flattening inside GetProofQuery
#[try_into(T = ProofFilterParamsDTO, Error = ServiceError)]
pub(crate) struct ProofsFilterQueryParamsRest {
    /// Return only proof requests with a name starting with this string.
    /// Not case-sensitive.
    #[try_into(infallible)]
    pub name: Option<String>,
    /// Filter by one or more country profiles.
    #[param(rename = "profiles[]")]
    #[try_into(infallible)]
    pub profiles: Option<Vec<String>>,
    /// Filter by one or more proof states.
    #[param(rename = "states[]", inline)]
    #[try_into(infallible, with_fn = convert_inner_of_inner)]
    pub states: Option<Vec<ProofStateRestEnum>>,
    /// Filter proof requests by one or more roles: requested by the system
    /// or received by the system.
    #[param(rename = "roles[]", inline)]
    #[try_into(infallible, with_fn = convert_inner_of_inner)]
    pub roles: Option<Vec<ProofRoleRestEnum>>,
    /// Filter proof requests by their associated proof schema. Pass an array
    /// of UUID strings.
    #[param(rename = "proofSchemaIds[]", inline)]
    #[try_into(infallible)]
    pub proof_schema_ids: Option<Vec<ProofSchemaId>>,
    /// Filter proof requests by their associated verifier identifiers.
    /// Pass an array of UUID strings.
    #[param(rename = "verifiers[]", inline)]
    #[try_into(infallible, rename = "verifier_ids")]
    pub verifiers: Option<Vec<IdentifierId>>,
    /// Filter by one or more UUIDs.
    #[param(rename = "ids[]", inline)]
    #[try_into(infallible)]
    pub ids: Option<Vec<ProofId>>,
    /// Set which filters apply in an exact way.
    #[param(rename = "exact[]", inline)]
    #[try_into(infallible, with_fn = convert_inner_of_inner)]
    pub exact: Option<Vec<ExactProofFilterColumnRestEnum>>,
    /// Required when not using STS authentication mode. Specifies the
    /// organizational context for this operation. When using STS
    /// authentication, this value is derived from the token.
    #[try_into(with_fn = fallback_organisation_id_from_session)]
    pub organisation_id: Option<OrganisationId>,

    /// Return only proofs conforming to one of the specified ecosystems.
    #[param(rename = "ecosystems[]", inline)]
    #[try_into(infallible)]
    pub ecosystems: Option<Vec<EcosystemId>>,

    /// Return only proof requests created after this time.
    /// Timestamp in RFC3339 format (e.g. '2023-06-09T14:19:57.000Z').
    #[serde(default, deserialize_with = "deserialize_timestamp")]
    #[try_into(infallible)]
    pub created_date_after: Option<OffsetDateTime>,
    /// Return only proof requests created before this time.
    /// Timestamp in RFC3339 format (e.g. '2023-06-09T14:19:57.000Z').
    #[serde(default, deserialize_with = "deserialize_timestamp")]
    #[try_into(infallible)]
    pub created_date_before: Option<OffsetDateTime>,
    /// Return only proof requests last modified after this time.
    /// Timestamp in RFC3339 format (e.g. '2023-06-09T14:19:57.000Z').
    #[serde(default, deserialize_with = "deserialize_timestamp")]
    #[try_into(infallible)]
    pub last_modified_after: Option<OffsetDateTime>,
    /// Return only proof requests last modified before this time.
    /// Timestamp in RFC3339 format (e.g. '2023-06-09T14:19:57.000Z').
    #[serde(default, deserialize_with = "deserialize_timestamp")]
    #[try_into(infallible)]
    pub last_modified_before: Option<OffsetDateTime>,
    /// Return only proof requests requested after this time.
    /// Timestamp in RFC3339 format (e.g. '2023-06-09T14:19:57.000Z').
    #[serde(default, deserialize_with = "deserialize_timestamp")]
    #[try_into(infallible)]
    pub requested_date_after: Option<OffsetDateTime>,
    /// Return only proof requests requested before this time.
    /// Timestamp in RFC3339 format (e.g. '2023-06-09T14:19:57.000Z').
    #[serde(default, deserialize_with = "deserialize_timestamp")]
    #[try_into(infallible)]
    pub requested_date_before: Option<OffsetDateTime>,
    /// Return only proof requests completed after this time.
    /// Timestamp in RFC3339 format (e.g. '2023-06-09T14:19:57.000Z').
    #[serde(default, deserialize_with = "deserialize_timestamp")]
    #[try_into(infallible)]
    pub completed_date_after: Option<OffsetDateTime>,
    /// Return only proof requests completed before this time.
    /// Timestamp in RFC3339 format (e.g. '2023-06-09T14:19:57.000Z').
    #[serde(default, deserialize_with = "deserialize_timestamp")]
    #[try_into(infallible)]
    pub completed_date_before: Option<OffsetDateTime>,
}

pub(crate) type GetProofQuery =
    ListQueryParamsRest<ProofsFilterQueryParamsRest, SortableProofColumnRestEnum>;

#[options_not_nullable]
#[derive(Debug, Serialize, ToSchema, From)]
#[from(ProofListItemResponseDTO)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProofListItemResponseRestDTO {
    pub id: ProofId,

    #[serde(serialize_with = "front_time")]
    #[schema(example = "2023-06-09T14:19:57.000Z")]
    pub created_date: OffsetDateTime,

    #[serde(serialize_with = "front_time")]
    #[schema(example = "2023-06-09T14:19:57.000Z")]
    pub last_modified: OffsetDateTime,

    /// When proof request state changed from `PENDING` to `REQUESTED`.
    /// Not supported in all exchange protocols.
    #[serde(serialize_with = "front_time_option")]
    #[schema(example = "2023-06-09T14:19:57.000Z")]
    pub requested_date: Option<OffsetDateTime>,

    /// Time at which the data shared by the holder for this proof request will be deleted.
    /// Determined by the `expireDuration` parameter of the proof schema.
    #[serde(serialize_with = "front_time_option")]
    #[schema(example = "2023-06-09T14:19:57.000Z")]
    pub retain_until_date: Option<OffsetDateTime>,

    /// When holder submitted valid proof.
    #[serde(serialize_with = "front_time_option")]
    #[schema(example = "2023-06-09T14:19:57.000Z")]
    pub completed_date: Option<OffsetDateTime>,

    #[from(with_fn = convert_inner)]
    pub verifier: Option<GetIdentifierListItemResponseRestDTO>,

    pub engagement: Option<String>,
    /// Verification protocol used.
    pub protocol: VerificationProtocolId,
    /// Transport protocol used. Not set until a transport is selected, if
    /// multiple transports were offered.
    pub transport: Option<TransportId>,
    pub state: ProofStateRestEnum,
    pub role: ProofRoleRestEnum,
    #[from(with_fn = convert_inner)]
    pub schema: Option<GetProofSchemaListItemResponseRestDTO>,
    /// Profile associated with this proof request
    pub profile: Option<String>,
    pub webhook_destination_url: Option<String>,
    pub redirect_uri: Option<String>,
    pub ecosystem: Option<EcosystemId>,
}

// detail endpoint
#[options_not_nullable]
#[derive(Debug, Serialize, ToSchema, TryFrom)]
#[try_from(T = ProofDetailResponseDTO, Error = MapperError)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProofDetailResponseRestDTO {
    #[try_from(infallible)]
    pub id: ProofId,

    #[try_from(infallible)]
    #[serde(serialize_with = "front_time")]
    #[schema(example = "2023-06-09T14:19:57.000Z")]
    pub created_date: OffsetDateTime,

    #[try_from(infallible)]
    #[serde(serialize_with = "front_time")]
    #[schema(example = "2023-06-09T14:19:57.000Z")]
    pub last_modified: OffsetDateTime,

    #[try_from(infallible)]
    #[serde(serialize_with = "front_time_option")]
    #[schema(example = "2023-06-09T14:19:57.000Z")]
    pub requested_date: Option<OffsetDateTime>,

    #[try_from(infallible)]
    #[serde(serialize_with = "front_time_option")]
    #[schema(example = "2023-06-09T14:19:57.000Z")]
    pub retain_until_date: Option<OffsetDateTime>,

    #[try_from(infallible)]
    #[serde(serialize_with = "front_time_option")]
    #[schema(example = "2023-06-09T14:19:57.000Z")]
    pub completed_date: Option<OffsetDateTime>,

    #[try_from(with_fn = convert_inner, infallible)]
    pub verifier: Option<GetIdentifierListItemResponseRestDTO>,

    #[try_from(with_fn = try_convert_inner)]
    pub verifier_certificate: Option<CertificateResponseRestDTO>,

    #[try_from(infallible)]
    pub protocol: VerificationProtocolId,

    #[try_from(infallible)]
    pub engagement: Option<String>,

    /// Transport protocol used. Not set until a transport is selected, if
    /// multiple transports were offered.
    #[try_from(infallible)]
    pub transport: Option<TransportId>,

    #[try_from(infallible)]
    pub state: ProofStateRestEnum,

    #[try_from(infallible)]
    pub role: ProofRoleRestEnum,

    #[try_from(infallible)]
    pub organisation_id: OrganisationId,

    #[try_from(with_fn = convert_inner, infallible)]
    pub schema: Option<GetProofSchemaListItemResponseRestDTO>,

    #[try_from(infallible)]
    pub redirect_uri: Option<String>,

    #[try_from(with_fn = try_convert_inner)]
    pub proof_inputs: Vec<ProofInputRestDTO>,

    #[try_from(infallible)]
    #[serde(serialize_with = "front_time_option")]
    #[schema(example = "2023-06-09T14:19:57.000Z")]
    pub claims_removed_at: Option<OffsetDateTime>,

    #[try_from(infallible)]
    pub profile: Option<String>,

    #[try_from(infallible)]
    pub webhook_destination_url: Option<String>,
    /// For holder proofs, trust information of the verifier. For verifier proofs,
    /// aggregate issuer trust of the submitted inputs, if available.
    #[try_from(with_fn = convert_inner, infallible)]
    pub trust_information: Option<TrustInformationRestDTO>,
    #[try_from(infallible)]
    pub subscriber_information: Option<String>,
    /// Transaction data attached to this proof request. Present only if the proof role is `VERIFIER`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[try_from(with_fn = convert_inner, infallible)]
    pub transaction_data: Vec<TransactionDataResponseRestDTO>,
    #[try_from(infallible)]
    pub ecosystem: Option<EcosystemId>,
}

/// Transaction data attached to this proof request.
#[derive(Clone, Debug, Serialize, ToSchema, ModifySchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TransactionDataResponseRestDTO {
    /// The transaction data provider used.
    #[modify_schema(field = transaction_data_provider)]
    pub r#type: String,
    /// The credential schemas the transaction data applies to.
    pub credential_schema_ids: Vec<CredentialSchemaId>,
    /// Type-specific transaction data content.
    #[schema(value_type = Option<Object>)]
    pub data: Option<serde_json::Value>,
}

#[options_not_nullable]
#[derive(Clone, Debug, Serialize, ToSchema, From)]
#[serde(rename_all = "camelCase")]
#[from(ProofClaimDTO)]
pub(crate) struct ProofClaimRestDTO {
    pub schema: ProofClaimSchemaResponseRestDTO,
    #[from(with_fn = convert_inner)]
    pub value: Option<ProofClaimValueRestDTO>,
    pub path: String,
}

#[derive(Clone, Debug, Serialize, ToSchema, From)]
#[from(ProofClaimValueDTO)]
#[serde(untagged)]
pub(crate) enum ProofClaimValueRestDTO {
    Value(String),
    #[schema(no_recursion)]
    Claims(#[from(with_fn = convert_inner)] Vec<ProofClaimRestDTO>),
}

#[options_not_nullable]
#[derive(Debug, Serialize, ToSchema, TryFrom)]
#[serde(rename_all = "camelCase")]
#[try_from(T = ProofInputDTO, Error = MapperError)]
pub(crate) struct ProofInputRestDTO {
    /// The set of claims being asserted by the credential shared during the
    /// proof request.
    #[try_from(with_fn = convert_inner, infallible)]
    pub claims: Vec<ProofClaimRestDTO>,

    /// The credentials exchanged as part of the successfully shared proof.
    #[try_from(with_fn = try_convert_inner)]
    pub credential: Option<GetCredentialResponseRestDTO<CredentialDetailClaimResponseRestDTO>>,

    #[try_from(infallible)]
    pub credential_schema: CredentialSchemaListItemResponseRestDTO,

    /// Trust of the credential shared for this input, and of its issuer.
    #[try_from(with_fn = convert_inner, infallible)]
    pub trust_information: Option<TrustInformationRestDTO>,
}

#[options_not_nullable]
#[derive(Clone, Debug, Default, Deserialize, ToSchema, Into)]
#[serde(deny_unknown_fields)]
#[into(ShareProofRequestDTO)]
pub(crate) struct ShareProofRequestRestDTO {
    #[into(with_fn = "convert_inner")]
    #[serde(default)]
    pub params: Option<ShareProofRequestParamsRestDTO>,
}

#[options_not_nullable]
#[derive(Clone, Debug, Default, Deserialize, ToSchema, Into)]
#[into(ShareProofRequestParamsDTO)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ShareProofRequestParamsRestDTO {
    /// For OID4VP proof requests, the client ID scheme to use. Must be listed
    /// in the verification protocol's `verifier.supportedClientIdSchemes`.
    /// If not specified, the first compatible scheme from the configuration
    /// is used.
    #[into(with_fn = "convert_inner")]
    #[serde(default)]
    pub client_id_scheme: Option<ClientIdSchemeRestEnum>,

    /// For proof requests made with the `DC_API` transport, the origin of the
    /// website that calls the Digital Credentials API: the scheme and host,
    /// plus the port if it is not the default. Do not include a path.
    /// Required for DC-API proof requests.
    pub dc_api_origin: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema, From, Into)]
#[from(ClientIdPrefix)]
#[into(ClientIdPrefix)]
#[serde(rename_all = "snake_case")]
pub enum ClientIdSchemeRestEnum {
    RedirectUri,
    VerifierAttestation,
    /// Accepts both "did" and "decentralized_identifier" as valid values.
    /// Swagger UI will show decentralized_identifier as the value.
    #[serde(rename = "decentralized_identifier", alias = "did")]
    DecentralizedIdentifier,
    X509SanDns,
    X509Hash,
}

#[derive(Debug, Serialize, ToSchema, TryFrom)]
#[try_from(T = PresentationDefinitionV2ResponseDTO, Error = MapperError)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PresentationDefinitionV2ResponseRestDTO {
    #[try_from(with_fn = try_convert_inner)]
    pub credential_queries: HashMap<String, CredentialQueryResponseRestDTO>,
    #[try_from(with_fn = convert_inner, infallible)]
    pub credential_sets: Vec<CredentialSetResponseRestDTO>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[try_from(with_fn = convert_inner, infallible)]
    pub transaction_data: Vec<PresentationDefinitionTransactionDataRestDTO>,
}

#[derive(Debug, Serialize, ToSchema, ModifySchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PresentationDefinitionTransactionDataRestDTO {
    pub id: TransactionDataId,
    #[modify_schema(field = transaction_data_provider)]
    pub r#type: String,
    pub credential_query_ids: Vec<CredentialQueryId>,
}

#[derive(Debug, Serialize, ToSchema, ModifySchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProofTransactionDataResponseRestDTO {
    pub id: TransactionDataId,
    #[modify_schema(field = transaction_data_provider)]
    pub r#type: String,
    pub credential_query_ids: Vec<CredentialQueryId>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub transaction_data_display: Vec<TransactionDataDisplayRestDTO>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_transaction_data: Option<serde_json::Value>,
}

#[derive(Debug, Serialize, ToSchema, From)]
#[from(TransactionDataDisplayValue)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TransactionDataDisplayRestDTO {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[from(with_fn = convert_inner)]
    pub attributes: Vec<TransactionDataDisplayAttributeRestDTO>,
}

#[derive(Debug, Serialize, ToSchema, From)]
#[from(TransactionDataDisplayAttribute)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TransactionDataDisplayAttributeRestDTO {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Serialize, ToSchema, TryFrom)]
#[try_from(T = CredentialQueryResponseDTO, Error = MapperError)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CredentialQueryResponseRestDTO {
    #[try_from(infallible)]
    pub multiple: bool,
    #[serde(flatten)]
    pub credential_or_failure_hint: ApplicableCredentialOrFailureHintRestEnum,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(untagged)]
pub(crate) enum ApplicableCredentialOrFailureHintRestEnum {
    ApplicableCredentials {
        #[serde(rename = "applicableCredentials")]
        applicable_credentials: Vec<ApplicableCredentialRestDTO>,
        #[serde(rename = "purpose")]
        purpose: Option<I18nString>,
    },
    FailureHint {
        // options_not_nullable fails on boxed options
        #[schema(nullable = false)]
        // boxed because of large size difference
        #[serde(rename = "failureHint")]
        failure_hint: Box<CredentialQueryFailureHintResponseRestDTO>,
    },
}

#[options_not_nullable]
#[derive(Debug, Serialize, ToSchema, TryFrom)]
#[try_from(T = ApplicableCredential, Error = MapperError)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ApplicableCredentialRestDTO {
    #[serde(flatten)]
    pub credential: GetCredentialResponseRestDTO<CredentialDetailClaimExtResponseRestDTO>,
    /// if violated, issuer's disclosure policy information
    #[try_from(infallible, with_fn = convert_inner)]
    pub embedded_disclosure_policy_violation: Option<DisclosurePolicyViolationRestDTO>,
}

#[options_not_nullable]
#[derive(Debug, Serialize, ToSchema, From)]
#[from(DisclosurePolicyViolation)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DisclosurePolicyViolationRestDTO {
    pub id: String,
    pub description: Option<String>,
    pub url: Option<String>,
}

#[options_not_nullable]
#[derive(Debug, Serialize, ToSchema, From)]
#[from(CredentialQueryFailureHintResponseDTO)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CredentialQueryFailureHintResponseRestDTO {
    pub reason: CredentialQueryFailureReasonRestEnum,
    #[from(with_fn = "convert_inner")]
    pub credential_schema: Option<CredentialSchemaResponseRestDTO>,
}

#[derive(Debug, Serialize, ToSchema, From)]
#[from(CredentialQueryFailureReasonEnum)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum CredentialQueryFailureReasonRestEnum {
    NoCredential,
    Validity,
    Constraint,
}

#[derive(Clone, Debug, Serialize, ToSchema, From)]
#[from(CredentialDetailClaimExtResponseDTO)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CredentialDetailClaimExtResponseRestDTO {
    pub path: String,
    pub schema: CredentialClaimSchemaResponseRestDTO,
    pub value: CredentialDetailClaimValueResponseRestDTO<Self>,
    pub user_selection: bool,
    pub required: bool,
    pub require_biometric_data_user_consent: bool,
}

#[derive(Debug, Serialize, ToSchema, From)]
#[from(CredentialSetResponseDTO)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CredentialSetResponseRestDTO {
    pub required: bool,
    pub options: Vec<Vec<String>>,
}

#[options_not_nullable]
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ShareProofResponseRestDTO {
    /// Share URL, typically encoded as a QR code. Not returned for proof
    /// requests made with (only) the `DC_API` transport.
    pub url: Option<String>,
    /// For proof requests made with the `DC_API` transport, the serialized
    /// request to pass to the browser's Digital Credentials API. Contains
    /// `protocol` and `data` fields; pass them as an entry of
    /// `digital.requests` in `navigator.credentials.get()`.
    pub request_json: Option<String>,
    /// The URL or DC-API request becomes unusable at this time. Call the share
    /// endpoint again to renew.
    #[serde(serialize_with = "front_time_option")]
    #[schema(example = "2023-06-09T14:19:57.000Z")]
    pub expires_at: Option<OffsetDateTime>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, ToSchema, Into)]
#[serde(rename_all = "camelCase")]
#[into(ExactProofFilterColumn)]
pub(crate) enum ExactProofFilterColumnRestEnum {
    Name,
}

#[options_not_nullable]
#[derive(Clone, Debug, Serialize, ToSchema, ModifySchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProofTrustInformationDetailResponseRestDTO {
    /// EUDI trust information received from Access Certificates,
    /// Registration Certificates, or National Registry public APIs.
    /// Deprecated: Use `ecosystem` and `verifier` fields
    #[deprecated]
    pub eudi_ecosystem: Option<EudiTrustInformationResponseRestDTO>,

    pub ecosystem: Option<EcosystemId>,
    pub verifier: Option<TrustInformationDetailResponseRestEnum>,
    /// One entry per ecosystem provider that rejected the verifier.
    pub ecosystem_errors: EcosystemErrorsRestDTO,
}

#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DcApiProofSubmitRequestRestDTO {
    /// The response returned by `navigator.credentials.get()`, serialized as
    /// JSON. Include both the `protocol` and `data` fields.
    pub response: String,
}
