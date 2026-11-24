use crate::fixtures::{ColumnType, get_schema};

#[tokio::test]
async fn test_db_schema_credential() {
    let schema = get_schema().await;

    let credential = schema
        .table("credential")
        .columns(&[
            "id",
            "created_date",
            "last_modified",
            "issuance_date",
            "deleted_at",
            "consumed_at",
            "protocol",
            "credential_schema_id",
            "organisation_id",
            "interaction_id",
            "key_id",
            "role",
            "type",
            "redirect_uri",
            "state",
            "suspend_end_date",
            "holder_identifier_id",
            "issuer_identifier_id",
            "issuer_certificate_id",
            "profile",
            "parent_id",
            "credential_blob_id",
            "wallet_key_attestation_blob_id",
            "wallet_instance_attestation_blob_id",
            "webhook_url",
            "embedded_disclosure_policy",
            "subscriber_information",
            "ecosystem",
            "expires_at",
            "format",
            "state_reason",
        ])
        .index("index-Credential-CreatedDate", false, &["created_date"])
        .index("index-Credential-Type", false, &["type"])
        .index(
            "index-Credential-OrganisationId-DeletedAt-Role-CreatedDate",
            false,
            &[
                "organisation_id",
                "deleted_at",
                "role",
                "created_date",
                "id",
                "type",
            ],
        )
        .index(
            "index-Credential-EarliestExpiringBatchItem",
            false,
            &[
                "consumed_at",
                "state",
                "parent_id",
                "format",
                "type",
                "deleted_at",
                "expires_at",
                "id",
            ],
        )
        .index("index-Credential-State", false, &["state"])
        .index(
            "index-Credential-SuspendEndDate",
            false,
            &["suspend_end_date"],
        )
        .index("index-Credential-Ecosystem", false, &["ecosystem"])
        .index(
            "index-Credential-CredentialSchemaId",
            false,
            &["credential_schema_id"],
        );
    credential
        .column("id")
        .r#type(ColumnType::Uuid)
        .nullable(false)
        .default(None)
        .primary_key();
    credential
        .column("created_date")
        .r#type(ColumnType::TimestampMilliseconds)
        .nullable(false)
        .default(None);
    credential
        .column("last_modified")
        .r#type(ColumnType::TimestampMilliseconds)
        .nullable(false)
        .default(None);
    credential
        .column("issuance_date")
        .r#type(ColumnType::TimestampMilliseconds)
        .nullable(true);
    credential
        .column("deleted_at")
        .r#type(ColumnType::TimestampMilliseconds)
        .nullable(true);
    credential
        .column("consumed_at")
        .r#type(ColumnType::TimestampMilliseconds)
        .nullable(true);
    credential
        .column("protocol")
        .r#type(ColumnType::String(None))
        .nullable(false)
        .default(None);
    credential
        .column("credential_schema_id")
        .r#type(ColumnType::Uuid)
        .nullable(false)
        .default(None)
        .foreign_key(
            "fk-Credential-CredentialSchemaId",
            "credential_schema",
            "id",
        );
    credential
        .column("organisation_id")
        .r#type(ColumnType::Uuid)
        .nullable(false)
        .default(None)
        .foreign_key("fk-Credential-OrganisationId", "organisation", "id");
    credential
        .column("interaction_id")
        .r#type(ColumnType::Uuid)
        .nullable(true)
        .foreign_key("fk-Credential-InteractionId", "interaction", "id");
    credential
        .column("key_id")
        .r#type(ColumnType::Uuid)
        .nullable(true)
        .foreign_key("fk-Credential-KeyId", "key", "id");
    credential
        .column("role")
        .r#type(ColumnType::String(None))
        .nullable(false)
        .default(None);
    credential
        .column("type")
        .r#type(ColumnType::String(None))
        .nullable(false)
        .default(None);
    credential
        .column("redirect_uri")
        .r#type(ColumnType::String(Some(1000)))
        .nullable(true);
    credential
        .column("state")
        .r#type(ColumnType::String(None))
        .nullable(false)
        .default(None);
    credential
        .column("suspend_end_date")
        .r#type(ColumnType::TimestampMilliseconds)
        .nullable(true);
    credential
        .column("holder_identifier_id")
        .r#type(ColumnType::Uuid)
        .nullable(true)
        .foreign_key("fk_credential_holder_identifier", "identifier", "id");
    credential
        .column("issuer_identifier_id")
        .r#type(ColumnType::Uuid)
        .nullable(true)
        .foreign_key("fk_credential_issuer_identifier", "identifier", "id");
    credential
        .column("issuer_certificate_id")
        .r#type(ColumnType::Uuid)
        .nullable(true)
        .foreign_key("fk-credential-issuer_certificate", "certificate", "id");
    credential
        .column("profile")
        .r#type(ColumnType::String(None))
        .nullable(true);
    credential
        .column("parent_id")
        .r#type(ColumnType::Uuid)
        .nullable(true)
        .foreign_key("fk-Credential-Credential", "credential", "id");
    credential
        .column("credential_blob_id")
        .r#type(ColumnType::Uuid)
        .nullable(true)
        .foreign_key("fk_credential_credential_blob_id", "blob_storage", "id");
    credential
        .column("wallet_key_attestation_blob_id")
        .r#type(ColumnType::Uuid)
        .nullable(true)
        .foreign_key(
            "fk_credential_wallet_key_attestation_blob_id",
            "blob_storage",
            "id",
        );
    credential
        .column("wallet_instance_attestation_blob_id")
        .r#type(ColumnType::Uuid)
        .nullable(true)
        .foreign_key(
            "fk_credential_wallet_instance_attestation_blob_id",
            "blob_storage",
            "id",
        );
    credential
        .column("webhook_url")
        .r#type(ColumnType::Text)
        .nullable(true);
    credential
        .column("embedded_disclosure_policy")
        .r#type(ColumnType::Text)
        .nullable(true);
    credential
        .column("subscriber_information")
        .r#type(ColumnType::Text)
        .nullable(true);
    credential
        .column("ecosystem")
        .r#type(ColumnType::String(None))
        .nullable(true);
    credential
        .column("expires_at")
        .r#type(ColumnType::TimestampMilliseconds)
        .nullable(true);
    credential
        .column("format")
        .r#type(ColumnType::Uuid)
        .nullable(true)
        .foreign_key("fk-Credential-Format", "credential_schema_format", "id");
    credential
        .column("state_reason")
        .r#type(ColumnType::JsonBinary)
        .nullable(true);
}

#[tokio::test]
async fn test_db_schema_claim() {
    let schema = get_schema().await;

    let claim = schema
        .table("claim")
        .columns(&[
            "id",
            "created_date",
            "last_modified",
            "claim_schema_id",
            "value",
            "path",
            "selectively_disclosable",
        ])
        .index("index-Claim-ClaimSchemaId", false, &["claim_schema_id"]);
    claim
        .column("id")
        .r#type(ColumnType::Uuid)
        .nullable(false)
        .default(None)
        .primary_key();
    claim
        .column("created_date")
        .r#type(ColumnType::TimestampMilliseconds)
        .nullable(false)
        .default(None);
    claim
        .column("last_modified")
        .r#type(ColumnType::TimestampMilliseconds)
        .nullable(false)
        .default(None);
    claim
        .column("claim_schema_id")
        .r#type(ColumnType::Uuid)
        .nullable(false)
        .default(None)
        .foreign_key("fk-Claim-ClaimSchemaId", "claim_schema", "id");
    claim
        .column("value")
        .r#type(ColumnType::Blob)
        .nullable(true);
    claim
        .column("path")
        .r#type(ColumnType::String(None))
        .nullable(false)
        .default(None);
    claim
        .column("selectively_disclosable")
        .r#type(ColumnType::Boolean)
        .nullable(false)
        .default(None);
}

#[tokio::test]
async fn test_db_schema_credential_claim() {
    let schema = get_schema().await;
    let association = schema
        .table("credential_claim")
        .columns(&["credential_id", "claim_id"])
        .index("index-CredentialClaim-ClaimId", false, &["claim_id"]);
    association
        .column("credential_id")
        .r#type(ColumnType::Uuid)
        .nullable(false)
        .primary_key()
        .foreign_key("fk-CredentialClaim-CredentialId", "credential", "id");
    association
        .column("claim_id")
        .r#type(ColumnType::Uuid)
        .nullable(false)
        .primary_key()
        .foreign_key("fk-CredentialClaim-ClaimId", "claim", "id");
}
