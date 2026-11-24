//! Selection of the keys an identifier can use for ECDH-ES key agreement.

use shared_types::KeyId;
use standardized_types::jwk::{JwkUse, PublicJwk};

use crate::error::{ContextWithErrorCode, NestedError};
use crate::model::did::KeyRole;
use crate::model::identifier::Identifier;
use crate::model::key::Key;
use crate::provider::key_storage::provider::KeyProvider;
use crate::util::key_selection::{KeyFilter, KeySelectionError};

/// A key of an identifier that can be used as the static recipient key of an ECDH-ES key
/// agreement, together with the public JWK to advertise for it.
pub(crate) struct KeyAgreementKey {
    pub key: Key,
    pub jwk: PublicJwk,
}

/// Lists the keys of `identifier` that can actually perform ECDH.
/// Returns an empty list rather than an error when the identifier has no such key.
///
/// When `preferred_key_id` names a key that qualifies, it is returned first.
///
/// In `swiyu_mode` the keys are taken from the authentication verification relationship, since
/// swiyu DIDs do not support a key agreement relationship.
/// See https://swiyu-admin-ch.github.io/specifications/swiss-profile-anchor/#533-key-agreement
pub(crate) async fn key_agreement_keys(
    identifier: &Identifier,
    preferred_key_id: Option<KeyId>,
    swiyu_mode: bool,
    key_provider: &dyn KeyProvider,
) -> Result<Vec<KeyAgreementKey>, NestedError> {
    let key_role = if swiyu_mode {
        KeyRole::Authentication
    } else {
        KeyRole::KeyAgreement
    };

    let candidates = match identifier
        .list_keys(Some(KeyFilter::did_role(key_role)), None)
        .await
    {
        Ok(keys) => keys,
        // an identifier without a usable key simply cannot do key agreement
        Err(
            KeySelectionError::NoKeyMatchingFilter { .. }
            | KeySelectionError::NoMatchingCertificate { .. }
            | KeySelectionError::RemoteIdentifier
            | KeySelectionError::DidDeactivated { .. },
        ) => return Ok(vec![]),
        Err(error) => return Err(error).error_while("listing identifier keys"),
    };

    let mut result = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let key = candidate.key();
        let key_handle = key.handle(key_provider)?;

        // the key storage has to be able to derive a shared secret with this key
        let Some(key_agreement) = key_handle.key_agreement() else {
            continue;
        };
        if !key_agreement.private().is_some() {
            continue;
        }

        // the JWK has to be derived from the key agreement handle: for EdDSA the key agreement
        // public key is the X25519 conversion, not the Ed25519 point returned for signing
        let mut jwk = key_agreement
            .public()
            .as_jwk()
            .error_while("creating key agreement JWK")?;
        jwk.set_use(JwkUse::Encryption);
        jwk.set_kid(key.id.to_string());

        result.push(KeyAgreementKey {
            key: key.to_owned(),
            jwk,
        });
    }

    if let Some(preferred_key_id) = preferred_key_id {
        result.sort_by_key(|candidate| candidate.key.id != preferred_key_id);
    }

    Ok(result)
}
