use std::fmt::{Display, Formatter};

use coset::CoseKey;
use error::KeyAlgorithmError;
use key::KeyHandle;
use model::{GeneratedKey, KeyAlgorithmCapabilities, SupportedAlgorithm};
use proc_macros::provider_mock;
use secrecy::SecretSlice;
use standardized_types::jwk::{JwkUse, PrivateJwk, PublicJwk};

use crate::config::core_config::KeyAlgorithmType;
use crate::provider::Provider;

pub mod bbs;
mod decorators;
pub mod ecdsa;
pub mod eddsa;
pub mod error;
pub mod key;
pub mod ml_dsa;
pub mod model;
pub mod provider;

/// Find signer IDs and convert key representations.
#[provider_mock]
pub trait KeyAlgorithm: Provider + Send + Sync {
    fn algorithm_type(&self) -> KeyAlgorithmType;

    fn get_capabilities(&self) -> KeyAlgorithmCapabilities;

    /// Generates a new in-memory key-pair.
    fn generate_key(&self) -> Result<GeneratedKey, KeyAlgorithmError>;

    fn reconstruct_key(
        &self,
        public_key: &[u8],
        private_key: Option<SecretSlice<u8>>,
        r#use: Option<JwkUse>,
    ) -> Result<KeyHandle, KeyAlgorithmError>;

    //  list of supported IANA jose/cose identifiers (for parsing remote public keys)
    //  storable alternatives can be persisted in key repository,
    //  others usable for signature verification are listed under verification_*
    /// <https://www.iana.org/assignments/jose/jose.xhtml#web-signature-encryption-algorithms>
    fn storable_jose_alg_ids(&self) -> Vec<String>;
    fn verification_jose_alg_ids(&self) -> Vec<String> {
        self.storable_jose_alg_ids()
    }
    /// <https://www.iana.org/assignments/cose/cose.xhtml#algorithms>
    fn storable_cose_alg_ids(&self) -> Vec<i64>;
    fn verification_cose_alg_ids(&self) -> Vec<i64> {
        self.storable_cose_alg_ids()
    }

    /// parse public keys coming from an external source
    fn parse_jwk(&self, key: &PublicJwk) -> Result<KeyHandle, KeyAlgorithmError>;
    fn parse_multibase(&self, multibase: &str) -> Result<KeyHandle, KeyAlgorithmError>;
    fn parse_der(
        &self,
        public_key_der: &[u8],
        algorithm: SupportedAlgorithm,
    ) -> Result<KeyHandle, KeyAlgorithmError>;
    fn parse_cose(&self, cose_key: &CoseKey) -> Result<KeyHandle, KeyAlgorithmError>;

    fn parse_private_jwk(&self, jwk: PrivateJwk) -> Result<GeneratedKey, KeyAlgorithmError>;
}

impl Display for dyn KeyAlgorithm {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "Key algorithm `{}`", self.algorithm_type())
    }
}

pub(crate) fn parse_multibase_with_tag(
    encoded: &str,
    expected_tag: &[u8],
) -> Result<Vec<u8>, KeyAlgorithmError> {
    if !encoded.starts_with('z') {
        return Err(KeyAlgorithmError::InvalidEncoding(format!(
            "Invalid multibase, expected 'z' prefix but got '{encoded}'"
        )));
    }
    let raw_bs58 = &encoded[1..];
    let decoded = bs58::decode(&raw_bs58).into_vec()?;

    if decoded
        .get(..expected_tag.len())
        .is_none_or(|tag| tag != expected_tag)
    {
        return Err(KeyAlgorithmError::InvalidEncoding(format!(
            "Invalid multibase tag, expected {}, but got {}",
            hex::encode(expected_tag),
            hex::encode(&decoded)
        )));
    };
    Ok(decoded
        .get(expected_tag.len()..)
        .ok_or_else(|| KeyAlgorithmError::InvalidEncoding("Invalid multibase suffix".to_string()))?
        .to_vec())
}
