//! `struct`s for key algorithm provider.

use secrecy::SecretSlice;
use serde::Serialize;
use strum::Display;

use crate::config::core_config::KeyAlgorithmType;
use crate::provider::key_algorithm::key::KeyHandle;

#[derive(Clone)]
pub struct GeneratedKey {
    pub key: KeyHandle,

    // to be used for DB (Internal key storage)
    pub public: Vec<u8>,
    pub private: SecretSlice<u8>,
}

#[derive(Serialize, Clone, Default)]
pub struct KeyAlgorithmCapabilities {
    pub features: Vec<Features>,
}

#[derive(Serialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Features {
    #[serde(rename = "GENERATE_CSR")]
    GenerateCSR,
    KeyAgreement,
}

/// specific algorithms supported on certificates
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Display)]
pub enum SupportedAlgorithm {
    // ECDSA
    P256,
    P384,
    P521,
    BrainpoolP256r1,
    BrainpoolP320r1,
    BrainpoolP384r1,
    BrainpoolP512r1,

    // EDDSA
    Ed25519,
    Ed448,
}

impl From<SupportedAlgorithm> for KeyAlgorithmType {
    fn from(value: SupportedAlgorithm) -> Self {
        match value {
            SupportedAlgorithm::P256
            | SupportedAlgorithm::P384
            | SupportedAlgorithm::P521
            | SupportedAlgorithm::BrainpoolP256r1
            | SupportedAlgorithm::BrainpoolP320r1
            | SupportedAlgorithm::BrainpoolP384r1
            | SupportedAlgorithm::BrainpoolP512r1 => Self::Ecdsa,
            SupportedAlgorithm::Ed25519 | SupportedAlgorithm::Ed448 => Self::Eddsa,
        }
    }
}
