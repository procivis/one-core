use std::sync::Arc;

use coset::CoseKey;
use one_crypto::signer::brainpool256::Brainpool256Signer;
use standardized_types::jwk::PublicJwk;

use crate::provider::key_algorithm::error::KeyAlgorithmError;
use crate::provider::key_algorithm::key::{
    KeyHandle, KeyHandleError, SignatureKeyHandle, SignaturePublicKeyHandle,
};

pub(super) struct Brainpool256PublicKeyHandle {
    public_key: Vec<u8>,
}

impl Brainpool256PublicKeyHandle {
    pub(super) fn new(public_key: Vec<u8>) -> Self {
        Self { public_key }
    }

    pub(super) fn from_der(public_key_der: &[u8]) -> Result<Self, KeyAlgorithmError> {
        Ok(Self {
            public_key: Brainpool256Signer::parse_public_key_from_der(public_key_der, true)?,
        })
    }

    pub(super) fn into_key_handle(self) -> KeyHandle {
        KeyHandle::SignatureOnly(SignatureKeyHandle::PublicKeyOnly(Arc::new(self)))
    }
}

// supports limited set of operations
impl SignaturePublicKeyHandle for Brainpool256PublicKeyHandle {
    fn as_jwk(&self) -> Result<PublicJwk, KeyHandleError> {
        Err(KeyHandleError::OperationNotSupported)
    }

    fn as_multibase(&self) -> Result<String, KeyHandleError> {
        Err(KeyHandleError::OperationNotSupported)
    }

    fn as_raw(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), KeyHandleError> {
        Ok(Brainpool256Signer::verify(
            message,
            signature,
            &self.public_key,
        )?)
    }

    fn as_cose(&self) -> Result<CoseKey, KeyHandleError> {
        Err(KeyHandleError::OperationNotSupported)
    }

    fn as_der(&self) -> Result<Vec<u8>, KeyHandleError> {
        Err(KeyHandleError::OperationNotSupported)
    }

    fn jose_alg(&self) -> Result<String, KeyHandleError> {
        Err(KeyHandleError::OperationNotSupported)
    }

    fn cose_alg(&self) -> Result<coset::iana::Algorithm, KeyHandleError> {
        Ok(coset::iana::Algorithm::ESB256)
    }
}
