use std::sync::Arc;

use coset::CoseKey;
use one_crypto::signer::ed448::Ed448Signer;
use standardized_types::jwk::PublicJwk;

use crate::provider::key_algorithm::error::KeyAlgorithmError;
use crate::provider::key_algorithm::key::{
    KeyHandle, KeyHandleError, SignatureKeyHandle, SignaturePublicKeyHandle,
};

pub(super) struct Ed448PublicKeyHandle {
    public_key: Vec<u8>,
}

impl Ed448PublicKeyHandle {
    pub(super) fn new(public_key: Vec<u8>) -> Result<Self, KeyAlgorithmError> {
        Ok(Self {
            public_key: Ed448Signer::check_public_key(public_key)?,
        })
    }

    pub(super) fn from_der(public_key_der: &[u8]) -> Result<Self, KeyAlgorithmError> {
        Ok(Self {
            public_key: Ed448Signer::public_key_from_der(public_key_der)?,
        })
    }

    pub(super) fn into_key_handle(self) -> KeyHandle {
        KeyHandle::SignatureOnly(SignatureKeyHandle::PublicKeyOnly(Arc::new(self)))
    }
}

// supports limited set of operations
impl SignaturePublicKeyHandle for Ed448PublicKeyHandle {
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
        Ok(Ed448Signer::verify(message, signature, &self.public_key)?)
    }

    fn as_cose(&self) -> Result<CoseKey, KeyHandleError> {
        Err(KeyHandleError::OperationNotSupported)
    }

    fn as_der(&self) -> Result<Vec<u8>, KeyHandleError> {
        Err(KeyHandleError::OperationNotSupported)
    }

    fn jose_alg(&self) -> Result<String, KeyHandleError> {
        Ok("Ed448".to_string())
    }

    fn cose_alg(&self) -> Result<coset::iana::Algorithm, KeyHandleError> {
        Ok(coset::iana::Algorithm::Ed448)
    }
}
