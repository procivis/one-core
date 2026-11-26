use coset::CoseKey;
use one_crypto::signer::p384::P384Signer;
use standardized_types::jwk::PublicJwk;

use crate::provider::key_algorithm::error::KeyAlgorithmError;
use crate::provider::key_algorithm::key::{KeyHandleError, SignaturePublicKeyHandle};

pub(super) struct P384PublicKeyHandle {
    public_key: Vec<u8>,
}

impl P384PublicKeyHandle {
    pub(super) fn from_der(public_key_der: &[u8]) -> Result<Self, KeyAlgorithmError> {
        Ok(Self {
            public_key: P384Signer::parse_public_key_from_der(public_key_der, true)?,
        })
    }
}

// supports limited set of operations
impl SignaturePublicKeyHandle for P384PublicKeyHandle {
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
        Ok(P384Signer::verify(message, signature, &self.public_key)?)
    }

    fn as_cose(&self) -> Result<CoseKey, KeyHandleError> {
        Err(KeyHandleError::OperationNotSupported)
    }

    fn as_der(&self) -> Result<Vec<u8>, KeyHandleError> {
        Err(KeyHandleError::OperationNotSupported)
    }
}
