use std::str::Utf8Error;
use std::string::FromUtf8Error;
use std::sync::Arc;

use coset::CoseKey;
use one_crypto::encryption::EncryptionError;
use one_crypto::jwe::PrivateKeyAgreementHandle;
use one_crypto::signer::bbs::parse_bbs_input;
use standardized_types::jwk::PublicJwk;
use thiserror::Error;

use crate::error::{ErrorCode, ErrorCodeMixin, NestedError};

#[derive(Debug, Clone)]
pub enum KeyHandle {
    SignatureOnly(SignatureKeyHandle),
    SignatureAndKeyAgreement {
        signature: SignatureKeyHandle,
        key_agreement: KeyAgreementHandle,
    },
    KeyAgreementOnly(KeyAgreementHandle),
    MultiMessageSignature(MultiMessageSignatureKeyHandle),
}

#[derive(Debug, Error)]
pub enum KeyHandleError {
    #[error("Operation not supported")]
    OperationNotSupported,

    #[error("Encryption error: `{0}`")]
    Encryption(#[from] EncryptionError),
    #[error("Signer error: `{0}`")]
    SignerError(#[from] one_crypto::SignerError),
    #[error("Encoding error: `{0}`")]
    EncodingError(#[from] ct_codecs::Error),
    #[error("UTF-8 error: `{0}`")]
    FromUtf8Error(#[from] FromUtf8Error),
    #[error("UTF-8 error: `{0}`")]
    Utf8Error(#[from] Utf8Error),

    #[error(transparent)]
    Nested(#[from] NestedError),
}

impl ErrorCodeMixin for KeyHandleError {
    fn error_code(&self) -> ErrorCode {
        match self {
            Self::Nested(nested) => nested.error_code(),
            _ => ErrorCode::BR_0201,
        }
    }
}

impl KeyHandle {
    /// ECDSA, EDDSA, dillithium
    pub fn signature(&self) -> Option<&SignatureKeyHandle> {
        match &self {
            Self::SignatureOnly(signature) | Self::SignatureAndKeyAgreement { signature, .. } => {
                Some(signature)
            }
            Self::KeyAgreementOnly(_) | Self::MultiMessageSignature(_) => None,
        }
    }

    /// ECDH
    pub fn key_agreement(&self) -> Option<&KeyAgreementHandle> {
        match &self {
            Self::SignatureOnly(_) | Self::MultiMessageSignature(_) => None,
            Self::SignatureAndKeyAgreement { key_agreement, .. }
            | Self::KeyAgreementOnly(key_agreement) => Some(key_agreement),
        }
    }

    /// BBS+
    pub fn multi_message_signature(&self) -> Option<&MultiMessageSignatureKeyHandle> {
        match &self {
            Self::SignatureOnly(_)
            | Self::SignatureAndKeyAgreement { .. }
            | Self::KeyAgreementOnly(_) => None,
            Self::MultiMessageSignature(multi_message_signature) => Some(multi_message_signature),
        }
    }

    /// helper functions
    pub fn public_key_as_jwk(&self) -> Result<PublicJwk, KeyHandleError> {
        match &self {
            Self::SignatureOnly(value) => value.public().as_jwk(),
            Self::SignatureAndKeyAgreement { signature, .. } => signature.public().as_jwk(),
            Self::KeyAgreementOnly(key_agreement) => key_agreement.public().as_jwk(),
            Self::MultiMessageSignature(multi_message_signature) => {
                multi_message_signature.public().as_jwk()
            }
        }
    }

    pub fn public_key_as_multibase(&self) -> Result<String, KeyHandleError> {
        match &self {
            Self::SignatureOnly(value) => value.public().as_multibase(),
            Self::SignatureAndKeyAgreement { signature, .. } => signature.public().as_multibase(),
            Self::KeyAgreementOnly(key_agreement) => key_agreement.public().as_multibase(),
            Self::MultiMessageSignature(multi_message_signature) => {
                multi_message_signature.public().as_multibase()
            }
        }
    }

    pub fn public_key_as_cose(&self) -> Result<CoseKey, KeyHandleError> {
        match &self {
            Self::SignatureOnly(value) => value.public().as_cose(),
            Self::SignatureAndKeyAgreement { signature, .. } => signature.public().as_cose(),
            Self::KeyAgreementOnly(key_agreement) => key_agreement.public().as_cose(),
            Self::MultiMessageSignature(_) => Err(KeyHandleError::OperationNotSupported),
        }
    }
    pub fn public_key_as_der(&self) -> Result<Vec<u8>, KeyHandleError> {
        match &self {
            Self::SignatureOnly(value) => value.public().as_der(),
            Self::SignatureAndKeyAgreement { signature, .. } => signature.public().as_der(),
            Self::KeyAgreementOnly(key_agreement) => key_agreement.public().as_der(),
            Self::MultiMessageSignature(_) => Err(KeyHandleError::OperationNotSupported),
        }
    }

    pub fn public_key_as_raw(&self) -> Vec<u8> {
        match &self {
            Self::SignatureOnly(value) => value.public().as_raw(),
            Self::SignatureAndKeyAgreement { signature, .. } => signature.public().as_raw(),
            Self::KeyAgreementOnly(key_agreement) => key_agreement.public().as_raw(),
            Self::MultiMessageSignature(value) => value.public().as_raw(),
        }
    }

    pub fn verify(&self, message: &[u8], signature_bytes: &[u8]) -> Result<(), KeyHandleError> {
        match &self {
            Self::SignatureOnly(value) => value.public().verify(message, signature_bytes),
            Self::SignatureAndKeyAgreement { signature, .. } => {
                signature.public().verify(message, signature_bytes)
            }
            Self::MultiMessageSignature(value) => {
                let input = parse_bbs_input(message);
                value
                    .public()
                    .verify_signature(input.header, input.messages, signature_bytes)
            }
            Self::KeyAgreementOnly(_) => Err(KeyHandleError::OperationNotSupported),
        }
    }

    pub async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, KeyHandleError> {
        match &self {
            Self::SignatureOnly(value) => {
                value
                    .private()
                    .ok_or(KeyHandleError::OperationNotSupported)?
                    .sign(message)
                    .await
            }
            Self::SignatureAndKeyAgreement { signature, .. } => {
                signature
                    .private()
                    .ok_or(KeyHandleError::OperationNotSupported)?
                    .sign(message)
                    .await
            }
            Self::MultiMessageSignature(value) => {
                let input = parse_bbs_input(message);
                value
                    .private()
                    .ok_or(KeyHandleError::OperationNotSupported)?
                    .sign(input.header, input.messages)
            }
            Self::KeyAgreementOnly(_) => Err(KeyHandleError::OperationNotSupported),
        }
    }
}

#[derive(Clone)]
pub enum SignatureKeyHandle {
    WithPrivateKey {
        private: Arc<dyn SignaturePrivateKeyHandle>,
        public: Arc<dyn SignaturePublicKeyHandle>,
    },
    PublicKeyOnly(Arc<dyn SignaturePublicKeyHandle>),
}

impl std::fmt::Debug for SignatureKeyHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WithPrivateKey { .. } => f.debug_struct("WithPrivateKey").finish(),
            Self::PublicKeyOnly(_) => f.debug_tuple("PublicKeyOnly").finish(),
        }
    }
}

impl SignatureKeyHandle {
    /// private key operations
    pub fn private(&self) -> Option<&Arc<dyn SignaturePrivateKeyHandle>> {
        match &self {
            Self::WithPrivateKey { private, .. } => Some(private),
            Self::PublicKeyOnly(_) => None,
        }
    }

    /// public key operations
    pub fn public(&self) -> &Arc<dyn SignaturePublicKeyHandle> {
        match &self {
            Self::WithPrivateKey { public, .. } => public,
            Self::PublicKeyOnly(public) => public,
        }
    }
}

#[cfg_attr(any(test, feature = "mock"), mockall::automock)]
pub trait SignaturePublicKeyHandle: Send + Sync {
    fn as_jwk(&self) -> Result<PublicJwk, KeyHandleError>;
    fn as_multibase(&self) -> Result<String, KeyHandleError>;
    fn as_raw(&self) -> Vec<u8>;
    fn as_cose(&self) -> Result<CoseKey, KeyHandleError>;
    fn as_der(&self) -> Result<Vec<u8>, KeyHandleError>;

    fn jose_alg(&self) -> Result<String, KeyHandleError>;
    fn cose_alg(&self) -> Result<coset::iana::Algorithm, KeyHandleError>;

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), KeyHandleError>;
}

#[cfg_attr(any(test, feature = "mock"), mockall::automock)]
#[async_trait::async_trait]
pub trait SignaturePrivateKeyHandle: Send + Sync {
    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, KeyHandleError>;
}

#[derive(Clone)]
pub enum KeyAgreementHandle {
    WithPrivateKey {
        private: Arc<dyn PrivateKeyAgreementHandle>,
        public: Arc<dyn PublicKeyAgreementHandle>,
    },
    PublicKeyOnly(Arc<dyn PublicKeyAgreementHandle>),
}

impl std::fmt::Debug for KeyAgreementHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WithPrivateKey { .. } => f.debug_struct("WithPrivateKey").finish(),
            Self::PublicKeyOnly(_) => f.debug_tuple("PublicKeyOnly").finish(),
        }
    }
}

impl KeyAgreementHandle {
    /// private key operations
    pub fn private(&self) -> Option<&Arc<dyn PrivateKeyAgreementHandle>> {
        match &self {
            Self::WithPrivateKey { private, .. } => Some(private),
            Self::PublicKeyOnly(_) => None,
        }
    }

    /// public key operations
    pub fn public(&self) -> &Arc<dyn PublicKeyAgreementHandle> {
        match &self {
            Self::WithPrivateKey { public, .. } => public,
            Self::PublicKeyOnly(public) => public,
        }
    }
}

#[cfg_attr(any(test, feature = "mock"), mockall::automock)]
pub trait PublicKeyAgreementHandle: Send + Sync {
    fn as_jwk(&self) -> Result<PublicJwk, KeyHandleError>;
    fn as_multibase(&self) -> Result<String, KeyHandleError>;
    fn as_raw(&self) -> Vec<u8>;
    fn as_cose(&self) -> Result<CoseKey, KeyHandleError>;
    fn as_der(&self) -> Result<Vec<u8>, KeyHandleError>;
}

#[derive(Clone)]
pub enum MultiMessageSignatureKeyHandle {
    WithPrivateKey {
        private: Arc<dyn MultiMessageSignaturePrivateKeyHandle>,
        public: Arc<dyn MultiMessageSignaturePublicKeyHandle>,
    },
    PublicKeyOnly(Arc<dyn MultiMessageSignaturePublicKeyHandle>),
}

impl std::fmt::Debug for MultiMessageSignatureKeyHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WithPrivateKey { .. } => f.debug_struct("WithPrivateKey").finish(),
            Self::PublicKeyOnly(_) => f.debug_tuple("PublicKeyOnly").finish(),
        }
    }
}

impl MultiMessageSignatureKeyHandle {
    /// private key operations
    pub fn private(&self) -> Option<&Arc<dyn MultiMessageSignaturePrivateKeyHandle>> {
        match &self {
            Self::WithPrivateKey { private, .. } => Some(private),
            Self::PublicKeyOnly(_) => None,
        }
    }

    /// public key operations
    pub fn public(&self) -> &Arc<dyn MultiMessageSignaturePublicKeyHandle> {
        match &self {
            Self::WithPrivateKey { public, .. } => public,
            Self::PublicKeyOnly(public) => public,
        }
    }
}

#[cfg_attr(any(test, feature = "mock"), mockall::automock)]
pub trait MultiMessageSignaturePublicKeyHandle: Send + Sync {
    fn as_jwk(&self) -> Result<PublicJwk, KeyHandleError>;
    fn as_multibase(&self) -> Result<String, KeyHandleError>;
    fn as_raw(&self) -> Vec<u8>;

    fn jose_alg(&self) -> Result<String, KeyHandleError>;

    fn verify_signature(
        &self,
        header: Vec<u8>,
        messages: Vec<Vec<u8>>,
        signature: &[u8],
    ) -> Result<(), KeyHandleError>;

    fn derive_proof(
        &self,
        header: Vec<u8>,
        messages: Vec<(Vec<u8>, bool)>,
        signature: Vec<u8>,
    ) -> Result<Vec<u8>, KeyHandleError>;

    fn verify_proof(
        &self,
        header: Vec<u8>,
        messages: Vec<(usize, Vec<u8>)>,
        presentation_header: Option<Vec<u8>>,
        proof: &[u8],
    ) -> Result<(), KeyHandleError>;
}

#[cfg_attr(any(test, feature = "mock"), mockall::automock)]
pub trait MultiMessageSignaturePrivateKeyHandle: Send + Sync {
    fn sign(&self, header: Vec<u8>, messages: Vec<Vec<u8>>) -> Result<Vec<u8>, KeyHandleError>;
}
