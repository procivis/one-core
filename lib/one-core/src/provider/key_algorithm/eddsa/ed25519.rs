use std::sync::Arc;

use async_trait::async_trait;
use coset::iana::EnumI64;
use coset::{CoseKey, CoseKeyBuilder, iana};
use ct_codecs::{Base64UrlSafeNoPadding, Encoder};
use one_crypto::Signer;
use one_crypto::encryption::EncryptionError;
use one_crypto::jwe::PrivateKeyAgreementHandle;
use one_crypto::signer::ed25519::Ed25519Signer;
use secrecy::SecretSlice;
use standardized_types::jwk::{JwkUse, PublicJwk, PublicJwkEc};

use crate::provider::key_algorithm::key::{
    KeyAgreementHandle, KeyHandle, KeyHandleError, PublicKeyAgreementHandle, SignatureKeyHandle,
    SignaturePrivateKeyHandle, SignaturePublicKeyHandle,
};

pub(crate) struct Ed25519PublicKeyHandle {
    public_key: Vec<u8>,
    public_key_x25519: Vec<u8>,
    r#use: Option<JwkUse>,
}

impl Ed25519PublicKeyHandle {
    pub(crate) fn new(public_key: Vec<u8>, r#use: Option<JwkUse>) -> Result<Self, KeyHandleError> {
        Ok(Self {
            public_key_x25519: Ed25519Signer::public_key_into_x25519(&public_key)?,
            public_key,
            r#use,
        })
    }

    /// conversion into combined handle
    pub(super) fn into_key_handle(
        self,
        private_handle: Option<Ed25519PrivateKeyHandle>,
    ) -> KeyHandle {
        let public = Arc::new(self);

        if let Some(private_handle) = private_handle {
            let private = Arc::new(private_handle);

            match &public.r#use {
                Some(JwkUse::Signature) => {
                    KeyHandle::SignatureOnly(SignatureKeyHandle::WithPrivateKey { private, public })
                }
                Some(JwkUse::Encryption) => {
                    KeyHandle::KeyAgreementOnly(KeyAgreementHandle::WithPrivateKey {
                        private,
                        public,
                    })
                }
                _ => KeyHandle::SignatureAndKeyAgreement {
                    signature: SignatureKeyHandle::WithPrivateKey {
                        private: private.clone(),
                        public: public.clone(),
                    },
                    key_agreement: KeyAgreementHandle::WithPrivateKey { private, public },
                },
            }
        } else {
            match &public.r#use {
                Some(JwkUse::Signature) => {
                    KeyHandle::SignatureOnly(SignatureKeyHandle::PublicKeyOnly(public))
                }
                Some(JwkUse::Encryption) => {
                    KeyHandle::KeyAgreementOnly(KeyAgreementHandle::PublicKeyOnly(public))
                }
                _ => KeyHandle::SignatureAndKeyAgreement {
                    signature: SignatureKeyHandle::PublicKeyOnly(public.clone()),
                    key_agreement: KeyAgreementHandle::PublicKeyOnly(public),
                },
            }
        }
    }
}

pub(super) struct Ed25519PrivateKeyHandle {
    private_key: SecretSlice<u8>,
    public_key: Vec<u8>,
}

impl Ed25519PrivateKeyHandle {
    pub(super) fn new(private_key: SecretSlice<u8>, public_key: Vec<u8>) -> Self {
        Self {
            private_key,
            public_key,
        }
    }
}

impl SignaturePublicKeyHandle for Ed25519PublicKeyHandle {
    fn as_jwk(&self) -> Result<PublicJwk, KeyHandleError> {
        ed25519_public_key_as_jwk(&self.public_key, self.r#use.clone())
    }

    fn as_multibase(&self) -> Result<String, KeyHandleError> {
        ed25519_public_key_as_multibase(&self.public_key)
    }

    fn as_raw(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), KeyHandleError> {
        Ok(Ed25519Signer.verify(message, signature, &self.public_key)?)
    }

    fn as_der(&self) -> Result<Vec<u8>, KeyHandleError> {
        Ok(Ed25519Signer::public_key_to_der(&self.public_key)?)
    }

    fn as_cose(&self) -> Result<CoseKey, KeyHandleError> {
        Ok(CoseKeyBuilder::new_okp_key()
            .param(
                iana::Ec2KeyParameter::Crv.to_i64(),
                ciborium::Value::from(iana::EllipticCurve::Ed25519.to_i64()),
            )
            .param(
                iana::Ec2KeyParameter::X as i64,
                ciborium::Value::from(self.public_key.to_owned()),
            )
            .build())
    }

    fn jose_alg(&self) -> Result<String, KeyHandleError> {
        Ok("EdDSA".to_string())
    }

    fn cose_alg(&self) -> Result<coset::iana::Algorithm, KeyHandleError> {
        Ok(coset::iana::Algorithm::EdDSA)
    }
}

#[async_trait]
impl SignaturePrivateKeyHandle for Ed25519PrivateKeyHandle {
    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, KeyHandleError> {
        Ok(Ed25519Signer.sign(message, &self.public_key, &self.private_key)?)
    }
}

#[async_trait]
impl PrivateKeyAgreementHandle for Ed25519PrivateKeyHandle {
    async fn shared_secret(
        &self,
        remote_jwk: &PublicJwk,
    ) -> Result<SecretSlice<u8>, EncryptionError> {
        Ed25519Signer::shared_secret_x25519_jwk(&self.private_key, remote_jwk)
    }
}

impl PublicKeyAgreementHandle for Ed25519PublicKeyHandle {
    fn as_jwk(&self) -> Result<PublicJwk, KeyHandleError> {
        Ok(PublicJwk::Okp(PublicJwkEc {
            alg: Some("ECDH-ES".to_string()),
            // the only possible use for a x25519 key
            r#use: Some(JwkUse::Encryption),
            kid: None,
            crv: "X25519".to_string(),
            x: Base64UrlSafeNoPadding::encode_to_string(&self.public_key_x25519)?,
            y: None,
        }))
    }

    fn as_multibase(&self) -> Result<String, KeyHandleError> {
        x25519_public_key_as_multibase(&self.public_key_x25519)
    }

    fn as_raw(&self) -> Vec<u8> {
        self.public_key_x25519.to_owned()
    }

    fn as_cose(&self) -> Result<CoseKey, KeyHandleError> {
        Ok(CoseKeyBuilder::new_okp_key()
            .param(
                iana::Ec2KeyParameter::Crv.to_i64(),
                ciborium::Value::from(iana::EllipticCurve::X25519.to_i64()),
            )
            .param(
                iana::Ec2KeyParameter::X as i64,
                ciborium::Value::from(self.public_key_x25519.to_owned()),
            )
            .build())
    }

    fn as_der(&self) -> Result<Vec<u8>, KeyHandleError> {
        Err(KeyHandleError::OperationNotSupported)
    }
}

pub(super) struct X25519PublicKeyHandle {
    public_key: Vec<u8>,
}

impl X25519PublicKeyHandle {
    pub(super) fn new(public_key: Vec<u8>) -> Self {
        Self { public_key }
    }

    pub(super) fn into_key_handle(self) -> KeyHandle {
        let public = Arc::new(self);
        KeyHandle::KeyAgreementOnly(KeyAgreementHandle::PublicKeyOnly(public))
    }
}

impl PublicKeyAgreementHandle for X25519PublicKeyHandle {
    fn as_jwk(&self) -> Result<PublicJwk, KeyHandleError> {
        Ok(PublicJwk::Okp(PublicJwkEc {
            alg: Some("ECDH-ES".to_string()),
            // the only possible use for a x25519 key
            r#use: Some(JwkUse::Encryption),
            kid: None,
            crv: "X25519".to_string(),
            x: Base64UrlSafeNoPadding::encode_to_string(&self.public_key)?,
            y: None,
        }))
    }

    fn as_multibase(&self) -> Result<String, KeyHandleError> {
        x25519_public_key_as_multibase(&self.public_key)
    }

    fn as_raw(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    fn as_cose(&self) -> Result<CoseKey, KeyHandleError> {
        Ok(CoseKeyBuilder::new_okp_key()
            .param(
                iana::Ec2KeyParameter::Crv.to_i64(),
                ciborium::Value::from(iana::EllipticCurve::X25519.to_i64()),
            )
            .param(
                iana::Ec2KeyParameter::X as i64,
                ciborium::Value::from(self.public_key.to_owned()),
            )
            .build())
    }

    fn as_der(&self) -> Result<Vec<u8>, KeyHandleError> {
        Err(KeyHandleError::OperationNotSupported)
    }
}

fn ed25519_public_key_as_jwk(
    public_key: &[u8],
    r#use: Option<JwkUse>,
) -> Result<PublicJwk, KeyHandleError> {
    let alg = match r#use {
        Some(JwkUse::Encryption) => Some("ECDH-ES".to_string()),
        Some(JwkUse::Signature) => Some("EdDSA".to_string()),
        _ => None,
    };
    Ok(PublicJwk::Okp(PublicJwkEc {
        alg,
        r#use,
        kid: None,
        crv: "Ed25519".to_string(),
        x: Base64UrlSafeNoPadding::encode_to_string(public_key)?,
        y: None,
    }))
}

fn ed25519_public_key_as_multibase(public_key: &[u8]) -> Result<String, KeyHandleError> {
    let codec = &[0xed, 0x1];
    let key = Ed25519Signer::check_public_key(public_key)?;
    let data = [codec, key.as_slice()].concat();
    Ok(format!("z{}", bs58::encode(data).into_string()))
}

fn x25519_public_key_as_multibase(public_key: &[u8]) -> Result<String, KeyHandleError> {
    let codec = &[0xec, 0x1];
    let key = Ed25519Signer::check_x25519_public_key(public_key)?;
    let data = [codec, key.as_slice()].concat();
    Ok(format!("z{}", bs58::encode(data).into_string()))
}
