use std::sync::Arc;

use async_trait::async_trait;
use coset::{CoseKey, CoseKeyBuilder, iana};
use ct_codecs::{Base64UrlSafeNoPadding, Encoder};
use one_crypto::Signer;
use one_crypto::encryption::EncryptionError;
use one_crypto::jwe::PrivateKeyAgreementHandle;
use one_crypto::signer::p256::P256Signer;
use secrecy::SecretSlice;
use standardized_types::jwk::{JwkUse, PublicJwk, PublicJwkEc};

use crate::provider::key_algorithm::key::{
    KeyAgreementHandle, KeyHandle, KeyHandleError, PublicKeyAgreementHandle, SignatureKeyHandle,
    SignaturePrivateKeyHandle, SignaturePublicKeyHandle,
};

pub(crate) struct P256PublicKeyHandle {
    public_key: Vec<u8>,
    r#use: Option<JwkUse>,
}

impl P256PublicKeyHandle {
    pub(crate) fn new(public_key: Vec<u8>, r#use: Option<JwkUse>) -> Self {
        Self { public_key, r#use }
    }

    /// conversion into combined handle
    pub(super) fn into_key_handle(self, private_handle: Option<P256PrivateKeyHandle>) -> KeyHandle {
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

pub(super) struct P256PrivateKeyHandle {
    private_key: SecretSlice<u8>,
    public_key: Vec<u8>,
}

impl P256PrivateKeyHandle {
    pub(super) fn new(private_key: SecretSlice<u8>, public_key: Vec<u8>) -> Self {
        Self {
            private_key,
            public_key,
        }
    }
}

impl SignaturePublicKeyHandle for P256PublicKeyHandle {
    fn as_jwk(&self) -> Result<PublicJwk, KeyHandleError> {
        p256_public_key_as_jwk(&self.public_key, self.r#use.clone())
    }

    fn as_multibase(&self) -> Result<String, KeyHandleError> {
        p256_public_key_as_multibase(&self.public_key)
    }

    fn as_raw(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), KeyHandleError> {
        Ok(P256Signer.verify(message, signature, &self.public_key)?)
    }

    fn as_cose(&self) -> Result<CoseKey, KeyHandleError> {
        p256_public_key_as_cose(&self.public_key)
    }

    fn as_der(&self) -> Result<Vec<u8>, KeyHandleError> {
        Ok(P256Signer::public_key_to_der(&self.public_key)?)
    }

    fn jose_alg(&self) -> Result<String, KeyHandleError> {
        Ok("ES256".to_string())
    }

    fn cose_alg(&self) -> Result<coset::iana::Algorithm, KeyHandleError> {
        Ok(coset::iana::Algorithm::ES256)
    }
}

#[async_trait::async_trait]
impl SignaturePrivateKeyHandle for P256PrivateKeyHandle {
    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, KeyHandleError> {
        Ok(P256Signer.sign(message, &self.public_key, &self.private_key)?)
    }
}

impl PublicKeyAgreementHandle for P256PublicKeyHandle {
    fn as_jwk(&self) -> Result<PublicJwk, KeyHandleError> {
        if self.r#use == Some(JwkUse::Signature) {
            return Err(KeyHandleError::OperationNotSupported);
        }

        p256_public_key_as_jwk(
            &self.public_key,
            self.r#use.clone().or(Some(JwkUse::Encryption)),
        )
    }

    fn as_multibase(&self) -> Result<String, KeyHandleError> {
        p256_public_key_as_multibase(&self.public_key)
    }

    fn as_raw(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    fn as_cose(&self) -> Result<CoseKey, KeyHandleError> {
        p256_public_key_as_cose(&self.public_key)
    }

    fn as_der(&self) -> Result<Vec<u8>, KeyHandleError> {
        Ok(P256Signer::public_key_to_der(&self.public_key)?)
    }
}

#[async_trait]
impl PrivateKeyAgreementHandle for P256PrivateKeyHandle {
    async fn shared_secret(
        &self,
        remote_jwk: &PublicJwk,
    ) -> Result<SecretSlice<u8>, EncryptionError> {
        P256Signer::shared_secret_p256(&self.private_key, remote_jwk)
    }
}

fn p256_public_key_as_jwk(
    public_key: &[u8],
    r#use: Option<JwkUse>,
) -> Result<PublicJwk, KeyHandleError> {
    let (x, y) = P256Signer::get_public_key_coordinates(public_key)?;

    let alg = match r#use {
        Some(JwkUse::Encryption) => Some("ECDH-ES".to_string()),
        Some(JwkUse::Signature) => Some("ES256".to_string()),
        _ => None,
    };

    Ok(PublicJwk::Ec(PublicJwkEc {
        alg,
        r#use,
        kid: None,
        crv: "P-256".to_string(),
        x: Base64UrlSafeNoPadding::encode_to_string(x)?,
        y: Some(Base64UrlSafeNoPadding::encode_to_string(y)?),
    }))
}

fn p256_public_key_as_multibase(public_key: &[u8]) -> Result<String, KeyHandleError> {
    let codec = &[0x80, 0x24];
    let key = P256Signer::parse_public_key(public_key, true)?;
    let data = [codec, key.as_slice()].concat();
    Ok(format!("z{}", bs58::encode(data).into_string()))
}

fn p256_public_key_as_cose(public_key: &[u8]) -> Result<CoseKey, KeyHandleError> {
    let (x, y) = P256Signer::public_key_coordinates(public_key)?;
    Ok(CoseKeyBuilder::new_ec2_pub_key(iana::EllipticCurve::P_256, x, y).build())
}
