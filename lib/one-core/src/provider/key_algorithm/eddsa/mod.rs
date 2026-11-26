//! https://datatracker.ietf.org/doc/html/rfc8037

use std::sync::Arc;

use async_trait::async_trait;
use coset::iana::EnumI64;
use coset::{CoseKey, CoseKeyBuilder, iana};
use ct_codecs::{Base64UrlSafeNoPadding, Decoder, Encoder};
use one_crypto::Signer;
use one_crypto::encryption::EncryptionError;
use one_crypto::jwe::PrivateKeyAgreementHandle;
use one_crypto::signer::ed25519::Ed25519Signer;
use proc_macros::Provider;
use secrecy::{ExposeSecret, SecretSlice};
use standardized_types::jwk::{JwkUse, PrivateJwk, PublicJwk, PublicJwkEc};

use crate::config::core_config::KeyAlgorithmType;
use crate::error::ContextWithErrorCode;
use crate::provider::key_algorithm::error::KeyAlgorithmError;
use crate::provider::key_algorithm::key::{
    KeyAgreementHandle, KeyHandle, KeyHandleError, PublicKeyAgreementHandle, SignatureKeyHandle,
    SignaturePrivateKeyHandle, SignaturePublicKeyHandle,
};
use crate::provider::key_algorithm::model::{
    Features, GeneratedKey, KeyAlgorithmCapabilities, SupportedAlgorithm,
};
use crate::provider::key_algorithm::{KeyAlgorithm, parse_multibase_with_tag};

#[derive(Provider)]
pub struct Eddsa;

#[cfg(test)]
mod test;

impl KeyAlgorithm for Eddsa {
    fn algorithm_type(&self) -> KeyAlgorithmType {
        KeyAlgorithmType::Eddsa
    }

    fn get_capabilities(&self) -> KeyAlgorithmCapabilities {
        KeyAlgorithmCapabilities {
            features: vec![Features::GenerateCSR, Features::KeyAgreement],
        }
    }

    fn generate_key(&self) -> Result<GeneratedKey, KeyAlgorithmError> {
        let key_pair = Ed25519Signer::generate_key_pair();

        let private_handle = Arc::new(Ed25519PrivateKeyHandle::new(
            key_pair.private.clone(),
            key_pair.public.clone(),
        ));
        let public_handle = Arc::new(
            Ed25519PublicKeyHandle::new(key_pair.public.clone(), None)
                .error_while("creating public key handle")?,
        );

        Ok(GeneratedKey {
            key: KeyHandle::SignatureAndKeyAgreement {
                signature: SignatureKeyHandle::WithPrivateKey {
                    private: private_handle.clone(),
                    public: public_handle.clone(),
                },
                key_agreement: KeyAgreementHandle::WithPrivateKey {
                    private: private_handle,
                    public: public_handle,
                },
            },
            public: key_pair.public,
            private: key_pair.private,
        })
    }

    fn reconstruct_key(
        &self,
        public_key: &[u8],
        private_key: Option<SecretSlice<u8>>,
        r#use: Option<JwkUse>,
    ) -> Result<KeyHandle, KeyAlgorithmError> {
        if let Some(private_key) = private_key {
            let private_handle = Arc::new(Ed25519PrivateKeyHandle::new(
                private_key,
                public_key.to_vec(),
            ));
            let public_handle = Arc::new(
                Ed25519PublicKeyHandle::new(public_key.to_vec(), r#use)
                    .error_while("creating public key handle")?,
            );

            Ok(KeyHandle::SignatureAndKeyAgreement {
                signature: SignatureKeyHandle::WithPrivateKey {
                    private: private_handle.clone(),
                    public: public_handle.clone(),
                },
                key_agreement: KeyAgreementHandle::WithPrivateKey {
                    private: private_handle,
                    public: public_handle,
                },
            })
        } else {
            let public_handle = Arc::new(
                Ed25519PublicKeyHandle::new(public_key.to_vec(), r#use)
                    .error_while("creating public key handle")?,
            );

            Ok(KeyHandle::SignatureAndKeyAgreement {
                signature: SignatureKeyHandle::PublicKeyOnly(public_handle.clone()),
                key_agreement: KeyAgreementHandle::PublicKeyOnly(public_handle),
            })
        }
    }

    fn storable_jose_alg_ids(&self) -> Vec<String> {
        vec![
            "EdDSA".to_string(),
            "Ed25519".to_string(),
            // for backward compatibility
            "EDDSA".to_string(),
        ]
    }

    fn storable_cose_alg_ids(&self) -> Vec<i64> {
        vec![
            iana::Algorithm::EdDSA.to_i64(),
            iana::Algorithm::Ed25519.to_i64(),
        ]
    }

    fn parse_jwk(&self, key: &PublicJwk) -> Result<KeyHandle, KeyAlgorithmError> {
        let PublicJwk::Okp(data) = key else {
            return Err(KeyAlgorithmError::InvalidKeyType);
        };

        match data.crv.as_str() {
            "Ed25519" => {
                let x = Base64UrlSafeNoPadding::decode_to_vec(&data.x, None)?;
                let handle = Arc::new(
                    Ed25519PublicKeyHandle::new(x, data.r#use.clone())
                        .error_while("creating public key handle")?,
                );
                Ok(KeyHandle::SignatureAndKeyAgreement {
                    signature: SignatureKeyHandle::PublicKeyOnly(handle.clone()),
                    key_agreement: KeyAgreementHandle::PublicKeyOnly(handle),
                })
            }
            "X25519" => {
                if data.r#use == Some(JwkUse::Signature) {
                    return Err(KeyAlgorithmError::InvalidUse(JwkUse::Signature));
                }

                let x = Base64UrlSafeNoPadding::decode_to_vec(&data.x, None)?;
                let handle = Arc::new(X25519PublicKeyHandle::new(x));
                Ok(KeyHandle::KeyAgreementOnly(
                    KeyAgreementHandle::PublicKeyOnly(handle),
                ))
            }
            other_crv => Err(KeyAlgorithmError::NotSupported(format!("crv: {other_crv}"))),
        }
    }

    fn parse_private_jwk(&self, jwk: PrivateJwk) -> Result<GeneratedKey, KeyAlgorithmError> {
        match jwk {
            PrivateJwk::Okp(data) => {
                if data.crv != "Ed25519" {
                    return Err(KeyAlgorithmError::NotSupported(format!("crv {}", data.crv)));
                }
                let d: SecretSlice<u8> =
                    Base64UrlSafeNoPadding::decode_to_vec(data.d.expose_secret(), None)?.into();

                let keys = Ed25519Signer::parse_key_pair(&d)?;

                let key =
                    self.reconstruct_key(&keys.public, Some(keys.private.clone()), data.r#use)?;
                Ok(GeneratedKey {
                    key,
                    public: keys.public,
                    private: keys.private,
                })
            }
            _ => Err(KeyAlgorithmError::InvalidKeyType),
        }
    }

    fn parse_multibase(&self, multibase: &str) -> Result<KeyHandle, KeyAlgorithmError> {
        let raw_pubkey = parse_multibase_with_tag(multibase, &[0xed, 0x01])?;
        self.reconstruct_key(&raw_pubkey, None, None)
    }

    fn parse_der(
        &self,
        public_key_der: &[u8],
        algorithm: SupportedAlgorithm,
    ) -> Result<KeyHandle, KeyAlgorithmError> {
        if algorithm != SupportedAlgorithm::Ed25519 {
            // TODO (ONE-12021): implement Ed448
            return Err(KeyAlgorithmError::NotSupported(algorithm.to_string()));
        }

        let key = Ed25519Signer::public_key_from_der(public_key_der)?;
        let handle = Arc::new(
            Ed25519PublicKeyHandle::new(key, None).error_while("creating public key handle")?,
        );
        Ok(KeyHandle::SignatureAndKeyAgreement {
            signature: SignatureKeyHandle::PublicKeyOnly(handle.clone()),
            key_agreement: KeyAgreementHandle::PublicKeyOnly(handle),
        })
    }

    fn parse_cose(&self, cose_key: &CoseKey) -> Result<KeyHandle, KeyAlgorithmError> {
        if cose_key.kty != coset::KeyType::Assigned(iana::KeyType::OKP) {
            return Err(KeyAlgorithmError::InvalidKeyType);
        }

        let crv: i128 = cose_key
            .params
            .iter()
            .filter(|(label, _)| label == &coset::Label::Int(iana::Ec2KeyParameter::Crv.to_i64()))
            .find_map(|(_, value)| value.as_integer())
            .ok_or(KeyAlgorithmError::MissingParameter("crv".to_string()))?
            .into();

        let x = cose_key
            .params
            .iter()
            .filter(|(label, _)| label == &coset::Label::Int(iana::Ec2KeyParameter::X.to_i64()))
            .find_map(|(_, value)| value.as_bytes())
            .ok_or(KeyAlgorithmError::MissingParameter("x".to_string()))?
            .to_vec();

        Ok(if crv == iana::EllipticCurve::Ed25519.to_i64() as i128 {
            let handle = Arc::new(
                Ed25519PublicKeyHandle::new(x, None).error_while("creating public key handle")?,
            );
            KeyHandle::SignatureAndKeyAgreement {
                signature: SignatureKeyHandle::PublicKeyOnly(handle.clone()),
                key_agreement: KeyAgreementHandle::PublicKeyOnly(handle),
            }
        } else if crv == iana::EllipticCurve::X25519.to_i64() as i128 {
            let handle = Arc::new(X25519PublicKeyHandle::new(x));
            KeyHandle::KeyAgreementOnly(KeyAgreementHandle::PublicKeyOnly(handle))
        } else {
            return Err(KeyAlgorithmError::NotSupported(format!("crv: {crv}")));
        })
    }
}

struct Ed25519PublicKeyHandle {
    public_key: Vec<u8>,
    public_key_x25519: Vec<u8>,
    r#use: Option<JwkUse>,
}

impl Ed25519PublicKeyHandle {
    fn new(public_key: Vec<u8>, r#use: Option<JwkUse>) -> Result<Self, KeyHandleError> {
        Ok(Self {
            public_key_x25519: Ed25519Signer::public_key_into_x25519(&public_key)?,
            public_key,
            r#use,
        })
    }
}

struct Ed25519PrivateKeyHandle {
    private_key: SecretSlice<u8>,
    public_key: Vec<u8>,
}

impl Ed25519PrivateKeyHandle {
    fn new(private_key: SecretSlice<u8>, public_key: Vec<u8>) -> Self {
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

struct X25519PublicKeyHandle {
    public_key: Vec<u8>,
}

impl X25519PublicKeyHandle {
    fn new(public_key: Vec<u8>) -> Self {
        Self { public_key }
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

pub(crate) fn ed25519_public_key_as_jwk(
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

pub(crate) fn ed25519_public_key_as_multibase(public_key: &[u8]) -> Result<String, KeyHandleError> {
    let codec = &[0xed, 0x1];
    let key = Ed25519Signer::check_public_key(public_key)?;
    let data = [codec, key.as_slice()].concat();
    Ok(format!("z{}", bs58::encode(data).into_string()))
}

pub(crate) fn x25519_public_key_as_multibase(public_key: &[u8]) -> Result<String, KeyHandleError> {
    let codec = &[0xec, 0x1];
    let key = Ed25519Signer::check_x25519_public_key(public_key)?;
    let data = [codec, key.as_slice()].concat();
    Ok(format!("z{}", bs58::encode(data).into_string()))
}
