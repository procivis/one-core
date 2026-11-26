//! https://datatracker.ietf.org/doc/html/rfc7518

use std::sync::Arc;

use async_trait::async_trait;
use coset::iana::EnumI64;
use coset::{CoseKey, CoseKeyBuilder, iana};
use ct_codecs::{Base64UrlSafeNoPadding, Decoder, Encoder};
use one_crypto::Signer;
use one_crypto::encryption::EncryptionError;
use one_crypto::jwe::PrivateKeyAgreementHandle;
use one_crypto::signer::p256::P256Signer;
use proc_macros::Provider;
use secrecy::{ExposeSecret, SecretSlice};
use standardized_types::jwk::{JwkUse, PrivateJwk, PublicJwk, PublicJwkEc};

use crate::config::core_config::KeyAlgorithmType;
use crate::provider::key_algorithm::error::KeyAlgorithmError;
use crate::provider::key_algorithm::key::{
    KeyAgreementHandle, KeyHandle, KeyHandleError, PublicKeyAgreementHandle, SignatureKeyHandle,
    SignaturePrivateKeyHandle, SignaturePublicKeyHandle,
};
use crate::provider::key_algorithm::model::{
    Features, GeneratedKey, KeyAlgorithmCapabilities, SupportedAlgorithm,
};
use crate::provider::key_algorithm::{KeyAlgorithm, parse_multibase_with_tag};

mod p384;

#[cfg(test)]
mod test;

#[derive(Provider)]
pub struct Ecdsa;

impl KeyAlgorithm for Ecdsa {
    fn algorithm_type(&self) -> KeyAlgorithmType {
        KeyAlgorithmType::Ecdsa
    }

    fn get_capabilities(&self) -> KeyAlgorithmCapabilities {
        KeyAlgorithmCapabilities {
            features: vec![Features::GenerateCSR, Features::KeyAgreement],
        }
    }

    fn generate_key(&self) -> Result<GeneratedKey, KeyAlgorithmError> {
        let (private, public) = P256Signer::generate_key_pair()?;

        let private_handle = Arc::new(P256PrivateKeyHandle::new(private.clone(), public.clone()));
        let public_handle = Arc::new(P256PublicKeyHandle::new(public.clone(), None));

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
            public,
            private,
        })
    }

    fn reconstruct_key(
        &self,
        public_key: &[u8],
        private_key: Option<SecretSlice<u8>>,
        r#use: Option<JwkUse>,
    ) -> Result<KeyHandle, KeyAlgorithmError> {
        if let Some(private_key) = private_key {
            let private_handle =
                Arc::new(P256PrivateKeyHandle::new(private_key, public_key.to_vec()));
            let public_handle = Arc::new(P256PublicKeyHandle::new(public_key.to_vec(), r#use));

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
            let public_handle = Arc::new(P256PublicKeyHandle::new(public_key.to_vec(), r#use));

            Ok(KeyHandle::SignatureAndKeyAgreement {
                signature: SignatureKeyHandle::PublicKeyOnly(public_handle.clone()),
                key_agreement: KeyAgreementHandle::PublicKeyOnly(public_handle),
            })
        }
    }

    fn issuance_jose_alg_id(&self) -> String {
        "ES256".to_owned()
    }

    fn verification_jose_alg_ids(&self) -> Vec<String> {
        vec!["ES256".to_string()]
    }

    fn cose_alg_id(&self) -> Option<i64> {
        Some(iana::Algorithm::ES256.to_i64())
    }

    fn parse_jwk(&self, key: &PublicJwk) -> Result<KeyHandle, KeyAlgorithmError> {
        if let PublicJwk::Ec(data) = key {
            let x = Base64UrlSafeNoPadding::decode_to_vec(&data.x, None)?;
            let y = Base64UrlSafeNoPadding::decode_to_vec(
                data.y
                    .as_ref()
                    .ok_or(KeyAlgorithmError::MissingParameter("Y".to_string()))?,
                None,
            )?;

            let public_key = P256Signer::parse_public_key_coordinates(&x, &y, true)?;
            let handle = Arc::new(P256PublicKeyHandle::new(public_key, data.r#use.clone()));

            Ok(KeyHandle::SignatureAndKeyAgreement {
                signature: SignatureKeyHandle::PublicKeyOnly(handle.clone()),
                key_agreement: KeyAgreementHandle::PublicKeyOnly(handle),
            })
        } else {
            Err(KeyAlgorithmError::InvalidKeyType)
        }
    }

    fn parse_private_jwk(&self, jwk: PrivateJwk) -> Result<GeneratedKey, KeyAlgorithmError> {
        match jwk {
            PrivateJwk::Ec(data) => {
                if data.crv != "P-256" {
                    return Err(KeyAlgorithmError::NotSupported(format!("crv {}", data.crv)));
                }
                let d: SecretSlice<u8> =
                    Base64UrlSafeNoPadding::decode_to_vec(data.d.expose_secret(), None)?.into();

                let (private, public) = P256Signer::parse_private_key_coordinates(&d, true)?;

                let key = self.reconstruct_key(&public, Some(private.clone()), data.r#use)?;
                Ok(GeneratedKey {
                    key,
                    public,
                    private,
                })
            }
            _ => Err(KeyAlgorithmError::InvalidKeyType),
        }
    }

    fn parse_multibase(&self, multibase: &str) -> Result<KeyHandle, KeyAlgorithmError> {
        let raw_pubkey = parse_multibase_with_tag(multibase, &[0x80, 0x24])?;
        self.reconstruct_key(&raw_pubkey, None, None)
    }

    fn parse_der(
        &self,
        public_key_der: &[u8],
        algorithm: SupportedAlgorithm,
    ) -> Result<KeyHandle, KeyAlgorithmError> {
        Ok(match algorithm {
            SupportedAlgorithm::P256 => {
                let public_key = P256Signer::parse_public_key_from_der(public_key_der, true)?;
                let handle = Arc::new(P256PublicKeyHandle::new(public_key, None));
                KeyHandle::SignatureAndKeyAgreement {
                    signature: SignatureKeyHandle::PublicKeyOnly(handle.clone()),
                    key_agreement: KeyAgreementHandle::PublicKeyOnly(handle),
                }
            }
            SupportedAlgorithm::P384 => {
                let handle = self::p384::P384PublicKeyHandle::from_der(public_key_der)?;
                KeyHandle::SignatureOnly(SignatureKeyHandle::PublicKeyOnly(Arc::new(handle)))
            }
            SupportedAlgorithm::P521
            | SupportedAlgorithm::BrainpoolP256r1
            | SupportedAlgorithm::BrainpoolP320r1
            | SupportedAlgorithm::BrainpoolP384r1
            | SupportedAlgorithm::BrainpoolP512r1 => {
                // TODO (ONE-12021): implement other ECDSA algorithms
                return Err(KeyAlgorithmError::NotSupported(algorithm.to_string()));
            }
            _ => {
                return Err(KeyAlgorithmError::InvalidKeyType);
            }
        })
    }

    fn parse_cose(&self, cose_key: &CoseKey) -> Result<KeyHandle, KeyAlgorithmError> {
        if cose_key.kty != coset::KeyType::Assigned(iana::KeyType::EC2) {
            return Err(KeyAlgorithmError::InvalidKeyType);
        }

        let crv: i128 = cose_key
            .params
            .iter()
            .filter(|(label, _)| label == &coset::Label::Int(iana::Ec2KeyParameter::Crv.to_i64()))
            .find_map(|(_, value)| value.as_integer())
            .ok_or(KeyAlgorithmError::MissingParameter("crv".to_string()))?
            .into();

        Ok(if crv == iana::EllipticCurve::P_256.to_i64() as i128 {
            let x = cose_key
                .params
                .iter()
                .filter(|(label, _)| label == &coset::Label::Int(iana::Ec2KeyParameter::X.to_i64()))
                .find_map(|(_, value)| value.as_bytes())
                .ok_or(KeyAlgorithmError::MissingParameter("x".to_string()))?
                .to_vec();

            let y = cose_key
                .params
                .iter()
                .filter(|(label, _)| label == &coset::Label::Int(iana::Ec2KeyParameter::Y.to_i64()))
                .find_map(|(_, value)| value.as_bytes())
                .ok_or(KeyAlgorithmError::MissingParameter("y".to_string()))?
                .to_vec();

            let public_key = P256Signer::parse_public_key_coordinates(&x, &y, true)?;
            let handle = Arc::new(P256PublicKeyHandle::new(public_key, None));

            KeyHandle::SignatureAndKeyAgreement {
                signature: SignatureKeyHandle::PublicKeyOnly(handle.clone()),
                key_agreement: KeyAgreementHandle::PublicKeyOnly(handle),
            }
        } else {
            return Err(KeyAlgorithmError::NotSupported(format!("crv: {crv}")));
        })
    }
}

pub(crate) struct P256PublicKeyHandle {
    public_key: Vec<u8>,
    r#use: Option<JwkUse>,
}

impl P256PublicKeyHandle {
    pub(crate) fn new(public_key: Vec<u8>, r#use: Option<JwkUse>) -> Self {
        Self { public_key, r#use }
    }
}

struct P256PrivateKeyHandle {
    private_key: SecretSlice<u8>,
    public_key: Vec<u8>,
}

impl P256PrivateKeyHandle {
    fn new(private_key: SecretSlice<u8>, public_key: Vec<u8>) -> Self {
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
}

#[async_trait::async_trait]
impl SignaturePrivateKeyHandle for P256PrivateKeyHandle {
    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, KeyHandleError> {
        Ok(P256Signer.sign(message, &self.public_key, &self.private_key)?)
    }
}

impl PublicKeyAgreementHandle for P256PublicKeyHandle {
    fn as_jwk(&self) -> Result<PublicJwk, KeyHandleError> {
        p256_public_key_as_jwk(&self.public_key, self.r#use.clone())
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

pub(crate) fn p256_public_key_as_jwk(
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

pub(crate) fn p256_public_key_as_multibase(public_key: &[u8]) -> Result<String, KeyHandleError> {
    let codec = &[0x80, 0x24];
    let key = P256Signer::parse_public_key(public_key, true)?;
    let data = [codec, key.as_slice()].concat();
    Ok(format!("z{}", bs58::encode(data).into_string()))
}

pub(crate) fn p256_public_key_as_cose(public_key: &[u8]) -> Result<CoseKey, KeyHandleError> {
    let (x, y) = P256Signer::public_key_coordinates(public_key)?;
    Ok(CoseKeyBuilder::new_ec2_pub_key(iana::EllipticCurve::P_256, x, y).build())
}
