//! https://datatracker.ietf.org/doc/html/rfc8037

use coset::iana::EnumI64;
use coset::{CoseKey, iana};
use ct_codecs::{Base64UrlSafeNoPadding, Decoder};
use one_crypto::signer::ed25519::Ed25519Signer;
use proc_macros::Provider;
use secrecy::{ExposeSecret, SecretSlice};
use standardized_types::jwk::{JwkUse, PrivateJwk, PublicJwk};

use self::ed448::Ed448PublicKeyHandle;
use self::ed25519::{Ed25519PrivateKeyHandle, Ed25519PublicKeyHandle, X25519PublicKeyHandle};
use crate::config::core_config::KeyAlgorithmType;
use crate::error::ContextWithErrorCode;
use crate::provider::key_algorithm::error::KeyAlgorithmError;
use crate::provider::key_algorithm::key::KeyHandle;
use crate::provider::key_algorithm::model::{
    Features, GeneratedKey, KeyAlgorithmCapabilities, SupportedAlgorithm,
};
use crate::provider::key_algorithm::{KeyAlgorithm, parse_multibase_with_tag};

pub(crate) mod ed25519;
mod ed448;
#[cfg(test)]
mod test;

#[derive(Provider)]
pub struct Eddsa;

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

        let private_handle =
            Ed25519PrivateKeyHandle::new(key_pair.private.clone(), key_pair.public.clone());
        let public_handle = Ed25519PublicKeyHandle::new(key_pair.public.clone(), None)
            .error_while("creating public key handle")?;

        Ok(GeneratedKey {
            key: public_handle.into_key_handle(Some(private_handle)),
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
        let public_handle = Ed25519PublicKeyHandle::new(public_key.to_vec(), r#use)
            .error_while("creating public key handle")?;

        let private_handle = private_key
            .map(|private_key| Ed25519PrivateKeyHandle::new(private_key, public_key.to_vec()));

        Ok(public_handle.into_key_handle(private_handle))
    }

    fn storable_jose_alg_ids(&self) -> Vec<String> {
        vec![
            "EdDSA".to_string(),
            "Ed25519".to_string(),
            // for backward compatibility
            "EDDSA".to_string(),
        ]
    }
    fn verification_jose_alg_ids(&self) -> Vec<String> {
        let mut alg_ids = self.storable_jose_alg_ids();
        alg_ids.extend(["Ed448".to_string()]);
        alg_ids
    }

    fn storable_cose_alg_ids(&self) -> Vec<i64> {
        vec![
            iana::Algorithm::EdDSA.to_i64(),
            iana::Algorithm::Ed25519.to_i64(),
        ]
    }
    fn verification_cose_alg_ids(&self) -> Vec<i64> {
        let mut alg_ids = self.storable_cose_alg_ids();
        alg_ids.extend([iana::Algorithm::Ed448.to_i64()]);
        alg_ids
    }

    fn parse_jwk(&self, key: &PublicJwk) -> Result<KeyHandle, KeyAlgorithmError> {
        let PublicJwk::Okp(data) = key else {
            return Err(KeyAlgorithmError::InvalidKeyType);
        };

        let x = Base64UrlSafeNoPadding::decode_to_vec(&data.x, None)?;

        match data.crv.as_str() {
            "Ed25519" => Ok(Ed25519PublicKeyHandle::new(x, data.r#use.clone())
                .error_while("creating public key handle")?
                .into_key_handle(None)),
            "X25519" => {
                if data.r#use == Some(JwkUse::Signature) {
                    return Err(KeyAlgorithmError::InvalidUse(JwkUse::Signature));
                }

                Ok(X25519PublicKeyHandle::new(x).into_key_handle())
            }
            "Ed448" => Ok(Ed448PublicKeyHandle::new(x)?.into_key_handle()),
            other_crv => Err(KeyAlgorithmError::NotSupported(format!("crv: {other_crv}"))),
        }
    }

    fn parse_private_jwk(&self, jwk: PrivateJwk) -> Result<GeneratedKey, KeyAlgorithmError> {
        let PrivateJwk::Okp(data) = jwk else {
            return Err(KeyAlgorithmError::InvalidKeyType);
        };

        if data.crv != "Ed25519" {
            return Err(KeyAlgorithmError::NotSupported(format!("crv {}", data.crv)));
        }

        let d: SecretSlice<u8> =
            Base64UrlSafeNoPadding::decode_to_vec(data.d.expose_secret(), None)?.into();

        let keys = Ed25519Signer::parse_key_pair(&d)?;

        let key = self.reconstruct_key(&keys.public, Some(keys.private.clone()), data.r#use)?;
        Ok(GeneratedKey {
            key,
            public: keys.public,
            private: keys.private,
        })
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
        Ok(match algorithm {
            SupportedAlgorithm::Ed25519 => {
                let key = Ed25519Signer::public_key_from_der(public_key_der)?;
                Ed25519PublicKeyHandle::new(key, None)
                    .error_while("creating public key handle")?
                    .into_key_handle(None)
            }
            SupportedAlgorithm::Ed448 => {
                Ed448PublicKeyHandle::from_der(public_key_der)?.into_key_handle()
            }
            _ => return Err(KeyAlgorithmError::InvalidKeyType),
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

        Ok(match crv {
            crv if crv == iana::EllipticCurve::Ed25519.to_i64() as _ => {
                Ed25519PublicKeyHandle::new(x, None)
                    .error_while("creating public key handle")?
                    .into_key_handle(None)
            }
            crv if crv == iana::EllipticCurve::X25519.to_i64() as _ => {
                X25519PublicKeyHandle::new(x).into_key_handle()
            }
            crv if crv == iana::EllipticCurve::Ed448.to_i64() as _ => {
                Ed448PublicKeyHandle::new(x)?.into_key_handle()
            }
            _ => return Err(KeyAlgorithmError::NotSupported(format!("crv: {crv}"))),
        })
    }
}
