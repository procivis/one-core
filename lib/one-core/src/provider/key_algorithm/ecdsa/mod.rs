//! https://datatracker.ietf.org/doc/html/rfc7518

use coset::iana::EnumI64;
use coset::{CoseKey, iana};
use ct_codecs::{Base64UrlSafeNoPadding, Decoder};
use one_crypto::signer::brainpool256::Brainpool256Signer;
use one_crypto::signer::brainpool384::Brainpool384Signer;
use one_crypto::signer::p256::P256Signer;
use one_crypto::signer::p384::P384Signer;
use one_crypto::signer::p521::P521Signer;
use proc_macros::Provider;
use secrecy::{ExposeSecret, SecretSlice};
use standardized_types::jwk::{JwkUse, PrivateJwk, PublicJwk};

use self::brainpool256::Brainpool256PublicKeyHandle;
use self::brainpool384::Brainpool384PublicKeyHandle;
use self::p256::{P256PrivateKeyHandle, P256PublicKeyHandle};
use self::p384::P384PublicKeyHandle;
use self::p521::P521PublicKeyHandle;
use crate::config::core_config::KeyAlgorithmType;
use crate::provider::key_algorithm::error::KeyAlgorithmError;
use crate::provider::key_algorithm::key::KeyHandle;
use crate::provider::key_algorithm::model::{
    Features, GeneratedKey, KeyAlgorithmCapabilities, SupportedAlgorithm,
};
use crate::provider::key_algorithm::{KeyAlgorithm, parse_multibase_with_tag};

mod brainpool256;
mod brainpool384;
pub(crate) mod p256;
mod p384;
mod p521;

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

        let private_handle = P256PrivateKeyHandle::new(private.clone(), public.clone());
        let public_handle = P256PublicKeyHandle::new(public.clone(), None);

        Ok(GeneratedKey {
            key: public_handle.into_key_handle(Some(private_handle)),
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
        let public_handle = P256PublicKeyHandle::new(public_key.to_vec(), r#use);
        let private_handle = private_key
            .map(|private_key| P256PrivateKeyHandle::new(private_key, public_key.to_vec()));

        Ok(public_handle.into_key_handle(private_handle))
    }

    fn storable_jose_alg_ids(&self) -> Vec<String> {
        vec!["ES256".to_string()]
    }
    fn verification_jose_alg_ids(&self) -> Vec<String> {
        vec![
            "ES256".to_string(),
            "ES384".to_string(),
            "ES512".to_string(),
        ]
    }

    fn storable_cose_alg_ids(&self) -> Vec<i64> {
        vec![
            iana::Algorithm::ES256.to_i64(),
            iana::Algorithm::ESP256.to_i64(),
        ]
    }
    fn verification_cose_alg_ids(&self) -> Vec<i64> {
        vec![
            iana::Algorithm::ES256.to_i64(),
            iana::Algorithm::ESP256.to_i64(),
            iana::Algorithm::ES384.to_i64(),
            iana::Algorithm::ESP384.to_i64(),
            iana::Algorithm::ES512.to_i64(),
            iana::Algorithm::ESP512.to_i64(),
            iana::Algorithm::ESB256.to_i64(),
            iana::Algorithm::ESB384.to_i64(),
        ]
    }

    fn parse_jwk(&self, key: &PublicJwk) -> Result<KeyHandle, KeyAlgorithmError> {
        let PublicJwk::Ec(data) = key else {
            return Err(KeyAlgorithmError::InvalidKeyType);
        };

        let x = Base64UrlSafeNoPadding::decode_to_vec(&data.x, None)?;
        let y = Base64UrlSafeNoPadding::decode_to_vec(
            data.y
                .as_ref()
                .ok_or(KeyAlgorithmError::MissingParameter("Y".to_string()))?,
            None,
        )?;

        Ok(match data.crv.as_str() {
            "P-256" => {
                let public_key = P256Signer::parse_public_key_coordinates(&x, &y, true)?;
                P256PublicKeyHandle::new(public_key, data.r#use.clone()).into_key_handle(None)
            }
            "P-384" => {
                let public_key = P384Signer::parse_public_key_coordinates(&x, &y, true)?;
                P384PublicKeyHandle::new(public_key).into_key_handle()
            }
            "P-521" => {
                let public_key = P521Signer::parse_public_key_coordinates(&x, &y, true)?;
                P521PublicKeyHandle::new(public_key).into_key_handle()
            }
            // TODO (ONE-12021): implement other ECDSA algorithms
            other_crv => {
                return Err(KeyAlgorithmError::NotSupported(format!("crv {other_crv}")));
            }
        })
    }

    fn parse_private_jwk(&self, jwk: PrivateJwk) -> Result<GeneratedKey, KeyAlgorithmError> {
        let PrivateJwk::Ec(data) = jwk else {
            return Err(KeyAlgorithmError::InvalidKeyType);
        };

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
                P256PublicKeyHandle::new(public_key, None).into_key_handle(None)
            }
            SupportedAlgorithm::P384 => {
                P384PublicKeyHandle::from_der(public_key_der)?.into_key_handle()
            }
            SupportedAlgorithm::P521 => {
                P521PublicKeyHandle::from_der(public_key_der)?.into_key_handle()
            }
            SupportedAlgorithm::BrainpoolP256r1 => {
                Brainpool256PublicKeyHandle::from_der(public_key_der)?.into_key_handle()
            }
            SupportedAlgorithm::BrainpoolP384r1 => {
                Brainpool384PublicKeyHandle::from_der(public_key_der)?.into_key_handle()
            }
            SupportedAlgorithm::BrainpoolP320r1 | SupportedAlgorithm::BrainpoolP512r1 => {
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

        Ok(match crv {
            crv if crv == iana::EllipticCurve::P_256.to_i64() as _ => {
                let public_key = P256Signer::parse_public_key_coordinates(&x, &y, true)?;
                P256PublicKeyHandle::new(public_key, None).into_key_handle(None)
            }
            crv if crv == iana::EllipticCurve::P_384.to_i64() as _ => {
                let public_key = P384Signer::parse_public_key_coordinates(&x, &y, true)?;
                P384PublicKeyHandle::new(public_key).into_key_handle()
            }
            crv if crv == iana::EllipticCurve::P_521.to_i64() as _ => {
                let public_key = P521Signer::parse_public_key_coordinates(&x, &y, true)?;
                P521PublicKeyHandle::new(public_key).into_key_handle()
            }
            crv if crv == iana::EllipticCurve::BrainpoolP256R1.to_i64() as _ => {
                let public_key = Brainpool256Signer::parse_public_key_coordinates(&x, &y, true)?;
                Brainpool256PublicKeyHandle::new(public_key).into_key_handle()
            }
            crv if crv == iana::EllipticCurve::BrainpoolP384R1.to_i64() as _ => {
                let public_key = Brainpool384Signer::parse_public_key_coordinates(&x, &y, true)?;
                Brainpool384PublicKeyHandle::new(public_key).into_key_handle()
            }
            _ => return Err(KeyAlgorithmError::NotSupported(format!("crv: {crv}"))),
        })
    }
}
