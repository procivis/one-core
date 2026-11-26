//! https://www.w3.org/TR/vc-di-bbs/#bbs-2023

use std::sync::Arc;

use coset::CoseKey;
use ct_codecs::{Base64UrlSafeNoPadding, Decoder, Encoder};
use one_crypto::signer::bbs::{BBSSigner, BbsDeriveInput, BbsProofInput};
use proc_macros::Provider;
use secrecy::{ExposeSecret, SecretSlice, SecretString};
use standardized_types::jwk::{JwkUse, PrivateJwk, PublicJwk, PublicJwkEc};

use crate::config::core_config::KeyAlgorithmType;
use crate::provider::key_algorithm::error::KeyAlgorithmError;
use crate::provider::key_algorithm::key::{
    KeyHandle, KeyHandleError, MultiMessageSignatureKeyHandle,
    MultiMessageSignaturePrivateKeyHandle, MultiMessageSignaturePublicKeyHandle,
};
use crate::provider::key_algorithm::model::{
    GeneratedKey, KeyAlgorithmCapabilities, SupportedAlgorithm,
};
use crate::provider::key_algorithm::{KeyAlgorithm, parse_multibase_with_tag};

#[derive(Provider)]
pub struct BBS;

#[cfg(test)]
mod test;

impl KeyAlgorithm for BBS {
    fn algorithm_type(&self) -> KeyAlgorithmType {
        KeyAlgorithmType::BbsPlus
    }

    fn get_capabilities(&self) -> KeyAlgorithmCapabilities {
        KeyAlgorithmCapabilities { features: vec![] }
    }

    fn generate_key(&self) -> Result<GeneratedKey, KeyAlgorithmError> {
        let key_pair = BBSSigner::generate_key_pair();
        Ok(GeneratedKey {
            key: KeyHandle::MultiMessageSignature(MultiMessageSignatureKeyHandle::WithPrivateKey {
                private: Arc::new(BBSPrivateKeyHandle::new(
                    key_pair.private.clone(),
                    key_pair.public.clone(),
                )),
                public: Arc::new(BBSPublicKeyHandle::new(key_pair.public.clone(), None)),
            }),
            public: key_pair.public,
            private: SecretSlice::from(key_pair.private.expose_secret().to_vec()),
        })
    }

    fn reconstruct_key(
        &self,
        public_key: &[u8],
        private_key: Option<SecretSlice<u8>>,
        r#use: Option<JwkUse>,
    ) -> Result<KeyHandle, KeyAlgorithmError> {
        if let Some(private_key) = private_key {
            Ok(KeyHandle::MultiMessageSignature(
                MultiMessageSignatureKeyHandle::WithPrivateKey {
                    private: Arc::new(BBSPrivateKeyHandle::new(private_key, public_key.to_vec())),
                    public: Arc::new(BBSPublicKeyHandle::new(public_key.to_vec(), r#use)),
                },
            ))
        } else {
            Ok(KeyHandle::MultiMessageSignature(
                MultiMessageSignatureKeyHandle::PublicKeyOnly(Arc::new(BBSPublicKeyHandle::new(
                    public_key.to_vec(),
                    r#use,
                ))),
            ))
        }
    }

    fn issuance_jose_alg_id(&self) -> String {
        // invalid value for backward compatibility
        "BBS_PLUS".to_owned()
    }

    fn verification_jose_alg_ids(&self) -> Vec<String> {
        // invalid value for backward compatibility
        vec!["BBS_PLUS".to_string()]
    }

    fn cose_alg_id(&self) -> Option<i64> {
        None
    }

    fn parse_jwk(&self, key: &PublicJwk) -> Result<KeyHandle, KeyAlgorithmError> {
        if let PublicJwk::Okp(data) = key {
            let x = Base64UrlSafeNoPadding::decode_to_vec(&data.x, None)?;
            let y = Base64UrlSafeNoPadding::decode_to_vec(
                data.y
                    .as_ref()
                    .ok_or(KeyAlgorithmError::MissingParameter("Y".to_string()))?,
                None,
            )?;

            let public_key = BBSSigner::parse_public_key(&x, &y, true)?;

            Ok(KeyHandle::MultiMessageSignature(
                MultiMessageSignatureKeyHandle::PublicKeyOnly(Arc::new(BBSPublicKeyHandle::new(
                    public_key,
                    data.r#use.clone(),
                ))),
            ))
        } else {
            Err(KeyAlgorithmError::InvalidKeyType)
        }
    }

    fn parse_private_jwk(&self, _jwk: PrivateJwk) -> Result<GeneratedKey, KeyAlgorithmError> {
        Err(KeyAlgorithmError::NotSupported(
            "private BBS keys not supported".to_string(),
        ))
    }

    fn parse_multibase(&self, multibase: &str) -> Result<KeyHandle, KeyAlgorithmError> {
        let raw_pubkey = parse_multibase_with_tag(multibase, &[0xeb, 0x01])?;
        self.reconstruct_key(&raw_pubkey, None, None)
    }

    fn parse_der(
        &self,
        _public_key_der: &[u8],
        _algorithm: SupportedAlgorithm,
    ) -> Result<KeyHandle, KeyAlgorithmError> {
        Err(KeyAlgorithmError::NotSupported(
            "raw BBS keys not supported".to_string(),
        ))
    }

    fn parse_cose(&self, _cose_key: &CoseKey) -> Result<KeyHandle, KeyAlgorithmError> {
        Err(KeyAlgorithmError::NotSupported(
            "COSE BBS keys not supported".to_string(),
        ))
    }
}

struct BBSPrivateKeyHandle {
    private_key: SecretSlice<u8>,
    public_key: Vec<u8>,
}

impl BBSPrivateKeyHandle {
    fn new(private_key: SecretSlice<u8>, public_key: Vec<u8>) -> Self {
        Self {
            private_key,
            public_key,
        }
    }
}

struct BBSPublicKeyHandle {
    public_key: Vec<u8>,
    r#use: Option<JwkUse>,
}

impl BBSPublicKeyHandle {
    fn new(public_key: Vec<u8>, r#use: Option<JwkUse>) -> Self {
        Self { public_key, r#use }
    }
}

impl MultiMessageSignaturePublicKeyHandle for BBSPublicKeyHandle {
    fn as_jwk(&self) -> Result<PublicJwk, KeyHandleError> {
        let (x, y) = BBSSigner::get_public_key_coordinates(&self.public_key)?;
        Ok(PublicJwk::Okp(PublicJwkEc {
            alg: None,
            r#use: self.r#use.clone(),
            kid: None,
            crv: "Bls12381G2".to_string(),
            x: Base64UrlSafeNoPadding::encode_to_string(x)?,
            y: Some(Base64UrlSafeNoPadding::encode_to_string(y)?),
        }))
    }

    fn as_multibase(&self) -> Result<String, KeyHandleError> {
        let codec: &[u8; 2] = &[0xeb, 0x01];
        let data = [codec, self.public_key.as_slice()].concat();
        Ok(format!("z{}", bs58::encode(data).into_string()))
    }

    fn as_raw(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    fn verify_signature(
        &self,
        header: Vec<u8>,
        messages: Vec<Vec<u8>>,
        signature: &[u8],
    ) -> Result<(), KeyHandleError> {
        Ok(BBSSigner::verify_bbs(
            header,
            messages,
            signature,
            &self.public_key,
        )?)
    }

    fn derive_proof(
        &self,
        header: Vec<u8>,
        messages: Vec<(Vec<u8>, bool)>,
        signature: Vec<u8>,
    ) -> Result<Vec<u8>, KeyHandleError> {
        let derive_input = BbsDeriveInput {
            header,
            messages,
            signature,
            presentation_header: None,
        };

        Ok(BBSSigner::derive_proof(derive_input, &self.public_key)?)
    }

    fn verify_proof(
        &self,
        header: Vec<u8>,
        messages: Vec<(usize, Vec<u8>)>,
        presentation_header: Option<Vec<u8>>,
        proof: &[u8],
    ) -> Result<(), KeyHandleError> {
        let input = BbsProofInput {
            header,
            presentation_header,
            proof: proof.to_vec(),
            messages,
        };

        Ok(BBSSigner::verify_proof(&input, &self.public_key)?)
    }
}

impl MultiMessageSignaturePrivateKeyHandle for BBSPrivateKeyHandle {
    fn sign(&self, header: Vec<u8>, messages: Vec<Vec<u8>>) -> Result<Vec<u8>, KeyHandleError> {
        Ok(BBSSigner::sign_bbs(
            header,
            messages,
            &self.private_key,
            &self.public_key,
        )?)
    }

    fn as_jwk(&self) -> Result<SecretString, KeyHandleError> {
        Err(KeyHandleError::OperationNotSupported)
    }
}
