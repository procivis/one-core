use std::io::{Read, Write};
use std::str::FromStr;

use aes::cipher::consts::{U12, U16};
use aes::cipher::{
    BlockCipherDecrypt, BlockCipherEncrypt, BlockModeDecrypt, BlockModeEncrypt, BlockSizeUser,
    KeyIvInit, KeySizeUser,
};
use aes::{Aes128, Aes256};
use aes_gcm::aead::Generate;
use aes_gcm::{AeadInOut, Aes128Gcm, Aes256Gcm, AesGcm, KeyInit as AesKeyInit, Nonce};
use cbc::cipher::block_padding::Pkcs7;
use ct_codecs::{Base64UrlSafeNoPadding, Decoder, Encoder};
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use hmac::digest::FixedOutputReset;
use hmac::{KeyInit as HmacKeyInit, Mac};
use secrecy::{ExposeSecret, ExposeSecretMut, SecretSlice};
use serde::{Deserialize, Serialize};
use standardized_types::iana::{EncryptionAlgorithm, EncryptionKeyManagementAlgorithm};
use standardized_types::jwe::CompressionAlgorithm;
use standardized_types::jwk::PublicJwk;

use crate::encryption::EncryptionError;
use crate::utilities::{HybridArrayExt, generate_random_bytes, get_rng};
use crate::{HmacSha256, HmacSha512};

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Header {
    pub key_id: Option<String>,
    pub zip: Option<CompressionAlgorithm>,
    // decoded apu param
    // Optional per RFC 7518 §4.6.2 (defaults to empty)
    pub partyuinfo_data: Option<Vec<u8>>,
    // decoded apv param
    // Optional per RFC 7518 §4.6.2 (defaults to empty)
    pub partyvinfo_data: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct JweHeader<T> {
    #[serde(rename = "kid")]
    pub key_id: Option<String>,
    pub alg: EncryptionKeyManagementAlgorithm,
    pub enc: EncryptionAlgorithm,
    #[serde(rename = "zip", default, skip_serializing_if = "Option::is_none")]
    pub compression_alg: Option<CompressionAlgorithm>,
    // apu param — optional per RFC 7518 §4.6.2
    #[serde(rename = "apu", default, skip_serializing_if = "Option::is_none")]
    pub agreement_partyuinfo: Option<String>,
    // apv param — optional per RFC 7518 §4.6.2
    #[serde(rename = "apv", default, skip_serializing_if = "Option::is_none")]
    pub agreement_partyvinfo: Option<String>,
    #[serde(rename = "epk")]
    pub ephemeral_public_key: T,
}

/// Construct JWE using AES256GCM encryption
pub fn build_jwe(
    payload: &[u8],
    header: Header,
    shared_secret: SecretSlice<u8>,
    remote_jwk: PublicJwk,
    encryption_alg: EncryptionAlgorithm,
) -> Result<String, EncryptionError> {
    let apu_data = header.partyuinfo_data.as_deref().unwrap_or(&[]);
    let apv_data = header.partyvinfo_data.as_deref().unwrap_or(&[]);

    let mut protected_header = JweHeader {
        key_id: header.key_id,
        enc: encryption_alg,
        alg: EncryptionKeyManagementAlgorithm::EcdhEs,
        ephemeral_public_key: remote_jwk,
        agreement_partyuinfo: None,
        agreement_partyvinfo: None,
        compression_alg: None,
    };
    if !apu_data.is_empty() {
        let apu_b64 = Base64UrlSafeNoPadding::encode_to_string(apu_data)
            .map_err(|e| EncryptionError::Crypto(format!("failed to encode apu: {e}")))?;
        protected_header.agreement_partyuinfo = Some(apu_b64);
    }
    if !apv_data.is_empty() {
        let apv_b64 = Base64UrlSafeNoPadding::encode_to_string(apv_data)
            .map_err(|e| EncryptionError::Crypto(format!("failed to encode apv: {e}")))?;
        protected_header.agreement_partyvinfo = Some(apv_b64);
    }

    let mut compressed_payload = if let Some(compression) = header.zip {
        protected_header.compression_alg = Some(compression);
        let mut encoder = match compression {
            CompressionAlgorithm::DEF => DeflateEncoder::new(Vec::new(), Default::default()),
        };
        encoder
            .write_all(payload)
            .map_err(|e| EncryptionError::Crypto(format!("failed to compress: {e}")))?;
        encoder
            .finish()
            .map_err(|e| EncryptionError::Crypto(format!("failed to compress: {e}")))?
    } else {
        payload.to_vec()
    };
    let protected_header_bytes = serde_json::to_vec(&protected_header).map_err(|e| {
        EncryptionError::Crypto(format!("failed to serialize protected JWE header: {e}"))
    })?;
    let protected_header_b64 = Base64UrlSafeNoPadding::encode_to_string(protected_header_bytes)
        .map_err(|e| {
            EncryptionError::Crypto(format!("failed to encode protected JWE header: {e}"))
        })?;

    let encryption_key =
        derive_encryption_key(&shared_secret, apu_data, apv_data, &encryption_alg)?;

    let AeadOutput { tag_b64, iv_b64 } = match encryption_alg {
        EncryptionAlgorithm::A128GCM => encrypt_in_place_aes_gcm::<Aes128>(
            &mut compressed_payload,
            protected_header_b64.as_bytes(),
            &encryption_key,
        )?,
        EncryptionAlgorithm::A256GCM => encrypt_in_place_aes_gcm::<Aes256>(
            &mut compressed_payload,
            protected_header_b64.as_bytes(),
            &encryption_key,
        )?,
        EncryptionAlgorithm::A128CBCHS256 => encrypt_in_place_aes_cbc_hmac::<Aes128, HmacSha256>(
            &mut compressed_payload,
            protected_header_b64.as_bytes(),
            &encryption_key,
        )?,
        EncryptionAlgorithm::A256CBCHS512 => encrypt_in_place_aes_cbc_hmac::<Aes256, HmacSha512>(
            &mut compressed_payload,
            protected_header_b64.as_bytes(),
            &encryption_key,
        )?,
    };
    let encrypted_b64 = Base64UrlSafeNoPadding::encode_to_string(compressed_payload)
        .map_err(|e| EncryptionError::Crypto(format!("failed to encode JWE payload: {e}")))?;

    Ok([
        protected_header_b64,
        "".to_string(),
        iv_b64,
        encrypted_b64,
        tag_b64,
    ]
    .join("."))
}

struct AeadOutput {
    tag_b64: String,
    iv_b64: String,
}

fn encrypt_in_place_aes_gcm<Aes>(
    buf: &mut [u8],
    associated_data: &[u8],
    key: &SecretSlice<u8>,
) -> Result<AeadOutput, EncryptionError>
where
    Aes: BlockSizeUser<BlockSize = U16> + BlockCipherEncrypt + AesKeyInit,
{
    let iv = Nonce::<U12>::generate_from_rng(&mut get_rng());

    let cipher = AesGcm::<Aes, U12>::new(key.as_hybrid_array()?);
    let tag = cipher
        .encrypt_inout_detached(&iv, associated_data, buf.into())
        .map_err(|e| EncryptionError::Crypto(format!("Failed to encrypt JWE: {e}")))?;
    let tag_b64 = Base64UrlSafeNoPadding::encode_to_string(tag)
        .map_err(|e| EncryptionError::Crypto(format!("failed to encode JWE tag: {e}")))?;
    let iv_b64 = Base64UrlSafeNoPadding::encode_to_string(iv)
        .map_err(|e| EncryptionError::Crypto(format!("failed to encode JWE iv: {e}")))?;
    Ok(AeadOutput { tag_b64, iv_b64 })
}

fn encrypt_in_place_aes_cbc_hmac<
    Cipher: BlockCipherEncrypt + KeySizeUser + AesKeyInit,
    Hash: Mac + HmacKeyInit + FixedOutputReset,
>(
    buf: &mut Vec<u8>,
    associated_data: &[u8],
    key: &SecretSlice<u8>,
) -> Result<AeadOutput, EncryptionError> {
    let key_size = Cipher::key_size();
    let secret = key.expose_secret();
    if secret.len() != key_size * 2 {
        return Err(EncryptionError::Crypto(format!(
            "wrong key size: expected {}, got {}",
            key_size * 2,
            secret.len()
        )));
    }
    let hmac_key = &secret
        .get(..key_size)
        .ok_or(EncryptionError::Crypto("wrong key size".to_string()))?;
    let aes_key = &secret
        .get(key_size..)
        .ok_or(EncryptionError::Crypto("wrong key size".to_string()))?;

    // CBC requires padding
    let msg_len = buf.len();
    let padding = 16 - msg_len % 16; // AES uses 16 byte blocks
    if padding != 0 {
        buf.append(&mut vec![0u8; padding]);
    }

    let iv = generate_random_bytes::<16>();
    let cipher = cbc::Encryptor::<Cipher>::new(aes_key.as_hybrid_array()?, iv.as_hybrid_array()?);
    cipher
        .encrypt_padded::<Pkcs7>(buf, msg_len)
        .map_err(|err| EncryptionError::Crypto(format!("failed to encrypt: {err}")))?;

    let tag = calculate_tag_aes_cbc::<Hash>(buf, associated_data, &iv, hmac_key)?;
    let tag_b64 = Base64UrlSafeNoPadding::encode_to_string(tag)
        .map_err(|e| EncryptionError::Crypto(format!("failed to encode JWE tag: {e}")))?;
    let iv_b64 = Base64UrlSafeNoPadding::encode_to_string(iv)
        .map_err(|e| EncryptionError::Crypto(format!("failed to encode JWE iv: {e}")))?;
    Ok(AeadOutput { tag_b64, iv_b64 })
}

fn decrypt_in_place_aes_cbc_hmac<
    'a,
    Cipher: BlockCipherDecrypt + KeySizeUser + AesKeyInit,
    Hash: Mac + HmacKeyInit + FixedOutputReset,
>(
    buf: &'a mut [u8],
    associated_data: &[u8],
    iv: &[u8],
    tag: &[u8],
    key: &SecretSlice<u8>,
) -> Result<&'a [u8], EncryptionError> {
    let secret = key.expose_secret();

    let key_size = Cipher::key_size();
    if secret.len() != key_size * 2 {
        return Err(EncryptionError::Crypto(format!(
            "wrong key size: expected {}, got {}",
            key_size * 2,
            secret.len()
        )));
    }
    let hmac_key = &secret
        .get(..key_size)
        .ok_or(EncryptionError::Crypto("wrong key size".to_string()))?;
    let aes_key = &secret
        .get(key_size..)
        .ok_or(EncryptionError::Crypto("wrong key size".to_string()))?;
    if iv.len() != 16 {
        return Err(EncryptionError::Crypto(format!(
            "wrong iv size: expected 16, got {}",
            iv.len()
        )));
    }

    let calculated_tag = calculate_tag_aes_cbc::<Hash>(buf, associated_data, iv, hmac_key)?;
    if tag != calculated_tag {
        return Err(EncryptionError::Crypto(
            "Data could not be authenticated".to_string(),
        ));
    }

    let cipher = cbc::Decryptor::<Cipher>::new(aes_key.as_hybrid_array()?, iv.as_hybrid_array()?);
    let plaintext = cipher
        .decrypt_padded::<Pkcs7>(buf)
        .map_err(|err| EncryptionError::Crypto(format!("failed to decrypt: {err}")))?;

    Ok(plaintext)
}

fn calculate_tag_aes_cbc<Hmac: Mac + HmacKeyInit + FixedOutputReset>(
    buf: &[u8],
    associated_data: &[u8],
    iv: &[u8],
    hmac_key: &[u8],
) -> Result<Vec<u8>, EncryptionError> {
    let mut mac = <Hmac as HmacKeyInit>::new_from_slice(hmac_key)
        .map_err(|e| EncryptionError::Crypto(format!("failed to create mac: {e}")))?;
    Mac::update(&mut mac, associated_data);
    Mac::update(&mut mac, iv);
    Mac::update(&mut mac, buf);

    // length of associated data in _bits_
    let ad_len = ((associated_data.len() * 8) as u64).to_be_bytes();
    Mac::update(&mut mac, &ad_len);

    let mac = mac.finalize_reset().into_bytes();

    // the tag is defined as only the first T_LEN bytes of the hash
    let tag_length = Hmac::output_size() / 2;
    let calculated_tag = mac
        .get(..tag_length)
        .ok_or(EncryptionError::Crypto("wrong mac size".to_string()))?
        .to_vec();
    Ok(calculated_tag)
}

pub fn extract_jwe_header(jwe: &str) -> Result<Header, EncryptionError> {
    let header_b64 = jwe
        .split('.')
        .next()
        .ok_or_else(|| EncryptionError::Crypto("Invalid JWE".to_string()))?;

    let header_bytes = decode_b64(header_b64, "JWE header")?;
    let header: JweHeader<PublicJwk> = serde_json::from_slice(&header_bytes)
        .map_err(|e| EncryptionError::Crypto(format!("Failed to parse JWE header: {e}")))?;

    let partyuinfo_data = header
        .agreement_partyuinfo
        .map(|apu| decode_b64(apu.as_str(), "apu"))
        .transpose()?;
    let partyvinfo_data = header
        .agreement_partyvinfo
        .map(|apv| decode_b64(apv.as_str(), "apv"))
        .transpose()?;
    Ok(Header {
        partyuinfo_data,
        partyvinfo_data,
        key_id: header.key_id,
        zip: None,
    })
}

#[cfg_attr(any(test, feature = "mock"), mockall::automock)]
#[async_trait::async_trait]
pub trait PrivateKeyAgreementHandle: Send + Sync {
    /// Diffie-Hellman key exchange
    async fn shared_secret(
        &self,
        remote_jwk: &PublicJwk,
    ) -> Result<SecretSlice<u8>, EncryptionError>;
}

/// A compressed payload decompressing to more than `max_decompressed_payload_size` bytes is
/// rejected.
pub async fn decrypt_jwe_payload(
    jwe: &str,
    private_key_handle: &dyn PrivateKeyAgreementHandle,
    max_decompressed_payload_size: u64,
) -> Result<Vec<u8>, EncryptionError> {
    let encrypted_jwe = EncryptedJWE::from_str(jwe)?;
    encrypted_jwe
        .decrypt(private_key_handle, max_decompressed_payload_size)
        .await
}

struct EncryptedJWE {
    protected_header_b64: String,
    protected_header: Vec<u8>,
    nonce: Vec<u8>,
    payload: Vec<u8>,
    tag: Vec<u8>,
}

impl EncryptedJWE {
    async fn decrypt(
        &self,
        private_key_handle: &dyn PrivateKeyAgreementHandle,
        max_decompressed_payload_size: u64,
    ) -> Result<Vec<u8>, EncryptionError> {
        let header: JweHeader<PublicJwk> = serde_json::from_slice(&self.protected_header)
            .map_err(|e| EncryptionError::Crypto(format!("Failed to parse JWE header: {e}")))?;

        let shared_secret = self.derive_shared_secret(private_key_handle).await?;
        let encryption_key = self.derive_encryption_key(&shared_secret, &header)?;

        let decrypted = match header.enc {
            EncryptionAlgorithm::A128GCM => {
                let cipher = Aes128Gcm::new(encryption_key.as_hybrid_array()?);
                let mut buf = self.payload.clone();
                cipher
                    .decrypt_inout_detached(
                        self.nonce.as_hybrid_array()?,
                        self.protected_header_b64.as_bytes(),
                        buf.as_mut_slice().into(),
                        self.tag.as_hybrid_array()?,
                    )
                    .map_err(|e| EncryptionError::Crypto(format!("Failed to decrypt JWE: {e}")))?;
                buf
            }
            EncryptionAlgorithm::A256GCM => {
                let cipher = Aes256Gcm::new(encryption_key.as_hybrid_array()?);
                let mut buf = self.payload.clone();
                cipher
                    .decrypt_inout_detached(
                        self.nonce.as_hybrid_array()?,
                        self.protected_header_b64.as_bytes(),
                        buf.as_mut_slice().into(),
                        self.tag.as_hybrid_array()?,
                    )
                    .map_err(|e| EncryptionError::Crypto(format!("Failed to decrypt JWE: {e}")))?;
                buf
            }
            EncryptionAlgorithm::A128CBCHS256 => {
                let mut buf = self.payload.clone();
                decrypt_in_place_aes_cbc_hmac::<Aes128, HmacSha256>(
                    &mut buf,
                    self.protected_header_b64.as_bytes(),
                    &self.nonce,
                    &self.tag,
                    &encryption_key,
                )
                .map_err(|e| EncryptionError::Crypto(format!("Failed to decrypt JWE: {e}")))?
                .to_vec()
            }
            EncryptionAlgorithm::A256CBCHS512 => {
                let mut buf = self.payload.clone();
                decrypt_in_place_aes_cbc_hmac::<Aes256, HmacSha512>(
                    &mut buf,
                    self.protected_header_b64.as_bytes(),
                    &self.nonce,
                    &self.tag,
                    &encryption_key,
                )
                .map_err(|e| EncryptionError::Crypto(format!("Failed to decrypt JWE: {e}")))?
                .to_vec()
            }
        };

        let decompressed = if let Some(compression) = header.compression_alg {
            let decoder = match compression {
                CompressionAlgorithm::DEF => DeflateDecoder::new(&*decrypted),
            };
            let mut buf = vec![];
            decoder
                .take(max_decompressed_payload_size.saturating_add(1))
                .read_to_end(&mut buf)?;
            if buf.len() as u64 > max_decompressed_payload_size {
                return Err(EncryptionError::Crypto(format!(
                    "Decompressed JWE payload exceeds {max_decompressed_payload_size} bytes"
                )));
            }
            buf
        } else {
            decrypted
        };

        Ok(decompressed)
    }

    async fn derive_shared_secret(
        &self,
        private_key_handle: &dyn PrivateKeyAgreementHandle,
    ) -> Result<SecretSlice<u8>, EncryptionError> {
        let header: JweHeader<PublicJwk> =
            serde_json::from_slice(&self.protected_header).map_err(|e| {
                EncryptionError::Crypto(format!("Failed to decode JWK to secret key: {e}"))
            })?;

        private_key_handle
            .shared_secret(&header.ephemeral_public_key)
            .await
    }

    fn derive_encryption_key(
        &self,
        shared_secret: &SecretSlice<u8>,
        header: &JweHeader<PublicJwk>,
    ) -> Result<SecretSlice<u8>, EncryptionError> {
        let apu = header
            .agreement_partyuinfo
            .as_deref()
            .map(|v| decode_b64(v, "apu"))
            .transpose()?
            .unwrap_or_default();
        let apv = header
            .agreement_partyvinfo
            .as_deref()
            .map(|v| decode_b64(v, "apv"))
            .transpose()?
            .unwrap_or_default();

        derive_encryption_key(shared_secret, &apu, &apv, &header.enc)
    }
}

pub(super) fn derive_encryption_key(
    shared_secret: &SecretSlice<u8>,
    apu_data: &[u8],
    apv_data: &[u8],
    alg: &EncryptionAlgorithm,
) -> Result<SecretSlice<u8>, EncryptionError> {
    let (key_len, key_buffer): (u32, _) = match alg {
        EncryptionAlgorithm::A128GCM => (128, vec![0u8; 16]),
        EncryptionAlgorithm::A256GCM | EncryptionAlgorithm::A128CBCHS256 => (256, vec![0u8; 32]),
        EncryptionAlgorithm::A256CBCHS512 => (512, vec![0u8; 64]),
    };

    let alg = alg.to_string();
    let mut other_info = vec![];
    other_info.extend((alg.len() as u32).to_be_bytes());
    other_info.extend(alg.as_bytes());
    other_info.extend((apu_data.len() as u32).to_be_bytes());
    other_info.extend(apu_data);
    other_info.extend((apv_data.len() as u32).to_be_bytes());
    other_info.extend(apv_data);
    other_info.extend(key_len.to_be_bytes());

    let mut encryption_key = SecretSlice::from(key_buffer);
    concat_kdf::derive_key_into::<sha2_v10::Sha256>(
        shared_secret.expose_secret(),
        &other_info,
        encryption_key.expose_secret_mut(),
    )
    .map_err(|e| EncryptionError::Crypto(format!("Failed to derive encryption key: {e}")))?;
    Ok(encryption_key)
}

impl FromStr for EncryptedJWE {
    type Err = EncryptionError;

    fn from_str(jwe: &str) -> Result<Self, Self::Err> {
        let parts = jwe.split('.').collect::<Vec<_>>();
        if parts.len() != 5 {
            return Err(EncryptionError::Crypto(format!(
                "Invalid JWE: expected 5 parts but found {}",
                parts.len()
            )));
        }
        if !parts
            .get(1)
            .ok_or(EncryptionError::Crypto("Invalid JWE".to_string()))?
            .is_empty()
        {
            return Err(EncryptionError::Crypto(
                "Invalid JWE: expected empty CEK".to_string(),
            ));
        }
        let protected_header_b64 = parts
            .first()
            .ok_or(EncryptionError::Crypto("Invalid JWE".to_string()))?
            .to_string();
        let protected_header = decode_b64(&protected_header_b64, "protected header")?;
        let nonce = decode_b64(
            parts
                .get(2)
                .ok_or(EncryptionError::Crypto("Invalid JWE".to_string()))?,
            "nonce",
        )?;
        let payload = decode_b64(
            parts
                .get(3)
                .ok_or(EncryptionError::Crypto("Invalid JWE".to_string()))?,
            "payload",
        )?;
        let tag = decode_b64(
            parts
                .get(4)
                .ok_or(EncryptionError::Crypto("Invalid JWE".to_string()))?,
            "tag",
        )?;
        Ok(Self {
            protected_header_b64,
            protected_header,
            nonce,
            payload,
            tag,
        })
    }
}

pub(crate) fn decode_b64(base64_input: &str, name: &str) -> Result<Vec<u8>, EncryptionError> {
    Base64UrlSafeNoPadding::decode_to_vec(base64_input, None)
        .map_err(|e| EncryptionError::Crypto(format!("Failed to decode {name}: {e}")))
}

#[cfg(test)]
mod test {
    use hex_literal::hex;
    use similar_asserts::assert_eq;
    use standardized_types::jwk::PublicJwkEc;

    use super::*;
    use crate::jwe::EncryptionAlgorithm::{A128CBCHS256, A128GCM, A256GCM};
    use crate::signer::ed25519::Ed25519Signer;
    use crate::signer::p256::P256Signer;

    const MAX_SIZE: u64 = 1024;

    const PRIVATE_JWK_EC: &str = r#"{"kty":"EC","crv":"P-256","x":"KRJIXU-pyEcHURRRQ54jTh9PTTmBYog57rQD1uCsvwo","y":"d31DZcRSqaxAUGBt70HB7uCZdufA6uKdL6BvAzUhbJU","d":"81vofgUlDnb6OUF-WPhH8p1T_mo_F2H9XZvaTvtEZHk"}"#;
    const PRIVATE_JWK_ED25519: &str = r#"{"kty":"OKP","crv":"Ed25519","x":"0yErlKcMCx5DG6zmgoUnnFvLBEQuuYWQSYILwV2O9TM","d":"IM92LwWowNDr7OHXEYwuZ1uVm71ihELJda3i50doJ53TISuUpwwLHkMbrOaChSecW8sERC65hZBJggvBXY71Mw"}"#;

    fn wrap_p256_private_key(jwk: &str) -> impl PrivateKeyAgreementHandle {
        #[derive(Debug, Deserialize)]
        struct PrivateJwk {
            // pub kty: String,
            // pub crv: String,
            pub d: String,
        }
        let jwk: PrivateJwk = serde_json::from_str(jwk).unwrap();
        let d = decode_b64(&jwk.d, "d").unwrap();

        struct Wrapper(SecretSlice<u8>);

        #[async_trait::async_trait]
        impl PrivateKeyAgreementHandle for Wrapper {
            async fn shared_secret(
                &self,
                remote_jwk: &PublicJwk,
            ) -> Result<SecretSlice<u8>, EncryptionError> {
                P256Signer::shared_secret_p256(&self.0, remote_jwk)
            }
        }

        Wrapper(d.into())
    }

    fn wrap_ed25519_private_key(jwk: &str) -> impl PrivateKeyAgreementHandle {
        #[derive(Debug, Deserialize)]
        struct PrivateJwk {
            // pub kty: String,
            // pub crv: String,
            pub d: String,
        }

        let jwk: PrivateJwk = serde_json::from_str(jwk).unwrap();
        let d = decode_b64(&jwk.d, "d").unwrap();

        struct Wrapper(SecretSlice<u8>);

        #[async_trait::async_trait]
        impl PrivateKeyAgreementHandle for Wrapper {
            async fn shared_secret(
                &self,
                remote_jwk: &PublicJwk,
            ) -> Result<SecretSlice<u8>, EncryptionError> {
                Ed25519Signer::shared_secret_x25519_jwk(&self.0, remote_jwk)
            }
        }

        Wrapper(d.into())
    }

    #[tokio::test]
    async fn test_decrypt_jwe_ec() {
        let expected_payload = "eyJhdWQiOiJodHRwOi8vMC4wLjAuMDozMDAwL3NzaS9vaWRjLXZlcmlmaWVyL3YxL3Jlc3BvbnNlIiwiZXhwIjoxNzMxNTA5NDY5LCJ2cF90b2tlbiI6Im8yZDJaWEp6YVc5dVl6RXVNR2xrYjJOMWJXVnVkSE9CbzJka2IyTlVlWEJsZFc5eVp5NXBjMjh1TVRnd01UTXVOUzR4TG0xRVRHeHBjM04xWlhKVGFXZHVaV1NpYW01aGJXVlRjR0ZqWlhPaFpIUmxjM1NCMkJoWVg2Um9aR2xuWlhOMFNVUUFabkpoYm1SdmJWZ2dBQnBqa1h3Q2RYdVJUdUlaU3RqWnRCZ0dhZ3FqcFlpeGMxSWFINUpRY1JweFpXeGxiV1Z1ZEVsa1pXNTBhV1pwWlhKbWRtRnNkV1V4YkdWc1pXMWxiblJXWVd4MVpXUjBaWE4wYW1semMzVmxja0YxZEdpRVE2RUJKcUVZSVZrRGx6Q0NBNU13Z2dNNG9BTUNBUUlDRkVQamdGUExNb1NmRk4xSVRPeDc0OUlKWWFtQ01Bb0dDQ3FHU000OUJBTUNNR0l4Q3pBSkJnTlZCQVlUQWtOSU1ROHdEUVlEVlFRSERBWmFkWEpwWTJneEVUQVBCZ05WQkFvTUNGQnliMk5wZG1sek1SRXdEd1lEVlFRTERBaFFjbTlqYVhacGN6RWNNQm9HQTFVRUF3d1RZMkV1WkdWMkxtMWtiQzF3YkhWekxtTnZiVEFlRncweU5ERXhNVE14TkRBMU1EQmFGdzB5TlRBeU1URXdNREF3TURCYU1Fb3hDekFKQmdOVkJBWVRBa05JTVE4d0RRWURWUVFIREFaYWRYSnBZMmd4RkRBU0JnTlZCQW9NQzFCeWIyTnBkbWx6SUVGSE1SUXdFZ1lEVlFRRERBdHdjbTlqYVhacGN5NWphREJaTUJNR0J5cUdTTTQ5QWdFR0NDcUdTTTQ5QXdFSEEwSUFCQ2tTU0YxUHFjaEhCMUVVVVVPZUkwNGZUMDA1Z1dLSU9lNjBBOWJnckw4S2QzMURaY1JTcWF4QVVHQnQ3MEhCN3VDWmR1ZkE2dUtkTDZCdkF6VWhiSldqZ2dIaU1JSUIzakFPQmdOVkhROEJBZjhFQkFNQ0I0QXdGUVlEVlIwbEFRSF9CQXN3Q1FZSEtJR01YUVVCQWpBTUJnTlZIUk1CQWY4RUFqQUFNQjhHQTFVZEl3UVlNQmFBRk8wYXNKM2lZRVZRQUR2YVdqUXlHcGktTGJmRk1Gb0dBMVVkSHdSVE1GRXdUNkJOb0V1R1NXaDBkSEJ6T2k4dlkyRXVaR1YyTG0xa2JDMXdiSFZ6TG1OdmJTOWpjbXd2TkRCRFJESXlOVFEzUmpNNE16UkROVEkyUXpWRE1qSkZNVUV5TmtNM1JUSXdNek15TkRZMk9DOHdnY29HQ0NzR0FRVUZCd0VCQklHOU1JRzZNRnNHQ0NzR0FRVUZCekFDaGs5b2RIUndjem92TDJOaExtUmxkaTV0Wkd3dGNHeDFjeTVqYjIwdmFYTnpkV1Z5THpRd1EwUXlNalUwTjBZek9ETTBRelV5TmtNMVF6SXlSVEZCTWpaRE4wVXlNRE16TWpRMk5qZ3VaR1Z5TUZzR0NDc0dBUVVGQnpBQmhrOW9kSFJ3Y3pvdkwyTmhMbVJsZGk1dFpHd3RjR3gxY3k1amIyMHZiMk56Y0M4ME1FTkVNakkxTkRkR016Z3pORU0xTWpaRE5VTXlNa1V4UVRJMlF6ZEZNakF6TXpJME5qWTRMMk5sY25Rdk1DWUdBMVVkRWdRZk1CMkdHMmgwZEhCek9pOHZZMkV1WkdWMkxtMWtiQzF3YkhWekxtTnZiVEFXQmdOVkhSRUVEekFOZ2d0d2NtOWphWFpwY3k1amFEQWRCZ05WSFE0RUZnUVVoSVZ4XzRLOHVEU2dUTG4yZnhaT2VaaWxhSkV3Q2dZSUtvWkl6ajBFQXdJRFNRQXdSZ0loQUlNUlllcmhWNWYtdGRwbVpuZjRYRXRLVmQyMUQzVlpwcGNNbHNpcHBYNXdBaUVBMnJJV3FnQWpla1JMcWYxaGM5bjlSSFV3eklnVnF1OVplc2FCSDZkcWhieFpBVkhZR0ZrQlRLWm5kbVZ5YzJsdmJtTXhMakJ2WkdsblpYTjBRV3huYjNKcGRHaHRaMU5JUVMweU5UWnNkbUZzZFdWRWFXZGxjM1J6b1dSMFpYTjBvUUJZSUNPSVpMdlZTaUJCWnNVTHo0VTluQnZDZUxnV0FScVFZeE9RWTdCQkxIQWxiV1JsZG1salpVdGxlVWx1Wm0taGFXUmxkbWxqWlV0bGVhTUJBU0FHSVZnZ0dFMXZRVS13MDZmc1o4WVZpS3hrTnc3MXduY1BaUmpDdW9oTXJIVDBvdEpuWkc5alZIbHdaWFZ2Y21jdWFYTnZMakU0TURFekxqVXVNUzV0UkV4c2RtRnNhV1JwZEhsSmJtWnZwR1p6YVdkdVpXVEFkREl3TWpRdE1URXRNVE5VTVRRNk1qVTZNVEZhYVhaaGJHbGtSbkp2YmNCME1qQXlOQzB4TVMweE0xUXhORG95TlRveE1WcHFkbUZzYVdSVmJuUnBiTUIwTWpBeU5DMHhNUzB4TmxReE5Eb3lOVG94TVZwdVpYaHdaV04wWldSVmNHUmhkR1hBZERJd01qUXRNVEV0TVRSVU1UUTZNalU2TVRGYVdFQnpBc0tGNGVKZzdFNFJTdUx4RjJDQk5YZzdpWUREMklsN3dTN1dkLXJVa2VQbWRjS1Jld0VQX3ZVSjlmbVRlLV9SYmZUM0dkeTV1Yndtbl9qTDY4TmxiR1JsZG1salpWTnBaMjVsWktKcWJtRnRaVk53WVdObGM5Z1lRYUJxWkdWMmFXTmxRWFYwYUtGdlpHVjJhV05sVTJsbmJtRjBkWEpsaEVPaEFTZWc5bGhBV2Z6c00tOEI0SF9xLTRXdVJnZVlQbjNhNEMydUxjQkdKam1qV3FJSTFGeS1tb0JOcV9FU3FkTkcycFZGYlZoVkh1Nm9pTUxLU0FFRHh2WHNjRlJUQkdaemRHRjBkWE1BIiwicHJlc2VudGF0aW9uX3N1Ym1pc3Npb24iOnsiaWQiOiJiOTE0NWEyYS00MDY0LTRhZjMtODY5Yi0xYzhkMmZkOGUzYzciLCJkZWZpbml0aW9uX2lkIjoiYzQ2MzU1NTMtMjQ5Ni00ZGIwLTg5OWUtNTFkZDkyNDJiZjZiIiwiZGVzY3JpcHRvcl9tYXAiOlt7ImlkIjoiaW5wdXRfMCIsImZvcm1hdCI6Im1zb19tZG9jIiwicGF0aCI6IiQiLCJwYXRoX25lc3RlZCI6eyJmb3JtYXQiOiJtc29fbWRvYyIsInBhdGgiOiIkLnZwLnZlcmlmaWFibGVDcmVkZW50aWFsWzBdIn19XX0sInN0YXRlIjoiYzQ2MzU1NTMtMjQ5Ni00ZGIwLTg5OWUtNTFkZDkyNDJiZjZiIn0";
        let expected_header = Header {
            key_id: Some("eec37767-ad74-47c9-a349-d95a1bd241d4".to_string()),
            zip: None,
            partyuinfo_data: Some(hex!("184707c38b637205c39ec2a7c3b9c2977ec38a30573e3946c3963d17c2b9767fc2aec3b40c681c75c299c387").to_vec()),
            partyvinfo_data: Some(hex!("627565466e786d575431454a456d5042357a71346d3661716b68456a494e386a").to_vec()),
        };
        let jwe = "eyJraWQiOiJlZWMzNzc2Ny1hZDc0LTQ3YzktYTM0OS1kOTVhMWJkMjQxZDQiLCJlbmMiOiJBMjU2R0NNIiwiYXB1IjoiR0VjSHc0dGpjZ1hEbnNLbnc3bkNsMzdEaWpCWFBqbEd3NVk5RjhLNWRuX0Nyc08wREdnY2RjS1p3NGMiLCJhcHYiOiJZblZsUm01NGJWZFVNVVZLUlcxUVFqVjZjVFJ0Tm1GeGEyaEZha2xPT0dvIiwiZXBrIjp7Imt0eSI6IkVDIiwiY3J2IjoiUC0yNTYiLCJ4IjoiM0JNNlpmcGU0S1FnUmJWMWVQbFc4M0dNX0xXU3VIWGpTWWwwTEVXeEdFSSIsInkiOiJmWmFlQW95MGd2M2xNd3VWaWpFSGNJejJvMk9xcE0yWXB3MFBrenFTREhZIn0sImFsZyI6IkVDREgtRVMifQ..FanNHP6n423XnuTq.olGWlNYGVyKkQsXcokpxvD_3iy_eVKXOPmmbveZkqYzHMi-OnNJXQ5ppbrzL43Mj9AqJFmMuKaQ1tHrsTfK_nPr_cuGn2qd4Xo-Y027Ij0jff5cFCf_9AtLLz8zlIYsKJTm97otqH3dXwfDNA7QZAIV6zOMPHzOGQj1186edqPukjkslFhVvxnqvc5Ukq2qheAYlc9sK2k38dAWSpVARFZxGjE8c7V_lXS6RqDQjX48677je0LXyfi6VrJ1M78fTfWhP3mjtuLWUGM9_94E1xlb6RZaW8Iz16Efbl6RxBpC-9ogDG9id8IAfzeKlGEVTepfnRlNovTb0j8kAyhfQ5KZQRN9x6_ltzoGb8MNknx6CeU29aqpiek1kADqFn0O6LMhKDEVNncNth2loPh8Fvjd3TOJwx9b1j2KsfgW3hwST8O4el529rkidW1GKZ4sF5bGV07QiDFC_BPDgmpon9diwL9t-z6EXzvksi9WVyQqCOvjNp-EoQvgcfkwvl-lgCOFR7cAKbX6L-NlP6wz20btIILE0238lnYTFL4oPVDJnt9RspFVrMs-8hifUsAAzqxt2oy6JIqRKmZjqJyBN2JauREV4L3fbkJrgqo6qtneEVeRXk9TGhoSS-ZVajIFlIpw7d-ufs-odR8cIuRX2mWKoAX6cC7WCCKALIzT_CbvWXmTkGmZk7CRCoRQgIPveazy5JY-M8-501rabzF-980IHyDYn3OvzBXzY2MUgfWvhVhdZHJR8fmAWYJehf8v3uTUeJHtuPQAQYCt0Wwgqz71dusfCBjPmVpsu9G8Gkd6kWMiQDIVH0iF9sGJlDZCu2SouPF8pixB3PvpeM_sXBaFqqT9vZEEV0c5yppgpvTsd-rWNWiz1AZ5rFDsh0h1qx68OcGg6ZV3LBX4hNp0yQn2ekh6v_1pnJJufyME9_hwRezlE-do_E2Xi-SjEFpBnk5od_MtCdAzAAUKJMDPuBIzN9Xdu2F9EAiyzP7FwiCGYcrnO8c9TGdFCjOMUhrxOvJ62Kdp7UAQEdRKCGD3KW9py5gF5WLs_WOiNDta5CImHwomscLo9TBntSYqXvDnm-xlCXNkYvL7E2ZBVFkSrGgqjoKqwYP4Uo6TfIPWtr-NHFnISzUuYweM-NUV_XT35DgZME98f-vzPo47sX6fOH6CaTEcGv1alLOsE9XVPs-U87GreE70JtDsAKgCyCGk7oI_3EhdOjrBEzUYuwYdZj4EJ1jhhNYuvJMZWg0KxOof90MUAXZZpN3RA_1by99Z0r_PW34VJkE6Y-TdA70qjhWoZcLOOZlX2iUqIEVsHb3m8mTSlF3llc5DpQnB9GKINWpuxR7s7XgJkDgb_Vjze5OFn1YTfJvhicc5yjsWZ072Rd0i9OPdJqpMmB9tgiN57PyhrLLD3Rx88QbXf9n50lYnkTLJtFZ0sDx-U58L6HdqE2Xio4mjdoVy_1_H2nDIP0W_17k-qYQwUJIcP1V7sZNr0l8S3IQqZhARw3VmlM7WrkeWD0laonIQok7T4Ue39-3D3NmP6VPFvJx_hk-lYiXNrcmlAo-RgvJLdzyFw3ekbSqyfzFt33PBm0htwErkO5nN68eyAYIZ6A6LyToZwA0JhZh6MqftqlGHsRG3XtrEfvrd94DymLjLp6rmKpMgHBQSzwYSp15VN16oSP40eUWWVXbsrEhxjXD-iCn-Zz5K35A3NDQsIS5712FD5lRbqf0LWVSsdNYy0gr5A7bC3ePbkmBzOWPcDiLDq8sO4fleavT4jNjGviSfGwFFONwpKEgVKM8KOb5f8Ric9V-GmqmXIDsv3NYDYAR1GJHkrJ-lN4txLLruosKT490NV7EdaNxqQKSbBlGoh6UNT71SdN2IqqIfup5fDndReMl05Mlb9feUkqC6UWl6H3LShHiuZKXwIY-ZNtSAmokBze3LRkyHB66pZgE7krAUEyVX7DnpxaBgCrrA7tK2Kuo3aYcjXjOIpHHplORwPoUsHB_bBeinsYX6U5PKvvOIsokJOppNbwyeqABEhao7uiBeSiqzNa0iHPrTqTcTDxkl4HcQgq_y_P8LAZTZjW9713W5ujS-OyRef3VO15rm9QH6wkP4WR532Ep126soW429q9e0b5Q3ECB7Wg8FsX2IJoAsrPELPaJ_cHbzRNiecxF-lbG8Tf6mkagY5dQq9tEocdT52FVimhHg4DOfVyhWNw9VzVtGkyXxARjw4o89qR0kS0dnTIwD7609Kftmux44xhNXeWNMTlPzleOZGa1-65zEth2X9BhVFWzD92dMBLJRWPRRq7eBLG2X3oQMLRmMigkxq0KenZUK7GBDaRLj-JXSXyOhs0ZyA2AN5Y7Kntdq7fC_ZiWS-WiU495f9y0WqveRJF-NwWulOJ5LMdIwvNDinrbHUSKZZIdqI32JtAMgcrj4KiK3yjHfufL0N7zwwu6U6ezqJikSn0q5ptxcJVmNoi6nkycYOnW17c029IOiTQokQWDOdgxo4PjcZUD-XvCib2a-znLIEfio3LyWC9ZAgm02_3PttaHxR4jRdtKXy4EEZ-kNqBstVJqm0eW1o3abjUmm3ZYwtFdbFuRbI_y3mIwrVlkq8eeuosab76gCB171-VYYNAqnt_ERvsBHeLzv0-8DrKh5n6mmjVn-hbr8NgLyUhCuwZqDJvc3Cru-UwZLxwjrYIpRHoCK5K_92u8-QcSdZ-9Oz6PCBNUAssjzEyCrmcPnI6J0tj_Iacrj91m_Ytp17aIS16kCqwKQgfpa1E4tYbepPvO9TwQNq-zrgQhMvy2muZxrfYRvFqo6GVvBmLf4A1811szaTv3KPv86TdM_0E-cjCbwoBUWAVgy_cb5-7r5rRTObbVhA8oxrq8F_LSVMJLh9DyszpNHMpJiisdmzELWjqIUOFqP1nJBOojbI7Db-YlN_utfBVW0fZB5iB6rzioQopkHViKbZYW1wfPLyHcLW1Ddqdj2WWDnR770CpLxMgCzfrOshF4Kosz1rgCCv-PjpXuq7ht5_5hdK6kHcIyj-gr1xPAoojPbscjPrcJJQNyy79qoQfTHqI8zDoCqNTtJn-7UGCmDd8y7x_NeUf4EijrKujuHoXz3P_6ZHSP7syHUIoGsyVj9YK8U5oQKEssCHNL6YmR9iPwefLSfEIqnUghUaIUnULrU7sHDq0oF64ImvQEMK_jRY5L-Aa1Uu7wsotYoW2K-JUw8lKPBQuykfR3CJnwb9wN7IHKUV8AWwIwK_PUry7fhoRjQESbgj1xqZVpy1oJEmo9N-dm470oOyTwhU7NqknObJB88QhiumBBcTIlm6FkPunw1vIBNlBSVD_p9zoUJiBhLljnTfbYOFKxNTj2EgJsYIhQqepA923DPQqsm_vHlIwQeIRHV6WHpDULsiWeHHrDIf57pUy73oN38rEQQiCB86lHXGscnyJum3itzSF8dMf852lGZyaMSXqX2sUCY-dsf-wsfQlfkSVK3Hi1hxmFgCTarRY_qnZLCQktM.DshBdcfiHuDRQlCAJMDNBQ";

        let extracted_header = extract_jwe_header(jwe).unwrap();
        assert_eq!(expected_header, extracted_header);

        let decrypted_payload_bytes =
            decrypt_jwe_payload(jwe, &wrap_p256_private_key(PRIVATE_JWK_EC), MAX_SIZE)
                .await
                .unwrap();
        assert_eq!(
            Base64UrlSafeNoPadding::encode_to_string(decrypted_payload_bytes).unwrap(),
            expected_payload
        )
    }

    #[tokio::test]
    async fn test_decrypt_jwe_eddsa() {
        let expected_payload = "eyJhdWQiOiJodHRwOi8vMC4wLjAuMDozMDAwL3NzaS9vaWRjLXZlcmlmaWVyL3YxL3Jlc3BvbnNlIiwiZXhwIjoxNzMxNTEwNzg5LCJ2cF90b2tlbiI6Im8yZDJaWEp6YVc5dVl6RXVNR2xrYjJOMWJXVnVkSE9CbzJka2IyTlVlWEJsZFc5eVp5NXBjMjh1TVRnd01UTXVOUzR4TG0xRVRHeHBjM04xWlhKVGFXZHVaV1NpYW01aGJXVlRjR0ZqWlhPaFpIUmxjM1NCMkJoWVg2Um9aR2xuWlhOMFNVUUFabkpoYm1SdmJWZ2dBQnBqa1h3Q2RYdVJUdUlaU3RqWnRCZ0dhZ3FqcFlpeGMxSWFINUpRY1JweFpXeGxiV1Z1ZEVsa1pXNTBhV1pwWlhKbWRtRnNkV1V4YkdWc1pXMWxiblJXWVd4MVpXUjBaWE4wYW1semMzVmxja0YxZEdpRVE2RUJKcUVZSVZrRGx6Q0NBNU13Z2dNNG9BTUNBUUlDRkVQamdGUExNb1NmRk4xSVRPeDc0OUlKWWFtQ01Bb0dDQ3FHU000OUJBTUNNR0l4Q3pBSkJnTlZCQVlUQWtOSU1ROHdEUVlEVlFRSERBWmFkWEpwWTJneEVUQVBCZ05WQkFvTUNGQnliMk5wZG1sek1SRXdEd1lEVlFRTERBaFFjbTlqYVhacGN6RWNNQm9HQTFVRUF3d1RZMkV1WkdWMkxtMWtiQzF3YkhWekxtTnZiVEFlRncweU5ERXhNVE14TkRBMU1EQmFGdzB5TlRBeU1URXdNREF3TURCYU1Fb3hDekFKQmdOVkJBWVRBa05JTVE4d0RRWURWUVFIREFaYWRYSnBZMmd4RkRBU0JnTlZCQW9NQzFCeWIyTnBkbWx6SUVGSE1SUXdFZ1lEVlFRRERBdHdjbTlqYVhacGN5NWphREJaTUJNR0J5cUdTTTQ5QWdFR0NDcUdTTTQ5QXdFSEEwSUFCQ2tTU0YxUHFjaEhCMUVVVVVPZUkwNGZUMDA1Z1dLSU9lNjBBOWJnckw4S2QzMURaY1JTcWF4QVVHQnQ3MEhCN3VDWmR1ZkE2dUtkTDZCdkF6VWhiSldqZ2dIaU1JSUIzakFPQmdOVkhROEJBZjhFQkFNQ0I0QXdGUVlEVlIwbEFRSF9CQXN3Q1FZSEtJR01YUVVCQWpBTUJnTlZIUk1CQWY4RUFqQUFNQjhHQTFVZEl3UVlNQmFBRk8wYXNKM2lZRVZRQUR2YVdqUXlHcGktTGJmRk1Gb0dBMVVkSHdSVE1GRXdUNkJOb0V1R1NXaDBkSEJ6T2k4dlkyRXVaR1YyTG0xa2JDMXdiSFZ6TG1OdmJTOWpjbXd2TkRCRFJESXlOVFEzUmpNNE16UkROVEkyUXpWRE1qSkZNVUV5TmtNM1JUSXdNek15TkRZMk9DOHdnY29HQ0NzR0FRVUZCd0VCQklHOU1JRzZNRnNHQ0NzR0FRVUZCekFDaGs5b2RIUndjem92TDJOaExtUmxkaTV0Wkd3dGNHeDFjeTVqYjIwdmFYTnpkV1Z5THpRd1EwUXlNalUwTjBZek9ETTBRelV5TmtNMVF6SXlSVEZCTWpaRE4wVXlNRE16TWpRMk5qZ3VaR1Z5TUZzR0NDc0dBUVVGQnpBQmhrOW9kSFJ3Y3pvdkwyTmhMbVJsZGk1dFpHd3RjR3gxY3k1amIyMHZiMk56Y0M4ME1FTkVNakkxTkRkR016Z3pORU0xTWpaRE5VTXlNa1V4UVRJMlF6ZEZNakF6TXpJME5qWTRMMk5sY25Rdk1DWUdBMVVkRWdRZk1CMkdHMmgwZEhCek9pOHZZMkV1WkdWMkxtMWtiQzF3YkhWekxtTnZiVEFXQmdOVkhSRUVEekFOZ2d0d2NtOWphWFpwY3k1amFEQWRCZ05WSFE0RUZnUVVoSVZ4XzRLOHVEU2dUTG4yZnhaT2VaaWxhSkV3Q2dZSUtvWkl6ajBFQXdJRFNRQXdSZ0loQUlNUlllcmhWNWYtdGRwbVpuZjRYRXRLVmQyMUQzVlpwcGNNbHNpcHBYNXdBaUVBMnJJV3FnQWpla1JMcWYxaGM5bjlSSFV3eklnVnF1OVplc2FCSDZkcWhieFpBVkhZR0ZrQlRLWm5kbVZ5YzJsdmJtTXhMakJ2WkdsblpYTjBRV3huYjNKcGRHaHRaMU5JUVMweU5UWnNkbUZzZFdWRWFXZGxjM1J6b1dSMFpYTjBvUUJZSUNPSVpMdlZTaUJCWnNVTHo0VTluQnZDZUxnV0FScVFZeE9RWTdCQkxIQWxiV1JsZG1salpVdGxlVWx1Wm0taGFXUmxkbWxqWlV0bGVhTUJBU0FHSVZnZ0dFMXZRVS13MDZmc1o4WVZpS3hrTnc3MXduY1BaUmpDdW9oTXJIVDBvdEpuWkc5alZIbHdaWFZ2Y21jdWFYTnZMakU0TURFekxqVXVNUzV0UkV4c2RtRnNhV1JwZEhsSmJtWnZwR1p6YVdkdVpXVEFkREl3TWpRdE1URXRNVE5VTVRRNk1qVTZNVEZhYVhaaGJHbGtSbkp2YmNCME1qQXlOQzB4TVMweE0xUXhORG95TlRveE1WcHFkbUZzYVdSVmJuUnBiTUIwTWpBeU5DMHhNUzB4TmxReE5Eb3lOVG94TVZwdVpYaHdaV04wWldSVmNHUmhkR1hBZERJd01qUXRNVEV0TVRSVU1UUTZNalU2TVRGYVdFQnpBc0tGNGVKZzdFNFJTdUx4RjJDQk5YZzdpWUREMklsN3dTN1dkLXJVa2VQbWRjS1Jld0VQX3ZVSjlmbVRlLV9SYmZUM0dkeTV1Yndtbl9qTDY4TmxiR1JsZG1salpWTnBaMjVsWktKcWJtRnRaVk53WVdObGM5Z1lRYUJxWkdWMmFXTmxRWFYwYUtGdlpHVjJhV05sVTJsbmJtRjBkWEpsaEVPaEFTZWc5bGhBdkd2MUUwanZOR05ZY21wbllqMWRKRUJ5MFZ2alJZWkNXWm1pdWRpRC1ETEdyQi1lc1JNUjhIRG9hWGx6R0xEcW5hbEVRQVQyNV82MzN5blpMcUVmQ21aemRHRjBkWE1BIiwicHJlc2VudGF0aW9uX3N1Ym1pc3Npb24iOnsiaWQiOiJkYmEwZTQ5MS1iNjk5LTRkM2UtYTQ0YS01MTg4OWE2MmQzNmIiLCJkZWZpbml0aW9uX2lkIjoiZGFkZTE1MmItYjg1NS00NWNiLWJkZjAtNTIyZmUxNWMwOWI3IiwiZGVzY3JpcHRvcl9tYXAiOlt7ImlkIjoiaW5wdXRfMCIsImZvcm1hdCI6Im1zb19tZG9jIiwicGF0aCI6IiQiLCJwYXRoX25lc3RlZCI6eyJmb3JtYXQiOiJtc29fbWRvYyIsInBhdGgiOiIkLnZwLnZlcmlmaWFibGVDcmVkZW50aWFsWzBdIn19XX0sInN0YXRlIjoiZGFkZTE1MmItYjg1NS00NWNiLWJkZjAtNTIyZmUxNWMwOWI3In0";
        let expected_header = Header {
            key_id: Some("9be052ed-83b8-4c60-ab4f-214fe21caa93".to_string()),
            zip: None,
            partyuinfo_data: Some(hex!("424a22c3bb7a7711c29307c3873ec2bbc39d250ac3816b26c3a2c38cc395c2b006c29ec3955fc28ac39625235a61").to_vec()),
            partyvinfo_data: Some(hex!("6534786d4d61476b364f32555832356571374f706334364c553750647a555870").to_vec()),
        };
        let jwe = "eyJraWQiOiI5YmUwNTJlZC04M2I4LTRjNjAtYWI0Zi0yMTRmZTIxY2FhOTMiLCJlbmMiOiJBMjU2R0NNIiwiYXB1IjoiUWtvaXc3dDZkeEhDa3dmRGh6N0N1OE9kSlFyRGdXc213NkxEak1PVndyQUd3cDdEbFZfQ2lzT1dKU05hWVEiLCJhcHYiOiJaVFI0YlUxaFIyczJUekpWV0RJMVpYRTNUM0JqTkRaTVZUZFFaSHBWV0hBIiwiZXBrIjp7Imt0eSI6Ik9LUCIsImNydiI6IlgyNTUxOSIsIngiOiJteHBhUW5zWjZFYWFUR3Y5aU1NZmQ3dGJrSUNDR1FqLUVQVGRxeDlnLTBRIn0sImFsZyI6IkVDREgtRVMifQ..yaYKT82f_9fNheZO.N3vMRP6gEbieETK9FcFdd4vF6G7rOmE_8HTGlSOncrEUsBTi6bl5mM80FSiLYwhj-EhwfKvl9AkBukWTtndMVku3dDMnK2Wn4cvjZzQE0Vqu2JyYHFsUQ9H8i-sxetfGepvIbmokN3Ihdv0w_ffTrRrpfosYunkRBBdpElTl5T2B9Goo-r4W9wWLD_2gQnVTIc8Ps2HeJbGt8kYCJyKeuyzGs9JSaHkx_pEaRU40oZKnAnwg0E6Yl394tj-tZ427_iNFhP02K5_EXFHGOLfmEVSrs3eodNzzkXH8VXqzm2ytC_g8BoIlsW6A7sudKfzYptob_lerxCxozvW06bLD-9v4PaNcA4YrShOoJsIlSIJ7ttWPInEXCl44XJS3ASKzg00oI5StDAS_AkE9rgnOkirZTRXma2NIhcNliYOzZbhcWaRYLPHunRi99Eon3rrjp3BDa6pZjMW9_dF8UzQFdQCJEWNEVuczzxCm8KYFvroh3t3RHjhvi6HV3pjz6tEx3AWoie24zLaogArtoLenqmAFF-HW_rXistJ7Rl16oksF3Yj6OhsYPkIK4tx2WnC7TNjU4GbJbIU7Z9nIjkGpgITOizW4Ps9-UZBV4gYmj8tgT1RCWbHWoC7nk2V0Mf2spKAToAzZseMYXCl35DBu0mX0h_b-AGAjVL1xhL6rtg6srlGU9cM5X4olqiHzp05vmgVJbNyQhc2wpbknMEyz0v4OTRWL5s_-Yst7rmvKtzl9JmhecE7wwmaYaqRbz5qBosPJ4zdo1RMDfnQyVIRXiMODpQUvzjANwH9YdvYU2KHFiaprbqonwrYZmoHzEqHNFZ8htzcYIZWv-4611gV4x9E_ZjtPyYQCw7RkLbokKgcwRGGRadAkznSnMWAgWJDOgx20wzsMo2WwljSScUUX-nE6itftNxcrfdR0ItwGy6558iQ_9_QJ0tkABKtu3Eb9SMkLcl5NjRn3QSJsHHumst-OD3RmCoJ_FdQzKTDAftGDeVhwhFwGdFYNWvJ-wsSUqHLnqaNIruJKPPxMrAh74nmcrn7506gtFTDzd0a4_mWjKaqHYpbZa7XLmiOPj9jd4jFTuCcSwMFu__NKsQIDMXrTQ9ddY3G6qLi8oWKP8RrgGZUvcpUYT1X1k7JO9POOghWhyvUQQJIUFWEiWxew86Owp_w9Gu4_mRg15FT8h2OEKqpHuEN7lZiaBsN5Q6dLITA4Sv98SUPZ9lD4pFW2kQLz-jgSyK7umzj-HCYb5tdrRZIcfNB91537KE7hGhA7UfzkZIw1kPuewn9KtVittXYH_CjLUTA4F0LbYZq9CwORKNsT36A06TLB2xB_VyRGNHNz5BvjfrFZJ4wyU76uS-a7_tf_y2VoaXEmRPYoBCBjpa4aW7yeDIVWIqe2vuqRN0kmY0FeYJ33jzSTVksiK1--zKvJhghek5eBmZh7Qi8PYUZvooTr19fGnveMbV7eoXGIk-_OO_vrMLchd1G3CgILlpUMjFRuSoBQWblebo3RaOTcH-rI1FXOm2L1IDezcL3oLhoGF9HGiIaq48DSI7lcG5Tkq1G2uzPWtkCG20aRFInxEMTIfTvEV0IG_oQl_F162ETkRhXQu0UdGD1gpBJiGoOCPY57g6xfINEutxesvG1Cfx8Nc0nW4wxHEU8RZRgdU2S7h8xpyDLKVLXB6Kikj8wZ9c5kGEipzNbip22rXZlJXthdKd_re70sKPAG6k_YpH4YGSSwcYSfnEHeJrlZx7-LfnLm0iTkRFuakLxCqmz3Hz1VddSQE37SDTW9wqNaa4wNq5zrvIBqSR14xgba5NZJDqKJC_493B6FQGyAY8L_4LceL4WWJw32otCojSWdChFMTiON2UHYeNKafbe_0Pgx4KrBNNeIMM4-XKFTWGPCmJWrAWHU3aROJNGSHG3dCuC1tBLSWfULJg2zd0JXday3VPA0V-scSe7DV6YTUCNjgVJp-VJymajbE54lcYz_REjCgyl9vI1LQ8uLsEHm4NKPq-93l4OBj2p1OARlLPvnn0kv_64eDa6p14FFImPnV25UqYWrzJh_0b3XLl9L-rPHLpjxun1k1i7zzDr0fuGQ3QzJXgb8Qf_krJ4J8Wz-Ftz5pU80KP0gcwlYMLf1EPsmC91N3KBXKJUMvTQirbmQPbMR85cInlshR4ksYZ55uaoqP7-byJxuCte56_B0othvxcsqsh50bMGE7T9XPCTL1UWZLnKtd6UXTk-mkyafrTOJXocjemtOAb8-P07G6ep0llejBlIQ5c9iByOfL-3DBMi3EKF0NWyixHydMzXH9Dlt2ZMqeZHcpk8paCtOGDQFdmSsbarm1eQCscqSt8VcG2rAhzSKfgFr0eT8r1EZBoIyG7oMJsfnFmAw2KsYSuAzG3z3bvwGJio9zuIP2lHHDBIA2ooAOK9V4Ppb2WjLkXuZXfGuZenEYEgM6NLxbzdGCwbnqV3IDvoQ0120gAt9dR8zVMUzFRqE6i2cvMTHn25thGKUVPAjB5goexd_9986IDDndtLk1badlAjG7_ZjBIxtqgUyNyFkM4YLDT0KVk6cCbk6VPozpgvx_k1YSKzW-8YpoO5A6rETIOGBrVG3GNdVBEZJN41JqHTNM-oi9UX7Pk6lg0ZwLKmsvaXiYLVKzP2OGezuHlipv_seBgb-HJh1d8AJUCdgj-WQ1BVusuMDUnSsQTnOyvp7Ziu6QB2xGDNEq9rdwtwagNj3EHls7RkqWane5GgHX8r4qDrQsuM2rnqydllM6Ge-pK--XupLBzjSmVXhp-MMDSovDuYOThcUeydKnpEbGCq7XRJyYbvYDbQ20d4WAysBcxR3B04oUxLWxfmrRcwUdVGT6wMEBGTtUYFfvi9GyASZkEq9FmwiG1omijIn-sxwKkCzO9V5RcnfeHFGNLGizqq-GGjdbWck3W9sly8YpmDvdFH1pUcpHyGC45d5r8d9lpg_qwuqy3XEE3qPs094qOGsGbVAf1AzMIR0P7lY-CRmUXjcxyOzpHA7r2vSJk15zxp9ffYc6CR-Sf2qhnEAEFridprCZQa7cfPVAEeppbmiRKqTex177f2qQWA08YIS0E5GSDg-FEs7jnXlCutrxzTFVetBu7Ocz_7ul6b3ouks5qPy-NYl08IOfKEmAIW1NDWNBBZcaQf6zt5SQOEpfdrvkx0Nu9n1i0Dd90SXXmKOsle2NBr-zQB5Ak4ai1-31KBpNBj2gU7TD1elGrKkPjhllzJh2hBXeSkBV4fg5O95ci6UUHVvwLsL_CeNpBbraUsYQfPPlb7ZMVGLYz0eBl_CKGHONZ9atFmbYL_ZmtcbX0d1ItHRQzoZnAsqWtzdPw7mjaOj8Me40BmLclGs2sZsa8Dn5pcrHExiDGfu1cUM3xZvmdax0TMaSX5z91lB8_nSDV6hJ0IA3qWF95Xwq7aDfkI63dIDbKpYOc_u0wKDO0rVnk-WFfla2FDAU2TYDsEgJeBzH9kc1KEHmEdnmpVkrUY46oyTSpA.I8IjDxf1r15-nUOugLRFAg";

        let extracted_header = extract_jwe_header(jwe).unwrap();
        assert_eq!(expected_header, extracted_header);

        let decrypted_payload_bytes = decrypt_jwe_payload(
            jwe,
            &wrap_ed25519_private_key(PRIVATE_JWK_ED25519),
            MAX_SIZE,
        )
        .await
        .unwrap();
        assert_eq!(
            Base64UrlSafeNoPadding::encode_to_string(decrypted_payload_bytes).unwrap(),
            expected_payload
        )
    }

    #[tokio::test]
    async fn test_jwe_round_trip_ec() {
        let payload = b"test_payload";
        let header = Header {
            key_id: Some("eec37767-ad74-47c9-a349-d95a1bd241d4".to_string()),
            zip: None,
            partyuinfo_data: Some(hex!("184707c38b637205c39ec2a7c3b9c2977ec38a30573e3946c3963d17c2b9767fc2aec3b40c681c75c299c387").to_vec()),
            partyvinfo_data: Some(hex!("627565466e786d575431454a456d5042357a71346d3661716b68456a494e386a").to_vec()),
        };

        // shared_secret and remote_jwk were generated from this recipient_jwk
        // let recipient_jwk = RemoteJwk {
        //     kty: "EC".to_string(),
        //     crv: "P-256".to_string(),
        //     x: "KRJIXU-pyEcHURRRQ54jTh9PTTmBYog57rQD1uCsvwo".to_string(),
        //     y: Some("d31DZcRSqaxAUGBt70HB7uCZdufA6uKdL6BvAzUhbJU".to_string()),
        // };

        let shared_secret = SecretSlice::from(vec![
            185, 127, 8, 220, 210, 43, 60, 110, 151, 231, 212, 11, 160, 247, 208, 50, 2, 70, 29,
            59, 74, 15, 220, 210, 56, 58, 108, 68, 29, 73, 222, 66,
        ]);
        let remote_jwk = PublicJwk::Ec(PublicJwkEc {
            alg: None,
            r#use: None,
            kid: None,
            crv: "P-256".to_string(),
            x: "Fo4TzyDJOu5SGMnJx0en6u1EmRkUWCwvhS3BOA8UOqo".to_string(),
            y: Some("J9BMexfC9wE_3-E5Z-EbDFUKEIMwBOBReKT9bEx2KdU".to_string()),
        });

        let jwe = build_jwe(payload, header.clone(), shared_secret, remote_jwk, A256GCM).unwrap();
        let extracted_header = extract_jwe_header(&jwe).unwrap();
        assert_eq!(header, extracted_header);

        let decrypted_payload_bytes =
            decrypt_jwe_payload(&jwe, &wrap_p256_private_key(PRIVATE_JWK_EC), MAX_SIZE)
                .await
                .unwrap();
        assert_eq!(payload.as_slice(), decrypted_payload_bytes);
    }

    #[tokio::test]
    async fn test_jwe_round_trip_eddsa() {
        let payload = b"test_payload";
        let header = Header {
            key_id: Some("9be052ed-83b8-4c60-ab4f-214fe21caa93".to_string()),
            zip: None,
            partyuinfo_data: Some(hex!("424a22c3bb7a7711c29307c3873ec2bbc39d250ac3816b26c3a2c38cc395c2b006c29ec3955fc28ac39625235a61").to_vec()),
            partyvinfo_data: Some(hex!("6534786d4d61476b364f32555832356571374f706334364c553750647a555870").to_vec()),
        };

        // shared_secret and remote_jwk were generated from this recipient_jwk
        // let recipient_jwk = RemoteJwk {
        //     kty: "OKP".to_string(),
        //     crv: "Ed25519".to_string(),
        //     x: "0yErlKcMCx5DG6zmgoUnnFvLBEQuuYWQSYILwV2O9TM".to_string(),
        //     y: None,
        // };

        let shared_secret = SecretSlice::from(vec![
            15, 180, 14, 191, 235, 127, 224, 178, 119, 167, 9, 251, 183, 199, 13, 60, 54, 14, 104,
            238, 55, 240, 60, 67, 165, 233, 126, 97, 200, 236, 182, 114,
        ]);
        let remote_jwk = PublicJwk::Okp(PublicJwkEc {
            alg: None,
            r#use: None,
            kid: None,
            crv: "X25519".to_string(),
            x: "RIAzhfGXIA-OtO-0fWhNKykMRNn8n14US7otIAN_eSM".to_string(),
            y: None,
        });

        let jwe = build_jwe(payload, header.clone(), shared_secret, remote_jwk, A256GCM).unwrap();
        let extracted_header = extract_jwe_header(&jwe).unwrap();
        assert_eq!(header, extracted_header);

        let decrypted_payload_bytes = decrypt_jwe_payload(
            &jwe,
            &wrap_ed25519_private_key(PRIVATE_JWK_ED25519),
            MAX_SIZE,
        )
        .await
        .unwrap();
        assert_eq!(payload.as_slice(), decrypted_payload_bytes);
    }

    #[tokio::test]
    async fn test_jwe_round_trip_eddsa_aes128_cbc_hs256() {
        let payload = b"test_payload";
        let header = Header {
            key_id: Some("9be052ed-83b8-4c60-ab4f-214fe21caa93".to_string()),
            zip: None,
            partyuinfo_data: Some(hex!("424a22c3bb7a7711c29307c3873ec2bbc39d250ac3816b26c3a2c38cc395c2b006c29ec3955fc28ac39625235a61").to_vec()),
            partyvinfo_data: Some(hex!("6534786d4d61476b364f32555832356571374f706334364c553750647a555870").to_vec()),
        };

        // shared_secret and remote_jwk were generated from this recipient_jwk
        // let recipient_jwk = RemoteJwk {
        //     kty: "OKP".to_string(),
        //     crv: "Ed25519".to_string(),
        //     x: "0yErlKcMCx5DG6zmgoUnnFvLBEQuuYWQSYILwV2O9TM".to_string(),
        //     y: None,
        // };

        let shared_secret = SecretSlice::from(vec![
            15, 180, 14, 191, 235, 127, 224, 178, 119, 167, 9, 251, 183, 199, 13, 60, 54, 14, 104,
            238, 55, 240, 60, 67, 165, 233, 126, 97, 200, 236, 182, 114,
        ]);
        let remote_jwk = PublicJwk::Okp(PublicJwkEc {
            alg: None,
            r#use: None,
            kid: None,
            crv: "X25519".to_string(),
            x: "RIAzhfGXIA-OtO-0fWhNKykMRNn8n14US7otIAN_eSM".to_string(),
            y: None,
        });

        let jwe = build_jwe(
            payload,
            header.clone(),
            shared_secret,
            remote_jwk,
            A128CBCHS256,
        )
        .unwrap();
        let extracted_header = extract_jwe_header(&jwe).unwrap();
        assert_eq!(header, extracted_header);

        let decrypted_payload_bytes = decrypt_jwe_payload(
            &jwe,
            &wrap_ed25519_private_key(PRIVATE_JWK_ED25519),
            MAX_SIZE,
        )
        .await
        .unwrap();
        assert_eq!(payload.as_slice(), decrypted_payload_bytes);
    }

    async fn compressed_round_trip(payload_size: usize) -> Result<Vec<u8>, EncryptionError> {
        let header = Header {
            key_id: None,
            zip: Some(CompressionAlgorithm::DEF),
            partyuinfo_data: None,
            partyvinfo_data: None,
        };
        // shared secret and ephemeral key matching PRIVATE_JWK_EC, see test_jwe_round_trip_ec
        let shared_secret = SecretSlice::from(vec![
            185, 127, 8, 220, 210, 43, 60, 110, 151, 231, 212, 11, 160, 247, 208, 50, 2, 70, 29,
            59, 74, 15, 220, 210, 56, 58, 108, 68, 29, 73, 222, 66,
        ]);
        let remote_jwk = PublicJwk::Ec(PublicJwkEc {
            alg: None,
            r#use: None,
            kid: None,
            crv: "P-256".to_string(),
            x: "Fo4TzyDJOu5SGMnJx0en6u1EmRkUWCwvhS3BOA8UOqo".to_string(),
            y: Some("J9BMexfC9wE_3-E5Z-EbDFUKEIMwBOBReKT9bEx2KdU".to_string()),
        });

        let jwe = build_jwe(
            &vec![0; payload_size],
            header,
            shared_secret,
            remote_jwk,
            A256GCM,
        )
        .unwrap();
        decrypt_jwe_payload(&jwe, &wrap_p256_private_key(PRIVATE_JWK_EC), MAX_SIZE).await
    }

    #[tokio::test]
    async fn test_decrypt_compressed_payload_within_limit() {
        assert_eq!(
            compressed_round_trip(MAX_SIZE as usize).await.unwrap(),
            vec![0; MAX_SIZE as usize]
        );
    }

    #[tokio::test]
    async fn test_decrypt_compressed_payload_exceeding_limit() {
        let result = compressed_round_trip(MAX_SIZE as usize + 1).await;
        assert!(
            matches!(result, Err(EncryptionError::Crypto(ref message)) if message.contains("exceeds")),
            "{result:?}"
        );
    }

    /// Test case: https://datatracker.ietf.org/doc/html/rfc7518#appendix-B.1
    #[tokio::test]
    async fn test_decrypt_aes128_cbc_hs256() {
        let expected_plaintext = b"A cipher system must not be required to be secret, and it must be able to fall into the hands of the enemy without inconvenience";
        let associated_data = b"The second principle of Auguste Kerckhoffs";

        let key = SecretSlice::from(
            hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .unwrap(),
        );
        let tag = hex::decode("652c3fa36b0a7c5b3219fab3a30bc1c4").unwrap();
        let iv = hex::decode("1af38c2dc2b96ffdd86694092341bc04").unwrap();
        let mut ciphertext = hex::decode("c80edfa32ddf39d5ef00c0b468834279a2e46a1b8049f792f76bfe54b903a9c9a94ac9b47ad2655c5f10f9aef71427e2fc6f9b3f399a221489f16362c703233609d45ac69864e3321cf82935ac4096c86e133314c54019e8ca7980dfa4b9cf1b384c486f3a54c51078158ee5d79de59fbd34d848b3d69550a67646344427ade54b8851ffb598f7f80074b9473c82e2db").unwrap();

        let decrypted = decrypt_in_place_aes_cbc_hmac::<Aes128, HmacSha256>(
            &mut ciphertext,
            associated_data.as_slice(),
            &iv,
            &tag,
            &key,
        )
        .unwrap();
        assert_eq!(decrypted, expected_plaintext);
    }

    /// Test case: https://datatracker.ietf.org/doc/html/rfc7518#appendix-B.3
    #[tokio::test]
    async fn test_decrypt_aes256_cbc_hs512() {
        let expected_plaintext = b"A cipher system must not be required to be secret, and it must be able to fall into the hands of the enemy without inconvenience";
        let associated_data = b"The second principle of Auguste Kerckhoffs";

        let key = SecretSlice::from(
            hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
                .unwrap(),
        );

        let tag = hex::decode("4dd3b4c088a7f45c216839645b2012bf2e6269a8c56a816dbc1b267761955bc5")
            .unwrap();
        let iv = hex::decode("1af38c2dc2b96ffdd86694092341bc04").unwrap();
        let mut ciphertext = hex::decode("4affaaadb78c31c5da4b1b590d10ffbd3dd8d5d302423526912da037ecbcc7bd822c301dd67c373bccb584ad3e9279c2e6d12a1374b77f077553df829410446b36ebd97066296ae6427ea75c2e0846a11a09ccf5370dc80bfecbad28c73f09b3a3b75e662a2594410ae496b2e2e6609e31e6e02cc837f053d21f37ff4f51950bbe2638d09dd7a4930930806d0703b1f6").unwrap();

        let decrypted = decrypt_in_place_aes_cbc_hmac::<Aes256, HmacSha512>(
            &mut ciphertext,
            associated_data.as_slice(),
            &iv,
            &tag,
            &key,
        )
        .unwrap();
        assert_eq!(decrypted, expected_plaintext);
    }

    // Spec example: https://www.rfc-editor.org/rfc/rfc7518.html#appendix-C
    #[tokio::test]
    async fn test_derive_encryption_key_aes128() {
        let z = SecretSlice::from(vec![
            158, 86, 217, 29, 129, 113, 53, 211, 114, 131, 66, 131, 191, 132, 38, 156, 251, 49,
            110, 163, 218, 128, 106, 72, 246, 218, 167, 121, 140, 254, 144, 196,
        ]);

        let key =
            derive_encryption_key(&z, "Alice".as_bytes(), "Bob".as_bytes(), &A128GCM).unwrap();

        assert_eq!(
            [
                86, 170, 141, 234, 248, 35, 109, 32, 92, 34, 40, 205, 113, 167, 16, 26
            ],
            key.expose_secret()
        );
    }
}
