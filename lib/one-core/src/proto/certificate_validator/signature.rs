use std::borrow::Cow;

use asn1_rs::{FromDer, Integer, Sequence};
use x509_parser::certificate::X509Certificate;
use x509_parser::error::X509Error;
use x509_parser::oid_registry;
use x509_parser::revocation_list::CertificateRevocationList;
use x509_parser::x509::{AlgorithmIdentifier, SubjectPublicKeyInfo};

use super::{CertContext, CertificateValidatorImpl, Error};
use crate::error::{ContextWithErrorCode, NestedError};
use crate::provider::key_algorithm::key::KeyHandle;
use crate::provider::key_algorithm::model::SupportedAlgorithm;

impl CertificateValidatorImpl {
    pub(super) fn extract_public_key(
        &self,
        public_key: &SubjectPublicKeyInfo,
    ) -> Result<KeyHandle, Error> {
        let algorithm = get_public_key_type(public_key)?;

        let key_algorithm = self
            .key_algorithm_provider
            .key_algorithm_from_type(algorithm.into())?;

        let key_handle = key_algorithm
            .parse_der(public_key.raw, algorithm)
            .error_while("parsing certificate public key")?;

        Ok(key_handle)
    }

    /// Validates `certificate` is signed properly (by the `ca_key`)
    pub(super) fn validate_certificate_signature(
        &self,
        certificate: &X509Certificate,
        ca_key: &SubjectPublicKeyInfo,
        ctx: Option<Cow<CertContext>>,
    ) -> Result<(), Error> {
        let Err(library_failure) = certificate.verify_signature(Some(ca_key)) else {
            // x509_parser sucessfully validated signature
            return Ok(());
        };

        let reason = match library_failure {
            X509Error::SignatureUnsupportedAlgorithm => {
                // x509_parser does not support the CA key algorithm
                let Err(key_handle_failure) = self.validate_signature_via_key_handle(
                    &certificate.signature_algorithm,
                    &certificate.signature_value.data,
                    certificate.tbs_certificate.as_ref(),
                    ca_key,
                ) else {
                    return Ok(());
                };
                key_handle_failure.to_string()
            }
            // x509_parser validation failed while signing algorithm supported
            e => e.to_string(),
        };

        let ctx = match ctx {
            Some(ctx) => ctx.into_owned(),
            // dummy context
            None => CertContext {
                purpose: Default::default(),
                is_ca: false,
                subject_dn: "".to_string(),
            },
        };

        Err(Error::CertificateSignatureInvalid { ctx, reason })
    }

    pub(super) fn validate_crl_signature(
        &self,
        crl: &CertificateRevocationList,
        ca_key: &SubjectPublicKeyInfo,
        ctx: &CertContext,
    ) -> Result<(), Error> {
        let Err(library_failure) = crl.verify_signature(ca_key) else {
            // x509_parser sucessfully validated signature
            return Ok(());
        };

        let reason = match library_failure {
            X509Error::SignatureUnsupportedAlgorithm => {
                // x509_parser does not support the CA key algorithm
                let Err(key_handle_failure) = self.validate_signature_via_key_handle(
                    &crl.signature_algorithm,
                    &crl.signature_value.data,
                    crl.tbs_cert_list.as_ref(),
                    ca_key,
                ) else {
                    return Ok(());
                };
                key_handle_failure.to_string()
            }
            // x509_parser validation failed while signing algorithm supported
            e => e.to_string(),
        };

        Err(Error::CRLSignatureInvalid {
            ctx: ctx.to_owned(),
            reason,
        })
    }

    /// Fallback for algorithms not supported by [`X509Certificate::verify_signature`]
    fn validate_signature_via_key_handle(
        &self,
        signature_algorithm: &AlgorithmIdentifier,
        signature_value: &[u8],
        signed_data: &[u8],
        ca_key: &SubjectPublicKeyInfo,
    ) -> Result<(), NestedError> {
        let key_algorithm = get_public_key_type(ca_key).error_while("parsing CA key type")?;
        let key = self
            .extract_public_key(ca_key)
            .error_while("extracting CA key")?;

        let signature = raw_signature(key_algorithm, signature_algorithm, signature_value)
            .error_while("extracting raw signature")?;

        key.verify(signed_data, &signature)
            .error_while("verifying signature")
    }
}

/// Converts an X.509 signature value into the raw (JOSE/COSE) format
fn raw_signature<'a>(
    key_algorithm: SupportedAlgorithm,
    signature_algorithm: &AlgorithmIdentifier,
    signature_value: &'a [u8],
) -> Result<Cow<'a, [u8]>, Error> {
    // The key handles always use the hash function associated with the curve, so the certificate
    // signature algorithm must match it.
    // `ecdsa_scalar_len`: byte length of each of `r` and `s`, `None` for EdDSA (used as-is, RFC 8410)
    let (expected_signature_algorithm, ecdsa_scalar_len) = match key_algorithm {
        // hash functions as in JOSE/COSE: ES256/ES384/ES512 and ESB256/ESB320/ESB384/ESB512
        SupportedAlgorithm::P256 | SupportedAlgorithm::BrainpoolP256r1 => {
            (oid_registry::OID_SIG_ECDSA_WITH_SHA256, Some(32))
        }
        SupportedAlgorithm::BrainpoolP320r1 => (oid_registry::OID_SIG_ECDSA_WITH_SHA384, Some(40)),
        SupportedAlgorithm::P384 | SupportedAlgorithm::BrainpoolP384r1 => {
            (oid_registry::OID_SIG_ECDSA_WITH_SHA384, Some(48))
        }
        SupportedAlgorithm::BrainpoolP512r1 => (oid_registry::OID_SIG_ECDSA_WITH_SHA512, Some(64)),
        SupportedAlgorithm::P521 => (oid_registry::OID_SIG_ECDSA_WITH_SHA512, Some(66)),
        SupportedAlgorithm::Ed25519 => (oid_registry::OID_SIG_ED25519, None),
        SupportedAlgorithm::Ed448 => (oid_registry::OID_SIG_ED448, None),
    };

    if signature_algorithm.algorithm != expected_signature_algorithm {
        return Err(Error::UnsupportedAlgorithm(format!(
            "signature algorithm {} with {key_algorithm} key",
            signature_algorithm.algorithm
        )));
    }

    Ok(match ecdsa_scalar_len {
        Some(scalar_len) => Cow::Owned(ecdsa_signature_from_der(signature_value, scalar_len)?),
        None => Cow::Borrowed(signature_value),
    })
}

/// Converts a DER-encoded `Ecdsa-Sig-Value` (RFC 3279) into the fixed-length `r || s` format
fn ecdsa_signature_from_der(der: &[u8], scalar_len: usize) -> Result<Vec<u8>, X509Error> {
    let (rest, sequence) = Sequence::from_der(der)?;
    let (content_rest, r) = Integer::from_der(&sequence.content)?;
    let (content_rest, s) = Integer::from_der(content_rest)?;
    if !rest.is_empty() || !content_rest.is_empty() {
        return Err(X509Error::InvalidSignatureValue);
    }

    let mut result = Vec::with_capacity(2 * scalar_len);
    for scalar in [r, s] {
        let value = match scalar.as_ref() {
            // DER prefixes positive values having the highest bit set with a zero byte
            [0, value @ ..] => value,
            [first, ..] if first & 0x80 != 0 => return Err(X509Error::InvalidSignatureValue),
            value => value,
        };
        if value.len() > scalar_len {
            return Err(X509Error::InvalidSignatureValue);
        }

        result.resize(result.len() + scalar_len - value.len(), 0);
        result.extend_from_slice(value);
    }
    Ok(result)
}

fn get_public_key_type(public_key: &SubjectPublicKeyInfo) -> Result<SupportedAlgorithm, Error> {
    use asn1_rs::{Oid, oid};

    const OID_BRAINPOOL_P256_R1: Oid<'static> = oid!(1.3.36.3.3.2.8.1.1.7);
    const OID_BRAINPOOL_P320_R1: Oid<'static> = oid!(1.3.36.3.3.2.8.1.1.9);
    const OID_BRAINPOOL_P384_R1: Oid<'static> = oid!(1.3.36.3.3.2.8.1.1.11);
    const OID_BRAINPOOL_P512_R1: Oid<'static> = oid!(1.3.36.3.3.2.8.1.1.13);

    Ok(match &public_key.algorithm.algorithm {
        alg if alg == &oid_registry::OID_SIG_ED25519 => SupportedAlgorithm::Ed25519,
        alg if alg == &oid_registry::OID_SIG_ED448 => SupportedAlgorithm::Ed448,

        alg if alg == &oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY => {
            let curve_oid = public_key
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .ok_or(Error::UnsupportedAlgorithm(
                    "EC algorithm missing curve information".to_string(),
                ))?;

            match curve_oid {
                crv if crv == oid_registry::OID_EC_P256 => SupportedAlgorithm::P256,
                crv if crv == oid_registry::OID_NIST_EC_P384 => SupportedAlgorithm::P384,
                crv if crv == oid_registry::OID_NIST_EC_P521 => SupportedAlgorithm::P521,

                crv if crv == OID_BRAINPOOL_P256_R1 => SupportedAlgorithm::BrainpoolP256r1,
                crv if crv == OID_BRAINPOOL_P320_R1 => SupportedAlgorithm::BrainpoolP320r1,
                crv if crv == OID_BRAINPOOL_P384_R1 => SupportedAlgorithm::BrainpoolP384r1,
                crv if crv == OID_BRAINPOOL_P512_R1 => SupportedAlgorithm::BrainpoolP512r1,

                _ => {
                    return Err(Error::UnsupportedAlgorithm(format!(
                        "EC algorithm with unsupported curve. oid: {curve_oid}"
                    )));
                }
            }
        }
        other => {
            return Err(Error::UnsupportedAlgorithm(format!(
                "certificate with unsupported algorithm. oid: {other}"
            )));
        }
    })
}
