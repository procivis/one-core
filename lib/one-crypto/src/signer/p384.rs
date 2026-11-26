use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{ECDSA_P384_SHA384_FIXED, ParsedPublicKey};

use crate::SignerError;

/// Byte length of a single P-384 field element (coordinate)
const COORDINATE_LEN: usize = 48;
/// Byte length of an uncompressed SEC1 point: `0x04 || X || Y`
const UNCOMPRESSED_POINT_LEN: usize = 1 + 2 * COORDINATE_LEN;
/// Tag of the outer `SubjectPublicKeyInfo` SEQUENCE
const DER_SEQUENCE_TAG: u8 = 0x30;

/// Implementation of the NIST P-384 (a.k.a. secp384r1)
pub struct P384Signer;

impl P384Signer {
    /// Parses a DER-encoded `SubjectPublicKeyInfo` into a SEC1-encoded public point.
    pub fn parse_public_key_from_der(
        public_key_der: &[u8],
        compressed: bool,
    ) -> Result<Vec<u8>, SignerError> {
        // `ParsedPublicKey` also accepts raw SEC1 points, which never start with a SEQUENCE tag
        if public_key_der.first() != Some(&DER_SEQUENCE_TAG) {
            return Err(SignerError::CouldNotExtractPublicKey(
                "expected DER-encoded SubjectPublicKeyInfo".to_string(),
            ));
        }

        // validates the encoding, the curve and that the point lies on the curve
        let public_key = parse_public_key(public_key_der)?;

        // aws-lc always re-encodes EC keys as a named-curve SPKI ending with the uncompressed point
        let canonical_der = public_key
            .as_der()
            .map_err(|err| SignerError::CouldNotExtractPublicKey(err.to_string()))?;
        let Some((_, uncompressed_point)) = canonical_der
            .as_ref()
            .split_last_chunk::<UNCOMPRESSED_POINT_LEN>()
        else {
            return Err(SignerError::CouldNotExtractPublicKey(
                "unexpected public key length".to_string(),
            ));
        };
        let [0x04, coordinates @ ..] = uncompressed_point else {
            return Err(SignerError::CouldNotExtractPublicKey(
                "unexpected public key encoding".to_string(),
            ));
        };

        let (x, y) = coordinates.split_at(COORDINATE_LEN);
        Ok(encode_point(x, y, compressed))
    }

    /// Builds a SEC1-encoded public point from big-endian affine coordinates (e.g. JWK `x` and `y`).
    pub fn parse_public_key_coordinates(
        x: &[u8],
        y: &[u8],
        compressed: bool,
    ) -> Result<Vec<u8>, SignerError> {
        if x.len() != COORDINATE_LEN || y.len() != COORDINATE_LEN {
            return Err(SignerError::CouldNotExtractPublicKey(format!(
                "invalid coordinate length: x: {}, y: {}",
                x.len(),
                y.len()
            )));
        }

        // validates that the point lies on the curve
        parse_public_key(&encode_point(x, y, false))?;

        Ok(encode_point(x, y, compressed))
    }

    /// Verifies an ECDSA P-384 SHA-384 signature (JOSE `ES384`) in the fixed-length `r || s` format.
    /// `public_key` is a SEC1-encoded point, compressed or uncompressed.
    pub fn verify(input: &[u8], signature: &[u8], public_key: &[u8]) -> Result<(), SignerError> {
        parse_public_key(public_key)?
            .verify_sig(input, signature)
            .map_err(|_| SignerError::InvalidSignature)
    }
}

fn parse_public_key(public_key: &[u8]) -> Result<ParsedPublicKey, SignerError> {
    ParsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, public_key)
        .map_err(|err| SignerError::CouldNotExtractPublicKey(err.to_string()))
}

/// SEC1-encodes a point from its affine coordinates, each `COORDINATE_LEN` bytes long.
fn encode_point(x: &[u8], y: &[u8], compressed: bool) -> Vec<u8> {
    if !compressed {
        return [&[0x04], x, y].concat();
    }

    let y_is_odd = y.last().is_some_and(|byte| byte & 1 == 1);
    let tag = if y_is_odd { 0x03 } else { 0x02 };
    [&[tag], x].concat()
}

#[cfg(test)]
mod test {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
        KeyPair as _,
    };
    use rstest::rstest;
    use similar_asserts::assert_eq;

    use super::*;

    fn generate_key_pair() -> (EcdsaKeyPair, Vec<u8>) {
        let key_pair = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
        let public_key_der = key_pair.public_key().as_der().unwrap().as_ref().to_vec();
        (key_pair, public_key_der)
    }

    fn sign(key_pair: &EcdsaKeyPair, input: &[u8]) -> Vec<u8> {
        key_pair
            .sign(&SystemRandom::new(), input)
            .unwrap()
            .as_ref()
            .to_vec()
    }

    #[test]
    fn parse_public_key_from_der_uncompressed() {
        let (key_pair, public_key_der) = generate_key_pair();

        let public_key = P384Signer::parse_public_key_from_der(&public_key_der, false).unwrap();

        assert_eq!(public_key.len(), UNCOMPRESSED_POINT_LEN);
        assert_eq!(public_key, key_pair.public_key().as_ref());
    }

    #[test]
    fn parse_public_key_from_der_compressed() {
        let (key_pair, public_key_der) = generate_key_pair();
        let uncompressed = key_pair.public_key().as_ref();

        let public_key = P384Signer::parse_public_key_from_der(&public_key_der, true).unwrap();

        assert_eq!(public_key.len(), 1 + COORDINATE_LEN);
        assert!(matches!(public_key[0], 0x02 | 0x03));
        assert_eq!(
            public_key[0] & 1,
            uncompressed[UNCOMPRESSED_POINT_LEN - 1] & 1
        );
        assert_eq!(public_key[1..], uncompressed[1..=COORDINATE_LEN]);
    }

    #[test]
    fn parse_public_key_from_der_with_compressed_point() {
        let (key_pair, public_key_der) = generate_key_pair();
        let compressed = P384Signer::parse_public_key_from_der(&public_key_der, true).unwrap();
        // SPKI with id-ecPublicKey, secp384r1 and a compressed point
        let compressed_der = [
            hex_literal::hex!("3046301006072a8648ce3d020106052b81040022033200").as_slice(),
            &compressed,
        ]
        .concat();

        assert_eq!(
            P384Signer::parse_public_key_from_der(&compressed_der, true).unwrap(),
            compressed
        );
        assert_eq!(
            P384Signer::parse_public_key_from_der(&compressed_der, false).unwrap(),
            key_pair.public_key().as_ref()
        );
    }

    #[test]
    fn parse_public_key_from_der_rejects_invalid_input() {
        let (key_pair, public_key_der) = generate_key_pair();

        // raw SEC1 point instead of SPKI
        assert!(
            P384Signer::parse_public_key_from_der(key_pair.public_key().as_ref(), true).is_err()
        );
        // truncated SPKI
        assert!(
            P384Signer::parse_public_key_from_der(
                &public_key_der[..public_key_der.len() - 1],
                true
            )
            .is_err()
        );
        // different curve
        let p256_key_pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let p256_public_key_der = p256_key_pair.public_key().as_der().unwrap();
        assert!(P384Signer::parse_public_key_from_der(p256_public_key_der.as_ref(), true).is_err());
    }

    #[rstest]
    #[case::compressed(true)]
    #[case::uncompressed(false)]
    #[test]
    fn parse_public_key_coordinates_matches_der(#[case] compressed: bool) {
        let (key_pair, public_key_der) = generate_key_pair();
        let (x, y) = key_pair.public_key().as_ref()[1..].split_at(COORDINATE_LEN);

        assert_eq!(
            P384Signer::parse_public_key_coordinates(x, y, compressed).unwrap(),
            P384Signer::parse_public_key_from_der(&public_key_der, compressed).unwrap()
        );
    }

    #[test]
    fn parse_public_key_coordinates_rejects_invalid_input() {
        let (key_pair, _) = generate_key_pair();
        let coordinates = &key_pair.public_key().as_ref()[1..];
        let (x, y) = coordinates.split_at(COORDINATE_LEN);

        // combined length is correct, but the split between x and y is not
        let (short_x, long_y) = coordinates.split_at(COORDINATE_LEN - 1);
        assert!(P384Signer::parse_public_key_coordinates(short_x, long_y, true).is_err());
        // empty coordinates
        assert!(P384Signer::parse_public_key_coordinates(&[], &[], true).is_err());
        // point not on the curve
        let mut off_curve_y = y.to_vec();
        off_curve_y[COORDINATE_LEN - 1] ^= 1;
        assert!(matches!(
            P384Signer::parse_public_key_coordinates(x, &off_curve_y, true),
            Err(SignerError::CouldNotExtractPublicKey(_))
        ));
    }

    #[test]
    fn verify_with_compressed_and_uncompressed_key() {
        let (key_pair, public_key_der) = generate_key_pair();
        let signature = sign(&key_pair, b"input");

        for compressed in [true, false] {
            let public_key =
                P384Signer::parse_public_key_from_der(&public_key_der, compressed).unwrap();

            P384Signer::verify(b"input", &signature, &public_key).unwrap();
            assert!(matches!(
                P384Signer::verify(b"other", &signature, &public_key),
                Err(SignerError::InvalidSignature)
            ));
        }
    }

    #[test]
    fn verify_rejects_signature_from_other_key() {
        let (key_pair, _) = generate_key_pair();
        let (_, other_public_key_der) = generate_key_pair();
        let other_public_key =
            P384Signer::parse_public_key_from_der(&other_public_key_der, true).unwrap();

        let signature = sign(&key_pair, b"input");

        assert!(matches!(
            P384Signer::verify(b"input", &signature, &other_public_key),
            Err(SignerError::InvalidSignature)
        ));
    }

    #[test]
    fn verify_rejects_invalid_public_key() {
        let (key_pair, _) = generate_key_pair();
        let signature = sign(&key_pair, b"input");
        // x-coordinate larger than the field prime
        let invalid_public_key = [&[0x02], [0xff; COORDINATE_LEN].as_slice()].concat();

        assert!(matches!(
            P384Signer::verify(b"input", &signature, &invalid_public_key),
            Err(SignerError::CouldNotExtractPublicKey(_))
        ));
    }
}
