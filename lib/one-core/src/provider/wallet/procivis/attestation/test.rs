use similar_asserts::assert_eq;

use super::status_list_certificate;
use crate::model::certificate::{Certificate, CertificateState};
use crate::model::identifier::{Identifier, IdentifierData};
use crate::provider::wallet::error::WalletProviderError;
use crate::service::test_utilities::{dummy_certificate, dummy_identifier};

fn certificate(identifier: &Identifier, state: CertificateState) -> Certificate {
    Certificate {
        state,
        ..dummy_certificate(identifier.id)
    }
}

#[tokio::test]
async fn test_status_list_certificate_is_the_active_certificate() {
    let mut identifier = dummy_identifier();
    let revoked = certificate(&identifier, CertificateState::Revoked);
    let active = certificate(&identifier, CertificateState::Active);
    identifier.data = IdentifierData::Certificate(vec![revoked, active.clone()].into());

    let result = status_list_certificate(&identifier).await.unwrap();

    assert_eq!(result, Some(active));
}

#[tokio::test]
async fn test_status_list_certificate_rejects_certificate_authority() {
    let mut identifier = dummy_identifier();
    let active = certificate(&identifier, CertificateState::Active);
    identifier.data = IdentifierData::CertificateAuthority(vec![active].into());

    let result = status_list_certificate(&identifier).await;

    assert!(matches!(result, Err(WalletProviderError::MappingError(_))));
}

#[tokio::test]
async fn test_status_list_certificate_none_without_active_certificate() {
    let mut identifier = dummy_identifier();
    let expired = certificate(&identifier, CertificateState::Expired);
    identifier.data = IdentifierData::Certificate(vec![expired].into());

    let result = status_list_certificate(&identifier).await.unwrap();

    assert_eq!(result, None);
}

#[tokio::test]
async fn test_status_list_certificate_none_for_did_issuer() {
    let identifier = dummy_identifier();

    let result = status_list_certificate(&identifier).await.unwrap();

    assert_eq!(result, None);
}
