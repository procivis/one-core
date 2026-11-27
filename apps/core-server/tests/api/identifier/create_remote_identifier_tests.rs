use core_server::endpoint::trust_list_publication::dto::TrustListRoleRestEnum;
use rcgen::CertificateParams;
use serde_json::json;
use shared_types::IdentifierId;
use similar_asserts::assert_eq;
use uuid::Uuid;

use crate::fixtures::certificate::{create_ca_cert, create_cert, ecdsa, eddsa};
use crate::utils::api_clients::trust_list_publication::CreateTrustListPublicationTestParams;
use crate::utils::context::TestContext;
use crate::utils::field_match::FieldHelpers;

const SAMPLE_ED25519_X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

fn sample_jwk() -> serde_json::Value {
    json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "x": SAMPLE_ED25519_X,
    })
}

fn sample_chain() -> String {
    let mut ca_params = CertificateParams::default();
    let (ca_cert, ca_issuer) = create_ca_cert(&mut ca_params, &eddsa::Key);
    let cert = create_cert(
        &mut CertificateParams::default(),
        ecdsa::Key,
        &ca_issuer,
        &ca_params,
    );
    format!("{}{}", cert.pem(), ca_cert.pem())
}

fn sample_ca_chain() -> String {
    let mut ca_params = CertificateParams::default();
    let (ca_cert, _) = create_ca_cert(&mut ca_params, &eddsa::Key);
    ca_cert.pem()
}

#[tokio::test]
async fn test_create_remote_did_identifier_success() {
    let (context, organisation) = TestContext::new_with_organisation(None).await;

    let resp = context
        .api
        .identifiers
        .create_remote(json!({
            "name": "remote-did",
            "did": "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
            "organisationId": organisation.id,
        }))
        .await;

    assert_eq!(resp.status(), 201);
    let identifier_id: IdentifierId = resp.json_value().await["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let detail = context.api.identifiers.get(&identifier_id).await;
    assert_eq!(detail.status(), 200);
    let body = detail.json_value().await;
    assert_eq!(body["name"].as_str().unwrap(), "remote-did");
    assert_eq!(body["type"].as_str().unwrap(), "DID");
    assert!(body["isRemote"].as_bool().unwrap());
}

#[tokio::test]
async fn test_create_remote_key_identifier_success() {
    let (context, organisation) = TestContext::new_with_organisation(None).await;

    let resp = context
        .api
        .identifiers
        .create_remote(json!({
            "name": "remote-key",
            "key": sample_jwk(),
            "organisationId": organisation.id,
        }))
        .await;

    assert_eq!(resp.status(), 201);
    let identifier_id: IdentifierId = resp.json_value().await["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let detail = context.api.identifiers.get(&identifier_id).await;
    assert_eq!(detail.status(), 200);
    let body = detail.json_value().await;
    assert_eq!(body["name"].as_str().unwrap(), "remote-key");
    assert_eq!(body["type"].as_str().unwrap(), "KEY");
    assert!(body["isRemote"].as_bool().unwrap());
}

#[tokio::test]
async fn test_create_remote_certificate_identifier_success() {
    let (context, organisation) = TestContext::new_with_organisation(None).await;

    let resp = context
        .api
        .identifiers
        .create_remote(json!({
            "name": "remote-cert",
            "certificates": [{ "chain": sample_chain() }],
            "organisationId": organisation.id,
        }))
        .await;

    assert_eq!(resp.status(), 201);
    let identifier_id: IdentifierId = resp.json_value().await["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let detail = context.api.identifiers.get(&identifier_id).await;
    assert_eq!(detail.status(), 200);
    let body = detail.json_value().await;
    assert_eq!(body["name"].as_str().unwrap(), "remote-cert");
    assert_eq!(body["type"].as_str().unwrap(), "CERTIFICATE");
    assert!(body["isRemote"].as_bool().unwrap());
}

#[tokio::test]
async fn test_create_remote_ca_identifier_success() {
    let (context, organisation) = TestContext::new_with_organisation(None).await;

    let resp = context
        .api
        .identifiers
        .create_remote(json!({
            "name": "remote-ca",
            "certificateAuthorities": [{ "chain": sample_ca_chain() }],
            "organisationId": organisation.id,
        }))
        .await;

    assert_eq!(resp.status(), 201);
    let identifier_id: IdentifierId = resp.json_value().await["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let detail = context.api.identifiers.get(&identifier_id).await;
    assert_eq!(detail.status(), 200);
    let body = detail.json_value().await;
    assert_eq!(body["name"].as_str().unwrap(), "remote-ca");
    assert_eq!(body["type"].as_str().unwrap(), "CA");
    assert!(body["isRemote"].as_bool().unwrap());
}

#[tokio::test]
async fn test_create_remote_ca_identifier_with_end_entity_chain_fails() {
    let (context, organisation) = TestContext::new_with_organisation(None).await;

    let resp = context
        .api
        .identifiers
        .create_remote(json!({
            "name": "remote-ca",
            "certificateAuthorities": [{ "chain": sample_chain() }],
            "organisationId": organisation.id,
        }))
        .await;

    assert_eq!(resp.status(), 400);
    assert_eq!(resp.json_value().await["code"].as_str().unwrap(), "BR_0244");
}

#[tokio::test]
async fn test_create_remote_certificate_identifier_with_ca_chain_fails() {
    let (context, organisation) = TestContext::new_with_organisation(None).await;

    let resp = context
        .api
        .identifiers
        .create_remote(json!({
            "name": "remote-cert",
            "certificates": [{ "chain": sample_ca_chain() }],
            "organisationId": organisation.id,
        }))
        .await;

    assert_eq!(resp.status(), 400);
    assert_eq!(resp.json_value().await["code"].as_str().unwrap(), "BR_0250");
}

#[tokio::test]
async fn test_create_remote_did_identifier_duplicate_returns_collision() {
    let (context, organisation) = TestContext::new_with_organisation(None).await;
    let did = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";

    let first = context
        .api
        .identifiers
        .create_remote(json!({
            "name": "first",
            "did": did,
            "organisationId": organisation.id,
        }))
        .await;
    assert_eq!(first.status(), 201);

    let second = context
        .api
        .identifiers
        .create_remote(json!({
            "name": "second",
            "did": did,
            "organisationId": organisation.id,
        }))
        .await;

    assert_eq!(second.status(), 400);
    let body = second.json_value().await;
    assert_eq!(body["code"].as_str().unwrap(), "BR_0240");
}

#[tokio::test]
async fn test_create_remote_certificate_identifier_duplicate_chain_returns_collision() {
    let (context, organisation) = TestContext::new_with_organisation(None).await;
    let chain = sample_chain();

    let first = context
        .api
        .identifiers
        .create_remote(json!({
            "name": "first-cert",
            "certificates": [{ "chain": chain.clone() }],
            "organisationId": organisation.id,
        }))
        .await;
    assert_eq!(first.status(), 201);

    let second = context
        .api
        .identifiers
        .create_remote(json!({
            "name": "second-cert",
            "certificates": [{ "chain": chain }],
            "organisationId": organisation.id,
        }))
        .await;

    assert_eq!(second.status(), 400);
    let body = second.json_value().await;
    assert_eq!(body["code"].as_str().unwrap(), "BR_0240");
}

#[tokio::test]
async fn test_create_remote_identifier_duplicate_name_returns_collision() {
    let (context, organisation) = TestContext::new_with_organisation(None).await;

    let first = context
        .api
        .identifiers
        .create_remote(json!({
            "name": "shared-name",
            "did": "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
            "organisationId": organisation.id,
        }))
        .await;
    assert_eq!(first.status(), 201);

    let second = context
        .api
        .identifiers
        .create_remote(json!({
            "name": "shared-name",
            "did": "did:key:z6MkjvBkt8ETnxXGBFPSGgYKb43q7oNHLX8BiYSPcXVG6gY6",
            "organisationId": organisation.id,
        }))
        .await;

    assert_eq!(second.status(), 400);
    let body = second.json_value().await;
    assert_eq!(body["code"].as_str().unwrap(), "BR_0240");
}

#[tokio::test]
async fn test_create_remote_identifier_multiple_inputs_returns_400() {
    let (context, organisation) = TestContext::new_with_organisation(None).await;

    let resp = context
        .api
        .identifiers
        .create_remote(json!({
            "name": "both",
            "did": "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
            "key": sample_jwk(),
            "organisationId": organisation.id,
        }))
        .await;

    assert_eq!(resp.status(), 400);
    let body = resp.json_value().await;
    assert_eq!(body["code"].as_str().unwrap(), "BR_0206");
}

#[tokio::test]
async fn test_remote_certificate_identifier_can_be_added_to_trust_list_entry() {
    let (context, organisation, publisher_identifier, ..) =
        TestContext::new_with_certificate_identifier(None).await;

    let publication = context
        .api
        .trust_list_publication
        .create_trust_list_publication(CreateTrustListPublicationTestParams {
            identifier_id: publisher_identifier.id,
            organisation_id: organisation.id,
            name: "trust-list",
            role: TrustListRoleRestEnum::PidProvider,
            r#type: "LOTE_PUBLISHER".into(),
            key_id: None,
            certificate_id: None,
            params: None,
        })
        .await;
    assert_eq!(publication.status(), 201);
    let publication_id: shared_types::TrustListPublicationId =
        publication.json_value().await["id"].parse::<Uuid>().into();

    let remote = context
        .api
        .identifiers
        .create_remote(json!({
            "name": "remote-cert-for-trust-list",
            "certificates": [{ "chain": sample_chain() }],
            "organisationId": organisation.id,
        }))
        .await;
    assert_eq!(remote.status(), 201);
    let remote_id: IdentifierId = remote.json_value().await["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let entry = context
        .api
        .trust_list_publication
        .create_trust_entry(publication_id, remote_id, None)
        .await;

    assert_eq!(entry.status(), 201);
    let entry_id = entry.json_value().await["id"].parse::<Uuid>().into();
    let stored = context.db.trust_entries.get(entry_id).await.unwrap();
    assert_eq!(stored.identifier.id(), remote_id);
    assert_eq!(stored.trust_list_publication.id(), publication_id);
}

#[rstest::rstest]
#[case::self_signed_p384(
    r#"-----BEGIN CERTIFICATE-----
MIIBkTCCARagAwIBAgIIEjRWeJCrze8wCgYIKoZIzj0EAwMwDzENMAsGA1UEAwwE
dGVzdDAeFw0wMDAxMDEwMDAwMDBaFw0zODAxMDEwMDAwMDBaMA8xDTALBgNVBAMM
BHRlc3QwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAARJgBBQSaOSgC7Dw0gJxvfgUV2Z
atAlFUX6/xkElwAwzB7/RAtjY57SDxib6qDJYS5SmfRn/5fnkpZTvDwV6TNpEDwA
Bp000VXwXlhmAygMMRKEWWdbxz1Ucp+g1n0BzDijPzA9MAwGA1UdEwEB/wQCMAAw
DgYDVR0PAQH/BAQDAgeAMB0GA1UdDgQWBBRFUDThMlXc5PMJmvvfrFxe77f42TAK
BggqhkjOPQQDAwNpADBmAjEA+H/Cx4QYB2O9XVCMvE7WbgM1nJ2nDGE+BEbbrEWO
S6cW5dSBPfXv4idSeqTau7oVAjEAkArGUIVm8HquKlx0o4eqmIcYp1VLP1py1+2A
iZHH2lyiD3gYUySuXUfhzc49YnnI
-----END CERTIFICATE-----"#
)]
#[case::self_signed_p521(
    r#"-----BEGIN CERTIFICATE-----
MIIB2zCCATygAwIBAgIIEjRWeJCrze8wCgYIKoZIzj0EAwQwDzENMAsGA1UEAwwE
dGVzdDAeFw0wMDAxMDEwMDAwMDBaFw0zODAxMDEwMDAwMDBaMA8xDTALBgNVBAMM
BHRlc3QwgZswEAYHKoZIzj0CAQYFK4EEACMDgYYABADH3mn30ARBV1Chvx4TW5m5
otFCiuRGphPN24G/S5eJXH6oT06kMDbuSxGcSZtv1Vu2WVFXkXEq7jWzzoqT9knv
wgBYNYU5VhQi7xZuPE02DRHKe8EnPNJBg+rRiyDyxzHAKwaU3h5zJ/khXDey2Y9T
EHpUtwNLiVCRBBO21DZu0IJE3KM/MD0wDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8E
BAMCB4AwHQYDVR0OBBYEFERINnbZTlZ2L9JeXC4A6AbCdJunMAoGCCqGSM49BAME
A4GMADCBiAJCAd4wfaxcuoriGV9WgrsXhxX7BmJ7tSO8iAcxCmRGBq+Hv/V4LvL7
OZjSsS08YQ7DgIO9TTB5DUmUZQm5rSMAiutXAkIAymSvG4iVAxPZWPZVOecuWoFC
PuU9wkYx8IG6Jrrars+e9k+CrW4QoZIk8hZtIK/RMGEU3yg8kjhLWit1TC15F4Y=
-----END CERTIFICATE-----"#
)]
#[case::self_signed_ed448(
    r#"-----BEGIN CERTIFICATE-----
MIIBXTCB3qADAgECAggSNFZ4kKvN7zAFBgMrZXEwDzENMAsGA1UEAwwEdGVzdDAe
Fw0wMDAxMDEwMDAwMDBaFw0zODAxMDEwMDAwMDBaMA8xDTALBgNVBAMMBHRlc3Qw
QzAFBgMrZXEDOgACCtLlsKcucgmGJXb8qmOSXI2GxmnpzWO1avc9SMaAF3/xXojR
aD0aL5mPbpqsLJ9m7jJhVizMEYCjPzA9MAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/
BAQDAgeAMB0GA1UdDgQWBBQcM19kQWvve8cYUgovoXM0EH5e1jAFBgMrZXEDcwAz
KhXT1O1wdyMjwl/8wVhrWgA5K2rp1Ke3CiIjTdsRI/C2TmCY9hryYXiXPxzn9XJ+
xUtcUunBMwD6TwQZxinAm8KbrA0fBfsAZRngzDcdKUUM7uz4nlGkD2VcWUy98hFT
LVhfv2tyr5QtrNqqiGt0FQA=
-----END CERTIFICATE-----"#
)]
#[case::self_signed_brainpool256r1(
    r#"-----BEGIN CERTIFICATE-----
MIIBUjCB+qADAgECAggSNFZ4kKvN7zAKBggqhkjOPQQDAjAPMQ0wCwYDVQQDDAR0
ZXN0MB4XDTAwMDEwMTAwMDAwMFoXDTM4MDEwMTAwMDAwMFowDzENMAsGA1UEAwwE
dGVzdDBaMBQGByqGSM49AgEGCSskAwMCCAEBBwNCAASD6SnGU7UjAwUp4x4dR8RN
bcMNLeOA85gfY4AqToyDvliFXhd737qNLT5d/MTWz9gYHKSQh7kiVKXRcYhHTBfD
oz8wPTAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDAdBgNVHQ4EFgQUNcP+
IBHFexrDnd98J3BODsCV06EwCgYIKoZIzj0EAwIDRwAwRAIgURawAnNUl+tTh4BK
VrSm/svlLClL4FEnJvCFw1bjoaACIDDlPKpANeJ8qz6KKIwY5CVMrE35lcy/mYCr
fMfj/ArD
-----END CERTIFICATE-----"#
)]
#[case::self_signed_brainpool384r1(
    r#"-----BEGIN CERTIFICATE-----
MIIBlDCCARqgAwIBAgIIEjRWeJCrze8wCgYIKoZIzj0EAwMwDzENMAsGA1UEAwwE
dGVzdDAeFw0wMDAxMDEwMDAwMDBaFw0zODAxMDEwMDAwMDBaMA8xDTALBgNVBAMM
BHRlc3QwejAUBgcqhkjOPQIBBgkrJAMDAggBAQsDYgAEInof4aO/uJquxe5CMe7Y
vLkYTRN17cqtz6gVc13SsDPos7ifJ/17akq1xQAUZbW9U9BPsd3RqI0lqvmp9LuF
8PVYadZNv7GpOomUcu+l8oZh4pmQMuRhtIo7xg0E2Klloz8wPTAMBgNVHRMBAf8E
AjAAMA4GA1UdDwEB/wQEAwIHgDAdBgNVHQ4EFgQUBtvLEknfrbHD7Qz+FwqdjTAf
my4wCgYIKoZIzj0EAwMDaAAwZQIxAIw/TExKv21wk3Vxf1m/2RLpvm+UOgk2EY1e
W3lAE1uqk8QgnAMk0srJNZTKLhgE5wIwU6RBX05wcpWlkiKHhFJwj1i+arCQfxjm
w4Axv8Td9a+zvxuZrfBLTbPLY/vtqz9X
-----END CERTIFICATE-----"#
)]
#[case::chain_p256_with_p521_ca(
    r#"-----BEGIN CERTIFICATE-----
MIIBvDCCAR2gAwIBAgIID+3LqYdlQyEwCgYIKoZIzj0EAwQwEjEQMA4GA1UEAwwH
dGVzdC1jYTAeFw0wMDAxMDEwMDAwMDBaFw0zODAxMDEwMDAwMDBaMA8xDTALBgNV
BAMMBHRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQZlp1pJPc3k0D/OPaC
lOfATNFOJ18pOti3gTQwj2+9wqp48J2I4fqtNVf/oRNhPaTr1k41k76FdBFX0tnh
BBUUo2AwXjAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDAdBgNVHQ4EFgQU
Rfnu48+TowCBy0ZJmnr91VCPNx4wHwYDVR0jBBgwFoAU65upCstYLHep/oZvmjJh
HEMexVswCgYIKoZIzj0EAwQDgYwAMIGIAkIA58VGhPOlqif+uoqWW+2D6e/parun
oC6kQHbAusSlHCVJFmxvuk9EWBaZSKWgZSbCf06WnmB8fDGvdmi6rBZFb40CQgEE
dIVpp6Gi17E0oDhBh5lBAEh+B1a1qHnD34Hmp3A9ggI/AEg2LguYMCBxtBkxDmz8
9CUs0zEsfRgmlms80pp0oQ==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIB5DCCAUWgAwIBAgIIEjRWeJCrze8wCgYIKoZIzj0EAwQwEjEQMA4GA1UEAwwH
dGVzdC1jYTAeFw0wMDAxMDEwMDAwMDBaFw0zODAxMDEwMDAwMDBaMBIxEDAOBgNV
BAMMB3Rlc3QtY2EwgZswEAYHKoZIzj0CAQYFK4EEACMDgYYABAEvShXhdngT9wQw
pq+3Q/T7j4fSf8fWUtNhk90TdokX9dT4Qr6zwren/o9OQS4C6e/y4xMhrr+od7io
oMG3vugpGwBgQrA7NI51LPrpoD5i3r4LQ7VW0Wt8NIDVNjlJfb5Cc+vPDthL/MwN
we5Cd+S4lUv3AF5kqEEa6cbHghhjrZ0R16NCMEAwDwYDVR0TAQH/BAUwAwEB/zAO
BgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFOubqQrLWCx3qf6Gb5oyYRxDHsVbMAoG
CCqGSM49BAMEA4GMADCBiAJCAWFB4b5cgY6+2jCeqI6RwBkonmPozsQdV+hdXZAw
wJJL+cgtGYjlsCvOUuRJ9A/bqPNEBnOD3uPVOo4J6lcbJwmMAkIBlInUFurBrBOq
8asCMAovo76HkOM+Ei1YM56We+saMc5Mk8PhBi9uNAgkMMCrCyMbcWh93JnKONSX
0yIsM2bmUt8=
-----END CERTIFICATE-----"#
)]
#[case::chain_brainpool256_with_brainpool384_ca(
    r#"-----BEGIN CERTIFICATE-----
MIIBlzCCAR6gAwIBAgIID+3LqYdlQyEwCgYIKoZIzj0EAwMwEjEQMA4GA1UEAwwH
dGVzdC1jYTAeFw0wMDAxMDEwMDAwMDBaFw0zODAxMDEwMDAwMDBaMA8xDTALBgNV
BAMMBHRlc3QwWjAUBgcqhkjOPQIBBgkrJAMDAggBAQcDQgAEWATTU0Lh2SuOgW5o
eCH2YlIzvff2hOiB5h7v4JZuLHKJrdkuDNFbqZGSyHdeto16f43W95bD78UVcNsS
xr7+tKNgMF4wDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwHQYDVR0OBBYE
FH3ooNPYtBKTtn0G/7SnfOz+mxvzMB8GA1UdIwQYMBaAFNliXbwyLTcv7aT4pZqM
kwUHlB1TMAoGCCqGSM49BAMDA2cAMGQCMGuLpqwnXPOsSY33FIyW3xJLUZsFnl4m
5GLSXj70CgN5gSHDUzkXcoLWIOw1Zr3riAIwAIaChB/jIBR0jvrqoycQytfr1MPA
b1sK+dZ4k4cDUDbhPeTLljWEmr1E+uzvgmOv
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBnDCCASOgAwIBAgIIEjRWeJCrze8wCgYIKoZIzj0EAwMwEjEQMA4GA1UEAwwH
dGVzdC1jYTAeFw0wMDAxMDEwMDAwMDBaFw0zODAxMDEwMDAwMDBaMBIxEDAOBgNV
BAMMB3Rlc3QtY2EwejAUBgcqhkjOPQIBBgkrJAMDAggBAQsDYgAEYSeT/1Oydo9F
FFDNskBGxrser9TR8fn6jT293H2QeoFMM2E1OROu91eXgjWjMkKRVfOb3RXagZtm
35WkHGFJAXuUr+k6OErf6cDzjJD77oHdTFCP6TM3d03/GYETKLBXo0IwQDAPBgNV
HRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQU2WJdvDItNy/t
pPilmoyTBQeUHVMwCgYIKoZIzj0EAwMDZwAwZAIwbXrhz9AjpcGXvgc+WD5ShoAe
510O6KtANFuaQOMkcdnihnoDnWUhNgChkdfy8j4OAjAB3I3V2w54YDCxvuCCpzGk
Wb82TiytQx6hXXHqkiM0o09UInGZ1my2r6gwdbQWBXQ=
-----END CERTIFICATE-----"#
)]
#[case::chain_ed25519_with_ed448_ca(
    r#"-----BEGIN CERTIFICATE-----
MIIBaDCB6aADAgECAggP7cuph2VDITAFBgMrZXEwEjEQMA4GA1UEAwwHdGVzdC1j
YTAeFw0wMDAxMDEwMDAwMDBaFw0zODAxMDEwMDAwMDBaMA8xDTALBgNVBAMMBHRl
c3QwKjAFBgMrZXADIQCpbcXhgYpQitDjzKPpiGeaca1UpEMCLYxTxtzhoDiSgqNg
MF4wDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwHQYDVR0OBBYEFDPYrfHs
jhZ7lg72+QK4ONrZhCJmMB8GA1UdIwQYMBaAFHc508ddfUCSPai+p9pFX18hPpDj
MAUGAytlcQNzALe5F7sp+kwO0WHVeCFK+f/Ldsiso2MLN3mLBKWsca4cwZ8W7qK/
uDimOPL9qII3TZ6iqoIERTl8AEBo8QM9V2yjLK1BjKGCdF83fWji5yEl4jZ1cBKu
G0IuH0esOD8Ss8l8XfRxdGWH8Bjp/t7egWI2AA==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBZjCB56ADAgECAggSNFZ4kKvN7zAFBgMrZXEwEjEQMA4GA1UEAwwHdGVzdC1j
YTAeFw0wMDAxMDEwMDAwMDBaFw0zODAxMDEwMDAwMDBaMBIxEDAOBgNVBAMMB3Rl
c3QtY2EwQzAFBgMrZXEDOgBoQqwC84kLoVtpG9FaAwTvU6K78pqWdpE6gQQgagCa
kyjzEAuLMxZjMIR/p/s9wRzzXboI8zdjR4CjQjBAMA8GA1UdEwEB/wQFMAMBAf8w
DgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBR3OdPHXX1Akj2ovqfaRV9fIT6Q4zAF
BgMrZXEDcwAL1hxxdZY67VhM76orxKkF+VykTac0+7aolKzUr80deBgAvwgybaqw
k75irNHXFoOSdb2Zo20eOQDb3l3Lws+O+WfCAb3xvRegqAIa7k6aWm/5o6zsh758
M0lguUjeC/TdHAFtg1eO1/OtyQm/t9AyIQA=
-----END CERTIFICATE-----"#
)]
#[tokio::test]
async fn test_create_remote_certificate_identifier_specific_algorithm(#[case] chain: &str) {
    let (context, organisation) = TestContext::new_with_organisation(None).await;

    let resp = context
        .api
        .identifiers
        .create_remote(json!({
            "name": "test",
            "certificates": [{ "chain": chain }],
            "organisationId": organisation.id,
        }))
        .await;

    assert_eq!(resp.status(), 201);
    let identifier_id: IdentifierId = resp.json_value().await["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let detail = context.api.identifiers.get(&identifier_id).await;
    assert_eq!(detail.status(), 200);
    let body = detail.json_value().await;
    assert_eq!(body["type"].as_str().unwrap(), "CERTIFICATE");
    assert!(body["isRemote"].as_bool().unwrap());
}
