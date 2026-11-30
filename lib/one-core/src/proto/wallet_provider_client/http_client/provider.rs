use serde::Deserialize;
use shared_types::ManagedInstanceId;
use url::Url;

use super::HTTPWalletProviderClient;
use super::dto::{
    ActivateWalletUnitRequestRestDTO, ActivateWalletUnitResponseRestDTO,
    IssueWalletUnitAttestationRequestRestDTO, IssueWalletUnitAttestationResponseRestDTO,
    RegisterWalletUnitRequestRestDTO, RegisterWalletUnitResponseRestDTO,
};
use crate::error::{ContextWithErrorCode, ErrorCode};
use crate::model::instance::WalletProviderType;
use crate::proto::wallet_provider_client::WalletProviderClient;
use crate::proto::wallet_provider_client::dto::{IssueWalletAttestationResponse, MetadataTarget};
use crate::proto::wallet_provider_client::error::WalletProviderClientError;
use crate::service::managed_instance::dto::{
    ActivateWalletUnitRequestDTO, ActivateWalletUnitResponseDTO,
    IssueWalletUnitAttestationRequestDTO, RegisterWalletUnitRequestDTO,
    RegisterWalletUnitResponseDTO, WalletProviderMetadataResponseDTO,
};

#[async_trait::async_trait]
impl WalletProviderClient for HTTPWalletProviderClient {
    async fn get_wallet_provider_metadata(
        &self,
        target: MetadataTarget,
    ) -> Result<WalletProviderMetadataResponseDTO, WalletProviderClientError> {
        if target.r#type != WalletProviderType::ProcivisOne {
            return Err(WalletProviderClientError::UnsupportedType(target.r#type));
        }

        let response = self
            .cache
            .get(&target.metadata_url)
            .await
            .error_while("fetching wallet provider metadata")?;

        Ok(response.into())
    }

    async fn register(
        &self,
        wallet_provider_url: &str,
        request: RegisterWalletUnitRequestDTO,
    ) -> Result<RegisterWalletUnitResponseDTO, WalletProviderClientError> {
        let url = Url::parse(format!("{wallet_provider_url}/ssi/instance/v1").as_str())?;

        let response = async {
            self.http_client
                .post(url.as_str())
                .json(RegisterWalletUnitRequestRestDTO::from(request))?
                .send()
                .await
        }
        .await
        .error_while("requesting wallet unit registration")?;

        if response.status.is_client_error() {
            let error_body: ErrorBody = serde_json::from_slice(&response.body)?;
            if error_body.code == ErrorCode::BR_0270 {
                return Err(WalletProviderClientError::IntegrityCheckRequired);
            } else if error_body.code == ErrorCode::BR_0279 {
                return Err(WalletProviderClientError::IntegrityCheckNotRequired);
            }
        }

        let response: RegisterWalletUnitResponseRestDTO = response
            .error_for_status()
            .error_while("requesting wallet unit registration")?
            .json()
            .error_while("requesting wallet unit registration")?;

        Ok(response.into())
    }

    async fn activate(
        &self,
        wallet_provider_url: &str,
        wallet_unit_id: ManagedInstanceId,
        request: ActivateWalletUnitRequestDTO,
    ) -> Result<ActivateWalletUnitResponseDTO, WalletProviderClientError> {
        let url = Url::parse(
            format!("{wallet_provider_url}/ssi/instance/v1/{wallet_unit_id}/activate").as_str(),
        )?;

        let response = async {
            self.http_client
                .post(url.as_str())
                .json(ActivateWalletUnitRequestRestDTO::from(request))?
                .send()
                .await
        }
        .await
        .error_while("requesting activation of wallet unit")?;

        if response.status.is_client_error() {
            let error_body: ErrorBody = serde_json::from_slice(&response.body)?;
            match error_body.code {
                ErrorCode::BR_0153 => {
                    return Err(WalletProviderClientError::IntegrityCheckNonceExpired);
                }
                ErrorCode::BR_0297 => {
                    return Err(WalletProviderClientError::InsufficientSecurityLevel);
                }
                _ => {}
            }
        }

        let response: ActivateWalletUnitResponseRestDTO = response
            .error_for_status()
            .error_while("requesting activation of wallet unit")?
            .json()
            .error_while("requesting activation of wallet unit")?;

        Ok(response.into())
    }

    async fn issue_attestation(
        &self,
        wallet_provider_url: &str,
        wallet_unit_id: ManagedInstanceId,
        bearer_token: &str,
        request: IssueWalletUnitAttestationRequestDTO,
    ) -> Result<IssueWalletAttestationResponse, WalletProviderClientError> {
        let url = Url::parse(
            format!("{wallet_provider_url}/ssi/instance/v1/{wallet_unit_id}/issue-attestation")
                .as_str(),
        )?;

        let response = async {
            self.http_client
                .post(url.as_str())
                .bearer_auth(bearer_token)
                .json(IssueWalletUnitAttestationRequestRestDTO::from(request))?
                .send()
                .await
        }
        .await
        .error_while("requesting issuance of wallet unit")?;

        if response.status.is_client_error() {
            let error_body: ErrorBody = serde_json::from_slice(&response.body)?;

            if error_body.code == ErrorCode::BR_0261 {
                return Ok(IssueWalletAttestationResponse::Revoked);
            }
        }

        let response: IssueWalletUnitAttestationResponseRestDTO = response
            .error_for_status()
            .error_while("requesting issuance of wallet unit")?
            .json()
            .error_while("requesting issuance of wallet unit")?;

        Ok(IssueWalletAttestationResponse::Active(response.into()))
    }
}

#[derive(Deserialize)]
struct ErrorBody {
    code: ErrorCode,
}
