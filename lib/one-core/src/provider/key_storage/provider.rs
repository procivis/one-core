//! Key storage provider.

use std::sync::Arc;

use shared_types::KeyStorageId;

use super::KeyStorage;
use super::azure_vault::AzureVaultKeyProvider;
use super::decorators::CapabilityCheckedKeyStorage;
use super::internal::InternalKeyProvider;
use super::remote_secure_element::RemoteSecureElementKeyProvider;
use super::secure_element::{NativeKeyStorage, SecureElementKeyProvider};
use crate::config::ConfigValidationError;
use crate::config::core_config::{CoreConfig, Fields, KeyAlgorithmType, KeyStorageType};
use crate::error::{ContextWithErrorCode, NestedError};
use crate::model::key::Key;
use crate::proto::certificate_validator::CertificateValidator;
use crate::proto::http_client::HttpClient;
use crate::provider::credential_formatter::model::{AuthenticationFn, SignatureProvider};
use crate::provider::key_algorithm::error::KeyAlgorithmError;
use crate::provider::key_algorithm::key::KeyHandle;
use crate::provider::key_algorithm::provider::KeyAlgorithmProvider;
use crate::provider::key_storage::csc::CscKeyProvider;
use crate::provider::provider_directory::{InitializationError, ProviderDirectory};

#[cfg_attr(any(test, feature = "mock"), mockall::automock)]
pub trait KeyProvider: Send + Sync {
    fn get_key_storage(
        &self,
        key_provider_id: &KeyStorageId,
    ) -> Result<Arc<dyn KeyStorage>, NestedError>;

    fn get_signature_provider(
        &self,
        key: &Key,
        jwk_key_id: Option<String>,
    ) -> Result<AuthenticationFn, NestedError> {
        let key_handle = self
            .get_key_storage(key.storage_id()?)
            .error_while("getting key storage for signature provider")?
            .key_handle(key)
            .error_while("getting key handle for signature provider")?;

        Ok(Box::new(SignatureProviderImpl {
            key: key.to_owned(),
            key_handle,
            jwk_key_id,
        }))
    }

    fn get_attestation_signature_provider(
        &self,
        key: &Key,
        jwk_key_id: Option<String>,
    ) -> Result<AuthenticationFn, NestedError> {
        let key_storage = self
            .get_key_storage(key.storage_id()?)
            .error_while("getting key storage for attestation signature provider")?;

        Ok(Box::new(AttestationSignatureProvider {
            key: key.to_owned(),
            key_storage,
            jwk_key_id,
        }))
    }
}

impl KeyProvider for ProviderDirectory<KeyStorageId, Fields<KeyStorageType>, dyn KeyStorage> {
    fn get_key_storage(
        &self,
        key_provider_id: &KeyStorageId,
    ) -> Result<Arc<dyn KeyStorage>, NestedError> {
        self.provider(key_provider_id)
    }
}

pub(crate) struct SignatureProviderImpl {
    pub key: Key,
    pub key_handle: KeyHandle,
    pub jwk_key_id: Option<String>,
}

pub(crate) struct AttestationSignatureProvider {
    pub key: Key,
    pub key_storage: Arc<dyn KeyStorage>,
    pub jwk_key_id: Option<String>,
}

#[async_trait::async_trait]
impl SignatureProvider for SignatureProviderImpl {
    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, KeyAlgorithmError> {
        Ok(self.key_handle.sign(message).await.error_while("signing")?)
    }

    fn get_key_id(&self) -> Option<String> {
        self.jwk_key_id.to_owned()
    }

    fn get_key_algorithm(&self) -> Result<KeyAlgorithmType, KeyAlgorithmError> {
        self.key
            .key_algorithm_type()
            .error_while("getting key algorithm type")
            .map_err(Into::into)
    }

    fn jose_alg(&self) -> Result<String, KeyAlgorithmError> {
        Ok(match (
            self.key_handle.signature(),
            self.key_handle.multi_message_signature(),
        ) {
            (Some(signature), _) => signature.public().jose_alg(),
            (_, Some(multi_message)) => multi_message.public().jose_alg(),
            (None, None) => return Err(KeyAlgorithmError::InvalidKeyType),
        }
        .error_while("getting JOSE alg")?)
    }

    fn cose_alg(&self) -> Result<coset::iana::Algorithm, KeyAlgorithmError> {
        Ok(self
            .key_handle
            .signature()
            .ok_or(KeyAlgorithmError::InvalidKeyType)?
            .public()
            .cose_alg()
            .error_while("getting COSE alg")?)
    }

    fn get_public_key(&self) -> Vec<u8> {
        self.key.public_key.to_owned()
    }
}

#[async_trait::async_trait]
impl SignatureProvider for AttestationSignatureProvider {
    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, KeyAlgorithmError> {
        Ok(self
            .key_storage
            .sign_with_attestation_key(&self.key, message)
            .await
            .error_while("signing with attestation key")?)
    }

    fn get_key_id(&self) -> Option<String> {
        self.jwk_key_id.to_owned()
    }

    fn get_key_algorithm(&self) -> Result<KeyAlgorithmType, KeyAlgorithmError> {
        self.key
            .key_algorithm_type()
            .error_while("getting key algorithm")
            .map_err(Into::into)
    }

    fn jose_alg(&self) -> Result<String, KeyAlgorithmError> {
        Ok(self
            .key_storage
            .key_handle(&self.key)
            .error_while("getting key handle")?
            .signature()
            .ok_or(KeyAlgorithmError::InvalidKeyType)?
            .public()
            .jose_alg()
            .error_while("getting JOSE alg")?)
    }

    fn cose_alg(&self) -> Result<coset::iana::Algorithm, KeyAlgorithmError> {
        Ok(self
            .key_storage
            .key_handle(&self.key)
            .error_while("getting key handle")?
            .signature()
            .ok_or(KeyAlgorithmError::InvalidKeyType)?
            .public()
            .cose_alg()
            .error_while("getting COSE alg")?)
    }

    fn get_public_key(&self) -> Vec<u8> {
        self.key.public_key.to_owned()
    }
}

pub(crate) fn key_provider_from_config(
    config: &mut CoreConfig,
    key_algorithm_provider: Arc<dyn KeyAlgorithmProvider>,
    client: Arc<dyn HttpClient>,
    certificate_validator: Arc<dyn CertificateValidator>,
    native_secure_element: Option<Arc<dyn NativeKeyStorage>>,
    remote_secure_element: Option<Arc<dyn NativeKeyStorage>>,
) -> Result<Arc<dyn KeyProvider>, ConfigValidationError> {
    let initializer = move |name: &KeyStorageId, field: &Fields<KeyStorageType>| {
        initialize_provider(
            name,
            field,
            key_algorithm_provider.clone(),
            client.clone(),
            certificate_validator.clone(),
            native_secure_element.clone(),
            remote_secure_element.clone(),
        )
    };
    let directory = ProviderDirectory::initialize(config.key_storage.iter_mut(), initializer)
        .error_while("initializing key storage providers")?;
    Ok(Arc::new(directory))
}

fn initialize_provider(
    name: &KeyStorageId,
    field: &Fields<KeyStorageType>,
    key_algorithm_provider: Arc<dyn KeyAlgorithmProvider>,
    client: Arc<dyn HttpClient>,
    certificate_validator: Arc<dyn CertificateValidator>,
    native_secure_element: Option<Arc<dyn NativeKeyStorage>>,
    remote_secure_element: Option<Arc<dyn NativeKeyStorage>>,
) -> Result<Arc<dyn KeyStorage>, InitializationError> {
    let provider: Arc<dyn KeyStorage> = match field.r#type {
        KeyStorageType::Internal => Arc::new(InternalKeyProvider::new(
            name,
            key_algorithm_provider,
            field.merge_fields(),
        )?),
        KeyStorageType::AzureVault => Arc::new(AzureVaultKeyProvider::new(
            name,
            field.merge_fields(),
            client,
        )?),
        KeyStorageType::SecureElement => {
            let native_storage = native_secure_element.ok_or(
                InitializationError::MissingDependency("native key provider".to_string()),
            )?;
            Arc::new(SecureElementKeyProvider::new(
                name,
                native_storage,
                field.merge_fields(),
            )?)
        }
        KeyStorageType::RemoteSecureElement => {
            let native_storage = remote_secure_element.ok_or(
                InitializationError::MissingDependency("native remote key provider".to_string()),
            )?;
            Arc::new(RemoteSecureElementKeyProvider::new(name, native_storage))
        }
        KeyStorageType::Csc => Arc::new(CscKeyProvider::new(
            name.to_owned(),
            client,
            certificate_validator,
            field.merge_fields(),
        )?),
    };
    Ok(Arc::new(CapabilityCheckedKeyStorage { inner: provider }))
}
