use crate::auth::SystemAuths;
use crate::sessions::EncryptionContexts;
use crate::transcryptor_client::{TranscryptorClient, TranscryptorError};
use libpep::client::{Client, Distributed};
use libpep::contexts::PseudonymizationDomain;
use libpep::data::batch::{BatchError, Batchable, EncryptedBatch};
use libpep::data::traits::{
    Encryptable, Encrypted, HasStructure, Pseudonymizable, Rekeyable, Transcryptable,
};
use libpep::group::Ristretto255;
use libpep::keys::distribution::SessionKeyShares;
use libpep::keys::{KeyProvider, SessionKeys, SessionPublicKeys};
use paas_api::config::PAASConfig;
use paas_api::json_batch::JsonBatch;
use paas_api::paths::ApiPath;
use paas_api::status::SystemId;
use paas_api::transcrypt::PublicKeyOf;
use rand_core::{CryptoRng, Rng};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::HashMap;
use tracing::instrument;

#[derive(Debug, thiserror::Error)]
pub enum PseudonymServiceError {
    #[error(transparent)]
    TranscryptorError(#[from] TranscryptorError),
    #[error(transparent)]
    BatchError(#[from] BatchError),
    #[error("Invalid batch: {0}")]
    InvalidBatch(#[from] serde_json::Error),
    #[error("No auth found for system {0}")]
    MissingAuth(SystemId),
    #[error("No session found for system {0}")]
    MissingSession(SystemId),
    #[error("No session key share found for system {0}")]
    MissingSessionKeyShares(SystemId),
    #[error("PEP crypto client not initialized")]
    UninitializedClient,
    #[error("Transcryptor does not have session")]
    UninitializedTranscryptor,
    #[error("Inconsistent config received from {system}")]
    InconsistentConfig { system: SystemId },
}

#[derive(Clone)]
pub struct PseudonymService {
    pub(crate) config: PAASConfig,
    pub(crate) transcryptors: Vec<TranscryptorClient>,
    pep_crypto_client: Option<Client>,
}

#[instrument(skip_all, err, fields(size = ?batch))]
fn decode<T>(batch: &JsonBatch<T>) -> Result<EncryptedBatch<T>, serde_json::Error>
where
    T: Encrypted + HasStructure + DeserializeOwned,
    PublicKeyOf<T>: DeserializeOwned,
{
    batch.decode()
}

/// Pass data through all transcryptors in turn. If one of them does not know our session (any more), start
/// a new session with it and try again.
macro_rules! through_transcryptors {
    ($self:ident, $sessions_from:ident, |$transcryptor:ident, $from:ident, $to:ident| $data:ident = $call:expr) => {
        if $self.pep_crypto_client.is_none() {
            $self.init().await?;
        }
        for i in 0..$self.transcryptors.len() {
            let system_id = &$self.transcryptors[i].config.system_id;
            let $from = $sessions_from
                .get(system_id)
                .ok_or_else(|| PseudonymServiceError::MissingSession(system_id.clone()))?;

            let mut result = {
                let $transcryptor = &$self.transcryptors[i];
                let $to = $transcryptor
                    .session_id
                    .as_ref()
                    .ok_or(PseudonymServiceError::UninitializedTranscryptor)?;
                $call.await
            };
            if let Err(TranscryptorError::InvalidSession(_)) = result {
                $self.refresh_session(i).await?;
                let $transcryptor = &$self.transcryptors[i];
                let $to = $transcryptor
                    .session_id
                    .as_ref()
                    .ok_or(PseudonymServiceError::UninitializedTranscryptor)?;
                result = $call.await;
            }
            $data = result?;
        }
    };
}

pub type SessionKeySharess = HashMap<SystemId, SessionKeyShares>;

/// Convert encrypted pseudonyms into your own pseudonyms, using the [PseudonymService].
/// The service will communicate with the configured transcryptors, and wraps around a [Client] for cryptographic operations.
impl PseudonymService {
    /// Create a new PseudonymService with the given configuration.
    pub async fn new(
        config: PAASConfig,
        auths: SystemAuths,
    ) -> Result<Self, PseudonymServiceError> {
        let transcryptors =
            futures::future::try_join_all(config.transcryptors.iter().map(|c| async {
                let auth = auths
                    .get(&c.system_id)
                    .ok_or_else(|| PseudonymServiceError::MissingAuth(c.system_id.clone()))?;

                let mut client = TranscryptorClient::new(c.clone(), auth)
                    .await
                    .map_err(PseudonymServiceError::TranscryptorError)?;

                let reported_config = client
                    .check_config()
                    .await
                    .map_err(PseudonymServiceError::TranscryptorError)?;

                if reported_config != config {
                    return Err(PseudonymServiceError::InconsistentConfig {
                        system: c.system_id.clone(),
                    });
                }

                Ok(client)
            }))
            .await?;

        Ok(Self {
            config,
            transcryptors,
            pep_crypto_client: None,
        })
    }

    /// Create a new PseudonymService with the given configuration, allowing HTTP URLs.
    /// This should only be used for testing purposes.
    #[doc(hidden)]
    pub async fn new_allow_http(
        config: PAASConfig,
        auths: SystemAuths,
    ) -> Result<Self, PseudonymServiceError> {
        let transcryptors =
            futures::future::try_join_all(config.transcryptors.iter().map(|c| async {
                let auth = auths
                    .get(&c.system_id)
                    .ok_or_else(|| PseudonymServiceError::MissingAuth(c.system_id.clone()))?;

                let mut client = TranscryptorClient::new_allow_http(c.clone(), auth)
                    .await
                    .map_err(PseudonymServiceError::TranscryptorError)?;

                let reported_config = client
                    .check_config()
                    .await
                    .map_err(PseudonymServiceError::TranscryptorError)?;

                if reported_config != config {
                    return Err(PseudonymServiceError::InconsistentConfig {
                        system: c.system_id.clone(),
                    });
                }

                Ok(client)
            }))
            .await?;

        Ok(Self {
            config,
            transcryptors,
            pep_crypto_client: None,
        })
    }

    /// Restore a [PseudonymService] from a dumped state.
    pub async fn restore(
        config: PAASConfig,
        auths: SystemAuths,
        session_ids: EncryptionContexts,
        session_key_shares: SessionKeySharess,
        session_keys: SessionKeys,
    ) -> Result<Self, PseudonymServiceError> {
        let transcryptors =
            futures::future::try_join_all(config.transcryptors.iter().map(|c| async {
                let auth = auths
                    .get(&c.system_id)
                    .ok_or_else(|| PseudonymServiceError::MissingAuth(c.system_id.clone()))?;

                let session_id = session_ids
                    .get(&c.system_id)
                    .ok_or_else(|| PseudonymServiceError::MissingSession(c.system_id.clone()))?;

                let sks = session_key_shares.get(&c.system_id).ok_or_else(|| {
                    PseudonymServiceError::MissingSessionKeyShares(c.system_id.clone())
                })?;

                let mut client =
                    TranscryptorClient::restore(c.clone(), auth, session_id.clone(), *sks)
                        .await
                        .map_err(PseudonymServiceError::TranscryptorError)?;

                let reported_config = client
                    .check_config()
                    .await
                    .map_err(PseudonymServiceError::TranscryptorError)?;

                if reported_config != config {
                    return Err(PseudonymServiceError::InconsistentConfig {
                        system: c.system_id.clone(),
                    });
                }

                Ok(client)
            }))
            .await?;

        Ok(Self {
            config,
            transcryptors,
            pep_crypto_client: Some(Client::new(session_keys)),
        })
    }

    /// Dump the current state of the [PseudonymService].
    pub fn dump(
        &self,
    ) -> Result<(EncryptionContexts, SessionKeys, SessionKeySharess), PseudonymServiceError> {
        let session_ids = self.get_current_sessions();
        let session_keys = *self
            .pep_crypto_client
            .as_ref()
            .ok_or(PseudonymServiceError::UninitializedClient)?
            .keys();

        let mut session_key_shares = HashMap::new();
        for transcryptor in &self.transcryptors {
            if let Some(key_share) = transcryptor.sks.as_ref() {
                session_key_shares.insert(transcryptor.config.system_id.clone(), *key_share);
            }
        }

        Ok((session_ids?, session_keys, session_key_shares))
    }

    /// Check if the PEP crypto client is initialized.
    pub fn is_initialized(&self) -> bool {
        self.pep_crypto_client.is_some()
    }

    /// Start a new session with all configured transcryptors, and initialize a [Client] using the session keys.
    pub async fn init(&mut self) -> Result<(), PseudonymServiceError> {
        let mut sks = vec![];
        for transcryptor in &mut self.transcryptors {
            let (_session_id, key_share) = transcryptor
                .start_session()
                .await
                .map_err(PseudonymServiceError::TranscryptorError)?;
            sks.push(key_share);
        }

        self.pep_crypto_client = Some(Client::from_shares(self.config.blinded_global_keys, &sks));

        Ok(())
    }

    /// End all sessions
    pub async fn end(&mut self) -> Result<(), PseudonymServiceError> {
        futures::future::try_join_all(self.transcryptors.iter_mut().map(|client| async {
            client
                .end_session()
                .await
                .map_err(PseudonymServiceError::TranscryptorError)
        }))
        .await?;

        Ok(())
    }

    /// Refresh a transcryptor's session
    pub async fn refresh_session(
        &mut self,
        transcryptor_index: usize,
    ) -> Result<(), PseudonymServiceError> {
        let old_sks = self.transcryptors[transcryptor_index].sks;

        let (_, new_sks) = {
            let transcryptor = &mut self.transcryptors[transcryptor_index];
            transcryptor
                .start_session()
                .await
                .map_err(PseudonymServiceError::TranscryptorError)?
        };

        if let (Some(old_sks), Some(crypto_client)) = (old_sks, self.pep_crypto_client.as_mut()) {
            crypto_client.update_session_secret_keys(old_sks, new_sks);
        } else {
            self.init().await?;
        }

        Ok(())
    }

    /// Start new sessions with all transcryptors. Transcryptors end a session some time after its start, also
    /// when it is in use. Renewing sessions before that saves the first request afterwards three calls
    /// per transcryptor instead of one.
    ///
    /// If this fails or is cancelled halfway, the service remains usable.
    #[instrument(skip_all, err)]
    pub async fn renew_sessions(&mut self) -> Result<(), PseudonymServiceError> {
        if self.pep_crypto_client.is_none() {
            return self.init().await;
        }
        for i in 0..self.transcryptors.len() {
            self.refresh_session(i).await?;
        }
        Ok(())
    }

    /// The public keys of the current session. Whoever transcrypts something that was encrypted with
    /// [encrypt](Self::encrypt) needs them, so send them along. A batch contains its key already.
    pub fn public_keys(&self) -> Result<SessionPublicKeys, PseudonymServiceError> {
        Ok(self
            .pep_crypto_client
            .as_ref()
            .ok_or(PseudonymServiceError::UninitializedClient)?
            .keys()
            .public())
    }

    // TODO add a way to change the order of transcryptors, and add a way to add new transcryptors

    /// Transform an encrypted pseudonym into your own pseudonym.
    /// `public_key` is the key it is encrypted under: the [public key](Self::public_keys) of the sender.
    pub async fn pseudonymize<T>(
        &mut self,
        encrypted: &T,
        public_key: &PublicKeyOf<T>,
        sessions_from: &EncryptionContexts,
        domain_from: &PseudonymizationDomain,
        domain_to: &PseudonymizationDomain,
    ) -> Result<T, PseudonymServiceError>
    where
        T: Pseudonymizable + DeserializeOwned + Serialize + Clone + ApiPath,
        PublicKeyOf<T>: DeserializeOwned + Serialize,
    {
        let mut data = (encrypted.clone(), *public_key);
        through_transcryptors!(self, sessions_from, |transcryptor, from, to| data =
            transcryptor.pseudonymize(&data.0, &data.1, domain_from, domain_to, from, to));
        Ok(data.0)
    }

    /// Transform a batch of encrypted pseudonyms into your own pseudonyms.
    /// The batch is only decoded at the end: in between, its JSON is passed on as it is.
    /// Notice that the order of the pseudonyms in the input and output are NOT the same, to prevent linking.
    /// If you need to preserve the order, you should call the [pseudonymize](Self::pseudonymize) method for each pseudonym individually. (TODO: add a feature flag to preserve order)
    pub async fn pseudonymize_batch<T>(
        &mut self,
        encrypted: JsonBatch<T>,
        sessions_from: &EncryptionContexts,
        domain_from: &PseudonymizationDomain,
        domain_to: &PseudonymizationDomain,
    ) -> Result<EncryptedBatch<T>, PseudonymServiceError>
    where
        T: Pseudonymizable + HasStructure + DeserializeOwned + ApiPath,
        PublicKeyOf<T>: DeserializeOwned,
    {
        if encrypted.is_empty()? {
            return Ok(encrypted.decode()?);
        }
        let mut batch = encrypted;
        through_transcryptors!(self, sessions_from, |transcryptor, from, to| batch =
            transcryptor.pseudonymize_batch(
                batch.clone(),
                domain_from,
                domain_to,
                from,
                to
            ));
        Ok(decode(&batch)?)
    }

    /// Transform an encrypted data point encrypted in one session into a data point you can decrypt.
    /// `public_key` is the key it is encrypted under: the [public key](Self::public_keys) of the sender.
    pub async fn rekey<T>(
        &mut self,
        encrypted: &T,
        public_key: &PublicKeyOf<T>,
        sessions_from: &EncryptionContexts,
    ) -> Result<T, PseudonymServiceError>
    where
        T: Rekeyable + DeserializeOwned + Serialize + Clone + ApiPath,
        PublicKeyOf<T>: DeserializeOwned + Serialize,
    {
        let mut data = (encrypted.clone(), *public_key);
        through_transcryptors!(self, sessions_from, |transcryptor, from, to| data =
            transcryptor.rekey(&data.0, &data.1, from, to));
        Ok(data.0)
    }

    /// Transform a batch of encrypted data points encrypted in one session into data points you can decrypt.
    /// The batch is only decoded at the end: in between, its JSON is passed on as it is.
    /// Notice that the order of the data points in the input and output are NOT the same, to prevent linking.
    /// If you need to preserve the order, you should call the [rekey](Self::rekey) method for each data point individually. (TODO: add a feature flag to preserve order)
    pub async fn rekey_batch<T>(
        &mut self,
        encrypted: JsonBatch<T>,
        sessions_from: &EncryptionContexts,
    ) -> Result<EncryptedBatch<T>, PseudonymServiceError>
    where
        T: Rekeyable + HasStructure + DeserializeOwned + ApiPath,
        PublicKeyOf<T>: DeserializeOwned,
    {
        if encrypted.is_empty()? {
            return Ok(encrypted.decode()?);
        }
        let mut batch = encrypted;
        through_transcryptors!(self, sessions_from, |transcryptor, from, to| batch =
            transcryptor.rekey_batch(batch.clone(), from, to));
        Ok(decode(&batch)?)
    }

    /// Transform a single encrypted data item into data you can decrypt.
    /// `public_key` is the key it is encrypted under: the [public key](Self::public_keys) of the sender.
    pub async fn transcrypt<T>(
        &mut self,
        encrypted: &T,
        public_key: &PublicKeyOf<T>,
        sessions_from: &EncryptionContexts,
        domain_from: &PseudonymizationDomain,
        domain_to: &PseudonymizationDomain,
    ) -> Result<T, PseudonymServiceError>
    where
        T: Transcryptable + DeserializeOwned + Serialize + Clone + ApiPath,
        PublicKeyOf<T>: DeserializeOwned + Serialize,
    {
        let mut data = (encrypted.clone(), *public_key);
        through_transcryptors!(self, sessions_from, |transcryptor, from, to| data =
            transcryptor.transcrypt(&data.0, &data.1, domain_from, domain_to, from, to));
        Ok(data.0)
    }

    /// Transform a batch of encrypted data for different entities into data you can decrypt.
    /// The batch is only decoded at the end: in between, its JSON is passed on as it is.
    /// Notice that the order of the entities in the input and output are NOT the same, to prevent linking.
    pub async fn transcrypt_batch<T>(
        &mut self,
        encrypted: JsonBatch<T>,
        sessions_from: &EncryptionContexts,
        domain_from: &PseudonymizationDomain,
        domain_to: &PseudonymizationDomain,
    ) -> Result<EncryptedBatch<T>, PseudonymServiceError>
    where
        T: Transcryptable + HasStructure + DeserializeOwned + ApiPath,
        PublicKeyOf<T>: DeserializeOwned,
    {
        if encrypted.is_empty()? {
            return Ok(encrypted.decode()?);
        }
        let mut batch = encrypted;
        through_transcryptors!(self, sessions_from, |transcryptor, from, to| batch =
            transcryptor.transcrypt_batch(batch.clone(), domain_from, domain_to, from, to));
        Ok(decode(&batch)?)
    }

    /// Encrypt a message using the [Client]'s current session.
    pub fn encrypt<R: Rng + CryptoRng, E: Encryptable<Group = Ristretto255>>(
        &mut self,
        message: &E,
        rng: &mut R,
    ) -> Result<(E::EncryptedType, EncryptionContexts), PseudonymServiceError>
    where
        SessionKeys: KeyProvider<E::PublicKeyType>,
    {
        let pep_client = self
            .pep_crypto_client
            .as_ref()
            .ok_or(PseudonymServiceError::UninitializedClient)?;

        Ok((
            pep_client.encrypt(message, rng),
            self.get_current_sessions()?.clone(),
        ))
    }

    /// Batch encrypt a vec of message using the [Client]'s current session.
    #[instrument(skip_all, err, fields(count = message.len()))]
    pub fn encrypt_batch<R: Rng + CryptoRng, E: Batchable<Group = Ristretto255>>(
        &mut self,
        message: &[E],
        rng: &mut R,
    ) -> Result<(EncryptedBatch<E::EncryptedType>, EncryptionContexts), PseudonymServiceError>
    where
        E::EncryptedType: HasStructure,
        SessionKeys: KeyProvider<E::PublicKeyType>,
    {
        let pep_client = self
            .pep_crypto_client
            .as_ref()
            .ok_or(PseudonymServiceError::UninitializedClient)?;

        Ok((
            pep_client.encrypt_batch(message, rng)?,
            self.get_current_sessions()?.clone(),
        ))
    }

    pub fn get_current_sessions(&self) -> Result<EncryptionContexts, PseudonymServiceError> {
        let sessions = self
            .transcryptors
            .iter()
            .map(|t| {
                let session_id = t
                    .session_id
                    .clone()
                    .ok_or(PseudonymServiceError::UninitializedTranscryptor)?;

                Ok((t.config.system_id.clone(), session_id))
            })
            .collect::<Result<_, PseudonymServiceError>>()?;

        Ok(EncryptionContexts(sessions))
    }

    /// Decrypt an encrypted message using the [Client]'s current session.
    pub fn decrypt<E: Encrypted<Group = Ristretto255>>(
        &mut self,
        encrypted: &E,
    ) -> Result<E::UnencryptedType, PseudonymServiceError>
    where
        SessionKeys: KeyProvider<E::SecretKeyType>,
    {
        let pep_client = self
            .pep_crypto_client
            .as_ref()
            .ok_or(PseudonymServiceError::UninitializedClient)?;

        Ok(pep_client.decrypt(encrypted))
    }

    /// Batch decrypt a vec of encrypted messages using the [Client]'s current session.
    #[instrument(skip_all, err, fields(count = encrypted.len()))]
    pub fn decrypt_batch<E: Encrypted<Group = Ristretto255>>(
        &mut self,
        encrypted: &[E],
    ) -> Result<Vec<E::UnencryptedType>, PseudonymServiceError>
    where
        SessionKeys: KeyProvider<E::SecretKeyType>,
    {
        let pep_client = self
            .pep_crypto_client
            .as_ref()
            .ok_or(PseudonymServiceError::UninitializedClient)?;

        Ok(pep_client.decrypt_batch(encrypted)?)
    }
}
