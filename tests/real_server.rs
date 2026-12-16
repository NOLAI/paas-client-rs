//! The client with the handlers of the real server: two transcryptors, a sender and a receiver.

use actix_web::dev::Service;
use actix_web::{App, HttpServer, web};
use libpep::contexts::{EncryptionContext, PseudonymizationDomain};
use libpep::data::json::{EncryptedPepJsonValue, PepJsonBuilder, PepJsonValue};
use libpep::data::simple::{ElGamalEncryptable, EncryptedPseudonym, Pseudonym};
use libpep::factors::{Factor, PseudonymizationSecret, RekeyingSecret};
use libpep::keys::distribution::make_distributed_global_keys;
use libpep::transcryptor::DistributedTranscryptor;
use paas_api::config::{PAASConfig, TranscryptorConfig};
use paas_client::JsonBatch;
use paas_client::auth::{BearerTokenAuth, SystemAuths};
use paas_client::pseudonym_service::PseudonymService;
use paas_server::access_rules::{AccessRules, Permission};
use paas_server::application::{sessions::*, status::*, transcrypt::*};
use paas_server::auth::core::Authentication;
use paas_server::auth::token::{SimpleTokenValidator, User};
use paas_server::session_storage::SessionStorage;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::fmt::Error;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Sessions that a test can make expire.
#[derive(Clone, Default)]
struct Sessions(Arc<Mutex<HashSet<String>>>);

impl Sessions {
    fn expire_all(&self) {
        self.0.lock().unwrap().clear();
    }
}

impl SessionStorage for Sessions {
    fn start_session(&self, username: String) -> Result<String, Error> {
        let id = format!("{username}_{:x}", rand::random::<u64>());
        self.0.lock().unwrap().insert(id.clone());
        Ok(id)
    }
    fn end_session(&self, _: String, _: EncryptionContext) -> Result<(), Error> {
        Ok(())
    }
    fn get_sessions_for_user(&self, _: String) -> Result<Vec<EncryptionContext>, Error> {
        Ok(vec![])
    }
    fn session_exists(&self, _: String, session: EncryptionContext) -> Result<bool, Error> {
        Ok(match session {
            EncryptionContext::Specific(id) => self.0.lock().unwrap().contains(&id),
            _ => false,
        })
    }
    fn is_healthy(&self) -> Result<(), Error> {
        Ok(())
    }
    fn clone_box(&self) -> Box<dyn SessionStorage> {
        Box::new(self.clone())
    }
}

struct Setup {
    config: PAASConfig,
    sessions: Sessions,
    calls: Arc<AtomicUsize>,
    transcryptors: Vec<DistributedTranscryptor>,
}

fn domains() -> (PseudonymizationDomain, PseudonymizationDomain) {
    ("domain-a".into(), "domain-b".into())
}

impl Setup {
    async fn new() -> Self {
        let (global_public_keys, blinded_global_keys, factors) =
            make_distributed_global_keys(2, &mut rand::rng());
        let listeners: Vec<_> = (0..2)
            .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let config = PAASConfig {
            blinded_global_keys,
            global_public_keys,
            transcryptors: listeners
                .iter()
                .enumerate()
                .map(|(i, listener)| TranscryptorConfig {
                    system_id: format!("t{i}"),
                    url: format!("http://{}", listener.local_addr().unwrap())
                        .parse()
                        .unwrap(),
                })
                .collect(),
        };
        let sessions = Sessions::default();
        let calls = Arc::new(AtomicUsize::new(0));
        let mut transcryptors = Vec::new();
        for ((i, listener), factor) in listeners.into_iter().enumerate().zip(factors) {
            let transcryptor = DistributedTranscryptor::new(
                PseudonymizationSecret::from(format!("pseudonymization {i}").into_bytes()),
                RekeyingSecret::from(format!("rekeying {i}").into_bytes()),
                factor,
            );
            transcryptors.push(transcryptor.clone());
            let (a, b) = domains();
            let rules = AccessRules {
                allow: vec![Permission {
                    usergroups: vec!["group".into()],
                    start: None,
                    end: None,
                    from: vec![a],
                    to: vec![b],
                }],
            };
            let auth = Authentication::new(SimpleTokenValidator::new(vec![User::new(
                "user",
                vec!["group"],
                vec!["token"],
            )]));
            let storage: Box<dyn SessionStorage> = Box::new(sessions.clone());
            let (config, calls) = (config.clone(), calls.clone());
            let server = HttpServer::new(move || {
                let calls = calls.clone();
                App::new()
                    .app_data(web::Data::new(format!("t{i}")))
                    .app_data(web::Data::new(storage.clone()))
                    .app_data(web::Data::new(rules.clone()))
                    .app_data(web::Data::new(transcryptor.clone()))
                    .app_data(web::Data::new(config.clone()))
                    .wrap_fn(move |request, service| {
                        calls.fetch_add(1, Ordering::SeqCst);
                        service.call(request)
                    })
                    .route("/status", web::get().to(status))
                    .service(
                        web::scope("")
                            .wrap(auth.clone())
                            .route(
                                "/config",
                                web::get().to(paas_server::application::status::config),
                            )
                            .route("/sessions/start", web::post().to(start_session))
                            .route(
                                "/pseudonymize/pseudonym",
                                web::post().to(pseudonymize::<EncryptedPseudonym>),
                            )
                            .route(
                                "/transcrypt_batch/json",
                                web::post().to(transcrypt_batch::<EncryptedPepJsonValue>),
                            ),
                    )
            })
            .workers(1)
            .listen(listener)
            .unwrap()
            .run();
            actix_web::rt::spawn(server);
        }
        Self {
            config,
            sessions,
            calls,
            transcryptors,
        }
    }

    async fn client(&self) -> PseudonymService {
        let auths = SystemAuths::from_auths(HashMap::from(
            ["t0", "t1"].map(|id| (id.to_owned(), BearerTokenAuth::new("token".to_owned()))),
        ));
        let mut service = PseudonymService::new_allow_http(self.config.clone(), auths)
            .await
            .unwrap();
        service.init().await.unwrap();
        service
    }

    /// The pseudonym in domain b of a pseudonym in domain a, computed from the factors.
    fn expected(&self, pseudonym: &Pseudonym) -> String {
        let ((a, b), session) = (domains(), EncryptionContext::from("any"));
        self.transcryptors
            .iter()
            .fold(*pseudonym.value(), |point, t| {
                t.pseudonymization_info(&a, &b, &session, &session)
                    .s
                    .scalar()
                    * point
            })
            .to_hex()
    }

    /// Send a batch from one client to another, and check what arrives. Returns the number of calls.
    async fn exchange(&self, from: &mut PseudonymService, to: &mut PseudonymService) -> usize {
        let rng = &mut rand::rng();
        let pseudonyms: Vec<Pseudonym> = (0..5).map(|_| Pseudonym::random(rng)).collect();
        let records: Vec<PepJsonValue> = pseudonyms
            .iter()
            .enumerate()
            .map(|(n, p)| {
                PepJsonBuilder::from_json(&json!({ "n": n }), &[])
                    .unwrap()
                    .pseudonym_hex("id", &p.to_hex())
                    .unwrap()
                    .build()
            })
            .collect();
        let (batch, sessions) = from.encrypt_batch(&records, rng).unwrap();
        let (a, b) = domains();
        self.calls.store(0, Ordering::SeqCst);
        let batch = to
            .transcrypt_batch(JsonBatch::encode(&batch).unwrap(), &sessions, &a, &b)
            .await
            .unwrap();
        let calls = self.calls.load(Ordering::SeqCst);

        assert_eq!(*batch.public_key(), to.public_keys().unwrap());
        let mut received: Vec<_> = to
            .decrypt_batch(&batch)
            .unwrap()
            .iter()
            .map(|record| record.to_value().unwrap())
            .map(|v| {
                (
                    v["n"].as_u64().unwrap(),
                    v["id"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        received.sort();
        let expected: Vec<_> = (0..)
            .zip(pseudonyms.iter().map(|p| self.expected(p)))
            .collect();
        assert_eq!(received, expected);
        calls
    }
}

#[actix_web::test]
async fn pseudonymizes_a_single_pseudonym() {
    let setup = Setup::new().await;
    let (mut from, mut to) = (setup.client().await, setup.client().await);
    let pseudonym = Pseudonym::random(&mut rand::rng());
    let (encrypted, sessions) = from.encrypt(&pseudonym, &mut rand::rng()).unwrap();
    let public_key = from.public_keys().unwrap().pseudonym;
    let (a, b) = domains();
    let result = to
        .pseudonymize(&encrypted, &public_key, &sessions, &a, &b)
        .await
        .unwrap();
    assert_eq!(
        to.decrypt(&result).unwrap().to_hex(),
        setup.expected(&pseudonym)
    );
}

#[actix_web::test]
async fn recovers_from_expired_sessions() {
    let setup = Setup::new().await;
    let (mut from, mut to) = (setup.client().await, setup.client().await);
    assert_eq!(setup.exchange(&mut from, &mut to).await, 2);
    setup.sessions.expire_all();
    // For both transcryptors: the refused request, a new session, and the request again.
    assert_eq!(setup.exchange(&mut from, &mut to).await, 6);
    assert_eq!(setup.exchange(&mut from, &mut to).await, 2);
}

#[actix_web::test]
async fn renewed_sessions_need_no_retry() {
    let setup = Setup::new().await;
    let (mut from, mut to) = (setup.client().await, setup.client().await);
    let before = to.get_current_sessions().unwrap();
    setup.sessions.expire_all();
    to.renew_sessions().await.unwrap();
    assert_ne!(to.get_current_sessions().unwrap(), before);
    assert_eq!(setup.exchange(&mut from, &mut to).await, 2);

    // Data of a sender that renewed its sessions, and data it encrypted before that.
    let pseudonym = Pseudonym::random(&mut rand::rng());
    let (encrypted, sessions) = from.encrypt(&pseudonym, &mut rand::rng()).unwrap();
    let public_key = from.public_keys().unwrap().pseudonym;
    from.renew_sessions().await.unwrap();
    assert_eq!(setup.exchange(&mut from, &mut to).await, 2);
    let (a, b) = domains();
    let result = to
        .pseudonymize(&encrypted, &public_key, &sessions, &a, &b)
        .await
        .unwrap();
    assert_eq!(
        to.decrypt(&result).unwrap().to_hex(),
        setup.expected(&pseudonym)
    );
}

#[actix_web::test]
async fn an_empty_batch_needs_no_calls() {
    let setup = Setup::new().await;
    let (mut from, mut to) = (setup.client().await, setup.client().await);
    let (batch, sessions) = from
        .encrypt_batch::<_, PepJsonValue>(&[], &mut rand::rng())
        .unwrap();
    let (a, b) = domains();
    setup.calls.store(0, Ordering::SeqCst);
    let result = to
        .transcrypt_batch(JsonBatch::encode(&batch).unwrap(), &sessions, &a, &b)
        .await
        .unwrap();
    assert!(result.is_empty());
    assert_eq!(setup.calls.load(Ordering::SeqCst), 0);
}
