# PAAS client (rust)
[![Crates.io](https://img.shields.io/crates/v/paas-client.svg)](https://crates.io/crates/paas-client)
[![Downloads](https://img.shields.io/crates/d/paas-client.svg)](https://crates.io/crates/paas-client)
[![License](https://img.shields.io/crates/l/paas-client.svg)](https://crates.io/crates/paas-client)
[![Documentation](https://docs.rs/paas-client/badge.svg)](https://docs.rs/paas-client)
[![Dependencies](https://deps.rs/repo/github/NOLAI/paas-client-rs/status.svg)](https://deps.rs/repo/github/NOLAI/paas-client-rs)

This project contains the Rust client implementation for PAAS, the PEP Authorisation API Service (or _Pseudonymization as a Service_).
It implements interaction with multiple [PAAS servers](https://github.com/NOLAI/paas-server) using the [PAAS API](https://github.com/NOLAI/paas-api).

PAAS forms a REST API around [`libpep`](https://github.com/NOLAI/libpep) for homomorphic pseudonymization.
Using multiple PAAS transcryptors, it is possible to blindly convert encrypted pseudonyms, encrypted by clients, into different encrypted pseudonyms for different clients, in a distributed manner.
As long as 1 transcryptor is not compromised, the pseudonymization is secure, meaning that nobody can link pseudonyms of different clients together.

Each transcryptor is able to enforce access control policies, such as only allowing pseudonymization for certain domains or contexts.
This way, using PAAS, you can enforce central monitoring and control over unlinkable data processing in different domains or contexts.

## Installation
Install with
```bash
cargo install paas-client
```

In addition to the library, a binary `paascli` is available to interact with the PAAS server.
For example run the following command to pseudonymize an encrypted pseudonym from domain1 to domain2:
```bash
paascli --config config.json --tokens tokens.json --state state.json pseudonymize <encrypted pseudonym> <sessions> domain1 domain2 <public key>
```
`paascli encrypt` prints these values for a pseudonym. The public key is that of the sender; since version 0.16, transcryptors need it.

## Usage
```rust,ignore
let auths = SystemAuths::from_auths(HashMap::from([
    ("test_system_1".to_string(), BearerTokenAuth::new("test_token_1".to_string())),
    ("test_system_2".to_string(), BearerTokenAuth::new("test_token_2".to_string())),
]));
let mut service = PseudonymService::new(config, auths).await?;
service.init().await?;

// The sender encrypts a batch. It contains the public key it is encrypted under.
let (batch, sessions) = service.encrypt_batch(&records, &mut rand::rng())?;

// The receiver has it transcrypted to its own domain and session, and decrypts it.
let batch = service.transcrypt_batch(JsonBatch::encode(&batch)?, &sessions, &domain_from, &domain_to).await?;
let records = service.decrypt_batch(&batch)?;

// For a single item, send the public key of the sender along.
let (encrypted, sessions) = service.encrypt(&pseudonym, &mut rand::rng())?;
let public_key = service.public_keys()?.pseudonym;
let pseudonym = service.pseudonymize(&encrypted, &public_key, &sessions, &domain_from, &domain_to).await?;
```

Transcryptors end a session some time after its start (an hour by default), also when it is in use. The service then starts a new one and tries again. A long-running application can avoid that delay by calling `renew_sessions` in time.

