// Copyright 2023 The Briolette Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use briolette_crypto::v0;
use briolette_proto::briolette::clerk::clerk_client::ClerkClient;
use briolette_proto::briolette::clerk::{
    EpochRequest, EpochUpdate, EpochVerify, GetTicketsRequest, TicketRequest, TicketRequests,
    ExtendedEpochData,
};
use briolette_proto::briolette::mint::mint_client::MintClient;
use briolette_proto::briolette::mint::GetTokensRequest;
use briolette_proto::briolette::registrar::registrar_client::RegistrarClient;
use briolette_proto::briolette::registrar::{
    Algorithm, ChallengeResponse, ChallengesRequest, CredentialRequest, HardwareId,
    RegisterRequest, RejoinRequest, SecurityLevel, Signature as RegistrarSignature,
};
use briolette_proto::briolette::token;
use briolette_proto::briolette::token::TokenTransfer;
use briolette_proto::briolette::token::TokenVerify;
use briolette_proto::briolette::validate::validate_client::ValidateClient;
use briolette_proto::briolette::validate::ValidateTokensRequest;
use briolette_proto::briolette::Version;
use briolette_proto::vec_utils;
use briolette_proto::BrioletteClientHelper;
use chrono::Utc;

use log::*;
use briolette_proto::group_bitfield;
use rand::seq::SliceRandom;

use async_trait::async_trait;
use http::uri::Uri;
use prost::Message;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha256::digest;
use std::convert::From;
use std::path::Path;

// This is prototype code so we are going full async. As seen in the testing,
// much of the logic is synchronous. Later, we'll come back through and extract
// the business logic such that async can be optional based on the Wallet
// implementation.
#[async_trait]
pub trait Wallet: Clone + Serialize + DeserializeOwned + Send {
    /// Generates a public/private keypair.
    fn initialize_keys(&mut self, hw_id: &[u8]) -> bool;
    /// Acquires a credential for the public key from the issuer which is
    /// underlying impl specific.
    /// Returns true on success.
    /// Returns false on failure or if |initialize_keys| has not been called.
    async fn initialize_credential(&mut self) -> bool;
    /// Moves the wallet out of a closed NAC group into an open one. The
    /// wallet answers the double-spend challenges on every group it has been
    /// in, each of which must carry proof of a double spend.
    /// Returns true on success.
    async fn rejoin(&mut self) -> bool;
    /// Retrieve the latest epoch data
    async fn synchronize(&mut self) -> bool;
    fn gossip_synchronize(&mut self, epoch_update: &EpochUpdate) -> bool;
    // get_tickets refills the stored transaction tickets.
    // It does so by generating randomized credentials and getting them
    // signed by the ticket authority.
    async fn get_tickets(&mut self, count: u32) -> bool;
    // Verifies a ticket received from the server or provided by a peer against the stored
    // ticket authority. A ticket is an encoded randomized credential and a credential signature.
    // This is trivial on token::TicketVerify trait.
    // fn verify_ticket(&self, timestamp: u64, ticket: &Vec<u8>) -> bool;

    // This verifies unheld tokens, not in-wallet tokens which are always verified.
    // TODO: Add a validation helper.
    // TODO: Move the Receiver proto handling in here.
    fn verify_tokens(&self, tokens: &Vec<token::Token>) -> bool;

    // "Withdraws" money from the mint.
    async fn withdraw(&mut self, amount: u32) -> bool;

    // Presently this method will transfer |amount| tokens to
    // |recipient| and then hold them for tranmission.
    // |recipient| is a serialized ticket token.
    fn transfer(&mut self, amount: u32, recipient: Vec<u8>) -> bool;

    // Validate currently held tokens. Later this will enable recovery, but for
    // now it assures they are legitimate.
    async fn validate(&self) -> bool;
    // Validates tokens which are not held.
    async fn validate_tokens(&self, tokens: &Vec<token::Token>) -> bool;
}

#[derive(Debug, PartialEq, Clone, Default, Serialize, Deserialize)]
pub struct Credential {
    #[serde(with = "http_serde::uri")]
    issuer_uri: Uri,
    public_key: Vec<u8>,
    secret_key: Vec<u8>,
    group_public_key: Option<Vec<u8>>,
    credential: Option<Vec<u8>>,
    // Issuing cred signature.
    credential_signature: Option<Vec<u8>>,
}

#[derive(Debug, PartialEq, Clone, Default, Serialize, Deserialize)]
pub struct Epoch {
    #[serde(skip)]
    pub epoch_update: Option<EpochUpdate>,
    eu_serialized: Vec<u8>,
    pub epoch: u64,
    group_bitfield: Vec<u8>,
    ttc_group_public_keys: Vec<Vec<u8>>,
    epoch_signing_keys: Vec<Vec<u8>>,
    // The ticket classes (lifetime, mint keys) and the treasuries' groups.
    // Mint keys are kept as (key, until), as in token::TrustedKey.
    #[serde(default)]
    ticket_classes: Vec<(u32, Vec<(Vec<u8>, u64)>)>,
    #[serde(default)]
    treasury_group_public_keys: Vec<Vec<u8>>,
    mint_signing_keys: Vec<(Vec<u8>, u64)>,
    // The NAC groups whose members may request tickets, each with the
    // lifetime of its tickets. A wallet whose group isn't listed rejoins.
    #[serde(default)]
    group_policies: Vec<(Vec<u8>, u32)>,
    // The hash of the trust bundle in force, and the last MAX_BUNDLES
    // bundles the wallet has held (encoded, oldest first), so an update
    // that leaves out a bundle the wallet holds can still be taken.
    #[serde(default)]
    bundle_hash: Vec<u8>,
    #[serde(default)]
    bundles: Vec<Vec<u8>>,
}

/// How many trust bundles a wallet keeps.
const MAX_BUNDLES: usize = 8;

/// Mint keys as the wallet keeps them: (key, until).
fn kept_keys(keys: &[token::TrustedKey]) -> Vec<(Vec<u8>, u64)> {
    keys.iter().map(|k| (k.key.clone(), k.until)).collect()
}

/// Mint keys the wallet keeps, as token::TrustedKey.
fn trusted_keys(keys: &[(Vec<u8>, u64)]) -> Vec<token::TrustedKey> {
    keys.iter()
        .map(|(key, until)| token::TrustedKey {
            key: key.clone(),
            until: *until,
        })
        .collect()
}

/// The entry for a ticket the clerk issued for `asked`, if the wallet can
/// take it: a valid ticket token issued to the credential and group asked
/// for, starting in `epoch`, with the `lifetime` of the wallet's NAC group.
/// A ticket with another lifetime than its group's would single the wallet
/// out, and only the wallet can see that.
fn issued_ticket(
    ticket: &token::Token,
    asked: &TicketRequest,
    epoch: u64,
    lifetime: Option<u32>,
    trust: &token::TicketTrust,
    ttc_group: &Vec<u8>,
) -> Result<TicketEntry, String> {
    let holder = ticket
        .verify_ticket(
            &trust.classes,
            &trust.treasury_group_public_keys,
            std::slice::from_ref(ttc_group),
        )
        .map_err(|e| format!("an invalid ticket: {e:?}"))?;
    let data = ticket.descriptor.as_ref().and_then(|d| d.ticket()).unwrap();
    if holder != asked.credential || data.group_number != asked.group_number || data.created_on != epoch {
        return Err("a ticket that wasn't requested".to_string());
    }
    if lifetime != Some(data.lifetime) {
        return Err(format!(
            "a ticket with lifetime {} for a group whose tickets have {:?}",
            data.lifetime, lifetime
        ));
    }
    Ok(TicketEntry {
        ticket: ticket.encode_to_vec(),
        credential: holder,
        group_number: data.group_number,
        created_on: data.created_on,
        lifetime: data.lifetime,
    })
}

impl Epoch {
    /// The ticket lifetime for members of a NAC group, from the bundle in
    /// force.
    fn ticket_lifetime(&self, nac_group_public_key: &[u8]) -> Option<u32> {
        self.group_policies
            .iter()
            .find(|(group, _)| group == nac_group_public_key)
            .map(|(_, lifetime)| *lifetime)
    }

    /// The held trust bundle with hash `hash`, if any.
    fn held_bundle(&self, hash: &[u8]) -> Option<ExtendedEpochData> {
        self.bundles
            .iter()
            .filter_map(|b| ExtendedEpochData::decode(b.as_slice()).ok())
            .find(|b| b.hash() == hash)
    }

    /// Makes `bundle` the one in force, and keeps it among the last
    /// MAX_BUNDLES held.
    fn take_bundle(&mut self, bundle: &ExtendedEpochData) {
        // TODO: Unify naming of *signing keys
        self.ttc_group_public_keys = bundle.ttc_group_public_keys.clone();
        self.epoch_signing_keys = bundle.epoch_signing_keys.clone();
        self.ticket_classes = bundle
            .ticket_classes
            .iter()
            .map(|c| (c.lifetime, kept_keys(&c.mint_keys)))
            .collect();
        self.treasury_group_public_keys = bundle.treasury_group_public_keys.clone();
        self.mint_signing_keys = kept_keys(&bundle.mint_signing_keys);
        self.group_policies = bundle
            .group_policies
            .iter()
            .map(|p| (p.nac_group_public_key.clone(), p.ticket_lifetime))
            .collect();
        self.bundle_hash = bundle.hash();
        let encoded = bundle.encode_to_vec();
        self.bundles.retain(|b| *b != encoded);
        self.bundles.push(encoded);
        if self.bundles.len() > MAX_BUNDLES {
            self.bundles.remove(0);
        }
    }

    /// What the epoch trusts for ticket tokens.
    pub fn ticket_trust(&self) -> token::TicketTrust {
        token::TicketTrust {
            classes: self
                .ticket_classes
                .iter()
                .map(|(lifetime, mint_keys)| token::TicketClass {
                    lifetime: *lifetime,
                    mint_keys: trusted_keys(mint_keys),
                })
                .collect(),
            treasury_group_public_keys: self.treasury_group_public_keys.clone(),
        }
    }

    /// The coin mint keys the epoch trusts.
    pub fn mint_keys(&self) -> Vec<token::TrustedKey> {
        trusted_keys(&self.mint_signing_keys)
    }
}

#[derive(Debug, PartialEq, Clone, Default, Serialize, Deserialize)]
pub struct WalletData {
    id: Vec<u8>,
    hw_id: Vec<u8>,
    // Network Access Credential
    // Allows interaction with network services.
    // The issuer reflects the vendor group the wallet is in.
    // This credential allows the server to enforce singular limits without long-term linkability
    // as well as enforce "hardware" specific policies, such as ticket expirations.
    // The ticket issuance server will expect a request signed by this credential (randomized) over
    // a list of randomized transfer credentials to enable group association and revocability
    // while supporting transactional privacy. (E.g., the operator may be able to tell if A->B is a
    // self-transfer, but no other entities will know. Additionally, if the operator allows
    // overlapping ticket expiration, then even then it will only know if the transfer was to the
    // same hw family)
    // (N.b., ticket expirations provide a means for currency recovery if a wallet is lost.)
    network_credential: Credential,
    // Token Transfer Credential
    // Allows exchange of currency.
    // The issuer reflects only the timing of issuance.
    // (e.g., most operators will have at least two issuers active to enable rotations.)
    transfer_credential: Credential,
    // Ticket server URI e.g., "http://[::1]:50052"
    #[serde(with = "http_serde::uri")]
    clerk_uri: Uri,
    // Ticket server URI e.g., "http://[::1]:50053"
    #[serde(with = "http_serde::uri")]
    mint_uri: Uri,
    // Validate server URI e.g., "http://[::1]:50055"
    #[serde(with = "http_serde::uri")]
    validate_uri: Uri,
    // Epoch data
    pub epoch: Epoch,
    // Tickets
    pub tickets: Vec<TicketEntry>,
    // Tokens
    // TODO: create proper accessors
    pub tokens: Vec<TokenEntry>,
    // Tokens ready to be sent
    pub pending_tokens: Vec<Vec<u8>>,
    // The NAC groups the wallet has been in, oldest first. On rejoining, it
    // answers the double-spend challenges on all of them.
    #[serde(default)]
    nac_group_history: Vec<Vec<u8>>,
}

#[derive(Debug, PartialEq, Clone, Default, Serialize, Deserialize)]
pub struct TicketEntry {
    // The ticket token.
    ticket: Vec<u8>,
    // The credential it was issued to.
    credential: Vec<u8>,
    group_number: u32,
    created_on: u64,
    lifetime: u32,
}

#[derive(Debug, PartialEq, Clone, Default, Serialize, Deserialize)]
pub struct TokenEntry {
    pub token: Vec<u8>, // most minimal Token.
    credential: Vec<u8>,
    whole_value: i32,
    fractional_value: i32,
    value_code: i32,
    // TODO add mint pk to demo different token authority for same value code.
}

impl From<token::Token> for TokenEntry {
    fn from(item: token::Token) -> Self {
        let history: &token::History;
        if item.history.len() == 0 {
            // Grab from token base
            history = item.base.as_ref().unwrap();
        } else {
            history = item.history.last().unwrap();
        }
        // The holder of the ticket the coin was last transferred to.
        let credential: Vec<u8> = history
            .transfer
            .as_ref()
            .and_then(|t| t.recipient_ticket())
            .and_then(|id| item.linked_token(id))
            .and_then(|ticket| ticket.ticket_holder())
            .cloned()
            .unwrap_or_default();
        let value = item
            .effective_amount()
            .unwrap_or_else(|| item.descriptor.as_ref().unwrap().value().cloned().unwrap());
        Self {
            token: item.encode_to_vec(),
            credential,
            whole_value: value.whole,
            fractional_value: value.fractional,
            value_code: value.code,
        }
    }
}

impl From<TicketEntry> for token::Token {
    fn from(item: TicketEntry) -> Self {
        token::Token::decode(item.ticket.as_slice()).unwrap()
    }
}

impl From<TokenEntry> for token::Token {
    fn from(item: TokenEntry) -> Self {
        token::Token::decode(item.token.as_slice()).unwrap()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct WalletDataError<'a>(&'a str);
impl std::error::Error for WalletDataError<'_> {}
impl std::fmt::Display for WalletDataError<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WalletDataError {}", self.0)
    }
}

/// The registrar's attestation for a wallet without hardware attestation.
fn no_attestation() -> RegistrarSignature {
    RegistrarSignature {
        algorithm: Algorithm::None.into(),
        signature: vec![],
        public_key: vec![],
    }
}

impl WalletData {
    /// The hardware identity the wallet registers with.
    fn hardware_id(&self) -> HardwareId {
        HardwareId {
            vendor_id: 1,
            software_id: 0,
            hardware_id: 1,
            hw_id: self.hw_id.clone(),
            security: SecurityLevel::Low.into(),
        }
    }

    /// Whether `ticket`'s group is revoked in the wallet's current epoch.
    pub fn ticket_group_revoked(&self, ticket: &token::Token) -> bool {
        ticket
            .descriptor
            .as_ref()
            .and_then(|d| d.ticket())
            .is_some_and(|t| group_bitfield::is_revoked(&self.epoch.group_bitfield, t.group_number))
    }

    /// Whether any of `tokens` comes from a payer whose ticket group is
    /// revoked. Proposed tokens (`transferred` false) are still held by the
    /// payer; transferred tokens' latest transfer was signed by the payer.
    pub fn payer_ticket_revoked(&self, tokens: &[token::Token], transferred: bool) -> bool {
        tokens.iter().any(|t| {
            let payer = if transferred {
                t.sender_ticket()
            } else {
                t.holder_ticket()
            };
            payer.is_some_and(|ticket| self.ticket_group_revoked(ticket))
        })
    }

    pub fn new(
        issuer_uri_s: String,
        clerk_uri_s: String,
        mint_uri_s: String,
        validate_uri_s: String,
    ) -> Result<Self, WalletDataError<'static>> {
        let issuer_uri: Uri = issuer_uri_s
            .parse()
            .map_err(|_| WalletDataError("cannot parse Uri"))?;
        let clerk_uri: Uri = clerk_uri_s
            .parse()
            .map_err(|_| WalletDataError("cannot parse Uri"))?;
        let mint_uri: Uri = mint_uri_s
            .parse()
            .map_err(|_| WalletDataError("cannot parse Uri"))?;
        let validate_uri: Uri = validate_uri_s
            .parse()
            .map_err(|_| WalletDataError("cannot parse Uri"))?;
        Ok(WalletData {
            clerk_uri,
            mint_uri,
            validate_uri,
            network_credential: Credential {
                issuer_uri: issuer_uri.clone(),
                ..Default::default()
            },
            transfer_credential: Credential {
                issuer_uri,
                ..Default::default()
            },
            ..Default::default()
        })
    }

    pub fn load(wallet_file: &Path) -> Result<Self, WalletDataError> {
        let maybe_data = std::fs::read(wallet_file);
        if let Ok(data) = maybe_data {
            let result = serde_json::from_slice(&data);
            if let Ok(wallet) = result {
                Ok(wallet)
            } else {
                Err(WalletDataError("cannot parse file"))
            }
        } else {
            Err(WalletDataError("cannot load from file"))
        }
    }

    pub fn store(&self, wallet_file: &Path) -> bool {
        let serialized = serde_json::to_vec(&self);
        if let Ok(data) = serialized {
            let res = briolette_proto::write_secret_file(wallet_file, &data);
            if let Err(_err) = res {
                return false;
            }
            return true;
        }
        return false;
    }
}

#[async_trait]
impl Wallet for WalletData {
    fn initialize_keys(&mut self, id: &[u8]) -> bool {
        self.id = Vec::from(id);
        self.hw_id = digest(id).into_bytes();
        let mut ret = v0::generate_wallet_keypair(
            &self.hw_id,
            &mut self.transfer_credential.secret_key,
            &mut self.transfer_credential.public_key,
        );
        if ret == false {
            return ret;
        }
        ret = v0::generate_wallet_keypair(
            &self.transfer_credential.public_key,
            &mut self.network_credential.secret_key,
            &mut self.network_credential.public_key,
        );
        return ret;
    }

    async fn initialize_credential(&mut self) -> bool {
        if self.transfer_credential.secret_key.len() == 0
            || self.network_credential.secret_key.len() == 0
        {
            eprintln!("initialize_keys() must be called before initialize_credential");
            return false;
        }
        let request = tonic::Request::new(RegisterRequest {
            version: Version::Current.into(),
            hwid: Some(self.hardware_id()),
            hwid_signature: Some(no_attestation()),
            network_credential: Some(CredentialRequest {
                public_key: self.network_credential.public_key.clone(),
            }),
            transfer_credential: Some(CredentialRequest {
                public_key: self.transfer_credential.public_key.clone(),
            }),
        });
        match RegistrarClient::multiconnect(&self.network_credential.issuer_uri).await {
            Ok(mut client) => {
                let response = client.register_call(request).await;
                //println!("RESPONSE={:?}", response);
                let msg;
                match response {
                    Ok(reply) => msg = reply.into_inner(),
                    Err(_) => return false,
                }
                if let Some(cred) = msg.network_credential {
                    self.network_credential.credential = Some(cred.credential);
                    self.network_credential.credential_signature = Some(cred.credential_signature);
                    self.nac_group_history.push(cred.group_public_key.clone());
                    self.network_credential.group_public_key = Some(cred.group_public_key);
                }
                if let Some(cred) = msg.transfer_credential {
                    self.transfer_credential.credential = Some(cred.credential);
                    self.transfer_credential.credential_signature = Some(cred.credential_signature);
                    self.transfer_credential.group_public_key = Some(cred.group_public_key);
                }
                return true;
            }
            Err(e) => {
                eprintln!("could not connect to registrar: {:?}", e);
            }
        }
        return false;
    }

    async fn rejoin(&mut self) -> bool {
        let Some(ttc_credential) = self.transfer_credential.credential.clone() else {
            eprintln!("wallet must have valid credentials first.");
            return false;
        };
        let mut client = match RegistrarClient::multiconnect(&self.network_credential.issuer_uri).await {
            Ok(client) => client,
            Err(e) => {
                eprintln!("could not connect to registrar: {:?}", e);
                return false;
            }
        };
        let request = ChallengesRequest {
            nac_group_public_keys: self.nac_group_history.clone(),
        };
        let challenges = match client.challenges_call(request).await {
            Ok(reply) => reply.into_inner().challenges,
            Err(status) => {
                eprintln!("could not fetch double-spend challenges: {:?}", status);
                return false;
            }
        };
        // An answer reveals the wallet's TTC pseudonym under the challenge's
        // basename, so the wallet answers only if every challenge proves a
        // double spend under its basename.
        let unproven = challenges.iter().any(|c| {
            !c.is_proven(
                &self.epoch.ttc_group_public_keys,
                &self.epoch.mint_keys(),
                &self.epoch.ticket_trust(),
            )
        });
        if unproven {
            error!("refusing to answer a double-spend challenge without proof");
            return false;
        }

        // A new NAC key, made from the TTC public key as at registration, and
        // signatures under the registered TTC credential over its public key.
        let (mut nac_secret_key, mut nac_public_key) = (vec![], vec![]);
        if !v0::generate_wallet_keypair(
            &self.transfer_credential.public_key,
            &mut nac_secret_key,
            &mut nac_public_key,
        ) {
            return false;
        }
        let ttc_secret_key = &self.transfer_credential.secret_key;
        let sign = |basename: Option<Vec<u8>>| {
            let mut signature = vec![];
            v0::sign(&nac_public_key, &ttc_credential, ttc_secret_key, &basename, false, &mut signature)
                .then_some(signature)
        };
        let Some(ttc_signature) = sign(None) else {
            return false;
        };
        let Some(challenge_responses) = challenges
            .iter()
            .map(|c| {
                sign(Some(c.basename.clone())).map(|signature| ChallengeResponse {
                    basename: c.basename.clone(),
                    signature,
                })
            })
            .collect::<Option<Vec<_>>>()
        else {
            return false;
        };
        let request = RejoinRequest {
            version: Version::Current.into(),
            hwid: Some(self.hardware_id()),
            hwid_signature: Some(no_attestation()),
            network_credential: Some(CredentialRequest {
                public_key: nac_public_key.clone(),
            }),
            ttc_signature,
            challenge_responses,
            transfer_credential: Some(CredentialRequest {
                public_key: self.transfer_credential.public_key.clone(),
            }),
        };
        let credential = match client.rejoin_call(request).await {
            Ok(reply) => reply.into_inner().network_credential,
            Err(status) => {
                eprintln!("the registrar refused to rejoin the wallet: {:?}", status);
                return false;
            }
        };
        let Some(credential) = credential else {
            return false;
        };
        self.network_credential.secret_key = nac_secret_key;
        self.network_credential.public_key = nac_public_key;
        self.network_credential.credential = Some(credential.credential);
        self.network_credential.credential_signature = Some(credential.credential_signature);
        self.nac_group_history.push(credential.group_public_key.clone());
        self.network_credential.group_public_key = Some(credential.group_public_key);
        true
    }

    async fn get_tickets(&mut self, count: u32) -> bool {
        if self.transfer_credential.credential.is_none()
            || self.network_credential.credential.is_none()
        {
            eprintln!("wallet must have valid credentials first.");
            return false;
        }
        // A wallet whose NAC group closed rejoins before requesting tickets.
        let nac_group = self.network_credential.group_public_key.clone().unwrap_or_default();
        if !self.epoch.group_policies.is_empty()
            && !self.epoch.group_policies.iter().any(|(g, _)| *g == nac_group)
            && !self.rejoin().await
        {
            return false;
        }
        let mut requests = TicketRequests::default();
        for _i in 0..count {
            let mut credential = vec![];
            assert!(
                v0::randomize_credential(
                    &self.transfer_credential.credential.clone().unwrap(),
                    &mut credential
                ),
                "failed to randomize the wallet ttc credential!"
            );
            // A random group that isn't revoked.
            // TODO: Inject to seedable.
            let mut rng = rand::thread_rng();
            let Some(group_number) =
                group_bitfield::usable_groups(&self.epoch.group_bitfield).choose(&mut rng).copied()
            else {
                error!("every ticket group is revoked");
                return false;
            };
            let tr = TicketRequest {
                credential,
                group_number,
            };
            requests.request.push(tr);
        }
        // Serialize the request list and sign with the NAC, using the current epoch as the basename.
        let requests_serialized = requests.encode_to_vec();
        let basename = Some(self.epoch.epoch.to_le_bytes().to_vec());
        let mut signature = vec![];
        assert!(v0::sign(
            &requests_serialized,
            &self.network_credential.credential.clone().unwrap(),
            &self.network_credential.secret_key,
            &basename,
            true,
            &mut signature
        ));

        let requested = requests.request.clone();
        let request = GetTicketsRequest {
            version: Version::Current.into(),
            known_epoch: self.epoch.epoch,
            nac_public_key: self.network_credential.group_public_key.clone().unwrap(),
            ttc_public_key: self.transfer_credential.group_public_key.clone().unwrap(),
            requests: Some(requests),
            nac_signature: signature,
        };
        if let Ok(mut client) = ClerkClient::multiconnect(&self.clerk_uri).await {
            match client.get_tickets(request).await {
                Ok(response) => {
                    println!("get_tickets response={:?}", response);
                    let msg = response.into_inner();
                    if msg.tickets.len() != requested.len() {
                        eprintln!("the clerk returned {} tickets for {} requests", msg.tickets.len(), requested.len());
                        return false;
                    }
                    // Each ticket must be a valid ticket token, issued to the
                    // credential requested for it, in the group asked for,
                    // starting this epoch.
                    let trust = self.epoch.ticket_trust();
                    let ttc_group = self.transfer_credential.group_public_key.clone().unwrap();
                    let mut entries = vec![];
                    let nac_group = self.network_credential.group_public_key.clone().unwrap();
                    let lifetime = self.epoch.ticket_lifetime(&nac_group);
                    for (ticket, asked) in msg.tickets.iter().zip(&requested) {
                        match issued_ticket(ticket, asked, self.epoch.epoch, lifetime, &trust, &ttc_group) {
                            Ok(entry) => entries.push(entry),
                            Err(e) => {
                                eprintln!("the clerk returned a ticket the wallet can't take: {e}");
                                return false;
                            }
                        }
                    }
                    self.tickets.extend(entries);
                    return true;
                }
                Err(e) => {
                    eprintln!("RPC[wallet->clerk] get_tickets(): failed: {:?}", e);
                    return false;
                }
            }
        }
        return false;
    }

    fn verify_tokens(&self, tokens: &Vec<token::Token>) -> bool {
        for token in tokens.iter() {
            if let Err(e) = token.verify(
                self.transfer_credential.group_public_key.as_ref().unwrap(),
                &self.epoch.mint_keys(),
                &self.epoch.ticket_trust(),
            ) {
                error!("invalid token: {:?}", e);
                return false;
            }
        }
        // TODO: Pulled validate out to simplify handling of the
        //       wallet data in receiver. These structures all need to
        //       be cleaned up.
        return true;
    }
    fn gossip_synchronize(&mut self, update: &EpochUpdate) -> bool {
        // TODO: Move this to a separate function for gossip updates
        // Verify the signature before accepting the data.
        let mut vk: Option<Vec<u8>> = None;
        for key in &self.epoch.epoch_signing_keys {
            if vec_utils::vec_equal(key, &update.signing_key) {
                vk = Some(key.clone());
            }
        }
        // TODO: We trust the first epoch signing keys we fetch.
        if vk == None && self.epoch.epoch_signing_keys.len() == 0 {
            vk = Some(update.signing_key.clone());
        }
        if let Some(signing_key) = vk {
            if let Err(code) = update.verify(&signing_key) {
                eprintln!("epoch update did not verify: {:?}", code);
                return false;
            }
        } else {
            eprintln!("could not verify epoch update -- no valid signing key found!");
            return false;
        }
        let Some(data) = update.data.as_ref() else {
            return false;
        };
        // The trust bundle the epoch commits to: the one the update carries
        // (which verify() checked against the commitment), or one the wallet
        // already holds.
        let Some(bundle) = update
            .extended_data
            .clone()
            .or_else(|| self.epoch.held_bundle(&data.extended_epoch_data_hash))
        else {
            eprintln!("epoch update without a trust bundle the wallet holds");
            return false;
        };
        // A bundle with too many ticket classes, or policies giving lifetimes
        // no class has, could single out its tickets' holders.
        if let Err(code) = bundle.check_ticket_classes() {
            eprintln!("refusing a trust bundle with invalid ticket classes: {:?}", code);
            return false;
        }
        // Keep the whole update, bundle included, to pass on.
        let mut whole = update.clone();
        whole.extended_data = Some(bundle.clone());
        self.epoch.eu_serialized = whole.encode_to_vec();
        self.epoch.epoch_update = Some(whole);
        self.epoch.epoch = data.epoch;
        self.epoch.group_bitfield = data.group_bitfield.clone();
        self.epoch.take_bundle(&bundle);
        return true;
    }

    async fn synchronize(&mut self) -> bool {
        let request = tonic::Request::new(EpochRequest {
            version: Version::Current.into(),
            known_epoch: self.epoch.epoch,
            known_extended_data_hash: self.epoch.bundle_hash.clone(),
        });
        match ClerkClient::multiconnect(&self.clerk_uri).await {
            Ok(mut client) => {
                let response = client.get_epoch(request).await;
                //println!("get_epoch response={:?}", response);
                let msg;
                match response {
                    Ok(reply) => msg = reply.into_inner(),
                    Err(e) => {
                        eprintln!("clerk server errored on epoch request: {:?}", e);
                        return false;
                    }
                }
                if let Some(update) = msg.update {
                    return self.gossip_synchronize(&update);
                }
            }
            Err(e) => {
                eprintln!("failed to connect fetch an epoch update: {:?}", e);
            }
        }
        return false;
    }

    async fn withdraw(&mut self, amount: u32) -> bool {
        if self.tickets.len() == 0 {
            eprintln!("out of tickets!");
            return false;
        }
        let ticket = self.tickets.pop().unwrap();
        let request = tonic::Request::new(GetTokensRequest {
            version: Version::Current.into(),
            amount: Some(token::Amount {
                whole: 1,
                fractional: 0,
                code: token::AmountType::TestToken.into(),
            }),
            tags: vec![token::Tag {
                value: Some(token::tag::Value::ValidUntil(
                    (86400 * 365) + Utc::now().timestamp() as u64,
                )),
            }],
            count: amount,
            ticket: Some(ticket.clone().into()),
        });

        match MintClient::multiconnect(&self.mint_uri).await {
            Ok(mut client) => {
                let response = client.get_tokens(request).await;
                //println!("get_epoch response={:?}", response);
                let msg;
                match response {
                    Ok(reply) => msg = reply.into_inner(),
                    Err(e) => {
                        eprintln!("mint server errored on get tokens request: {:?}", e);
                        return false;
                    }
                }
                for token in &mut msg.tokens.clone() {
                    // TODO: Verify!
                    self.tokens.push(token.clone().into());
                }
                return true;
            }
            Err(e) => {
                eprintln!("failed to connect fetch tokens: {:?}", e);
            }
        }
        // Keep the ticket if we failed to withdraw with it.
        self.tickets.push(ticket);
        return false;
    }

    fn transfer(&mut self, amount: u32, recipient: Vec<u8>) -> bool {
        if self.tokens.len() < amount as usize {
            warn!("transfer() called with insufficient tokens");
            return false;
        }
        if let Ok(ticket) = token::Token::decode(recipient.as_slice()) {
            if self.ticket_group_revoked(&ticket) {
                warn!("transfer() refused: the recipient's ticket group is revoked");
                return false;
            }
            let mut tx_amt = amount;
            while let Some(token_entry) = self.tokens.pop() {
                if tx_amt == 0 {
                    break;
                }
                tx_amt -= 1;
                if let Ok(mut token) = token::Token::decode(token_entry.token.as_slice()) {
                    if let Err(e) =
                        token.transfer(&ticket, self.transfer_credential.secret_key.clone())
                    {
                        error!("transfer() failed to sign token transfer: {:?}", e);
                        return false;
                    }
                    trace!("token transfer complete: {:?}", token.clone());
                    self.pending_tokens.push(token.encode_to_vec());
                } else {
                    error!(
                        "failed to decode internally stored token: {:?}",
                        token_entry.clone()
                    );
                    return false;
                }
            }
        }
        return true;
    }

    async fn validate_tokens(&self, tokens: &Vec<token::Token>) -> bool {
        if tokens.len() == 0 {
            error!("No tokens to validate");
            return false;
        }
        let request = tonic::Request::new(ValidateTokensRequest {
            version: Version::Current.into(),
            tokens: tokens.clone(),
        });

        match ValidateClient::multiconnect(&self.validate_uri).await {
            Ok(mut client) => {
                let response = client.validate_tokens(request).await;
                trace!("validate response = {:?}", response);
                let msg;
                match response {
                    Ok(reply) => msg = reply.into_inner(),
                    Err(e) => {
                        eprintln!("validate server errored on request: {:?}", e);
                        return false;
                    }
                }
                for (idx, ok) in msg.ok.iter().enumerate() {
                    if *ok == false {
                        // TODO: decide what to do with the information.
                        error!("token {} is bad!", idx);
                        return false;
                    }
                }
                return true;
            }
            Err(e) => {
                eprintln!("failed to connect to validate tokens: {:?}", e);
            }
        }
        return false;
    }

    async fn validate(&self) -> bool {
        if self.tokens.len() == 0 {
            error!("No tokens to validate");
            return false;
        }
        let tokens: Vec<token::Token> = self
            .tokens
            .iter()
            .map(|t| token::Token::decode(t.token.as_slice()).unwrap())
            .collect();
        return self.validate_tokens(&tokens).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use briolette_clerk::server::BrioletteClerk;
    use briolette_mint::server::BrioletteMint;
    use briolette_proto::briolette::clerk::clerk_server::ClerkServer;
    use briolette_proto::briolette::mint::mint_server::MintServer;
    use briolette_proto::briolette::registrar::registrar_server::RegistrarServer;
    use briolette_proto::briolette::tokenmap::token_map_server::TokenMapServer;
    use briolette_proto::briolette::validate::validate_server::ValidateServer;
    use briolette_proto::briolette::ErrorCode as BrioletteErrorCode;
    use briolette_proto::briolette::{ServiceMapInterface, ServiceName};
    use briolette_registrar::server::BrioletteRegistrar;
    use briolette_tokenmap::server::BrioletteTokenMap;
    use briolette_validate::server::BrioletteValidate;
    use tempdir::TempDir;
    use tokio::net::UnixListener;
    use tokio_stream::wrappers::UnixListenerStream;

    use tokio::sync::oneshot;

    #[test]
    pub fn setup_logger() {
        stderrlog::new()
            .quiet(false)
            .verbosity(0)
            .timestamp(stderrlog::Timestamp::Millisecond)
            .init()
            .unwrap();
    }

    #[test]
    pub fn load_missing() {
        let wp = Path::new("bogus.test.file");
        std::fs::remove_file(&wp).unwrap_or(());
        let wd = WalletData::load(&wp);
        assert_eq!(wd, Err(WalletDataError("cannot load from file")));
    }

    #[test]
    pub fn load_unparseable() {
        let wp = Path::new("wallet.test.unparseable");
        std::fs::remove_file(&wp).unwrap_or(());
        std::fs::write(&wp, b"nonsense").expect("writing nonsense failed");
        let wd = WalletData::load(&wp);
        assert_eq!(wd, Err(WalletDataError("cannot parse file")));
        std::fs::remove_file(&wp).unwrap();
    }

    #[test]
    pub fn store_load() {
        let wp = Path::new("wallet.test.store_load");
        std::fs::remove_file(&wp).unwrap_or(());
        let mut wd = WalletData::default();
        wd.id = vec![1, 2, 3];
        assert_eq!(wd.store(&wp), true);
        let wd2 = WalletData::load(&wp).unwrap();
        assert_eq!(wd.id, wd2.id);
        std::fs::remove_file(&wp).unwrap();
    }

    #[test]
    pub fn initialize_keys_basic() {
        let mut wd = WalletData::default();
        assert_eq!(wd.initialize_keys(b"test-id"), true);
    }

    async fn setup_tokenmap(tmp: &TempDir) -> Result<Uri, ()> {
        let socket = tmp.path().join("tokenmap.socket");
        let client_path = format!(
            "socket://localhost{}",
            socket.clone().into_os_string().into_string().unwrap()
        )
        .to_string();
        tokio::fs::create_dir_all(socket.as_path().parent().unwrap())
            .await
            .unwrap();

        let (tx, rx) = oneshot::channel::<u16>();

        tokio::spawn(async move {
            println!("Launching test tokenmap at {:?}...", socket);
            let uds = UnixListener::bind(socket).unwrap();
            let uds_stream = UnixListenerStream::new(uds);

            tx.send(1).unwrap();
            let dbfile = format!(":memory:").to_string();
            let tokenmap = BrioletteTokenMap::new(&dbfile).await.unwrap();

            match tonic::transport::Server::builder()
                .add_service(TokenMapServer::new(tokenmap))
                .serve_with_incoming(uds_stream)
                .await
            {
                Ok(_) => {
                    info!("tokenmap server started");
                    // TODO: can we put file clean up here and use Drop to signal shutdown?
                }
                Err(x) => {
                    error!("tokenmap server failed to start: {:?}", x);
                }
            }
        });
        match rx.await {
            Ok(_) => {
                return Ok(Uri::try_from(client_path).unwrap());
            }
            Err(e) => {
                error!("server setup failed: {:?}", e);
            }
        }
        Err(())
    }

    async fn setup_registrar(tmp: &TempDir) -> Result<Uri, ()> {
        // Setup a registrar server
        let socket = tmp.path().join("registrar.socket");
        let client_path = format!(
            "socket://localhost{}",
            socket.clone().into_os_string().into_string().unwrap()
        )
        .to_string();
        tokio::fs::create_dir_all(socket.as_path().parent().unwrap())
            .await
            .unwrap();

        let (tx, rx) = oneshot::channel::<u16>();
        tokio::spawn(async move {
            trace!("Launching test registrar...");
            // These are generated by registrar binaries.
            // All paths are relative to the current crate not the workspace.
            let nsk = Path::new("../../data/registrar/nac_issuer.sk");
            let ngpk = Path::new("../../data/registrar/nac_issuer.gpk");
            let tsk = Path::new("../../data/registrar/ttc_issuer.sk");
            let tgpk = Path::new("../../data/registrar/ttc_issuer.gpk");
            let mut registrar = BrioletteRegistrar::new(true, nsk, ngpk, tsk, tgpk);
            // For checking the evidence in double-spend challenges.
            registrar.epoch_public_key_path = Some("../../data/clerk/epoch.pk".into());

            println!("Launching test registrar at {:?}...", socket);
            let uds = UnixListener::bind(socket).unwrap();
            let uds_stream = UnixListenerStream::new(uds);
            tx.send(1).unwrap();

            match tonic::transport::Server::builder()
                .add_service(RegistrarServer::new(registrar))
                .serve_with_incoming(uds_stream)
                .await
            {
                Ok(_) => {
                    info!("registrar server started");
                }
                Err(x) => {
                    error!("registrar server failed to start: {:?}", x);
                }
            }
        });
        match rx.await {
            Ok(_) => return Ok(Uri::try_from(client_path).unwrap()),
            Err(e) => {
                error!("server setup failed: {:?}", e);
            }
        }
        Err(())
    }

    async fn setup_clerk(tmp: &TempDir, tokenmap_uri_ref: &Uri) -> Result<Uri, ()> {
        // Setup a clerk server
        let socket = tmp.path().join("clerk.socket");
        let client_path = format!(
            "socket://localhost{}",
            socket.clone().into_os_string().into_string().unwrap()
        )
        .to_string();
        tokio::fs::create_dir_all(socket.as_path().parent().unwrap())
            .await
            .unwrap();
        let (tx, rx) = oneshot::channel::<u16>();
        let tokenmap_uri = tokenmap_uri_ref.clone();
        tokio::spawn(async move {
            println!("Launching test clerk...");
            // TODO(redpig) make integration tests hermetic short of replacing with fakes.
            println!("Ensure briolette-clerk-server has generated clerk.state before running.");
            // The briolette-clerk-server must be called with registrar data above.
            let mut clerk =
                BrioletteClerk::load(Path::new("../../data/clerk/clerk.state")).unwrap();
            clerk.tokenmap_uri = tokenmap_uri.clone();
            // The treasuries and ticket stock, from the crate's directory.
            clerk.ticket_dir = "../../data/clerk".into();
            info!(
                "overriding clerk state tokenmap URI with {:?}",
                clerk.tokenmap_uri
            );
            println!("Launching test registrar at {:?}...", socket);
            let uds = UnixListener::bind(socket).unwrap();
            let uds_stream = UnixListenerStream::new(uds);

            tx.send(1).unwrap();

            match tonic::transport::Server::builder()
                .add_service(ClerkServer::new(clerk))
                .serve_with_incoming(uds_stream)
                .await
            {
                Ok(_) => {
                    eprintln!("clerk server started");
                }
                Err(x) => {
                    eprintln!("clerk server failed to start: {:?}", x);
                }
            }
        });
        match rx.await {
            Ok(_) => return Ok(Uri::try_from(client_path).unwrap()),
            Err(_) => println!("didn't receive the port"),
        }
        Err(())
    }

    async fn setup_mint(tmp: &TempDir, tokenmap_uri: Uri) -> Result<Uri, ()> {
        // Setup a registrar server
        let socket = tmp.path().join("mint.socket");
        let client_path = format!(
            "socket://localhost{}",
            socket.clone().into_os_string().into_string().unwrap()
        )
        .to_string();
        tokio::fs::create_dir_all(socket.as_path().parent().unwrap())
            .await
            .unwrap();
        let (tx, rx) = oneshot::channel::<u16>();
        tokio::spawn(async move {
            println!("Launching test registrar...");
            // These are generated by mint server binaries.
            let msk = std::fs::read(Path::new("../../data/mint/mint.sk"))
                .expect("../../data/mint/mint.sk not populated yet");
            let ttc_gpk = std::fs::read("../../data/wallet/ttc.gpk")
                .expect("../../data/wallet/ttc.gpk not populated yet");
            let mint = BrioletteMint::new(
                msk,
                ttc_gpk,
                "../../data/clerk".into(),
                tokenmap_uri.to_string(),
            )
            .unwrap();
            info!("Launching test mint at {:?}...", socket);
            let uds = UnixListener::bind(socket).unwrap();
            let uds_stream = UnixListenerStream::new(uds);
            tx.send(1).unwrap();

            // serve_with_shutdown and a oneshot works in theory, it doesn't
            // release the port in a useful timeframe. Need to move over to
            // serve_with_incoming()
            match tonic::transport::Server::builder()
                .add_service(MintServer::new(mint))
                .serve_with_incoming(uds_stream)
                .await
            {
                Ok(_) => {
                    info!("mint server started");
                }
                Err(x) => {
                    info!("mint server failed to start: {:?}", x);
                }
            }
        });
        match rx.await {
            Ok(_) => return Ok(Uri::try_from(client_path).unwrap()),
            Err(e) => {
                error!("server setup failed: {:?}", e);
            }
        }
        Err(())
    }

    async fn setup_validate(tmp: &TempDir, clerk_uri: Uri, tokenmap_uri: Uri) -> Result<Uri, ()> {
        // Setup a validate server
        let socket = tmp.path().join("validate.socket");
        let client_path = format!(
            "socket://localhost{}",
            socket.clone().into_os_string().into_string().unwrap()
        )
        .to_string();
        tokio::fs::create_dir_all(socket.as_path().parent().unwrap())
            .await
            .unwrap();

        let (tx, rx) = oneshot::channel::<u16>();
        tokio::spawn(async move {
            println!("Launching test validate...");
            // These are generated by validate server binaries.
            let epoch_pk = std::fs::read("../../data/clerk/epoch.pk")
                .expect("../../data/clerk not populated yet");
            let mut epoch_update =
                BrioletteValidate::fetch_epoch_update(&clerk_uri.to_string(), &epoch_pk).await;
            assert_eq!(epoch_update.is_ok(), true);

            // While the Tokenmap URI resides in here, we just doctor it since the Validator
            // is not re-checking the EU.
            let eu = epoch_update.as_mut().unwrap();
            let eed = eu.extended_data.as_mut().unwrap();
            eed.service_map.remove_all(ServiceName::Tokenmap);
            eed.service_map
                .add(ServiceName::Tokenmap, &tokenmap_uri.to_string());
            let known_tms = eed.service_map.get(ServiceName::Tokenmap);
            eu.extended_data = Some(eed.clone());

            println!(
                "Configuring validation against test tokenmap: {}",
                tokenmap_uri
            );
            println!("Known tokenmaps: {:?}", known_tms);

            let validate = BrioletteValidate::new(&eu).await.unwrap();
            info!("Launching test mint at {:?}...", socket);
            let uds = UnixListener::bind(socket).unwrap();
            let uds_stream = UnixListenerStream::new(uds);
            tx.send(1).unwrap();

            // serve_with_shutdown and a oneshot works in theory, it doesn't
            // release the port in a useful timeframe. Need to move over to
            // serve_with_incoming()
            match tonic::transport::Server::builder()
                .add_service(ValidateServer::new(validate))
                .serve_with_incoming(uds_stream)
                .await
            {
                Ok(_) => {
                    info!("registrar server started");
                }
                Err(x) => {
                    error!("registrar server failed to start: {:?}", x);
                }
            }
        });
        match rx.await {
            Ok(_) => return Ok(Uri::try_from(client_path).unwrap()),
            Err(e) => {
                error!("server setup failed: {:?}", e);
            }
        }
        Err(())
    }

    #[tokio::test]
    async fn initialize_credential_basic() {
        let tmp = TempDir::new("briolette-svc").expect("create new TempDir");
        let _tokenmap_uri = setup_tokenmap(&tmp).await.unwrap();
        let registrar_uri = setup_registrar(&tmp).await.unwrap();
        let mut wd = WalletData::default();
        wd.network_credential.issuer_uri = registrar_uri.clone();
        wd.transfer_credential.issuer_uri = registrar_uri.clone();
        assert_eq!(wd.initialize_keys(b"test-id"), true);
        assert_eq!(wd.initialize_credential().await, true);
        assert_ne!(wd.network_credential.credential, None);
        assert_ne!(wd.transfer_credential.credential, None);
        teardown();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn fetch_epoch_from_clerk() {
        // FIXME: This test depends on clerk having a valid EpochUpdate in ../../data/clerk.state.
        let tmp = TempDir::new("briolette-svc").expect("create new TempDir");
        let tokenmap_uri = setup_tokenmap(&tmp).await.unwrap();
        let mut wd = WalletData::default();
        wd.clerk_uri = setup_clerk(&tmp, &tokenmap_uri).await.unwrap();
        assert_eq!(wd.synchronize().await, true);
        // Fetching the epoch again, the wallet names the bundle it holds, so
        // the clerk leaves it out and the wallet uses its own copy.
        let bundle_hash = wd.epoch.bundle_hash.clone();
        assert!(!bundle_hash.is_empty());
        wd.epoch.epoch = 0;
        assert_eq!(wd.synchronize().await, true);
        assert_eq!(wd.epoch.bundle_hash, bundle_hash);
        assert_eq!(wd.epoch.bundles.len(), 1);
        // Without its copy, the wallet couldn't take the epoch alone.
        let mut forgetful = wd.clone();
        forgetful.epoch.bundles.clear();
        forgetful.epoch.epoch = 0;
        assert_eq!(forgetful.synchronize().await, false);
        teardown();
    }

    /// An unsigned ticket token in `group_number`, issued to `credential`.
    fn ticket_in_group(credential: &[u8], group_number: u32) -> token::Token {
        let data = token::TicketData {
            group_number,
            lifetime: 1,
            created_on: 0,
            nonce: vec![],
        };
        token::Token {
            descriptor: Some(token::Descriptor::for_ticket(&data)),
            base: Some(token::History {
                transfer: Some(token::Transfer::to_credential(b"treasury".to_vec(), vec![])),
                signature: [b"minted for ".as_slice(), credential].concat(),
            }),
            history: vec![token::History {
                transfer: Some(token::Transfer::to_credential(credential.to_vec(), vec![])),
                signature: vec![],
            }],
            linked: vec![],
        }
    }

    fn transferred_to(ticket: &token::Token) -> token::History {
        token::History {
            transfer: Some(token::Transfer::to_ticket(ticket.id().unwrap(), vec![])),
            signature: vec![],
        }
    }

    fn wallet_revoking(group: u32) -> WalletData {
        let mut wd = WalletData::default();
        wd.epoch.group_bitfield = vec![0u8; group_bitfield::bytes_for(64)];
        assert!(group_bitfield::revoke(&mut wd.epoch.group_bitfield, group));
        wd
    }

    #[test]
    fn payer_ticket_revoked_checks_the_payer_at_each_stage() {
        let wd = wallet_revoking(7);
        assert!(wd.ticket_group_revoked(&ticket_in_group(b"x", 7)));
        assert!(!wd.ticket_group_revoked(&ticket_in_group(b"x", 8)));
        // A payer in revoked group 7 who received the token from group 3,
        // then paid it to us in group 9.
        let (earlier, payer, us) = (
            ticket_in_group(b"earlier", 3),
            ticket_in_group(b"payer", 7),
            ticket_in_group(b"us", 9),
        );
        let proposed = token::Token {
            descriptor: None,
            base: Some(transferred_to(&earlier)),
            history: vec![transferred_to(&payer)],
            linked: vec![earlier, payer.clone()],
        };
        let mut transferred = proposed.clone();
        transferred.history.push(transferred_to(&us));
        transferred.link(&us);
        // Proposed: the payer holds it. Transferred: the payer signed it over.
        assert!(wd.payer_ticket_revoked(&[proposed.clone()], false));
        assert!(wd.payer_ticket_revoked(&[transferred.clone()], true));
        // The wrong stage looks at someone else.
        assert!(!wd.payer_ticket_revoked(&[transferred], false));
        assert!(!wd.payer_ticket_revoked(&[proposed], true));
        // Nothing revoked, nothing refused.
        let open = WalletData::default();
        let token = token::Token {
            descriptor: None,
            base: Some(transferred_to(&payer)),
            history: vec![],
            linked: vec![payer],
        };
        assert!(!open.payer_ticket_revoked(&[token], false));
    }

    #[test]
    fn transfer_refuses_a_recipient_in_a_revoked_group() {
        let mut wd = wallet_revoking(7);
        wd.tokens.push(TokenEntry::default());
        let recipient = ticket_in_group(b"payee", 7).encode_to_vec();
        assert!(!wd.transfer(1, recipient));
        assert_eq!(wd.tokens.len(), 1, "no token is given up");
    }

    /// An epoch update for `epoch` committing to `bundle`, signed by `key`,
    /// carrying the bundle if `carry`.
    fn epoch_update_with(
        key: &p256::ecdsa::SigningKey,
        epoch: u64,
        bundle: &ExtendedEpochData,
        carry: bool,
    ) -> EpochUpdate {
        use briolette_proto::briolette::clerk::EpochData;
        use p256::ecdsa::signature::Signer;
        use p256::pkcs8::EncodePublicKey;
        let data = EpochData {
            epoch,
            extended_epoch_data_hash: bundle.hash(),
            ..Default::default()
        };
        let signature: p256::ecdsa::Signature = key.sign(&data.encode_to_vec());
        EpochUpdate {
            epoch_signature: signature.to_vec(),
            signing_key: key.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec(),
            data: Some(data),
            extended_data: carry.then(|| bundle.clone()),
            ..Default::default()
        }
    }

    #[test]
    fn a_wallet_takes_an_epoch_whose_bundle_it_holds_or_gets() {
        use p256::pkcs8::EncodePublicKey;
        let key = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        let key_der = key.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec();
        let bundle = |n: u8| ExtendedEpochData {
            epoch_signing_keys: vec![key_der.clone()],
            mint_signing_keys: vec![token::TrustedKey {
                key: vec![n],
                until: n as u64,
            }],
            ..Default::default()
        };
        let update = |epoch, n, carry| epoch_update_with(&key, epoch, &bundle(n), carry);
        let mut wd = WalletData::default();
        // A wallet without the bundle can't take the epoch alone.
        assert!(!wd.gossip_synchronize(&update(1, 0, false)));
        assert!(wd.gossip_synchronize(&update(1, 0, true)));
        assert_eq!(wd.epoch.mint_signing_keys, vec![(vec![0], 0)]);
        assert_eq!(wd.epoch.bundle_hash, bundle(0).hash());
        // Later epochs may leave out the bundle it holds; it keeps the whole
        // update to pass on.
        assert!(wd.gossip_synchronize(&update(2, 0, false)));
        assert_eq!(wd.epoch.epoch, 2);
        assert_eq!(
            wd.epoch.epoch_update.as_ref().unwrap().extended_data,
            Some(bundle(0))
        );
        // A new bundle comes with its epoch.
        assert!(!wd.gossip_synchronize(&update(3, 1, false)));
        assert!(wd.gossip_synchronize(&update(3, 1, true)));
        assert_eq!(wd.epoch.mint_signing_keys, vec![(vec![1], 1)]);
        assert_eq!(wd.epoch.mint_keys(), bundle(1).mint_signing_keys);
        // The wallet keeps the last MAX_BUNDLES bundles.
        for n in 2..=MAX_BUNDLES as u8 {
            assert!(wd.gossip_synchronize(&update(2 + n as u64, n, true)));
        }
        assert_eq!(wd.epoch.bundles.len(), MAX_BUNDLES);
        assert!(wd.gossip_synchronize(&update(20, 1, false)));
        assert!(!wd.gossip_synchronize(&update(21, 0, false)));
    }

    #[test]
    fn a_wallet_takes_only_tickets_with_its_groups_lifetime() {
        use briolette_proto::briolette::token::test_support::{Authorities, TICKET_LIFETIME};
        let authorities = Authorities::new();
        let (mut isk, mut gpk) = (vec![], vec![]);
        assert!(v0::generate_issuer_keypair(&mut isk, &mut gpk));
        let nonce = b"wallet".to_vec();
        let (mut sk, mut pk, mut credential, mut signature) = (vec![], vec![], vec![], vec![]);
        assert!(v0::generate_wallet_keypair(&nonce, &mut sk, &mut pk));
        assert!(v0::issue_credential(&pk, &isk, &nonce, &mut credential, &mut signature));
        let ticket = authorities.ticket_at(&credential, 1_000);
        let asked = TicketRequest {
            credential: ticket.ticket_holder().unwrap().clone(),
            group_number: 0,
        };
        let trust = authorities.ticket_trust();
        let take = |lifetime| issued_ticket(&ticket, &asked, 1_000, lifetime, &trust, &gpk);
        let entry = take(Some(TICKET_LIFETIME)).unwrap();
        assert_eq!(entry.lifetime, TICKET_LIFETIME);
        assert_eq!(entry.credential, asked.credential);
        // A lifetime other than the group's singles the wallet out.
        assert!(take(Some(TICKET_LIFETIME + 1)).is_err());
        assert!(take(None).is_err());
        // Nor does it take a ticket it didn't ask for, or from another epoch.
        let other = TicketRequest {
            group_number: 1,
            ..asked.clone()
        };
        assert!(issued_ticket(&ticket, &other, 1_000, Some(TICKET_LIFETIME), &trust, &gpk).is_err());
        assert!(issued_ticket(&ticket, &asked, 2_000, Some(TICKET_LIFETIME), &trust, &gpk).is_err());
    }

    #[test]
    fn a_wallet_refuses_a_bundle_with_invalid_ticket_classes() {
        use p256::pkcs8::EncodePublicKey;
        let key = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
        let key_der = key.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec();
        let classes = |lifetimes: &[u32]| ExtendedEpochData {
            epoch_signing_keys: vec![key_der.clone()],
            ticket_classes: lifetimes
                .iter()
                .map(|l| token::TicketClass {
                    lifetime: *l,
                    mint_keys: vec![],
                })
                .collect(),
            ..Default::default()
        };
        let mut wd = WalletData::default();
        assert!(!wd.gossip_synchronize(&epoch_update_with(&key, 1, &classes(&[1, 2, 3, 7, 30]), true)));
        assert!(wd.gossip_synchronize(&epoch_update_with(&key, 1, &classes(&[1, 7]), true)));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn get_tickets_ok() {
        let tmp = TempDir::new("briolette-svc").expect("create new TempDir");
        let tokenmap_uri = setup_tokenmap(&tmp).await.unwrap();
        let registrar_uri = setup_registrar(&tmp).await.unwrap();
        let clerk_uri = setup_clerk(&tmp, &tokenmap_uri).await.unwrap();
        let mut wd = WalletData::default();
        wd.clerk_uri = clerk_uri.clone();
        wd.network_credential.issuer_uri = registrar_uri.clone();
        wd.transfer_credential.issuer_uri = registrar_uri.clone();
        assert_eq!(wd.initialize_keys(b"test-id2"), true);
        assert_eq!(wd.initialize_credential().await, true);
        assert_eq!(wd.synchronize().await, true);
        assert_eq!(wd.get_tickets(5).await, true);
        assert_eq!(wd.tickets.len(), 5);
        teardown();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn withdraw_ok() {
        let tmp = TempDir::new("briolette-svc").expect("create new TempDir");
        let tokenmap_uri = setup_tokenmap(&tmp).await.unwrap();
        let registrar_uri = setup_registrar(&tmp).await.unwrap();
        let clerk_uri = setup_clerk(&tmp, &tokenmap_uri).await.unwrap();
        let mint_uri = setup_mint(&tmp, tokenmap_uri.clone()).await.unwrap();
        let mut wd = WalletData::default();
        wd.clerk_uri = clerk_uri.clone();
        wd.network_credential.issuer_uri = registrar_uri.clone();
        wd.transfer_credential.issuer_uri = registrar_uri.clone();
        wd.mint_uri = mint_uri.clone();
        assert_eq!(wd.initialize_keys(b"test-id2"), true);
        assert_eq!(wd.initialize_credential().await, true);
        assert_eq!(wd.synchronize().await, true);
        assert_eq!(wd.get_tickets(5).await, true);
        assert_eq!(wd.tickets.len(), 5);
        assert_eq!(wd.withdraw(10).await, true);
        assert_eq!(wd.tokens.len(), 10);
        assert_eq!(wd.tickets.len(), 4);
        teardown();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn withdraw_tickets_norecovery() {
        let tmp = TempDir::new("briolette-svc").expect("create new TempDir");
        let tokenmap_uri = setup_tokenmap(&tmp).await.unwrap();
        let registrar_uri = setup_registrar(&tmp).await.unwrap();
        let clerk_uri = setup_clerk(&tmp, &tokenmap_uri).await.unwrap();
        let mint_uri = setup_mint(&tmp, tokenmap_uri.clone()).await.unwrap();
        let mut wd = WalletData::default();
        wd.clerk_uri = clerk_uri.clone();
        wd.network_credential.issuer_uri = registrar_uri.clone();
        wd.transfer_credential.issuer_uri = registrar_uri.clone();
        wd.mint_uri = mint_uri.clone();

        assert_eq!(wd.initialize_keys(b"test-id2"), true);
        assert_eq!(wd.initialize_credential().await, true);
        assert_eq!(wd.synchronize().await, true);
        assert_eq!(wd.get_tickets(5).await, true);
        assert_eq!(wd.tickets.len(), 5);
        // Drop the recovery byte from the ticket's mint signature.
        corrupt_ticket(&mut wd.tickets[4], |t| {
            t.base.as_mut().unwrap().signature.pop();
        });
        assert_eq!(wd.withdraw(10).await, false);
        assert_eq!(wd.tokens.len(), 0);
        teardown();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn withdraw_tickets_local_modification() {
        let tmp = TempDir::new("briolette-svc").expect("create new TempDir");
        let tokenmap_uri = setup_tokenmap(&tmp).await.unwrap();
        let registrar_uri = setup_registrar(&tmp).await.unwrap();
        let clerk_uri = setup_clerk(&tmp, &tokenmap_uri).await.unwrap();
        let mint_uri = setup_mint(&tmp, tokenmap_uri.clone()).await.unwrap();
        let mut wd = WalletData::default();
        wd.clerk_uri = clerk_uri.clone();
        wd.network_credential.issuer_uri = registrar_uri.clone();
        wd.transfer_credential.issuer_uri = registrar_uri.clone();
        wd.mint_uri = mint_uri.clone();

        assert_eq!(wd.initialize_keys(b"test-id2"), true);
        assert_eq!(wd.initialize_credential().await, true);
        assert_eq!(wd.synchronize().await, true);
        assert_eq!(wd.get_tickets(5).await, true);
        assert_eq!(wd.tickets.len(), 5);
        // Change the group inside the ticket token, which its mint signed.
        corrupt_ticket(&mut wd.tickets[4], |t| {
            let field = t.descriptor.as_mut().unwrap().field_mut(token::schemas::ticket::GROUP_NUMBER);
            if let Some(token::field::Value::Uint(value)) = field {
                *value = 41414141;
            }
        });
        assert_eq!(wd.withdraw(10).await, false);
        assert_eq!(wd.tokens.len(), 0);
        teardown();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn withdraw_tickets_corrupt_sig() {
        let tmp = TempDir::new("briolette-svc").expect("create new TempDir");
        let tokenmap_uri = setup_tokenmap(&tmp).await.unwrap();
        let registrar_uri = setup_registrar(&tmp).await.unwrap();
        let clerk_uri = setup_clerk(&tmp, &tokenmap_uri).await.unwrap();
        let mint_uri = setup_mint(&tmp, tokenmap_uri.clone()).await.unwrap();
        let mut wd = WalletData::default();
        wd.clerk_uri = clerk_uri.clone();
        wd.network_credential.issuer_uri = registrar_uri.clone();
        wd.transfer_credential.issuer_uri = registrar_uri.clone();
        wd.mint_uri = mint_uri.clone();

        assert_eq!(wd.initialize_keys(b"test-id2"), true);
        assert_eq!(wd.initialize_credential().await, true);
        assert_eq!(wd.synchronize().await, true);
        assert_eq!(wd.get_tickets(5).await, true);
        assert_eq!(wd.tickets.len(), 5);
        // Cause the treasury's issue signature to fail.
        corrupt_ticket(&mut wd.tickets[4], |t| {
            let signature = &mut t.history[0].signature;
            signature[1] = 0;
            signature[2] = 0;
            signature[3] = 0;
        });
        assert_eq!(wd.withdraw(10).await, false);
        assert_eq!(wd.tokens.len(), 0);
        teardown();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn withdraw_and_transfer() {
        let tmp = TempDir::new("briolette-svc").expect("create new TempDir");
        let tokenmap_uri = setup_tokenmap(&tmp).await.unwrap();
        let registrar_uri = setup_registrar(&tmp).await.unwrap();
        let clerk_uri = setup_clerk(&tmp, &tokenmap_uri).await.unwrap();
        let mint_uri = setup_mint(&tmp, tokenmap_uri.clone()).await.unwrap();
        let mut wd = WalletData::default();
        wd.clerk_uri = clerk_uri.clone();
        wd.network_credential.issuer_uri = registrar_uri.clone();
        wd.transfer_credential.issuer_uri = registrar_uri.clone();
        wd.mint_uri = mint_uri.clone();
        assert_eq!(wd.initialize_keys(b"test-id2"), true);
        assert_eq!(wd.initialize_credential().await, true);
        assert_eq!(wd.synchronize().await, true);
        assert_eq!(wd.get_tickets(5).await, true);
        assert_eq!(wd.tickets.len(), 5);
        assert_eq!(wd.withdraw(10).await, true);
        assert_eq!(wd.tokens.len(), 10);
        assert_eq!(wd.tickets.len(), 4);
        // Not popping so we can easily reuse it.
        let destination: token::Token = wd.tickets.last().unwrap().clone().into();
        let destination_addr = destination.encode_to_vec();
        assert_eq!(wd.transfer(2, destination_addr), true);
        assert_eq!(wd.pending_tokens.len(), 2);
        let t = token::Token::decode(wd.pending_tokens[0].as_slice()).unwrap();
        // A coin with its base and one transfer is about 2099 bytes: it
        // carries its two ticket tokens, each with its treasury's credential
        // and issue signature, and each descriptor has a 36-byte schema ID.
        // A ticket's group number is a varint, so the size varies a little.
        info!("token len: {}", wd.pending_tokens[0].len());
        assert!(wd.pending_tokens[0].len() >= 2090);
        assert!(wd.pending_tokens[0].len() <= 2105);
        assert_eq!(
            Ok(true),
            t.verify(
                wd.transfer_credential.group_public_key.as_ref().unwrap(),
                &wd.epoch.mint_keys(),
                &wd.epoch.ticket_trust()
            )
        );
        // TODO: need validate server now!

        teardown();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn withdraw_and_transfer_and_transfer() {
        let tmp = TempDir::new("briolette-svc").expect("create new TempDir");
        let tokenmap_uri = setup_tokenmap(&tmp).await.unwrap();
        let registrar_uri = setup_registrar(&tmp).await.unwrap();
        let clerk_uri = setup_clerk(&tmp, &tokenmap_uri).await.unwrap();
        let mint_uri = setup_mint(&tmp, tokenmap_uri.clone()).await.unwrap();
        let mut wd = WalletData::default();
        wd.clerk_uri = clerk_uri.clone();
        wd.network_credential.issuer_uri = registrar_uri.clone();
        wd.transfer_credential.issuer_uri = registrar_uri.clone();
        wd.mint_uri = mint_uri.clone();
        assert_eq!(wd.initialize_keys(b"test-id2"), true);
        assert_eq!(wd.initialize_credential().await, true);
        assert_eq!(wd.synchronize().await, true);
        assert_eq!(wd.get_tickets(5).await, true);
        assert_eq!(wd.tickets.len(), 5);
        assert_eq!(wd.withdraw(10).await, true);
        assert_eq!(wd.tokens.len(), 10);
        assert_eq!(wd.tickets.len(), 4);
        // Not popping so we can easily reuse it.
        let destination: token::Token = wd.tickets.last().unwrap().clone().into();
        let destination_addr = destination.encode_to_vec();
        assert_eq!(wd.transfer(2, destination_addr), true);
        assert_eq!(wd.pending_tokens.len(), 2);
        let t = token::Token::decode(wd.pending_tokens.pop().unwrap().as_slice()).unwrap();
        wd.tokens.push(t.into());
        // Transfer that token again!
        let next_dest: token::Token = wd.tickets[1].clone().into();
        assert_eq!(wd.transfer(1, next_dest.encode_to_vec()), true);
        // The second transfer makes the coin longer than one with a single
        // transfer.
        assert!(wd.pending_tokens.last().unwrap().len() > 2105);
        let mut t2 = token::Token::decode(wd.pending_tokens.last().unwrap().as_slice()).unwrap();
        assert_eq!(
            Ok(true),
            t2.verify(
                wd.transfer_credential.group_public_key.as_ref().unwrap(),
                &wd.epoch.mint_keys(),
                &wd.epoch.ticket_trust()
            )
        );
        // change bits in the second history
        t2.history[1].signature[2] ^= 1;
        t2.history[1].signature[3] ^= 1;
        assert_eq!(
            Err(BrioletteErrorCode::InvalidHistorySignature),
            t2.verify(
                wd.transfer_credential.group_public_key.as_ref().unwrap(),
                &wd.epoch.mint_keys(),
                &wd.epoch.ticket_trust()
            )
        );
        // Reset and change bits in the first history
        t2 = token::Token::decode(wd.pending_tokens.last().unwrap().as_slice()).unwrap();
        t2.history[0].signature[2] ^= 1;
        t2.history[0].signature[3] ^= 1;
        assert_eq!(
            Err(BrioletteErrorCode::InvalidHistorySignature),
            t2.verify(
                wd.transfer_credential.group_public_key.as_ref().unwrap(),
                &wd.epoch.mint_keys(),
                &wd.epoch.ticket_trust()
            )
        );
        // Reset and change bits in the  base
        t2 = token::Token::decode(wd.pending_tokens.last().unwrap().as_slice()).unwrap();
        t2.base.as_mut().unwrap().signature[2] ^= 1;
        t2.base.as_mut().unwrap().signature[3] ^= 1;
        assert_ne!(
            Ok(true),
            t2.verify(
                wd.transfer_credential.group_public_key.as_ref().unwrap(),
                &wd.epoch.mint_keys(),
                &wd.epoch.ticket_trust()
            )
        );
        // Reset and change the group in the ticket the base names
        t2 = token::Token::decode(wd.pending_tokens.last().unwrap().as_slice()).unwrap();
        let base_ticket = t2.base.as_ref().unwrap().transfer.as_ref().unwrap().recipient_ticket().unwrap().clone();
        let linked = t2.linked.iter_mut().find(|t| t.id().as_ref() == Some(&base_ticket)).unwrap();
        let field = linked.descriptor.as_mut().unwrap().field_mut(token::schemas::ticket::GROUP_NUMBER);
        if let Some(token::field::Value::Uint(value)) = field {
            *value = 9999;
        }
        assert_ne!(
            Ok(true),
            t2.verify(
                wd.transfer_credential.group_public_key.as_ref().unwrap(),
                &wd.epoch.mint_keys(),
                &wd.epoch.ticket_trust()
            )
        );
        // Reset and change bits in the descriptor
        t2 = token::Token::decode(wd.pending_tokens.last().unwrap().as_slice()).unwrap();
        let amount = t2.descriptor.as_mut().unwrap().field_mut(token::schemas::value::AMOUNT);
        if let Some(token::field::Value::Amount(value)) = amount {
            value.whole = 100;
        }
        assert_ne!(
            Ok(true),
            t2.verify(
                wd.transfer_credential.group_public_key.as_ref().unwrap(),
                &wd.epoch.mint_keys(),
                &wd.epoch.ticket_trust()
            )
        );
        // Reset and change bits in the transfer tag
        t2 = token::Token::decode(wd.pending_tokens.last().unwrap().as_slice()).unwrap();
        t2.history[1]
            .transfer
            .as_mut()
            .unwrap()
            .tags
            .push(token::Tag {
                value: Some(token::tag::Value::TrimmedFrom(vec![41])),
            });
        assert_eq!(
            Err(BrioletteErrorCode::InvalidHistorySignature),
            t2.verify(
                wd.transfer_credential.group_public_key.as_ref().unwrap(),
                &wd.epoch.mint_keys(),
                &wd.epoch.ticket_trust()
            )
        );
        t2 = token::Token::decode(wd.pending_tokens.last().unwrap().as_slice()).unwrap();
        assert_eq!(
            Ok(true),
            t2.verify(
                wd.transfer_credential.group_public_key.as_ref().unwrap(),
                &wd.epoch.mint_keys(),
                &wd.epoch.ticket_trust()
            )
        );

        teardown();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn withdraw_and_transfer_and_validate_and_double_spend() {
        let tmp = TempDir::new("briolette-svc").expect("create new TempDir");
        let tokenmap_uri = setup_tokenmap(&tmp).await.unwrap();
        let registrar_uri = setup_registrar(&tmp).await.unwrap();
        let clerk_uri = setup_clerk(&tmp, &tokenmap_uri).await.unwrap();
        let mint_uri = setup_mint(&tmp, tokenmap_uri.clone()).await.unwrap();
        let validate_uri = setup_validate(&tmp, clerk_uri.clone(), tokenmap_uri.clone())
            .await
            .unwrap();
        let mut wd = WalletData::new(
            registrar_uri.to_string(),
            clerk_uri.to_string(),
            mint_uri.to_string(),
            validate_uri.to_string(),
        )
        .unwrap();
        assert_eq!(wd.initialize_keys(b"test-id2"), true);
        assert_eq!(wd.initialize_credential().await, true);
        assert_eq!(wd.synchronize().await, true);
        assert_eq!(wd.get_tickets(5).await, true);
        assert_eq!(wd.tickets.len(), 5);
        assert_eq!(wd.withdraw(10).await, true);
        assert_eq!(wd.tokens.len(), 10);
        assert_eq!(wd.tickets.len(), 4);
        // Not popping so we can easily reuse it.
        let destination: token::Token = wd.tickets.last().unwrap().clone().into();
        let destination_addr = destination.encode_to_vec();
        assert_eq!(wd.transfer(10, destination_addr), true);
        assert_eq!(wd.pending_tokens.len(), 10);
        // Give us our tokens back
        let mut tokens: Vec<token::Token> = vec![];
        while let Some(tok) = wd.pending_tokens.pop() {
            wd.tokens
                .push(token::Token::decode(tok.as_slice()).unwrap().into());
            tokens.push(token::Token::decode(tok.as_slice()).unwrap());
        }
        assert_eq!(wd.validate().await, true);
        // Now let's try a double spend by clearing the history then retransferring.
        let mut ds_token = tokens.pop().unwrap();
        let ds_id = ds_token.base.as_ref().unwrap().signature.clone();
        ds_token.history.clear();
        wd.tokens.push(ds_token.into());
        let next_dest: token::Token = wd.tickets[1].clone().into();
        assert_eq!(wd.transfer(1, next_dest.encode_to_vec()), true);
        // Now move it back to our token list
        while let Some(tok) = wd.pending_tokens.pop() {
            wd.tokens
                .push(token::Token::decode(tok.as_slice()).unwrap().into());
            tokens.push(token::Token::decode(tok.as_slice()).unwrap());
        }
        // Validate should fail...
        assert_eq!(wd.validate().await, false);
        // The tokenmap recorded evidence a wallet accepts, naming the
        // double spender's pseudonym.
        use briolette_proto::briolette::tokenmap::revocation_data_request::Select;
        use briolette_proto::briolette::tokenmap::token_map_client::TokenMapClient;
        use briolette_proto::briolette::tokenmap::RevocationDataRequest;
        let mut client = TokenMapClient::multiconnect(&tokenmap_uri).await.unwrap();
        let reply = client
            .revocation_data(RevocationDataRequest {
                select: Some(Select::Id(ds_id)),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(reply.entries.len(), 1);
        let data = reply.entries[0].data.clone().unwrap();
        let evidence = data.evidence.unwrap();
        assert_eq!(
            evidence.verify(
                &wd.epoch.ttc_group_public_keys,
                &wd.epoch.mint_keys(),
                &wd.epoch.ticket_trust(),
            ),
            Ok(v0::pseudonym(&data.ttc.unwrap().signature).unwrap())
        );

        teardown();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_double_spenders_group_closes_and_only_honest_wallets_rejoin() {
        use briolette_proto::briolette::registrar::NacGroupsRequest;
        use briolette_proto::briolette::tokenmap::revocation_data_request::Select;
        use briolette_proto::briolette::tokenmap::token_map_client::TokenMapClient;
        use briolette_proto::briolette::tokenmap::RevocationDataRequest;
        let tmp = TempDir::new("briolette-svc").expect("create new TempDir");
        let tokenmap_uri = setup_tokenmap(&tmp).await.unwrap();
        let registrar_uri = setup_registrar(&tmp).await.unwrap();
        let clerk_uri = setup_clerk(&tmp, &tokenmap_uri).await.unwrap();
        let mint_uri = setup_mint(&tmp, tokenmap_uri.clone()).await.unwrap();
        let validate_uri = setup_validate(&tmp, clerk_uri.clone(), tokenmap_uri.clone())
            .await
            .unwrap();
        let mut wallets = vec![];
        for id in [b"rejoin-spender", b"rejoin-honest!"] {
            let mut wd = WalletData::new(
                registrar_uri.to_string(),
                clerk_uri.to_string(),
                mint_uri.to_string(),
                validate_uri.to_string(),
            )
            .unwrap();
            assert!(wd.initialize_keys(id));
            assert!(wd.initialize_credential().await);
            assert!(wd.synchronize().await);
            wallets.push(wd);
        }
        let (mut spender, mut honest) = (wallets.remove(0), wallets.remove(0));
        let first_group = spender.network_credential.group_public_key.clone().unwrap();
        assert_eq!(honest.network_credential.group_public_key, Some(first_group.clone()));

        // The spender pays the same token twice.
        assert!(spender.get_tickets(3).await);
        assert!(spender.withdraw(1).await);
        let to: token::Token = spender.tickets.last().unwrap().clone().into();
        assert!(spender.transfer(1, to.encode_to_vec()));
        let mut token = token::Token::decode(spender.pending_tokens.pop().unwrap().as_slice()).unwrap();
        spender.tokens.push(token.clone().into());
        assert!(spender.validate().await);
        let id = token.base.as_ref().unwrap().signature.clone();
        token.history.clear();
        spender.tokens.push(token.into());
        let to: token::Token = spender.tickets[0].clone().into();
        assert!(spender.transfer(1, to.encode_to_vec()));
        let token = token::Token::decode(spender.pending_tokens.pop().unwrap().as_slice()).unwrap();
        spender.tokens.push(token.into());
        assert!(!spender.validate().await);

        // The epoch generator builds the challenge from the tokenmap's
        // revocation data, and the registrar replaces the group.
        let mut tokenmap = TokenMapClient::multiconnect(&tokenmap_uri).await.unwrap();
        let entries = tokenmap
            .revocation_data(RevocationDataRequest {
                select: Some(Select::Id(id)),
            })
            .await
            .unwrap()
            .into_inner()
            .entries;
        let now = Utc::now().timestamp() as u64;
        let challenges = briolette_clerk::server::double_spend_challenges(&entries, now);
        assert_eq!(challenges.len(), 1);
        assert_eq!(challenges[0].nac_group_public_key, first_group);
        let mut registrar = RegistrarClient::multiconnect(&registrar_uri).await.unwrap();
        let groups = registrar
            .nac_groups_call(NacGroupsRequest {
                challenges,
                trusted_epoch: spender.epoch.epoch_update.clone(),
            })
            .await
            .unwrap()
            .into_inner()
            .groups;
        let open_group = groups[0].group_public_key.clone();
        assert_ne!(open_group, first_group);

        // In an epoch without the first group, the honest wallet rejoins
        // and the double spender can't.
        for wd in [&mut spender, &mut honest] {
            wd.epoch.group_policies = vec![(open_group.clone(), 7)];
        }
        assert!(honest.rejoin().await);
        assert_eq!(honest.network_credential.group_public_key, Some(open_group.clone()));
        assert_eq!(honest.nac_group_history, vec![first_group.clone(), open_group]);
        assert!(!spender.rejoin().await);
        assert_eq!(spender.network_credential.group_public_key, Some(first_group));
        assert!(!spender.rejoin().await);
        teardown();
    }

    /// Replaces a stored ticket token with `change` applied to it.
    fn corrupt_ticket(entry: &mut TicketEntry, change: impl FnOnce(&mut token::Token)) {
        let mut ticket = token::Token::decode(entry.ticket.as_slice()).unwrap();
        change(&mut ticket);
        entry.ticket = ticket.encode_to_vec();
    }

    fn sign_split_transfer(
        base_token: &token::Token,
        recipient: &token::Token,
        split_amount: token::Amount,
        secret_key: &[u8],
    ) -> token::Token {
        let mut tok = base_token.clone();
        let last_sig = tok.base.as_ref().unwrap().signature.clone();
        let base_ticket = tok.base.as_ref().unwrap().transfer.as_ref().unwrap().recipient_ticket().unwrap();
        let committed_credential = tok.linked_token(base_ticket).unwrap().ticket_holder().unwrap().clone();
        let mut transfer = token::Transfer::to_ticket(
            recipient.id().unwrap(),
            vec![token::Tag {
                value: Some(token::tag::Value::SplitValue(split_amount)),
            }],
        );
        transfer.previous_signature = last_sig.clone();
        let serialized_transfer = transfer.encode_to_vec();
        let basename = Some(last_sig);
        let mut signature = vec![];
        assert!(v0::sign(
            &serialized_transfer,
            &committed_credential,
            &secret_key.to_vec(),
            &basename,
            false,
            &mut signature,
        ));
        transfer.previous_signature.clear();
        v0::deflate_signature(&mut signature);
        tok.history.push(token::History {
            transfer: Some(transfer),
            signature,
        });
        tok.link(recipient);
        tok
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn withdraw_and_split_validate() {
        let tmp = TempDir::new("briolette-svc").expect("create new TempDir");
        let tokenmap_uri = setup_tokenmap(&tmp).await.unwrap();
        let registrar_uri = setup_registrar(&tmp).await.unwrap();
        let clerk_uri = setup_clerk(&tmp, &tokenmap_uri).await.unwrap();
        let mint_uri = setup_mint(&tmp, tokenmap_uri.clone()).await.unwrap();
        let validate_uri = setup_validate(&tmp, clerk_uri.clone(), tokenmap_uri.clone())
            .await
            .unwrap();
        let mut wd = WalletData::new(
            registrar_uri.to_string(),
            clerk_uri.to_string(),
            mint_uri.to_string(),
            validate_uri.to_string(),
        )
        .unwrap();
        assert_eq!(wd.initialize_keys(b"test-split"), true);
        assert_eq!(wd.initialize_credential().await, true);
        assert_eq!(wd.synchronize().await, true);
        assert_eq!(wd.get_tickets(5).await, true);
        assert_eq!(wd.withdraw(1).await, true);
        let base_token = token::Token::decode(wd.tokens[0].token.as_slice()).unwrap();
        let dest_a: token::Token = wd.tickets[0].clone().into();
        let dest_b: token::Token = wd.tickets[1].clone().into();
        let dest_c: token::Token = wd.tickets[2].clone().into();

        // An over-split (whole=2 on a 1-unit token) must fail TokenVerify::verify.
        let tok_over = sign_split_transfer(
            &base_token,
            &dest_a,
            token::Amount {
                whole: 2,
                fractional: 0,
                code: token::AmountType::TestToken as i32,
            },
            &wd.transfer_credential.secret_key,
        );
        assert_eq!(
            Err(BrioletteErrorCode::InvalidSplitExceedsValue),
            tok_over.verify(
                wd.transfer_credential.group_public_key.as_ref().unwrap(),
                &wd.epoch.mint_keys(),
                &wd.epoch.ticket_trust(),
            )
        );
        assert_eq!(wd.validate_tokens(&vec![tok_over]).await, false);

        // A valid PoP split pair ({1, 0} and {0, 0}) passes validation, with effective
        // amounts 1 and 0 respectively, while a third branch at the same fork fails.
        let tok_a = sign_split_transfer(
            &base_token,
            &dest_a,
            token::Amount {
                whole: 1,
                fractional: 0,
                code: token::AmountType::TestToken as i32,
            },
            &wd.transfer_credential.secret_key,
        );
        let tok_b = sign_split_transfer(
            &base_token,
            &dest_b,
            token::Amount {
                whole: 0,
                fractional: 0,
                code: token::AmountType::TestToken as i32,
            },
            &wd.transfer_credential.secret_key,
        );
        let tok_c = sign_split_transfer(
            &base_token,
            &dest_c,
            token::Amount {
                whole: 0,
                fractional: 0,
                code: token::AmountType::TestToken as i32,
            },
            &wd.transfer_credential.secret_key,
        );

        assert_eq!(wd.validate_tokens(&vec![tok_a.clone()]).await, true);
        assert_eq!(wd.validate_tokens(&vec![tok_b.clone()]).await, true);
        assert_eq!(TokenEntry::from(tok_a).whole_value, 1);
        assert_eq!(TokenEntry::from(tok_b).whole_value, 0);
        assert_eq!(wd.validate_tokens(&vec![tok_c]).await, false);

        teardown();
    }

    pub fn teardown() {
        // Should be handled buy TempDir
    }
}
