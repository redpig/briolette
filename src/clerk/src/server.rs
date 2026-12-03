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

use briolette_proto::briolette::clerk::{
    AddEpochReply, DoubleSpendChallenge, EpochReply, EpochRequest, EpochUpdate, EpochVerify,
    GetTicketsReply, GetTicketsRequest, GroupPolicy,
};
use briolette_proto::briolette::token::Token;
use briolette_proto::briolette::tokenmap::token_map_client::TokenMapClient;
use briolette_proto::briolette::tokenmap::{
    LinkableSignature, RevocationDataEntry, StoreTicketsRequest,
};
use briolette_proto::briolette::{Error as BrioletteError, ErrorCode as BrioletteErrorCode};
use briolette_proto::group_bitfield;
use briolette_proto::BrioletteClientHelper;

use briolette_proto::briolette::Version;

use bytes::Bytes;
use p256::pkcs8::EncodePublicKey;

use briolette_crypto::v0;
use log::*;
use p256::ecdsa::VerifyingKey;
use p256::PublicKey;
use prost::Message;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use tonic::transport::Uri;

/// The clerk keeps the current epoch and is the treasury for ticket
/// tokens: it issues minted tickets from the stock in `ticket_dir` (see
/// tickets.rs) to the credentials wallets request them for.
#[derive(Debug, Clone)]
pub struct BrioletteClerk {
    pub ticket_dir: PathBuf,
    epoch_verifying_key: VerifyingKey,
    epoch_update: Arc<RwLock<Option<EpochUpdate>>>, // Interior Mutability
    pub tokenmap_uri: Uri,
}
// Initially, this will be stored and loaded to persist state.
#[derive(Debug, PartialEq, Clone, Serialize, Deserialize)]
pub struct BrioletteClerkSerializable {
    #[serde(default = "default_ticket_dir")]
    ticket_dir: String,
    epoch_verifying_key: PublicKey, // Public key
    epoch_update: Vec<u8>,          // serialized update
    tokenmap_uri: String,
}

fn default_ticket_dir() -> String {
    "data/clerk".to_string()
}

#[derive(Debug, Clone, Default)]
pub struct ClerkError {}
impl fmt::Display for ClerkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ClerkError placeholder")
    }
}
impl std::error::Error for ClerkError {}

impl BrioletteClerk {
    pub fn load(data_file: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        // Open the file in read-only mode with buffer.
        let maybe_clerk = std::fs::read(data_file);
        if let Ok(clerk) = maybe_clerk {
            match serde_json::from_slice::<BrioletteClerkSerializable>(&clerk) {
                Ok(x) => {
                    let mut eu: Option<EpochUpdate> = None;
                    if x.epoch_update.len() > 0 {
                        if let Ok(maybe_eu) = EpochUpdate::decode(Bytes::from(x.epoch_update)) {
                            eu = Some(maybe_eu);
                        }
                    }
                    let vk: VerifyingKey = x.epoch_verifying_key.into();
                    Ok(BrioletteClerk {
                        ticket_dir: PathBuf::from(x.ticket_dir),
                        epoch_verifying_key: vk,
                        epoch_update: Arc::new(RwLock::new(eu)),
                        tokenmap_uri: Uri::try_from(x.tokenmap_uri)?,
                    })
                }
                Err(e) => Err(Box::new(e)),
            }
        } else {
            Err(Box::new(ClerkError::default()))
        }
    }

    pub fn store(&self, data_file: &Path) -> Result<bool, Box<dyn std::error::Error>> {
        let es = BrioletteClerkSerializable {
            ticket_dir: self.ticket_dir.to_string_lossy().to_string(),
            epoch_verifying_key: self.epoch_verifying_key.clone().into(),
            epoch_update: read(&self.epoch_update)
                .clone()
                .unwrap_or_default()
                .encode_to_vec(),
            tokenmap_uri: self.tokenmap_uri.to_string(),
        };
        briolette_proto::write_secret_file(&data_file, serde_json::to_vec(&es)?)?;
        Ok(true)
    }

    pub fn new(
        ticket_dir: &Path,
        epoch_public_key: &VerifyingKey,
        tokenmap_uri: String,
    ) -> Result<Self, tonic::codegen::http::uri::InvalidUri> {
        Ok(Self {
            ticket_dir: ticket_dir.to_path_buf(),
            epoch_verifying_key: epoch_public_key.clone(),
            epoch_update: Arc::new(RwLock::new(None)),
            tokenmap_uri: Uri::try_from(tokenmap_uri)?,
        })
    }

    // We always provide a non-async implementation for cleaner testing.
    // It also allows migration to different wrapping frameworks.
    pub async fn get_tickets_impl(
        &self,
        request: &GetTicketsRequest,
    ) -> Result<GetTicketsReply, BrioletteError> {
        trace!("get_tickets: request = {:?}", &request);
        // 1. Validate the version
        if request.version != Version::Current as i32 {
            return Err(BrioletteError {
                code: BrioletteErrorCode::InvalidVersion.into(),
            });
        }

        // 2. Check for the ticket requests
        let Some(ticket_requests) = request.requests.as_ref() else {
            return Err(BrioletteError {
                code: BrioletteErrorCode::InvalidMissingFields.into(),
            });
        };

        // Grab a thread-local copy of epoch update, with its extended data
        // (the NAC and TTC group public keys this clerk trusts) and data.
        let eu = read(&self.epoch_update).clone();
        let Some((eed, ed)) = eu.and_then(|eu| Some((eu.extended_data?, eu.data?))) else {
            return Err(BrioletteError {
                code: BrioletteErrorCode::InvalidServerState.into(),
            });
        };
        // Only NAC groups listed in the epoch may request tickets, and each
        // gets its own ticket lifetime.
        let Some(lifetime) =
            ticket_lifetime_for_nac_group(&eed.group_policies, &request.nac_public_key)
        else {
            trace!("ticket request from a NAC group the epoch doesn't list");
            return Err(BrioletteError {
                code: BrioletteErrorCode::UnknownNetworkAccessGroupPublicKey.into(),
            });
        };
        // TODO Add error that redirects the caller back to their registrar to get
        //      a new credential after signing with a revoked pseudonym. The other
        //      option is to do that here as well.
        // TODO Add pseudonym extraction and storage per-epoch to limit ticket
        //      requests


        // If they have the wrong epoch, the basename will be incorrect.
        if request.known_epoch < ed.epoch {
            return Err(BrioletteError {
                code: BrioletteErrorCode::EpochUpdateRequired.into(),
            });
        }
        // The TTC group must be listed, and not retired by the epoch the
        // tickets start in.
        let ttc_groups: Vec<_> = eed
            .ttc_group_public_keys
            .iter()
            .filter(|k| k.key == request.ttc_public_key)
            .collect();
        if ttc_groups.is_empty() {
            return Err(BrioletteError {
                code: BrioletteErrorCode::UnknownTokenTransferGroupPublicKey.into(),
            });
        }
        if !ttc_groups.iter().any(|k| k.trusted_on(ed.epoch)) {
            trace!("ticket request for a retired TTC group");
            return Err(BrioletteError {
                code: BrioletteErrorCode::RetiredGroupKey.into(),
            });
        }

        // Serialize TicketRequests and verify the supplied NAC signature.
        let tr_msg = ticket_requests.encode_to_vec();
        let basename = ed.epoch.to_le_bytes().to_vec();
        if v0::verify(
            &request.nac_public_key,
            &Some(basename.clone()),
            &None,
            &request.nac_signature,
            &tr_msg,
        ) == false
        {
            trace!("NAC signature for the ticket request did not verify.");
            return Err(BrioletteError {
                code: BrioletteErrorCode::InvalidSignature.into(),
            });
        }
        // Check every request before issuing any: each group must be one the
        // epoch covers and not revoked, and each credential in the TTC group.
        let requests = ticket_requests.request.clone();
        for ticket_req in &requests {
            if ticket_req.group_number >= group_bitfield::group_count(&ed.group_bitfield) {
                return Err(BrioletteError {
                    code: BrioletteErrorCode::InvalidTicketGroup.into(),
                });
            }
            if group_bitfield::is_revoked(&ed.group_bitfield, ticket_req.group_number) {
                return Err(BrioletteError {
                    code: BrioletteErrorCode::TicketGroupRevoked.into(),
                });
            }
            if v0::credential_in_group(&ticket_req.credential, &request.ttc_public_key) == false {
                trace!("a requested credential isn't in the TTC group");
                return Err(BrioletteError {
                    code: BrioletteErrorCode::CredentialInvalidForGroup.into(),
                });
            }
        }

        // Issue each a ticket minted for the NAC group's lifetime class, in
        // the group it asked for, from that class's treasury.
        let (_, treasury_secret_key) =
            crate::tickets::treasury(&self.ticket_dir, lifetime).map_err(|e| {
                error!("no treasury for ticket lifetime {lifetime}: {e}");
                BrioletteError {
                    code: BrioletteErrorCode::InvalidServerState.into(),
                }
            })?;
        let mut reply = GetTicketsReply::default();
        for ticket_req in &requests {
            let taken = crate::tickets::take_from_stock(
                &self.ticket_dir,
                lifetime,
                ed.epoch,
                ticket_req.group_number,
            );
            let Ok(Some(mut ticket)) = taken else {
                error!(
                    "no minted tickets left for lifetime {lifetime}, group {}",
                    ticket_req.group_number
                );
                return Err(BrioletteError {
                    code: BrioletteErrorCode::TicketStockExhausted.into(),
                });
            };
            ticket
                .issue_ticket(&ticket_req.credential, &treasury_secret_key)
                .map_err(|code| BrioletteError { code: code.into() })?;
            reply.tickets.push(ticket);
        }
        // TODO: Rely on the ticket_store/token_map to track issued tickets to map NAC<>group<>expiration and credential<>nac
        // TODO: optionally track ticket grouping
        let nac_sig = LinkableSignature {
            signature: request.nac_signature.clone(),
            basename,
            group_public_key: request.nac_public_key.clone(),
        };
        if update_ticket_store(reply.tickets.clone(), nac_sig, &self.tokenmap_uri).await == false {
            // Do not issue tickets if we can't store them.
            // The system would operate fine, but we would be unable to relink to the NAC on
            // abuse.
            return Err(BrioletteError {
                code: BrioletteErrorCode::TokenMapFailure.into(),
            });
        }

        // 4. Return the new tickets.
        return Ok(reply);
    }
    // We always provide a non-async implementation for cleaner testing.
    // It also allows migration to different wrapping frameworks.
    pub fn add_epoch_impl(&self, request: &EpochUpdate) -> Result<AddEpochReply, BrioletteError> {
        // Validate request
        if request.version != Version::Current as i32 {
            return Err(BrioletteError {
                code: BrioletteErrorCode::InvalidVersion.into(),
            });
        }

        let Some(eed) = request.extended_data.as_ref().filter(|_| {
            request.data.is_some()
                && request.epoch_signature.len() != 0
                && request.signing_key.len() != 0
        }) else {
            return Err(BrioletteError {
                code: BrioletteErrorCode::InvalidMissingFields.into(),
            });
        };
        let epoch_pk: PublicKey = self.epoch_verifying_key.clone().into();
        let Ok(epoch_pk_der) = epoch_pk.to_public_key_der() else {
            return Err(BrioletteError {
                code: BrioletteErrorCode::InvalidServerState.into(),
            });
        };
        request.verify(&epoch_pk_der.as_bytes().to_vec())?;
        eed.check_ticket_classes()?;
        if true {
            // Small block for the lock
            // Update internal state.
            trace!("Grabbing EU write lock...");
            let mut eu = write(&self.epoch_update);
            trace!("Got it!");
            *eu = Some(request.clone());
            trace!("Releasing write lock...");
        }
        // Store our latest state
        // TODO: PARAMETERIZE
        trace!("Writing to disk...");
        if let Err(_e) = self.store(&Path::new("data/clerk/clerk.state")) {
            return Err(BrioletteError {
                code: BrioletteErrorCode::ServerDiskError.into(),
            });
        }
        let reply = AddEpochReply::default();
        trace!("Sending the reply....");
        Ok(reply)
    }
    pub fn get_epoch_impl(&self, request: &EpochRequest) -> Result<EpochReply, BrioletteError> {
        trace!("get_tickets: request = {:?}", &request);
        // 1. Validate the version
        if request.version != Version::Current as i32 {
            return Err(BrioletteError {
                code: BrioletteErrorCode::InvalidVersion.into(),
            });
        }

        // Send the update only if the known_epoch is older than the current
        // epoch, and its extended data only if the requester doesn't hold it.
        let mut reply = EpochReply::default();
        if let Some(eu) = read(&self.epoch_update).clone() {
            let epoch = eu.data.as_ref().map_or(0, |d| d.epoch);
            if request.known_epoch < epoch {
                reply.update = Some(eu.for_extended_data_holder(&request.known_extended_data_hash));
            }
        } else {
            return Err(BrioletteError {
                code: BrioletteErrorCode::InvalidServerState.into(),
            });
        }

        return Ok(reply);
    }
}

/// Reads `lock`. A lock is poisoned only by a panic while it is held, and
/// none of the clerk's code panics, so a poisoned lock is read as is.
fn read<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|e| e.into_inner())
}

/// Writes `lock`, as read() reads it.
fn write<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|e| e.into_inner())
}

async fn update_ticket_store(
    signed_tickets: Vec<Token>,
    nac: LinkableSignature,
    tokenmap_uri: &Uri,
) -> bool {
    match TokenMapClient::multiconnect(tokenmap_uri).await {
        Ok(mut client) => {
            trace!("update_ticket_store: Connected to tokenmap!");
            let request = StoreTicketsRequest {
                tickets: signed_tickets,
                nac: Some(nac),
            };
            match client.store_tickets(request).await {
                Ok(_) => {
                    trace!("Updated ticket store!");
                    return true;
                }
                Err(e) => {
                    error!("RPC[clerk->tokenmap] store_tickets: failed to connect to tokenmap service [{:?}]", e);
                }
            };
        }
        Err(e) => {
            error!("RPC[clerk->tokenmap] update_ticket_store: failed to connect to tokenmap service [{:?}]", e);
        }
    }
    error!("update_ticket_store: RPC store_tickets call failed!");
    return false;
}

/// The double-spend challenges for the revocations open at `now`: for each,
/// the double spend's basename and the double spender's TTC pseudonym under
/// it, their NAC group, and the latest expiration of their revoked groups.
pub fn double_spend_challenges(
    entries: &[RevocationDataEntry],
    now: u64,
) -> Vec<DoubleSpendChallenge> {
    let mut challenges = vec![];
    for data in entries.iter().filter_map(|e| e.data.as_ref()) {
        // Wallets don't answer a challenge without evidence, so publishing one
        // would only lock its NAC group out of tickets.
        let (Some(ttc), Some(nac), Some(evidence)) =
            (data.ttc.as_ref(), data.nac.as_ref(), data.evidence.as_ref())
        else {
            continue;
        };
        let Some(pseudonym) = v0::pseudonym(&ttc.signature) else {
            continue;
        };
        let expires_on = data.groups.iter().map(|g| g.expiration).max().unwrap_or(0);
        if expires_on > now {
            challenges.push(DoubleSpendChallenge {
                basename: ttc.basename.clone(),
                pseudonym,
                nac_group_public_key: nac.group_public_key.clone(),
                expires_on,
                evidence: Some(evidence.clone()),
            });
        }
    }
    challenges
}

/// The ticket lifetime for a NAC group, or None if the group may not
/// request tickets.
fn ticket_lifetime_for_nac_group(
    policies: &[GroupPolicy],
    nac_group_public_key: &[u8],
) -> Option<u32> {
    policies
        .iter()
        .find(|p| p.nac_group_public_key == nac_group_public_key)
        .map(|p| p.ticket_lifetime)
}

#[cfg(test)]
mod tests {
    use super::*;
    use briolette_proto::briolette::clerk::{
        EpochData, ExtendedEpochData, TicketRequest, TicketRequests,
    };
    use briolette_proto::briolette::token::TrustedKey;
    use p256::SecretKey;
    use rand_core::OsRng;

    fn clerk_with(policies: Vec<GroupPolicy>, ttc_gpk: &[u8]) -> BrioletteClerk {
        let epoch_key = SecretKey::random(&mut OsRng);
        let extended_data = ExtendedEpochData {
            ttc_group_public_keys: vec![TrustedKey::current(ttc_gpk.to_vec())],
            group_policies: policies,
            ..Default::default()
        };
        BrioletteClerk {
            ticket_dir: std::env::temp_dir().join("briolette-clerk-tests-no-stock"),
            epoch_verifying_key: epoch_key.public_key().into(),
            epoch_update: Arc::new(RwLock::new(Some(EpochUpdate {
                data: Some(EpochData {
                    epoch: 100,
                    extended_epoch_data_hash: extended_data.hash(),
                    ..Default::default()
                }),
                extended_data: Some(extended_data),
                ..Default::default()
            }))),
            tokenmap_uri: Uri::from_static("http://[::1]:1"),
        }
    }

    #[test]
    fn an_epoch_carries_its_extended_data_only_to_those_without_it() {
        let clerk = clerk_with(vec![], b"ttc-group");
        let held = clerk.epoch_update.read().unwrap().clone().unwrap();
        let hash = held.data.as_ref().unwrap().extended_epoch_data_hash.clone();
        let get = |known_epoch, known_extended_data_hash: &[u8]| {
            clerk
                .get_epoch_impl(&EpochRequest {
                    known_epoch,
                    known_extended_data_hash: known_extended_data_hash.to_vec(),
                    ..Default::default()
                })
                .unwrap()
                .update
        };
        // A requester without the extended data, or with other extended
        // data, gets it.
        assert_eq!(get(0, b""), Some(held.clone()));
        assert_eq!(get(0, b"another"), Some(held.clone()));
        // One that holds it gets the epoch alone.
        let without = get(0, &hash).unwrap();
        assert_eq!(without.extended_data, None);
        assert_eq!(without.data, held.data);
        // One that is current gets nothing.
        assert_eq!(get(100, b""), None);
    }

    #[test]
    fn an_epoch_with_too_many_ticket_classes_is_refused() {
        use briolette_proto::briolette::token::TicketClass;
        use p256::ecdsa::{signature::Signer, Signature, SigningKey};
        let key = SigningKey::random(&mut OsRng);
        let clerk = BrioletteClerk::new(
            &std::env::temp_dir(),
            key.verifying_key(),
            "http://[::1]:1".to_string(),
        )
        .unwrap();
        let bundle = ExtendedEpochData {
            ticket_classes: [1, 2, 3, 7, 30]
                .iter()
                .map(|l| TicketClass {
                    lifetime: *l,
                    mint_keys: vec![],
                })
                .collect(),
            ..Default::default()
        };
        let data = EpochData {
            epoch: 1,
            extended_epoch_data_hash: bundle.hash(),
            ..Default::default()
        };
        let signature: Signature = key.sign(&data.encode_to_vec());
        let update = EpochUpdate {
            epoch_signature: signature.to_vec(),
            signing_key: b"unused".to_vec(),
            data: Some(data),
            extended_data: Some(bundle),
            ..Default::default()
        };
        let err = clerk.add_epoch_impl(&update).unwrap_err();
        assert_eq!(err.code, BrioletteErrorCode::InvalidTicketClasses as i32);
    }

    #[test]
    fn ticket_lifetime_is_per_nac_group() {
        let policies = vec![
            GroupPolicy {
                nac_group_public_key: b"low".to_vec(),
                ticket_lifetime: 1,
            },
            GroupPolicy {
                nac_group_public_key: b"high".to_vec(),
                ticket_lifetime: 30,
            },
        ];
        assert_eq!(ticket_lifetime_for_nac_group(&policies, b"low"), Some(1));
        assert_eq!(ticket_lifetime_for_nac_group(&policies, b"high"), Some(30));
        assert_eq!(ticket_lifetime_for_nac_group(&policies, b"other"), None);
        assert_eq!(ticket_lifetime_for_nac_group(&[], b"low"), None);
    }

    #[tokio::test]
    async fn tickets_are_refused_to_an_unlisted_nac_group() {
        let ttc_gpk = b"ttc-group".to_vec();
        let policies = vec![GroupPolicy {
            nac_group_public_key: b"listed".to_vec(),
            ticket_lifetime: 7,
        }];
        let request = |nac: &[u8]| GetTicketsRequest {
            version: Version::Current.into(),
            known_epoch: 0,
            nac_public_key: nac.to_vec(),
            ttc_public_key: ttc_gpk.clone(),
            requests: Some(TicketRequests {
                request: vec![TicketRequest {
                    credential: vec![],
                    group_number: 0,
                }],
            }),
            nac_signature: vec![],
        };
        let refused = i32::from(BrioletteErrorCode::UnknownNetworkAccessGroupPublicKey);
        // A group the epoch doesn't list is refused before anything else.
        let clerk = clerk_with(policies.clone(), &ttc_gpk);
        assert_eq!(
            clerk
                .get_tickets_impl(&request(b"self-made"))
                .await
                .unwrap_err()
                .code,
            refused
        );
        // With no policies at all, every group is refused.
        let clerk = clerk_with(vec![], &ttc_gpk);
        assert_eq!(
            clerk
                .get_tickets_impl(&request(b"listed"))
                .await
                .unwrap_err()
                .code,
            refused
        );
        // A listed group gets past the check (and then fails on its empty signature).
        let clerk = clerk_with(policies, &ttc_gpk);
        let err = clerk
            .get_tickets_impl(&request(b"listed"))
            .await
            .unwrap_err();
        assert_ne!(err.code, refused);
    }

    /// A NAC group, and a ticket request signed by one of its members.
    fn signed_ticket_request(ttc_gpk: &[u8], groups: &[u32]) -> (Vec<u8>, GetTicketsRequest) {
        let (mut isk, mut gpk, mut sk, mut pk) = (vec![], vec![], vec![], vec![]);
        assert!(v0::generate_issuer_keypair(&mut isk, &mut gpk));
        let nonce = b"nac-member".to_vec();
        assert!(v0::generate_wallet_keypair(&nonce, &mut sk, &mut pk));
        let (mut cred, mut cred_sig) = (vec![], vec![]);
        assert!(v0::issue_credential(
            &pk,
            &isk,
            &nonce,
            &mut cred,
            &mut cred_sig
        ));
        let requests = TicketRequests {
            request: groups
                .iter()
                .map(|g| TicketRequest {
                    credential: vec![],
                    group_number: *g,
                })
                .collect(),
        };
        let basename = Some(0u64.to_le_bytes().to_vec());
        let mut nac_signature = vec![];
        assert!(v0::sign(
            &requests.encode_to_vec(),
            &cred,
            &sk,
            &basename,
            true,
            &mut nac_signature
        ));
        let request = GetTicketsRequest {
            version: Version::Current.into(),
            known_epoch: 0,
            nac_public_key: gpk.clone(),
            ttc_public_key: ttc_gpk.to_vec(),
            requests: Some(requests),
            nac_signature,
        };
        (gpk, request)
    }

    #[tokio::test]
    async fn tickets_are_refused_in_revoked_or_uncovered_groups() {
        let ttc_gpk = b"ttc-group".to_vec();
        let mut bitfield = vec![0u8; group_bitfield::bytes_for(64)];
        assert!(group_bitfield::revoke(&mut bitfield, 3));
        for (group, expected) in [
            (3, BrioletteErrorCode::TicketGroupRevoked),
            (64, BrioletteErrorCode::InvalidTicketGroup),
            // Past the group checks, the empty credential isn't in the TTC group.
            (4, BrioletteErrorCode::CredentialInvalidForGroup),
        ] {
            let (nac_gpk, request) = signed_ticket_request(&ttc_gpk, &[group]);
            let clerk = clerk_with(
                vec![GroupPolicy {
                    nac_group_public_key: nac_gpk,
                    ticket_lifetime: 7,
                }],
                &ttc_gpk,
            );
            clerk.epoch_update.write().unwrap().as_mut().unwrap().data = Some(EpochData {
                epoch: 0,
                group_bitfield: bitfield.clone(),
                ..Default::default()
            });
            let err = clerk.get_tickets_impl(&request).await.unwrap_err();
            assert_eq!(err.code, i32::from(expected), "group {group}");
        }
    }

    #[tokio::test]
    async fn tickets_are_refused_for_a_retired_or_unknown_ttc_group() {
        let ttc_gpk = b"ttc-group".to_vec();
        let (nac_gpk, mut request) = signed_ticket_request(&ttc_gpk, &[0]);
        request.known_epoch = 100;
        let clerk = clerk_with(
            vec![GroupPolicy {
                nac_group_public_key: nac_gpk,
                ticket_lifetime: 7,
            }],
            &ttc_gpk,
        );
        // The epoch is 100.
        let retire = |until| {
            let mut eu = clerk.epoch_update.write().unwrap();
            let bundle = eu.as_mut().unwrap().extended_data.as_mut().unwrap();
            bundle.ttc_group_public_keys[0].until = until;
        };
        let code = |request| {
            let clerk = &clerk;
            async move {
                let err = clerk.get_tickets_impl(&request).await.unwrap_err();
                BrioletteErrorCode::try_from(err.code).unwrap()
            }
        };
        // Past the group check, the request is signed for epoch 0.
        retire(101);
        assert_eq!(code(request.clone()).await, BrioletteErrorCode::InvalidSignature);
        retire(100);
        assert_eq!(code(request.clone()).await, BrioletteErrorCode::RetiredGroupKey);
        let mut unknown = request.clone();
        unknown.ttc_public_key = b"another group".to_vec();
        assert_eq!(
            code(unknown).await,
            BrioletteErrorCode::UnknownTokenTransferGroupPublicKey
        );
    }

    /// A TTC member: its credential and secret key.
    struct TtcMember {
        credential: Vec<u8>,
        secret_key: Vec<u8>,
    }

    fn ttc_group(count: usize) -> (Vec<u8>, Vec<TtcMember>) {
        let (mut isk, mut gpk) = (vec![], vec![]);
        assert!(v0::generate_issuer_keypair(&mut isk, &mut gpk));
        let members = (0..count)
            .map(|i| {
                let nonce = format!("ttc-member-{i}").into_bytes();
                let (mut sk, mut pk, mut cred, mut cred_sig) = (vec![], vec![], vec![], vec![]);
                assert!(v0::generate_wallet_keypair(&nonce, &mut sk, &mut pk));
                assert!(v0::issue_credential(
                    &pk,
                    &isk,
                    &nonce,
                    &mut cred,
                    &mut cred_sig
                ));
                TtcMember {
                    credential: cred,
                    secret_key: sk,
                }
            })
            .collect();
        (gpk, members)
    }

    /// The double spender's pseudonym under `basename`.
    fn pseudonym_of(member: &TtcMember, basename: &[u8]) -> Vec<u8> {
        let mut signature = vec![];
        assert!(v0::sign(
            &b"any".to_vec(),
            &member.credential,
            &member.secret_key,
            &Some(basename.to_vec()),
            true,
            &mut signature
        ));
        v0::pseudonym(&signature).unwrap()
    }

    #[test]
    fn challenges_come_from_open_revocations() {
        use briolette_proto::briolette::token::DoubleSpendEvidence;
        use briolette_proto::briolette::tokenmap::{Group, RevocationData};
        let (_, members) = ttc_group(1);
        let basename = b"sig-before".to_vec();
        let mut ds_signature = vec![];
        assert!(v0::sign(
            &b"transfer".to_vec(),
            &members[0].credential,
            &members[0].secret_key,
            &Some(basename.clone()),
            true,
            &mut ds_signature
        ));
        // Token history signatures are stored deflated.
        v0::deflate_signature(&mut ds_signature);
        let entry = |groups: Vec<u64>, signature: Vec<u8>| RevocationDataEntry {
            id: vec![],
            data: Some(RevocationData {
                nac: Some(LinkableSignature {
                    group_public_key: b"nac-group".to_vec(),
                    ..Default::default()
                }),
                ttc: Some(LinkableSignature {
                    signature,
                    basename: basename.clone(),
                    group_public_key: vec![],
                }),
                groups: groups
                    .into_iter()
                    .enumerate()
                    .map(|(i, expiration)| Group {
                        number: i as u32,
                        expiration,
                    })
                    .collect(),
                evidence: Some(DoubleSpendEvidence {
                    basename: basename.clone(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            created_on: 0,
        };
        let mut without_evidence = entry(vec![1_100], ds_signature.clone());
        without_evidence.data.as_mut().unwrap().evidence = None;
        let challenges = double_spend_challenges(
            &[
                entry(vec![1_050, 1_100], ds_signature.clone()),
                // All its groups expired.
                entry(vec![900], ds_signature.clone()),
                // No pseudonym to challenge with.
                entry(vec![1_100], vec![1, 2, 3]),
                // Nothing a wallet would answer.
                without_evidence,
            ],
            1_000,
        );
        assert_eq!(challenges.len(), 1);
        assert_eq!(challenges[0].evidence.as_ref().unwrap().basename, basename);
        assert_eq!(challenges[0].basename, basename);
        assert_eq!(
            challenges[0].pseudonym,
            pseudonym_of(&members[0], &basename)
        );
        assert_eq!(challenges[0].nac_group_public_key, b"nac-group".to_vec());
        assert_eq!(challenges[0].expires_on, 1_100);
    }

}
