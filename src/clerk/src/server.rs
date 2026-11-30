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
use briolette_proto::briolette::token::{SignedTicket, Ticket, TicketData};
use briolette_proto::briolette::tokenmap::token_map_client::TokenMapClient;
use briolette_proto::briolette::tokenmap::{
    LinkableSignature, RevocationDataEntry, StoreTicketsRequest,
};
use briolette_proto::briolette::{Error as BrioletteError, ErrorCode as BrioletteErrorCode};
use briolette_proto::group_bitfield;
use briolette_proto::BrioletteClientHelper;
use rand::seq::SliceRandom;

use briolette_proto::briolette::Version;

use bytes::Bytes;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};

use briolette_crypto::v0;
use ecdsa::RecoveryId;
use log::*;
use p256::ecdsa::{signature::RandomizedSigner, Signature, SigningKey, VerifyingKey};
use p256::{PublicKey, SecretKey};
use prost::Message;
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;
use std::sync::{Arc, RwLock};
use tonic::transport::Uri;

#[derive(Debug, Clone)]
pub struct BrioletteClerk {
    ticket_signing_key: SigningKey,
    epoch_verifying_key: VerifyingKey,
    epoch_update: Arc<RwLock<Option<EpochUpdate>>>, // Interior Mutability
    pub tokenmap_uri: Uri,
}
// Initially, this will be stored and loaded to persist state.
#[derive(Debug, PartialEq, Clone, Serialize, Deserialize)]
pub struct BrioletteClerkSerializable {
    ticket_signing_key: Vec<u8>,    // Private key
    epoch_verifying_key: PublicKey, // Public key
    epoch_update: Vec<u8>,          // serialized update
    tokenmap_uri: String,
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
                        ticket_signing_key: SigningKey::from_bytes(
                            x.ticket_signing_key.as_slice(),
                        )?,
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

    pub fn write_key(&self, data_file: &Path) -> Result<bool, Box<dyn std::error::Error>> {
        let sk: SecretKey = self.ticket_signing_key.clone().into();
        briolette_proto::write_secret_file(&data_file, sk.to_pkcs8_der().unwrap().as_bytes())?;
        Ok(true)
    }

    pub fn write_public_key(&self, data_file: &Path) -> Result<bool, Box<dyn std::error::Error>> {
        let sk: SecretKey = self.ticket_signing_key.clone().into();
        let pk: PublicKey = sk.public_key();
        std::fs::write(&data_file, pk.to_public_key_der().unwrap().as_bytes())?;
        Ok(true)
    }

    pub fn store(&self, data_file: &Path) -> Result<bool, Box<dyn std::error::Error>> {
        let es = BrioletteClerkSerializable {
            ticket_signing_key: self.ticket_signing_key.to_bytes().as_slice().to_vec(),
            epoch_verifying_key: self.epoch_verifying_key.clone().into(),
            epoch_update: self
                .epoch_update
                .read()
                .unwrap()
                .clone()
                .ok_or(EpochUpdate::default())
                .unwrap_or(EpochUpdate::default())
                .encode_to_vec(),
            tokenmap_uri: self.tokenmap_uri.to_string(),
        };
        briolette_proto::write_secret_file(&data_file, serde_json::to_vec(&es).unwrap())?;
        Ok(true)
    }

    // Generates new keys for ticket signing.
    pub fn new(
        ticket_secret_key: &Vec<u8>,
        epoch_public_key: &VerifyingKey,
        tokenmap_uri: String,
    ) -> Self {
        Self {
            ticket_signing_key: SecretKey::from_pkcs8_der(ticket_secret_key.as_slice())
                .unwrap()
                .into(),
            epoch_verifying_key: epoch_public_key.clone(),
            epoch_update: Arc::new(RwLock::new(None)),
            tokenmap_uri: Uri::try_from(tokenmap_uri).unwrap(),
        }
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
        if request.requests.is_none() {
            return Err(BrioletteError {
                code: BrioletteErrorCode::InvalidMissingFields.into(),
            });
        }

        // Grab a thread-local copy of epoch update
        let eu = self.epoch_update.read().unwrap().clone();
        if eu.is_none() {
            return Err(BrioletteError {
                code: BrioletteErrorCode::InvalidServerState.into(),
            });
        }
        // Check if the NAC and TTC group public keys are in our
        // trusted stack (in EpochUpdate::ExtendedEpochData.
        let eed = eu.clone().unwrap().extended_data.unwrap();
        if eed.ttc_group_public_keys.contains(&request.ttc_public_key) == false {
            return Err(BrioletteError {
                code: BrioletteErrorCode::UnknownTokenTransferGroupPublicKey.into(),
            });
        }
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

        let ed = eu.clone().unwrap().data.unwrap();

        // If they have the wrong epoch, the basename will be incorrect.
        if request.known_epoch < ed.epoch {
            return Err(BrioletteError {
                code: BrioletteErrorCode::EpochUpdateRequired.into(),
            });
        }

        // Serialize TicketRequests and verify the supplied NAC signature.
        let tr_msg = request.requests.clone().unwrap().encode_to_vec();
        let basename = Some(ed.epoch.to_le_bytes().to_vec());
        if v0::verify(
            &request.nac_public_key,
            &basename,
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
        // A request from a challenged NAC group must show that none of its
        // credentials belong to the double spender.
        if let Err(code) =
            check_double_spend_challenges(&eed.double_spend_challenges, ed.epoch, request)
        {
            if code == BrioletteErrorCode::DoubleSpenderDetected {
                warn!("double spender detected in a ticket request");
            }
            return Err(BrioletteError { code: code.into() });
        }
        let mut reply = GetTicketsReply::default();
        // Spray the secret keys all over memory! =)
        let sk: SecretKey = self.ticket_signing_key.clone().into();
        let pk: PublicKey = sk.public_key();
        reply.signing_key = pk.to_public_key_der().unwrap().as_bytes().to_vec();

        // Walk each credential and
        // A. Check if it is in the TTC GPK
        // B. Create and sign a ticket!
        let ticket_requests = request.requests.clone().unwrap().request;
        let Some(groups) = assign_ticket_groups(&ed.group_bitfield, ticket_requests.len()) else {
            return Err(BrioletteError {
                code: BrioletteErrorCode::TicketGroupRevoked.into(),
            });
        };
        for (ticket_req, group_number) in ticket_requests.iter().zip(groups) {
            let ticket = Ticket {
                credential: ticket_req.credential.clone(),
                tags: Some(TicketData {
                    group_number,
                    lifetime,
                    created_on: ed.epoch,
                }),
            };
            // Before signing, let's confirm the credential matches the TTC.
            if v0::credential_in_group(&ticket.credential, &request.ttc_public_key) == false {
                trace!("NAC signature for the ticket request did not verify.");
                return Err(BrioletteError {
                    code: BrioletteErrorCode::CredentialInvalidForGroup.into(),
                });
            }
            // Sign with the ticket server key.
            let serialized_ticket = ticket.encode_to_vec();
            // Fails? sign_recoverable(serialized_ticket.as_slice())
            let mut signature: Vec<u8>;
            let sig: Signature = self
                .ticket_signing_key
                .sign_with_rng(&mut OsRng, serialized_ticket.as_slice());
            signature = sig.to_vec();
            if let Ok(rec_id) =
                RecoveryId::trial_recovery_from_msg(&pk.into(), serialized_ticket.as_slice(), &sig)
            {
                signature.push(rec_id.to_byte());
            } else {
                trace!("Could not find recovery id");
                return Err(BrioletteError {
                    code: BrioletteErrorCode::FailedToSignTicket.into(),
                });
            }
            let signed_ticket = SignedTicket {
                ticket: Some(ticket),
                signature: signature,
            };
            reply.tickets.push(signed_ticket);
        }
        // TODO: Rely on the ticket_store/token_map to track issued tickets to map NAC<>group<>expiration and credential<>nac
        // TODO: optionally track ticket grouping
        let nac_sig = LinkableSignature {
            signature: request.nac_signature.clone(),
            basename: basename.clone().unwrap(),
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

        if !request.data.is_some()
            || !request.extended_data.is_some()
            || request.epoch_signature.len() == 0
            || request.signing_key.len() == 0
        {
            return Err(BrioletteError {
                code: BrioletteErrorCode::InvalidMissingFields.into(),
            });
        }
        let epoch_pk: PublicKey = self.epoch_verifying_key.clone().into();
        let epoch_pk_der: Vec<u8> = epoch_pk.to_public_key_der().unwrap().as_bytes().to_vec();
        request.verify(&epoch_pk_der)?;
        if true {
            // Small block for the lock
            // Update internal state.
            trace!("Grabbing EU write lock...");
            let mut eu = self.epoch_update.write().unwrap();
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

        // Send the update only if the known_epoch is older than the current epoch.
        let mut reply = EpochReply::default();
        if let Some(eu) = self.epoch_update.read().unwrap().clone() {
            let euc = eu.clone();
            let data = euc.data.unwrap();
            if request.known_epoch < data.epoch {
                reply.update = Some(eu);
            }
        } else {
            return Err(BrioletteError {
                code: BrioletteErrorCode::InvalidServerState.into(),
            });
        }

        return Ok(reply);
    }
}

async fn update_ticket_store(
    signed_tickets: Vec<SignedTicket>,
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

/// Random groups for `count` tickets, among those the bitfield covers and
/// doesn't revoke, or None if there are none. The clerk assigns groups so a
/// wallet can't steer clear of revocation by choosing its own.
fn assign_ticket_groups(bitfield: &[u8], count: usize) -> Option<Vec<u32>> {
    let usable = group_bitfield::usable_groups(bitfield);
    if usable.is_empty() {
        return None;
    }
    Some(
        (0..count)
            .map(|_| *usable.choose(&mut OsRng).unwrap())
            .collect(),
    )
}

/// Check a ticket request's answers to the double-spend challenges open at
/// `now` for its NAC group. Each challenge needs one TTC signature per
/// requested credential, made under that credential with the challenge's
/// basename over the serialized ticket requests; a signature whose
/// pseudonym is the double spender's identifies them.
pub fn check_double_spend_challenges(
    challenges: &[DoubleSpendChallenge],
    now: u64,
    request: &GetTicketsRequest,
) -> Result<(), BrioletteErrorCode> {
    let unanswered = BrioletteErrorCode::DoubleSpendChallengeUnanswered;
    let Some(requests) = request.requests.as_ref() else {
        return Err(BrioletteErrorCode::InvalidMissingFields);
    };
    let message = requests.encode_to_vec();
    for challenge in challenges
        .iter()
        .filter(|c| c.nac_group_public_key == request.nac_public_key && c.expires_on > now)
    {
        let response = request
            .challenge_responses
            .iter()
            .find(|r| r.basename == challenge.basename)
            .ok_or(unanswered)?;
        if response.signatures.len() != requests.request.len() {
            return Err(unanswered);
        }
        let basename = Some(challenge.basename.clone());
        for (signature, ticket_request) in response.signatures.iter().zip(&requests.request) {
            if !v0::verify(
                &request.ttc_public_key,
                &basename,
                &Some(ticket_request.credential.clone()),
                signature,
                &message,
            ) {
                return Err(unanswered);
            }
            if v0::pseudonym(signature).as_ref() == Some(&challenge.pseudonym) {
                return Err(BrioletteErrorCode::DoubleSpenderDetected);
            }
        }
    }
    Ok(())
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
        let (Some(ttc), Some(nac)) = (data.ttc.as_ref(), data.nac.as_ref()) else {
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
        ChallengeResponse, EpochData, ExtendedEpochData, TicketRequest, TicketRequests,
    };
    use p256::SecretKey;

    fn clerk_with(policies: Vec<GroupPolicy>, ttc_gpk: &[u8]) -> BrioletteClerk {
        let epoch_key = SecretKey::random(&mut OsRng);
        let extended_data = ExtendedEpochData {
            ttc_group_public_keys: vec![ttc_gpk.to_vec()],
            group_policies: policies,
            ..Default::default()
        };
        BrioletteClerk {
            ticket_signing_key: SecretKey::random(&mut OsRng).into(),
            epoch_verifying_key: epoch_key.public_key().into(),
            epoch_update: Arc::new(RwLock::new(Some(EpochUpdate {
                data: Some(EpochData::default()),
                extended_data: Some(extended_data),
                ..Default::default()
            }))),
            tokenmap_uri: Uri::from_static("http://[::1]:1"),
        }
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
            challenge_responses: vec![],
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
            challenge_responses: vec![],
        };
        (gpk, request)
    }

    #[test]
    fn assigned_groups_are_never_revoked() {
        let mut bitfield = vec![0u8; group_bitfield::bytes_for(64)];
        for g in 0..64 {
            if g != 5 && g != 40 {
                assert!(group_bitfield::revoke(&mut bitfield, g));
            }
        }
        let groups = assign_ticket_groups(&bitfield, 200).unwrap();
        assert_eq!(groups.len(), 200);
        assert!(groups.iter().all(|g| *g == 5 || *g == 40));
        assert!(groups.contains(&5) && groups.contains(&40));
        assert!(group_bitfield::revoke(&mut bitfield, 5));
        assert!(group_bitfield::revoke(&mut bitfield, 40));
        assert_eq!(assign_ticket_groups(&bitfield, 1), None);
        assert_eq!(assign_ticket_groups(&[], 1), None);
    }

    #[tokio::test]
    async fn requested_groups_are_ignored_and_all_revoked_is_refused() {
        let ttc_gpk = b"ttc-group".to_vec();
        let mut some_revoked = vec![0u8; group_bitfield::bytes_for(64)];
        assert!(group_bitfield::revoke(&mut some_revoked, 3));
        let all_revoked = vec![0xffu8; group_bitfield::bytes_for(64)];
        for (bitfield, group, expected) in [
            // A requested group, revoked or not covered, is ignored: the request
            // gets past group assignment and fails on its empty credential.
            (
                &some_revoked,
                3,
                BrioletteErrorCode::CredentialInvalidForGroup,
            ),
            (
                &some_revoked,
                64,
                BrioletteErrorCode::CredentialInvalidForGroup,
            ),
            // With every group revoked there is nothing to assign.
            (&all_revoked, 4, BrioletteErrorCode::TicketGroupRevoked),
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

    fn ticket_requests(member: &TtcMember, count: usize) -> TicketRequests {
        TicketRequests {
            request: (0..count)
                .map(|_| {
                    let mut credential = vec![];
                    assert!(v0::randomize_credential(
                        &member.credential,
                        &mut credential
                    ));
                    TicketRequest {
                        credential,
                        group_number: 0,
                    }
                })
                .collect(),
        }
    }

    /// Answer a challenge for `requests` with `signer`'s key.
    fn answer(requests: &TicketRequests, signer: &TtcMember, basename: &[u8]) -> ChallengeResponse {
        let message = requests.encode_to_vec();
        let bsn = Some(basename.to_vec());
        ChallengeResponse {
            basename: basename.to_vec(),
            signatures: requests
                .request
                .iter()
                .map(|r| {
                    let mut signature = vec![];
                    // A signer that doesn't hold the credential's key still
                    // produces a signature; it just won't verify.
                    v0::sign(
                        &message,
                        &r.credential,
                        &signer.secret_key,
                        &bsn,
                        false,
                        &mut signature,
                    );
                    signature
                })
                .collect(),
        }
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
    fn double_spend_challenges_identify_only_the_double_spender() {
        let (ttc_gpk, members) = ttc_group(2);
        let (spender, honest) = (&members[0], &members[1]);
        let basename = b"sig-before-the-double-spend".to_vec();
        let nac_group = b"nac-group".to_vec();
        let now = 1_000;
        let challenge = DoubleSpendChallenge {
            basename: basename.clone(),
            pseudonym: pseudonym_of(spender, &basename),
            nac_group_public_key: nac_group.clone(),
            expires_on: now + 100,
        };
        let request =
            |requests: &TicketRequests, responses: Vec<ChallengeResponse>| GetTicketsRequest {
                version: Version::Current.into(),
                known_epoch: now,
                nac_public_key: nac_group.clone(),
                ttc_public_key: ttc_gpk.clone(),
                requests: Some(requests.clone()),
                nac_signature: vec![],
                challenge_responses: responses,
            };
        let check =
            |r: &GetTicketsRequest| check_double_spend_challenges(&[challenge.clone()], now, r);
        let unanswered = Err(BrioletteErrorCode::DoubleSpendChallengeUnanswered);

        // An honest wallet answers and passes.
        let honest_requests = ticket_requests(honest, 3);
        let honest_answer = answer(&honest_requests, honest, &basename);
        assert_eq!(
            check(&request(&honest_requests, vec![honest_answer.clone()])),
            Ok(())
        );
        // Not answering, answering for fewer credentials, or with another basename.
        assert_eq!(check(&request(&honest_requests, vec![])), unanswered);
        let mut short = honest_answer.clone();
        short.signatures.pop();
        assert_eq!(check(&request(&honest_requests, vec![short])), unanswered);
        let other_basename = answer(&honest_requests, honest, b"another-basename");
        assert_eq!(
            check(&request(&honest_requests, vec![other_basename])),
            unanswered
        );
        // An accomplice can't answer for the double spender's credentials.
        let spender_requests = ticket_requests(spender, 2);
        let by_accomplice = answer(&spender_requests, honest, &basename);
        assert_eq!(
            check(&request(&spender_requests, vec![by_accomplice])),
            unanswered
        );
        // Nor with valid signatures under its own credentials.
        let message = spender_requests.encode_to_vec();
        let own_credentials = ChallengeResponse {
            basename: basename.clone(),
            signatures: ticket_requests(honest, 2)
                .request
                .iter()
                .map(|r| {
                    let mut signature = vec![];
                    let bsn = Some(basename.clone());
                    assert!(v0::sign(
                        &message,
                        &r.credential,
                        &honest.secret_key,
                        &bsn,
                        false,
                        &mut signature
                    ));
                    assert!(v0::verify(&ttc_gpk, &bsn, &None, &signature, &message));
                    signature
                })
                .collect(),
        };
        assert_eq!(
            check(&request(&spender_requests, vec![own_credentials])),
            unanswered
        );
        // The double spender answering truthfully is identified.
        let by_spender = answer(&spender_requests, spender, &basename);
        assert_eq!(
            check(&request(&spender_requests, vec![by_spender])),
            Err(BrioletteErrorCode::DoubleSpenderDetected)
        );
        // Other NAC groups, and expired challenges, aren't challenged.
        let mut elsewhere = request(&spender_requests, vec![]);
        elsewhere.nac_public_key = b"other-nac-group".to_vec();
        assert_eq!(check(&elsewhere), Ok(()));
        assert_eq!(
            check_double_spend_challenges(
                &[challenge.clone()],
                now + 100,
                &request(&spender_requests, vec![])
            ),
            Ok(())
        );
    }

    #[test]
    fn challenges_come_from_open_revocations() {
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
                ..Default::default()
            }),
            created_on: 0,
        };
        let challenges = double_spend_challenges(
            &[
                entry(vec![1_050, 1_100], ds_signature.clone()),
                // All its groups expired.
                entry(vec![900], ds_signature.clone()),
                // No pseudonym to challenge with.
                entry(vec![1_100], vec![1, 2, 3]),
            ],
            1_000,
        );
        assert_eq!(challenges.len(), 1);
        assert_eq!(challenges[0].basename, basename);
        assert_eq!(
            challenges[0].pseudonym,
            pseudonym_of(&members[0], &basename)
        );
        assert_eq!(challenges[0].nac_group_public_key, b"nac-group".to_vec());
        assert_eq!(challenges[0].expires_on, 1_100);
    }

    #[tokio::test]
    async fn get_tickets_enforces_double_spend_challenges() {
        let ttc_gpk = b"ttc-group".to_vec();
        let (nac_gpk, request) = signed_ticket_request(&ttc_gpk, &[0]);
        let clerk = clerk_with(
            vec![GroupPolicy {
                nac_group_public_key: nac_gpk.clone(),
                ticket_lifetime: 7,
            }],
            &ttc_gpk,
        );
        {
            let mut eu = clerk.epoch_update.write().unwrap();
            let eu = eu.as_mut().unwrap();
            eu.data = Some(EpochData {
                epoch: 0,
                group_bitfield: vec![0u8; group_bitfield::bytes_for(64)],
                ..Default::default()
            });
            eu.extended_data.as_mut().unwrap().double_spend_challenges =
                vec![DoubleSpendChallenge {
                    basename: b"sig-before".to_vec(),
                    pseudonym: vec![1; 65],
                    nac_group_public_key: nac_gpk,
                    expires_on: 100,
                }];
        }
        let err = clerk.get_tickets_impl(&request).await.unwrap_err();
        assert_eq!(
            err.code,
            i32::from(BrioletteErrorCode::DoubleSpendChallengeUnanswered)
        );
    }
}
