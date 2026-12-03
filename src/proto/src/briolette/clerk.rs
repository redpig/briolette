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

tonic::include_proto!("briolette.clerk");
use crate::briolette::token::{self, TrustedKey};
use crate::briolette::ErrorCode as BrioletteErrorCode;
use crate::BrioletteClientHelper;
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use p256::PublicKey;
use prost::Message;
use sha2::{Digest, Sha256};

pub trait EpochVerify {
    fn verify(&self, public_key_der: &Vec<u8>) -> Result<bool, BrioletteErrorCode>;
}

impl EpochVerify for EpochUpdate {
    /// Checks the signature over EpochData and, if the update carries its
    /// extended data, that it is the one EpochData commits to. An update for
    /// a requester that holds the extended data leaves it out.
    fn verify(&self, public_key_der: &Vec<u8>) -> Result<bool, BrioletteErrorCode> {
        let Some(data) = self.data.as_ref() else {
            return Err(BrioletteErrorCode::InvalidMissingFields);
        };
        let pk: PublicKey;
        if let Ok(maybe_pk) = PublicKey::from_public_key_der(public_key_der) {
            pk = maybe_pk;
        } else {
            return Err(BrioletteErrorCode::UnparseablePublicKey);
        }
        let vk: VerifyingKey = pk.into();
        let Ok(signature) = Signature::try_from(self.epoch_signature.as_slice()) else {
            return Err(BrioletteErrorCode::InvalidEpochSignature);
        };
        // Confirm signature over data
        if vk.verify(data.encode_to_vec().as_slice(), &signature).is_err() {
            return Err(BrioletteErrorCode::InvalidEpochSignature);
        }
        // Confirm that the extended data, if carried, is what was signed.
        if let Some(extended) = self.extended_data.as_ref() {
            if extended.hash() != data.extended_epoch_data_hash {
                return Err(BrioletteErrorCode::InvalidEpochSignature);
            }
        }
        Ok(true)
    }
}

impl EpochUpdate {
    /// The update for a requester that holds the extended data with hash
    /// `extended_data_hash`: without it, if it is the one the epoch commits
    /// to.
    pub fn for_extended_data_holder(&self, extended_data_hash: &[u8]) -> EpochUpdate {
        let mut update = self.clone();
        let committed = update.data.as_ref().map(|d| d.extended_epoch_data_hash.as_slice());
        if committed == Some(extended_data_hash) {
            update.extended_data = None;
        }
        update
    }
}

/// The most ticket classes an epoch's extended data may hold. A ticket's
/// lifetime shows its class, so few classes keep each one's tickets a large
/// anonymity set. It is a protocol constant, so the operator can't raise it.
pub const MAX_TICKET_CLASSES: usize = 4;

impl ExtendedEpochData {
    /// Checks the ticket classes: at most MAX_TICKET_CLASSES, each with its
    /// own nonzero lifetime, and every NAC group policy giving one of their
    /// lifetimes.
    pub fn check_ticket_classes(&self) -> Result<(), BrioletteErrorCode> {
        let invalid = Err(BrioletteErrorCode::InvalidTicketClasses);
        if self.ticket_classes.len() > MAX_TICKET_CLASSES {
            return invalid;
        }
        let lifetimes: Vec<u32> = self.ticket_classes.iter().map(|c| c.lifetime).collect();
        for (i, lifetime) in lifetimes.iter().enumerate() {
            if *lifetime == 0 || lifetimes[i + 1..].contains(lifetime) {
                return invalid;
            }
        }
        if self
            .group_policies
            .iter()
            .any(|p| !lifetimes.contains(&p.ticket_lifetime))
        {
            return invalid;
        }
        Ok(())
    }

    /// Keeps the keys of `previous` that this extended data no longer lists,
    /// retired on `retire_on` if they weren't already, so the tickets and
    /// coins they signed stay valid. A retired key is left out once two of
    /// the longest ticket lifetimes have passed since it retired: a coin's
    /// tickets all start within one lifetime of its first, and evidence of a
    /// double spend is kept until the spender's ticket expires.
    ///
    /// A key this extended data lists is kept as it lists it, so a retired
    /// key can be put back in use.
    pub fn carry_retired_keys(&mut self, previous: &ExtendedEpochData, retire_on: u64) {
        let longest = self
            .ticket_classes
            .iter()
            .chain(&previous.ticket_classes)
            .map(|c| c.lifetime)
            .max()
            .unwrap_or(0);
        let kept_after = retire_on.saturating_sub(2 * token::lifetime_seconds(longest));
        let carry = |previous: &[TrustedKey], next: &mut Vec<TrustedKey>| {
            for key in previous {
                if next.iter().any(|k| k.key == key.key) {
                    continue;
                }
                let until = if key.until == 0 { retire_on } else { key.until };
                if until > kept_after {
                    next.push(TrustedKey {
                        key: key.key.clone(),
                        until,
                    });
                }
            }
        };
        carry(&previous.mint_signing_keys, &mut self.mint_signing_keys);
        carry(&previous.ttc_group_public_keys, &mut self.ttc_group_public_keys);
        carry(
            &previous.treasury_group_public_keys,
            &mut self.treasury_group_public_keys,
        );
        for class in &previous.ticket_classes {
            match self.ticket_classes.iter_mut().find(|c| c.lifetime == class.lifetime) {
                Some(next) => carry(&class.mint_keys, &mut next.mint_keys),
                None => {
                    let mut mint_keys = vec![];
                    carry(&class.mint_keys, &mut mint_keys);
                    if !mint_keys.is_empty() {
                        self.ticket_classes.push(token::TicketClass {
                            lifetime: class.lifetime,
                            mint_keys,
                        });
                    }
                }
            }
        }
    }

    /// The ticket lifetime for members of a NAC group, if the extended data
    /// lists it.
    pub fn ticket_lifetime(&self, nac_group_public_key: &[u8]) -> Option<u32> {
        self.group_policies
            .iter()
            .find(|p| p.nac_group_public_key == nac_group_public_key)
            .map(|p| p.ticket_lifetime)
    }

    /// The extended data's hash, which EpochData commits to.
    pub fn hash(&self) -> Vec<u8> {
        Sha256::digest(self.encode_to_vec()).to_vec()
    }

    /// What the epoch trusts for ticket tokens.
    pub fn ticket_trust(&self) -> crate::briolette::token::TicketTrust {
        crate::briolette::token::TicketTrust {
            classes: self.ticket_classes.clone(),
            treasury_group_public_keys: self.treasury_group_public_keys.clone(),
            ttc_group_public_keys: self.ttc_group_public_keys.clone(),
        }
    }
}

impl BrioletteClientHelper for clerk_client::ClerkClient<tonic::transport::Channel> {
    fn new_wrapper(channel: tonic::transport::Channel) -> Self {
        Self::new(channel)
    }
}

/// How long a follower of the epoch waits before asking the clerk again,
/// when the epoch it holds has ended but no new one has been made.
const RECHECK_SECONDS: u64 = 60;

/// The clerk's current epoch, as a service that checks tokens follows it:
/// fetched from the clerk, verified with the epoch key, and fetched again
/// once its window has passed. A service therefore takes a new trust bundle,
/// with a rotated key say, within an epoch of it being made.
pub struct TrustedEpoch {
    clerk_uri: String,
    epoch_public_key: Vec<u8>,
    held: std::sync::RwLock<Option<HeldEpoch>>,
}

#[derive(Clone)]
struct HeldEpoch {
    // Verified, with its trust bundle.
    update: EpochUpdate,
    // When to ask the clerk again (seconds since 1970).
    next_check: u64,
}

impl TrustedEpoch {
    pub fn new(clerk_uri: String, epoch_public_key: Vec<u8>) -> Self {
        TrustedEpoch {
            clerk_uri,
            epoch_public_key,
            held: std::sync::RwLock::new(None),
        }
    }

    /// The trust bundle in force. The epoch is fetched first if none is held
    /// or the held one's window has passed; if the clerk can't be reached
    /// then, the held epoch's bundle is used.
    pub async fn bundle(&self) -> Result<ExtendedEpochData, BrioletteErrorCode> {
        let now = chrono::Utc::now().timestamp() as u64;
        let held = self.held.read().unwrap().clone();
        if let Some(held) = held.as_ref().filter(|h| now < h.next_check) {
            return Ok(held.update.extended_data.clone().unwrap());
        }
        let held_update = held.as_ref().map(|h| &h.update);
        let update = match self.fetch(held_update).await {
            Ok(update) => update,
            Err(code) => {
                let Some(held) = held else {
                    return Err(code);
                };
                log::warn!("keeping epoch {}: {code:?}", held.update.data.as_ref().unwrap().epoch);
                held.update
            }
        };
        let bundle = update.extended_data.clone().unwrap();
        *self.held.write().unwrap() = Some(HeldEpoch {
            next_check: next_check(&update, now),
            update,
        });
        Ok(bundle)
    }

    async fn fetch(&self, held: Option<&EpochUpdate>) -> Result<EpochUpdate, BrioletteErrorCode> {
        let failed = BrioletteErrorCode::ClerkFetchFailure;
        let uri = tonic::transport::Uri::try_from(self.clerk_uri.clone()).map_err(|_| failed)?;
        let mut client = clerk_client::ClerkClient::multiconnect(&uri)
            .await
            .map_err(|_| failed)?;
        let request = EpochRequest {
            known_extended_data_hash: held
                .and_then(|h| h.extended_data.as_ref())
                .map(|b| b.hash())
                .unwrap_or_default(),
            ..Default::default()
        };
        let update = client
            .get_epoch(request)
            .await
            .map_err(|_| failed)?
            .into_inner()
            .update
            .ok_or(failed)?;
        take_update(held, update, &self.epoch_public_key)
    }
}

/// The epoch a follower holding `held` takes from `update`: `update` with the
/// bundle it commits to (`held`'s, if the clerk left it out), if it verifies
/// with the epoch key; `held` if `update` is older.
fn take_update(
    held: Option<&EpochUpdate>,
    mut update: EpochUpdate,
    epoch_public_key: &Vec<u8>,
) -> Result<EpochUpdate, BrioletteErrorCode> {
    if update.extended_data.is_none() {
        let committed = update.data.as_ref().map(|d| d.extended_epoch_data_hash.clone());
        update.extended_data = held
            .and_then(|h| h.extended_data.clone())
            .filter(|b| Some(b.hash()) == committed);
    }
    if update.verify(epoch_public_key)? != true {
        return Err(BrioletteErrorCode::InvalidEpochSignature);
    }
    // verify() checks a carried bundle; a follower needs one.
    if update.extended_data.is_none() {
        return Err(BrioletteErrorCode::InvalidMissingFields);
    }
    let epoch = |u: &EpochUpdate| u.data.as_ref().map_or(0, |d| d.epoch);
    match held {
        Some(held) if epoch(&update) < epoch(held) => Ok(held.clone()),
        _ => Ok(update),
    }
}

/// When a follower holding `update` asks the clerk again: when its window
/// ends, or RECHECK_SECONDS after `now` if it already has.
fn next_check(update: &EpochUpdate, now: u64) -> u64 {
    let start = update.data.as_ref().map_or(0, |d| d.epoch);
    let seconds = update.extended_data.as_ref().map_or(0, |e| e.epoch_seconds);
    (start + seconds).max(now + RECHECK_SECONDS)
}

impl DoubleSpendChallenge {
    /// Whether the challenge's evidence proves a double spend under its
    /// basename, by the holder of its pseudonym. Answering a challenge reveals
    /// the wallet's pseudonym under the basename, so a wallet answers only a
    /// proven one.
    pub fn is_proven(
        &self,
        mint_signing_keys: &[crate::briolette::token::TrustedKey],
        tickets: &crate::briolette::token::TicketTrust,
    ) -> bool {
        self.evidence.as_ref().map_or(false, |evidence| {
            evidence.basename == self.basename
                && evidence
                    .verify(mint_signing_keys, tickets)
                    .map_or(false, |pseudonym| pseudonym == self.pseudonym)
        })
    }
}

#[cfg(test)]
mod extended_data_tests {
    use super::*;
    use crate::briolette::token::TrustedKey;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::SigningKey;
    use p256::pkcs8::EncodePublicKey;
    use rand::rngs::OsRng;

    /// An epoch update committing to `bundle`, signed by `key`.
    fn signed(key: &SigningKey, bundle: &ExtendedEpochData) -> EpochUpdate {
        let data = EpochData {
            epoch: 1,
            extended_epoch_data_hash: bundle.hash(),
            ..Default::default()
        };
        let signature: Signature = key.sign(&data.encode_to_vec());
        EpochUpdate {
            epoch_signature: signature.to_vec(),
            data: Some(data),
            extended_data: Some(bundle.clone()),
            ..Default::default()
        }
    }

    fn der(key: &SigningKey) -> Vec<u8> {
        key.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec()
    }

    fn bundle() -> ExtendedEpochData {
        ExtendedEpochData {
            mint_signing_keys: vec![TrustedKey::current(b"mint".to_vec())],
            ..Default::default()
        }
    }

    #[test]
    fn an_update_carries_only_the_extended_data_it_commits_to() {
        let key = SigningKey::random(&mut OsRng);
        let update = signed(&key, &bundle());
        assert_eq!(update.verify(&der(&key)), Ok(true));
        // Without its extended data, the signature still checks.
        let mut without = update.clone();
        without.extended_data = None;
        assert_eq!(without.verify(&der(&key)), Ok(true));
        // Other extended data doesn't.
        let mut swapped = update.clone();
        swapped.extended_data.as_mut().unwrap().mint_signing_keys.push(TrustedKey::current(b"another".to_vec()));
        assert_eq!(swapped.verify(&der(&key)), Err(BrioletteErrorCode::InvalidEpochSignature));
        // Nor does a missing part.
        let mut no_data = update.clone();
        no_data.data = None;
        assert_eq!(no_data.verify(&der(&key)), Err(BrioletteErrorCode::InvalidMissingFields));
    }

    #[test]
    fn a_holder_of_the_extended_data_gets_the_update_without_it() {
        let update = signed(&SigningKey::random(&mut OsRng), &bundle());
        assert_eq!(update.for_extended_data_holder(&bundle().hash()).extended_data, None);
        assert_eq!(update.for_extended_data_holder(b"another").extended_data, Some(bundle()));
        assert_eq!(update.for_extended_data_holder(b"").extended_data, Some(bundle()));
        assert_eq!(update.for_extended_data_holder(&bundle().hash()).data, update.data);
    }
}

#[cfg(test)]
mod ticket_class_tests {
    use super::*;
    use crate::briolette::token::{TicketClass, TrustedKey};

    fn class(lifetime: u32) -> TicketClass {
        TicketClass {
            lifetime,
            mint_keys: vec![TrustedKey::current(vec![lifetime as u8])],
        }
    }

    fn policy(group: &[u8], ticket_lifetime: u32) -> GroupPolicy {
        GroupPolicy {
            nac_group_public_key: group.to_vec(),
            ticket_lifetime,
        }
    }

    fn bundle(lifetimes: &[u32], policies: Vec<GroupPolicy>) -> ExtendedEpochData {
        ExtendedEpochData {
            ticket_classes: lifetimes.iter().map(|l| class(*l)).collect(),
            group_policies: policies,
            ..Default::default()
        }
    }

    #[test]
    fn a_bundle_has_few_ticket_classes_each_its_own_lifetime() {
        let invalid = Err(BrioletteErrorCode::InvalidTicketClasses);
        let low_high = vec![policy(b"low", 1), policy(b"high", 7)];
        assert_eq!(bundle(&[1, 7], low_high.clone()).check_ticket_classes(), Ok(()));
        assert_eq!(bundle(&[1, 3, 7, 30], low_high.clone()).check_ticket_classes(), Ok(()));
        // Too many classes, each a fingerprint of its tickets' holders.
        assert_eq!(bundle(&[1, 2, 3, 7, 30], low_high.clone()).check_ticket_classes(), invalid);
        // Two classes with one lifetime, or one with none.
        assert_eq!(bundle(&[1, 7, 7], low_high.clone()).check_ticket_classes(), invalid);
        assert_eq!(bundle(&[0, 1, 7], low_high.clone()).check_ticket_classes(), invalid);
        // A policy giving a lifetime no class has.
        assert_eq!(bundle(&[1, 7], vec![policy(b"odd", 5)]).check_ticket_classes(), invalid);

        let b = bundle(&[1, 7], low_high);
        assert_eq!(b.ticket_lifetime(b"high"), Some(7));
        assert_eq!(b.ticket_lifetime(b"other"), None);
    }
}

#[cfg(test)]
mod rotation_tests {
    use super::*;
    use crate::briolette::token::{lifetime_seconds, TicketClass};

    fn current(key: &[u8]) -> TrustedKey {
        TrustedKey::current(key.to_vec())
    }

    fn retired(key: &[u8], until: u64) -> TrustedKey {
        TrustedKey {
            key: key.to_vec(),
            until,
        }
    }

    /// A bundle whose keys are all in use, with one ticket class per
    /// (lifetime, mint key).
    fn bundle(mint: &[u8], ttc: &[u8], treasury: &[u8], classes: &[(u32, &[u8])]) -> ExtendedEpochData {
        ExtendedEpochData {
            mint_signing_keys: vec![current(mint)],
            ttc_group_public_keys: vec![current(ttc)],
            treasury_group_public_keys: vec![current(treasury)],
            ticket_classes: classes
                .iter()
                .map(|(lifetime, key)| TicketClass {
                    lifetime: *lifetime,
                    mint_keys: vec![current(key)],
                })
                .collect(),
            ..Default::default()
        }
    }

    const ROTATED_ON: u64 = 100_000_000;

    #[test]
    fn a_replaced_key_is_kept_retired_until_nothing_it_signed_is_in_use() {
        let before = bundle(b"mint", b"ttc", b"treasury", &[(7, b"tickets")]);
        // Every key is replaced.
        let fresh = || bundle(b"mint2", b"ttc2", b"treasury2", &[(7, b"tickets2")]);
        let mut after = fresh();
        after.carry_retired_keys(&before, ROTATED_ON);
        assert_eq!(after.mint_signing_keys, vec![current(b"mint2"), retired(b"mint", ROTATED_ON)]);
        assert_eq!(after.ttc_group_public_keys, vec![current(b"ttc2"), retired(b"ttc", ROTATED_ON)]);
        assert_eq!(
            after.treasury_group_public_keys,
            vec![current(b"treasury2"), retired(b"treasury", ROTATED_ON)]
        );
        assert_eq!(
            after.ticket_classes[0].mint_keys,
            vec![current(b"tickets2"), retired(b"tickets", ROTATED_ON)]
        );

        // Later epochs keep the retirement time, until two of the longest
        // lifetimes have passed.
        let dropped_on = ROTATED_ON + 2 * lifetime_seconds(7);
        let mut kept = fresh();
        kept.carry_retired_keys(&after, dropped_on - 1);
        assert_eq!(kept, after);
        let mut dropped = fresh();
        dropped.carry_retired_keys(&after, dropped_on);
        assert_eq!(dropped, fresh());
    }

    #[test]
    fn a_dropped_class_keeps_its_keys_and_lifetime_while_its_tickets_last() {
        let before = bundle(b"mint", b"ttc", b"treasury", &[(7, b"week"), (30, b"month")]);
        let fresh = || bundle(b"mint", b"ttc", b"treasury", &[(7, b"week")]);
        let mut after = fresh();
        after.carry_retired_keys(&before, ROTATED_ON);
        assert_eq!(after.ticket_classes.len(), 2);
        assert_eq!(after.ticket_classes[1].lifetime, 30);
        assert_eq!(after.ticket_classes[1].mint_keys, vec![retired(b"month", ROTATED_ON)]);
        // The retired class's lifetime still counts as the longest.
        let mut kept = fresh();
        kept.carry_retired_keys(&after, ROTATED_ON + 2 * lifetime_seconds(30) - 1);
        assert_eq!(kept, after);
        let mut dropped = fresh();
        dropped.carry_retired_keys(&after, ROTATED_ON + 2 * lifetime_seconds(30));
        assert_eq!(dropped, fresh());
    }

    #[test]
    fn a_retired_key_listed_again_is_back_in_use() {
        let mut before = bundle(b"mint2", b"ttc", b"treasury", &[(7, b"tickets")]);
        before.mint_signing_keys.push(retired(b"mint", ROTATED_ON));
        let mut after = bundle(b"mint", b"ttc", b"treasury", &[(7, b"tickets")]);
        after.carry_retired_keys(&before, ROTATED_ON + 1);
        assert_eq!(after.mint_signing_keys, vec![current(b"mint"), retired(b"mint2", ROTATED_ON + 1)]);
    }
}

#[cfg(test)]
mod trusted_epoch_tests {
    use super::*;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::SigningKey;
    use p256::pkcs8::EncodePublicKey;
    use rand::rngs::OsRng;

    /// An update for `epoch`, an hour long, committing to `bundle` and
    /// carrying it.
    fn update(key: &SigningKey, epoch: u64, bundle: &ExtendedEpochData) -> EpochUpdate {
        let data = EpochData {
            epoch,
            extended_epoch_data_hash: bundle.hash(),
            ..Default::default()
        };
        let signature: Signature = key.sign(&data.encode_to_vec());
        EpochUpdate {
            epoch_signature: signature.to_vec(),
            data: Some(data),
            extended_data: Some(bundle.clone()),
            ..Default::default()
        }
    }

    /// Extended data for hour-long epochs.
    fn bundle(n: u8) -> ExtendedEpochData {
        ExtendedEpochData {
            mint_signing_keys: vec![TrustedKey::current(vec![n])],
            epoch_seconds: 3600,
            ..Default::default()
        }
    }

    #[test]
    fn a_follower_takes_a_verified_newer_epoch_with_its_bundle() {
        let key = SigningKey::random(&mut OsRng);
        let pk = key.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec();
        let first = update(&key, 3600, &bundle(1));
        assert_eq!(take_update(None, first.clone(), &pk), Ok(first.clone()));
        // A later epoch may leave out the bundle the follower holds.
        let second = update(&key, 7200, &bundle(1));
        let mut without = second.clone();
        without.extended_data = None;
        assert_eq!(take_update(Some(&first), without.clone(), &pk), Ok(second.clone()));
        // But not one it doesn't hold.
        let rotated = update(&key, 7200, &bundle(2));
        let mut without = rotated.clone();
        without.extended_data = None;
        assert_eq!(
            take_update(Some(&first), without, &pk),
            Err(BrioletteErrorCode::InvalidMissingFields)
        );
        assert_eq!(take_update(Some(&first), rotated.clone(), &pk), Ok(rotated));
        // An epoch signed by another key is refused, and an older one leaves
        // the held epoch in place.
        let other = update(&SigningKey::random(&mut OsRng), 7200, &bundle(1));
        assert_eq!(
            take_update(Some(&first), other, &pk),
            Err(BrioletteErrorCode::InvalidEpochSignature)
        );
        assert_eq!(take_update(Some(&second), first, &pk), Ok(second));
    }

    #[test]
    fn a_follower_asks_again_when_its_epoch_ends() {
        let key = SigningKey::random(&mut OsRng);
        let held = update(&key, 3600, &bundle(1));
        assert_eq!(next_check(&held, 3600), 7200);
        assert_eq!(next_check(&held, 7200 - RECHECK_SECONDS + 1), 7201);
        // Once it has ended, every RECHECK_SECONDS.
        assert_eq!(next_check(&held, 8000), 8000 + RECHECK_SECONDS);
    }
}
