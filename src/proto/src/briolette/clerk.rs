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
