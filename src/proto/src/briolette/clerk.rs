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

impl ExtendedEpochData {
    /// The extended data's hash, which EpochData commits to.
    pub fn hash(&self) -> Vec<u8> {
        Sha256::digest(self.encode_to_vec()).to_vec()
    }

    /// What the epoch trusts for ticket tokens.
    pub fn ticket_trust(&self) -> crate::briolette::token::TicketTrust {
        crate::briolette::token::TicketTrust {
            classes: self.ticket_classes.clone(),
            treasury_group_public_keys: self.treasury_group_public_keys.clone(),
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
        ttc_group_public_keys: &[Vec<u8>],
        mint_signing_keys: &Vec<Vec<u8>>,
        tickets: &crate::briolette::token::TicketTrust,
    ) -> bool {
        self.evidence.as_ref().map_or(false, |evidence| {
            evidence.basename == self.basename
                && evidence
                    .verify(ttc_group_public_keys, mint_signing_keys, tickets)
                    .map_or(false, |pseudonym| pseudonym == self.pseudonym)
        })
    }
}

#[cfg(test)]
mod extended_data_tests {
    use super::*;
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
            mint_signing_keys: vec![b"mint".to_vec()],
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
        swapped.extended_data.as_mut().unwrap().mint_signing_keys.push(b"another".to_vec());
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
