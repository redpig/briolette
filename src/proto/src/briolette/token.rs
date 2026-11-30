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

tonic::include_proto!("briolette.token");
use crate::vec_utils;
use chrono::Utc;
use ecdsa::RecoveryId;
//use ettecrypto::v0;
use crate::briolette::ErrorCode as BrioletteErrorCode;
use briolette_crypto::v0;
use log::*;
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use p256::pkcs8::EncodePublicKey;
use prost::Message;
use sha2::{Digest, Sha256};
use std::ops::Add;

// TODO: make configurable
const EPOCH_SECONDS: u32 = 86400;

pub trait TokenVerify {
    //  Returns true if the Token is valid. If trusted_mints are supplied, the base will be
    //  verified as well. If trusted_clerks are supplied, then the tickets will be verified as
    //  well.
    fn verify(
        &self,
        group_public_key: &Vec<u8>,
        trusted_mints: &Vec<Vec<u8>>,
        trusted_clerks: &Vec<Vec<u8>>,
    ) -> Result<bool, BrioletteErrorCode>;
}

impl TokenVerify for Token {
    fn verify(
        &self,
        group_public_key: &Vec<u8>,
        trusted_mints: &Vec<Vec<u8>>,
        trusted_clerks: &Vec<Vec<u8>>,
    ) -> Result<bool, BrioletteErrorCode> {
        if self.base.is_none()
            || self.descriptor.is_none()
            || self.descriptor.as_ref().unwrap().value.is_none()
        {
            return Err(BrioletteErrorCode::InvalidMissingFields);
        }
        // 1. Verify the base
        self.base.as_ref().unwrap().verify_base(
            self.descriptor.as_ref().unwrap(),
            trusted_mints,
            trusted_clerks,
        )?;

        // 2, Verify each history entry
        let mut last_signature = &self.base.as_ref().unwrap().signature;
        let mut bound_credential = &self
            .base
            .as_ref()
            .unwrap()
            .transfer
            .as_ref()
            .unwrap()
            .recipient
            .as_ref()
            .unwrap()
            .ticket
            .as_ref()
            .unwrap()
            .credential;
        for history in self.history.iter() {
            history.verify_history(
                bound_credential,
                last_signature,
                group_public_key,
                trusted_clerks,
            )?;
            last_signature = &history.signature;
            bound_credential = &history
                .transfer
                .as_ref()
                .unwrap()
                .recipient
                .as_ref()
                .unwrap()
                .ticket
                .as_ref()
                .unwrap()
                .credential;
        }
        // 3. Verify that descriptor and split tag amounts are well-formed and
        //    never exceed the available token value along the transfer chain.
        self.checked_effective_amount()?;
        // 4. Enjoy a valid token.
        return Ok(true);
    }
}

pub trait HistoryVerify {
    fn verify_history(
        &self,
        bound_credential: &Vec<u8>,
        previous_signature: &Vec<u8>,
        group_public_key: &Vec<u8>,
        allowed_ticket_keys: &Vec<Vec<u8>>,
    ) -> Result<bool, BrioletteErrorCode>;
    fn verify_base(
        &self,
        descriptor: &Descriptor,
        allowed_mint_keys: &Vec<Vec<u8>>,
        allowed_ticket_keys: &Vec<Vec<u8>>,
    ) -> Result<bool, BrioletteErrorCode>;
}

impl HistoryVerify for History {
    fn verify_history(
        &self,
        bound_credential: &Vec<u8>,
        previous_signature: &Vec<u8>,
        group_public_key: &Vec<u8>,
        allowed_ticket_keys: &Vec<Vec<u8>>,
    ) -> Result<bool, BrioletteErrorCode> {
        if self.transfer.is_none() || self.transfer.as_ref().unwrap().recipient.is_none() {
            return Err(BrioletteErrorCode::InvalidMissingFields);
        }
        self.transfer
            .as_ref()
            .unwrap()
            .recipient
            .as_ref()
            .unwrap()
            .verify(&allowed_ticket_keys, None)?;

        let mut transfer = self.transfer.clone().unwrap();
        transfer.previous_signature = previous_signature.clone();
        let transfer_serialized = transfer.encode_to_vec();

        // Re-insert the bound credential into the signature
        let mut signature = self.signature.clone();
        v0::inflate_signature(bound_credential, &mut signature);
        let verified = v0::verify(
            group_public_key,
            &Some(previous_signature.clone()),
            &Some(bound_credential.clone()),
            &signature,
            &transfer_serialized,
        );
        if verified {
            return Ok(true);
        }
        return Err(BrioletteErrorCode::InvalidHistorySignature);
    }

    fn verify_base(
        &self,
        descriptor: &Descriptor,
        allowed_mint_keys: &Vec<Vec<u8>>,
        allowed_ticket_keys: &Vec<Vec<u8>>,
    ) -> Result<bool, BrioletteErrorCode> {
        if self.transfer.is_none() || self.transfer.as_ref().unwrap().recipient.is_none() {
            return Err(BrioletteErrorCode::InvalidMissingFields);
        }
        // Start with the ticket
        self.transfer
            .as_ref()
            .unwrap()
            .recipient
            .as_ref()
            .unwrap()
            .verify(&allowed_ticket_keys, None)?;
        let mut sig: Vec<u8> = self.signature.clone();
        if sig.len() == 0 {
            debug!("base missing signature");
            return Err(BrioletteErrorCode::InvalidMissingFields);
        }
        let rec_id = RecoveryId::try_from(sig.pop().unwrap());
        if rec_id.is_err() {
            debug!("could not recover public key");
            return Err(BrioletteErrorCode::UnrecoverablePublicKey);
        }
        let mut base = self.transfer.clone().unwrap();
        // For this one, we want the digest of the descriptor..
        base.previous_signature = Sha256::digest(descriptor.encode_to_vec()).to_vec();
        let serialized = base.encode_to_vec();
        if let Ok(signature) = Signature::try_from(sig.as_slice()) {
            // Recovery the public key
            let found_vk: VerifyingKey;
            let found_vk_bytes: Vec<u8>;
            if let Ok(vk) =
                VerifyingKey::recover_from_msg(serialized.as_slice(), &signature, rec_id.unwrap())
            {
                found_vk = vk;
                found_vk_bytes = vk.to_public_key_der().unwrap().as_bytes().to_vec();
            } else {
                debug!("could not recover public key");
                return Err(BrioletteErrorCode::UnrecoverablePublicKey);
            }
            // See if it is known
            let mint_vk: VerifyingKey;
            if let Some(_tsk) = allowed_mint_keys
                .iter()
                .find(|&key| vec_utils::vec_equal(key, &found_vk_bytes))
            {
                mint_vk = found_vk;
            } else {
                trace!("no known public key found for ticket");
                return Err(BrioletteErrorCode::UnknownMintPublicKey);
            }
            if let Err(e) = mint_vk.verify(serialized.as_slice(), &signature) {
                trace!("ticket signature did not verify: {:?}", e);
                return Err(BrioletteErrorCode::InvalidBaseSignature);
            }
            return Ok(true);
        }
        Err(BrioletteErrorCode::UnparseableBaseSignature)
    }
}

pub trait TokenTransfer {
    fn transfer(
        &mut self,
        destination: &SignedTicket,
        credential_secret: Vec<u8>,
    ) -> Result<bool, BrioletteErrorCode>;
    // TODO: Pull base signing out of Mint
    // fn base(&mut self, ...)
}

impl TokenTransfer for Token {
    fn transfer(
        &mut self,
        destination: &SignedTicket,
        credential_secret: Vec<u8>,
    ) -> Result<bool, BrioletteErrorCode> {
        // Grab the last signature to use as the basename and in the tx block.
        let last_sig;
        let committed_credential;
        if let Some(last_tx) = self.history.last() {
            last_sig = last_tx.signature.clone();
            committed_credential = last_tx
                .transfer
                .as_ref()
                .unwrap()
                .recipient
                .as_ref()
                .unwrap()
                .ticket
                .as_ref()
                .unwrap()
                .credential
                .clone();
        } else {
            last_sig = self
                .base
                .as_ref()
                .expect("transfer cannot be called with no base")
                .signature
                .clone();
            committed_credential = self
                .base
                .as_ref()
                .unwrap()
                .transfer
                .as_ref()
                .unwrap()
                .recipient
                .as_ref()
                .unwrap()
                .ticket
                .as_ref()
                .unwrap()
                .credential
                .clone();
        }
        let mut transfer = Transfer {
            recipient: Some(destination.clone()),
            tags: vec![],
            previous_signature: last_sig.clone(),
        };
        let serialized_transfer = transfer.encode_to_vec();
        let basename = Some(last_sig);
        let mut signature = vec![];
        if v0::sign(
            &serialized_transfer,
            &committed_credential,
            &credential_secret,
            &basename,
            false, // require the committed credential!
            &mut signature,
        ) == false
        {
            return Err(BrioletteErrorCode::FailedToSignTokenTransfer);
        }
        // Don't duplicate the storage here.
        transfer.previous_signature.clear();
        // Remove the duplicated credential from the Token when serialized
        // This saves 260 bytes per transfer. At present, history is 515 bytes.
        v0::deflate_signature(&mut signature);
        let history = History {
            transfer: Some(transfer),
            signature,
        };
        self.history.push(history);
        return Ok(true);
    }
}

pub trait TicketExpiry {
    fn expires_on(&self) -> u64;
}

impl TicketExpiry for SignedTicket {
    fn expires_on(&self) -> u64 {
        let ticket_tags = self.ticket.clone().unwrap().tags.unwrap();
        ticket_tags.created_on + ((ticket_tags.lifetime * EPOCH_SECONDS) as u64)
    }
}

pub trait VerifyTicket {
    // TODO: Move to common error codes.
    fn verify(
        &self,
        allowed_signing_keys: &Vec<Vec<u8>>,
        credential: Option<Vec<u8>>,
    ) -> Result<bool, BrioletteErrorCode>;
}

impl VerifyTicket for SignedTicket {
    fn verify(
        &self,
        allowed_signing_keys: &Vec<Vec<u8>>,
        credential: Option<Vec<u8>>,
    ) -> Result<bool, BrioletteErrorCode> {
        let serialized: Vec<u8>;
        if let Some(mut ticket) = self.ticket.clone() {
            if credential.is_some() && ticket.credential.len() == 0 {
                ticket.credential = credential.clone().unwrap();
            }
            serialized = ticket.encode_to_vec();
        } else {
            debug!("ticket missing");
            return Err(BrioletteErrorCode::InvalidMissingFields);
        }
        // Verify the signature -- fallthrough is valid.
        let mut sig: Vec<u8> = self.signature.clone();
        if sig.len() == 0 {
            debug!("ticket missing signature");
            return Err(BrioletteErrorCode::InvalidMissingFields);
        }
        let rec_id = RecoveryId::try_from(sig.pop().unwrap());
        if rec_id.is_err() {
            debug!("could not recover public key");
            return Err(BrioletteErrorCode::UnrecoverablePublicKey);
        }
        if let Ok(signature) = Signature::try_from(sig.as_slice()) {
            // Recovery the public key
            let found_vk: VerifyingKey;
            let found_vk_bytes: Vec<u8>;
            if let Ok(vk) =
                VerifyingKey::recover_from_msg(serialized.as_slice(), &signature, rec_id.unwrap())
            {
                found_vk = vk;
                found_vk_bytes = vk.to_public_key_der().unwrap().as_bytes().to_vec();
            } else {
                debug!("could not recover public key");
                return Err(BrioletteErrorCode::UnrecoverablePublicKey);
            }
            // See if it is known
            let ticket_vk: VerifyingKey;
            if let Some(_tsk) = allowed_signing_keys
                .iter()
                .find(|&key| vec_utils::vec_equal(key, &found_vk_bytes))
            {
                ticket_vk = found_vk;
            } else {
                trace!("no known public key found for ticket");
                return Err(BrioletteErrorCode::UnknownTicketPublicKey);
            }
            if let Err(e) = ticket_vk.verify(serialized.as_slice(), &signature) {
                trace!("ticket signature did not verify: {:?}", e);
                return Err(BrioletteErrorCode::InvalidTicketSignature);
            }

            // Now we need to check any relevant tags
            let now = Utc::now().timestamp() as u64;
            let tags = self.ticket.clone().unwrap().tags.clone().unwrap();
            // TODO: Ensure valid group_number range.
            if tags.created_on >= now {
                trace!("ticket created in the future: {}", tags.created_on);
                return Err(BrioletteErrorCode::InvalidTicketCreatedOn);
            }
            if self.expires_on() < now {
                trace!("ticket expired");
                return Err(BrioletteErrorCode::TicketExpired);
            }

            return Ok(true);
        }
        Err(BrioletteErrorCode::UnparseableTicketSignature)
    }
}

/// Number of fractional units (micros) in one whole unit.
pub const FRACTIONAL_UNITS: i32 = 1_000_000;

impl Amount {
    /// A well-formed amount is non-negative with fractional micros in
    /// [0, FRACTIONAL_UNITS).
    pub fn is_valid(&self) -> bool {
        self.whole >= 0 && self.fractional >= 0 && self.fractional < FRACTIONAL_UNITS
    }

    pub fn is_positive(&self) -> bool {
        self.is_valid() && (self.whole > 0 || self.fractional > 0)
    }

    pub fn exceeds(&self, other: &Self) -> bool {
        self.whole > other.whole
            || (self.whole == other.whole && self.fractional > other.fractional)
    }
}

impl Token {
    /// The ticket of the token's current holder: the recipient of its latest
    /// transfer, or of its base if it hasn't been transferred.
    pub fn holder_ticket(&self) -> Option<&SignedTicket> {
        let latest = self.history.last().or(self.base.as_ref())?;
        latest.transfer.as_ref()?.recipient.as_ref()
    }

    /// The ticket of the holder that signed the token's latest transfer: the
    /// recipient of the transfer before it, or of the base. None if the token
    /// hasn't been transferred.
    pub fn sender_ticket(&self) -> Option<&SignedTicket> {
        let n = self.history.len();
        let signer = match n {
            0 => return None,
            1 => self.base.as_ref()?,
            _ => &self.history[n - 2],
        };
        signer.transfer.as_ref()?.recipient.as_ref()
    }

    /// Returns the effective amount of the token after applying any SplitValue
    /// tags across its transfer history, or None if the descriptor value or any
    /// split tag in the history is missing or invalid.
    pub fn effective_amount(&self) -> Option<Amount> {
        self.checked_effective_amount().ok()
    }

    /// Returns the effective amount after the first `history_len` transfers
    /// (0 returns the descriptor value), or None if it is invalid.
    pub fn effective_amount_at(&self, history_len: usize) -> Option<Amount> {
        self.checked_effective_amount_at(history_len).ok()
    }

    pub fn checked_effective_amount(&self) -> Result<Amount, BrioletteErrorCode> {
        self.checked_effective_amount_at(self.history.len())
    }

    /// Like effective_amount_at(), but reports why the amount is invalid.
    ///
    /// Each transfer may carry at most one SplitValue tag. A split must be
    /// well-formed, use the descriptor's currency code, and never exceed the
    /// value remaining on its branch, so value can only shrink along a history.
    pub fn checked_effective_amount_at(
        &self,
        history_len: usize,
    ) -> Result<Amount, BrioletteErrorCode> {
        if history_len > self.history.len() {
            return Err(BrioletteErrorCode::InvalidMissingFields);
        }
        let mut current = self
            .descriptor
            .as_ref()
            .and_then(|d| d.value.as_ref())
            .ok_or(BrioletteErrorCode::InvalidMissingFields)?
            .clone();
        if !current.is_positive() {
            return Err(BrioletteErrorCode::InvalidAmountType);
        }
        for history in self.history.iter().take(history_len) {
            let transfer = history
                .transfer
                .as_ref()
                .ok_or(BrioletteErrorCode::InvalidMissingFields)?;
            let mut split_seen = false;
            for t in transfer.tags.iter() {
                if let Some(tag::Value::SplitValue(amount)) = &t.value {
                    if split_seen || !amount.is_valid() {
                        return Err(BrioletteErrorCode::InvalidAmountType);
                    }
                    if amount.code != current.code {
                        return Err(BrioletteErrorCode::InvalidSplitCurrencyMismatch);
                    }
                    if amount.exceeds(&current) {
                        return Err(BrioletteErrorCode::InvalidSplitExceedsValue);
                    }
                    current = amount.clone();
                    split_seen = true;
                }
            }
        }
        Ok(current)
    }
}

impl Add for Amount {
    type Output = Result<Self, BrioletteErrorCode>;

    fn add(self, other: Self) -> Self::Output {
        if self.code != other.code {
            return Err(BrioletteErrorCode::InvalidSplitCurrencyMismatch);
        }
        if !self.is_valid() || !other.is_valid() {
            return Err(BrioletteErrorCode::InvalidAmountType);
        }
        // Both fractional parts are < FRACTIONAL_UNITS, so this cannot overflow
        // and carries at most one whole unit.
        let total_frac = self.fractional + other.fractional;
        let whole = self
            .whole
            .checked_add(other.whole)
            .and_then(|w| w.checked_add(total_frac / FRACTIONAL_UNITS))
            .ok_or(BrioletteErrorCode::InvalidAmountType)?;
        Ok(Self {
            whole,
            fractional: total_frac % FRACTIONAL_UNITS,
            code: self.code,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // Amount::add tests
    // -----------------------------------------------------------------------

    #[test]
    fn amount_add_whole_only() {
        let a = Amount { whole: 3, fractional: 0, code: 0 };
        let b = Amount { whole: 5, fractional: 0, code: 0 };
        let c = (a + b).unwrap();
        assert_eq!(c.whole, 8);
        assert_eq!(c.fractional, 0);
        assert_eq!(c.code, 0);
    }

    #[test]
    fn amount_add_fractional_no_carry() {
        let a = Amount { whole: 1, fractional: 300_000, code: 840 };
        let b = Amount { whole: 2, fractional: 400_000, code: 840 };
        let c = (a + b).unwrap();
        assert_eq!(c.whole, 3);
        assert_eq!(c.fractional, 700_000);
        assert_eq!(c.code, 840);
    }

    #[test]
    fn amount_add_fractional_with_carry() {
        let a = Amount { whole: 1, fractional: 700_000, code: 0 };
        let b = Amount { whole: 2, fractional: 500_000, code: 0 };
        let c = (a + b).unwrap();
        assert_eq!(c.whole, 4);
        assert_eq!(c.fractional, 200_000);
    }

    #[test]
    fn amount_add_zero() {
        let a = Amount { whole: 0, fractional: 0, code: 0 };
        let b = Amount { whole: 0, fractional: 0, code: 0 };
        let c = (a + b).unwrap();
        assert_eq!(c.whole, 0);
        assert_eq!(c.fractional, 0);
    }

    #[test]
    fn amount_add_different_currency_returns_error() {
        let a = Amount { whole: 1, fractional: 0, code: 0 };
        let b = Amount { whole: 1, fractional: 0, code: 840 };
        assert_eq!(a + b, Err(BrioletteErrorCode::InvalidSplitCurrencyMismatch));
    }

    #[test]
    fn amount_add_exact_carry_boundary() {
        let a = Amount { whole: 0, fractional: 999_999, code: 0 };
        let b = Amount { whole: 0, fractional: 1, code: 0 };
        let c = (a + b).unwrap();
        assert_eq!(c.whole, 1);
        assert_eq!(c.fractional, 0);
    }

    #[test]
    fn amount_add_large_fractional_multi_carry() {
        // Both at 999_999 => total_frac = 1_999_998 => carry 1, remainder 999_998
        let a = Amount { whole: 10, fractional: 999_999, code: 0 };
        let b = Amount { whole: 20, fractional: 999_999, code: 0 };
        let c = (a + b).unwrap();
        assert_eq!(c.whole, 31);
        assert_eq!(c.fractional, 999_998);
    }

    #[test]
    fn amount_add_overflow_returns_error() {
        let a = Amount { whole: i32::MAX, fractional: 999_999, code: 0 };
        let b = Amount { whole: 0, fractional: 1, code: 0 };
        assert_eq!(a + b, Err(BrioletteErrorCode::InvalidAmountType));
        // Overflow in the whole parts alone, with no carry.
        let a = Amount { whole: i32::MAX, fractional: 0, code: 0 };
        let b = Amount { whole: 1, fractional: 0, code: 0 };
        assert_eq!(a + b, Err(BrioletteErrorCode::InvalidAmountType));
    }

    #[test]
    fn amount_add_rejects_malformed_operands() {
        let ok = Amount { whole: 1, fractional: 0, code: 0 };
        let neg = Amount { whole: -1, fractional: 0, code: 0 };
        let big_frac = Amount { whole: 0, fractional: 1_000_000, code: 0 };
        let neg_frac = Amount { whole: 1, fractional: -1, code: 0 };
        assert_eq!(ok.clone() + neg, Err(BrioletteErrorCode::InvalidAmountType));
        assert_eq!(ok.clone() + big_frac, Err(BrioletteErrorCode::InvalidAmountType));
        assert_eq!(ok + neg_frac, Err(BrioletteErrorCode::InvalidAmountType));
    }

    // -----------------------------------------------------------------------
    // Effective amount (split bounds) tests
    // -----------------------------------------------------------------------

    fn split_amt(whole: i32, fractional: i32) -> Amount {
        Amount { whole, fractional, code: AmountType::TestToken as i32 }
    }

    fn split_token(value: Amount, splits: Vec<Vec<Amount>>) -> Token {
        Token {
            descriptor: Some(Descriptor { version: 0, value: Some(value) }),
            base: None,
            history: splits
                .into_iter()
                .map(|amounts| History {
                    transfer: Some(Transfer {
                        recipient: None,
                        tags: amounts
                            .into_iter()
                            .map(|a| Tag { value: Some(tag::Value::SplitValue(a)) })
                            .collect(),
                        previous_signature: vec![],
                    }),
                    signature: vec![],
                })
                .collect(),
        }
    }

    #[test]
    fn effective_amount_follows_splits() {
        let t = split_token(split_amt(10, 0), vec![vec![], vec![split_amt(6, 0)], vec![]]);
        assert_eq!(t.effective_amount(), Some(split_amt(6, 0)));
        assert_eq!(t.effective_amount_at(0), Some(split_amt(10, 0)));
        assert_eq!(t.effective_amount_at(4), None);
        let half = split_token(split_amt(1, 0), vec![vec![split_amt(0, 500_000)]]);
        assert_eq!(half.effective_amount(), Some(split_amt(0, 500_000)));
    }

    #[test]
    fn effective_amount_rejects_bad_splits() {
        let v = split_amt(1, 0);
        // Exceeds value.
        assert_eq!(
            split_token(v.clone(), vec![vec![split_amt(1, 1)]]).checked_effective_amount(),
            Err(BrioletteErrorCode::InvalidSplitExceedsValue)
        );
        // Value may not grow back after a smaller split (1 -> 0.5 -> 1).
        assert_eq!(
            split_token(v.clone(), vec![vec![split_amt(0, 500_000)], vec![split_amt(1, 0)]])
                .checked_effective_amount(),
            Err(BrioletteErrorCode::InvalidSplitExceedsValue)
        );
        // Negative and out-of-range fractional splits.
        assert_eq!(
            split_token(v.clone(), vec![vec![split_amt(-1, 0)]]).checked_effective_amount(),
            Err(BrioletteErrorCode::InvalidAmountType)
        );
        assert_eq!(
            split_token(v.clone(), vec![vec![split_amt(0, -5)]]).checked_effective_amount(),
            Err(BrioletteErrorCode::InvalidAmountType)
        );
        assert_eq!(
            split_token(v.clone(), vec![vec![split_amt(0, 1_000_000)]]).checked_effective_amount(),
            Err(BrioletteErrorCode::InvalidAmountType)
        );
        // At most one split per transfer.
        assert_eq!(
            split_token(v.clone(), vec![vec![split_amt(0, 0), split_amt(1, 0)]])
                .checked_effective_amount(),
            Err(BrioletteErrorCode::InvalidAmountType)
        );
        // Currency must match.
        let mut other = split_amt(0, 0);
        other.code += 1;
        assert_eq!(
            split_token(v.clone(), vec![vec![other]]).checked_effective_amount(),
            Err(BrioletteErrorCode::InvalidSplitCurrencyMismatch)
        );
        // Descriptor value must be present and positive.
        assert_eq!(
            split_token(split_amt(0, 0), vec![]).checked_effective_amount(),
            Err(BrioletteErrorCode::InvalidAmountType)
        );
        let mut none = split_token(v, vec![]);
        none.descriptor.as_mut().unwrap().value = None;
        assert_eq!(none.effective_amount(), None);
    }

    fn ticket_for(credential: &[u8]) -> SignedTicket {
        SignedTicket {
            ticket: Some(Ticket {
                credential: credential.to_vec(),
                tags: None,
            }),
            signature: vec![],
        }
    }

    fn to(credential: &[u8]) -> History {
        History {
            transfer: Some(Transfer {
                recipient: Some(ticket_for(credential)),
                tags: vec![],
                previous_signature: vec![],
            }),
            signature: vec![],
        }
    }

    #[test]
    fn holder_and_sender_tickets() {
        let credential = |t: Option<&SignedTicket>| t.map(|t| t.ticket.as_ref().unwrap().credential.clone());
        let mut token = Token {
            descriptor: None,
            base: Some(to(b"minted-to")),
            history: vec![],
        };
        assert_eq!(credential(token.holder_ticket()), Some(b"minted-to".to_vec()));
        assert_eq!(token.sender_ticket(), None);
        token.history.push(to(b"first"));
        assert_eq!(credential(token.holder_ticket()), Some(b"first".to_vec()));
        assert_eq!(credential(token.sender_ticket()), Some(b"minted-to".to_vec()));
        token.history.push(to(b"second"));
        assert_eq!(credential(token.holder_ticket()), Some(b"second".to_vec()));
        assert_eq!(credential(token.sender_ticket()), Some(b"first".to_vec()));
    }
}
