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
        self.verify_chain(group_public_key, trusted_mints, trusted_clerks, true)
    }
}

impl Token {
    /// Like TokenVerify::verify(), but without checking that the tickets are
    /// current, for evidence that outlives them.
    pub fn verify_signatures(
        &self,
        group_public_key: &Vec<u8>,
        trusted_mints: &Vec<Vec<u8>>,
        trusted_clerks: &Vec<Vec<u8>>,
    ) -> Result<bool, BrioletteErrorCode> {
        self.verify_chain(group_public_key, trusted_mints, trusted_clerks, false)
    }

    fn verify_chain(
        &self,
        group_public_key: &Vec<u8>,
        trusted_mints: &Vec<Vec<u8>>,
        trusted_clerks: &Vec<Vec<u8>>,
        check_time: bool,
    ) -> Result<bool, BrioletteErrorCode> {
        if self.base.is_none() || self.descriptor.is_none() {
            return Err(BrioletteErrorCode::InvalidMissingFields);
        }
        // A coin follows the value schema.
        self.descriptor
            .as_ref()
            .unwrap()
            .check(schemas::value_id(), &schemas::value_schema())?;
        // 1. Verify the base
        self.base.as_ref().unwrap().check_base(
            self.descriptor.as_ref().unwrap(),
            trusted_mints,
            trusted_clerks,
            check_time,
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
            history.check_history(
                bound_credential,
                last_signature,
                group_public_key,
                trusted_clerks,
                check_time,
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
        self.check_history(
            bound_credential,
            previous_signature,
            group_public_key,
            allowed_ticket_keys,
            true,
        )
    }

    fn verify_base(
        &self,
        descriptor: &Descriptor,
        allowed_mint_keys: &Vec<Vec<u8>>,
        allowed_ticket_keys: &Vec<Vec<u8>>,
    ) -> Result<bool, BrioletteErrorCode> {
        self.check_base(descriptor, allowed_mint_keys, allowed_ticket_keys, true)
    }
}

impl History {
    /// Checks the entry's TTC signature and its recipient ticket's signature.
    /// With `check_time`, the ticket must also be current.
    fn check_history(
        &self,
        bound_credential: &Vec<u8>,
        previous_signature: &Vec<u8>,
        group_public_key: &Vec<u8>,
        allowed_ticket_keys: &Vec<Vec<u8>>,
        check_time: bool,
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
            .check(&allowed_ticket_keys, None, check_time)?;

        if self.signed_by(bound_credential, previous_signature, group_public_key) {
            return Ok(true);
        }
        return Err(BrioletteErrorCode::InvalidHistorySignature);
    }

    /// Whether the entry's signature is by `bound_credential` in the group,
    /// over its transfer, with the previous signature as the basename.
    fn signed_by(
        &self,
        bound_credential: &Vec<u8>,
        previous_signature: &Vec<u8>,
        group_public_key: &Vec<u8>,
    ) -> bool {
        let Some(mut transfer) = self.transfer.clone() else {
            return false;
        };
        transfer.previous_signature = previous_signature.clone();
        let transfer_serialized = transfer.encode_to_vec();

        // Re-insert the bound credential into the signature
        let mut signature = self.signature.clone();
        v0::inflate_signature(bound_credential, &mut signature);
        v0::verify(
            group_public_key,
            &Some(previous_signature.clone()),
            &Some(bound_credential.clone()),
            &signature,
            &transfer_serialized,
        )
    }

    /// Checks the base's mint signature and its recipient ticket's
    /// signature. With `check_time`, the ticket must also be current.
    fn check_base(
        &self,
        descriptor: &Descriptor,
        allowed_mint_keys: &Vec<Vec<u8>>,
        allowed_ticket_keys: &Vec<Vec<u8>>,
        check_time: bool,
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
            .check(&allowed_ticket_keys, None, check_time)?;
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
            recipient_credential: vec![],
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
        self.check(allowed_signing_keys, credential, true)
    }
}

impl SignedTicket {
    /// Checks the ticket's signature by one of `allowed_signing_keys`. With
    /// `check_time`, the ticket must also be current.
    pub fn check(
        &self,
        allowed_signing_keys: &Vec<Vec<u8>>,
        credential: Option<Vec<u8>>,
        check_time: bool,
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

            if !check_time {
                return Ok(true);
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
            .and_then(|d| d.value())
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

/// Checks a recoverable ECDSA signature, with its recovery byte appended,
/// over `message` by one of `allowed_keys` (DER public keys).
fn verify_recoverable(
    message: &[u8],
    signature: &[u8],
    allowed_keys: &[Vec<u8>],
) -> Result<(), BrioletteErrorCode> {
    let (recovery, signature) = signature
        .split_last()
        .ok_or(BrioletteErrorCode::InvalidMissingFields)?;
    let id = RecoveryId::try_from(*recovery)
        .map_err(|_| BrioletteErrorCode::UnrecoverablePublicKey)?;
    let signature = Signature::try_from(signature)
        .map_err(|_| BrioletteErrorCode::UnparseableBaseSignature)?;
    let key = VerifyingKey::recover_from_msg(message, &signature, id)
        .map_err(|_| BrioletteErrorCode::UnrecoverablePublicKey)?;
    let der = key
        .to_public_key_der()
        .map_err(|_| BrioletteErrorCode::UnparseablePublicKey)?
        .as_bytes()
        .to_vec();
    if !allowed_keys.contains(&der) {
        return Err(BrioletteErrorCode::UnknownMintPublicKey);
    }
    key.verify(message, &signature)
        .map_err(|_| BrioletteErrorCode::InvalidBaseSignature)
}

/// A recoverable ECDSA signature over `message`, with its recovery byte
/// appended, as token bases and tickets are signed.
pub fn sign_recoverable(key: &p256::ecdsa::SigningKey, message: &[u8]) -> Vec<u8> {
    use p256::ecdsa::signature::Signer;
    let signature: Signature = key.sign(message);
    let id = RecoveryId::trial_recovery_from_msg(key.verifying_key(), message, &signature)
        .expect("a signature just made recovers its key");
    let mut bytes = signature.to_vec();
    bytes.push(id.to_byte());
    bytes
}

/// The nonce of the `serial`-th ticket a mint key mints for `ticket`'s
/// group, lifetime and start epoch: an HMAC-SHA256 under a key derived from
/// the mint key, in the manner of RFC 6979. Without the mint key it looks
/// random, so tickets minted together can't be linked by their nonces; with
/// it, the mint can regenerate, and so account for, every ticket it minted.
pub fn ticket_nonce(mint_key: &p256::ecdsa::SigningKey, ticket: &TicketData, serial: u64) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    let key = Sha256::new()
        .chain_update(b"briolette.token.ticket_nonce\0")
        .chain_update(mint_key.to_bytes())
        .finalize();
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).expect("HMAC takes any key length");
    mac.update(&ticket.created_on.to_be_bytes());
    mac.update(&ticket.lifetime.to_be_bytes());
    mac.update(&ticket.group_number.to_be_bytes());
    mac.update(&serial.to_be_bytes());
    mac.finalize().into_bytes()[..16].to_vec()
}

/// Ticket tokens.
///
/// A ticket token's descriptor carries its group, lifetime and start epoch.
/// Its base mints it, signed by a ticket mint key of its lifetime's class, to
/// that class's treasury. The first history entry issues it to its holder's
/// credential, signed by the treasury. Any later entries are amendments
/// signed by the holder, to the same credential. Issuing one ticket twice
/// is two entries under the base signature by the treasury, a fork like a
/// double spend.
impl Token {
    /// Mints the `serial`-th ticket token for `ticket`'s group, lifetime and
    /// start epoch to `treasury_credential`, with the nonce ticket_nonce()
    /// derives in place of the one in `ticket`. Minting is deterministic, so
    /// a serial must be minted once: the same serial gives the same ticket.
    pub fn mint_ticket(
        mut ticket: TicketData,
        serial: u64,
        treasury_credential: &[u8],
        mint_key: &p256::ecdsa::SigningKey,
    ) -> Token {
        ticket.nonce = ticket_nonce(mint_key, &ticket, serial);
        let descriptor = Descriptor::for_ticket(&ticket);
        let mut transfer = Transfer {
            recipient: None,
            tags: vec![],
            previous_signature: Sha256::digest(descriptor.encode_to_vec()).to_vec(),
            recipient_credential: treasury_credential.to_vec(),
        };
        let signature = sign_recoverable(mint_key, &transfer.encode_to_vec());
        transfer.previous_signature.clear();
        Token {
            linked: vec![],
            descriptor: Some(descriptor),
            base: Some(History {
                transfer: Some(transfer),
                signature,
            }),
            history: vec![],
        }
    }

    /// Issues a minted ticket token to `holder_credential`, signed by the
    /// treasury it was minted to.
    pub fn issue_ticket(
        &mut self,
        holder_credential: &[u8],
        treasury_secret_key: &Vec<u8>,
    ) -> Result<(), BrioletteErrorCode> {
        if !self.history.is_empty() {
            return Err(BrioletteErrorCode::InvalidTicketToken);
        }
        let treasury = self
            .base
            .as_ref()
            .and_then(|b| b.transfer.as_ref())
            .map(|t| t.recipient_credential.clone())
            .ok_or(BrioletteErrorCode::InvalidMissingFields)?;
        self.sign_ticket_entry(holder_credential, vec![], &treasury, treasury_secret_key)
    }

    /// Amends an issued ticket token with `tags`, signed by its holder.
    pub fn amend_ticket(
        &mut self,
        tags: Vec<Tag>,
        holder_secret_key: &Vec<u8>,
    ) -> Result<(), BrioletteErrorCode> {
        let holder = self
            .history
            .first()
            .and_then(|h| h.transfer.as_ref())
            .map(|t| t.recipient_credential.clone())
            .ok_or(BrioletteErrorCode::InvalidTicketToken)?;
        self.sign_ticket_entry(&holder, tags, &holder, holder_secret_key)
    }

    /// Appends an entry moving the ticket token to `recipient_credential`,
    /// signed under `bound_credential` with the previous signature as the
    /// basename.
    fn sign_ticket_entry(
        &mut self,
        recipient_credential: &[u8],
        tags: Vec<Tag>,
        bound_credential: &Vec<u8>,
        secret_key: &Vec<u8>,
    ) -> Result<(), BrioletteErrorCode> {
        let previous = self
            .history
            .last()
            .or(self.base.as_ref())
            .map(|h| h.signature.clone())
            .ok_or(BrioletteErrorCode::InvalidMissingFields)?;
        let mut transfer = Transfer {
            recipient: None,
            tags,
            previous_signature: previous.clone(),
            recipient_credential: recipient_credential.to_vec(),
        };
        let mut signature = vec![];
        if !v0::sign(
            &transfer.encode_to_vec(),
            bound_credential,
            secret_key,
            &Some(previous),
            false,
            &mut signature,
        ) {
            return Err(BrioletteErrorCode::FailedToSignTokenTransfer);
        }
        v0::deflate_signature(&mut signature);
        transfer.previous_signature.clear();
        self.history.push(History {
            transfer: Some(transfer),
            signature,
        });
        Ok(())
    }

    /// When a ticket token expires: its start epoch plus its lifetime.
    pub fn ticket_expires_on(&self) -> Option<u64> {
        let ticket = self.descriptor.as_ref()?.ticket()?;
        Some(ticket.created_on + ticket.lifetime as u64 * EPOCH_SECONDS as u64)
    }

    /// Checks an issued ticket token and returns its holder's credential:
    /// - it is a ticket, minted by a mint key of the class for its lifetime;
    /// - it was issued by the treasury it was minted to, whose credential is
    ///   in one of `treasury_group_public_keys`;
    /// - the holder's credential is in one of `ttc_group_public_keys`;
    /// - every amendment is signed by the holder, to the same credential.
    ///
    /// Whether the ticket is current is checked separately, with
    /// ticket_expires_on().
    pub fn verify_ticket(
        &self,
        ticket_classes: &[TicketClass],
        treasury_group_public_keys: &[Vec<u8>],
        ttc_group_public_keys: &[Vec<u8>],
    ) -> Result<Vec<u8>, BrioletteErrorCode> {
        let invalid = BrioletteErrorCode::InvalidTicketToken;
        let missing = BrioletteErrorCode::InvalidMissingFields;
        let descriptor = self.descriptor.as_ref().ok_or(missing)?;
        // A ticket token follows the ticket schema, with well-formed fields.
        match descriptor.check(schemas::ticket_id(), &schemas::ticket_schema()) {
            Err(BrioletteErrorCode::UnknownTokenSchema) => return Err(invalid),
            Err(code) => return Err(code),
            Ok(()) => {}
        }
        let ticket = descriptor.ticket().ok_or(invalid)?;
        let base = self.base.as_ref().ok_or(missing)?;
        let minted = base.transfer.as_ref().ok_or(missing)?;
        if minted.recipient.is_some() || minted.recipient_credential.is_empty() {
            return Err(invalid);
        }
        let mint_keys: Vec<Vec<u8>> = ticket_classes
            .iter()
            .filter(|c| c.lifetime == ticket.lifetime)
            .flat_map(|c| c.mint_keys.iter().cloned())
            .collect();
        let mut signed = minted.clone();
        signed.previous_signature = Sha256::digest(descriptor.encode_to_vec()).to_vec();
        verify_recoverable(&signed.encode_to_vec(), &base.signature, &mint_keys)?;

        // Issued by the treasury it was minted to.
        let issue = self.history.first().ok_or(invalid)?;
        let treasury = &minted.recipient_credential;
        let holder = issue
            .transfer
            .as_ref()
            .filter(|t| t.recipient.is_none() && !t.recipient_credential.is_empty())
            .map(|t| &t.recipient_credential)
            .ok_or(invalid)?;
        let by_treasury = treasury_group_public_keys
            .iter()
            .any(|g| issue.signed_by(treasury, &base.signature, g));
        if !by_treasury {
            return Err(BrioletteErrorCode::InvalidHistorySignature);
        }
        let Some(ttc_group) = ttc_group_public_keys
            .iter()
            .find(|g| v0::credential_in_group(holder, g))
        else {
            return Err(BrioletteErrorCode::CredentialInvalidForGroup);
        };

        // Amendments: by the holder, to the same credential.
        let mut previous = &issue.signature;
        for entry in &self.history[1..] {
            let to = entry.transfer.as_ref().ok_or(missing)?;
            if to.recipient.is_some() || &to.recipient_credential != holder {
                return Err(invalid);
            }
            if !entry.signed_by(holder, previous, ttc_group) {
                return Err(BrioletteErrorCode::InvalidHistorySignature);
            }
            previous = &entry.signature;
        }
        Ok(holder.clone())
    }
}

/// The built-in schemas and their fields' tags. A schema's ID is the hash of
/// its definition.
pub mod schemas {
    use super::*;
    use std::sync::OnceLock;

    /// The fields of a value token (a coin).
    pub mod value {
        /// The amount it was minted with.
        pub const AMOUNT: u32 = 1;
    }

    /// The fields of a ticket token.
    pub mod ticket {
        pub const GROUP_NUMBER: u32 = 1;
        pub const LIFETIME: u32 = 2;
        pub const CREATED_ON: u32 = 3;
        pub const NONCE: u32 = 4;
    }

    fn required(tag: u32, name: &str, field_type: FieldType) -> FieldSpec {
        FieldSpec {
            tag,
            name: name.to_string(),
            r#type: field_type.into(),
            required: true,
        }
    }

    /// A value token: an amount.
    pub fn value_schema() -> Schema {
        Schema {
            name: "value".to_string(),
            fields: vec![required(value::AMOUNT, "amount", FieldType::Amount)],
        }
    }

    /// A ticket token: its group, lifetime, start epoch and nonce.
    pub fn ticket_schema() -> Schema {
        Schema {
            name: "ticket".to_string(),
            fields: vec![
                required(ticket::GROUP_NUMBER, "group_number", FieldType::Uint),
                required(ticket::LIFETIME, "lifetime", FieldType::Uint),
                required(ticket::CREATED_ON, "created_on", FieldType::Uint),
                required(ticket::NONCE, "nonce", FieldType::Bytes),
            ],
        }
    }

    /// A schema's ID: the hash of its encoding.
    pub fn id(schema: &Schema) -> Vec<u8> {
        Sha256::new()
            .chain_update(b"briolette.token.Schema\0")
            .chain_update(schema.encode_to_vec())
            .finalize()
            .to_vec()
    }

    pub fn value_id() -> &'static [u8] {
        static ID: OnceLock<Vec<u8>> = OnceLock::new();
        ID.get_or_init(|| id(&value_schema()))
    }

    pub fn ticket_id() -> &'static [u8] {
        static ID: OnceLock<Vec<u8>> = OnceLock::new();
        ID.get_or_init(|| id(&ticket_schema()))
    }
}

impl Descriptor {
    /// A descriptor following the schema `schema_id`, with `fields` put in
    /// tag order.
    pub fn with_fields(schema_id: &[u8], mut fields: Vec<Field>) -> Self {
        fields.sort_by_key(|f| f.tag);
        Descriptor {
            version: Version::V0.into(),
            schema: schema_id.to_vec(),
            fields,
        }
    }

    /// The descriptor of a value token (a coin) of `amount`.
    pub fn for_value(amount: Amount) -> Self {
        Self::with_fields(
            schemas::value_id(),
            vec![Field {
                tag: schemas::value::AMOUNT,
                value: Some(field::Value::Amount(amount)),
            }],
        )
    }

    /// The descriptor of a ticket token.
    pub fn for_ticket(ticket: &TicketData) -> Self {
        let uint = |tag, value| Field {
            tag,
            value: Some(field::Value::Uint(value)),
        };
        Self::with_fields(
            schemas::ticket_id(),
            vec![
                uint(schemas::ticket::GROUP_NUMBER, ticket.group_number as u64),
                uint(schemas::ticket::LIFETIME, ticket.lifetime as u64),
                uint(schemas::ticket::CREATED_ON, ticket.created_on),
                Field {
                    tag: schemas::ticket::NONCE,
                    value: Some(field::Value::Bytes(ticket.nonce.clone())),
                },
            ],
        )
    }

    /// Checks that the descriptor follows `schema`, whose ID is `schema_id`:
    /// its fields are in increasing tag order, each one of the schema's with
    /// its type, and every required field is present.
    pub fn check(&self, schema_id: &[u8], schema: &Schema) -> Result<(), BrioletteErrorCode> {
        if self.schema != schema_id {
            return Err(BrioletteErrorCode::UnknownTokenSchema);
        }
        let invalid = BrioletteErrorCode::InvalidTokenFields;
        let mut last_tag = None;
        for field in &self.fields {
            if last_tag.is_some_and(|last| field.tag <= last) {
                return Err(invalid);
            }
            last_tag = Some(field.tag);
            let spec = schema
                .fields
                .iter()
                .find(|spec| spec.tag == field.tag)
                .ok_or(invalid)?;
            let typed = matches!(
                (&field.value, FieldType::try_from(spec.r#type)),
                (Some(field::Value::Uint(_)), Ok(FieldType::Uint))
                    | (Some(field::Value::Bytes(_)), Ok(FieldType::Bytes))
                    | (Some(field::Value::Amount(_)), Ok(FieldType::Amount))
                    | (Some(field::Value::Text(_)), Ok(FieldType::Text))
            );
            if !typed {
                return Err(invalid);
            }
        }
        let missing = schema
            .fields
            .iter()
            .any(|spec| spec.required && !self.fields.iter().any(|f| f.tag == spec.tag));
        if missing {
            return Err(invalid);
        }
        Ok(())
    }

    /// The value of the field with `tag`.
    pub fn field(&self, tag: u32) -> Option<&field::Value> {
        self.fields
            .iter()
            .find(|f| f.tag == tag)
            .and_then(|f| f.value.as_ref())
    }

    /// The value of the field with `tag`, to change.
    pub fn field_mut(&mut self, tag: u32) -> Option<&mut field::Value> {
        self.fields
            .iter_mut()
            .find(|f| f.tag == tag)
            .and_then(|f| f.value.as_mut())
    }

    /// The amount of a value token, if the descriptor is a valid one.
    pub fn value(&self) -> Option<&Amount> {
        self.check(schemas::value_id(), &schemas::value_schema()).ok()?;
        match self.field(schemas::value::AMOUNT) {
            Some(field::Value::Amount(amount)) => Some(amount),
            _ => None,
        }
    }

    /// The fields of a ticket token, if the descriptor is a valid one.
    pub fn ticket(&self) -> Option<TicketData> {
        self.check(schemas::ticket_id(), &schemas::ticket_schema()).ok()?;
        let uint = |tag| match self.field(tag) {
            Some(field::Value::Uint(value)) => Some(*value),
            _ => None,
        };
        let nonce = match self.field(schemas::ticket::NONCE) {
            Some(field::Value::Bytes(nonce)) => nonce.clone(),
            _ => return None,
        };
        Some(TicketData {
            group_number: u32::try_from(uint(schemas::ticket::GROUP_NUMBER)?).ok()?,
            lifetime: u32::try_from(uint(schemas::ticket::LIFETIME)?).ok()?,
            created_on: uint(schemas::ticket::CREATED_ON)?,
            nonce,
        })
    }
}

impl Token {
    /// The token's ID: the hash of its base signature. It doesn't change as
    /// the token moves or is amended, so other tokens refer to it by it.
    pub fn id(&self) -> Option<Vec<u8>> {
        self.base
            .as_ref()
            .map(|b| Sha256::digest(&b.signature).to_vec())
    }

    /// The linked token with ID `id`, if this token carries it.
    pub fn linked_token(&self, id: &[u8]) -> Option<&Token> {
        self.linked.iter().find(|t| t.id().as_deref() == Some(id))
    }
}

impl Transfer {
    /// The transfer's split value, or None if it has no SplitValue tag, more
    /// than one, or a malformed one.
    pub fn split_amount(&self) -> Option<Amount> {
        let mut found = None;
        for tag in self.tags.iter() {
            if let Some(tag::Value::SplitValue(amount)) = &tag.value {
                if found.is_some() || !amount.is_valid() {
                    return None;
                }
                found = Some(amount.clone());
            }
        }
        found
    }
}

impl DoubleSpendEvidence {
    /// Checks that the evidence proves a double spend, and returns the double
    /// spender's TTC pseudonym under the basename.
    ///
    /// The tickets need not be current, so the evidence stays checkable after
    /// they expire.
    pub fn verify(
        &self,
        ttc_group_public_keys: &[Vec<u8>],
        mint_signing_keys: &Vec<Vec<u8>>,
        ticket_signing_keys: &Vec<Vec<u8>>,
    ) -> Result<Vec<u8>, BrioletteErrorCode> {
        let invalid = BrioletteErrorCode::InvalidDoubleSpendEvidence;
        let ticket = self.ticket.as_ref().ok_or(invalid)?;
        ticket
            .check(ticket_signing_keys, None, false)
            .map_err(|_| invalid)?;
        let credential = &ticket.ticket.as_ref().ok_or(invalid)?.credential;

        // Each conflicting entry is signed under the ticket's credential with
        // the basename, which makes them all carry the same pseudonym.
        if self.conflicting.len() < 2 {
            return Err(invalid);
        }
        for entry in &self.conflicting {
            let signed = ttc_group_public_keys.iter().any(|gpk| {
                entry
                    .check_history(credential, &self.basename, gpk, ticket_signing_keys, false)
                    .is_ok()
            });
            if !signed {
                return Err(invalid);
            }
        }
        let pseudonym = v0::pseudonym(&self.conflicting[0].signature).ok_or(invalid)?;

        // The transfers must differ: signing one transfer twice gives two
        // signatures but moves the token once.
        let transfers: Vec<Vec<u8>> = self
            .conflicting
            .iter()
            .map(|e| e.transfer.as_ref().map(|t| t.encode_to_vec()).unwrap_or_default())
            .collect();
        for (i, transfer) in transfers.iter().enumerate() {
            if transfers[i + 1..].contains(transfer) {
                return Err(invalid);
            }
        }

        // Rule out an honest split: two transfers, both splits, whose values
        // add up to the value before them. More transfers, or one that isn't
        // a split, can't be one.
        let splits: Vec<Option<Amount>> = self
            .conflicting
            .iter()
            .map(|e| e.transfer.as_ref().and_then(Transfer::split_amount))
            .collect();
        if self.conflicting.len() > 2 || splits.iter().any(Option::is_none) {
            return Ok(pseudonym);
        }
        let prefix = self.prefix.as_ref().ok_or(invalid)?;
        let verified = ttc_group_public_keys.iter().any(|gpk| {
            prefix
                .verify_signatures(gpk, mint_signing_keys, ticket_signing_keys)
                .is_ok()
        });
        if !verified {
            return Err(invalid);
        }
        // The prefix must end with the transfer to the ticket, whose signature
        // is the basename.
        let last = prefix.history.last().or(prefix.base.as_ref()).ok_or(invalid)?;
        let last_recipient = last.transfer.as_ref().and_then(|t| t.recipient.as_ref());
        if last.signature != self.basename || last_recipient != Some(ticket) {
            return Err(invalid);
        }
        let total = prefix.checked_effective_amount().map_err(|_| invalid)?;
        // Amounts in different currencies don't add up.
        let (a, b) = (splits[0].clone().unwrap(), splits[1].clone().unwrap());
        if (a + b).map_or(false, |sum| sum == total) {
            return Err(invalid);
        }
        Ok(pseudonym)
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
            linked: vec![],
            descriptor: Some(Descriptor::for_value(value)),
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
                        recipient_credential: vec![],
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
        none.descriptor.as_mut().unwrap().fields.clear();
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
                recipient_credential: vec![],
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
            linked: vec![],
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

/// Builders for signed tokens and double spends, for tests here and in
/// other crates (the `test-support` feature).
#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    use super::*;
    use crate::briolette::clerk::DoubleSpendChallenge;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::SigningKey;
    use rand::rngs::OsRng;

    /// A mint and a clerk.
    pub struct Authorities {
        pub mint: SigningKey,
        pub clerk: SigningKey,
    }

    impl Authorities {
        pub fn new() -> Self {
            Authorities {
                mint: SigningKey::random(&mut OsRng),
                clerk: SigningKey::random(&mut OsRng),
            }
        }

        pub fn mint_keys(&self) -> Vec<Vec<u8>> {
            vec![der(&self.mint)]
        }

        pub fn ticket_keys(&self) -> Vec<Vec<u8>> {
            vec![der(&self.clerk)]
        }

        /// A ticket for a randomization of the TTC `credential`, already
        /// expired.
        pub fn ticket(&self, credential: &Vec<u8>) -> SignedTicket {
            let mut randomized = vec![];
            assert!(v0::randomize_credential(credential, &mut randomized));
            let ticket = Ticket {
                credential: randomized,
                tags: Some(TicketData {
                    group_number: 0,
                    lifetime: 1,
                    created_on: 1,
                    nonce: vec![],
                }),
            };
            SignedTicket {
                signature: ecdsa_sign(&self.clerk, &ticket.encode_to_vec()),
                ticket: Some(ticket),
            }
        }

        /// A token of `whole` units minted to `to`.
        pub fn mint(&self, whole: i32, to: &SignedTicket) -> Token {
            let descriptor = Descriptor::for_value(Amount {
                whole,
                fractional: 0,
                code: 0,
            });
            let mut transfer = Transfer {
                recipient: Some(to.clone()),
                tags: vec![],
                previous_signature: Sha256::digest(descriptor.encode_to_vec()).to_vec(),
                recipient_credential: vec![],
            };
            let signature = ecdsa_sign(&self.mint, &transfer.encode_to_vec());
            transfer.previous_signature.clear();
            Token {
                linked: vec![],
                descriptor: Some(descriptor),
                base: Some(History {
                    transfer: Some(transfer),
                    signature,
                }),
                history: vec![],
            }
        }

        /// A proven challenge on `nac_group` for a double spend by the TTC
        /// member (`credential`, `secret_key`): a token minted to it, paid
        /// to two recipients.
        pub fn double_spend_challenge(
            &self,
            credential: &Vec<u8>,
            secret_key: &Vec<u8>,
            nac_group: &[u8],
        ) -> DoubleSpendChallenge {
            let ticket = self.ticket(credential);
            let token = self.mint(10, &ticket);
            let (a, b) = (self.ticket(credential), self.ticket(credential));
            let conflicting = vec![
                spend(&token, &a, None, secret_key),
                spend(&token, &b, None, secret_key),
            ];
            let basename = token.base.as_ref().unwrap().signature.clone();
            DoubleSpendChallenge {
                basename: basename.clone(),
                pseudonym: v0::pseudonym(&conflicting[0].signature).unwrap(),
                nac_group_public_key: nac_group.to_vec(),
                expires_on: 0,
                evidence: Some(DoubleSpendEvidence {
                    ticket: Some(ticket),
                    basename,
                    conflicting,
                    prefix: None,
                }),
            }
        }
    }

    pub fn der(key: &SigningKey) -> Vec<u8> {
        key.verifying_key()
            .to_public_key_der()
            .unwrap()
            .as_bytes()
            .to_vec()
    }

    pub fn ecdsa_sign(key: &SigningKey, message: &[u8]) -> Vec<u8> {
        sign_recoverable(key, message)
    }

    /// The next transfer of `token` to `to`, signed by `sk`, optionally a
    /// split of `split` whole units. The token itself is left as it is.
    pub fn spend(token: &Token, to: &SignedTicket, split: Option<i32>, sk: &Vec<u8>) -> History {
        let last = token.history.last().or(token.base.as_ref()).unwrap();
        let holder = &last.transfer.as_ref().unwrap().recipient.as_ref().unwrap();
        let tags = split
            .map(|whole| Tag {
                value: Some(tag::Value::SplitValue(Amount {
                    whole,
                    fractional: 0,
                    code: 0,
                })),
            })
            .into_iter()
            .collect();
        let mut transfer = Transfer {
            recipient: Some(to.clone()),
            tags,
            previous_signature: last.signature.clone(),
            recipient_credential: vec![],
        };
        let mut signature = vec![];
        assert!(v0::sign(
            &transfer.encode_to_vec(),
            &holder.ticket.as_ref().unwrap().credential,
            sk,
            &Some(last.signature.clone()),
            false,
            &mut signature
        ));
        v0::deflate_signature(&mut signature);
        transfer.previous_signature.clear();
        History {
            transfer: Some(transfer),
            signature,
        }
    }
}

#[cfg(test)]
mod evidence_tests {
    use super::test_support::{spend, Authorities};
    use super::*;

    /// A mint and a clerk, and a TTC issuer.
    struct Keys {
        authorities: Authorities,
        isk: Vec<u8>,
        gpk: Vec<u8>,
    }

    impl Keys {
        fn new() -> Self {
            let (mut isk, mut gpk) = (vec![], vec![]);
            assert!(v0::generate_issuer_keypair(&mut isk, &mut gpk));
            Keys {
                authorities: Authorities::new(),
                isk,
                gpk,
            }
        }

        fn mint_keys(&self) -> Vec<Vec<u8>> {
            self.authorities.mint_keys()
        }

        fn ticket_keys(&self) -> Vec<Vec<u8>> {
            self.authorities.ticket_keys()
        }

        /// A TTC member: its credential and secret key.
        fn member(&self, nonce: &[u8]) -> (Vec<u8>, Vec<u8>) {
            let (mut sk, mut pk, mut cred, mut sig) = (vec![], vec![], vec![], vec![]);
            assert!(v0::generate_wallet_keypair(&nonce.to_vec(), &mut sk, &mut pk));
            assert!(v0::issue_credential(&pk, &self.isk, &nonce.to_vec(), &mut cred, &mut sig));
            (cred, sk)
        }

        /// A ticket for `member`, already expired.
        fn ticket(&self, member: &(Vec<u8>, Vec<u8>)) -> SignedTicket {
            self.authorities.ticket(&member.0)
        }

        /// A token of `whole` units minted to `to`.
        fn mint(&self, whole: i32, to: &SignedTicket) -> Token {
            self.authorities.mint(whole, to)
        }
    }

    /// A token held by a spender, after one transfer to it, and the spender.
    struct Setup {
        keys: Keys,
        token: Token,
        spender: (Vec<u8>, Vec<u8>),
        ticket: SignedTicket,
    }

    fn setup() -> Setup {
        let keys = Keys::new();
        let first = keys.member(b"first");
        let spender = keys.member(b"spender");
        let first_ticket = keys.ticket(&first);
        let ticket = keys.ticket(&spender);
        let mut token = keys.mint(10, &first_ticket);
        let entry = spend(&token, &ticket, None, &first.1);
        token.history.push(entry);
        Setup { keys, token, spender, ticket }
    }

    impl Setup {
        fn evidence(&self, conflicting: Vec<History>, prefix: bool) -> DoubleSpendEvidence {
            DoubleSpendEvidence {
                ticket: Some(self.ticket.clone()),
                basename: self.token.history.last().unwrap().signature.clone(),
                conflicting,
                prefix: prefix.then(|| self.token.clone()),
            }
        }

        fn verify(&self, evidence: &DoubleSpendEvidence) -> Result<Vec<u8>, BrioletteErrorCode> {
            evidence.verify(&[self.keys.gpk.clone()], &self.keys.mint_keys(), &self.keys.ticket_keys())
        }

        fn to(&self, nonce: &[u8]) -> SignedTicket {
            self.keys.ticket(&self.keys.member(nonce))
        }
    }

    const INVALID: Result<Vec<u8>, BrioletteErrorCode> =
        Err(BrioletteErrorCode::InvalidDoubleSpendEvidence);

    #[test]
    fn two_transfers_prove_a_double_spend() {
        let s = setup();
        let a = spend(&s.token, &s.to(b"a"), None, &s.spender.1);
        let b = spend(&s.token, &s.to(b"b"), None, &s.spender.1);
        let pseudonym = v0::pseudonym(&a.signature).unwrap();
        assert_eq!(s.verify(&s.evidence(vec![a.clone(), b.clone()], false)), Ok(pseudonym.clone()));
        // A split and a transfer that isn't one.
        let split = spend(&s.token, &s.to(b"c"), Some(4), &s.spender.1);
        assert_eq!(s.verify(&s.evidence(vec![split, b.clone()], false)), Ok(pseudonym));
        // One transfer isn't a double spend.
        assert_eq!(s.verify(&s.evidence(vec![a], false)), INVALID);
    }

    #[test]
    fn evidence_needs_the_spenders_signatures() {
        let s = setup();
        let a = spend(&s.token, &s.to(b"a"), None, &s.spender.1);
        // Another member's signature under the same basename isn't the
        // ticket holder's.
        let other = s.keys.member(b"other");
        let forged = spend(&s.token, &s.to(b"b"), None, &other.1);
        assert_eq!(s.verify(&s.evidence(vec![a.clone(), forged], false)), INVALID);
        // The same transfer signed twice moves the token once.
        let a_ticket = a.transfer.as_ref().unwrap().recipient.clone().unwrap();
        let again = spend(&s.token, &a_ticket, None, &s.spender.1);
        assert_ne!(again.signature, a.signature);
        assert_eq!(s.verify(&s.evidence(vec![a.clone(), again], false)), INVALID);
        // The spender's ticket must be signed by a clerk.
        let b = spend(&s.token, &s.to(b"b"), None, &s.spender.1);
        let mut unsigned = s.evidence(vec![a, b], false);
        unsigned.ticket.as_mut().unwrap().signature[0] ^= 1;
        assert_eq!(s.verify(&unsigned), INVALID);
    }

    #[test]
    fn two_splits_prove_a_double_spend_only_if_they_dont_add_up() {
        let s = setup();
        let split = |whole, nonce: &[u8]| spend(&s.token, &s.to(nonce), Some(whole), &s.spender.1);
        // An honest split: 4 + 6 of 10.
        let honest = s.evidence(vec![split(4, b"a"), split(6, b"b")], true);
        assert_eq!(s.verify(&honest), INVALID);
        // 10 + 10 of 10.
        let over = vec![split(10, b"a"), split(10, b"b")];
        let pseudonym = v0::pseudonym(&over[0].signature).unwrap();
        assert_eq!(s.verify(&s.evidence(over.clone(), true)), Ok(pseudonym));
        // Without the prefix, the value they split is unknown.
        assert_eq!(s.verify(&s.evidence(over.clone(), false)), INVALID);
        // The prefix has to end at the basename, with the spender's ticket.
        let mut short = s.evidence(over.clone(), true);
        short.prefix.as_mut().unwrap().history.clear();
        assert_eq!(s.verify(&short), INVALID);
        // The prefix must be the token's own: a different token minted to the
        // spender's ticket, or one with its value changed, would make an
        // honest split look like it doesn't add up.
        let mut other_token = s.evidence(vec![split(4, b"a"), split(6, b"b")], true);
        other_token.prefix = Some(s.keys.mint(20, &s.ticket));
        assert_eq!(s.verify(&other_token), INVALID);
        let mut altered = honest.clone();
        let prefix = altered.prefix.as_mut().unwrap();
        let amount = prefix.descriptor.as_mut().unwrap().field_mut(schemas::value::AMOUNT);
        if let Some(field::Value::Amount(value)) = amount {
            value.whole = 20;
        }
        assert_eq!(s.verify(&altered), INVALID);
        // Splits signed under the basename by someone who doesn't hold the
        // state.
        let other = s.keys.member(b"other");
        let mut holderless = s.token.clone();
        let other_ticket = s.keys.ticket(&other);
        holderless.history.last_mut().unwrap().transfer.as_mut().unwrap().recipient =
            Some(other_ticket.clone());
        let by_other = |whole, nonce: &[u8]| spend(&holderless, &s.to(nonce), Some(whole), &other.1);
        let mut not_holder = s.evidence(vec![by_other(10, b"a"), by_other(10, b"b")], true);
        not_holder.ticket = Some(other_ticket);
        assert_eq!(s.verify(&not_holder), INVALID);
    }

    #[test]
    fn a_challenge_is_proven_by_matching_evidence() {
        use crate::briolette::clerk::DoubleSpendChallenge;
        let s = setup();
        let a = spend(&s.token, &s.to(b"a"), None, &s.spender.1);
        let b = spend(&s.token, &s.to(b"b"), None, &s.spender.1);
        let evidence = s.evidence(vec![a.clone(), b], false);
        let challenge = DoubleSpendChallenge {
            basename: evidence.basename.clone(),
            pseudonym: v0::pseudonym(&a.signature).unwrap(),
            nac_group_public_key: vec![],
            expires_on: 0,
            evidence: Some(evidence),
        };
        let proven = |c: &DoubleSpendChallenge| {
            c.is_proven(&[s.keys.gpk.clone()], &s.keys.mint_keys(), &s.keys.ticket_keys())
        };
        assert!(proven(&challenge));
        // The challenge must ask about the basename and pseudonym the evidence
        // proves.
        let other = s.keys.member(b"other");
        let mut other_basename = challenge.clone();
        other_basename.basename = s.token.base.as_ref().unwrap().signature.clone();
        assert!(!proven(&other_basename));
        let mut other_pseudonym = challenge.clone();
        let mut signature = vec![];
        assert!(v0::sign(&b"x".to_vec(), &other.0, &other.1, &Some(challenge.basename.clone()), true, &mut signature));
        other_pseudonym.pseudonym = v0::pseudonym(&signature).unwrap();
        assert!(!proven(&other_pseudonym));
        let mut no_evidence = challenge;
        no_evidence.evidence = None;
        assert!(!proven(&no_evidence));
    }

    #[test]
    fn three_transfers_prove_a_double_spend() {
        let s = setup();
        let split = |whole, nonce: &[u8]| spend(&s.token, &s.to(nonce), Some(whole), &s.spender.1);
        // Splits, any two of which could be an honest split.
        let three = vec![split(4, b"a"), split(6, b"b"), split(4, b"c")];
        let pseudonym = v0::pseudonym(&three[0].signature).unwrap();
        assert_eq!(s.verify(&s.evidence(three, false)), Ok(pseudonym));
    }
}

#[cfg(test)]
mod ticket_tests {
    use super::test_support::der;
    use super::*;
    use p256::ecdsa::SigningKey;
    use rand::rngs::OsRng;

    /// An ECDAA issuer and one member of its group.
    struct Group {
        isk: Vec<u8>,
        gpk: Vec<u8>,
    }

    impl Group {
        fn new() -> Self {
            let (mut isk, mut gpk) = (vec![], vec![]);
            assert!(v0::generate_issuer_keypair(&mut isk, &mut gpk));
            Group { isk, gpk }
        }

        /// A member's credential and secret key.
        fn member(&self, nonce: &[u8]) -> (Vec<u8>, Vec<u8>) {
            let (mut sk, mut pk, mut cred, mut sig) = (vec![], vec![], vec![], vec![]);
            assert!(v0::generate_wallet_keypair(&nonce.to_vec(), &mut sk, &mut pk));
            assert!(v0::issue_credential(&pk, &self.isk, &nonce.to_vec(), &mut cred, &mut sig));
            (cred, sk)
        }
    }

    /// A lifetime class's mint key and treasury, and a holder in the TTC
    /// group.
    struct Setup {
        mint: SigningKey,
        classes: Vec<TicketClass>,
        treasuries: Group,
        treasury: (Vec<u8>, Vec<u8>),
        ttc: Group,
        holder: (Vec<u8>, Vec<u8>),
        holder_credential: Vec<u8>,
        // The next serial to mint.
        serial: std::cell::Cell<u64>,
    }

    const LIFETIME: u32 = 7;

    fn setup() -> Setup {
        let mint = SigningKey::random(&mut OsRng);
        let classes = vec![TicketClass {
            lifetime: LIFETIME,
            mint_keys: vec![der(&mint)],
        }];
        let treasuries = Group::new();
        let treasury = treasuries.member(b"treasury");
        let ttc = Group::new();
        let holder = ttc.member(b"holder");
        let mut holder_credential = vec![];
        assert!(v0::randomize_credential(&holder.0, &mut holder_credential));
        Setup {
            mint,
            classes,
            treasuries,
            treasury,
            ttc,
            holder,
            holder_credential,
            serial: std::cell::Cell::new(0),
        }
    }

    fn ticket_data(lifetime: u32) -> TicketData {
        TicketData {
            group_number: 3,
            lifetime,
            created_on: 1_000,
            nonce: vec![],
        }
    }

    impl Setup {
        fn minted(&self, lifetime: u32) -> Token {
            let serial = self.serial.get();
            self.serial.set(serial + 1);
            Token::mint_ticket(ticket_data(lifetime), serial, &self.treasury.0, &self.mint)
        }

        fn issued(&self) -> Token {
            let mut ticket = self.minted(LIFETIME);
            ticket
                .issue_ticket(&self.holder_credential, &self.treasury.1)
                .unwrap();
            ticket
        }

        fn verify(&self, ticket: &Token) -> Result<Vec<u8>, BrioletteErrorCode> {
            ticket.verify_ticket(
                &self.classes,
                &[self.treasuries.gpk.clone()],
                &[self.ttc.gpk.clone()],
            )
        }
    }

    #[test]
    fn an_issued_ticket_names_its_holder() {
        let s = setup();
        let mut ticket = s.issued();
        assert_eq!(s.verify(&ticket), Ok(s.holder_credential.clone()));
        let id = ticket.id().unwrap();
        assert_eq!(id, Sha256::digest(&ticket.base.as_ref().unwrap().signature).to_vec());
        assert_eq!(ticket.ticket_expires_on(), Some(1_000 + 7 * 86_400));

        // Amendments by the holder keep the ticket, its ID and its holder.
        let tag = Tag {
            value: Some(tag::Value::TrimmedFrom(b"amendment".to_vec())),
        };
        ticket.amend_ticket(vec![tag.clone()], &s.holder.1).unwrap();
        ticket.amend_ticket(vec![tag], &s.holder.1).unwrap();
        assert_eq!(s.verify(&ticket), Ok(s.holder_credential.clone()));
        assert_eq!(ticket.id(), Some(id));
        assert_eq!(ticket.history.len(), 3);
    }

    #[test]
    fn a_ticket_must_be_minted_by_its_lifetimes_class() {
        let s = setup();
        // Minted, but not yet issued.
        assert_eq!(
            s.verify(&s.minted(LIFETIME)),
            Err(BrioletteErrorCode::InvalidTicketToken)
        );
        // A class's key can't mint another lifetime.
        let mut other_lifetime = s.minted(LIFETIME + 1);
        other_lifetime
            .issue_ticket(&s.holder_credential, &s.treasury.1)
            .unwrap();
        assert_eq!(
            s.verify(&other_lifetime),
            Err(BrioletteErrorCode::UnknownMintPublicKey)
        );
        // Nor can a lifetime be changed after minting.
        let mut altered = s.issued();
        set_uint(&mut altered, schemas::ticket::LIFETIME, (LIFETIME + 1) as u64);
        assert!(s.verify(&altered).is_err());
        set_uint(&mut altered, schemas::ticket::LIFETIME, LIFETIME as u64);
        set_uint(&mut altered, schemas::ticket::CREATED_ON, 1_001);
        assert!(s.verify(&altered).is_err());
        // Nor can its fields be malformed.
        let mut malformed = s.issued();
        malformed.descriptor.as_mut().unwrap().fields.swap(0, 1);
        assert_eq!(s.verify(&malformed), Err(BrioletteErrorCode::InvalidTokenFields));
        // A coin isn't a ticket.
        let mut coin = s.issued();
        coin.descriptor = Some(Descriptor::for_value(Amount {
            whole: 1,
            fractional: 0,
            code: 0,
        }));
        assert_eq!(s.verify(&coin), Err(BrioletteErrorCode::InvalidTicketToken));
    }

    /// Sets a ticket token's uint field `tag` to `value`.
    fn set_uint(ticket: &mut Token, tag: u32, value: u64) {
        match ticket.descriptor.as_mut().unwrap().field_mut(tag) {
            Some(field::Value::Uint(field)) => *field = value,
            _ => panic!("no uint field {tag}"),
        }
    }

    #[test]
    fn only_the_treasury_issues_and_only_to_a_ttc_credential() {
        let s = setup();
        // Another member of the treasury group can't issue the treasury's
        // ticket.
        let other = s.treasuries.member(b"other treasury");
        let mut ticket = s.minted(LIFETIME);
        ticket.issue_ticket(&s.holder_credential, &other.1).unwrap();
        assert_eq!(s.verify(&ticket), Err(BrioletteErrorCode::InvalidHistorySignature));
        // The treasury must be in a treasury group.
        let ticket = s.issued();
        let wrong_group = ticket.verify_ticket(&s.classes, &[s.ttc.gpk.clone()], &[s.ttc.gpk.clone()]);
        assert_eq!(wrong_group, Err(BrioletteErrorCode::InvalidHistorySignature));
        // The holder's credential must be in the TTC group.
        let mut ticket = s.minted(LIFETIME);
        let outsider = Group::new().member(b"outsider");
        ticket.issue_ticket(&outsider.0, &s.treasury.1).unwrap();
        assert_eq!(s.verify(&ticket), Err(BrioletteErrorCode::CredentialInvalidForGroup));
        // A ticket is issued once.
        let mut ticket = s.issued();
        assert_eq!(
            ticket.issue_ticket(&s.holder_credential, &s.treasury.1),
            Err(BrioletteErrorCode::InvalidTicketToken)
        );
    }

    #[test]
    fn amendments_are_the_holders_and_keep_its_credential() {
        let s = setup();
        // Signed by someone else.
        let mut ticket = s.issued();
        let other = s.ttc.member(b"other holder");
        ticket.amend_ticket(vec![], &other.1).unwrap();
        assert_eq!(s.verify(&ticket), Err(BrioletteErrorCode::InvalidHistorySignature));
        // Moving the ticket to another credential.
        let mut ticket = s.issued();
        let mut other_credential = vec![];
        assert!(v0::randomize_credential(&s.holder.0, &mut other_credential));
        ticket
            .sign_ticket_entry(&other_credential, vec![], &s.holder_credential, &s.holder.1)
            .unwrap();
        assert_eq!(s.verify(&ticket), Err(BrioletteErrorCode::InvalidTicketToken));
        // Out of order: an amendment's basename is the entry before it.
        let mut ticket = s.issued();
        ticket.amend_ticket(vec![], &s.holder.1).unwrap();
        ticket.amend_ticket(vec![], &s.holder.1).unwrap();
        ticket.history.swap(1, 2);
        assert_eq!(s.verify(&ticket), Err(BrioletteErrorCode::InvalidHistorySignature));
    }

    /// Appends an entry with `transfer`, signed under `bound` with the
    /// previous signature as the basename.
    fn push_signed(ticket: &mut Token, mut transfer: Transfer, bound: &Vec<u8>, sk: &Vec<u8>) {
        let previous = ticket.history.last().or(ticket.base.as_ref()).unwrap().signature.clone();
        transfer.previous_signature = previous.clone();
        let mut signature = vec![];
        assert!(v0::sign(&transfer.encode_to_vec(), bound, sk, &Some(previous), false, &mut signature));
        v0::deflate_signature(&mut signature);
        transfer.previous_signature.clear();
        ticket.history.push(History {
            transfer: Some(transfer),
            signature,
        });
    }

    #[test]
    fn a_tickets_entries_name_credentials_not_tickets() {
        let s = setup();
        // A base naming a recipient ticket.
        let descriptor = Descriptor::for_ticket(&ticket_data(LIFETIME));
        let mut base = Transfer {
            recipient: Some(SignedTicket::default()),
            tags: vec![],
            previous_signature: Sha256::digest(descriptor.encode_to_vec()).to_vec(),
            recipient_credential: s.treasury.0.clone(),
        };
        let signature = sign_recoverable(&s.mint, &base.encode_to_vec());
        base.previous_signature.clear();
        let mut ticket = Token {
            linked: vec![],
            descriptor: Some(descriptor),
            base: Some(History {
                transfer: Some(base),
                signature,
            }),
            history: vec![],
        };
        ticket.issue_ticket(&s.holder_credential, &s.treasury.1).unwrap();
        assert_eq!(s.verify(&ticket), Err(BrioletteErrorCode::InvalidTicketToken));

        // An issue naming a recipient ticket, or no credential.
        for (recipient, credential) in [
            (Some(SignedTicket::default()), s.holder_credential.clone()),
            (None, vec![]),
        ] {
            let mut ticket = s.minted(LIFETIME);
            let issue = Transfer {
                recipient,
                recipient_credential: credential,
                ..Default::default()
            };
            push_signed(&mut ticket, issue, &s.treasury.0, &s.treasury.1);
            assert_eq!(s.verify(&ticket), Err(BrioletteErrorCode::InvalidTicketToken));
        }
    }

    #[test]
    fn a_token_finds_its_linked_tokens_by_id() {
        let s = setup();
        let (first, second) = (s.issued(), s.issued());
        let mut coin = Token {
            descriptor: Some(Descriptor::for_value(Amount {
                whole: 1,
                fractional: 0,
                code: 0,
            })),
            linked: vec![first.clone(), second.clone()],
            ..Default::default()
        };
        assert_ne!(first.id(), second.id());
        assert_eq!(coin.linked_token(&second.id().unwrap()), Some(&second));
        assert_eq!(coin.linked_token(&first.id().unwrap()), Some(&first));
        coin.linked.pop();
        assert_eq!(coin.linked_token(&second.id().unwrap()), None);
        // A token's ID doesn't change as it is amended.
        let mut amended = first.clone();
        amended.amend_ticket(vec![], &s.holder.1).unwrap();
        assert_eq!(amended.id(), first.id());
    }

    #[test]
    fn a_tickets_nonce_comes_from_its_mint_key_and_serial() {
        let s = setup();
        let data = ticket_data(LIFETIME);
        let mint = |serial| Token::mint_ticket(data.clone(), serial, &s.treasury.0, &s.mint);
        // Minting is deterministic, so a serial gives one ticket.
        assert_eq!(mint(5), mint(5));
        let nonce = |t: &Token| t.descriptor.as_ref().unwrap().ticket().unwrap().nonce;
        assert_eq!(nonce(&mint(5)), ticket_nonce(&s.mint, &data, 5));
        // Every input changes it.
        let base = ticket_nonce(&s.mint, &data, 5);
        assert_eq!(base.len(), 16);
        assert_ne!(ticket_nonce(&s.mint, &data, 6), base);
        for change in [
            |d: &mut TicketData| d.group_number += 1,
            |d: &mut TicketData| d.lifetime += 1,
            |d: &mut TicketData| d.created_on += 1,
        ] {
            let mut other = data.clone();
            change(&mut other);
            assert_ne!(ticket_nonce(&s.mint, &other, 5), base);
        }
        let other_key = SigningKey::random(&mut OsRng);
        assert_ne!(ticket_nonce(&other_key, &data, 5), base);
        // The nonce in the given data is replaced.
        let mut chosen = data.clone();
        chosen.nonce = b"chosen".to_vec();
        let minted = Token::mint_ticket(chosen, 5, &s.treasury.0, &s.mint);
        assert_eq!(nonce(&minted), base);
    }

    #[test]
    fn issuing_one_ticket_twice_is_a_detectable_fork() {
        let s = setup();
        let minted = s.minted(LIFETIME);
        let (mut a, mut b) = (minted.clone(), minted);
        let other_holder = s.ttc.member(b"second holder");
        a.issue_ticket(&s.holder_credential, &s.treasury.1).unwrap();
        b.issue_ticket(&other_holder.0, &s.treasury.1).unwrap();
        assert!(s.verify(&a).is_ok() && s.verify(&b).is_ok());
        // Both issues are the treasury's signatures under the base signature,
        // so they carry the same pseudonym, like a double spend.
        assert_ne!(a.history[0].signature, b.history[0].signature);
        assert_eq!(
            v0::pseudonym(&a.history[0].signature),
            v0::pseudonym(&b.history[0].signature)
        );
    }
}

#[cfg(test)]
mod schema_tests {
    use super::*;

    fn data() -> TicketData {
        TicketData {
            group_number: 7,
            lifetime: 3,
            created_on: 1_000,
            nonce: b"nonce".to_vec(),
        }
    }

    fn uint(tag: u32, value: u64) -> Field {
        Field {
            tag,
            value: Some(field::Value::Uint(value)),
        }
    }

    #[test]
    fn a_schemas_id_is_the_hash_of_its_definition() {
        assert_eq!(schemas::value_id(), schemas::id(&schemas::value_schema()));
        assert_eq!(schemas::ticket_id(), schemas::id(&schemas::ticket_schema()));
        assert_ne!(schemas::value_id(), schemas::ticket_id());
        let mut renamed = schemas::ticket_schema();
        renamed.fields[0].name = "group".to_string();
        assert_ne!(schemas::id(&renamed), schemas::ticket_id());
        let mut optional = schemas::ticket_schema();
        optional.fields[3].required = false;
        assert_ne!(schemas::id(&optional), schemas::ticket_id());
    }

    #[test]
    fn typed_accessors_read_only_their_own_schema() {
        let amount = Amount {
            whole: 4,
            fractional: 5,
            code: 0,
        };
        let coin = Descriptor::for_value(amount.clone());
        let ticket = Descriptor::for_ticket(&data());
        assert_eq!(coin.value(), Some(&amount));
        assert_eq!(ticket.ticket(), Some(data()));
        assert_eq!(coin.ticket(), None);
        assert_eq!(ticket.value(), None);
        // A group number that doesn't fit its type isn't a ticket.
        let mut wide = ticket.clone();
        *wide.field_mut(schemas::ticket::GROUP_NUMBER).unwrap() =
            field::Value::Uint(u64::from(u32::MAX) + 1);
        assert_eq!(wide.ticket(), None);
    }

    #[test]
    fn fields_must_follow_the_schema() {
        let schema = schemas::ticket_schema();
        let id = schemas::ticket_id();
        let check = |d: &Descriptor| d.check(id, &schema);
        let good = Descriptor::for_ticket(&data());
        assert_eq!(check(&good), Ok(()));
        let invalid = Err(BrioletteErrorCode::InvalidTokenFields);

        let mut out_of_order = good.clone();
        out_of_order.fields.swap(0, 1);
        assert_eq!(check(&out_of_order), invalid);
        let mut duplicate = good.clone();
        duplicate.fields.insert(1, uint(schemas::ticket::GROUP_NUMBER, 7));
        assert_eq!(check(&duplicate), invalid);
        let mut wrong_type = good.clone();
        wrong_type.fields[3].value = Some(field::Value::Uint(1));
        assert_eq!(check(&wrong_type), invalid);
        let mut no_value = good.clone();
        no_value.fields[0].value = None;
        assert_eq!(check(&no_value), invalid);
        let mut unknown = good.clone();
        unknown.fields.push(uint(9, 1));
        assert_eq!(check(&unknown), invalid);
        let mut missing = good.clone();
        missing.fields.remove(2);
        assert_eq!(check(&missing), invalid);
        // A field the schema doesn't require may be left out.
        let mut optional = schemas::ticket_schema();
        optional.fields[2].required = false;
        missing.schema = schemas::id(&optional);
        assert_eq!(missing.check(&missing.schema, &optional), Ok(()));

        assert_eq!(
            good.check(schemas::value_id(), &schemas::value_schema()),
            Err(BrioletteErrorCode::UnknownTokenSchema)
        );
    }

    #[test]
    fn a_coin_of_another_schema_is_refused() {
        let mut token = Token {
            descriptor: Some(Descriptor::for_ticket(&data())),
            base: Some(History::default()),
            ..Default::default()
        };
        let refused = |t: &Token| t.verify(&vec![], &vec![], &vec![]);
        assert_eq!(refused(&token), Err(BrioletteErrorCode::UnknownTokenSchema));
        token.descriptor.as_mut().unwrap().schema = b"unknown".to_vec();
        assert_eq!(refused(&token), Err(BrioletteErrorCode::UnknownTokenSchema));
        token.descriptor = Some(Descriptor::for_value(Amount::default()));
        token.descriptor.as_mut().unwrap().fields.clear();
        assert_eq!(refused(&token), Err(BrioletteErrorCode::InvalidTokenFields));
    }
}
