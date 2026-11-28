// Copyright 2026 The Briolette Authors.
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

//! Authenticated epoch updates for the credstick GOSSIP command.
//!
//! A new epoch resets the credstick's basename bloom filter, which is the
//! card's own defense against signing the same basename twice. An epoch
//! update is therefore only accepted when it carries a valid clerk signature
//! and names a strictly newer epoch.
//!
//! The GOSSIP payload is an encoded `briolette.clerk.EpochUpdate`
//! (`src/proto/proto/clerk.proto`). Only two of its fields are read:
//!
//! - field 2, `data`: the encoded `EpochData`, of which only field 1
//!   (`epoch`, uint64 seconds) is read;
//! - field 4, `epoch_signature`: ECDSA P-256 over the encoded `EpochData`
//!   bytes, as 64-byte `r || s`.
//!
//! This is the same check `EpochVerify::verify` makes on the host
//! (`src/proto/src/briolette/clerk.rs`). `extended_data` may be left out to fit
//! a short APDU: `EpochData` already commits to its hash and the stick does
//! not use it. Other fields are skipped.

#![no_std]
#![forbid(unsafe_code)]

use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};

/// Length of an `r || s` ECDSA P-256 signature.
pub const SIGNATURE_LEN: usize = 64;

/// Why an epoch update was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpochError {
    /// No epoch verifying key has been provisioned.
    NoKey,
    /// The provisioned key is not a valid SEC1-encoded P-256 point.
    BadKey,
    /// The payload is not a well-formed `EpochUpdate`.
    Malformed,
    /// The signature does not verify over the encoded `EpochData`.
    BadSignature,
    /// The signed epoch does not fit the card's 32-bit epoch counter.
    OutOfRange,
    /// The signed epoch is not newer than the card's current epoch.
    Stale,
}

/// The fields of an `EpochUpdate` the stick uses, borrowed from the payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochUpdateRef<'a> {
    /// Encoded `EpochData`, exactly as signed.
    pub data: &'a [u8],
    /// `r || s` signature over `data`.
    pub signature: &'a [u8],
    /// `EpochData.epoch`.
    pub epoch: u64,
}

/// Verify an epoch update received over GOSSIP.
///
/// `epoch_key_sec1` is the clerk's epoch verifying key as provisioned (a SEC1
/// P-256 point). With no key, every update is refused. Returns the new epoch
/// only if the signature is valid and the epoch is strictly newer than
/// `current_epoch` and fits in a `u32`.
pub fn verify_epoch_update(
    payload: &[u8],
    epoch_key_sec1: Option<&[u8]>,
    current_epoch: u32,
) -> Result<u32, EpochError> {
    let key = epoch_key_sec1.ok_or(EpochError::NoKey)?;
    let key = VerifyingKey::from_sec1_bytes(key).map_err(|_| EpochError::BadKey)?;
    let update = parse_epoch_update(payload)?;
    let signature =
        Signature::from_slice(update.signature).map_err(|_| EpochError::BadSignature)?;
    key.verify(update.data, &signature)
        .map_err(|_| EpochError::BadSignature)?;
    let epoch = u32::try_from(update.epoch).map_err(|_| EpochError::OutOfRange)?;
    if epoch <= current_epoch {
        return Err(EpochError::Stale);
    }
    Ok(epoch)
}

/// Parse the fields of an `EpochUpdate` the stick uses, without verifying it.
///
/// Fields 2 and 4 must each appear exactly once, and the signature must be
/// `SIGNATURE_LEN` bytes. A repeated field is refused rather than merged, so
/// the bytes that were verified are the bytes the epoch was read from.
pub fn parse_epoch_update(payload: &[u8]) -> Result<EpochUpdateRef<'_>, EpochError> {
    const DATA: u64 = 2;
    const EPOCH_SIGNATURE: u64 = 4;

    let mut reader = Reader::new(payload);
    let mut data = None;
    let mut signature = None;
    while !reader.is_empty() {
        let (field, wire_type) = reader.key()?;
        match field {
            DATA | EPOCH_SIGNATURE => {
                if wire_type != WIRE_LEN {
                    return Err(EpochError::Malformed);
                }
                let value = reader.len_delimited()?;
                let slot = if field == DATA { &mut data } else { &mut signature };
                if slot.replace(value).is_some() {
                    return Err(EpochError::Malformed);
                }
            }
            _ => reader.skip(wire_type)?,
        }
    }
    let data = data.ok_or(EpochError::Malformed)?;
    let signature = signature.ok_or(EpochError::Malformed)?;
    if signature.len() != SIGNATURE_LEN {
        return Err(EpochError::Malformed);
    }
    let epoch = parse_epoch(data)?;
    Ok(EpochUpdateRef {
        data,
        signature,
        epoch,
    })
}

/// Read `EpochData.epoch` (field 1). Absent means 0, as in proto3.
fn parse_epoch(data: &[u8]) -> Result<u64, EpochError> {
    const EPOCH: u64 = 1;

    let mut reader = Reader::new(data);
    let mut epoch = None;
    while !reader.is_empty() {
        let (field, wire_type) = reader.key()?;
        if field == EPOCH {
            if wire_type != WIRE_VARINT {
                return Err(EpochError::Malformed);
            }
            if epoch.replace(reader.varint()?).is_some() {
                return Err(EpochError::Malformed);
            }
        } else {
            reader.skip(wire_type)?;
        }
    }
    Ok(epoch.unwrap_or(0))
}

const WIRE_VARINT: u8 = 0;
const WIRE_I64: u8 = 1;
const WIRE_LEN: u8 = 2;
const WIRE_I32: u8 = 5;

/// Minimal bounds-checked protobuf wire-format reader.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn varint(&mut self) -> Result<u64, EpochError> {
        let mut value: u64 = 0;
        for i in 0..10 {
            let byte = *self.buf.get(self.pos).ok_or(EpochError::Malformed)?;
            self.pos += 1;
            // The 10th byte holds only bit 63.
            if i == 9 && byte > 1 {
                return Err(EpochError::Malformed);
            }
            value |= u64::from(byte & 0x7f) << (7 * i);
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(EpochError::Malformed)
    }

    fn bytes(&mut self, len: usize) -> Result<&'a [u8], EpochError> {
        let end = self.pos.checked_add(len).ok_or(EpochError::Malformed)?;
        let value = self.buf.get(self.pos..end).ok_or(EpochError::Malformed)?;
        self.pos = end;
        Ok(value)
    }

    fn len_delimited(&mut self) -> Result<&'a [u8], EpochError> {
        let len = usize::try_from(self.varint()?).map_err(|_| EpochError::Malformed)?;
        self.bytes(len)
    }

    /// Returns (field number, wire type).
    fn key(&mut self) -> Result<(u64, u8), EpochError> {
        let key = self.varint()?;
        if key > u64::from(u32::MAX) || key >> 3 == 0 {
            return Err(EpochError::Malformed);
        }
        Ok((key >> 3, (key & 7) as u8))
    }

    fn skip(&mut self, wire_type: u8) -> Result<(), EpochError> {
        match wire_type {
            WIRE_VARINT => self.varint().map(|_| ()),
            WIRE_I64 => self.bytes(8).map(|_| ()),
            WIRE_LEN => self.len_delimited().map(|_| ()),
            WIRE_I32 => self.bytes(4).map(|_| ()),
            // Groups (3, 4) are deprecated and never used by briolette.
            _ => Err(EpochError::Malformed),
        }
    }
}
