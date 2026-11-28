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

//! Host tests for GOSSIP epoch verification, using real EpochUpdates signed
//! the way the clerk signs them (src/clerk/src/epoch_generate.rs).

use briolette_proto::briolette::clerk::{EpochData, EpochUpdate, EpochVerify, ExtendedEpochData};
use briolette_stick_epoch::{parse_epoch_update, verify_epoch_update, EpochError};
use clerk_p256::ecdsa::{signature::RandomizedSigner, Signature, SigningKey};
use clerk_p256::elliptic_curve::sec1::ToEncodedPoint;
use clerk_p256::pkcs8::EncodePublicKey;
use clerk_p256::SecretKey;
use prost::Message;
use rand_core::OsRng;
use sha2::{Digest, Sha256};

/// A realistic epoch: midnight UTC, 2026-11-28.
const EPOCH: u64 = 1_795_824_000;

/// Largest GOSSIP payload the relay can send: its APDU buffer is
/// `Vec<u8, 256>` (hardware/relay/firmware/src/transaction.rs) and the header
/// takes CLA, INS, P1, P2 and Lc.
const RELAY_MAX_PAYLOAD: usize = 256 - 5;

struct Clerk {
    signer: SigningKey,
    /// SPKI DER, as published in ExtendedEpochData and used by EpochVerify.
    der: Vec<u8>,
    /// SEC1 point, as provisioned into the stick.
    sec1: Vec<u8>,
}

impl Clerk {
    fn new() -> Self {
        let sk = SecretKey::random(&mut OsRng);
        let der = sk.public_key().to_public_key_der().unwrap().into_vec();
        let sec1 = sk.public_key().to_encoded_point(false).as_bytes().to_vec();
        Self {
            signer: sk.into(),
            der,
            sec1,
        }
    }

    /// Mirrors make_epoch_update(): sign the encoded EpochData.
    fn update(&self, epoch: u64) -> EpochUpdate {
        let mut eed = ExtendedEpochData::default();
        eed.epoch_seconds = 86400;
        eed.epoch_signing_keys.push(self.der.clone());
        let data = EpochData {
            epoch,
            // The tokenmap path in epoch_generate sizes this at group_max
            // (64) bytes, the worst case for the APDU size.
            group_bitfield: vec![0u8; 64],
            extended_epoch_data_hash: Sha256::digest(eed.encode_to_vec()).to_vec(),
        };
        let sig: Signature = self
            .signer
            .sign_with_rng(&mut OsRng, data.encode_to_vec().as_slice());
        EpochUpdate {
            data: Some(data),
            extended_data: Some(eed),
            epoch_signature: sig.to_vec(),
            signing_key: self.der.clone(),
            ..Default::default()
        }
    }

    fn key(&self) -> Option<&[u8]> {
        Some(self.sec1.as_slice())
    }
}

/// The GOSSIP payload as documented: EpochUpdate with only data and
/// epoch_signature.
fn gossip_payload(update: &EpochUpdate) -> Vec<u8> {
    EpochUpdate {
        data: update.data.clone(),
        epoch_signature: update.epoch_signature.clone(),
        ..Default::default()
    }
    .encode_to_vec()
}

#[test]
fn valid_update_is_accepted() {
    let clerk = Clerk::new();
    let update = clerk.update(EPOCH);
    // The host verifier accepts the same update.
    assert_eq!(update.verify(&clerk.der), Ok(true));

    let payload = gossip_payload(&update);
    assert!(payload.len() <= RELAY_MAX_PAYLOAD, "{} bytes", payload.len());
    assert_eq!(
        verify_epoch_update(&payload, clerk.key(), 0),
        Ok(EPOCH as u32)
    );
    assert_eq!(
        verify_epoch_update(&payload, clerk.key(), EPOCH as u32 - 1),
        Ok(EPOCH as u32)
    );
}

#[test]
fn compressed_key_is_accepted() {
    let clerk = Clerk::new();
    let payload = gossip_payload(&clerk.update(EPOCH));
    let pk = clerk_p256::PublicKey::from_sec1_bytes(&clerk.sec1).unwrap();
    let compressed = pk.to_encoded_point(true);
    assert_eq!(
        verify_epoch_update(&payload, Some(compressed.as_bytes()), 0),
        Ok(EPOCH as u32)
    );
}

#[test]
fn payload_with_extended_data_and_signing_key_parses() {
    let clerk = Clerk::new();
    let full = clerk.update(EPOCH).encode_to_vec();
    assert_eq!(verify_epoch_update(&full, clerk.key(), 0), Ok(EPOCH as u32));
}

#[test]
fn no_key_is_refused() {
    let clerk = Clerk::new();
    let payload = gossip_payload(&clerk.update(EPOCH));
    assert_eq!(
        verify_epoch_update(&payload, None, 0),
        Err(EpochError::NoKey)
    );
}

#[test]
fn unparseable_key_is_refused() {
    let clerk = Clerk::new();
    let payload = gossip_payload(&clerk.update(EPOCH));
    assert_eq!(
        verify_epoch_update(&payload, Some(&clerk.der), 0),
        Err(EpochError::BadKey)
    );
    assert_eq!(
        verify_epoch_update(&payload, Some(&[]), 0),
        Err(EpochError::BadKey)
    );
}

#[test]
fn wrong_key_is_refused() {
    let clerk = Clerk::new();
    let other = Clerk::new();
    let payload = gossip_payload(&clerk.update(EPOCH));
    assert_eq!(
        verify_epoch_update(&payload, other.key(), 0),
        Err(EpochError::BadSignature)
    );
}

#[test]
fn self_signed_update_is_refused() {
    // An attacker signing with their own key gets nowhere.
    let clerk = Clerk::new();
    let attacker = Clerk::new();
    let payload = gossip_payload(&attacker.update(u32::MAX as u64));
    assert_eq!(
        verify_epoch_update(&payload, clerk.key(), 0),
        Err(EpochError::BadSignature)
    );
}

#[test]
fn tampered_data_is_refused() {
    let clerk = Clerk::new();
    let update = clerk.update(EPOCH);

    // Change a signed field and re-encode.
    let mut revoked = update.clone();
    revoked.data.as_mut().unwrap().group_bitfield[0] = 0xff;
    assert_eq!(
        verify_epoch_update(&gossip_payload(&revoked), clerk.key(), 0),
        Err(EpochError::BadSignature)
    );

    // Flip bits anywhere in the payload: never accepted.
    let payload = gossip_payload(&update);
    for i in 0..payload.len() {
        for mask in [0x01u8, 0x80] {
            let mut tampered = payload.clone();
            tampered[i] ^= mask;
            assert!(
                verify_epoch_update(&tampered, clerk.key(), 0).is_err(),
                "byte {} ^ {:#x} accepted",
                i,
                mask
            );
        }
    }
}

#[test]
fn signature_for_another_epoch_is_refused() {
    let clerk = Clerk::new();
    let old = clerk.update(EPOCH);
    let new = clerk.update(EPOCH + 86400);
    let spliced = EpochUpdate {
        data: new.data.clone(),
        epoch_signature: old.epoch_signature.clone(),
        ..Default::default()
    };
    assert_eq!(
        verify_epoch_update(&spliced.encode_to_vec(), clerk.key(), 0),
        Err(EpochError::BadSignature)
    );
}

#[test]
fn stale_or_equal_epoch_is_refused() {
    let clerk = Clerk::new();
    let payload = gossip_payload(&clerk.update(EPOCH));
    assert_eq!(
        verify_epoch_update(&payload, clerk.key(), EPOCH as u32),
        Err(EpochError::Stale)
    );
    assert_eq!(
        verify_epoch_update(&payload, clerk.key(), EPOCH as u32 + 1),
        Err(EpochError::Stale)
    );
    assert_eq!(
        verify_epoch_update(&payload, clerk.key(), u32::MAX),
        Err(EpochError::Stale)
    );
}

#[test]
fn epoch_beyond_u32_is_refused_not_truncated() {
    let clerk = Clerk::new();
    // u32::MAX itself is a valid epoch when the clerk signs it.
    let max = gossip_payload(&clerk.update(u32::MAX as u64));
    assert_eq!(verify_epoch_update(&max, clerk.key(), 0), Ok(u32::MAX));

    for epoch in [u32::MAX as u64 + 1, (1u64 << 32) + EPOCH, u64::MAX] {
        let payload = gossip_payload(&clerk.update(epoch));
        assert_eq!(
            verify_epoch_update(&payload, clerk.key(), 0),
            Err(EpochError::OutOfRange),
            "epoch {}",
            epoch
        );
    }
}

#[test]
fn every_truncation_is_refused() {
    let clerk = Clerk::new();
    let payload = gossip_payload(&clerk.update(EPOCH));
    for len in 0..payload.len() {
        assert!(
            verify_epoch_update(&payload[..len], clerk.key(), 0).is_err(),
            "prefix of {} bytes accepted",
            len
        );
    }
    // Truncations of the full message must not panic either; a cut that
    // falls exactly on a field boundary after epoch_signature is still a
    // complete, validly signed update.
    let full = clerk.update(EPOCH).encode_to_vec();
    for len in 0..full.len() {
        let _ = verify_epoch_update(&full[..len], clerk.key(), 0);
    }
}

#[test]
fn repeated_fields_are_refused() {
    let clerk = Clerk::new();
    let update = clerk.update(EPOCH);
    let payload = gossip_payload(&update);

    // A second `data` (prost would merge it).
    let later = clerk.update(EPOCH + 86400);
    let mut twice = payload.clone();
    twice.extend(
        EpochUpdate {
            data: later.data.clone(),
            ..Default::default()
        }
        .encode_to_vec(),
    );
    assert_eq!(parse_epoch_update(&twice), Err(EpochError::Malformed));
    assert_eq!(
        verify_epoch_update(&twice, clerk.key(), 0),
        Err(EpochError::Malformed)
    );

    // A second `epoch_signature`.
    let mut twice = payload.clone();
    twice.extend(
        EpochUpdate {
            epoch_signature: later.epoch_signature.clone(),
            ..Default::default()
        }
        .encode_to_vec(),
    );
    assert_eq!(parse_epoch_update(&twice), Err(EpochError::Malformed));

    // A second `epoch` inside the signed EpochData: refused even though the
    // clerk's signature covers it, since prost would read the last one.
    let mut data = update.data.clone().unwrap().encode_to_vec();
    data.extend(
        EpochData {
            epoch: EPOCH + 86400,
            ..Default::default()
        }
        .encode_to_vec(),
    );
    let sig: Signature = clerk.signer.sign_with_rng(&mut OsRng, &data);
    let mut payload = vec![0x12];
    payload.push(data.len() as u8);
    payload.extend(&data);
    payload.extend([0x22, 64]);
    payload.extend(sig.to_vec());
    assert_eq!(parse_epoch_update(&payload), Err(EpochError::Malformed));
}

#[test]
fn missing_fields_are_refused() {
    let clerk = Clerk::new();
    let update = clerk.update(EPOCH);
    let no_sig = EpochUpdate {
        data: update.data.clone(),
        ..Default::default()
    };
    let no_data = EpochUpdate {
        epoch_signature: update.epoch_signature.clone(),
        ..Default::default()
    };
    for payload in [no_sig.encode_to_vec(), no_data.encode_to_vec(), vec![]] {
        assert_eq!(
            verify_epoch_update(&payload, clerk.key(), 0),
            Err(EpochError::Malformed)
        );
    }
}

#[test]
fn short_signature_is_refused() {
    let clerk = Clerk::new();
    let mut update = clerk.update(EPOCH);
    update.epoch_signature.pop();
    let payload = gossip_payload(&update);
    assert_eq!(parse_epoch_update(&payload), Err(EpochError::Malformed));
    assert!(verify_epoch_update(&payload, clerk.key(), 0).is_err());
}

#[test]
fn legacy_unsigned_gossip_is_refused() {
    // The old format: a bare big-endian epoch followed by anything.
    let clerk = Clerk::new();
    let mut legacy = 0xffff_ffffu32.to_be_bytes().to_vec();
    legacy.extend([0u8; 64]);
    assert!(verify_epoch_update(&legacy, clerk.key(), 0).is_err());
    assert!(verify_epoch_update(&legacy[..4], clerk.key(), 0).is_err());
}

#[test]
fn overlong_varints_are_refused() {
    let clerk = Clerk::new();
    // 11-byte varint as the first key.
    let mut payload = vec![0x80u8; 10];
    payload.push(0x00);
    assert_eq!(
        verify_epoch_update(&payload, clerk.key(), 0),
        Err(EpochError::Malformed)
    );
    // Length prefix that points past the end.
    let payload = [0x12, 0xff, 0xff, 0xff, 0xff, 0x0f, 0x00];
    assert_eq!(
        verify_epoch_update(&payload, clerk.key(), 0),
        Err(EpochError::Malformed)
    );
}

#[test]
fn non_canonical_wire_format_is_refused() {
    let clerk = Clerk::new();
    let payload = gossip_payload(&clerk.update(EPOCH));
    let prefixed = |prefix: &[u8]| {
        let mut p = prefix.to_vec();
        p.extend(&payload);
        p
    };
    // Field number 0.
    assert_eq!(
        verify_epoch_update(&prefixed(&[0x00, 0x00]), clerk.key(), 0),
        Err(EpochError::Malformed)
    );
    // Deprecated group wire type (field 6, start group).
    assert_eq!(
        verify_epoch_update(&prefixed(&[0x33, 0x00]), clerk.key(), 0),
        Err(EpochError::Malformed)
    );
    // A 10-byte varint that overflows 64 bits (field 6).
    let mut overflow = vec![0x30];
    overflow.extend([0xff; 9]);
    overflow.push(0x02);
    assert_eq!(
        verify_epoch_update(&prefixed(&overflow), clerk.key(), 0),
        Err(EpochError::Malformed)
    );

    // EpochData.epoch with a non-varint wire type: a fixed64 whose bytes
    // would otherwise read as epoch 133 followed by three valid fields.
    let data = [0x09, 0x85, 0x01, 0x10, 0x00, 0x10, 0x00, 0x10, 0x00];
    let sig: Signature = clerk.signer.sign_with_rng(&mut OsRng, &data);
    let mut payload = vec![0x12, data.len() as u8];
    payload.extend(data);
    payload.extend([0x22, 64]);
    payload.extend(sig.to_vec());
    assert_eq!(parse_epoch_update(&payload), Err(EpochError::Malformed));
}
