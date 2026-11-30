// Copyright 2024 The Briolette Authors.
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

//! Hardware attestation verification for Android Key Attestation, Apple
//! App Attest and card manufacturer attestation.
//!
//! What a registrar trusts is an [`AttestationPolicy`]: the roots for each
//! platform, the Android apps and iOS app ids it accepts, and the card
//! manufacturer CA keys. With nothing configured for a platform, its
//! attestations are refused.
//!
//! # Certificate chains (Android and iOS)
//!
//! Every signature in a chain is verified (ECDSA on P-256 or P-384, RSA
//! PKCS#1 v1.5 with SHA-256); any other algorithm is refused. Every
//! certificate must be within its validity period, every issuer must be a
//! CA (basic constraints), and the chain must end at, or be issued by, a
//! trusted root.
//!
//! # Android Key Attestation
//!
//! The leaf's KeyDescription extension (OID 1.3.6.1.4.1.11129.2.1.17) must:
//!
//! 1. carry the challenge SHA-256(hw_id || nac_pk || ttc_pk);
//! 2. put the key in the TEE or StrongBox;
//! 3. show a verified boot with the bootloader locked (its hardware-enforced
//!    root of trust), unless the policy allows unlocked devices;
//! 4. name an app the policy trusts: package name and the SHA-256 of its
//!    signing certificate (attestationApplicationId).
//!
//! # Apple App Attest
//!
//! The attestation object's chain must reach a trusted App Attest root, and:
//!
//! 1. the leaf's nonce extension must be SHA-256(authData || clientDataHash),
//!    with clientDataHash = SHA-256(hw_id || key_id || nac_pk || ttc_pk);
//! 2. the key id must be the SHA-256 of the attested key, and the auth
//!    data's credential id the key id;
//! 3. the RP ID hash must be one of the policy's app ids;
//! 4. the counter must be zero;
//! 5. the environment must be production, unless the policy allows
//!    development.

use log::*;
use sha2::{Digest, Sha256, Sha384};
use x509_cert::der::{Decode, Encode};
use x509_cert::Certificate;

use briolette_proto::briolette::registrar::{HardwareId, SecurityLevel, Signature};

/// Result of attestation verification.
#[derive(Debug)]
pub struct AttestationResult {
    /// The hardware security level determined from attestation.
    pub security_level: SecurityLevel,
    /// A key the attestation shows belongs to this one device, which
    /// identifies it across registrations.
    pub device_key: Option<Vec<u8>>,
}

/// Errors during attestation verification.
#[derive(Debug, thiserror::Error)]
pub enum AttestationError {
    #[error("invalid certificate chain: {0}")]
    InvalidCertChain(String),
    #[error("attestation challenge mismatch")]
    ChallengeMismatch,
    #[error("key not generated in hardware")]
    NotHardwareBacked,
    #[error("untrusted root certificate")]
    UntrustedRoot,
    #[error("malformed attestation data: {0}")]
    MalformedData(String),
    #[error("unsupported attestation format")]
    UnsupportedFormat,
    #[error("nonce mismatch")]
    NonceMismatch,
    #[error("invalid app identifier")]
    InvalidAppId,
    #[error("device bootloader unlocked or boot unverified")]
    DeviceUnlocked,
    #[error("attestation refused: {0}")]
    Refused(String),
}

/// An Android app a registrar trusts: its package name and the SHA-256 of
/// its signing certificate.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AndroidApp {
    pub package: String,
    pub signer_sha256: Vec<u8>,
}

/// What a registrar trusts. Empty lists trust nothing.
#[derive(Clone, Debug, Default)]
pub struct AttestationPolicy {
    /// Trusted Android Key Attestation roots, DER.
    pub android_roots: Vec<Vec<u8>>,
    pub android_apps: Vec<AndroidApp>,
    /// Accept devices whose bootloader is unlocked or boot unverified.
    pub allow_unlocked: bool,
    /// Trusted Apple App Attest roots, DER.
    pub ios_roots: Vec<Vec<u8>>,
    /// App ids, as TEAMID.bundle.id.
    pub ios_app_ids: Vec<String>,
    /// Accept App Attest's development environment.
    pub allow_ios_development: bool,
    /// Trusted card manufacturer CA keys.
    pub card_ca_keys: Vec<p256::ecdsa::VerifyingKey>,
}

// ============================================================================
// Certificate chains
// ============================================================================

const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const P256_CURVE: &str = "1.2.840.10045.3.1.7";
const P384_CURVE: &str = "1.3.132.0.34";
const RSA_KEY: &str = "1.2.840.113549.1.1.1";
const ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
const RSA_SHA256: &str = "1.2.840.113549.1.1.11";
const BASIC_CONSTRAINTS: &str = "2.5.29.19";

fn chain_err(m: impl Into<String>) -> AttestationError {
    AttestationError::InvalidCertChain(m.into())
}

/// Parse `ders` (leaf first) and check it reaches one of `roots`: the last
/// certificate is a root, or is issued by one. Returns the chain, leaf
/// first, ending at the root.
fn verify_chain(
    ders: &[Vec<u8>],
    roots: &[Vec<u8>],
    now: u64,
) -> Result<Vec<Certificate>, AttestationError> {
    if roots.is_empty() {
        return Err(AttestationError::UntrustedRoot);
    }
    if ders.is_empty() {
        return Err(chain_err("empty certificate chain"));
    }
    let mut certs = ders
        .iter()
        .enumerate()
        .map(|(i, d)| {
            Certificate::from_der(d).map_err(|e| chain_err(format!("cert[{i}] parse failed: {e}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let last = ders.last().unwrap();
    if !roots.iter().any(|r| r == last) {
        let issuer = &certs.last().unwrap().tbs_certificate.issuer;
        let root = roots
            .iter()
            .filter_map(|r| Certificate::from_der(r).ok())
            .find(|r| &r.tbs_certificate.subject == issuer)
            .ok_or(AttestationError::UntrustedRoot)?;
        certs.push(root);
    }
    for c in &certs {
        let v = &c.tbs_certificate.validity;
        let (from, to) = (
            v.not_before.to_unix_duration().as_secs(),
            v.not_after.to_unix_duration().as_secs(),
        );
        if now < from || now > to {
            return Err(chain_err(
                "a certificate in the chain is outside its validity period",
            ));
        }
    }
    for pair in certs.windows(2) {
        let (subject, issuer) = (&pair[0], &pair[1]);
        if subject.tbs_certificate.issuer != issuer.tbs_certificate.subject {
            return Err(chain_err(
                "a certificate's issuer isn't the next in the chain",
            ));
        }
        if !is_ca(issuer) {
            return Err(chain_err("a certificate is issued by one that isn't a CA"));
        }
        verify_cert_signature(subject, issuer)?;
    }
    Ok(certs)
}

fn is_ca(c: &Certificate) -> bool {
    let Some(exts) = &c.tbs_certificate.extensions else {
        return false;
    };
    exts.iter()
        .filter(|e| e.extn_id.to_string() == BASIC_CONSTRAINTS)
        .any(|e| {
            x509_cert::ext::pkix::BasicConstraints::from_der(e.extn_value.as_bytes())
                .is_ok_and(|b| b.ca)
        })
}

/// Verify `subject`'s signature with `issuer`'s key. Unknown algorithms
/// are refused.
fn verify_cert_signature(
    subject: &Certificate,
    issuer: &Certificate,
) -> Result<(), AttestationError> {
    let tbs = subject
        .tbs_certificate
        .to_der()
        .map_err(|e| chain_err(format!("TBS encode: {e}")))?;
    let sig = subject
        .signature
        .as_bytes()
        .ok_or_else(|| chain_err("signature isn't whole bytes"))?;
    let spki = &issuer.tbs_certificate.subject_public_key_info;
    let key = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| chain_err("key isn't whole bytes"))?;
    let alg = subject.signature_algorithm.oid.to_string();
    let key_alg = spki.algorithm.oid.to_string();
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.decode_as::<x509_cert::der::asn1::ObjectIdentifier>().ok())
        .map(|o| o.to_string());
    let bad = |e: &dyn std::fmt::Display| {
        chain_err(format!("a signature in the chain doesn't verify: {e}"))
    };
    match (alg.as_str(), key_alg.as_str(), curve.as_deref()) {
        (ECDSA_SHA256 | ECDSA_SHA384, EC_PUBLIC_KEY, Some(c)) => {
            use p256::ecdsa::signature::hazmat::PrehashVerifier;
            let digest: Vec<u8> = if alg == ECDSA_SHA256 {
                Sha256::digest(&tbs).to_vec()
            } else {
                Sha384::digest(&tbs).to_vec()
            };
            match c {
                P256_CURVE => {
                    let vk =
                        p256::ecdsa::VerifyingKey::from_sec1_bytes(key).map_err(|e| bad(&e))?;
                    let s = p256::ecdsa::DerSignature::try_from(sig).map_err(|e| bad(&e))?;
                    vk.verify_prehash(&digest, &s).map_err(|e| bad(&e))
                }
                P384_CURVE => {
                    let vk =
                        p384::ecdsa::VerifyingKey::from_sec1_bytes(key).map_err(|e| bad(&e))?;
                    let s = p384::ecdsa::DerSignature::try_from(sig).map_err(|e| bad(&e))?;
                    vk.verify_prehash(&digest, &s).map_err(|e| bad(&e))
                }
                other => Err(chain_err(format!("unsupported curve {other}"))),
            }
        }
        (RSA_SHA256, RSA_KEY, _) => {
            use rsa::pkcs1::DecodeRsaPublicKey;
            use rsa::signature::Verifier;
            let pk = rsa::RsaPublicKey::from_pkcs1_der(key).map_err(|e| bad(&e))?;
            let vk = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(pk);
            let s = rsa::pkcs1v15::Signature::try_from(sig).map_err(|e| bad(&e))?;
            vk.verify(&tbs, &s).map_err(|e| bad(&e))
        }
        _ => Err(chain_err(format!(
            "unsupported signature: {alg} with a {key_alg} key"
        ))),
    }
}

fn extension<'a>(c: &'a Certificate, oid: &str) -> Option<&'a [u8]> {
    c.tbs_certificate
        .extensions
        .as_ref()?
        .iter()
        .find(|e| e.extn_id.to_string() == oid)
        .map(|e| e.extn_value.as_bytes())
}

// ============================================================================
// A small DER reader, for the attestation extensions
// ============================================================================

/// One DER element: its class (0 universal, 2 context), its tag number, and
/// its content.
struct Tlv<'a> {
    class: u8,
    number: u32,
    content: &'a [u8],
}

fn malformed(m: impl Into<String>) -> AttestationError {
    AttestationError::MalformedData(m.into())
}

fn tlv(b: &[u8]) -> Result<(Tlv<'_>, &[u8]), AttestationError> {
    let short = || malformed("truncated DER");
    let first = *b.first().ok_or_else(short)?;
    let mut i = 1;
    let mut number = (first & 0x1f) as u32;
    if number == 0x1f {
        number = 0;
        loop {
            let x = *b.get(i).ok_or_else(short)?;
            i += 1;
            number = number
                .checked_mul(128)
                .ok_or_else(|| malformed("DER tag too large"))?
                | (x & 0x7f) as u32;
            if x & 0x80 == 0 {
                break;
            }
        }
    }
    let l0 = *b.get(i).ok_or_else(short)?;
    i += 1;
    let len = if l0 & 0x80 == 0 {
        l0 as usize
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 4 {
            return Err(malformed("unsupported DER length"));
        }
        let mut l = 0usize;
        for _ in 0..n {
            l = (l << 8) | *b.get(i).ok_or_else(short)? as usize;
            i += 1;
        }
        l
    };
    let content = b.get(i..i + len).ok_or_else(short)?;
    Ok((
        Tlv {
            class: first >> 6,
            number,
            content,
        },
        &b[i + len..],
    ))
}

fn items(mut b: &[u8]) -> Result<Vec<Tlv<'_>>, AttestationError> {
    let mut out = vec![];
    while !b.is_empty() {
        let (t, rest) = tlv(b)?;
        out.push(t);
        b = rest;
    }
    Ok(out)
}

fn integer(t: &Tlv) -> Result<u64, AttestationError> {
    if t.content.is_empty() || t.content.len() > 8 {
        return Err(malformed("bad DER integer"));
    }
    Ok(t.content.iter().fold(0u64, |a, b| (a << 8) | *b as u64))
}

// ============================================================================
// Android Key Attestation
// ============================================================================

const ANDROID_KEY_DESCRIPTION: &str = "1.3.6.1.4.1.11129.2.1.17";
const ROOT_OF_TRUST: u32 = 704;
const APPLICATION_ID: u32 = 709;

/// Parse length-prefixed DER certificates from the attestation signature.
///
/// Format: [u32-be length][DER bytes][u32-be length][DER bytes]...
fn parse_cert_chain(data: &[u8]) -> Result<Vec<Vec<u8>>, AttestationError> {
    let mut certs = Vec::new();
    let mut offset = 0;
    while offset + 4 <= data.len() {
        let len = u32::from_be_bytes(
            data[offset..offset + 4]
                .try_into()
                .map_err(|_| AttestationError::MalformedData("invalid cert length".into()))?,
        ) as usize;
        offset += 4;
        if offset + len > data.len() {
            return Err(AttestationError::MalformedData(
                "cert length exceeds data".into(),
            ));
        }
        certs.push(data[offset..offset + len].to_vec());
        offset += len;
    }
    if certs.is_empty() {
        return Err(AttestationError::MalformedData("no certificates".into()));
    }
    Ok(certs)
}

/// Verify an Android Key Attestation certificate chain, at `now` (seconds
/// since 1970).
///
/// * `sig.signature` carries the chain, leaf first, as length-prefixed DER.
/// * `credential_public_keys` are the ECDAA public keys (NAC, TTC) the
///   challenge must bind, so an attestation from one device can't be used
///   with keys made on another.
pub fn verify_android_attestation(
    hwid: &HardwareId,
    sig: &Signature,
    policy: &AttestationPolicy,
    credential_public_keys: &[&[u8]],
    now: u64,
) -> Result<AttestationResult, AttestationError> {
    let ders = parse_cert_chain(&sig.signature)?;
    let certs = verify_chain(&ders, &policy.android_roots, now)?;
    let ext = extension(&certs[0], ANDROID_KEY_DESCRIPTION)
        .ok_or_else(|| malformed("no Android Key Attestation extension in leaf cert"))?;
    let (desc, _) = tlv(ext)?;
    let f = items(desc.content)?;
    if f.len() < 8 {
        return Err(malformed("short KeyDescription"));
    }
    let (attest_level, keymint_level) = (integer(&f[1])?, integer(&f[3])?);

    // The challenge binds hw_id and the ECDAA keys.
    let mut preimage = hwid.hw_id.clone();
    for pk in credential_public_keys {
        preimage.extend_from_slice(pk);
    }
    if f[4].content != &Sha256::digest(&preimage)[..] {
        error!("Android attestation challenge mismatch: ECDAA keys not bound to attestation");
        return Err(AttestationError::ChallengeMismatch);
    }
    if !matches!(attest_level, 1 | 2) || !matches!(keymint_level, 1 | 2) {
        return Err(AttestationError::NotHardwareBacked);
    }
    let (software, hardware) = (items(f[6].content)?, items(f[7].content)?);

    // The boot: verified, and the bootloader locked.
    let rot = hardware
        .iter()
        .find(|t| t.class == 2 && t.number == ROOT_OF_TRUST)
        .ok_or_else(|| malformed("no hardware-enforced root of trust"))?;
    let (rot, _) = tlv(rot.content)?;
    let rot = items(rot.content)?;
    if rot.len() < 3 {
        return Err(malformed("short root of trust"));
    }
    let locked = rot[1].content == [0xff];
    let verified = integer(&rot[2])? == 0;
    if !(locked && verified) && !policy.allow_unlocked {
        return Err(AttestationError::DeviceUnlocked);
    }

    // The app it was made for.
    if policy.android_apps.is_empty() {
        return Err(AttestationError::Refused(
            "no Android app is trusted".into(),
        ));
    }
    let app = software
        .iter()
        .chain(hardware.iter())
        .find(|t| t.class == 2 && t.number == APPLICATION_ID)
        .ok_or_else(|| malformed("no attestationApplicationId"))?;
    let (octets, _) = tlv(app.content)?;
    let (aid, _) = tlv(octets.content)?;
    let parts = items(aid.content)?;
    if parts.len() < 2 {
        return Err(malformed("short attestationApplicationId"));
    }
    let packages: Vec<Vec<u8>> = items(parts[0].content)?
        .iter()
        .filter_map(|pi| items(pi.content).ok()?.first().map(|n| n.content.to_vec()))
        .collect();
    let digests: Vec<&[u8]> = items(parts[1].content)?.iter().map(|d| d.content).collect();
    let trusted = policy.android_apps.iter().any(|a| {
        packages.iter().any(|n| n == a.package.as_bytes())
            && digests.contains(&a.signer_sha256.as_slice())
    });
    if !trusted {
        return Err(AttestationError::InvalidAppId);
    }

    // Phone-only attestation (TEE or StrongBox) caps at Medium; High needs a
    // smartcard split-key proof, which the registrar checks.
    Ok(AttestationResult {
        security_level: SecurityLevel::Medium,
        device_key: None,
    })
}

// ============================================================================
// Apple App Attest
// ============================================================================

const APPLE_NONCE: &str = "1.2.840.113635.100.8.2";
const AAGUID_PRODUCTION: &[u8; 16] = b"appattest\0\0\0\0\0\0\0";
const AAGUID_DEVELOPMENT: &[u8; 16] = b"appattestdevelop";

fn cbor_field<'a>(m: &'a ciborium::Value, k: &str) -> Option<&'a ciborium::Value> {
    m.as_map()?
        .iter()
        .find(|(f, _)| f.as_text() == Some(k))
        .map(|(_, v)| v)
}

/// Verify an Apple App Attest attestation, at `now` (seconds since 1970).
///
/// * `sig.signature` carries the CBOR attestation object, and
///   `sig.public_key` the attested key's id.
pub fn verify_ios_attestation(
    hwid: &HardwareId,
    sig: &Signature,
    policy: &AttestationPolicy,
    credential_public_keys: &[&[u8]],
    now: u64,
) -> Result<AttestationResult, AttestationError> {
    let key_id = sig.public_key.as_slice();
    let v: ciborium::Value = ciborium::from_reader(&sig.signature[..])
        .map_err(|e| malformed(format!("CBOR parse: {e}")))?;
    if cbor_field(&v, "fmt").and_then(|f| f.as_text()) != Some("apple-appattest") {
        return Err(AttestationError::UnsupportedFormat);
    }
    let x5c = cbor_field(&v, "attStmt")
        .and_then(|s| cbor_field(s, "x5c"))
        .and_then(|x| x.as_array())
        .ok_or_else(|| malformed("missing x5c in attStmt"))?;
    let ders: Vec<Vec<u8>> = x5c
        .iter()
        .map(|c| {
            c.as_bytes()
                .cloned()
                .ok_or_else(|| malformed("x5c item not bytes"))
        })
        .collect::<Result<_, _>>()?;
    let auth = cbor_field(&v, "authData")
        .and_then(|a| a.as_bytes())
        .ok_or_else(|| malformed("missing authData"))?;
    let certs = verify_chain(&ders, &policy.ios_roots, now)?;

    // The nonce binds the auth data and the client data: hw_id, the key id
    // and the ECDAA keys.
    let mut preimage = hwid.hw_id.clone();
    preimage.extend_from_slice(key_id);
    for pk in credential_public_keys {
        preimage.extend_from_slice(pk);
    }
    let client_data_hash = Sha256::digest(&preimage);
    let nonce = Sha256::digest([auth.as_slice(), &client_data_hash[..]].concat());
    let ext = extension(&certs[0], APPLE_NONCE).ok_or(AttestationError::NonceMismatch)?;
    let (seq, _) = tlv(ext)?;
    let (tagged, _) = tlv(seq.content)?;
    let (octets, _) = tlv(tagged.content)?;
    if tagged.class != 2 || tagged.number != 1 || octets.content != &nonce[..] {
        return Err(AttestationError::NonceMismatch);
    }

    // The key id is the attested key's.
    let leaf_key = certs[0]
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| malformed("key isn't whole bytes"))?;
    if &Sha256::digest(leaf_key)[..] != key_id {
        return Err(AttestationError::Refused(
            "the key id isn't the attested key's".into(),
        ));
    }

    // The auth data: app id, counter, environment, credential.
    if auth.len() < 55 {
        return Err(malformed("authData too short"));
    }
    if policy.ios_app_ids.is_empty()
        || !policy
            .ios_app_ids
            .iter()
            .any(|id| Sha256::digest(id.as_bytes())[..] == auth[..32])
    {
        return Err(AttestationError::InvalidAppId);
    }
    if auth[33..37] != [0, 0, 0, 0] {
        return Err(AttestationError::Refused(
            "the attestation's counter isn't zero".into(),
        ));
    }
    let aaguid = &auth[37..53];
    if aaguid != AAGUID_PRODUCTION
        && !(policy.allow_ios_development && aaguid == AAGUID_DEVELOPMENT)
    {
        return Err(AttestationError::Refused(
            "not a production App Attest attestation".into(),
        ));
    }
    let n = u16::from_be_bytes([auth[53], auth[54]]) as usize;
    if auth.get(55..55 + n) != Some(key_id) {
        return Err(AttestationError::Refused(
            "the auth data's credential isn't the key id".into(),
        ));
    }

    // Phone-only attestation caps at Medium; High needs a smartcard split-key proof.
    Ok(AttestationResult {
        security_level: SecurityLevel::Medium,
        device_key: None,
    })
}

// ============================================================================
// Card P-256 Manufacturer Attestation
// ============================================================================

/// Verify a card manufacturer P-256 attestation.
///
/// The card carries a P-256 keypair and a certificate (ECDSA signature by
/// a manufacturer CA over the card's uncompressed public key).  During
/// registration, the phone sends a challenge to the card via the MFR_ATTEST
/// APDU.  The card signs the challenge and returns:
///
///   [1B sig_len][DER ECDSA sig][1B cert_len][DER cert][65B pubkey]
///
/// The registrar verifies:
/// 1. The attestation signature was produced by the card's key over the
///    correct challenge (binding to the ECDAA public keys).
/// 2. The certificate is a valid ECDSA signature by a trusted manufacturer
///    CA over the card's public key (proving the card is genuine hardware).
///
/// # Arguments
/// * `hwid` - The hardware ID from the registration request
/// * `sig` - The Signature containing the card attestation response
/// * `trusted_ca_keys` - Trusted manufacturer CA P-256 verifying keys
/// * `credential_public_keys` - ECDAA public keys (NAC, TTC) bound in the challenge
pub fn verify_card_p256_attestation(
    hwid: &HardwareId,
    sig: &Signature,
    trusted_ca_keys: &[p256::ecdsa::VerifyingKey],
    credential_public_keys: &[&[u8]],
) -> Result<AttestationResult, AttestationError> {
    use p256::ecdsa::{signature::Verifier, DerSignature, VerifyingKey};

    let data = &sig.signature;

    // Parse the attestation response: [1B sig_len][sig][1B cert_len][cert][65B pubkey]
    if data.is_empty() {
        return Err(AttestationError::MalformedData(
            "empty card attestation".into(),
        ));
    }

    let sig_len = data[0] as usize;
    if data.len() < 1 + sig_len + 1 {
        return Err(AttestationError::MalformedData(
            "attestation too short for signature".into(),
        ));
    }
    let attest_sig_bytes = &data[1..1 + sig_len];

    let cert_offset = 1 + sig_len;
    let cert_len = data[cert_offset] as usize;
    if data.len() < cert_offset + 1 + cert_len + 65 {
        return Err(AttestationError::MalformedData(
            "attestation too short for cert + pubkey".into(),
        ));
    }
    let cert_bytes = &data[cert_offset + 1..cert_offset + 1 + cert_len];
    let pubkey_bytes = &data[cert_offset + 1 + cert_len..];
    if pubkey_bytes.len() != 65 {
        return Err(AttestationError::MalformedData(format!(
            "expected 65-byte public key, got {}",
            pubkey_bytes.len()
        )));
    }

    // 1. Parse the card's public key.
    let card_vk = VerifyingKey::from_sec1_bytes(pubkey_bytes)
        .map_err(|e| AttestationError::MalformedData(format!("invalid card public key: {}", e)))?;

    // 2. Verify the attestation signature (card signed the challenge).
    //    The challenge is SHA-256(hw_id || nac_pk || ttc_pk), matching the
    //    platform attestation challenge derivation for binding consistency.
    let mut challenge_preimage = hwid.hw_id.clone();
    for pk in credential_public_keys {
        challenge_preimage.extend_from_slice(pk);
    }
    let expected_challenge = Sha256::digest(&challenge_preimage);

    let attest_sig = DerSignature::try_from(attest_sig_bytes).map_err(|e| {
        AttestationError::MalformedData(format!("invalid attestation DER signature: {}", e))
    })?;

    card_vk
        .verify(&expected_challenge[..], &attest_sig)
        .map_err(|_| {
            error!("card attestation signature verification failed");
            AttestationError::ChallengeMismatch
        })?;

    // 3. Verify the manufacturer certificate (CA signed the card's public key).
    let cert_sig = DerSignature::try_from(cert_bytes).map_err(|e| {
        AttestationError::MalformedData(format!("invalid certificate DER signature: {}", e))
    })?;

    let ca_verified = trusted_ca_keys
        .iter()
        .any(|ca_vk| ca_vk.verify(pubkey_bytes, &cert_sig).is_ok());

    if !ca_verified {
        if trusted_ca_keys.is_empty() {
            error!("no trusted manufacturer CAs are configured; refusing card attestation");
        } else {
            error!("card certificate not signed by any trusted manufacturer CA");
        }
        return Err(AttestationError::UntrustedRoot);
    }

    info!("card P-256 attestation verified");

    // Card attestation alone doesn't determine the tier — it's combined
    // with platform attestation and split-key proof in register_call_impl.
    // Return Medium as the baseline; the caller upgrades to High/High+.
    Ok(AttestationResult {
        security_level: SecurityLevel::Medium,
        // The manufacturer certified this key for one card.
        device_key: Some(pubkey_bytes.to_vec()),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn parse_cert_chain_empty() {
        let result = parse_cert_chain(&[]);
        assert!(result.is_err());
    }

    #[test]
    fn parse_cert_chain_single() {
        // Fake cert: length=3, data=[1,2,3]
        let mut data = Vec::new();
        data.extend_from_slice(&3u32.to_be_bytes());
        data.extend_from_slice(&[1, 2, 3]);
        let certs = parse_cert_chain(&data).unwrap();
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0], vec![1, 2, 3]);
    }

    #[test]
    fn parse_cert_chain_multiple() {
        let mut data = Vec::new();
        data.extend_from_slice(&2u32.to_be_bytes());
        data.extend_from_slice(&[0xAA, 0xBB]);
        data.extend_from_slice(&4u32.to_be_bytes());
        data.extend_from_slice(&[0xCC, 0xDD, 0xEE, 0xFF]);
        let certs = parse_cert_chain(&data).unwrap();
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0], vec![0xAA, 0xBB]);
        assert_eq!(certs[1], vec![0xCC, 0xDD, 0xEE, 0xFF]);
    }

    #[test]
    fn parse_cert_chain_truncated() {
        let mut data = Vec::new();
        data.extend_from_slice(&100u32.to_be_bytes());
        data.extend_from_slice(&[1, 2]); // only 2 bytes but claimed 100
        assert!(parse_cert_chain(&data).is_err());
    }

    // ---- Certificates, built field by field ----------------------------

    use std::str::FromStr;
    use std::time::{Duration, UNIX_EPOCH};
    use x509_cert::der::asn1::{BitString, Null, ObjectIdentifier, OctetString};
    use x509_cert::der::Any;
    use x509_cert::ext::Extension;
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
    use x509_cert::time::{Time, Validity};
    use x509_cert::{TbsCertificate, Version};

    enum Key {
        Rsa(rsa::RsaPrivateKey),
        P384(p384::ecdsa::SigningKey),
        P256(p256::ecdsa::SigningKey),
    }

    fn oid(s: &str) -> ObjectIdentifier {
        ObjectIdentifier::new_unwrap(s)
    }

    impl Key {
        fn spki(&self) -> SubjectPublicKeyInfoOwned {
            use rsa::pkcs1::EncodeRsaPublicKey;
            let ec = |curve: &str, point: &[u8]| SubjectPublicKeyInfoOwned {
                algorithm: AlgorithmIdentifierOwned {
                    oid: oid(EC_PUBLIC_KEY),
                    parameters: Some(Any::encode_from(&oid(curve)).unwrap()),
                },
                subject_public_key: BitString::from_bytes(point).unwrap(),
            };
            match self {
                Key::Rsa(k) => SubjectPublicKeyInfoOwned {
                    algorithm: AlgorithmIdentifierOwned {
                        oid: oid(RSA_KEY),
                        parameters: Some(Any::encode_from(&Null).unwrap()),
                    },
                    subject_public_key: BitString::from_bytes(
                        k.to_public_key().to_pkcs1_der().unwrap().as_bytes(),
                    )
                    .unwrap(),
                },
                Key::P384(k) => ec(
                    P384_CURVE,
                    k.verifying_key().to_encoded_point(false).as_bytes(),
                ),
                Key::P256(k) => ec(
                    P256_CURVE,
                    k.verifying_key().to_encoded_point(false).as_bytes(),
                ),
            }
        }

        fn algorithm(&self) -> AlgorithmIdentifierOwned {
            match self {
                Key::Rsa(_) => AlgorithmIdentifierOwned {
                    oid: oid(RSA_SHA256),
                    parameters: Some(Any::encode_from(&Null).unwrap()),
                },
                Key::P384(_) => AlgorithmIdentifierOwned {
                    oid: oid(ECDSA_SHA384),
                    parameters: None,
                },
                Key::P256(_) => AlgorithmIdentifierOwned {
                    oid: oid(ECDSA_SHA256),
                    parameters: None,
                },
            }
        }

        fn sign(&self, tbs: &[u8]) -> Vec<u8> {
            use p256::ecdsa::signature::{SignatureEncoding, Signer};
            match self {
                Key::Rsa(k) => rsa::pkcs1v15::SigningKey::<Sha256>::new(k.clone())
                    .sign(tbs)
                    .to_vec(),
                Key::P384(k) => Signer::<p384::ecdsa::DerSignature>::sign(k, tbs).to_vec(),
                Key::P256(k) => Signer::<p256::ecdsa::DerSignature>::sign(k, tbs).to_vec(),
            }
        }
    }

    fn day() -> Validity {
        Validity::from_now(Duration::from_secs(86_400)).unwrap()
    }

    fn long_ago() -> Validity {
        Validity {
            not_before: Time::try_from(UNIX_EPOCH + Duration::from_secs(1_000_000_000)).unwrap(),
            not_after: Time::try_from(UNIX_EPOCH + Duration::from_secs(1_000_086_400)).unwrap(),
        }
    }

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// A certificate for `subject`'s key, issued by `issuer` (named
    /// `issuer_name`), a CA or not, with one extra extension if given.
    fn cert(
        issuer_name: &str,
        issuer: &Key,
        subject_name: &str,
        subject: &Key,
        ca: bool,
        ext: Option<(&str, Vec<u8>)>,
        validity: Validity,
        serial: u8,
    ) -> Vec<u8> {
        // Leaves state ca:false, as real ones may, rather than leaving it out.
        let bc = x509_cert::ext::pkix::BasicConstraints {
            ca,
            path_len_constraint: None,
        };
        let mut exts = vec![Extension {
            extn_id: oid(BASIC_CONSTRAINTS),
            critical: true,
            extn_value: OctetString::new(bc.to_der().unwrap()).unwrap(),
        }];
        if let Some((o, v)) = ext {
            exts.push(Extension {
                extn_id: oid(o),
                critical: false,
                extn_value: OctetString::new(v).unwrap(),
            });
        }
        let tbs = TbsCertificate {
            version: Version::V3,
            serial_number: SerialNumber::new(&[serial]).unwrap(),
            signature: issuer.algorithm(),
            issuer: Name::from_str(&format!("CN={issuer_name}")).unwrap(),
            validity,
            subject: Name::from_str(&format!("CN={subject_name}")).unwrap(),
            subject_public_key_info: subject.spki(),
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: Some(exts),
        };
        let sig = issuer.sign(&tbs.to_der().unwrap());
        Certificate {
            tbs_certificate: tbs,
            signature_algorithm: issuer.algorithm(),
            signature: BitString::from_bytes(&sig).unwrap(),
        }
        .to_der()
        .unwrap()
    }

    // ---- DER, by hand, for the attestation extensions ------------------

    fn der(tag: &[u8], content: &[u8]) -> Vec<u8> {
        let mut out = tag.to_vec();
        let n = content.len();
        if n < 128 {
            out.push(n as u8);
        } else if n < 256 {
            out.extend_from_slice(&[0x81, n as u8]);
        } else {
            out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
        }
        out.extend_from_slice(content);
        out
    }
    fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
        der(&[0x30], &parts.concat())
    }
    fn set(parts: &[Vec<u8>]) -> Vec<u8> {
        der(&[0x31], &parts.concat())
    }
    fn int(n: u8) -> Vec<u8> {
        der(&[0x02], &[n])
    }
    fn enumerated(n: u8) -> Vec<u8> {
        der(&[0x0a], &[n])
    }
    fn octets(b: &[u8]) -> Vec<u8> {
        der(&[0x04], b)
    }
    fn boolean(b: bool) -> Vec<u8> {
        der(&[0x01], &[if b { 0xff } else { 0 }])
    }
    /// An explicit context tag with a high tag number, as Android's lists use.
    fn ctx(n: u32, inner: Vec<u8>) -> Vec<u8> {
        der(&[0xbf, 0x80 | (n >> 7) as u8, (n & 0x7f) as u8], &inner)
    }

    // ---- Android Key Attestation ----------------------------------------

    const PACKAGE: &str = "org.briolette.wallet";
    const SIGNER: [u8; 32] = [9; 32];

    fn hwid(id: &[u8]) -> HardwareId {
        HardwareId {
            vendor_id: 1,
            software_id: 0,
            hardware_id: 1,
            hw_id: id.to_vec(),
            security: SecurityLevel::Medium.into(),
        }
    }

    fn android_challenge() -> Vec<u8> {
        Sha256::digest([b"device".as_slice(), b"nac", b"ttc"].concat()).to_vec()
    }

    #[derive(Clone)]
    struct Desc {
        challenge: Vec<u8>,
        level: u8,
        locked: bool,
        boot: u8,
        package: &'static str,
        signer: [u8; 32],
    }

    fn good() -> Desc {
        Desc {
            challenge: android_challenge(),
            level: 2,
            locked: true,
            boot: 0,
            package: PACKAGE,
            signer: SIGNER,
        }
    }

    impl Desc {
        fn encode(&self) -> Vec<u8> {
            let app = seq(&[
                set(&[seq(&[octets(self.package.as_bytes()), int(1)])]),
                set(&[octets(&self.signer)]),
            ]);
            seq(&[
                int(4),
                enumerated(self.level),
                int(41),
                enumerated(self.level),
                octets(&self.challenge),
                octets(&[]),
                seq(&[ctx(709, octets(&app))]),
                seq(&[ctx(
                    704,
                    seq(&[
                        octets(&[0; 32]),
                        boolean(self.locked),
                        enumerated(self.boot),
                        octets(&[0; 32]),
                    ]),
                )]),
            ])
        }
    }

    struct Vendor {
        root: Key,
        inter: Key,
        batch: Key,
        leaf: Key,
    }

    fn vendor() -> Vendor {
        let mut rng = rand::thread_rng();
        Vendor {
            root: Key::Rsa(rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap()),
            inter: Key::P384(p384::ecdsa::SigningKey::random(&mut rng)),
            batch: Key::P256(p256::ecdsa::SigningKey::random(&mut rng)),
            leaf: Key::P256(p256::ecdsa::SigningKey::random(&mut rng)),
        }
    }

    /// An Android chain, leaf first: leaf <- batch (P-256) <- intermediate
    /// (P-384) <- root (RSA).
    fn android_chain(
        v: &Vendor,
        d: &Desc,
        leaf_validity: Validity,
        root_name: &str,
    ) -> Vec<Vec<u8>> {
        let root = cert(root_name, &v.root, root_name, &v.root, true, None, day(), 1);
        let inter = cert(
            root_name,
            &v.root,
            "Test Intermediate",
            &v.inter,
            true,
            None,
            day(),
            2,
        );
        let batch = cert(
            "Test Intermediate",
            &v.inter,
            "Test Batch",
            &v.batch,
            true,
            None,
            day(),
            3,
        );
        let leaf = cert(
            "Test Batch",
            &v.batch,
            "Android Keystore Key",
            &v.leaf,
            false,
            Some((ANDROID_KEY_DESCRIPTION, d.encode())),
            leaf_validity,
            4,
        );
        vec![leaf, batch, inter, root]
    }

    fn prefixed(ders: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![];
        for d in ders {
            out.extend_from_slice(&(d.len() as u32).to_be_bytes());
            out.extend_from_slice(d);
        }
        out
    }

    /// A policy and an Android attestation (`Signature.signature`) it
    /// accepts, over `challenge`. For registrar tests.
    pub(crate) fn android_attestation_for(challenge: Vec<u8>) -> (AttestationPolicy, Vec<u8>) {
        let chain = android_chain(
            &vendor(),
            &Desc {
                challenge,
                ..good()
            },
            day(),
            "Test Root",
        );
        let policy = AttestationPolicy {
            android_roots: vec![chain.last().unwrap().clone()],
            android_apps: vec![AndroidApp {
                package: PACKAGE.into(),
                signer_sha256: SIGNER.to_vec(),
            }],
            ..Default::default()
        };
        (policy, prefixed(&chain))
    }

    fn android(
        policy: &AttestationPolicy,
        ders: &[Vec<u8>],
    ) -> Result<AttestationResult, AttestationError> {
        let sig = Signature {
            algorithm: 1,
            signature: prefixed(ders),
            public_key: vec![],
        };
        verify_android_attestation(
            &hwid(b"device"),
            &sig,
            policy,
            &[b"nac".as_slice(), b"ttc".as_slice()],
            now(),
        )
    }

    #[test]
    fn android_key_attestation() {
        let v = vendor();
        let chain = android_chain(&v, &good(), day(), "Test Root");
        let root = chain.last().unwrap().clone();
        let policy = AttestationPolicy {
            android_roots: vec![root.clone()],
            android_apps: vec![AndroidApp {
                package: PACKAGE.into(),
                signer_sha256: SIGNER.to_vec(),
            }],
            ..Default::default()
        };
        let r = android(&policy, &chain).unwrap();
        assert_eq!(r.security_level, SecurityLevel::Medium);
        assert!(
            android(
                &policy,
                &android_chain(&v, &Desc { level: 1, ..good() }, day(), "Test Root")
            )
            .is_ok(),
            "TEE as well as StrongBox"
        );

        let refused = |p: &AttestationPolicy, d: Desc| {
            android(p, &android_chain(&v, &d, day(), "Test Root")).unwrap_err()
        };
        // With no roots configured, nothing is trusted.
        assert!(matches!(
            android(&AttestationPolicy::default(), &chain),
            Err(AttestationError::UntrustedRoot)
        ));
        assert!(matches!(
            refused(
                &policy,
                Desc {
                    challenge: vec![8; 32],
                    ..good()
                }
            ),
            AttestationError::ChallengeMismatch
        ));
        assert!(matches!(
            refused(&policy, Desc { level: 0, ..good() }),
            AttestationError::NotHardwareBacked
        ));
        assert!(matches!(
            refused(
                &policy,
                Desc {
                    locked: false,
                    ..good()
                }
            ),
            AttestationError::DeviceUnlocked
        ));
        assert!(matches!(
            refused(&policy, Desc { boot: 2, ..good() }),
            AttestationError::DeviceUnlocked
        ));
        assert!(android(
            &AttestationPolicy {
                allow_unlocked: true,
                ..policy.clone()
            },
            &android_chain(
                &v,
                &Desc {
                    locked: false,
                    ..good()
                },
                day(),
                "Test Root"
            )
        )
        .is_ok());
        assert!(matches!(
            refused(
                &policy,
                Desc {
                    package: "com.other.app",
                    ..good()
                }
            ),
            AttestationError::InvalidAppId
        ));
        assert!(matches!(
            refused(
                &policy,
                Desc {
                    signer: [1; 32],
                    ..good()
                }
            ),
            AttestationError::InvalidAppId
        ));
        assert!(matches!(
            refused(
                &AttestationPolicy {
                    android_apps: vec![],
                    ..policy.clone()
                },
                good()
            ),
            AttestationError::Refused(_)
        ));

        // A chain to another root, named the same or not, or with no root.
        assert!(android(
            &policy,
            &android_chain(&vendor(), &good(), day(), "Test Root")
        )
        .is_err());
        let other = android_chain(&vendor(), &good(), day(), "Some Other Root");
        assert!(matches!(
            android(&policy, &other),
            Err(AttestationError::UntrustedRoot)
        ));
        assert!(matches!(
            android(&policy, &other[..3]),
            Err(AttestationError::UntrustedRoot)
        ));

        // One bad link in an otherwise genuine chain, each caught alone: a
        // leaf naming another issuer, though the batch key signed it; a leaf
        // a stranger's P-256 key signed under the batch's name; a batch
        // certificate a stranger's P-384 key signed under the intermediate's.
        let mut rng = rand::thread_rng();
        let leaf_desc = Some((ANDROID_KEY_DESCRIPTION, good().encode()));
        let mut misnamed = chain.clone();
        misnamed[0] = cert(
            "Other Batch",
            &v.batch,
            "Android Keystore Key",
            &v.leaf,
            false,
            leaf_desc.clone(),
            day(),
            4,
        );
        assert!(
            matches!(android(&policy, &misnamed), Err(AttestationError::InvalidCertChain(e)) if e.contains("isn't the next"))
        );
        let mut p256_forged = chain.clone();
        p256_forged[0] = cert(
            "Test Batch",
            &Key::P256(p256::ecdsa::SigningKey::random(&mut rng)),
            "Android Keystore Key",
            &v.leaf,
            false,
            leaf_desc.clone(),
            day(),
            4,
        );
        assert!(
            matches!(android(&policy, &p256_forged), Err(AttestationError::InvalidCertChain(e)) if e.contains("doesn't verify"))
        );
        let mut p384_forged = chain.clone();
        p384_forged[1] = cert(
            "Test Intermediate",
            &Key::P384(p384::ecdsa::SigningKey::random(&mut rng)),
            "Test Batch",
            &v.batch,
            true,
            None,
            day(),
            3,
        );
        assert!(
            matches!(android(&policy, &p384_forged), Err(AttestationError::InvalidCertChain(e)) if e.contains("doesn't verify"))
        );

        // A forged chain: the attacker's own intermediate, named as if the
        // genuine root issued it, with the genuine root's certificate on the
        // end. Every signature is checked, RSA included.
        let mut forged = android_chain(&vendor(), &good(), day(), "Test Root");
        *forged.last_mut().unwrap() = root.clone();
        assert!(
            matches!(android(&policy, &forged), Err(AttestationError::InvalidCertChain(e)) if e.contains("doesn't verify"))
        );

        // An expired leaf.
        let old = android_chain(&v, &good(), long_ago(), "Test Root");
        assert!(
            matches!(android(&policy, &old), Err(AttestationError::InvalidCertChain(e)) if e.contains("validity"))
        );

        // A genuine device's key signing a further "leaf": its issuer isn't a CA.
        let fake_key = Key::P256(p256::ecdsa::SigningKey::random(&mut rand::thread_rng()));
        let fake = cert(
            "Android Keystore Key",
            &v.leaf,
            "Fake",
            &fake_key,
            false,
            Some((ANDROID_KEY_DESCRIPTION, good().encode())),
            day(),
            5,
        );
        let mut longer = vec![fake];
        longer.extend(chain.clone());
        assert!(
            matches!(android(&policy, &longer), Err(AttestationError::InvalidCertChain(e)) if e.contains("isn't a CA"))
        );

        // A signature algorithm it doesn't know is refused, not trusted.
        let mut odd = Certificate::from_der(&chain[0]).unwrap();
        odd.signature_algorithm.oid = oid("1.2.840.10045.4.3.4");
        odd.tbs_certificate.signature.oid = oid("1.2.840.10045.4.3.4");
        let mut unknown = chain.clone();
        unknown[0] = odd.to_der().unwrap();
        assert!(
            matches!(android(&policy, &unknown), Err(AttestationError::InvalidCertChain(e)) if e.contains("unsupported"))
        );
    }

    // ---- Apple App Attest -------------------------------------------------

    const APP_ID: &str = "TEAM123456.org.briolette.wallet";

    struct Apple {
        app_id: &'static str,
        counter: u32,
        aaguid: &'static [u8; 16],
        bind: bool,
    }

    fn apple_good() -> Apple {
        Apple {
            app_id: APP_ID,
            counter: 0,
            aaguid: b"appattest\0\0\0\0\0\0\0",
            bind: true,
        }
    }

    /// An App Attest object and its key id, from a vendor's P-384 root
    /// through a P-256 CA, with the auth data's credential `cred` (the key
    /// id unless given).
    fn apple_object(a: &Apple, v: &Vendor, cred: Option<Vec<u8>>) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let Key::P256(leaf) = &v.leaf else {
            unreachable!()
        };
        apple_object_as(
            a,
            v,
            cred,
            Sha256::digest(leaf.verifying_key().to_encoded_point(false).as_bytes()).to_vec(),
        )
    }

    /// As [`apple_object`], with the key id given: everything bound to it.
    fn apple_object_as(
        a: &Apple,
        v: &Vendor,
        cred: Option<Vec<u8>>,
        key_id: Vec<u8>,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let mut auth = Sha256::digest(a.app_id.as_bytes()).to_vec();
        auth.push(0x40);
        auth.extend_from_slice(&a.counter.to_be_bytes());
        auth.extend_from_slice(a.aaguid);
        let cred = cred.unwrap_or_else(|| key_id.clone());
        auth.extend_from_slice(&(cred.len() as u16).to_be_bytes());
        auth.extend_from_slice(&cred);
        let client = Sha256::digest([b"device".as_slice(), &key_id, b"nac", b"ttc"].concat());
        let bound = if a.bind { client.to_vec() } else { vec![6; 32] };
        let nonce = Sha256::digest([auth.as_slice(), &bound].concat());
        let root = cert(
            "Test App Attest Root",
            &v.inter,
            "Test App Attest Root",
            &v.inter,
            true,
            None,
            day(),
            1,
        );
        let ca = cert(
            "Test App Attest Root",
            &v.inter,
            "Test App Attest CA 1",
            &v.batch,
            true,
            None,
            day(),
            2,
        );
        let leaf_cert = cert(
            "Test App Attest CA 1",
            &v.batch,
            "App Attest Key",
            &v.leaf,
            false,
            Some((APPLE_NONCE, seq(&[der(&[0xa1], &octets(&nonce))]))),
            day(),
            3,
        );
        use ciborium::Value::{Array, Bytes, Map, Text};
        let obj = Map(vec![
            (Text("fmt".into()), Text("apple-appattest".into())),
            (
                Text("attStmt".into()),
                Map(vec![
                    (Text("x5c".into()), Array(vec![Bytes(leaf_cert), Bytes(ca)])),
                    (Text("receipt".into()), Bytes(vec![])),
                ]),
            ),
            (Text("authData".into()), Bytes(auth)),
        ]);
        let mut out = vec![];
        ciborium::into_writer(&obj, &mut out).unwrap();
        (out, key_id, root)
    }

    fn ios(
        policy: &AttestationPolicy,
        object: Vec<u8>,
        key_id: Vec<u8>,
    ) -> Result<AttestationResult, AttestationError> {
        let sig = Signature {
            algorithm: 2,
            signature: object,
            public_key: key_id,
        };
        verify_ios_attestation(
            &hwid(b"device"),
            &sig,
            policy,
            &[b"nac".as_slice(), b"ttc".as_slice()],
            now(),
        )
    }

    #[test]
    fn apple_app_attest() {
        let v = vendor();
        let (obj, kid, root) = apple_object(&apple_good(), &v, None);
        let policy = AttestationPolicy {
            ios_roots: vec![root],
            ios_app_ids: vec![APP_ID.into()],
            ..Default::default()
        };
        assert_eq!(
            ios(&policy, obj.clone(), kid.clone())
                .unwrap()
                .security_level,
            SecurityLevel::Medium
        );

        let refused = |a: Apple, p: &AttestationPolicy| {
            let (o, id, _) = apple_object(&a, &v, None);
            ios(p, o, id).unwrap_err()
        };
        assert!(matches!(
            ios(&AttestationPolicy::default(), obj.clone(), kid.clone()),
            Err(AttestationError::UntrustedRoot)
        ));
        assert!(matches!(
            refused(
                Apple {
                    bind: false,
                    ..apple_good()
                },
                &policy
            ),
            AttestationError::NonceMismatch
        ));
        // A key id that isn't the attested key's.
        assert!(matches!(
            ios(&policy, obj.clone(), vec![0; 32]),
            Err(AttestationError::NonceMismatch) | Err(AttestationError::Refused(_))
        ));
        // A key id that isn't the attested key's, though the nonce and the
        // credential are bound to it.
        let (o, id, _) = apple_object_as(&apple_good(), &v, None, vec![3; 32]);
        assert!(
            matches!(ios(&policy, o, id), Err(AttestationError::Refused(e)) if e.contains("key id"))
        );
        // The right key id, but auth data naming another credential.
        let (o, id, _) = apple_object(&apple_good(), &v, Some(vec![1; 32]));
        assert!(
            matches!(ios(&policy, o, id), Err(AttestationError::Refused(e)) if e.contains("credential"))
        );
        assert!(matches!(
            refused(
                Apple {
                    app_id: "TEAM999999.com.other",
                    ..apple_good()
                },
                &policy
            ),
            AttestationError::InvalidAppId
        ));
        assert!(
            matches!(refused(Apple { counter: 1, ..apple_good() }, &policy), AttestationError::Refused(e) if e.contains("counter"))
        );
        assert!(
            matches!(refused(Apple { aaguid: b"appattestdevelop", ..apple_good() }, &policy), AttestationError::Refused(e) if e.contains("production"))
        );
        let (o, id, _) = apple_object(
            &Apple {
                aaguid: b"appattestdevelop",
                ..apple_good()
            },
            &v,
            None,
        );
        assert!(ios(
            &AttestationPolicy {
                allow_ios_development: true,
                ..policy.clone()
            },
            o,
            id
        )
        .is_ok());
        assert!(matches!(
            ios(
                &AttestationPolicy {
                    ios_app_ids: vec![],
                    ..policy.clone()
                },
                obj,
                kid
            ),
            Err(AttestationError::InvalidAppId)
        ));
        // A chain to another vendor's root.
        let (o, id, _) = apple_object(&apple_good(), &vendor(), None);
        assert!(ios(&policy, o, id).is_err());
    }

    /// Helper: build a card attestation response matching the MFR_ATTEST format.
    fn build_card_attestation(
        card_sk: &p256::ecdsa::SigningKey,
        ca_sk: &p256::ecdsa::SigningKey,
        challenge: &[u8],
    ) -> Vec<u8> {
        use ecdsa::signature::Signer;
        use p256::ecdsa::DerSignature;

        // Card signs the challenge
        let attest_sig: DerSignature = card_sk.sign(challenge);
        let attest_sig_bytes = attest_sig.to_bytes();

        // CA signs the card's uncompressed public key
        let card_pk_bytes = card_sk.verifying_key().to_encoded_point(false);
        let card_pk = card_pk_bytes.as_bytes();
        let cert_sig: DerSignature = ca_sk.sign(card_pk);
        let cert_sig_bytes = cert_sig.to_bytes();

        // Build response: [1B sig_len][sig][1B cert_len][cert][65B pubkey]
        let mut resp = Vec::new();
        resp.push(attest_sig_bytes.len() as u8);
        resp.extend_from_slice(&attest_sig_bytes);
        resp.push(cert_sig_bytes.len() as u8);
        resp.extend_from_slice(&cert_sig_bytes);
        resp.extend_from_slice(card_pk);
        resp
    }

    #[test]
    fn card_p256_attestation_valid() {
        let card_sk = p256::ecdsa::SigningKey::random(&mut rand::thread_rng());
        let ca_sk = p256::ecdsa::SigningKey::random(&mut rand::thread_rng());
        let ca_vk = *ca_sk.verifying_key();

        let hw_id = b"test-device-card".to_vec();
        let nac_pk = b"fake-nac-pk";
        let ttc_pk = b"fake-ttc-pk";

        // Build the challenge the same way the registrar would
        let mut challenge_preimage = hw_id.clone();
        challenge_preimage.extend_from_slice(nac_pk);
        challenge_preimage.extend_from_slice(ttc_pk);
        let challenge = Sha256::digest(&challenge_preimage);

        let attest_data = build_card_attestation(&card_sk, &ca_sk, &challenge);

        let hwid = HardwareId {
            vendor_id: 1,
            software_id: 0,
            hardware_id: 1,
            hw_id,
            security: SecurityLevel::Medium.into(),
        };
        let sig = Signature {
            algorithm: 3, // CARD_P256_ATTESTATION
            signature: attest_data,
            public_key: vec![],
        };

        let result = verify_card_p256_attestation(
            &hwid,
            &sig,
            &[ca_vk],
            &[nac_pk.as_slice(), ttc_pk.as_slice()],
        );
        assert!(result.is_ok());
        let result = result.unwrap();
        assert_eq!(result.security_level, SecurityLevel::Medium);
    }

    #[test]
    fn card_p256_attestation_wrong_challenge() {
        let card_sk = p256::ecdsa::SigningKey::random(&mut rand::thread_rng());
        let ca_sk = p256::ecdsa::SigningKey::random(&mut rand::thread_rng());
        let ca_vk = *ca_sk.verifying_key();

        // Sign a different challenge than expected
        let wrong_challenge = Sha256::digest(b"wrong challenge");
        let attest_data = build_card_attestation(&card_sk, &ca_sk, &wrong_challenge);

        let hwid = HardwareId {
            vendor_id: 1,
            software_id: 0,
            hardware_id: 1,
            hw_id: b"device".to_vec(),
            security: SecurityLevel::Medium.into(),
        };
        let sig = Signature {
            algorithm: 3,
            signature: attest_data,
            public_key: vec![],
        };

        let result = verify_card_p256_attestation(
            &hwid,
            &sig,
            &[ca_vk],
            &[b"nac".as_slice(), b"ttc".as_slice()],
        );
        assert!(matches!(result, Err(AttestationError::ChallengeMismatch)));
    }

    #[test]
    fn card_p256_attestation_untrusted_ca() {
        let card_sk = p256::ecdsa::SigningKey::random(&mut rand::thread_rng());
        let ca_sk = p256::ecdsa::SigningKey::random(&mut rand::thread_rng());
        // Use a different CA for the trusted list
        let other_ca_sk = p256::ecdsa::SigningKey::random(&mut rand::thread_rng());
        let other_ca_vk = *other_ca_sk.verifying_key();

        let hw_id = b"device".to_vec();
        let mut challenge_preimage = hw_id.clone();
        challenge_preimage.extend_from_slice(b"nac");
        challenge_preimage.extend_from_slice(b"ttc");
        let challenge = Sha256::digest(&challenge_preimage);

        let attest_data = build_card_attestation(&card_sk, &ca_sk, &challenge);

        let hwid = HardwareId {
            vendor_id: 1,
            software_id: 0,
            hardware_id: 1,
            hw_id: hw_id,
            security: SecurityLevel::Medium.into(),
        };
        let sig = Signature {
            algorithm: 3,
            signature: attest_data,
            public_key: vec![],
        };

        // Trusted CA list has a different key than the one that signed
        let result = verify_card_p256_attestation(
            &hwid,
            &sig,
            &[other_ca_vk],
            &[b"nac".as_slice(), b"ttc".as_slice()],
        );
        assert!(matches!(result, Err(AttestationError::UntrustedRoot)));
    }

    #[test]
    fn card_p256_attestation_no_trusted_cas() {
        let card_sk = p256::ecdsa::SigningKey::random(&mut rand::thread_rng());
        let ca_sk = p256::ecdsa::SigningKey::random(&mut rand::thread_rng());

        let hw_id = b"device".to_vec();
        let mut challenge_preimage = hw_id.clone();
        challenge_preimage.extend_from_slice(b"nac");
        challenge_preimage.extend_from_slice(b"ttc");
        let challenge = Sha256::digest(&challenge_preimage);

        let attest_data = build_card_attestation(&card_sk, &ca_sk, &challenge);

        let hwid = HardwareId {
            vendor_id: 1,
            software_id: 0,
            hardware_id: 1,
            hw_id: hw_id,
            security: SecurityLevel::Medium.into(),
        };
        let sig = Signature {
            algorithm: 3,
            signature: attest_data,
            public_key: vec![],
        };

        // With no trusted CAs configured, nothing is trusted.
        let result =
            verify_card_p256_attestation(&hwid, &sig, &[], &[b"nac".as_slice(), b"ttc".as_slice()]);
        assert!(matches!(result, Err(AttestationError::UntrustedRoot)));
    }
}
