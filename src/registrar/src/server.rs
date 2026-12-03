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

use crate::attestation::{self, AttestationResult};
use crate::store::{DeviceIdentity, IdentityKind, Store};
use briolette_crypto::v0;
use briolette_proto::briolette::registrar::{
    Algorithm, ChallengesReply, ChallengesRequest, CredentialReply, HardwareId, NacGroup,
    NacGroupsReply, NacGroupsRequest, RegisterReply, RegisterRequest, RejoinReply, RejoinRequest,
    SecurityLevel, Signature,
};
use briolette_proto::briolette::token::{TicketTrust, TrustedKey};
use briolette_proto::briolette::Version;
use briolette_proto::briolette::{Error as BrioletteError, ErrorCode as BrioletteErrorCode};

use log::{error, info, trace, warn};
use std::path::{Path, PathBuf};

/// The security levels, lowest first.
const LEVELS: [SecurityLevel; 3] = [SecurityLevel::Low, SecurityLevel::Medium, SecurityLevel::High];

fn error(code: BrioletteErrorCode) -> BrioletteError {
    BrioletteError { code: code.into() }
}

fn database_error(e: rusqlite::Error) -> BrioletteError {
    error!("registrar database: {}", e);
    error(BrioletteErrorCode::DatabaseInteractionError)
}

/// A device's identity from its attestation: an attested device key if
/// there is one, otherwise the hw_id it chose.
fn device_identity(hwid: &HardwareId, attestation: &AttestationResult) -> DeviceIdentity {
    match &attestation.device_key {
        Some(key) => DeviceIdentity {
            kind: IdentityKind::CardAttestationKey,
            id: key.clone(),
        },
        None => DeviceIdentity {
            kind: IdentityKind::WalletChosen,
            id: hwid.hw_id.clone(),
        },
    }
}

/// An ECDAA issuer keypair.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct IssuerKeys {
    pub secret_key: Vec<u8>,
    pub group_public_key: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct BrioletteRegistrar {
    // In the future, an authorized hardware vendor may issue
    // the network credential to its hardware in the field.
    //
    // The currency operator would then issue the token credential
    // which is authenticated bu the network credential.
    //
    // The default NAC issuer, used for security levels without their own.
    network_secret_key: Vec<u8>,
    network_group_public_key: Vec<u8>,
    // NAC issuers per security level, indexed by SecurityLevel (Low,
    // Medium, High). Every wallet shares the one TTC group so they can all
    // transact; the NAC group records how strongly the device was attested.
    nac_issuers: Vec<IssuerKeys>,
    transfer_secret_key: Vec<u8>,
    transfer_group_public_key: Vec<u8>,
    /// What the registrar trusts for hardware attestation. With nothing
    /// configured for a platform, its attestations are refused.
    pub attestation: attestation::AttestationPolicy,
    /// Refuse registrations without hardware attestation (Algorithm::NONE).
    pub require_attestation: bool,
    /// Registered devices, NAC groups and double-spend challenges.
    pub store: Store,
    /// The epoch public key. The epoch it signed supplies the keys that
    /// check the evidence in double-spend challenges.
    pub epoch_public_key_path: Option<PathBuf>,
}

impl BrioletteRegistrar {
    fn read_or_generate_key(
        generate: bool,
        secret_key_file: &Path,
        group_public_key_file: &Path,
        sk: &mut Vec<u8>,
        gpk: &mut Vec<u8>,
    ) -> bool {
        let mut loaded = false;
        if let Ok(mut secret_key_in) = std::fs::read(secret_key_file) {
            if let Ok(mut group_public_key_in) = std::fs::read(group_public_key_file) {
                info!(
                    "loaded keys from disk: {}, {}",
                    secret_key_file.display(),
                    group_public_key_file.display()
                );
                sk.append(&mut secret_key_in);
                gpk.append(&mut group_public_key_in);
                loaded = true;
            }
        }
        if !loaded {
            if generate {
                // Generate a new secret key public key, and group key.
                info!(
                    "generating new issuer keypair: {}, {}",
                    secret_key_file.display(),
                    group_public_key_file.display()
                );
                let result = v0::generate_issuer_keypair(sk, gpk);
                if result == false {
                    error!("failed to generate issuer keypair");
                    return false;
                }
                // Attempt to update the supplied path with the new keys.
                if !secret_key_file.as_os_str().is_empty() {
                    briolette_proto::write_secret_file(secret_key_file, sk).unwrap_or_else(|_| {
                        panic!(
                            "could not write secret key to: {:?}/{:?}",
                            std::env::current_dir().unwrap(),
                            secret_key_file
                        )
                    });
                }
                if !group_public_key_file.as_os_str().is_empty() {
                    std::fs::write(group_public_key_file, gpk).unwrap();
                }
                loaded = true;
            } else {
                error!("no issuer keypairs found and generation disabled!");
            }
        }
        return loaded;
    }

    pub fn new(
        generate: bool,
        network_secret_key_file: &Path,
        network_group_public_key_file: &Path,
        transfer_secret_key_file: &Path,
        transfer_group_public_key_file: &Path,
    ) -> Self {
        let mut network_secret_key: Vec<u8> = vec![];
        let mut network_group_public_key: Vec<u8> = vec![];
        let mut transfer_secret_key: Vec<u8> = vec![];
        let mut transfer_group_public_key: Vec<u8> = vec![];
        assert_eq!(
            BrioletteRegistrar::read_or_generate_key(
                generate,
                &network_secret_key_file,
                &network_group_public_key_file,
                &mut network_secret_key,
                &mut network_group_public_key
            ),
            true
        );
        assert_eq!(
            BrioletteRegistrar::read_or_generate_key(
                generate,
                &transfer_secret_key_file,
                &transfer_group_public_key_file,
                &mut transfer_secret_key,
                &mut transfer_group_public_key
            ),
            true
        );
        Self {
            network_secret_key,
            network_group_public_key,
            transfer_secret_key,
            transfer_group_public_key,
            ..Default::default()
        }
    }

    /// Create a registrar with NAC issuer keypairs per security level, each
    /// given as (level, secret key file, group public key file). Levels
    /// without their own keypair use the default NAC issuer.
    pub fn new_tiered(
        generate: bool,
        default_network_secret_key_file: &Path,
        default_network_group_public_key_file: &Path,
        transfer_secret_key_file: &Path,
        transfer_group_public_key_file: &Path,
        nac_level_keys: &[(SecurityLevel, &Path, &Path)],
    ) -> Self {
        let mut registrar = Self::new(
            generate,
            default_network_secret_key_file,
            default_network_group_public_key_file,
            transfer_secret_key_file,
            transfer_group_public_key_file,
        );
        registrar.nac_issuers = vec![IssuerKeys::default(); 3];
        for (level, sk_file, gpk_file) in nac_level_keys {
            let keys = &mut registrar.nac_issuers[*level as usize];
            assert!(
                BrioletteRegistrar::read_or_generate_key(
                    generate,
                    sk_file,
                    gpk_file,
                    &mut keys.secret_key,
                    &mut keys.group_public_key,
                ),
                "failed to load NAC keypair for level {:?}",
                level
            );
        }
        registrar
    }

    /// The configured NAC issuer keypair for a security level, or the
    /// default one. It is the level's first NAC group.
    fn nac_keys_for_level(&self, level: SecurityLevel) -> (&[u8], &[u8]) {
        match self.nac_issuers.get(level as usize) {
            Some(keys) if !keys.secret_key.is_empty() => (&keys.secret_key, &keys.group_public_key),
            _ => (&self.network_secret_key, &self.network_group_public_key),
        }
    }

    /// The open NAC group for a security level, which new and rejoining
    /// devices join.
    fn nac_group_for_level(&self, level: SecurityLevel) -> Result<IssuerKeys, BrioletteError> {
        let (secret_key, group_public_key) = self.nac_keys_for_level(level);
        let seed = IssuerKeys {
            secret_key: secret_key.to_vec(),
            group_public_key: group_public_key.to_vec(),
        };
        self.store
            .open_group_or_seed(level, &seed, now_seconds())
            .map_err(database_error)
    }

    /// Verify the hardware attestation in `sig` and return the security level
    /// it supports. `credential_public_keys` are the NAC and TTC public keys
    /// from the request, which the attestation challenge must bind.
    fn verify_attestation(
        &self,
        hwid: &HardwareId,
        sig: &Signature,
        credential_public_keys: &[&[u8]],
    ) -> Result<AttestationResult, BrioletteError> {
        let refused = || BrioletteError {
            code: BrioletteErrorCode::InvalidHwidSignature.into(),
        };
        let now = now_seconds();
        let result = match Algorithm::try_from(sig.algorithm) {
            Ok(Algorithm::None) => {
                if self.require_attestation {
                    error!("attestation required but none was provided");
                    return Err(refused());
                }
                warn!("no hardware attestation provided");
                return Ok(AttestationResult {
                    security_level: SecurityLevel::Low,
                    device_key: None,
                });
            }
            Ok(Algorithm::AndroidKmAttestation) => attestation::verify_android_attestation(
                hwid,
                sig,
                &self.attestation,
                credential_public_keys,
                now,
            ),
            Ok(Algorithm::IosAppAttest) => attestation::verify_ios_attestation(
                hwid,
                sig,
                &self.attestation,
                credential_public_keys,
                now,
            ),
            Ok(Algorithm::CardP256Attestation) => attestation::verify_card_p256_attestation(
                hwid,
                sig,
                &self.attestation.card_ca_keys,
                credential_public_keys,
            ),
            Err(_) => {
                error!("unknown attestation algorithm {}", sig.algorithm);
                return Err(refused());
            }
        };
        result.map_err(|e| {
            error!("attestation verification failed: {}", e);
            refused()
        })
    }
    // We always provide a non-async implementation for cleaner testing.
    // It also allows migration to different wrapping frameworks.
    pub fn register_call_impl(
        &self,
        request: &RegisterRequest,
    ) -> Result<RegisterReply, BrioletteError> {
        trace!("register_call: request = {:?}", &request);
        // 1. Validate the hwid signature
        if request.version != Version::Current.into() {
            return Err(BrioletteError {
                code: BrioletteErrorCode::InvalidVersion.into(),
            });
        }
        if !request.hwid.is_some()
            || !request.hwid_signature.is_some()
            || !request.network_credential.is_some()
            || !request.transfer_credential.is_some()
        {
            return Err(BrioletteError {
                code: BrioletteErrorCode::InvalidMissingFields.into(),
            });
        }
        let hwid = request.hwid.clone().unwrap();
        let hwid_signature = request.hwid_signature.clone().unwrap();
        let network_request = request.network_credential.clone().unwrap();
        let transfer_request = request.transfer_credential.clone().unwrap();

        let credential_public_keys: Vec<&[u8]> =
            vec![&network_request.public_key, &transfer_request.public_key];
        let attestation_result =
            self.verify_attestation(&hwid, &hwid_signature, &credential_public_keys)?;
        // A device registers once. Afterwards it moves between NAC groups by
        // rejoining, which a double spender can't pass.
        let identity = device_identity(&hwid, &attestation_result);
        if let Some(device) = self.store.device(&identity).map_err(database_error)? {
            warn!("refusing a second registration of a device");
            return Err(error(if device.evicted {
                BrioletteErrorCode::DoubleSpenderDetected
            } else {
                BrioletteErrorCode::DeviceAlreadyRegistered
            }));
        }
        let nac_group = self.nac_group_for_level(attestation_result.security_level)?;
        let (nac_secret_key, nac_group_public_key) =
            (&nac_group.secret_key, &nac_group.group_public_key);
        info!(
            "issuing credentials at security level {:?}",
            attestation_result.security_level
        );

        // 2. Issue a network credential with the nonce of the token public key,
        //    from the NAC issuer for the attested security level.
        let mut network_credential = vec![];
        let mut network_credential_signature = vec![];
        if v0::issue_credential(
            &network_request.public_key,
            &nac_secret_key.to_vec(),
            &transfer_request.public_key,
            &mut network_credential,
            &mut network_credential_signature,
        ) == false
        {
            return Err(BrioletteError {
                code: BrioletteErrorCode::InvalidNetworkCredentialRequest.into(),
            });
        }

        // 3. Issue a token credential with the nonce of the signature-verified hwid
        //        let mut network_credential = vec![];
        let mut transfer_credential = vec![];
        let mut transfer_credential_signature = vec![];
        if v0::issue_credential(
            &transfer_request.public_key,
            &self.transfer_secret_key,
            // The wallet made its TTC key with hw_id as the nonce. The
            // attestation challenge binds hw_id and both public keys.
            &hwid.hw_id,
            &mut transfer_credential,
            &mut transfer_credential_signature,
        ) == false
        {
            return Err(BrioletteError {
                code: BrioletteErrorCode::InvalidTokenCredentialRequest.into(),
            });
        }

        let added = self
            .store
            .add_device(
                &identity,
                &transfer_request.public_key,
                &transfer_credential,
                nac_group_public_key,
                now_seconds(),
            )
            .map_err(database_error)?;
        if !added {
            return Err(error(BrioletteErrorCode::DeviceAlreadyRegistered));
        }

        let reply = RegisterReply {
            network_credential: Some(CredentialReply {
                credential: network_credential,
                credential_signature: network_credential_signature,
                group_public_key: nac_group_public_key.to_vec(),
            }),
            transfer_credential: Some(CredentialReply {
                credential: transfer_credential,
                credential_signature: transfer_credential_signature,
                group_public_key: self.transfer_group_public_key.clone(),
            }),
        };

        // 4. Return the new credentials.
        return Ok(reply);
    }

    /// Moves a registered device whose NAC group closed into the open group
    /// for its attested security level, once it shows it isn't the double
    /// spender of any challenge on the groups it has been in.
    pub fn rejoin_call_impl(&self, request: &RejoinRequest) -> Result<RejoinReply, BrioletteError> {
        trace!("rejoin_call: request = {:?}", &request);
        if request.version != Version::Current.into() {
            return Err(error(BrioletteErrorCode::InvalidVersion));
        }
        let (Some(hwid), Some(hwid_signature), Some(network_request), Some(transfer_request)) = (
            request.hwid.as_ref(),
            request.hwid_signature.as_ref(),
            request.network_credential.as_ref(),
            request.transfer_credential.as_ref(),
        ) else {
            return Err(error(BrioletteErrorCode::InvalidMissingFields));
        };
        let nac_public_key = &network_request.public_key;
        let attestation_result = self.verify_attestation(
            hwid,
            hwid_signature,
            &[nac_public_key, &transfer_request.public_key],
        )?;
        let identity = device_identity(hwid, &attestation_result);
        let device = self
            .store
            .device(&identity)
            .map_err(database_error)?
            .filter(|d| d.ttc_public_key == transfer_request.public_key)
            .ok_or(error(BrioletteErrorCode::DeviceNotRegistered))?;
        if device.evicted {
            return Err(error(BrioletteErrorCode::DoubleSpenderDetected));
        }
        let current_group = device.nac_groups.last().cloned().unwrap_or_default();
        let still_open = self
            .store
            .groups(&current_group)
            .map_err(database_error)?
            .iter()
            .any(|g| g.open);
        if still_open {
            return Err(error(BrioletteErrorCode::NacGroupStillOpen));
        }

        // Signatures under the registered TTC credential, over the new NAC
        // public key: one without a basename to show the device holds the
        // credential's key, and one per challenge with its basename.
        let ttc_credential = Some(device.ttc_credential.clone());
        if !v0::verify(
            &self.transfer_group_public_key,
            &None,
            &ttc_credential,
            &request.ttc_signature,
            nac_public_key,
        ) {
            return Err(error(BrioletteErrorCode::InvalidSignature));
        }
        let challenges = self
            .store
            .challenges(&device.nac_groups)
            .map_err(database_error)?;
        for challenge in challenges {
            let answered = request
                .challenge_responses
                .iter()
                .find(|r| r.basename == challenge.basename)
                .filter(|r| {
                    v0::verify(
                        &self.transfer_group_public_key,
                        &Some(challenge.basename.clone()),
                        &ttc_credential,
                        &r.signature,
                        nac_public_key,
                    )
                });
            let Some(response) = answered else {
                return Err(error(BrioletteErrorCode::DoubleSpendChallengeUnanswered));
            };
            if v0::pseudonym(&response.signature).as_ref() == Some(&challenge.pseudonym) {
                warn!("a rejoining device is a double spender; evicting it");
                self.store.evict(&identity).map_err(database_error)?;
                return Err(error(BrioletteErrorCode::DoubleSpenderDetected));
            }
        }

        let nac_group = self.nac_group_for_level(attestation_result.security_level)?;
        let mut credential = vec![];
        let mut credential_signature = vec![];
        if !v0::issue_credential(
            nac_public_key,
            &nac_group.secret_key,
            &transfer_request.public_key,
            &mut credential,
            &mut credential_signature,
        ) {
            return Err(error(BrioletteErrorCode::InvalidNetworkCredentialRequest));
        }
        self.store
            .join_group(&identity, &nac_group.group_public_key, now_seconds())
            .map_err(database_error)?;
        Ok(RejoinReply {
            network_credential: Some(CredentialReply {
                credential,
                credential_signature,
                group_public_key: nac_group.group_public_key,
            }),
        })
    }

    /// The challenges the registrar holds for the requested NAC groups.
    pub fn challenges_call_impl(
        &self,
        request: &ChallengesRequest,
    ) -> Result<ChallengesReply, BrioletteError> {
        Ok(ChallengesReply {
            challenges: self
                .store
                .challenges(&request.nac_group_public_keys)
                .map_err(database_error)?,
        })
    }

    /// Records the new proven challenges, replaces the open NAC group of each
    /// security level a challenged group served, and returns the open groups.
    /// A group shared by several levels is listed once, at the lowest.
    ///
    /// A challenge on a group that already closed still replaces its level's
    /// open group: devices that rejoined from the challenged group are in it,
    /// and they must answer the new challenge too.
    pub fn nac_groups_call_impl(
        &self,
        request: &NacGroupsRequest,
        mint_signing_keys: &[TrustedKey],
        tickets: &TicketTrust,
    ) -> Result<NacGroupsReply, BrioletteError> {
        let now = now_seconds();
        // Open every level's first group before replacing any, so a key
        // shared by several levels is replaced at all of them and never
        // opened again for a level that hadn't used it yet.
        for level in LEVELS {
            self.nac_group_for_level(level)?;
        }
        let mut replace: Vec<SecurityLevel> = vec![];
        for challenge in &request.challenges {
            if self
                .store
                .has_challenge(&challenge.basename)
                .map_err(database_error)?
            {
                continue;
            }
            // An unproven challenge must not close a group: its members
            // couldn't answer it.
            if !challenge.is_proven(
                mint_signing_keys,
                tickets,
            ) {
                warn!("ignoring a double-spend challenge without proof");
                continue;
            }
            self.store
                .add_challenge(challenge, now)
                .map_err(database_error)?;
            let groups = self
                .store
                .groups(&challenge.nac_group_public_key)
                .map_err(database_error)?;
            for group in groups {
                if !replace.contains(&group.level) {
                    replace.push(group.level);
                }
            }
        }
        for level in replace {
            let mut keys = IssuerKeys::default();
            if !v0::generate_issuer_keypair(&mut keys.secret_key, &mut keys.group_public_key) {
                error!("failed to generate a NAC issuer keypair");
                return Err(error(BrioletteErrorCode::InvalidNetworkCredentialRequest));
            }
            self.store
                .open_new_group(level, &keys, now)
                .map_err(database_error)?;
            info!("replaced the open NAC group for {:?}", level);
        }
        let mut reply = NacGroupsReply::default();
        for level in LEVELS {
            let group_public_key = self.nac_group_for_level(level)?.group_public_key;
            if !reply.groups.iter().any(|g| g.group_public_key == group_public_key) {
                reply.groups.push(NacGroup {
                    group_public_key,
                    security: level.into(),
                });
            }
        }
        Ok(reply)
    }
}

/// Seconds since 1970, for certificate validity.
fn now_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use briolette_proto::briolette::registrar::CredentialRequest;
    use sha2::{Digest, Sha256};

    fn issuer() -> IssuerKeys {
        let mut keys = IssuerKeys::default();
        assert!(v0::generate_issuer_keypair(
            &mut keys.secret_key,
            &mut keys.group_public_key
        ));
        keys
    }

    /// A registrar with a default NAC issuer, one per security level, and
    /// a TTC issuer, all in memory.
    fn tiered_registrar() -> BrioletteRegistrar {
        let (default_nac, ttc) = (issuer(), issuer());
        BrioletteRegistrar {
            network_secret_key: default_nac.secret_key,
            network_group_public_key: default_nac.group_public_key,
            nac_issuers: vec![issuer(), issuer(), issuer()],
            transfer_secret_key: ttc.secret_key,
            transfer_group_public_key: ttc.group_public_key,
            ..Default::default()
        }
    }

    /// Wallet keys as the wallet makes them: the TTC key with hw_id as its
    /// nonce, and the NAC key with the TTC public key as its nonce.
    struct WalletKeys {
        hw_id: Vec<u8>,
        ttc_sk: Vec<u8>,
        ttc_pk: Vec<u8>,
        nac_pk: Vec<u8>,
    }

    fn wallet_keys(id: &[u8]) -> WalletKeys {
        let hw_id = id.to_vec();
        let (mut ttc_sk, mut ttc_pk, mut nac_sk, mut nac_pk) = (vec![], vec![], vec![], vec![]);
        assert!(v0::generate_wallet_keypair(
            &hw_id,
            &mut ttc_sk,
            &mut ttc_pk
        ));
        assert!(v0::generate_wallet_keypair(
            &ttc_pk,
            &mut nac_sk,
            &mut nac_pk
        ));
        WalletKeys {
            hw_id,
            ttc_sk,
            ttc_pk,
            nac_pk,
        }
    }

    fn request(keys: &WalletKeys, signature: Signature) -> RegisterRequest {
        RegisterRequest {
            version: Version::Current.into(),
            hwid: Some(HardwareId {
                vendor_id: 1,
                software_id: 0,
                hardware_id: 1,
                hw_id: keys.hw_id.clone(),
                security: SecurityLevel::Low.into(),
            }),
            hwid_signature: Some(signature),
            network_credential: Some(CredentialRequest {
                public_key: keys.nac_pk.clone(),
            }),
            transfer_credential: Some(CredentialRequest {
                public_key: keys.ttc_pk.clone(),
            }),
        }
    }

    fn no_attestation() -> Signature {
        Signature {
            algorithm: Algorithm::None.into(),
            signature: vec![],
            public_key: vec![],
        }
    }

    /// The transfer credential can sign and verify in the TTC group.
    fn transfer_credential_works(
        registrar: &BrioletteRegistrar,
        keys: &WalletKeys,
        reply: &RegisterReply,
    ) {
        let ttc = reply.transfer_credential.as_ref().unwrap();
        assert!(v0::credential_in_group(
            &ttc.credential,
            &registrar.transfer_group_public_key
        ));
        let mut signature = vec![];
        let message = b"transfer".to_vec();
        assert!(v0::sign(
            &message,
            &ttc.credential,
            &keys.ttc_sk,
            &None,
            true,
            &mut signature
        ));
        assert!(v0::verify(
            &registrar.transfer_group_public_key,
            &None,
            &None,
            &signature,
            &message
        ));
    }

    #[test]
    fn tiered_nac_groups_share_one_ttc_group() {
        let registrar = tiered_registrar();
        let groups: Vec<&[u8]> = [
            SecurityLevel::Low,
            SecurityLevel::Medium,
            SecurityLevel::High,
        ]
        .iter()
        .map(|level| registrar.nac_keys_for_level(*level).1)
        .collect();
        assert_ne!(groups[0], groups[1]);
        assert_ne!(groups[1], groups[2]);
        assert_ne!(groups[0], groups[2]);
    }

    #[test]
    fn nac_keys_for_level_falls_back_to_default() {
        let mut registrar = tiered_registrar();
        registrar.nac_issuers[SecurityLevel::High as usize] = IssuerKeys::default();
        assert_eq!(
            registrar.nac_keys_for_level(SecurityLevel::High).1,
            registrar.network_group_public_key.as_slice()
        );
        registrar.nac_issuers.clear();
        assert_eq!(
            registrar.nac_keys_for_level(SecurityLevel::Medium).1,
            registrar.network_group_public_key.as_slice()
        );
    }

    #[test]
    fn unattested_registration_gets_a_low_credential() {
        let registrar = tiered_registrar();
        let keys = wallet_keys(b"device-low");
        let reply = registrar
            .register_call_impl(&request(&keys, no_attestation()))
            .unwrap();
        let nac = reply.network_credential.as_ref().unwrap();
        assert_eq!(
            nac.group_public_key,
            registrar.nac_issuers[SecurityLevel::Low as usize].group_public_key
        );
        transfer_credential_works(&registrar, &keys, &reply);
    }

    #[test]
    fn require_attestation_refuses_unattested_registration() {
        let mut registrar = tiered_registrar();
        registrar.require_attestation = true;
        let keys = wallet_keys(b"device-required");
        let err = registrar
            .register_call_impl(&request(&keys, no_attestation()))
            .unwrap_err();
        assert_eq!(
            err.code,
            i32::from(BrioletteErrorCode::InvalidHwidSignature)
        );
    }

    #[test]
    fn unknown_algorithm_is_refused() {
        let registrar = tiered_registrar();
        let keys = wallet_keys(b"device-unknown");
        let sig = Signature {
            algorithm: 99,
            signature: vec![],
            public_key: vec![],
        };
        let err = registrar
            .register_call_impl(&request(&keys, sig))
            .unwrap_err();
        assert_eq!(
            err.code,
            i32::from(BrioletteErrorCode::InvalidHwidSignature)
        );
    }

    #[test]
    fn android_attested_registration_gets_a_working_medium_credential() {
        let mut registrar = tiered_registrar();
        let keys = wallet_keys(b"device-android");
        let challenge =
            Sha256::digest([keys.hw_id.as_slice(), &keys.nac_pk, &keys.ttc_pk].concat()).to_vec();
        let (policy, chain) = attestation::tests::android_attestation_for(challenge);
        registrar.attestation = policy;
        let sig = Signature {
            algorithm: Algorithm::AndroidKmAttestation.into(),
            signature: chain,
            public_key: vec![],
        };
        let reply = registrar.register_call_impl(&request(&keys, sig)).unwrap();
        let nac = reply.network_credential.as_ref().unwrap();
        assert_eq!(
            nac.group_public_key,
            registrar.nac_issuers[SecurityLevel::Medium as usize].group_public_key
        );
        transfer_credential_works(&registrar, &keys, &reply);
    }

    #[test]
    fn failed_attestation_is_refused() {
        let mut registrar = tiered_registrar();
        let keys = wallet_keys(b"device-wrong-keys");
        // Attests other keys than the ones in the request.
        let (policy, chain) = attestation::tests::android_attestation_for(vec![7; 32]);
        registrar.attestation = policy;
        let sig = Signature {
            algorithm: Algorithm::AndroidKmAttestation.into(),
            signature: chain,
            public_key: vec![],
        };
        let err = registrar
            .register_call_impl(&request(&keys, sig))
            .unwrap_err();
        assert_eq!(
            err.code,
            i32::from(BrioletteErrorCode::InvalidHwidSignature)
        );
    }

    // -----------------------------------------------------------------------
    // Registration records, rejoining and NAC group replacement
    // -----------------------------------------------------------------------

    use briolette_proto::briolette::clerk::DoubleSpendChallenge;
    use briolette_proto::briolette::registrar::ChallengeResponse;
    use briolette_proto::briolette::token::test_support::Authorities;

    /// A registered device: its keys and the credentials it was issued.
    struct Registered {
        keys: WalletKeys,
        reply: RegisterReply,
    }

    impl Registered {
        fn nac_group(&self) -> Vec<u8> {
            self.reply
                .network_credential
                .as_ref()
                .unwrap()
                .group_public_key
                .clone()
        }

        fn ttc_credential(&self) -> Vec<u8> {
            self.reply.transfer_credential.as_ref().unwrap().credential.clone()
        }

        /// A proven challenge for a double spend by this device.
        fn double_spends(&self, authorities: &Authorities) -> DoubleSpendChallenge {
            authorities.double_spend_challenge(
                &self.ttc_credential(),
                &self.keys.ttc_sk,
                &self.nac_group(),
            )
        }

        /// A rejoin request with a new NAC key, answering `challenges`.
        fn rejoin(&self, challenges: &[DoubleSpendChallenge]) -> RejoinRequest {
            let (mut nac_sk, mut nac_pk) = (vec![], vec![]);
            assert!(v0::generate_wallet_keypair(&self.keys.ttc_pk, &mut nac_sk, &mut nac_pk));
            let credential = self.ttc_credential();
            let sign = |basename: Option<Vec<u8>>| {
                let mut signature = vec![];
                assert!(v0::sign(
                    &nac_pk,
                    &credential,
                    &self.keys.ttc_sk,
                    &basename,
                    false,
                    &mut signature
                ));
                signature
            };
            let register = request(&self.keys, no_attestation());
            RejoinRequest {
                version: Version::Current.into(),
                hwid: register.hwid,
                hwid_signature: register.hwid_signature,
                network_credential: Some(CredentialRequest {
                    public_key: nac_pk.clone(),
                }),
                ttc_signature: sign(None),
                challenge_responses: challenges
                    .iter()
                    .map(|c| ChallengeResponse {
                        basename: c.basename.clone(),
                        signature: sign(Some(c.basename.clone())),
                    })
                    .collect(),
                transfer_credential: register.transfer_credential,
            }
        }
    }

    fn register(registrar: &BrioletteRegistrar, id: &[u8]) -> Registered {
        let keys = wallet_keys(id);
        let reply = registrar
            .register_call_impl(&request(&keys, no_attestation()))
            .unwrap();
        Registered { keys, reply }
    }

    /// Records `challenges` as the epoch generator does, and returns the open
    /// group for the low security level.
    fn record(
        registrar: &BrioletteRegistrar,
        authorities: &Authorities,
        challenges: Vec<DoubleSpendChallenge>,
    ) -> Vec<u8> {
        let reply = registrar
            .nac_groups_call_impl(
                &NacGroupsRequest {
                    challenges,
                    ..Default::default()
                },
                &authorities.mint_keys(),
                &authorities.ticket_trust(&registrar.transfer_group_public_key),
            )
            .unwrap();
        reply.groups[0].group_public_key.clone()
    }

    fn code(result: Result<impl std::fmt::Debug, BrioletteError>) -> BrioletteErrorCode {
        BrioletteErrorCode::try_from(result.unwrap_err().code).unwrap()
    }

    #[test]
    fn a_device_registers_once() {
        let registrar = tiered_registrar();
        register(&registrar, b"device");
        let again = request(&wallet_keys(b"device"), no_attestation());
        assert_eq!(
            code(registrar.register_call_impl(&again)),
            BrioletteErrorCode::DeviceAlreadyRegistered
        );
        register(&registrar, b"another device");
    }

    #[test]
    fn a_proven_challenge_replaces_the_group_it_implicates() {
        let registrar = tiered_registrar();
        let authorities = Authorities::new();
        let spender = register(&registrar, b"spender");
        let before = registrar
            .nac_groups_call_impl(&NacGroupsRequest::default(), &vec![], &TicketTrust::default())
            .unwrap();
        assert_eq!(before.groups[0].group_public_key, spender.nac_group());

        // Without proof, nothing changes.
        let mut unproven = spender.double_spends(&authorities);
        unproven.evidence = None;
        assert_eq!(record(&registrar, &authorities, vec![unproven]), spender.nac_group());

        let challenge = spender.double_spends(&authorities);
        let replaced = record(&registrar, &authorities, vec![challenge.clone()]);
        assert_ne!(replaced, spender.nac_group());
        let after = registrar
            .nac_groups_call_impl(
                &NacGroupsRequest {
                    challenges: vec![challenge.clone()],
                    ..Default::default()
                },
                &authorities.mint_keys(),
                &authorities.ticket_trust(&registrar.transfer_group_public_key),
            )
            .unwrap();
        // A challenge already recorded doesn't replace the group again, and
        // other levels keep theirs.
        assert_eq!(after.groups[0].group_public_key, replaced);
        assert_eq!(after.groups[1..], before.groups[1..]);
        // New devices join the replacement.
        assert_eq!(register(&registrar, b"newcomer").nac_group(), replaced);
        assert_eq!(
            registrar
                .challenges_call_impl(&ChallengesRequest {
                    nac_group_public_keys: vec![spender.nac_group()],
                })
                .unwrap()
                .challenges,
            vec![challenge]
        );
    }

    #[test]
    fn honest_devices_rejoin_and_the_double_spender_is_evicted() {
        let registrar = tiered_registrar();
        let authorities = Authorities::new();
        let spender = register(&registrar, b"spender");
        let honest = register(&registrar, b"honest");
        assert_eq!(
            code(registrar.rejoin_call_impl(&honest.rejoin(&[]))),
            BrioletteErrorCode::NacGroupStillOpen
        );
        let challenge = spender.double_spends(&authorities);
        let replaced = record(&registrar, &authorities, vec![challenge.clone()]);

        // An honest device answers and moves to the open group.
        assert_eq!(
            code(registrar.rejoin_call_impl(&honest.rejoin(&[]))),
            BrioletteErrorCode::DoubleSpendChallengeUnanswered
        );
        let mut other_key = honest.rejoin(&[challenge.clone()]);
        other_key.transfer_credential = Some(CredentialRequest {
            public_key: wallet_keys(b"honest").ttc_pk,
        });
        assert_eq!(
            code(registrar.rejoin_call_impl(&other_key)),
            BrioletteErrorCode::DeviceNotRegistered
        );
        let mut forged = honest.rejoin(&[challenge.clone()]);
        forged.ttc_signature = spender.rejoin(&[]).ttc_signature;
        assert_eq!(
            code(registrar.rejoin_call_impl(&forged)),
            BrioletteErrorCode::InvalidSignature
        );
        let rejoin = honest.rejoin(&[challenge.clone()]);
        let reply = registrar.rejoin_call_impl(&rejoin).unwrap();
        let nac = reply.network_credential.unwrap();
        assert_eq!(nac.group_public_key, replaced);
        assert!(v0::credential_in_group(&nac.credential, &replaced));
        assert_eq!(
            code(registrar.rejoin_call_impl(&honest.rejoin(&[challenge.clone()]))),
            BrioletteErrorCode::NacGroupStillOpen
        );

        // Answers made with another credential, such as a second device's,
        // don't count.
        let sybil = register(&registrar, b"sybil");
        let mut evasive = spender.rejoin(&[challenge.clone()]);
        let nac_pk = evasive.network_credential.as_ref().unwrap().public_key.clone();
        for response in &mut evasive.challenge_responses {
            response.signature.clear();
            assert!(v0::sign(
                &nac_pk,
                &sybil.ttc_credential(),
                &sybil.keys.ttc_sk,
                &Some(response.basename.clone()),
                false,
                &mut response.signature
            ));
        }
        assert_eq!(
            code(registrar.rejoin_call_impl(&evasive)),
            BrioletteErrorCode::DoubleSpendChallengeUnanswered
        );

        // The double spender's answer is its pseudonym, and it is evicted:
        // it can't rejoin or register again.
        assert_eq!(
            code(registrar.rejoin_call_impl(&spender.rejoin(&[challenge.clone()]))),
            BrioletteErrorCode::DoubleSpenderDetected
        );
        assert_eq!(
            code(registrar.rejoin_call_impl(&spender.rejoin(&[]))),
            BrioletteErrorCode::DoubleSpenderDetected
        );
        let again = request(&wallet_keys(b"spender"), no_attestation());
        assert_eq!(
            code(registrar.register_call_impl(&again)),
            BrioletteErrorCode::DoubleSpenderDetected
        );
    }

    #[test]
    fn a_later_challenge_reaches_devices_that_left_the_group() {
        let registrar = tiered_registrar();
        let authorities = Authorities::new();
        let first = register(&registrar, b"first spender");
        let later = register(&registrar, b"later spender");
        let honest = register(&registrar, b"honest");
        let first_challenge = first.double_spends(&authorities);
        record(&registrar, &authorities, vec![first_challenge.clone()]);
        registrar
            .rejoin_call_impl(&honest.rejoin(&[first_challenge.clone()]))
            .unwrap();

        // A double spend by a device still in the first group, found later.
        // The devices that left the group must answer it too, so their new
        // group is replaced as well.
        let later_challenge = later.double_spends(&authorities);
        let replaced = record(&registrar, &authorities, vec![later_challenge.clone()]);
        assert_eq!(
            code(registrar.rejoin_call_impl(&honest.rejoin(&[later_challenge.clone()]))),
            BrioletteErrorCode::DoubleSpendChallengeUnanswered
        );
        let both = [first_challenge, later_challenge];
        let reply = registrar.rejoin_call_impl(&honest.rejoin(&both)).unwrap();
        assert_eq!(reply.network_credential.unwrap().group_public_key, replaced);
        assert_eq!(
            code(registrar.rejoin_call_impl(&later.rejoin(&both))),
            BrioletteErrorCode::DoubleSpenderDetected
        );
    }

    #[test]
    fn a_group_shared_by_levels_is_listed_once_and_replaced_at_each() {
        let registrar = BrioletteRegistrar {
            nac_issuers: vec![],
            ..tiered_registrar()
        };
        let authorities = Authorities::new();
        let spender = register(&registrar, b"spender");
        let honest = register(&registrar, b"honest");
        let challenge = spender.double_spends(&authorities);
        let reply = registrar
            .nac_groups_call_impl(
                &NacGroupsRequest {
                    challenges: vec![challenge.clone()],
                    ..Default::default()
                },
                &authorities.mint_keys(),
                &authorities.ticket_trust(&registrar.transfer_group_public_key),
            )
            .unwrap();
        // Each level got its own replacement.
        assert_eq!(reply.groups.len(), 3);
        assert!(reply.groups.iter().all(|g| g.group_public_key != spender.nac_group()));
        registrar.rejoin_call_impl(&honest.rejoin(&[challenge])).unwrap();

        let shared = BrioletteRegistrar {
            nac_issuers: vec![],
            ..tiered_registrar()
        };
        let reply = shared
            .nac_groups_call_impl(&NacGroupsRequest::default(), &vec![], &TicketTrust::default())
            .unwrap();
        assert_eq!(reply.groups.len(), 1);
        assert_eq!(reply.groups[0].security, SecurityLevel::Low as i32);
    }
}
