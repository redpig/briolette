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
use briolette_crypto::v0;
use briolette_proto::briolette::registrar::{
    Algorithm, CredentialReply, HardwareId, RegisterReply, RegisterRequest, SecurityLevel,
    Signature,
};
use briolette_proto::briolette::Version;
use briolette_proto::briolette::{Error as BrioletteError, ErrorCode as BrioletteErrorCode};

use log::{error, info, trace, warn};
use std::path::Path;

/// An ECDAA issuer keypair.
#[derive(Debug, Clone, Default)]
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

    /// The NAC issuer keypair for a security level, or the default one.
    fn nac_keys_for_level(&self, level: SecurityLevel) -> (&[u8], &[u8]) {
        match self.nac_issuers.get(level as usize) {
            Some(keys) if !keys.secret_key.is_empty() => (&keys.secret_key, &keys.group_public_key),
            _ => (&self.network_secret_key, &self.network_group_public_key),
        }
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
        let (nac_secret_key, nac_group_public_key) =
            self.nac_keys_for_level(attestation_result.security_level);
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
}
