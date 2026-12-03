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

//! The files behind ticket tokens, in one directory:
//! - `ticket_mint.<lifetime>.sk`/`.pk`: each lifetime class's ticket mint
//!   key. Only the epoch generator and the ticket mint read the secret key.
//! - `treasury_issuer.sk`/`.gpk`: the issuer of the treasuries' group.
//! - `treasury.<lifetime>.cred`/`.sk`: each class's treasury credential.
//! - `stock/<lifetime>/<epoch>/<group>/<ticket id>.pb`: minted tickets
//!   waiting for the treasury to issue them, and
//!   `stock/<lifetime>/<epoch>/minted`, which marks the class's batch for
//!   the epoch as minted.

use briolette_crypto::v0;
use briolette_proto::briolette::token::{TicketClass, TicketData, TicketTrust, Token, TrustedKey};
use p256::ecdsa::SigningKey;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use p256::SecretKey;
use prost::Message;
use rand::seq::SliceRandom;
use rand_core::OsRng;
use std::io;
use std::path::{Path, PathBuf};

fn mint_key_path(dir: &Path, lifetime: u32, ext: &str) -> PathBuf {
    dir.join(format!("ticket_mint.{lifetime}.{ext}"))
}

fn stock_path(dir: &Path, lifetime: u32, epoch: u64, group: u32) -> PathBuf {
    dir.join("stock")
        .join(lifetime.to_string())
        .join(epoch.to_string())
        .join(group.to_string())
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

/// The ticket mint key for `lifetime`, generated if there is none yet.
pub fn ticket_mint_key(dir: &Path, lifetime: u32) -> io::Result<SigningKey> {
    let sk_path = mint_key_path(dir, lifetime, "sk");
    let secret = match std::fs::read(&sk_path) {
        Ok(der) => SecretKey::from_pkcs8_der(&der).map_err(|_| invalid("ticket mint key"))?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let secret = SecretKey::random(&mut OsRng);
            let der = secret.to_pkcs8_der().map_err(|_| invalid("ticket mint key"))?;
            briolette_proto::write_secret_file(&sk_path, der.as_bytes())?;
            secret
        }
        Err(e) => return Err(e),
    };
    let pk = secret
        .public_key()
        .to_public_key_der()
        .map_err(|_| invalid("ticket mint key"))?;
    std::fs::write(mint_key_path(dir, lifetime, "pk"), pk.as_bytes())?;
    Ok(secret.into())
}

/// The treasuries' group issuer (secret key, group public key), generated
/// if there is none yet.
pub fn treasury_issuer(dir: &Path) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let (sk_path, gpk_path) = (dir.join("treasury_issuer.sk"), dir.join("treasury_issuer.gpk"));
    if let (Ok(sk), Ok(gpk)) = (std::fs::read(&sk_path), std::fs::read(&gpk_path)) {
        return Ok((sk, gpk));
    }
    let (mut sk, mut gpk) = (vec![], vec![]);
    if !v0::generate_issuer_keypair(&mut sk, &mut gpk) {
        return Err(invalid("treasury issuer keypair"));
    }
    briolette_proto::write_secret_file(&sk_path, &sk)?;
    std::fs::write(&gpk_path, &gpk)?;
    Ok((sk, gpk))
}

/// The treasury for `lifetime` (credential, secret key), if it exists.
pub fn treasury(dir: &Path, lifetime: u32) -> io::Result<(Vec<u8>, Vec<u8>)> {
    Ok((
        std::fs::read(dir.join(format!("treasury.{lifetime}.cred")))?,
        std::fs::read(dir.join(format!("treasury.{lifetime}.sk")))?,
    ))
}

/// The treasury for `lifetime`, made a member of the treasuries' group if
/// it doesn't exist yet.
pub fn treasury_or_create(dir: &Path, lifetime: u32) -> io::Result<(Vec<u8>, Vec<u8>)> {
    if let Ok(treasury) = treasury(dir, lifetime) {
        return Ok(treasury);
    }
    let (issuer_sk, _) = treasury_issuer(dir)?;
    let nonce = format!("treasury.{lifetime}").into_bytes();
    let (mut sk, mut pk, mut credential, mut signature) = (vec![], vec![], vec![], vec![]);
    if !v0::generate_wallet_keypair(&nonce, &mut sk, &mut pk)
        || !v0::issue_credential(&pk, &issuer_sk, &nonce, &mut credential, &mut signature)
    {
        return Err(invalid("treasury credential"));
    }
    briolette_proto::write_secret_file(&dir.join(format!("treasury.{lifetime}.sk")), &sk)?;
    std::fs::write(dir.join(format!("treasury.{lifetime}.cred")), &credential)?;
    Ok((credential, sk))
}

/// What to trust for ticket tokens, from the mint public keys and treasury
/// group in `dir`.
pub fn ticket_trust(dir: &Path) -> io::Result<TicketTrust> {
    let mut trust = TicketTrust::default();
    for entry in std::fs::read_dir(dir)? {
        let name = entry?.file_name().to_string_lossy().to_string();
        let Some(lifetime) = name
            .strip_prefix("ticket_mint.")
            .and_then(|n| n.strip_suffix(".pk"))
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        trust.classes.push(TicketClass {
            lifetime,
            mint_keys: vec![TrustedKey::current(std::fs::read(dir.join(&name))?)],
        });
    }
    trust.classes.sort_by_key(|c| c.lifetime);
    if let Ok(gpk) = std::fs::read(dir.join("treasury_issuer.gpk")) {
        trust.treasury_group_public_keys.push(TrustedKey::current(gpk));
    }
    Ok(trust)
}

/// Mints the class's batch for `epoch`: tickets with serials `0..count` in
/// each of `groups`, to the class's treasury, added to the stock. Minting is
/// deterministic, so a class's batch for an epoch is minted once; minting it
/// again would put copies of issued tickets back in the stock, so it is
/// refused. Stock left from other epochs is removed.
pub fn mint_stock(
    dir: &Path,
    lifetime: u32,
    epoch: u64,
    groups: &[u32],
    count: usize,
) -> io::Result<usize> {
    let mint_key = ticket_mint_key(dir, lifetime)?;
    let (treasury_credential, _) = treasury_or_create(dir, lifetime)?;
    let class_dir = dir.join("stock").join(lifetime.to_string());
    if let Ok(epochs) = std::fs::read_dir(&class_dir) {
        for old in epochs.flatten() {
            if old.file_name().to_string_lossy() != epoch.to_string() {
                std::fs::remove_dir_all(old.path())?;
            }
        }
    }
    let marker = class_dir.join(epoch.to_string()).join("minted");
    if marker.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("the batch for lifetime {lifetime} and epoch {epoch} is already minted"),
        ));
    }
    let mut minted = 0;
    for &group in groups {
        let group_dir = stock_path(dir, lifetime, epoch, group);
        std::fs::create_dir_all(&group_dir)?;
        for serial in 0..count as u64 {
            let data = TicketData {
                group_number: group,
                lifetime,
                created_on: epoch,
                nonce: vec![],
            };
            let ticket = Token::mint_ticket(data, serial, &treasury_credential, &mint_key);
            let id = ticket.id().ok_or_else(|| invalid("minted ticket"))?;
            let name = id.iter().map(|b| format!("{b:02x}")).collect::<String>();
            std::fs::write(group_dir.join(format!("{name}.pb")), ticket.encode_to_vec())?;
            minted += 1;
        }
    }
    std::fs::write(&marker, minted.to_string())?;
    Ok(minted)
}

/// Takes a minted ticket for `lifetime`, `epoch` and `group` out of the
/// stock, if there is one. It is chosen at random, so tickets issued
/// together aren't adjacent in any order.
pub fn take_from_stock(
    dir: &Path,
    lifetime: u32,
    epoch: u64,
    group: u32,
) -> io::Result<Option<Token>> {
    let group_dir = stock_path(dir, lifetime, epoch, group);
    let mut files: Vec<PathBuf> = match std::fs::read_dir(&group_dir) {
        Ok(entries) => entries.flatten().map(|e| e.path()).collect(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    files.shuffle(&mut rand::thread_rng());
    for file in files {
        let Ok(data) = std::fs::read(&file) else {
            continue;
        };
        // Whoever removes the file has the ticket.
        if std::fs::remove_file(&file).is_ok() {
            return Token::decode(data.as_slice())
                .map(Some)
                .map_err(|_| invalid("stocked ticket"));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "briolette-tickets-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn minted_stock_issues_verifiable_tickets_once() {
        let dir = temp_dir();
        assert_eq!(mint_stock(&dir, 7, 1_000, &[0, 3], 2).unwrap(), 4);
        let mut trust = ticket_trust(&dir).unwrap();
        assert_eq!(trust.classes.len(), 1);
        assert_eq!(trust.classes[0].lifetime, 7);
        assert_eq!(trust.treasury_group_public_keys.len(), 1);

        // A TTC member to issue to.
        let (mut isk, mut gpk) = (vec![], vec![]);
        assert!(v0::generate_issuer_keypair(&mut isk, &mut gpk));
        let nonce = b"holder".to_vec();
        let (mut sk, mut pk, mut credential, mut signature) = (vec![], vec![], vec![], vec![]);
        assert!(v0::generate_wallet_keypair(&nonce, &mut sk, &mut pk));
        assert!(v0::issue_credential(&pk, &isk, &nonce, &mut credential, &mut signature));
        trust.ttc_group_public_keys.push(TrustedKey::current(gpk));

        let (_, treasury_sk) = treasury(&dir, 7).unwrap();
        let mut ids = vec![];
        for _ in 0..2 {
            let mut ticket = take_from_stock(&dir, 7, 1_000, 3).unwrap().unwrap();
            ticket.issue_ticket(&credential, &treasury_sk).unwrap();
            let holder = ticket.verify_ticket(&trust).unwrap();
            assert_eq!(holder.credential, credential);
            let data = ticket.descriptor.as_ref().unwrap().ticket().unwrap();
            assert_eq!((data.group_number, data.lifetime, data.created_on), (3, 7, 1_000));
            ids.push(ticket.id());
        }
        assert_ne!(ids[0], ids[1]);
        // The group's stock is used up, and other epochs' stock is separate.
        assert!(take_from_stock(&dir, 7, 1_000, 3).unwrap().is_none());
        assert!(take_from_stock(&dir, 7, 2_000, 0).unwrap().is_none());
        // An epoch's batch is minted once, even after it is issued.
        let again = mint_stock(&dir, 7, 1_000, &[0, 3], 2).unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::AlreadyExists);
        assert!(take_from_stock(&dir, 7, 1_000, 3).unwrap().is_none());
        // Minting the next epoch removes the old stock.
        mint_stock(&dir, 7, 2_000, &[0], 1).unwrap();
        assert!(take_from_stock(&dir, 7, 1_000, 0).unwrap().is_none());
        assert!(take_from_stock(&dir, 7, 2_000, 0).unwrap().is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
