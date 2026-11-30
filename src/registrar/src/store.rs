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

//! The registrar's records: registered devices and the NAC groups each has
//! been in, the NAC groups with their issuer keys, and the double-spend
//! challenges on them.

use briolette_proto::briolette::clerk::DoubleSpendChallenge;
use briolette_proto::briolette::registrar::SecurityLevel;
use prost::Message;
use rusqlite::{params, Connection, OptionalExtension};
use std::sync::Mutex;

use crate::server::IssuerKeys;

/// What a device's identity is derived from, weakest first. A device can
/// register once per identity, so the identity is only as strong as it is
/// hard to obtain a new one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityKind {
    /// The hw_id the wallet chose. A wallet can choose another, so this
    /// doesn't stop a device from registering again.
    WalletChosen = 0,
    /// A card's manufacturer-certified attestation key.
    CardAttestationKey = 1,
}

/// A device's identity: its kind, and the bytes that identify it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceIdentity {
    pub kind: IdentityKind,
    pub id: Vec<u8>,
}

/// A registered device.
#[derive(Debug, Clone, PartialEq)]
pub struct Device {
    /// The TTC public key and the credential issued for it (not randomized).
    pub ttc_public_key: Vec<u8>,
    pub ttc_credential: Vec<u8>,
    /// Whether it was identified as a double spender.
    pub evicted: bool,
    /// The NAC groups it has been in, oldest first. The last is its current
    /// group.
    pub nac_groups: Vec<Vec<u8>>,
}

/// A NAC group, with its security level.
#[derive(Debug, Clone, PartialEq)]
pub struct NacGroup {
    pub keys: IssuerKeys,
    pub level: SecurityLevel,
    pub open: bool,
}

#[derive(Debug)]
pub struct Store {
    conn: Mutex<Connection>,
}

impl Default for Store {
    fn default() -> Self {
        Store::open(":memory:").expect("in-memory registrar store")
    }
}

impl Store {
    /// Opens the store at `path` (":memory:" for one in memory). It holds NAC
    /// issuer secret keys, so a file is readable by its owner only.
    pub fn open(path: &str) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        #[cfg(unix)]
        if path != ":memory:" {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS devices (
                 identity_kind INTEGER NOT NULL,
                 identity BLOB NOT NULL,
                 ttc_public_key BLOB NOT NULL,
                 ttc_credential BLOB NOT NULL,
                 evicted INTEGER NOT NULL DEFAULT 0,
                 registered_on INTEGER NOT NULL,
                 PRIMARY KEY (identity_kind, identity));
             CREATE TABLE IF NOT EXISTS device_groups (
                 identity_kind INTEGER NOT NULL,
                 identity BLOB NOT NULL,
                 nac_group BLOB NOT NULL,
                 joined_on INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS nac_groups (
                 group_public_key BLOB NOT NULL,
                 secret_key BLOB NOT NULL,
                 level INTEGER NOT NULL,
                 opened_on INTEGER NOT NULL,
                 closed_on INTEGER,
                 PRIMARY KEY (level, group_public_key));
             CREATE TABLE IF NOT EXISTS challenges (
                 basename BLOB PRIMARY KEY,
                 nac_group BLOB NOT NULL,
                 challenge BLOB NOT NULL,
                 recorded_on INTEGER NOT NULL);",
        )?;
        Ok(Store {
            conn: Mutex::new(conn),
        })
    }

    pub fn device(&self, identity: &DeviceIdentity) -> rusqlite::Result<Option<Device>> {
        let conn = self.conn.lock().unwrap();
        let device = conn
            .query_row(
                "SELECT ttc_public_key, ttc_credential, evicted FROM devices
                 WHERE identity_kind = ?1 AND identity = ?2",
                params![identity.kind as i64, identity.id],
                |row| {
                    Ok(Device {
                        ttc_public_key: row.get(0)?,
                        ttc_credential: row.get(1)?,
                        evicted: row.get::<_, i64>(2)? != 0,
                        nac_groups: vec![],
                    })
                },
            )
            .optional()?;
        let Some(mut device) = device else {
            return Ok(None);
        };
        let mut stmt = conn.prepare(
            "SELECT nac_group FROM device_groups
             WHERE identity_kind = ?1 AND identity = ?2 ORDER BY rowid",
        )?;
        device.nac_groups = stmt
            .query_map(params![identity.kind as i64, identity.id], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Some(device))
    }

    /// Records a new device in `nac_group`. Returns false if the identity is
    /// already registered.
    pub fn add_device(
        &self,
        identity: &DeviceIdentity,
        ttc_public_key: &[u8],
        ttc_credential: &[u8],
        nac_group: &[u8],
        now: u64,
    ) -> rusqlite::Result<bool> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let added = tx.execute(
            "INSERT OR IGNORE INTO devices
             (identity_kind, identity, ttc_public_key, ttc_credential, registered_on)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![identity.kind as i64, identity.id, ttc_public_key, ttc_credential, now],
        )?;
        if added == 0 {
            return Ok(false);
        }
        tx.execute(
            "INSERT INTO device_groups (identity_kind, identity, nac_group, joined_on)
             VALUES (?1, ?2, ?3, ?4)",
            params![identity.kind as i64, identity.id, nac_group, now],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Records that the device moved to `nac_group`.
    pub fn join_group(
        &self,
        identity: &DeviceIdentity,
        nac_group: &[u8],
        now: u64,
    ) -> rusqlite::Result<()> {
        self.conn.lock().unwrap().execute(
            "INSERT INTO device_groups (identity_kind, identity, nac_group, joined_on)
             VALUES (?1, ?2, ?3, ?4)",
            params![identity.kind as i64, identity.id, nac_group, now],
        )?;
        Ok(())
    }

    pub fn evict(&self, identity: &DeviceIdentity) -> rusqlite::Result<()> {
        self.conn.lock().unwrap().execute(
            "UPDATE devices SET evicted = 1 WHERE identity_kind = ?1 AND identity = ?2",
            params![identity.kind as i64, identity.id],
        )?;
        Ok(())
    }

    /// The open NAC group for `level`, opening `seed` as it if there is
    /// none yet.
    pub fn open_group_or_seed(
        &self,
        level: SecurityLevel,
        seed: &IssuerKeys,
        now: u64,
    ) -> rusqlite::Result<IssuerKeys> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO nac_groups (group_public_key, secret_key, level, opened_on)
             SELECT ?1, ?2, ?3, ?4 WHERE NOT EXISTS
                 (SELECT 1 FROM nac_groups WHERE level = ?3 AND closed_on IS NULL)",
            params![seed.group_public_key, seed.secret_key, level as i64, now],
        )?;
        conn.query_row(
            "SELECT secret_key, group_public_key FROM nac_groups
             WHERE level = ?1 AND closed_on IS NULL",
            params![level as i64],
            |row| {
                Ok(IssuerKeys {
                    secret_key: row.get(0)?,
                    group_public_key: row.get(1)?,
                })
            },
        )
    }

    /// Makes `keys` the open NAC group for `level`, closing the one open
    /// before it, if any.
    pub fn open_new_group(
        &self,
        level: SecurityLevel,
        keys: &IssuerKeys,
        now: u64,
    ) -> rusqlite::Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE nac_groups SET closed_on = ?2 WHERE level = ?1 AND closed_on IS NULL",
            params![level as i64, now],
        )?;
        tx.execute(
            "INSERT INTO nac_groups (group_public_key, secret_key, level, opened_on)
             VALUES (?1, ?2, ?3, ?4)",
            params![keys.group_public_key, keys.secret_key, level as i64, now],
        )?;
        tx.commit()
    }

    /// The NAC groups with this public key, one per security level it
    /// served.
    pub fn groups(&self, group_public_key: &[u8]) -> rusqlite::Result<Vec<NacGroup>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT secret_key, level, closed_on IS NULL FROM nac_groups
             WHERE group_public_key = ?1",
        )?;
        let groups = stmt
            .query_map(params![group_public_key], |row| {
                Ok(NacGroup {
                    keys: IssuerKeys {
                        secret_key: row.get(0)?,
                        group_public_key: group_public_key.to_vec(),
                    },
                    level: SecurityLevel::try_from(row.get::<_, i32>(1)?)
                        .unwrap_or(SecurityLevel::Low),
                    open: row.get(2)?,
                })
            })?
            .collect();
        groups
    }

    pub fn has_challenge(&self, basename: &[u8]) -> rusqlite::Result<bool> {
        self.conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT 1 FROM challenges WHERE basename = ?1",
                params![basename],
                |_| Ok(()),
            )
            .optional()
            .map(|found| found.is_some())
    }

    pub fn add_challenge(&self, challenge: &DoubleSpendChallenge, now: u64) -> rusqlite::Result<()> {
        self.conn.lock().unwrap().execute(
            "INSERT OR IGNORE INTO challenges (basename, nac_group, challenge, recorded_on)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                challenge.basename,
                challenge.nac_group_public_key,
                challenge.encode_to_vec(),
                now
            ],
        )?;
        Ok(())
    }

    /// The challenges on any of `nac_groups`, in the order they were
    /// recorded.
    pub fn challenges(&self, nac_groups: &[Vec<u8>]) -> rusqlite::Result<Vec<DoubleSpendChallenge>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt =
            conn.prepare("SELECT nac_group, challenge FROM challenges ORDER BY rowid")?;
        let rows: Vec<(Vec<u8>, Vec<u8>)> = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows
            .into_iter()
            .filter(|(group, _)| nac_groups.contains(group))
            .filter_map(|(_, encoded)| DoubleSpendChallenge::decode(encoded.as_slice()).ok())
            .collect())
    }
}
