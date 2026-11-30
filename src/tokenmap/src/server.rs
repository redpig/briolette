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

use briolette_crypto::v0;
use briolette_proto::briolette::token;
use briolette_proto::briolette::token::Token;
use briolette_proto::briolette::tokenmap;
use briolette_proto::briolette::tokenmap::{
    ArchiveReply, ArchiveRequest, RevocationDataReply, RevocationDataRequest, StoreTicketsReply,
    StoreTicketsRequest, UpdateReply, UpdateRequest,
};
use briolette_proto::briolette::{Error as BrioletteError, ErrorCode as BrioletteErrorCode};
use briolette_proto::vec_utils;
use chrono::Utc;
//use deadpool_sqlite::{Config, Pool, Runtime};
use log::*;
use prost::Message;
use rusqlite;
use tokio_rusqlite::Connection;

#[derive(Debug, Clone)]
pub struct BrioletteTokenMap {
    conn: Connection,
}

impl BrioletteTokenMap {
    pub async fn new(db_path: &String) -> Result<Self, Box<dyn std::error::Error>> {
        let conn = Connection::open(db_path).await?;

        conn.call(|conn| {
            let mut stmt = conn.prepare(
                "create table if not exists tokens (
             id blob primary key,
             entry blob not null,
             last_update integer
            )",
            )?;
            stmt.execute([])?;
            let mut stmt = conn.prepare(
                "create table if not exists tickets (
             credential blob primary key,
             signed_ticket blob not null,
             nac_signature blob not null,
             expires_on integer,
             nac_pseudonym blob
            )",
            )?;
            stmt.execute([])?;
            // Databases made before nac_pseudonym or ticket_id existed get the
            // columns added. signed_ticket holds the ticket token.
            for column in ["nac_pseudonym", "ticket_id"] {
                let exists = conn
                    .prepare("SELECT 1 FROM pragma_table_info('tickets') WHERE name = ?1")?
                    .exists([column])?;
                if !exists {
                    conn.execute(&format!("ALTER TABLE tickets ADD COLUMN {column} blob"), [])?;
                }
            }
            let mut stmt = conn.prepare(
                "create index if not exists ticket_ids ON tickets (ticket_id)",
            )?;
            stmt.execute([])?;
            let mut stmt = conn.prepare(
                "create index if not exists ticket_request_signature ON tickets (nac_signature)",
            )?;
            stmt.execute([])?;
            let mut stmt = conn.prepare(
                "create index if not exists ticket_request_pseudonym ON tickets (nac_pseudonym)",
            )?;
            stmt.execute([])?;
            // Revocation data is keyed on token id.
            let mut stmt = conn.prepare(
                "create table if not exists revocation (
             id blob primary key,
             data blob not null,
             created_on integer
            )",
            )?;
            stmt.execute([])?;
            let mut stmt = conn.prepare(
                "create table if not exists revocation_archive (
             id blob primary key,
             data blob not null,
             created_on integer
            )",
            )?;
            stmt.execute([])?;
            Ok::<_, rusqlite::Error>(())
        })
        .await?;
        Ok(Self { conn })
    }

    pub async fn update_impl(
        &self,
        request: &UpdateRequest,
    ) -> Result<UpdateReply, BrioletteError> {
        if request.id.len() == 0 || request.token.is_none() {
            return Err(BrioletteError {
                code: BrioletteErrorCode::InvalidMissingFields.into(),
            });
        }
        let candidate = request.token.clone().unwrap();
        if candidate.effective_amount().is_none() {
            return Err(BrioletteError {
                code: BrioletteErrorCode::InvalidAmountType.into(),
            });
        }
        trace!("Looking up token: {:?}", request.id);
        let maybe_entry: Option<tokenmap::Entry> =
            self.get_tokenmap_entry(request.id.clone()).await?;
        trace!("Entry found: {:?}", maybe_entry);
        if maybe_entry.is_none() {
            self.create_tokenmap_entry(request.id.clone(), candidate)
                .await?;
            trace!("Token inserted!");
            return Ok(UpdateReply {
                created: true,
                abuse_detected: false,
            });
        }
        let now = Utc::now().timestamp() as u64;
        let mut entry = maybe_entry.unwrap();
        // It gets more interesting here:
        // 1. For each token in the entry, check if there is a shared history with the supplied token.
        // 2. If the history overlaps and the token extends it, then replace that token and update the entry.
        // 3. If the history forks and there is no split at the fork, then create a revocation record.
        // 4. If the history forks and both have splits, then check the total to be <= the original value.
        // 5. If the split exceeds the original amount, then create a revocation record for the splitter.
        //
        // ** TokenMap assumes the caller has cryptographically verified the tokens prior to calling! **
        //

        // No update needed.
        if token_is_known(&candidate, &entry.tokens) {
            return Ok(UpdateReply {
                created: false,
                abuse_detected: entry.abuses.len() != 0,
            });
        }
        // Check if the token is an extension, but not a fork.
        if let Some(idx) = token_is_extension(&candidate, &entry.tokens) {
            // Replace the prior view with the updated view.
            entry.tokens[idx] = candidate;
            entry.last_update = now;
            let abuse_detected = entry.abuses.len() != 0;
            self.update_tokenmap_entry(&request.id, entry).await?;
            return Ok(UpdateReply {
                created: false,
                abuse_detected: abuse_detected,
            });
        }
        // Now we check for splits.
        // If the candidate is not an extension, it must not be the first split.
        // It it is legitimate, then it is an unknown second split.
        // TODO: Refactor to use token_get_fork()
        if token_is_second_split(&candidate, &entry.tokens) {
            // Insert the new token history.
            entry.tokens.push(candidate);
            entry.last_update = now;
            let abuse_detected = entry.abuses.len() != 0;
            self.update_tokenmap_entry(&request.id, entry).await?;

            return Ok(UpdateReply {
                created: false,
                abuse_detected: abuse_detected,
            });
        }
        // We're in double spend territory now.
        trace!("double spending detected");
        let Some((token_index, history_index)) = token_get_fork(&candidate, &entry.tokens) else {
            error!("update for {:?} matched no known token history", request.id);
            return Err(BrioletteError {
                code: BrioletteErrorCode::TokenMapFailure.into(),
            });
        };
        let abuse = tokenmap::Abuse {
            discovery_timestamp: now.clone(),
            token_index: token_index as u32,
            history_index: history_index as u32,
            // TODO: we don't capture this state in token_is_second_split().
            abuse_type: tokenmap::AbuseType::DoubleSpend.into(),
        };
        let token_expiry = entry.tokens[0]
            .base
            .as_ref()
            .unwrap()
            .transfer
            .as_ref()
            .unwrap()
            .tags
            .iter()
            .map(|tag| match tag.value {
                Some(token::tag::Value::ValidUntil(ts)) => ts,
                _ => 0,
            })
            .find(|&ts| ts != 0);
        let ds_history = &entry.tokens[token_index].history[history_index];
        let prev_history;
        if history_index == 0 {
            prev_history = entry.tokens[token_index].base.as_ref().unwrap();
        } else {
            prev_history = &entry.tokens[token_index].history[history_index - 1];
        }

        // History entry i is signed by the holder of the ticket named as the
        // recipient of the entry before it (or of the base), so that ticket
        // identifies the double spender. Its stored NAC signature links back
        // to the ticket request.
        let ticket = double_spender_ticket(&candidate, &entry.tokens[token_index], prev_history)
            .ok_or(BrioletteError {
                code: BrioletteErrorCode::InvalidTicketToken.into(),
            })?;
        let ticket_data = ticket.descriptor.as_ref().and_then(|d| d.ticket()).unwrap();
        let holder = ticket.ticket_holder().unwrap();
        let nac_sig = self.get_ticket_signature(holder).await?;
        if nac_sig.is_none() {
            return Err(BrioletteError {
                code: BrioletteErrorCode::TicketSignatureMissing.into(),
            });
        }

        // Revoke the groups of every unexpired ticket from the double
        // spender's linked ticket requests: those with the same NAC
        // pseudonym, or, for a signature without one, the same request.
        // TODO: Revoking all active groups for the NAC group (a class break)
        // is the stronger option.
        let ticket_expiration = ticket.ticket_expires_on().unwrap_or(0);
        let mut groups = self
            .linked_ticket_groups(nac_sig.as_ref().unwrap(), now)
            .await?;
        if !groups.iter().any(|g| g.number == ticket_data.group_number) {
            groups.push(tokenmap::Group {
                number: ticket_data.group_number,
                expiration: ticket_expiration,
            });
        }
        // TODO: Should we not add a new entry if abuses.len() > 0?
        let revocation_data = tokenmap::RevocationData {
            timestamp: now,
            nac: nac_sig,
            ttc: Some(tokenmap::LinkableSignature {
                signature: ds_history.signature.clone(),
                basename: prev_history.signature.clone(),
                group_public_key: vec![], // Add these at start up
            }),
            token_id: request.id.clone(),
            token_expiry: token_expiry.unwrap(),
            groups,
            abuse: tokenmap::AbuseType::DoubleSpend.into(),
            evidence: Some(double_spend_evidence(&candidate, &entry.tokens, history_index)),
        };

        entry.abuses.push(abuse);
        entry.tokens.push(candidate);
        entry.last_update = now;
        let abuse_detected = entry.abuses.len() != 0;
        self.update_tokenmap_entry(&request.id, entry).await?;
        self.insert_revocation_data(&request.id, revocation_data)
            .await?;
        return Ok(UpdateReply {
            created: false,
            abuse_detected: abuse_detected,
        });
    }

    async fn insert_revocation_data(
        &self,
        id: &Vec<u8>,
        data: tokenmap::RevocationData,
    ) -> Result<(), BrioletteError> {
        let key = id.clone();
        trace!("inserting revocation data {:?}...", id);
        Ok(self
            .conn
            .call(move |conn| {
                let mut stmt = conn
                    .prepare("INSERT INTO revocation (id, data, created_on) values (?1, ?2, ?3)")?;
                stmt.execute((key, data.encode_to_vec(), data.timestamp.clone()))?;
                Ok::<_, rusqlite::Error>(())
            })
            .await?)
    }

    async fn insert_archive_data(
        &self,
        id: &Vec<u8>,
        data: tokenmap::RevocationData,
        created_on: u64,
    ) -> Result<(), BrioletteError> {
        let key = id.clone();
        trace!("inserting revocation archive data {:?}...", id);
        Ok(self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare(
                    "INSERT INTO revocation_archive (id, data, created_on) values (?1, ?2, ?3)",
                )?;
                stmt.execute((key, data.encode_to_vec(), created_on))?;
                Ok::<_, rusqlite::Error>(())
            })
            .await?)
    }

    async fn update_tokenmap_entry(
        &self,
        id: &Vec<u8>,
        entry: tokenmap::Entry,
    ) -> Result<(), BrioletteError> {
        let key = id.clone();
        trace!("Updating token {:?}...", id);
        Ok(self
            .conn
            .call(move |conn| {
                let mut stmt =
                    conn.prepare("UPDATE tokens SET entry = ?2, last_update = ?3 where id = ?1")?;
                stmt.execute((key, entry.encode_to_vec(), entry.last_update.clone()))?;
                Ok::<_, rusqlite::Error>(())
            })
            .await?)
    }

    async fn create_tokenmap_entry(&self, id: Vec<u8>, token: Token) -> Result<(), BrioletteError> {
        log::debug!("token does not yet exist: {}", hex::encode(id.clone()));
        // Just add it.
        let now = Utc::now().timestamp() as u64;
        let entry = tokenmap::Entry {
            id: id.clone(),
            tokens: vec![token],
            abuses: vec![],
            last_update: now,
        };
        trace!("Inserting token...");
        Ok(self
            .conn
            .call(move |conn| {
                let mut stmt = conn
                    .prepare("INSERT INTO tokens (id, entry, last_update) values (?1, ?2, ?3)")?;
                stmt.execute((id, entry.clone().encode_to_vec(), entry.last_update.clone()))?;
                Ok::<_, rusqlite::Error>(())
            })
            .await?)
    }

    async fn get_ticket_signature(
        &self,
        credential: &Vec<u8>,
    ) -> Result<Option<tokenmap::LinkableSignature>, BrioletteError> {
        let cred = credential.clone();
        Ok(self
            .conn
            .call(|conn| {
                trace!("Preparing statement...");
                let mut stmt =
                    conn.prepare("SELECT nac_signature FROM tickets WHERE credential = ?")?;
                let mut rows = stmt.query([cred])?;
                if let Some(row) = rows.next()? {
                    trace!("walking the row");
                    let data: Vec<u8> = row.get(0)?;
                    if let Ok(ls) = tokenmap::LinkableSignature::decode(data.as_slice()) {
                        return Ok(Some(ls));
                    }
                }
                return Ok::<_, rusqlite::Error>(None);
            })
            .await?)
    }

    async fn get_tokenmap_entry(
        &self,
        id: Vec<u8>,
    ) -> Result<Option<tokenmap::Entry>, BrioletteError> {
        Ok(self
            .conn
            .call(|conn| {
                trace!("Preparing statement...");
                let mut stmt = conn.prepare("SELECT * FROM tokens WHERE id = ?")?;
                trace!("Checking existence...");
                if let Ok(exists) = stmt.exists([id.clone()]) {
                    if exists == false {
                        trace!("select returned empty!");
                        return Ok::<_, rusqlite::Error>(None);
                    }
                }
                let mut rows = stmt.query([id])?;
                if let Some(row) = rows.next()? {
                    trace!("walking the row");
                    let data: Vec<u8> = row.get(1)?;
                    if let Ok(entry) = tokenmap::Entry::decode(data.as_slice()) {
                        return Ok(Some(entry));
                    }
                }
                Ok::<_, rusqlite::Error>(None)
            })
            .await?)
    }

    /// Stores an issued ticket token by its holder's credential, with the
    /// NAC signature of the request it was issued for. A ticket already
    /// stored for another holder was issued twice by its treasury.
    async fn insert_ticket(
        &self,
        ticket: &Token,
        nac_signature: tokenmap::LinkableSignature,
    ) -> Result<(), BrioletteError> {
        let invalid = BrioletteError {
            code: BrioletteErrorCode::InvalidTicketToken.into(),
        };
        let key = ticket.ticket_holder().ok_or(invalid.clone())?.clone();
        let id = ticket.id().ok_or(invalid)?;
        let expiration = ticket.ticket_expires_on().unwrap_or(0);
        let data = ticket.encode_to_vec();
        trace!("inserting ticket {}...", hex::encode(&key));
        // The pseudonym links the ticket requests a NAC member made with the
        // same basename.
        let pseudonym = v0::pseudonym(&nac_signature.signature);
        let issued_twice = self
            .conn
            .call(move |conn| {
                let issued_twice = conn
                    .prepare("SELECT 1 FROM tickets WHERE ticket_id = ?1 AND credential != ?2")?
                    .exists((&id, &key))?;
                if !issued_twice {
                    let mut stmt = conn
                        .prepare("INSERT INTO tickets (credential, signed_ticket, nac_signature, expires_on, nac_pseudonym, ticket_id) values (?1, ?2, ?3, ?4, ?5, ?6)")?;
                    stmt.execute((key, data, nac_signature.encode_to_vec(), expiration, pseudonym, id))?;
                }
                Ok::<_, rusqlite::Error>(issued_twice)
            })
            .await?;
        if issued_twice {
            error!("a ticket was issued to two holders");
            return Err(BrioletteError {
                code: BrioletteErrorCode::TicketIssuedTwice.into(),
            });
        }
        Ok(())
    }

    /// The groups of the unexpired tickets requested with `nac`'s pseudonym
    /// (or, without one, in the same request), each with its latest
    /// expiration, ordered by group.
    async fn linked_ticket_groups(
        &self,
        nac: &tokenmap::LinkableSignature,
        now: u64,
    ) -> Result<Vec<tokenmap::Group>, BrioletteError> {
        let (query, key) = match v0::pseudonym(&nac.signature) {
            Some(k) => (
                "SELECT signed_ticket, expires_on FROM tickets WHERE nac_pseudonym = ?1 AND expires_on > ?2",
                k,
            ),
            None => (
                "SELECT signed_ticket, expires_on FROM tickets WHERE nac_signature = ?1 AND expires_on > ?2",
                nac.encode_to_vec(),
            ),
        };
        let rows: Vec<(Vec<u8>, u64)> = self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare(query)?;
                let rows = stmt
                    .query_map((key, now), |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok::<_, rusqlite::Error>(rows)
            })
            .await?;
        let mut groups = std::collections::BTreeMap::<u32, u64>::new();
        for (ticket, expires_on) in rows {
            let Some(group_number) = Token::decode(ticket.as_slice())
                .ok()
                .and_then(|t| t.descriptor)
                .and_then(|d| d.ticket().map(|t| t.group_number))
            else {
                continue;
            };
            let expiration = groups.entry(group_number).or_insert(0);
            *expiration = (*expiration).max(expires_on);
        }
        Ok(groups
            .into_iter()
            .map(|(number, expiration)| tokenmap::Group { number, expiration })
            .collect())
    }

    async fn get_revocation_data(
        &self,
        id: &Vec<u8>,
    ) -> Result<Vec<tokenmap::RevocationDataEntry>, BrioletteError> {
        let key = id.clone();
        Ok(self
            .conn
            .call(|conn| {
                trace!("Preparing statement...");
                let mut stmt = conn.prepare("SELECT * FROM revocation where id = ?")?;
                let mut rows = stmt.query([key])?;
                let mut entries: Vec<tokenmap::RevocationDataEntry> = vec![];
                if let Some(row) = rows.next()? {
                    let id: Vec<u8> = row.get(0)?;
                    let rd: Vec<u8> = row.get(1)?;
                    let created_on = row.get(2)?;
                    if let Ok(data) = tokenmap::RevocationData::decode(rd.as_slice()) {
                        entries.push(tokenmap::RevocationDataEntry {
                            id,
                            data: Some(data),
                            created_on,
                        });
                    }
                }
                return Ok::<_, rusqlite::Error>(entries);
            })
            .await?)
    }

    async fn get_all_revocation_data(
        &self,
    ) -> Result<Vec<tokenmap::RevocationDataEntry>, BrioletteError> {
        Ok(self
            .conn
            .call(|conn| {
                trace!("Preparing statement...");
                let mut stmt = conn.prepare("SELECT * FROM revocation")?;
                let mut rows = stmt.query([])?;
                let mut entries: Vec<tokenmap::RevocationDataEntry> = vec![];
                while let Some(row) = rows.next()? {
                    let id: Vec<u8> = row.get(0)?;
                    let rd: Vec<u8> = row.get(1)?;
                    let created_on = row.get(2)?;
                    if let Ok(data) = tokenmap::RevocationData::decode(rd.as_slice()) {
                        entries.push(tokenmap::RevocationDataEntry {
                            id,
                            data: Some(data),
                            created_on,
                        });
                    }
                }
                return Ok::<_, rusqlite::Error>(entries);
            })
            .await?)
    }

    pub async fn store_tickets_impl(
        &self,
        request: &StoreTicketsRequest,
    ) -> Result<StoreTicketsReply, BrioletteError> {
        if request.tickets.len() == 0 || request.nac.is_none() {
            return Err(BrioletteError {
                code: BrioletteErrorCode::InvalidMissingFields.into(),
            });
        }
        let nac = request.nac.clone().unwrap();
        if nac.signature.len() == 0 {
            return Err(BrioletteError {
                code: BrioletteErrorCode::InvalidMissingFields.into(),
            });
        }
        for ticket in request.tickets.iter() {
            self.insert_ticket(ticket, nac.clone()).await?;
        }
        // For now, we don't store the full linkable signature
        return Ok(StoreTicketsReply {});
    }

    pub async fn revocation_data_impl(
        &self,
        request: &RevocationDataRequest,
    ) -> Result<RevocationDataReply, BrioletteError> {
        if request.select.is_none() {
            return Err(BrioletteError {
                code: BrioletteErrorCode::InvalidMissingFields.into(),
            });
        }
        match request.select.as_ref().unwrap() {
            tokenmap::revocation_data_request::Select::Id(id) => {
                if id.len() == 0 {
                    return Err(BrioletteError {
                        code: BrioletteErrorCode::InvalidMissingFields.into(),
                    });
                }
                let rde = self.get_revocation_data(id).await?;
                return Ok(RevocationDataReply { entries: rde });
            }
            tokenmap::revocation_data_request::Select::Group(sg) => {
                if *sg != tokenmap::SelectGroup::All.into() {
                    return Err(BrioletteError {
                        code: BrioletteErrorCode::InvalidMissingFields.into(),
                    });
                }
                let rde = self.get_all_revocation_data().await?;
                return Ok(RevocationDataReply { entries: rde });
            }
        }
    }

    pub async fn archive_impl(
        &self,
        request: &ArchiveRequest,
    ) -> Result<ArchiveReply, BrioletteError> {
        if request.id.len() == 0 {
            return Err(BrioletteError {
                code: BrioletteErrorCode::InvalidMissingFields.into(),
            });
        }
        let rde = self.get_revocation_data(&request.id).await?;
        if rde.len() == 0 {
            return Err(BrioletteError {
                code: BrioletteErrorCode::RevocationNotFound.into(),
            });
        }
        // Let's add it to the archive, then delete it from revocation.
        self.insert_archive_data(&request.id, rde[0].data.clone().unwrap(), rde[0].created_on)
            .await?;
        return Ok(ArchiveReply {});
    }
}

/// The evidence for a double spend of `candidate` at `history_index`: the
/// transfers that conflict there (the candidate's, plus up to two other
/// branches the stored tokens took from the same state) and, for two splits,
/// the token up to them.
fn double_spend_evidence(
    candidate: &Token,
    tokens: &[Token],
    history_index: usize,
) -> token::DoubleSpendEvidence {
    let previous = if history_index == 0 {
        candidate.base.clone().unwrap_or_default()
    } else {
        candidate.history[history_index - 1].clone()
    };
    let spent = &candidate.history[history_index];
    let mut conflicting: Vec<token::History> = vec![];
    for token in tokens.iter().filter(|t| t.history.len() > history_index) {
        let shares_prefix = token.history[..history_index]
            .iter()
            .zip(&candidate.history[..history_index])
            .all(|(k, u)| vec_utils::vec_equal(&k.signature, &u.signature));
        let entry = &token.history[history_index];
        if shares_prefix
            && !vec_utils::vec_equal(&entry.signature, &spent.signature)
            && !conflicting.iter().any(|c| vec_utils::vec_equal(&c.signature, &entry.signature))
        {
            conflicting.push(entry.clone());
        }
    }
    conflicting.truncate(2);
    conflicting.push(spent.clone());
    let two_splits =
        conflicting.len() == 2 && conflicting.iter().all(|c| get_split_amount(&c.transfer).is_some());
    let prefix = two_splits.then(|| Token {
        linked: candidate.linked.clone(),
        descriptor: candidate.descriptor.clone(),
        base: candidate.base.clone(),
        history: candidate.history[..history_index].to_vec(),
    });
    let ticket = previous
        .transfer
        .as_ref()
        .and_then(|t| t.recipient_ticket())
        .and_then(|id| candidate.linked_token(id))
        .cloned();
    token::DoubleSpendEvidence {
        ticket,
        basename: previous.signature,
        conflicting,
        prefix,
    }
}

/// The ticket token that `previous` (the entry before a double-spent one)
/// moved the coin to, from either history's linked tokens.
fn double_spender_ticket<'a>(
    candidate: &'a Token,
    known: &'a Token,
    previous: &token::History,
) -> Option<&'a Token> {
    let id = previous.transfer.as_ref()?.recipient_ticket()?;
    candidate
        .linked_token(id)
        .or_else(|| known.linked_token(id))
        .filter(|t| t.ticket_holder().is_some())
}

fn get_split_amount(maybe_transfer: &Option<token::Transfer>) -> Option<token::Amount> {
    maybe_transfer.as_ref()?.split_amount()
}

fn token_is_known(candidate: &Token, tokens: &Vec<Token>) -> bool {
    for token in tokens.iter() {
        // Only looking for <= fully self contained entries.
        if candidate.history.len() > token.history.len() {
            continue;
        }
        // Skip the base since we index on its signature.
        // If the candidate has a shorter history, a call to update doesn't mean something bad has happened.
        let differences = token
            .history
            .iter()
            .zip(&candidate.history)
            .find(|&(known, unknown)| {
                vec_utils::vec_equal(&known.signature, &unknown.signature) == false
            });
        if differences.is_some() {
            // Keep checking because we could have multi-history due to splits.
            // The fallthrough failure should catch a no-match scenario.
            continue;
        }
        return true;
    }
    return false;
}

fn token_is_extension(candidate: &Token, tokens: &Vec<Token>) -> Option<usize> {
    if candidate.effective_amount().is_none() {
        return None;
    }
    for (index, token) in tokens.iter().enumerate() {
        // Only looking for extensions of history.
        if candidate.history.len() <= token.history.len() {
            continue;
        }
        // Skip the base since we index on its signature.
        // If the candidate has a shorter history, a call to update doesn't mean something bad has happened.
        let differences = token
            .history
            .iter()
            .zip(&candidate.history)
            .find(|&(known, unknown)| {
                vec_utils::vec_equal(&known.signature, &unknown.signature) == false
            });
        if differences.is_some() {
            // Keep checking because we could have multi-history due to splits.
            // The fallthrough failure should catch a no-match scenario.
            continue;
        }
        return Some(index);
    }
    return None;
}

fn token_get_fork(candidate: &Token, tokens: &Vec<Token>) -> Option<(usize, usize)> {
    let mut best_fork: Option<(usize, usize)> = None;
    for (index, token) in tokens.iter().enumerate() {
        let pos = token
            .history
            .iter()
            .zip(&candidate.history)
            .position(|(known, unknown)| {
                vec_utils::vec_equal(&known.signature, &unknown.signature) == false
            });
        if let Some(p) = pos {
            if best_fork.map_or(true, |(_, best_pos)| p > best_pos) {
                best_fork = Some((index, p));
            }
        }
    }
    return best_fork;
}

fn token_is_second_split(candidate: &Token, tokens: &Vec<Token>) -> bool {
    if candidate.effective_amount().is_none() {
        return false;
    }
    let Some((fork_token_idx, fork_pos)) = token_get_fork(candidate, tokens) else {
        return false;
    };
    let known_fork_sig = &tokens[fork_token_idx].history[fork_pos].signature;
    // Ensure no other stored token sharing the prefix `0..fork_pos` already
    // took a different branch at `fork_pos` (which would make `candidate` a
    // third split at the same fork point).
    for token in tokens.iter() {
        if token.history.len() <= fork_pos {
            continue;
        }
        let shares_prefix = token
            .history
            .iter()
            .take(fork_pos)
            .zip(candidate.history.iter().take(fork_pos))
            .all(|(k, u)| vec_utils::vec_equal(&k.signature, &u.signature));
        if shares_prefix
            && !vec_utils::vec_equal(&token.history[fork_pos].signature, known_fork_sig)
        {
            trace!("fork point already has two split branches");
            return false;
        }
    }

    let known = &tokens[fork_token_idx].history[fork_pos];
    let unknown = &candidate.history[fork_pos];
    trace!("forked history detected");
    // Both diverging entries at the fork point must carry valid SplitValue tags
    // that sum to the effective token amount immediately prior to the fork.
    if let (Some(known_amount), Some(unknown_amount), Some(parent_total)) = (
        get_split_amount(&known.transfer),
        get_split_amount(&unknown.transfer),
        candidate.effective_amount_at(fork_pos),
    ) {
        if known_amount.code != unknown_amount.code || known_amount.code != parent_total.code {
            return false;
        }
        if let Ok(total) = known_amount + unknown_amount {
            if total == parent_total {
                return true;
            }
        }
        trace!("splits do not add up!");
    }
    return false;
}

#[cfg(test)]
mod tests {
    use super::*;
    use briolette_proto::briolette::token::{
        tag, Amount, AmountType, Descriptor, History, Tag, TicketData,
        Transfer,
    };

    fn make_token(whole: i32, steps: Vec<(&[u8], Option<Amount>)>) -> Token {
        let mut history = Vec::new();
        for (sig, split) in steps {
            let tags = match split {
                Some(amount) => vec![Tag {
                    value: Some(tag::Value::SplitValue(amount)),
                }],
                None => vec![],
            };
            history.push(History {
                transfer: Some(Transfer {
                    to: None,
                    tags,
                    previous_signature: vec![],
                }),
                signature: sig.to_vec(),
            });
        }
        Token {
            linked: vec![],
            descriptor: Some(Descriptor::for_value(Amount {
                whole,
                fractional: 0,
                code: AmountType::TestToken as i32,
            })),
            base: None,
            history,
        }
    }

    fn amt(whole: i32, fractional: i32) -> Amount {
        Amount {
            whole,
            fractional,
            code: AmountType::TestToken as i32,
        }
    }

    #[test]
    fn token_is_known_ok() {
        assert_eq!(4, 4);
    }

    #[test]
    fn effective_amount_and_extension_bounds() {
        let base = make_token(1, vec![]);
        assert_eq!(base.effective_amount(), Some(amt(1, 0)));

        // Valid split (1, 0) followed by a regular transfer keeps effective value 0 on the 0-branch.
        let split_zero_then_tx =
            make_token(1, vec![(b"sig-b1", Some(amt(0, 0))), (b"sig-b2", None)]);
        assert_eq!(split_zero_then_tx.effective_amount(), Some(amt(0, 0)));
        assert_eq!(
            token_is_extension(&split_zero_then_tx, &vec![base.clone()]),
            Some(0)
        );

        // Over-split (2 > 1) is rejected by effective_amount and token_is_extension.
        let over_split = make_token(1, vec![(b"sig-over", Some(amt(2, 0)))]);
        assert_eq!(over_split.effective_amount(), None);
        assert_eq!(token_is_extension(&over_split, &vec![base.clone()]), None);

        // Negative split is rejected.
        let neg_split = make_token(1, vec![(b"sig-neg", Some(amt(-1, 0)))]);
        assert_eq!(neg_split.effective_amount(), None);
        assert_eq!(token_is_extension(&neg_split, &vec![base.clone()]), None);

        // Increasing value after a smaller split (1 -> 0 -> 1) is rejected.
        let rebound_split = make_token(
            1,
            vec![
                (b"sig-s1", Some(amt(0, 0))),
                (b"sig-s2", Some(amt(1, 0))),
            ],
        );
        assert_eq!(rebound_split.effective_amount(), None);
    }

    #[test]
    fn second_split_enforces_sum_and_two_way_limit() {
        let split_a = make_token(1, vec![(b"sig-a", Some(amt(1, 0)))]);
        let split_b = make_token(1, vec![(b"sig-b", Some(amt(0, 0)))]);
        let split_c = make_token(1, vec![(b"sig-c", Some(amt(0, 0)))]);
        let split_bad = make_token(1, vec![(b"sig-bad", Some(amt(1, 0)))]);

        // Complementary (1, 0) + (0, 0) is accepted as second split.
        assert_eq!(
            token_is_second_split(&split_b, &vec![split_a.clone()]),
            true
        );
        // Non-summing (1, 0) + (1, 0) on a 1-unit token is rejected.
        assert_eq!(
            token_is_second_split(&split_bad, &vec![split_a.clone()]),
            false
        );
        // Third split branch at the same fork node is rejected.
        assert_eq!(
            token_is_second_split(&split_c, &vec![split_a.clone(), split_b.clone()]),
            false
        );

        // Fractional complementary split (500000 + 500000 micros == 1) is accepted.
        let half_a = make_token(1, vec![(b"sig-ha", Some(amt(0, 500_000)))]);
        let half_b = make_token(1, vec![(b"sig-hb", Some(amt(0, 500_000)))]);
        let half_c = make_token(1, vec![(b"sig-hc", Some(amt(0, 500_000)))]);
        assert_eq!(token_is_second_split(&half_b, &vec![half_a.clone()]), true);
        assert_eq!(token_is_second_split(&half_c, &vec![half_a, half_b]), false);

        // Nested sub-split must sum to the parent split value (6), not descriptor value (10).
        let sub_a1 = make_token(
            10,
            vec![
                (b"sig-root-a", Some(amt(6, 0))),
                (b"sig-sub-1", Some(amt(4, 0))),
            ],
        );
        let sub_a2_valid = make_token(
            10,
            vec![
                (b"sig-root-a", Some(amt(6, 0))),
                (b"sig-sub-2", Some(amt(2, 0))),
            ],
        );
        let sub_a2_inflated = make_token(
            10,
            vec![
                (b"sig-root-a", Some(amt(6, 0))),
                (b"sig-sub-3", Some(amt(6, 0))),
            ],
        );
        assert_eq!(
            token_is_second_split(&sub_a2_valid, &vec![sub_a1.clone()]),
            true
        );
        assert_eq!(
            token_is_second_split(&sub_a2_inflated, &vec![sub_a1]),
            false
        );
    }

    /// A ticket token issued to `credential`. The tokenmap doesn't check
    /// signatures, so these are placeholders, unique per credential.
    fn signed_ticket(credential: &[u8], group_number: u32) -> Token {
        let ticket = TicketData {
            group_number,
            lifetime: 1,
            created_on: 1_000,
            nonce: vec![],
        };
        Token {
            descriptor: Some(Descriptor {
                version: 0,
                kind: Some(token::descriptor::Kind::Ticket(ticket)),
            }),
            base: Some(History {
                transfer: Some(Transfer::to_credential(b"treasury".to_vec(), vec![])),
                signature: [b"minted for ".as_slice(), credential].concat(),
            }),
            history: vec![History {
                transfer: Some(Transfer::to_credential(credential.to_vec(), vec![])),
                signature: b"issued".to_vec(),
            }],
            linked: vec![],
        }
    }

    fn transfer_to(signature: &[u8], recipient: &Token, tags: Vec<Tag>) -> History {
        History {
            transfer: Some(Transfer::to_ticket(recipient.id().unwrap(), tags)),
            signature: signature.to_vec(),
        }
    }

    #[tokio::test]
    async fn a_ticket_issued_to_two_holders_is_refused() {
        let tokenmap = BrioletteTokenMap::new(&":memory:".to_string())
            .await
            .expect("in-memory tokenmap");
        let store = |ticket: Token| StoreTicketsRequest {
            tickets: vec![ticket],
            nac: Some(tokenmap::LinkableSignature {
                signature: b"nac".to_vec(),
                basename: vec![],
                group_public_key: vec![],
            }),
        };
        let ticket = signed_ticket(b"cred-first", 3);
        tokenmap.store_tickets_impl(&store(ticket.clone())).await.expect("first issue");
        // The same minted ticket, issued again to another credential.
        let mut again = ticket.clone();
        again.history[0].transfer = Some(Transfer::to_credential(b"cred-second".to_vec(), vec![]));
        assert_eq!(again.id(), ticket.id());
        let err = tokenmap.store_tickets_impl(&store(again)).await.unwrap_err();
        assert_eq!(err.code, BrioletteErrorCode::TicketIssuedTwice as i32);
        // A different ticket for another holder is fine.
        tokenmap
            .store_tickets_impl(&store(signed_ticket(b"cred-second", 3)))
            .await
            .expect("another ticket");
    }

    #[tokio::test]
    async fn double_spend_revokes_the_double_spender() {
        let tokenmap = BrioletteTokenMap::new(&":memory:".to_string())
            .await
            .expect("in-memory tokenmap");
        let spender = signed_ticket(b"cred-spender", 7);
        let payee_a = signed_ticket(b"cred-payee-a", 11);
        let payee_b = signed_ticket(b"cred-payee-b", 13);
        // Each holder requested its ticket with a different NAC signature.
        for (ticket, nac) in [
            (&spender, b"nac-spender".to_vec()),
            (&payee_a, b"nac-payee-a".to_vec()),
            (&payee_b, b"nac-payee-b".to_vec()),
        ] {
            tokenmap
                .store_tickets_impl(&StoreTicketsRequest {
                    tickets: vec![ticket.clone()],
                    nac: Some(tokenmap::LinkableSignature {
                        signature: nac,
                        basename: vec![],
                        group_public_key: vec![],
                    }),
                })
                .await
                .expect("store tickets");
        }

        // The mint issues the token to the spender, who then pays both A and B with it.
        let base = transfer_to(
            b"sig-base",
            &spender,
            vec![Tag {
                value: Some(tag::Value::ValidUntil(9_999_999_999)),
            }],
        );
        let paid_to = |signature: &[u8], payee: &Token| Token {
            linked: vec![spender.clone(), payee.clone()],
            descriptor: Some(Descriptor::for_value(amt(1, 0))),
            base: Some(base.clone()),
            history: vec![transfer_to(signature, payee, vec![])],
        };
        let id = b"sig-base".to_vec();
        let first = tokenmap
            .update_impl(&UpdateRequest {
                id: id.clone(),
                token: Some(paid_to(b"sig-spender-to-a", &payee_a)),
            })
            .await
            .expect("first spend");
        assert!(first.created);
        let second = tokenmap
            .update_impl(&UpdateRequest {
                id: id.clone(),
                token: Some(paid_to(b"sig-spender-to-b", &payee_b)),
            })
            .await
            .expect("second spend");
        assert!(second.abuse_detected);

        let reply = tokenmap
            .revocation_data_impl(&RevocationDataRequest {
                select: Some(tokenmap::revocation_data_request::Select::Id(id.clone())),
            })
            .await
            .expect("revocation data");
        assert_eq!(reply.entries.len(), 1);
        let data = reply.entries[0].data.clone().expect("revocation data");
        // The revocation must name the spender, not either payee.
        assert_eq!(data.nac.expect("nac").signature, b"nac-spender".to_vec());
        assert_eq!(data.groups.len(), 1);
        assert_eq!(data.groups[0].number, 7);
        assert_eq!(data.groups[0].expiration, spender.ticket_expires_on().unwrap());
        let ttc = data.ttc.expect("ttc");
        assert_eq!(ttc.basename, b"sig-base".to_vec());
        assert_eq!(ttc.signature, b"sig-spender-to-a".to_vec());
        // The evidence holds both payments under the spender's ticket.
        let evidence = data.evidence.expect("evidence");
        assert_eq!(evidence.ticket, Some(spender));
        assert_eq!(evidence.basename, b"sig-base".to_vec());
        let signatures: Vec<_> = evidence.conflicting.iter().map(|h| h.signature.clone()).collect();
        assert_eq!(signatures, vec![b"sig-spender-to-a".to_vec(), b"sig-spender-to-b".to_vec()]);
        assert_eq!(evidence.prefix, None);
    }

    #[test]
    fn double_spend_evidence_holds_the_conflicting_branches() {
        let signatures = |e: &token::DoubleSpendEvidence| -> Vec<Vec<u8>> {
            e.conflicting.iter().map(|h| h.signature.clone()).collect()
        };
        let branch = |sig: &[u8], split| make_token(4, vec![(b"sig-1", None), (sig, split)]);
        // Two splits that don't add up: the prefix gives the value they split.
        let a = branch(b"sig-a", Some(amt(4, 0)));
        let b = branch(b"sig-b", Some(amt(4, 0)));
        let evidence = double_spend_evidence(&b, &[a.clone()], 1);
        assert_eq!(signatures(&evidence), vec![b"sig-a".to_vec(), b"sig-b".to_vec()]);
        assert_eq!(evidence.basename, b"sig-1".to_vec());
        let prefix = evidence.prefix.expect("prefix");
        assert_eq!(prefix.history, a.history[..1].to_vec());
        assert_eq!(prefix.descriptor, a.descriptor);
        // A third branch: three transfers, no prefix needed.
        let c = branch(b"sig-c", Some(amt(1, 0)));
        let evidence = double_spend_evidence(&c, &[a.clone(), b.clone()], 1);
        assert_eq!(
            signatures(&evidence),
            vec![b"sig-a".to_vec(), b"sig-b".to_vec(), b"sig-c".to_vec()]
        );
        assert_eq!(evidence.prefix, None);
        // Stored tokens that left the state on another branch, or are the
        // candidate's own, aren't conflicting transfers.
        let elsewhere = make_token(4, vec![(b"sig-0", None), (b"sig-x", None)]);
        let evidence = double_spend_evidence(&c, &[elsewhere, c.clone(), a], 1);
        assert_eq!(signatures(&evidence), vec![b"sig-a".to_vec(), b"sig-c".to_vec()]);
    }

    #[tokio::test]
    async fn double_spend_later_in_history_revokes_the_double_spender() {
        let tokenmap = BrioletteTokenMap::new(&":memory:".to_string())
            .await
            .expect("in-memory tokenmap");
        let holder = signed_ticket(b"cred-holder", 3);
        let spender = signed_ticket(b"cred-spender", 7);
        let payee_a = signed_ticket(b"cred-payee-a", 11);
        let payee_b = signed_ticket(b"cred-payee-b", 13);
        for (ticket, nac) in [
            (&holder, b"nac-holder".to_vec()),
            (&spender, b"nac-spender".to_vec()),
            (&payee_a, b"nac-payee-a".to_vec()),
            (&payee_b, b"nac-payee-b".to_vec()),
        ] {
            tokenmap
                .store_tickets_impl(&StoreTicketsRequest {
                    tickets: vec![ticket.clone()],
                    nac: Some(tokenmap::LinkableSignature {
                        signature: nac,
                        basename: vec![],
                        group_public_key: vec![],
                    }),
                })
                .await
                .expect("store tickets");
        }

        // The holder pays the spender, who then pays both A and B.
        let base = transfer_to(
            b"sig-base",
            &holder,
            vec![Tag {
                value: Some(tag::Value::ValidUntil(9_999_999_999)),
            }],
        );
        let to_spender = transfer_to(b"sig-holder-to-spender", &spender, vec![]);
        let paid_to = |signature: &[u8], payee: &Token| Token {
            linked: vec![holder.clone(), spender.clone(), payee.clone()],
            descriptor: Some(Descriptor::for_value(amt(1, 0))),
            base: Some(base.clone()),
            history: vec![to_spender.clone(), transfer_to(signature, payee, vec![])],
        };
        let id = b"sig-base".to_vec();
        for (signature, payee) in [(b"sig-spender-to-a", &payee_a), (b"sig-spender-to-b", &payee_b)] {
            tokenmap
                .update_impl(&UpdateRequest {
                    id: id.clone(),
                    token: Some(paid_to(signature, payee)),
                })
                .await
                .expect("update");
        }

        let reply = tokenmap
            .revocation_data_impl(&RevocationDataRequest {
                select: Some(tokenmap::revocation_data_request::Select::Id(id.clone())),
            })
            .await
            .expect("revocation data");
        assert_eq!(reply.entries.len(), 1);
        let data = reply.entries[0].data.clone().expect("revocation data");
        assert_eq!(data.nac.expect("nac").signature, b"nac-spender".to_vec());
        assert_eq!(data.groups[0].number, 7);
        assert_eq!(data.ttc.expect("ttc").basename, b"sig-holder-to-spender".to_vec());
    }

    #[tokio::test]
    async fn update_with_invalid_split_extension_returns_error() {
        let tokenmap = BrioletteTokenMap::new(&":memory:".to_string())
            .await
            .expect("in-memory tokenmap");
        let id = b"token-id".to_vec();

        let known = make_token(1, vec![(b"sig-1", None)]);
        let reply = tokenmap
            .update_impl(&UpdateRequest {
                id: id.clone(),
                token: Some(known),
            })
            .await
            .expect("first update creates the entry");
        assert!(reply.created);

        // Extends the known history, but splits off more than the token is worth.
        let over_split_extension =
            make_token(1, vec![(b"sig-1", None), (b"sig-2", Some(amt(2, 0)))]);
        let result = tokenmap
            .update_impl(&UpdateRequest {
                id: id.clone(),
                token: Some(over_split_extension),
            })
            .await;
        assert!(result.is_err());
    }

    /// A v0 NAC member, which signs ticket requests with a basename.
    struct NacMember {
        credential: Vec<u8>,
        secret_key: Vec<u8>,
        group_public_key: Vec<u8>,
    }

    fn nac_members(count: usize) -> Vec<NacMember> {
        let (mut isk, mut gpk) = (vec![], vec![]);
        assert!(v0::generate_issuer_keypair(&mut isk, &mut gpk));
        (0..count)
            .map(|i| {
                let nonce = format!("nac-member-{i}").into_bytes();
                let (mut sk, mut pk, mut cred, mut cred_sig) = (vec![], vec![], vec![], vec![]);
                assert!(v0::generate_wallet_keypair(&nonce, &mut sk, &mut pk));
                assert!(v0::issue_credential(&pk, &isk, &nonce, &mut cred, &mut cred_sig));
                NacMember {
                    credential: cred,
                    secret_key: sk,
                    group_public_key: gpk.clone(),
                }
            })
            .collect()
    }

    fn ticket_at(credential: &[u8], group_number: u32, created_on: u64) -> Token {
        let mut t = signed_ticket(credential, group_number);
        if let Some(token::descriptor::Kind::Ticket(data)) = &mut t.descriptor.as_mut().unwrap().kind {
            data.created_on = created_on;
        }
        t
    }

    /// Store `tickets` as one ticket request, NAC-signed by `member` with
    /// `basename`.
    async fn store_request(tokenmap: &BrioletteTokenMap, member: &NacMember, basename: &[u8], tickets: Vec<Token>) {
        let message: Vec<u8> = tickets.iter().flat_map(|t| t.encode_to_vec()).collect();
        let mut signature = vec![];
        let bsn = Some(basename.to_vec());
        assert!(v0::sign(&message, &member.credential, &member.secret_key, &bsn, true, &mut signature));
        tokenmap
            .store_tickets_impl(&StoreTicketsRequest {
                tickets,
                nac: Some(tokenmap::LinkableSignature {
                    signature,
                    basename: basename.to_vec(),
                    group_public_key: member.group_public_key.clone(),
                }),
            })
            .await
            .expect("store tickets");
    }

    #[tokio::test]
    async fn double_spend_revokes_the_groups_of_linked_ticket_requests() {
        let tokenmap = BrioletteTokenMap::new(&":memory:".to_string())
            .await
            .expect("in-memory tokenmap");
        let now = Utc::now().timestamp() as u64;
        let members = nac_members(2);
        let (spender, honest) = (&members[0], &members[1]);
        let spent = ticket_at(b"cred-spender-a1", 7, now);
        // Two requests in one epoch share the spender's pseudonym.
        store_request(&tokenmap, spender, b"epoch-1", vec![spent.clone(), ticket_at(b"cred-spender-a2", 8, now)]).await;
        store_request(&tokenmap, spender, b"epoch-1", vec![ticket_at(b"cred-spender-b", 9, now)]).await;
        // Another epoch's request isn't linked, and an expired ticket is skipped.
        store_request(&tokenmap, spender, b"epoch-2", vec![ticket_at(b"cred-spender-c", 12, now)]).await;
        store_request(&tokenmap, spender, b"epoch-1", vec![ticket_at(b"cred-spender-old", 10, 1_000)]).await;
        // An honest wallet in the same epoch.
        store_request(&tokenmap, honest, b"epoch-1", vec![ticket_at(b"cred-honest", 11, now)]).await;
        let payee_a = signed_ticket(b"cred-payee-a", 20);
        let payee_b = signed_ticket(b"cred-payee-b", 21);

        let base = transfer_to(
            b"sig-base",
            &spent,
            vec![Tag {
                value: Some(tag::Value::ValidUntil(9_999_999_999)),
            }],
        );
        let paid_to = |signature: &[u8], payee: &Token| Token {
            linked: vec![spent.clone(), payee.clone()],
            descriptor: Some(Descriptor::for_value(amt(1, 0))),
            base: Some(base.clone()),
            history: vec![transfer_to(signature, payee, vec![])],
        };
        let id = b"sig-base".to_vec();
        for (signature, payee) in [(b"sig-spender-to-a", &payee_a), (b"sig-spender-to-b", &payee_b)] {
            tokenmap
                .update_impl(&UpdateRequest {
                    id: id.clone(),
                    token: Some(paid_to(signature, payee)),
                })
                .await
                .expect("update");
        }
        let reply = tokenmap
            .revocation_data_impl(&RevocationDataRequest {
                select: Some(tokenmap::revocation_data_request::Select::Id(id.clone())),
            })
            .await
            .expect("revocation data");
        let groups: Vec<u32> = reply.entries[0]
            .data
            .as_ref()
            .unwrap()
            .groups
            .iter()
            .map(|g| g.number)
            .collect();
        assert_eq!(groups, vec![7, 8, 9]);
    }

    #[tokio::test]
    async fn an_existing_database_gains_the_pseudonym_column() {
        let path = std::env::temp_dir().join(format!("briolette-tokenmap-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let old = rusqlite::Connection::open(&path).unwrap();
            old.execute(
                "create table tickets (credential blob primary key, signed_ticket blob not null, nac_signature blob not null, expires_on integer)",
                [],
            )
            .unwrap();
        }
        let path_str = path.to_str().unwrap().to_string();
        let tokenmap = BrioletteTokenMap::new(&path_str).await.expect("open old database");
        let member = &nac_members(1)[0];
        let now = Utc::now().timestamp() as u64;
        store_request(&tokenmap, member, b"epoch-1", vec![ticket_at(b"cred", 5, now)]).await;
        // Opening it again leaves the column alone.
        drop(tokenmap);
        BrioletteTokenMap::new(&path_str).await.expect("reopen");
        std::fs::remove_file(&path).unwrap();
    }
}
