------------------------------ MODULE Sweep ------------------------------
(*
 * Ticket expiry, the post-spend sweep and recovery in the Briolette v2 core
 * design.
 *
 * Tokens are bound to one ticket. A ticket's expiry ends both receiving and
 * signing transfers to anyone but the swapper: an entry is dated by its seen
 * root, at most Stale epochs old when signed, and is valid only if dated no
 * later than Expiry. A payee that syncs does so within Sync epochs of being
 * paid; the tokenmap records an entry unless the token already has a
 * recorded entry from that point.
 *
 * A payee may pay a token on, offline, before its first entry is recorded
 * (Relay). The later payee refuses an unrecorded hop from the ticket once
 * its view is past the ticket's expiry plus the staleness limit, when the
 * ticket can no longer sign (RelayRule = "expiry"), and syncs within Sync.
 * RelayRule = "opening" is the earlier rule, refusing only from the sweep
 * opening.
 *
 * The ticket is under the default value schema (keys in software) or under
 * another schema (SchemaTicket), whose hardware signs each key once unless
 * it is broken.
 *   The sweep, from Expiry + Delta, by a wallet with its record. It first
 *   submits every entry it signed with the ticket to the tokenmap, then
 *   sweeps tokens whose latest recorded entry binds them to the ticket. A
 *   default-schema ticket sweeps with its sweep keys; a schema ticket sweeps
 *   with its backup keys, which need its schema's redemption service to
 *   co-sign, and the service checks that the point's own key never signed
 *   that point.
 *   Recovery, from Expiry + DeltaLost, by a wallet without its record (a
 *   lost device), of a default-schema ticket only. A fork with a recovery
 *   entry is settled by restitution.
 * Sweep and recovery close at Expiry + DeltaLost + Window.
 *
 * SchemaSweepKey = TRUE is a sanity variant in which a schema ticket's backup
 * key sweeps without the redemption service's check.
 *
 * Holders:
 *   "honest"     keeps its record.
 *   "lost"       keeps its record until it loses its device (and with it the
 *                record and any schema hardware), then only recovers.
 *   "dishonest"  sweeps any token with no recorded entry, without submitting
 *                its own entries, and may claim recovery.
 * Each token has at most one entry by the ticket's transfer keys here: a
 * second would be one key signing twice, which CoreSpend.tla covers.
 *
 * SubmitFirst = FALSE is a sanity variant in which a wallet with its record
 * skips submitting its entries and relies on its record alone to avoid
 * sweeping tokens it signed for.
 *
 * One global clock; partitions, the swapper's payout, tokens stranded on a
 * used key and recovery through a redemption service aren't modelled.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Toks,           \* Tokens bound to the ticket
    SchemaTicket,   \* Whether the ticket is under a schema other than the default
    BrokenHW,       \* Whether that schema's hardware signs anything
    SchemaSweepKey, \* Sanity variant: a schema ticket's backup key sweeps without the service's check
    HolderKind,     \* "honest", "lost" or "dishonest"
    Expiry,         \* Last epoch in which the ticket may receive or sign to anyone but the swapper
    Stale,          \* Seen-root staleness limit, in epochs
    Sync,           \* Payee sync deadline, in epochs
    Delta,          \* The sweep opens at Expiry + Delta
    DeltaLost,      \* Recovery opens at Expiry + DeltaLost
    Window,         \* Sweep and recovery close at Expiry + DeltaLost + Window
    RelayRule,      \* "expiry", or the earlier rule "opening"
    SubmitFirst,    \* Whether a wallet with its record submits its entries before sweeping
    MaxTime         \* Bound on time

ASSUME HolderKind \in {"honest", "lost", "dishonest"}
ASSUME RelayRule \in {"expiry", "opening"}
ASSUME DeltaLost >= Delta

VARIABLES
    now,        \* Current epoch
    spends,     \* Entries by the ticket's transfer keys: set of [o, made, dated, syncs]
    relays,     \* Later payees of unrecorded entries: set of [o, at]
    recorded,   \* Tokens whose entry by the transfer keys is recorded
    swept,      \* Sweep and recovery entries: set of [o, at, recovery]
    lost        \* Whether the holder's device is lost

vars == <<now, spends, relays, recorded, swept, lost>>

SweptToks == {s.o : s \in swept}
SignedToks == {s.o : s \in spends}
Moved == recorded \cup SweptToks
Closes == Expiry + DeltaLost + Window
HasRecord == HolderKind # "dishonest" /\ ~lost
\* Genuine schema hardware: each key signs once.
Enforced == SchemaTicket /\ ~BrokenHW

Init ==
    /\ now = 0
    /\ spends = {}
    /\ relays = {}
    /\ recorded = {}
    /\ swept = {}
    /\ lost = FALSE

\* A payee that syncs does so within Sync of being paid: time can't pass
\* that deadline with the entry unrecorded, unless the token already moved.
Overdue ==
    \/ \E s \in spends : s.syncs /\ s.o \notin Moved /\ s.made + Sync <= now
    \/ \E r \in relays : r.o \notin Moved /\ r.at + Sync <= now

Tick ==
    /\ now < MaxTime
    /\ ~Overdue
    /\ now' = now + 1
    /\ UNCHANGED <<spends, relays, recorded, swept, lost>>

\* The holder transfers o, citing a seen root dated d, at most Stale old.
\* Verifiers accept it only if d is no later than expiry. A schema ticket
\* needs its hardware, and the key o's point selects must not have signed.
Spend(o) ==
    /\ ~lost
    /\ o \notin SignedToks
    /\ Enforced => o \notin SweptToks
    /\ \E d \in (IF now >= Stale THEN now - Stale ELSE 0)..now, syncs \in BOOLEAN :
         /\ d <= Expiry
         /\ spends' = spends \cup {[o |-> o, made |-> now, dated |-> d, syncs |-> syncs]}
    /\ UNCHANGED <<now, relays, recorded, swept, lost>>

\* A payee that won't sync pays o on, offline, to a later payee, who checks
\* the unrecorded hop from the ticket against its rule and will sync.
Relay(o) ==
    /\ \E s \in spends : s.o = o /\ ~s.syncs
    /\ ~\E r \in relays : r.o = o
    /\ o \notin Moved
    /\ IF RelayRule = "expiry" THEN now <= Expiry + Stale ELSE now < Expiry + Delta
    /\ relays' = relays \cup {[o |-> o, at |-> now]}
    /\ UNCHANGED <<now, spends, recorded, swept, lost>>

\* The tokenmap records the entry if the token has no recorded entry from
\* that point: submitted by its payee or a later payee, or by the holder.
Record(s) ==
    /\ s \in spends
    /\ s.syncs \/ HasRecord \/ \E r \in relays : r.o = s.o
    /\ s.o \notin Moved
    /\ recorded' = recorded \cup {s.o}
    /\ UNCHANGED <<now, spends, relays, swept, lost>>

\* The device is lost: its record and any schema hardware go with it.
LoseDevice ==
    /\ HolderKind = "lost"
    /\ ~lost
    /\ lost' = TRUE
    /\ UNCHANGED <<now, spends, relays, recorded, swept>>

\* The sweep: a wallet with its record, once every entry it signed is in the
\* log (unless SubmitFirst is off); a dishonest holder sweeps regardless. A
\* schema ticket sweeps with a backup key, which its redemption service
\* co-signs only for a token whose key never signed from that point (unless
\* SchemaSweepKey skips the check).
SweepTok(o) ==
    /\ now >= Expiry + Delta /\ now <= Closes
    /\ HasRecord \/ HolderKind = "dishonest"
    /\ o \notin Moved
    /\ (HasRecord /\ SubmitFirst) => \A s \in spends : s.o \in Moved
    /\ (HasRecord /\ ~SubmitFirst) => o \notin SignedToks
    /\ (Enforced /\ ~SchemaSweepKey) => o \notin SignedToks
    /\ swept' = swept \cup {[o |-> o, at |-> now, recovery |-> FALSE]}
    /\ UNCHANGED <<now, spends, relays, recorded, lost>>

\* Recovery: a wallet without its record (or a dishonest holder claiming to
\* be one), from Expiry + DeltaLost, of a default-schema ticket only.
Recover(o) ==
    /\ ~SchemaTicket
    /\ now >= Expiry + DeltaLost /\ now <= Closes
    /\ lost \/ HolderKind = "dishonest"
    /\ o \notin Moved
    /\ swept' = swept \cup {[o |-> o, at |-> now, recovery |-> TRUE]}
    /\ UNCHANGED <<now, spends, relays, recorded, lost>>

Next ==
    \/ Tick
    \/ LoseDevice
    \/ \E o \in Toks : Spend(o) \/ Relay(o) \/ SweepTok(o) \/ Recover(o)
    \/ \E s \in spends : Record(s)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* A payee who synced in time is never displaced, whoever the holder is.
SyncedPayeeSafe ==
    \A s \in spends : s.syncs => s.o \notin SweptToks

\* A later payee who accepted an unrecorded hop under the rule and synced in
\* time is never displaced by a sweep.
RelayPayeeSafe ==
    \A r \in relays : ~\E w \in swept : w.o = r.o /\ ~w.recovery

\* A sweep by a wallet with its record never forks, even against a payee
\* who never synced: the wallet has put that payee's entry in the log.
SweepNeverForks ==
    HolderKind # "dishonest" =>
        \A w \in swept : ~w.recovery => w.o \notin SignedToks

\* Every fork with a sweep is a double spend by a dishonest holder, or a
\* recovery entry (settled by restitution).
ForkIsDoubleSpendOrRecovery ==
    \A w \in swept : w.o \in SignedToks => (HolderKind = "dishonest" \/ w.recovery)

\* No free money from schema tickets: on genuine hardware no holder both
\* pays with a token and sweeps or recovers it, so even a payee who never
\* syncs keeps its token. Expected to FAIL with SchemaSweepKey or BrokenHW.
NoFreeMoney ==
    SchemaTicket => SignedToks \cap SweptToks = {}

\* Once a wallet with its record has swept, every entry it signed is in the
\* log, whether or not its payees ever sync.
SpendsInLog ==
    (HolderKind # "dishonest" /\ \E w \in swept : ~w.recovery)
        => \A s \in spends : s.o \in recorded

\* Sanity, expected to FAIL with HolderKind = "lost": a wallet without its
\* record can fork a token whose payee never synced.
NoForkEver ==
    SignedToks \cap SweptToks = {}

=============================================================================
