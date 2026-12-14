------------------------------ MODULE Sweep ------------------------------
(*
 * Ticket expiry, the post-spend sweep, recovery and lock deadlines in the
 * Briolette v2 core design.
 *
 * Tokens are bound to one ticket. A ticket's expiry ends both receiving and
 * signing: an entry is dated by its seen root, at most Stale epochs old when
 * signed, and is valid only if dated no later than Expiry. A payee that
 * syncs does so within Sync epochs of being paid; the tokenmap records an
 * entry unless the token already has a recorded entry from that point.
 *
 * A payee may pay a token on, offline, before its first entry is recorded
 * (Relay). The later payee refuses an unrecorded hop from the ticket once
 * its view is past the ticket's expiry plus the staleness limit, when the
 * ticket can no longer sign (RelayRule = "expiry"), and syncs within Sync.
 * RelayRule = "opening" is the earlier rule, refusing only from the sweep
 * opening.
 *
 * Every ticket carries sweep keys, committed in its key tree; they sign only
 * transfers to the swapper.
 *   The sweep, from Expiry + Delta, by a wallet with its record. It first
 *   submits every entry it signed with the ticket to the tokenmap, then
 *   sweeps tokens whose latest recorded entry binds them to the ticket. A
 *   locked token needs its lock's endorsement, before the lock's deadline:
 *   genuine hardware releases each token once.
 *   Recovery, from Expiry + DeltaLost, by a wallet without its record (a
 *   lost device), of unlocked tokens only. A fork with a recovery entry is
 *   settled by restitution.
 *   A locked token never moves without its hardware. One not released by
 *   LockDeadline is forfeited to the lock's beneficiary (the restricting
 *   issuer, or the swapper for ordinary money), if no release is recorded.
 * Sweep and recovery close at Expiry + DeltaLost + Window.
 *
 * LockRule = "lapse" is a sanity variant in which a lock lapses at its
 * deadline instead, and the holder may then move the token without its
 * hardware.
 *
 * Holders:
 *   "honest"     keeps its record.
 *   "lost"       keeps its record until it loses its device (and with it the
 *                record and its lock hardware), then only recovers.
 *   "dishonest"  sweeps any token with no recorded entry, without submitting
 *                its own entries, and may claim recovery.
 * Each token has at most one entry by the ticket's transfer keys here: a
 * second would be one key signing twice, which CoreSpend.tla covers.
 *
 * SubmitFirst = FALSE is a sanity variant in which a wallet with its record
 * skips submitting its entries and relies on its record alone to avoid
 * sweeping tokens it signed for.
 *
 * One global clock; partitions, sweep keys, the swapper's payout and
 * reclaiming forfeited ordinary money aren't modelled.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Toks,         \* Tokens bound to the ticket
    Locked,       \* Tokens locked to the ticket's lock key
    BrokenHW,     \* Whether the ticket's lock hardware endorses anything
    HolderKind,   \* "honest", "lost" or "dishonest"
    Expiry,       \* Last epoch in which the ticket may receive or sign
    Stale,        \* Seen-root staleness limit, in epochs
    Sync,         \* Payee sync deadline, in epochs
    Delta,        \* The sweep opens at Expiry + Delta
    DeltaLost,    \* Recovery opens at Expiry + DeltaLost
    Window,       \* Sweep and recovery close at Expiry + DeltaLost + Window
    LockDeadline, \* A locked token is released by then, or forfeited
    LockRule,     \* "forfeit", or the sanity variant "lapse"
    RelayRule,    \* "expiry", or the earlier rule "opening"
    SubmitFirst,  \* Whether a wallet with its record submits its entries before sweeping
    MaxTime       \* Bound on time

ASSUME Locked \subseteq Toks
ASSUME HolderKind \in {"honest", "lost", "dishonest"}
ASSUME LockRule \in {"forfeit", "lapse"} /\ RelayRule \in {"expiry", "opening"}
ASSUME DeltaLost >= Delta /\ LockDeadline > Expiry + Delta

VARIABLES
    now,        \* Current epoch
    spends,     \* Entries by the ticket's transfer keys: set of [o, made, dated, syncs]
    relays,     \* Later payees of unrecorded entries: set of [o, at]
    recorded,   \* Tokens whose entry by the transfer keys is recorded
    swept,      \* Sweep and recovery entries: set of [o, at, endorsed, recovery]
    forfeited,  \* Locked tokens forfeited to the lock's beneficiary
    released,   \* Tokens the lock hardware has released
    lost        \* Whether the holder's device is lost

vars == <<now, spends, relays, recorded, swept, forfeited, released, lost>>

SweptToks == {s.o : s \in swept}
SignedToks == {s.o : s \in spends}
Moved == recorded \cup SweptToks \cup forfeited
Closes == Expiry + DeltaLost + Window
HasRecord == HolderKind # "dishonest" /\ ~lost

Init ==
    /\ now = 0
    /\ spends = {}
    /\ relays = {}
    /\ recorded = {}
    /\ swept = {}
    /\ forfeited = {}
    /\ released = {}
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
    /\ UNCHANGED <<spends, relays, recorded, swept, forfeited, released, lost>>

\* Whether the lock hardware can endorse releasing o now.
CanEndorse(o) == ~lost /\ (BrokenHW \/ o \notin released)

\* The holder transfers o, citing a seen root dated d, at most Stale old.
\* Verifiers accept it only if d is no later than expiry.
Spend(o) ==
    /\ ~lost
    /\ o \notin SignedToks
    /\ o \in Locked => CanEndorse(o)
    /\ \E d \in (IF now >= Stale THEN now - Stale ELSE 0)..now, syncs \in BOOLEAN :
         /\ d <= Expiry
         /\ spends' = spends \cup {[o |-> o, made |-> now, dated |-> d, syncs |-> syncs]}
    /\ released' = IF o \in Locked THEN released \cup {o} ELSE released
    /\ UNCHANGED <<now, relays, recorded, swept, forfeited, lost>>

\* A payee that won't sync pays o on, offline, to a later payee, who checks
\* the unrecorded hop from the ticket against its rule and will sync.
Relay(o) ==
    /\ \E s \in spends : s.o = o /\ ~s.syncs
    /\ ~\E r \in relays : r.o = o
    /\ o \notin Moved
    /\ IF RelayRule = "expiry" THEN now <= Expiry + Stale ELSE now < Expiry + Delta
    /\ relays' = relays \cup {[o |-> o, at |-> now]}
    /\ UNCHANGED <<now, spends, recorded, swept, forfeited, released, lost>>

\* The tokenmap records the entry if the token has no recorded entry from
\* that point: submitted by its payee or a later payee, or by the holder.
Record(s) ==
    /\ s \in spends
    /\ s.syncs \/ HasRecord \/ \E r \in relays : r.o = s.o
    /\ s.o \notin Moved
    /\ recorded' = recorded \cup {s.o}
    /\ UNCHANGED <<now, spends, relays, swept, forfeited, released, lost>>

\* The device is lost: its record and its lock hardware go with it.
LoseDevice ==
    /\ HolderKind = "lost"
    /\ ~lost
    /\ lost' = TRUE
    /\ UNCHANGED <<now, spends, relays, recorded, swept, forfeited, released>>

\* Whether the holder may move locked o without its hardware (only when
\* locks lapse).
Lapsed(o) == LockRule = "lapse" /\ o \in Locked /\ now >= LockDeadline

\* The sweep: a wallet with its record, once every entry it signed is in the
\* log (unless SubmitFirst is off); a dishonest holder sweeps regardless. A
\* locked token goes with its endorsement, before its deadline.
SweepTok(o) ==
    /\ now >= Expiry + Delta /\ now <= Closes
    /\ HasRecord \/ HolderKind = "dishonest"
    /\ o \notin Moved
    /\ (HasRecord /\ SubmitFirst) => \A s \in spends : s.o \in Moved
    /\ (HasRecord /\ ~SubmitFirst) => o \notin SignedToks
    /\ o \in Locked => ((now < LockDeadline /\ CanEndorse(o)) \/ Lapsed(o))
    /\ swept' = swept \cup {[o |-> o, at |-> now,
                             endorsed |-> o \in Locked /\ ~Lapsed(o), recovery |-> FALSE]}
    /\ released' = IF o \in Locked /\ ~Lapsed(o) THEN released \cup {o} ELSE released
    /\ UNCHANGED <<now, spends, relays, recorded, forfeited, lost>>

\* Recovery: a wallet without its record (or a dishonest holder claiming to
\* be one), from Expiry + DeltaLost. Locked tokens only if locks lapse.
Recover(o) ==
    /\ now >= Expiry + DeltaLost /\ now <= Closes
    /\ lost \/ HolderKind = "dishonest"
    /\ o \notin Moved
    /\ o \in Locked => Lapsed(o)
    /\ swept' = swept \cup {[o |-> o, at |-> now, endorsed |-> FALSE, recovery |-> TRUE]}
    /\ UNCHANGED <<now, spends, relays, recorded, forfeited, released, lost>>

\* A locked token with no recorded release by its deadline is forfeited to
\* the lock's beneficiary.
Forfeit(o) ==
    /\ LockRule = "forfeit"
    /\ o \in Locked
    /\ now >= LockDeadline
    /\ o \notin Moved
    /\ forfeited' = forfeited \cup {o}
    /\ UNCHANGED <<now, spends, relays, recorded, swept, released, lost>>

Next ==
    \/ Tick
    \/ LoseDevice
    \/ \E o \in Toks : Spend(o) \/ Relay(o) \/ SweepTok(o) \/ Recover(o) \/ Forfeit(o)
    \/ \E s \in spends : Record(s)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* A payee who synced in time is never displaced, whoever the holder is.
SyncedPayeeSafe ==
    \A s \in spends : s.syncs => s.o \notin SweptToks \cup forfeited

\* A later payee who accepted an unrecorded hop under the rule and synced in
\* time is never displaced by a sweep or a forfeit.
RelayPayeeSafe ==
    \A r \in relays : r.o \notin forfeited /\ ~\E w \in swept : w.o = r.o /\ ~w.recovery

\* A sweep by a wallet with its record never forks, even against a payee
\* who never synced: the wallet has put that payee's entry in the log.
SweepNeverForks ==
    HolderKind # "dishonest" =>
        \A w \in swept : ~w.recovery => w.o \notin SignedToks

\* Every fork with a sweep is a double spend by a dishonest holder, or a
\* recovery entry (settled by restitution).
ForkIsDoubleSpendOrRecovery ==
    \A w \in swept : w.o \in SignedToks => (HolderKind = "dishonest" \/ w.recovery)

\* No free money from locks: on genuine hardware the holder never both
\* transfers a locked token and sweeps or recovers it. Expected to FAIL with
\* LockRule = "lapse".
NoFreeMoney ==
    ~BrokenHW => \A o \in Locked : ~(o \in SignedToks /\ o \in SweptToks)

\* A locked token never moves without its hardware: every sweep of one is
\* endorsed, and none is recovered.
LockedNeedsHardware ==
    \A w \in swept : w.o \in Locked => (w.endorsed /\ ~w.recovery)

\* A forfeit displaces only a payee that never got its entry recorded.
ForfeitOnlyUnrecorded ==
    \A s \in spends : s.o \in forfeited => (~s.syncs /\ ~\E r \in relays : r.o = s.o)

\* Once a wallet with its record has swept, every entry it signed is in the
\* log, whether or not its payees ever sync, unless its locked token was
\* already forfeited (its payee never recorded it by the deadline).
SpendsInLog ==
    (HolderKind # "dishonest" /\ \E w \in swept : ~w.recovery)
        => \A s \in spends : s.o \in recorded \cup forfeited

\* Sanity, expected to FAIL with HolderKind = "lost": a wallet without its
\* record can fork a token whose payee never synced.
NoForkEver ==
    SignedToks \cap SweptToks = {}

=============================================================================
