------------------------------ MODULE Sweep ------------------------------
(*
 * Ticket expiry, the post-spend sweep and recovery in the Briolette v2 core
 * design.
 *
 * Tokens are bound to one ticket. A ticket's expiry ends both receiving and
 * signing: an entry is dated by its seen root, at most Stale epochs old when
 * signed, and is valid only if dated no later than Expiry. A payee that
 * syncs does so within Sync epochs of being paid; the tokenmap records an
 * entry unless the token already has a recorded entry from that point.
 *
 * Every ticket carries sweep keys, committed in its key tree; they sign only
 * transfers to the swapper.
 *   The sweep, from Expiry + Delta, by a wallet with its record. It first
 *   submits every entry it signed with the ticket to the tokenmap (its proof
 *   of spends), then sweeps tokens whose latest recorded entry binds them to
 *   the ticket. A locked token needs its lock's endorsement, like any other
 *   release: genuine hardware releases each token once.
 *   Recovery, from Expiry + DeltaLost, by a wallet without its record (a
 *   lost device). Its entries are marked as recovery; with the hardware gone
 *   it releases locked tokens without an endorsement. A fork with a recovery
 *   entry is settled by restitution.
 * Both close at Expiry + DeltaLost + Window.
 *
 * Holders:
 *   "honest"     keeps its record.
 *   "lost"       keeps its record until it loses its device (and with it the
 *                record and its lock hardware), then only recovers.
 *   "dishonest"  sweeps any token with no recorded entry, without submitting
 *                its own entries, and may claim recovery while keeping its
 *                hardware.
 * Each token has at most one entry by the ticket's transfer keys here: a
 * second would be one key signing twice, which CoreSpend.tla covers.
 *
 * SubmitFirst = FALSE is a sanity variant in which a wallet with its record
 * skips submitting its entries and relies on its record alone to avoid
 * sweeping tokens it signed for.
 *
 * Single hop and one global clock; payee policy on expired tickets' hops,
 * and partitions, aren't modelled.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Toks,       \* Tokens bound to the ticket
    Locked,     \* Tokens locked to the ticket's lock key
    BrokenHW,   \* Whether the ticket's lock hardware endorses anything
    HolderKind, \* "honest", "lost" or "dishonest"
    Expiry,     \* Last epoch in which the ticket may receive or sign
    Stale,      \* Seen-root staleness limit, in epochs
    Sync,       \* Payee sync deadline, in epochs
    Delta,      \* The sweep opens at Expiry + Delta
    DeltaLost,  \* Recovery opens at Expiry + DeltaLost
    Window,     \* Sweep and recovery close at Expiry + DeltaLost + Window
    SubmitFirst,\* Whether a wallet with its record submits its entries before sweeping
    MaxTime     \* Bound on time

ASSUME Locked \subseteq Toks
ASSUME HolderKind \in {"honest", "lost", "dishonest"}
ASSUME DeltaLost >= Delta

VARIABLES
    now,        \* Current epoch
    spends,     \* Entries by the ticket's transfer keys: set of [o, made, dated, syncs]
    recorded,   \* Tokens whose entry by the transfer keys is recorded
    swept,      \* Sweep and recovery entries: set of [o, at, endorsed, recovery]
    released,   \* Tokens the lock hardware has released
    lost        \* Whether the holder's device is lost

vars == <<now, spends, recorded, swept, released, lost>>

SweptToks == {s.o : s \in swept}
SignedToks == {s.o : s \in spends}
Closes == Expiry + DeltaLost + Window
HasRecord == HolderKind # "dishonest" /\ ~lost

Init ==
    /\ now = 0
    /\ spends = {}
    /\ recorded = {}
    /\ swept = {}
    /\ released = {}
    /\ lost = FALSE

\* A payee that syncs does so by made + Sync: time can't pass that deadline
\* with the entry unrecorded, unless the token was already swept.
Overdue == \E s \in spends :
              /\ s.syncs
              /\ s.o \notin recorded
              /\ s.o \notin SweptToks
              /\ s.made + Sync <= now

Tick ==
    /\ now < MaxTime
    /\ ~Overdue
    /\ now' = now + 1
    /\ UNCHANGED <<spends, recorded, swept, released, lost>>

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
    /\ UNCHANGED <<now, recorded, swept, lost>>

\* The tokenmap records the entry if the token has no recorded entry from
\* that point: submitted by the payee when it syncs, or by the holder.
Record(s) ==
    /\ s \in spends
    /\ s.syncs \/ HasRecord
    /\ s.o \notin recorded \cup SweptToks
    /\ recorded' = recorded \cup {s.o}
    /\ UNCHANGED <<now, spends, swept, released, lost>>

\* The device is lost: its record and its lock hardware go with it.
LoseDevice ==
    /\ HolderKind = "lost"
    /\ ~lost
    /\ lost' = TRUE
    /\ UNCHANGED <<now, spends, recorded, swept, released>>

\* The sweep: a wallet with its record, once every entry it signed is in the
\* log (unless SubmitFirst is off); a dishonest holder sweeps regardless.
SweepTok(o) ==
    /\ now >= Expiry + Delta /\ now <= Closes
    /\ HasRecord \/ HolderKind = "dishonest"
    /\ o \notin recorded \cup SweptToks
    /\ (HasRecord /\ SubmitFirst) => \A s \in spends : s.o \in recorded \cup SweptToks
    /\ (HasRecord /\ ~SubmitFirst) => o \notin SignedToks
    /\ o \in Locked => CanEndorse(o)
    /\ swept' = swept \cup {[o |-> o, at |-> now, endorsed |-> o \in Locked, recovery |-> FALSE]}
    /\ released' = IF o \in Locked THEN released \cup {o} ELSE released
    /\ UNCHANGED <<now, spends, recorded, lost>>

\* Recovery: a wallet without its record (or a dishonest holder claiming
\* to be one), from Expiry + DeltaLost, locked tokens without endorsement.
Recover(o) ==
    /\ now >= Expiry + DeltaLost /\ now <= Closes
    /\ lost \/ HolderKind = "dishonest"
    /\ o \notin recorded \cup SweptToks
    /\ swept' = swept \cup {[o |-> o, at |-> now, endorsed |-> FALSE, recovery |-> TRUE]}
    /\ UNCHANGED <<now, spends, recorded, released, lost>>

Next ==
    \/ Tick
    \/ LoseDevice
    \/ \E o \in Toks : Spend(o) \/ SweepTok(o) \/ Recover(o)
    \/ \E s \in spends : Record(s)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* A payee who synced in time is never displaced, whoever the holder is.
SyncedPayeeSafe ==
    \A s \in spends : s.syncs => s.o \notin SweptToks

\* A sweep by a wallet with its record never forks, even against a payee
\* who never synced: the wallet has put that payee's entry in the log.
SweepNeverForks ==
    HolderKind # "dishonest" =>
        \A w \in swept : ~w.recovery => w.o \notin SignedToks

\* Every fork is a double spend by a dishonest holder, or a recovery entry
\* (settled by restitution).
ForkIsDoubleSpendOrRecovery ==
    \A w \in swept : w.o \in SignedToks => (HolderKind = "dishonest" \/ w.recovery)

\* A locked token on genuine hardware is forked only after
\* Expiry + DeltaLost, by an unendorsed recovery entry.
LockedSafeUntilLost ==
    ~BrokenHW =>
        \A w \in swept :
            (w.o \in Locked /\ w.o \in SignedToks)
                => (w.recovery /\ w.at >= Expiry + DeltaLost)

\* Recovery has a real window: an unendorsed recovery of a locked token is
\* possible after Expiry + DeltaLost. Expected to FAIL (as a reachability
\* probe) in SweepLost: TLC shows such a recovery.
NoLockedRecovery ==
    \A w \in swept : ~(w.recovery /\ w.o \in Locked /\ w.at > Expiry + DeltaLost)

\* Once a wallet with its record has swept, every entry it signed is in the
\* log, so its spends are public, whether or not their payees ever sync.
SpendsInLog ==
    (HolderKind # "dishonest" /\ \E w \in swept : ~w.recovery)
        => \A s \in spends : s.o \in recorded

\* No valid entry is dated after expiry.
NoLateSpend ==
    \A s \in spends : s.dated <= Expiry

\* Sanity, expected to FAIL with HolderKind = "lost": a wallet without its
\* record can fork a token whose payee never synced.
NoForkEver ==
    SignedToks \cap SweptToks = {}

=============================================================================
