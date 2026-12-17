---------------------------- MODULE JointLock ----------------------------
(*
 * A joint transfer by locks, in the Briolette v2 core design: two parties
 * exchange tokens offline; if one withholds or walks away, each token's
 * shard settles it from the tokenmap's record, read by a verifier, with no
 * arbiter.
 *
 * Party A holds token a, party B token b; each token lives in its own shard
 * of the tokenmap. Each party locks its own token by a self-transfer under
 * the agreement's joint tag (Lock), naming the counterparty's destination
 * and the expiry, and they hand each other their lock entries (SendLock). A
 * dishonest party may lock a token it already spent elsewhere (BadLock):
 * that lock loses to the earlier entry, so nothing from it can be recorded.
 * Each token's lock key signs only a release, the claim of the token to the
 * counterparty (Release).
 *
 * Each shard starts each epoch when the clerk's epoch update reaches it
 * (StartEpoch); the clerk rolls no epoch forward while a shard hasn't
 * started the current one, so a shard is at most one epoch behind the
 * network. A shard's cut-off is the epoch after the expiry starting there:
 * it records claims under the agreement until then.
 *
 * Outcomes for each token, recorded in its own shard:
 *   "other"  moved to the counterparty: by its claim (RecordClaim,
 *            RecordOwn, RecordOnward), recorded until its shard's cut-off;
 *            or by a completion (Complete), whose ground is the other
 *            token's claim recorded in the other token's shard;
 *   "back"   returned to its owner (Unwind), whose grounds are both shards
 *            past the cut-off with no claim recorded in either.
 * A verifier reports truthfully what each shard recorded; shards check
 * every ground; no party or service decides anything.
 *
 * Each lock is dated by its seen root, and the agreement's expiry falls at
 * least G epochs after it: an honest party's seen root is its own newest
 * learned epoch, while a dishonest party may backdate its lock up to Stale
 * epochs older than that, as far as the counterparty accepts. The expiry
 * is the parties' own deadline for recording. An honest party releases
 * only while it holds both locks, by the expiry in its newest learned
 * epoch, and, under CheckLock, only once the other's lock is recorded
 * (valid). The counterparty may pay a claimed token on offline (Onward),
 * in an entry dated by its seen root, which the payee accepts up to Stale
 * epochs older than its own newest learned epoch. The onward payee
 * receives on a ticket of its own, unexpired in the payee's newest learned
 * epoch and expiring within TicketLife epochs of it, and only in an entry
 * dated at least G epochs before that ticket's expiry, its sync deadline
 * (the receiving margin). Under TimingRule it accepts a claimed token whose
 * claim it can't see recorded only if the agreement's expiry falls after
 * its sync deadline; both are fixed epoch numbers, so the check needs no
 * view of the current epoch. Under PayeesSync it records the claim by its
 * sync deadline (RecordOnward).
 *
 * Epochs are sequence numbers. The clerk advances the epoch, now, by one at
 * each regular update (Tick), and early on new evidence of a double spend
 * (Roll), at most RollBudget times between two regular updates. No rule
 * depends on which: a payee sees neither now nor which updates were early,
 * only its newest learned epoch, up to PayeeLag behind now when it is paid.
 * An onward payee that syncs records by its sync deadline: the epoch
 * doesn't pass that deadline with the claim unrecorded (Overdue). The
 * timing rule alone keeps it safe, since its deadline falls before the
 * expiry, and its claim's shard records claims until the epoch after the
 * expiry starts there. The receiving margin gives it the time to do so:
 * its entry is dated at least G epochs before its sync deadline and at
 * most Stale + PayeeLag epochs before now, and two regular updates, with
 * the early rolls before each, bring at most 2 * (RollBudget + 1) epochs,
 * so with G >= 2 * (RollBudget + 1) + Stale + PayeeLag every onward payment
 * leaves its payee at least one whole regular interval, two regular
 * updates, before its sync deadline. An honest party's lock, dated by its
 * own newest learned epoch, likewise leaves it at least one whole regular
 * interval before the expiry whenever G >= 2 * (RollBudget + 1) + PayeeLag
 * (HasInterval states both).
 *
 * Sanity variants, each switching off one rule:
 *   TimingRule = FALSE  a payee accepts a claimed token whatever its sync
 *                       deadline;
 *   PayeesSync = FALSE  a payee may let its receiving ticket expire without
 *                       recording the claim, a late payee;
 *   OwnGrounds = TRUE   a completion's ground is the requester's own
 *                       release, not a recorded claim;
 *   CheckLock = FALSE   an honest party releases against a lock that isn't
 *                       recorded;
 *   BothCutOff = FALSE  an unwind's grounds are its own shard past the
 *                       cut-off with no claim recorded in either shard,
 *                       while the other shard may still record a claim.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Dishonest,   \* Parties that sign anything and withhold what they like
    Expiry,      \* The agreement's expiry, in epochs
    TicketLife,  \* Most epochs an onward payee's receiving ticket has left, from its newest learned epoch, when paid
    Stale,       \* Seen-root age limit: an entry dated up to Stale epochs before the checker's newest learned epoch is accepted
    PayeeLag,    \* Most epochs a party's or payee's newest learned epoch may be behind now
    RollBudget,  \* Most early rolls between two regular updates
    G,           \* Receiving margin: an entry to a ticket is dated at least G epochs before its expiry,
                 \* and the agreement's expiry falls at least G epochs after each lock's date
    MaxTime,     \* Bound on time
    TimingRule,  \* Payees accept a claimed token only if the expiry falls after their sync deadline
    PayeesSync,  \* Onward payees record the claim by their sync deadline
    OwnGrounds,  \* Sanity: a completion grounded by the requester's own release
    CheckLock,   \* An honest party releases only against a valid (recorded) lock
    BothCutOff   \* An unwind waits for both shards to pass the cut-off

P == {"A", "B"}
Toks == {"a", "b"}
Tok(p) == IF p = "A" THEN "a" ELSE "b"
Owner(t) == IF t = "a" THEN "A" ELSE "B"
Other(p) == IF p = "A" THEN "B" ELSE "A"
OtherTok(t) == Tok(Other(Owner(t)))
Honest(p) == p \notin Dishonest

VARIABLES
    now,      \* Current epoch, the network's
    rolls,    \* Early rolls since the last regular update
    locked,   \* Parties that locked their token
    bad,      \* Parties whose lock is over a token already spent elsewhere
    holds,    \* holds[p]: lock entries p holds
    rel,      \* Parties whose lock key signed a release
    hasRel,   \* hasRel[p]: releases p holds, by party
    log,      \* log[t]: in t's shard: "none", "other" or "back"
    ep,       \* ep[t]: the epoch t's shard has started, now or one behind it
    onward,   \* Tokens a later payee accepted offline from their claimant
    syncBy,   \* syncBy[t]: the sync deadline of t's onward payee, its receiving ticket's expiry
    onUpd,    \* onUpd[t]: regular updates since t's onward payee was paid, counted up to two
    lockUpd   \* lockUpd[p]: regular updates since p locked, counted up to two

vars == <<now, rolls, locked, bad, holds, rel, hasRel, log, ep, onward, syncBy, onUpd, lockUpd>>

\* A lock and an onward payment are possible: dated by a fresh root, G
\* epochs before the expiry, and to a payee with a fresh view on a ticket
\* expiring G epochs after its entry, before the expiry.
ASSUME G < Expiry /\ G <= TicketLife
\* An onward payee's sync deadline is never already past when it is paid:
\* G covers at least the backdating and the lag. Beyond that, no safety
\* property depends on G; HasInterval does.
ASSUME G >= Stale + PayeeLag

Init ==
    /\ now = 0 /\ rolls = 0 /\ locked = {} /\ bad = {}
    /\ holds = [p \in P |-> {}]
    /\ rel = {} /\ hasRel = [p \in P |-> {}]
    /\ log = [t \in Toks |-> "none"] /\ ep = [t \in Toks |-> 0]
    /\ onward = {} /\ syncBy = [t \in Toks |-> 0] /\ onUpd = [t \in Toks |-> 0]
    /\ lockUpd = [p \in P |-> 0]

Max2(a, b) == IF a >= b THEN a ELSE b
Minus(a, b) == IF a >= b THEN a - b ELSE 0

\* A party's or payee's newest learned epoch: up to PayeeLag behind now.
Views == Minus(now, PayeeLag)..now

\* The dates, seen roots, a checker whose newest learned epoch is v accepts:
\* no more than Stale epochs older than v, and no later than now.
Dates(v) == Minus(v, Stale)..now

\* The sync deadlines an onward payee whose newest learned epoch is v may
\* have, for an entry dated d: the expiry of the ticket it receives on,
\* unexpired in the payee's newest learned epoch, max(v, d), and expiring
\* within TicketLife epochs of it, and at least G epochs after d (the
\* receiving margin).
Deadlines(v, d) == {te \in (d + G)..(Max2(v, d) + TicketLife) : te >= v}

\* t's shard is past the cut-off: the epoch after the expiry has started
\* there.
PastCutOff(t) == ep[t] > Expiry

\* A claim of t can be recorded only from a sound lock, with its owner's
\* release, until t's shard's cut-off.
Recordable(t) == Owner(t) \in locked /\ Owner(t) \notin bad /\ ~PastCutOff(t)

\* Under PayeesSync, an onward payee records the claim by its sync deadline:
\* the epoch doesn't pass that deadline with the claim unrecorded while it
\* can still be recorded. (A payee of a claim from a lock over a spent
\* token, which can never be recorded, doesn't hold the epoch back.)
Overdue ==
    PayeesSync /\ \E t \in onward : log[t] = "none" /\ now >= syncBy[t] /\ Recordable(t)

\* The clerk rolls no epoch forward while a shard hasn't started the current
\* one.
AllStarted == \A t \in Toks : ep[t] = now

\* The next epoch, at a regular update.
Tick ==
    /\ now < MaxTime /\ ~Overdue /\ AllStarted
    /\ now' = now + 1 /\ rolls' = 0
    /\ onUpd' = [t \in Toks |-> IF t \in onward /\ onUpd[t] < 2 THEN onUpd[t] + 1 ELSE onUpd[t]]
    /\ lockUpd' = [p \in P |-> IF p \in locked /\ lockUpd[p] < 2 THEN lockUpd[p] + 1 ELSE lockUpd[p]]
    /\ UNCHANGED <<locked, bad, holds, rel, hasRel, log, ep, onward, syncBy>>

\* The next epoch, rolled early, within the roll budget.
Roll ==
    /\ now < MaxTime /\ ~Overdue /\ AllStarted /\ rolls < RollBudget
    /\ now' = now + 1 /\ rolls' = rolls + 1
    /\ UNCHANGED <<locked, bad, holds, rel, hasRel, log, ep, onward, syncBy, onUpd, lockUpd>>

\* The clerk's epoch update reaches t's shard, which starts the current
\* epoch.
StartEpoch(t) ==
    /\ ep[t] < now
    /\ ep' = [ep EXCEPT ![t] = now]
    /\ UNCHANGED <<now, rolls, locked, bad, holds, rel, hasRel, log, onward, syncBy, onUpd, lockUpd>>

\* p locks its token, dated by a seen root at least G epochs before the
\* agreement's expiry: an honest party's own newest learned epoch, or for a
\* dishonest one any date its counterparty accepts.
Lock(p, isBad) ==
    /\ p \notin locked
    /\ IF Honest(p) THEN \E v \in Views : v + G <= Expiry
                     ELSE \E v \in Views : \E d \in Dates(v) : d + G <= Expiry
    /\ isBad => p \in Dishonest
    /\ locked' = locked \cup {p}
    /\ bad' = IF isBad THEN bad \cup {p} ELSE bad
    /\ holds' = [holds EXCEPT ![p] = @ \cup {Tok(p)}]
    /\ UNCHANGED <<now, rolls, rel, hasRel, log, ep, onward, syncBy, onUpd, lockUpd>>

SendLock(p) ==
    /\ p \in locked /\ Tok(p) \notin holds[Other(p)]
    /\ holds' = [holds EXCEPT ![Other(p)] = @ \cup {Tok(p)}]
    /\ UNCHANGED <<now, rolls, locked, bad, rel, hasRel, log, ep, onward, syncBy, onUpd, lockUpd>>

\* p's lock key signs its release, by the expiry in p's newest learned epoch.
Release(p) ==
    /\ p \in locked /\ p \notin rel /\ now <= Expiry + PayeeLag
    /\ Honest(p) => (holds[p] = Toks /\ (CheckLock => Other(p) \notin bad))
    /\ rel' = rel \cup {p}
    /\ hasRel' = [hasRel EXCEPT ![p] = @ \cup {p}]
    /\ UNCHANGED <<now, rolls, locked, bad, holds, log, ep, onward, syncBy, onUpd, lockUpd>>

SendRel(p) ==
    /\ p \in rel /\ p \notin hasRel[Other(p)]
    /\ hasRel' = [hasRel EXCEPT ![Other(p)] = @ \cup {p}]
    /\ UNCHANGED <<now, rolls, locked, bad, holds, rel, log, ep, onward, syncBy, onUpd, lockUpd>>

CanClaim(t) ==
    LET q == Other(Owner(t)) IN
    /\ t \in holds[q] /\ Owner(t) \in hasRel[q]
    /\ Honest(q) => (q \in rel \/ log[Tok(q)] = "other")

RecordClaim(t) ==
    /\ log[t] = "none" /\ Recordable(t) /\ CanClaim(t)
    /\ log' = [log EXCEPT ![t] = "other"]
    /\ UNCHANGED <<now, rolls, locked, bad, holds, rel, hasRel, ep, onward, syncBy, onUpd, lockUpd>>

\* The owner of t can always record its own release itself.
RecordOwn(t) ==
    /\ log[t] = "none" /\ Recordable(t) /\ Owner(t) \in rel
    /\ log' = [log EXCEPT ![t] = "other"]
    /\ UNCHANGED <<now, rolls, locked, bad, holds, rel, hasRel, ep, onward, syncBy, onUpd, lockUpd>>

\* The claimant of t pays it on, offline, in an entry dated d, to a payee
\* whose newest learned epoch is v and whose sync deadline is te; under
\* TimingRule the payee accepts only if the agreement's expiry falls after
\* te. (That the entry's seen root is no earlier than the claim's, the
\* lock's, isn't modelled, which only widens the dates a payer may use.)
Onward(t) ==
    /\ t \notin onward /\ Owner(t) \in locked /\ CanClaim(t)
    /\ \E v \in Views : \E d \in Dates(v) : \E te \in Deadlines(v, d) :
         /\ TimingRule => te < Expiry
         /\ syncBy' = [syncBy EXCEPT ![t] = te]
    /\ onward' = onward \cup {t}
    /\ onUpd' = [onUpd EXCEPT ![t] = 0]
    /\ UNCHANGED <<now, rolls, locked, bad, holds, rel, hasRel, log, ep, lockUpd>>

RecordOnward(t) ==
    /\ t \in onward /\ log[t] = "none" /\ Recordable(t)
    /\ log' = [log EXCEPT ![t] = "other"]
    /\ UNCHANGED <<now, rolls, locked, bad, holds, rel, hasRel, ep, onward, syncBy, onUpd, lockUpd>>

\* t completes to its counterparty once a verifier finds the other token's
\* claim recorded in the other token's shard. Under OwnGrounds, the
\* requester's own release suffices.
Complete(t) ==
    LET q == Other(Owner(t)) IN
    /\ log[t] = "none" /\ Owner(t) \in locked /\ Owner(t) \notin bad
    /\ IF OwnGrounds THEN (q \in hasRel[q] /\ t \in holds[q] /\ ~PastCutOff(t))
                     ELSE log[OtherTok(t)] = "other"
    /\ log' = [log EXCEPT ![t] = "other"]
    /\ UNCHANGED <<now, rolls, locked, bad, holds, rel, hasRel, ep, onward, syncBy, onUpd, lockUpd>>

\* t returns to its owner once both shards are past the cut-off with no claim
\* recorded in either. (A completion recorded in one needs a claim recorded
\* in the other, so neither holding "other" is neither holding a claim.)
\* Under BothCutOff = FALSE, once its own shard is past the cut-off.
Unwind(t) ==
    /\ log[t] = "none" /\ Owner(t) \in locked /\ Owner(t) \notin bad
    /\ IF BothCutOff THEN \A u \in Toks : PastCutOff(u) ELSE PastCutOff(t)
    /\ \A u \in Toks : log[u] # "other"
    /\ log' = [log EXCEPT ![t] = "back"]
    /\ UNCHANGED <<now, rolls, locked, bad, holds, rel, hasRel, ep, onward, syncBy, onUpd, lockUpd>>

Next ==
    \/ Tick \/ Roll
    \/ \E p \in P : SendLock(p) \/ Release(p) \/ SendRel(p) \/ \E x \in BOOLEAN : Lock(p, x)
    \/ \E t \in Toks :
         \/ StartEpoch(t) \/ RecordClaim(t) \/ RecordOwn(t) \/ Onward(t) \/ RecordOnward(t)
         \/ Complete(t) \/ Unwind(t)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* An honest party never loses its token without getting, or still being
\* able to get, the other's: it never ends with its token gone and the
\* other's returned, nor with its token gone and the other's lock unsound.
Fair ==
    \A p \in P : Honest(p) =>
        ~(log[Tok(p)] = "other" /\ (log[Tok(Other(p))] = "back" \/ Other(p) \in bad))

\* No agreement ends half completed and half unwound.
OneOutcome == ~(\E t, u \in Toks : log[t] = "other" /\ log[u] = "back")

\* A later payee that accepted a claimed token offline is never displaced
\* by an unwind. It says nothing of a claim from a lock over a spent token,
\* which can never be recorded: its payee holds a token that lost to the
\* earlier entry, absorbing a double spend with evidence against the locker.
OnwardSafe == \A t \in onward : log[t] # "back"

\* A later payee that accepted a claimed token offline keeps it: the lock
\* it was claimed from is sound, and the agreement doesn't unwind it. Holds
\* while a dishonest party's lock is claimed only by an honest party that
\* saw it recorded (CheckLock); expected to FAIL when both parties are
\* dishonest, or with CheckLock = FALSE.
OnwardKeeps == \A t \in onward : Owner(t) \notin bad /\ log[t] # "back"

\* Every onward payment leaves its payee at least one whole regular interval
\* to record the claim: by the time the epoch reaches its sync deadline, two
\* regular updates have come since it was paid. Every honest party's lock
\* leaves it the same before the expiry. Expected to FAIL with a margin
\* below 2 * (RollBudget + 1) + Stale + PayeeLag, the onward payee's need.
HasInterval ==
    /\ \A t \in onward : now >= syncBy[t] => onUpd[t] >= 2
    /\ \A p \in locked : (Honest(p) /\ now >= Expiry) => lockUpd[p] >= 2

\* Who can be stuck: only a party that handed over its lock and never
\* received the other's. NoClaimWithoutRelease, LockHolderCanSettle and
\* HonestNotStuck below, with CanComplete, state it.

\* A party that never released has its token moved only by a completion,
\* once the other token's claim is recorded: nobody can claim it.
NoClaimWithoutRelease ==
    \A t \in Toks : (log[t] = "other" /\ Owner(t) \notin rel) => log[OtherTok(t)] = "other"

\* An honest party that holds the other's sound lock isn't stuck: by the
\* expiry it can release, and once it has, record its own claim, after which
\* the other token completes to it (CanComplete).
LockHolderCanSettle ==
    \A p \in P :
        (/\ Honest(p) /\ p \in locked /\ log[Tok(p)] = "none" /\ now <= Expiry
         /\ Tok(Other(p)) \in holds[p] /\ Other(p) \notin bad)
            => ENABLED (Release(p) \/ RecordOwn(Tok(p)))

\* Once both shards are past the cut-off, an honest party's unsettled token
\* goes back, or completes to it.
HonestNotStuck ==
    \A p \in P :
        (Honest(p) /\ p \in locked /\ log[Tok(p)] = "none" /\ \A u \in Toks : PastCutOff(u))
            => ENABLED (Unwind(Tok(p)) \/ Complete(Tok(p)))

\* An honest party whose token went to the counterparty can get the other's,
\* once its own claim is recorded.
CanComplete ==
    \A p \in P : (Honest(p) /\ log[Tok(p)] = "other" /\ log[Tok(Other(p))] = "none") =>
        ENABLED Complete(Tok(Other(p)))

=============================================================================
