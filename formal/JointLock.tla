---------------------------- MODULE JointLock ----------------------------
(*
 * A joint transfer by locks, in the Briolette v2 core design: two parties
 * exchange tokens offline; if one withholds or walks away, each token's
 * shard settles it from sealed-head proofs, with no arbiter.
 *
 * Party A holds token a, party B token b; each token lives in its own shard,
 * which seals its heads separately (Seal). Each party locks its own token by
 * a self-transfer under the agreement's joint tag (Lock), naming the
 * counterparty's destination and the expiry, and they hand each other their
 * lock entries (SendLock). A dishonest party may lock a token it already
 * spent elsewhere (BadLock): that lock loses to the earlier entry, so nothing
 * from it can be recorded. Each token's lock key signs only a release, the
 * claim of the token to the counterparty (Release).
 *
 * Outcomes for each token, recorded in its own shard:
 *   "other"  moved to the counterparty: by its claim (RecordClaim,
 *            RecordOnward), accepted until the shard's first head sealed after
 *            the expiry; or by a completion (Complete), whose ground is a
 *            sealed-head proof that the other token's claim is recorded;
 *   "back"   returned to its owner (Unwind), whose grounds are both shards'
 *            heads sealed after the expiry, neither holding a claim.
 * Shards check every ground; no party or service decides anything.
 *
 * An honest party releases only while it holds both locks, by the expiry,
 * and, under CheckLock, only once the other's lock is recorded (valid). The
 * counterparty may pay a claimed token on offline (Onward); under TimingRule
 * the payee accepts only if its sync deadline falls by the expiry, and it
 * syncs by that deadline (RecordOnward).
 *
 * Early epoch rolls, as in Expiry.tla: evidence may roll an epoch early
 * (Roll), up to RollBudget times per scheduled epoch, advancing the epoch
 * count, now, without advancing scheduled time, sched, the payee's own
 * reckoning. The expiry and the shards' cut-off are in epochs; the payee's
 * sync commitment is in scheduled epochs: it syncs within Sync of them of
 * being paid. Counting the roll budget into its sync deadline, the payee
 * accepts only if now + SyncSpan falls by the expiry.
 *
 * Sanity variants, each switching off one rule:
 *   TimingRule = FALSE      a payee accepts a claimed token whatever its sync
 *                           deadline;
 *   CountBudget = FALSE     a payee leaves the roll budget out of its sync
 *                           deadline;
 *   OwnGrounds = TRUE       a completion's ground is the requester's own
 *                           release, not a recorded claim (the old rule);
 *   CheckLock = FALSE       an honest party releases against a lock that
 *                           isn't recorded.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Dishonest,   \* Parties that sign anything and withhold what they like
    Expiry,      \* The agreement's expiry, in epochs
    Sync,        \* An onward payee's sync deadline, in scheduled epochs after it is paid
    RollBudget,  \* Early epoch rolls allowed per scheduled epoch (a policy knob)
    CountBudget, \* Whether payees count the roll budget into their sync deadline
    MaxTime,     \* Bound on time
    TimingRule,  \* Payees accept a claimed token only if they sync by the expiry
    OwnGrounds,  \* Sanity: a completion grounded by the requester's own release
    CheckLock    \* An honest party releases only against a valid (recorded) lock

P == {"A", "B"}
Toks == {"a", "b"}
Tok(p) == IF p = "A" THEN "a" ELSE "b"
Owner(t) == IF t = "a" THEN "A" ELSE "B"
Other(p) == IF p = "A" THEN "B" ELSE "A"
OtherTok(t) == Tok(Other(Owner(t)))
Honest(p) == p \notin Dishonest

VARIABLES
    now,      \* Current epoch, scheduled and early rolls together
    sched,    \* Scheduled epochs elapsed: a payee's own sense of time
    rolls,    \* Early rolls in the current scheduled epoch
    locked,   \* Parties that locked their token
    bad,      \* Parties whose lock is over a token already spent elsewhere
    holds,    \* holds[p]: lock entries p holds
    rel,      \* Parties whose lock key signed a release
    hasRel,   \* hasRel[p]: releases p holds, by party
    log,      \* log[t]: in t's shard: "none", "other" or "back"
    sealed,   \* sealed[t]: log[t] as of the shard's last sealed head
    closed,   \* closed[t]: t's shard has a head sealed after the expiry
    onward,   \* Tokens a later payee accepted offline from their claimant
    paidAt    \* paidAt[t]: when the onward payee of t was paid, in scheduled epochs

vars == <<now, sched, rolls, locked, bad, holds, rel, hasRel, log, sealed, closed, onward, paidAt>>

Init ==
    /\ now = 0 /\ sched = 0 /\ rolls = 0 /\ locked = {} /\ bad = {}
    /\ holds = [p \in P |-> {}]
    /\ rel = {} /\ hasRel = [p \in P |-> {}]
    /\ log = [t \in Toks |-> "none"] /\ sealed = [t \in Toks |-> "none"]
    /\ closed = [t \in Toks |-> FALSE]
    /\ onward = {} /\ paidAt = [t \in Toks |-> 0]

\* An onward payee's sync deadline in epochs: its sync span, plus the early
\* rolls the budget allows within it, if it counts them. A span of Sync
\* scheduled epochs that starts partway through one touches Sync + 1 of them.
SyncSpan == IF CountBudget THEN Sync + (Sync + 1) * RollBudget ELSE Sync

\* An onward payee syncs within Sync scheduled epochs: scheduled time doesn't
\* pass its deadline unrecorded. Early rolls aren't held back.
Overdue == \E t \in onward : log[t] = "none" /\ paidAt[t] + Sync <= sched

Tick ==
    /\ now < MaxTime /\ ~Overdue
    /\ now' = now + 1 /\ sched' = sched + 1 /\ rolls' = 0
    /\ UNCHANGED <<locked, bad, holds, rel, hasRel, log, sealed, closed, onward, paidAt>>

\* Evidence rolls an epoch early, within the budget, whatever payees are doing.
Roll ==
    /\ now < MaxTime /\ rolls < RollBudget
    /\ now' = now + 1 /\ rolls' = rolls + 1
    /\ UNCHANGED <<sched, locked, bad, holds, rel, hasRel, log, sealed, closed, onward, paidAt>>

\* t's shard seals a head; one sealed after the expiry closes it to claims.
Seal(t) ==
    /\ sealed' = [sealed EXCEPT ![t] = log[t]]
    /\ closed' = IF now > Expiry THEN [closed EXCEPT ![t] = TRUE] ELSE closed
    /\ (sealed[t] # log[t] \/ (now > Expiry /\ ~closed[t]))
    /\ UNCHANGED <<now, sched, rolls, locked, bad, holds, rel, hasRel, log, onward, paidAt>>

Lock(p, isBad) ==
    /\ p \notin locked /\ now <= Expiry
    /\ isBad => p \in Dishonest
    /\ locked' = locked \cup {p}
    /\ bad' = IF isBad THEN bad \cup {p} ELSE bad
    /\ holds' = [holds EXCEPT ![p] = @ \cup {Tok(p)}]
    /\ UNCHANGED <<now, sched, rolls, rel, hasRel, log, sealed, closed, onward, paidAt>>

SendLock(p) ==
    /\ p \in locked /\ Tok(p) \notin holds[Other(p)]
    /\ holds' = [holds EXCEPT ![Other(p)] = @ \cup {Tok(p)}]
    /\ UNCHANGED <<now, sched, rolls, locked, bad, rel, hasRel, log, sealed, closed, onward, paidAt>>

Release(p) ==
    /\ p \in locked /\ p \notin rel /\ now <= Expiry
    /\ Honest(p) => (holds[p] = Toks /\ (CheckLock => Other(p) \notin bad))
    /\ rel' = rel \cup {p}
    /\ hasRel' = [hasRel EXCEPT ![p] = @ \cup {p}]
    /\ UNCHANGED <<now, sched, rolls, locked, bad, holds, log, sealed, closed, onward, paidAt>>

SendRel(p) ==
    /\ p \in rel /\ p \notin hasRel[Other(p)]
    /\ hasRel' = [hasRel EXCEPT ![Other(p)] = @ \cup {p}]
    /\ UNCHANGED <<now, sched, rolls, locked, bad, holds, rel, log, sealed, closed, onward, paidAt>>

\* A claim of t can be recorded only from a sound lock, with its owner's
\* release, until t's shard closes.
Recordable(t) == Owner(t) \in locked /\ Owner(t) \notin bad /\ ~closed[t]

CanClaim(t) ==
    LET q == Other(Owner(t)) IN
    /\ t \in holds[q] /\ Owner(t) \in hasRel[q]
    /\ Honest(q) => (q \in rel \/ log[Tok(q)] = "other")

RecordClaim(t) ==
    /\ log[t] = "none" /\ Recordable(t) /\ CanClaim(t)
    /\ log' = [log EXCEPT ![t] = "other"]
    /\ UNCHANGED <<now, sched, rolls, locked, bad, holds, rel, hasRel, sealed, closed, onward, paidAt>>

\* The owner of t can always record its own release itself.
RecordOwn(t) ==
    /\ log[t] = "none" /\ Recordable(t) /\ Owner(t) \in rel
    /\ log' = [log EXCEPT ![t] = "other"]
    /\ UNCHANGED <<now, sched, rolls, locked, bad, holds, rel, hasRel, sealed, closed, onward, paidAt>>

Onward(t) ==
    /\ t \notin onward /\ Owner(t) \in locked /\ CanClaim(t)
    /\ TimingRule => now + SyncSpan <= Expiry
    /\ onward' = onward \cup {t}
    /\ paidAt' = [paidAt EXCEPT ![t] = sched]
    /\ UNCHANGED <<now, sched, rolls, locked, bad, holds, rel, hasRel, log, sealed, closed>>

RecordOnward(t) ==
    /\ t \in onward /\ log[t] = "none" /\ Recordable(t)
    /\ log' = [log EXCEPT ![t] = "other"]
    /\ UNCHANGED <<now, sched, rolls, locked, bad, holds, rel, hasRel, sealed, closed, onward, paidAt>>

\* t completes to its counterparty once the other token's claim is sealed.
\* Under OwnGrounds (the old rule), the requester's own release suffices.
Complete(t) ==
    LET q == Other(Owner(t)) IN
    /\ log[t] = "none" /\ Owner(t) \in locked /\ Owner(t) \notin bad
    /\ IF OwnGrounds THEN (q \in hasRel[q] /\ t \in holds[q] /\ ~closed[t])
                     ELSE sealed[OtherTok(t)] = "other"
    /\ log' = [log EXCEPT ![t] = "other"]
    /\ UNCHANGED <<now, sched, rolls, locked, bad, holds, rel, hasRel, sealed, closed, onward, paidAt>>

\* t returns to its owner once both shards have closed with no claim sealed.
Unwind(t) ==
    /\ log[t] = "none" /\ Owner(t) \in locked /\ Owner(t) \notin bad
    /\ \A u \in Toks : closed[u] /\ sealed[u] # "other"
    /\ log' = [log EXCEPT ![t] = "back"]
    /\ UNCHANGED <<now, sched, rolls, locked, bad, holds, rel, hasRel, sealed, closed, onward, paidAt>>

Next ==
    \/ Tick \/ Roll
    \/ \E p \in P : SendLock(p) \/ Release(p) \/ SendRel(p) \/ \E x \in BOOLEAN : Lock(p, x)
    \/ \E t \in Toks :
         \/ Seal(t) \/ RecordClaim(t) \/ RecordOwn(t) \/ Onward(t) \/ RecordOnward(t)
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

\* A later payee that accepted a claimed token offline keeps it.
OnwardSafe == \A t \in onward : log[t] # "back"

\* An honest party whose token went to the counterparty can get the other's,
\* once its own claim is sealed.
CanComplete ==
    \A p \in P : (Honest(p) /\ sealed[Tok(p)] = "other" /\ log[Tok(Other(p))] = "none") =>
        ENABLED Complete(Tok(Other(p)))

=============================================================================
