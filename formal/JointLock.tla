---------------------------- MODULE JointLock ----------------------------
(*
 * A joint transfer by locks, in the Briolette v2 core design: two parties
 * exchange tokens offline; if one withholds or walks away, the shards
 * settle from checkable grounds, with no arbiter.
 *
 * Party A holds token a, party B token b. Each locks its own token by a
 * self-transfer under the agreement's joint tag (Lock), which names the
 * counterparty's destination and the agreement's expiry; the token's next
 * entry is then constrained by the tag. The parties hand each other their
 * lock entries (SendLock). Each token's lock point selects one key on its
 * owner's ticket, its lock key, which signs only a release: the claim of the
 * token to the counterparty (Release). An honest party releases only while
 * it holds both locks, by the expiry.
 *
 * Outcomes for each token, the first recorded from its lock point:
 *   "other"  moved to the counterparty: by its claim, the owner's release
 *            (RecordClaim, RecordOnward), or by a completion (Complete), whose
 *            grounds are the token's lock and the counterparty's release, by
 *            the expiry; or, after the expiry, by a late completion
 *            (LateComplete) whose grounds are a recorded claim or completion
 *            on the other token;
 *   "back"   returned to its owner after the expiry (Unwind), whose grounds
 *            are sealed-head proofs that nothing moved either token to its
 *            counterparty by the expiry.
 * Claims and completions count only if recorded by the expiry (Deadline).
 * Shards check every ground, so no party or service decides anything.
 *
 * The counterparty may pay a token it claimed on, offline, before the claim
 * is recorded (Onward). Under the timing rule (TimingRule) the payee accepts
 * only if its sync deadline, Sync epochs later, falls by the expiry; a payee
 * that accepted syncs by its deadline and records the claim (RecordOnward);
 * time doesn't pass that deadline unrecorded (the payee's commitment).
 *
 * A dishonest party signs anything and withholds what it likes. A lock key
 * signs only a release, so no party can sign anything that contradicts it.
 *
 * Sanity variants, each switching off one rule:
 *   TimingRule = FALSE     a payee accepts a claimed token whatever its sync
 *                          deadline;
 *   Deadline = FALSE       claims and completions are recorded after the
 *                          expiry too;
 *   GroundsChecked = FALSE a completion needs only the token's lock.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Dishonest,        \* Parties that sign anything and withhold what they like
    Expiry,           \* The agreement's expiry, in epochs
    Sync,             \* An onward payee's sync deadline, in epochs after it is paid
    MaxTime,          \* Bound on time
    TimingRule,       \* Payees accept a claimed token only if they sync by the expiry
    Deadline,         \* Claims and completions count only if recorded by the expiry
    GroundsChecked    \* A completion needs the counterparty's release

P == {"A", "B"}
Toks == {"a", "b"}
Tok(p) == IF p = "A" THEN "a" ELSE "b"
Owner(t) == IF t = "a" THEN "A" ELSE "B"
Other(p) == IF p = "A" THEN "B" ELSE "A"
OtherTok(t) == Tok(Other(Owner(t)))
Honest(p) == p \notin Dishonest

VARIABLES
    now,      \* Current epoch
    locked,   \* Parties that locked their token
    holds,    \* holds[p]: lock entries p holds
    rel,      \* Parties whose lock key signed a release
    hasRel,   \* hasRel[p]: releases p holds, by party
    log,      \* log[t]: "none", "other" or "back"
    onward,   \* Tokens a later payee accepted offline from their claimant
    paidAt    \* paidAt[t]: when the onward payee of t was paid

vars == <<now, locked, holds, rel, hasRel, log, onward, paidAt>>

Init ==
    /\ now = 0
    /\ locked = {}
    /\ holds = [p \in P |-> {}]
    /\ rel = {}
    /\ hasRel = [p \in P |-> {}]
    /\ log = [t \in Toks |-> "none"]
    /\ onward = {}
    /\ paidAt = [t \in Toks |-> 0]

ByDeadline == Deadline => now <= Expiry

\* An onward payee that hasn't recorded by its deadline.
Overdue == \E t \in onward : log[t] = "none" /\ paidAt[t] + Sync <= now

Tick ==
    /\ now < MaxTime /\ ~Overdue
    /\ now' = now + 1
    /\ UNCHANGED <<locked, holds, rel, hasRel, log, onward, paidAt>>

Lock(p) ==
    /\ p \notin locked /\ now <= Expiry
    /\ locked' = locked \cup {p}
    /\ holds' = [holds EXCEPT ![p] = @ \cup {Tok(p)}]
    /\ UNCHANGED <<now, rel, hasRel, log, onward, paidAt>>

SendLock(p) ==
    /\ p \in locked /\ Tok(p) \notin holds[Other(p)]
    /\ holds' = [holds EXCEPT ![Other(p)] = @ \cup {Tok(p)}]
    /\ UNCHANGED <<now, locked, rel, hasRel, log, onward, paidAt>>

Release(p) ==
    /\ p \in locked /\ p \notin rel /\ now <= Expiry
    /\ Honest(p) => holds[p] = Toks
    /\ rel' = rel \cup {p}
    /\ hasRel' = [hasRel EXCEPT ![p] = @ \cup {p}]
    /\ UNCHANGED <<now, locked, holds, log, onward, paidAt>>

SendRel(p) ==
    /\ p \in rel /\ p \notin hasRel[Other(p)]
    /\ hasRel' = [hasRel EXCEPT ![Other(p)] = @ \cup {p}]
    /\ UNCHANGED <<now, locked, holds, rel, log, onward, paidAt>>

\* The counterparty q of t's owner holds t's lock and the owner's release.
\* An honest q claims, or pays on, only once its own token is released or
\* has gone to the owner.
CanClaim(t) ==
    LET q == Other(Owner(t)) IN
    /\ Owner(t) \in locked /\ t \in holds[q] /\ Owner(t) \in hasRel[q]
    /\ Honest(q) => (q \in rel \/ log[Tok(q)] = "other")

RecordClaim(t) ==
    /\ log[t] = "none" /\ CanClaim(t) /\ ByDeadline
    /\ log' = [log EXCEPT ![t] = "other"]
    /\ UNCHANGED <<now, locked, holds, rel, hasRel, onward, paidAt>>

Onward(t) ==
    /\ t \notin onward /\ CanClaim(t)
    /\ TimingRule => now + Sync <= Expiry
    /\ onward' = onward \cup {t}
    /\ paidAt' = [paidAt EXCEPT ![t] = now]
    /\ UNCHANGED <<now, locked, holds, rel, hasRel, log>>

RecordOnward(t) ==
    /\ t \in onward /\ log[t] = "none" /\ ByDeadline
    /\ log' = [log EXCEPT ![t] = "other"]
    /\ UNCHANGED <<now, locked, holds, rel, hasRel, onward, paidAt>>

\* Completion of t by its counterparty q, by the expiry: grounds are t's lock
\* and q's own release, which moves q's token to t's owner. The completion is
\* recorded with its grounds, so t's owner can then read q's lock and
\* release from the log and claim q's token.
Complete(t) ==
    LET q == Other(Owner(t)) IN
    /\ log[t] = "none" /\ ByDeadline
    /\ Owner(t) \in locked /\ t \in holds[q]
    /\ GroundsChecked => q \in hasRel[q]
    /\ log' = [log EXCEPT ![t] = "other"]
    /\ hasRel' = IF q \in hasRel[q] THEN [hasRel EXCEPT ![Owner(t)] = @ \cup {q}] ELSE hasRel
    /\ holds' = IF q \in locked THEN [holds EXCEPT ![Owner(t)] = @ \cup {Tok(q)}] ELSE holds
    /\ UNCHANGED <<now, locked, rel, onward, paidAt>>

\* After the expiry, t completes on request if the other token was moved to
\* its counterparty by the expiry.
LateComplete(t) ==
    /\ log[t] = "none" /\ now > Expiry /\ Owner(t) \in locked
    /\ log[OtherTok(t)] = "other"
    /\ log' = [log EXCEPT ![t] = "other"]
    /\ UNCHANGED <<now, locked, holds, rel, hasRel, onward, paidAt>>

\* After the expiry, t returns to its owner on request if nothing moved
\* either token to its counterparty.
Unwind(t) ==
    /\ log[t] = "none" /\ now > Expiry /\ Owner(t) \in locked
    /\ \A u \in Toks : log[u] # "other"
    /\ log' = [log EXCEPT ![t] = "back"]
    /\ UNCHANGED <<now, locked, holds, rel, hasRel, onward, paidAt>>

Next ==
    \/ Tick
    \/ \E p \in P : Lock(p) \/ SendLock(p) \/ Release(p) \/ SendRel(p)
    \/ \E t \in Toks :
         \/ RecordClaim(t) \/ Onward(t) \/ RecordOnward(t)
         \/ Complete(t) \/ LateComplete(t) \/ Unwind(t)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* An honest party never ends with its token gone and the other party's
\* token returned to it.
Fair ==
    \A p \in P : Honest(p) => ~(log[Tok(p)] = "other" /\ log[Tok(Other(p))] = "back")

\* No agreement ends half completed and half unwound, whoever cheats.
OneOutcome == ~(\E t, u \in Toks : log[t] = "other" /\ log[u] = "back")

\* A later payee that accepted a claimed token offline keeps it, whoever cheats.
OnwardSafe == \A t \in onward : log[t] # "back"

\* An honest party whose token went to the counterparty can always get the
\* counterparty's token while it isn't recorded.
CanComplete ==
    \A p \in P : (Honest(p) /\ log[Tok(p)] = "other" /\ log[Tok(Other(p))] = "none") =>
        (ENABLED Complete(Tok(Other(p))) \/ ENABLED LateComplete(Tok(Other(p)))
         \/ ENABLED RecordClaim(Tok(Other(p))))

\* After the expiry, no locked token is stuck.
NotStuck ==
    \A t \in Toks : (Owner(t) \in locked /\ log[t] = "none" /\ now > Expiry) =>
        (ENABLED LateComplete(t) \/ ENABLED Unwind(t))

=============================================================================
