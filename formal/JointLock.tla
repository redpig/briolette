---------------------------- MODULE JointLock ----------------------------
(*
 * A joint transfer by locks, in the Briolette v2 core design: two parties
 * exchange tokens offline, with a swapper as arbiter only on appeal.
 *
 * Party A holds token a, party B token b. Each locks its own token by a
 * self-transfer under the agreement's joint tag (Lock), which names the
 * counterparty's destination, the arbiter, the expiry and the appeal
 * window; the token's next entry is then constrained by the tag. The parties
 * hand each other their lock entries (SendLock). Each token's lock point
 * selects one key on its owner's ticket, its lock key, which signs one of:
 *   "rel"  a release: the claim of the token to the counterparty;
 *   "void" its half of a mutual void.
 * An honest party releases only while it holds both locks, by the
 * agreement's expiry, and voids only if it hasn't released or used the
 * counterparty's token.
 *
 * Outcomes for each token, the first recorded from its lock point:
 *   "other"  moved to the counterparty: by its claim, the owner's release
 *            (RecordClaim), or by the arbiter completing (ArbComplete);
 *   "back"   returned to its owner: by a mutual void (RecordVoid), or by the
 *            arbiter unwinding (ArbUnwind).
 * The arbiter settles each agreement once, with one tree for both tokens: it
 * completes for anyone holding both locks and presenting its own release,
 * and, after the expiry and the appeal window, unwinds on either party's
 * request, with no signature needed. It follows whatever is already recorded
 * on either token (FollowRecorded): after a recorded claim it may only
 * complete, after a recorded void only unwind.
 *
 * The counterparty may pay a token it claimed on, offline, before the claim
 * is recorded (Onward). The payee checks the owner's release only; under the
 * timing rule (TimingRule) it accepts only if its sync deadline, Sync epochs
 * later, falls before the end of the appeal window. A payee that accepted
 * syncs by its deadline and records the claim (RecordOnward); time doesn't
 * pass that deadline unrecorded (the payee's commitment, as in Expiry.tla).
 *
 * A dishonest party signs anything its hardware lets it and withholds what
 * it likes; on schema hardware (HW), a lock key signs once.
 *
 * Sanity variants, each switching off one rule:
 *   TimingRule = FALSE        a payee accepts a claimed token whatever its
 *                             sync deadline;
 *   FollowRecorded = FALSE    the arbiter ignores what is already
 *                             recorded;
 *   MutualVoid = FALSE        one void signature returns a token.
 * ClaimDeadline = TRUE is the design: a claim counts only if recorded by the
 * end of the appeal window, so an unwind can carry proof that none was.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Dishonest,        \* Parties that sign anything their hardware lets them
    HW,               \* Parties on schema hardware: a lock key signs once
    Expiry,           \* The agreement's expiry, in epochs
    Window,           \* The appeal window after the expiry
    Sync,             \* An onward payee's sync deadline, in epochs after it is paid
    MaxTime,          \* Bound on time
    TimingRule,       \* Payees accept a claimed token only if they sync before the window ends
    FollowRecorded,   \* The arbiter follows any recorded claim or void
    ClaimDeadline,    \* Claims count only if recorded by the end of the appeal window
    MutualVoid        \* A void needs both parties' void signatures

P == {"A", "B"}
Toks == {"a", "b"}
Tok(p) == IF p = "A" THEN "a" ELSE "b"
Owner(t) == IF t = "a" THEN "A" ELSE "B"
Other(p) == IF p = "A" THEN "B" ELSE "A"
Honest(p) == p \notin Dishonest
WindowEnd == Expiry + Window

VARIABLES
    now,      \* Current epoch
    locked,   \* Parties that locked their token
    holds,    \* holds[p]: lock entries p holds
    sig,      \* sig[p]: what p's lock key signed
    hasRel,   \* hasRel[p]: releases p holds, by party
    hasVoid,  \* hasVoid[p]: void signatures p holds, by party
    arb,      \* The arbiter's decision: "none", "complete" or "unwind"
    log,      \* log[t]: "none", "other" or "back"
    onward,   \* Tokens a later payee accepted offline from their claimant
    paidAt    \* paidAt[t]: when the onward payee of t was paid

vars == <<now, locked, holds, sig, hasRel, hasVoid, arb, log, onward, paidAt>>

Init ==
    /\ now = 0
    /\ locked = {}
    /\ holds = [p \in P |-> {}]
    /\ sig = [p \in P |-> {}]
    /\ hasRel = [p \in P |-> {}]
    /\ hasVoid = [p \in P |-> {}]
    /\ arb = "none"
    /\ log = [t \in Toks |-> "none"]
    /\ onward = {}
    /\ paidAt = [t \in Toks |-> 0]

\* An onward payee that hasn't recorded by its deadline.
Overdue == \E t \in onward : log[t] = "none" /\ paidAt[t] + Sync <= now

Tick ==
    /\ now < MaxTime /\ ~Overdue
    /\ now' = now + 1
    /\ UNCHANGED <<locked, holds, sig, hasRel, hasVoid, arb, log, onward, paidAt>>

Lock(p) ==
    /\ p \notin locked /\ now <= Expiry
    /\ locked' = locked \cup {p}
    /\ holds' = [holds EXCEPT ![p] = @ \cup {Tok(p)}]
    /\ UNCHANGED <<now, sig, hasRel, hasVoid, arb, log, onward, paidAt>>

SendLock(p) ==
    /\ p \in locked /\ Tok(p) \notin holds[Other(p)]
    /\ holds' = [holds EXCEPT ![Other(p)] = @ \cup {Tok(p)}]
    /\ UNCHANGED <<now, locked, sig, hasRel, hasVoid, arb, log, onward, paidAt>>

\* What an honest party's lock key may sign.
HonestMay(p, k) ==
    /\ sig[p] = {}
    /\ k = "rel" => (holds[p] = Toks /\ now <= Expiry)
    /\ k = "void" => (Tok(Other(p)) \notin onward /\ log[Tok(Other(p))] # "other")

Sign(p, k) ==
    /\ p \in locked /\ k \notin sig[p]
    /\ p \in HW => sig[p] = {}
    /\ Honest(p) => HonestMay(p, k)
    /\ sig' = [sig EXCEPT ![p] = @ \cup {k}]
    /\ hasRel' = IF k = "rel" THEN [hasRel EXCEPT ![p] = @ \cup {p}] ELSE hasRel
    /\ hasVoid' = IF k = "void" THEN [hasVoid EXCEPT ![p] = @ \cup {p}] ELSE hasVoid
    /\ UNCHANGED <<now, locked, holds, arb, log, onward, paidAt>>

SendRel(p) ==
    /\ "rel" \in sig[p] /\ p \notin hasRel[Other(p)]
    /\ hasRel' = [hasRel EXCEPT ![Other(p)] = @ \cup {p}]
    /\ UNCHANGED <<now, locked, holds, sig, hasVoid, arb, log, onward, paidAt>>

SendVoid(p) ==
    /\ "void" \in sig[p] /\ p \notin hasVoid[Other(p)]
    /\ hasVoid' = [hasVoid EXCEPT ![Other(p)] = @ \cup {p}]
    /\ UNCHANGED <<now, locked, holds, sig, hasRel, arb, log, onward, paidAt>>

\* The counterparty of t's owner holds t's lock and the owner's release.
CanClaim(t) ==
    LET q == Other(Owner(t)) IN
    /\ Owner(t) \in locked /\ t \in holds[q] /\ Owner(t) \in hasRel[q]

\* An honest claimant claims only once it has released its own side. A claim
\* counts only if recorded by the end of the appeal window (ClaimDeadline).
RecordClaim(t) ==
    /\ log[t] = "none" /\ CanClaim(t)
    /\ ClaimDeadline => now <= WindowEnd
    /\ Honest(Other(Owner(t))) => sig[Other(Owner(t))] = {"rel"}
    /\ log' = [log EXCEPT ![t] = "other"]
    /\ UNCHANGED <<now, locked, holds, sig, hasRel, hasVoid, arb, onward, paidAt>>

\* The claimant pays t on, offline, to a payee that checks the owner's
\* release and, under the timing rule, its own sync deadline. An honest
\* claimant does so only once it has released its own side, never after a
\* void.
Onward(t) ==
    /\ t \notin onward /\ CanClaim(t)
    /\ Honest(Other(Owner(t))) => sig[Other(Owner(t))] = {"rel"}
    /\ TimingRule => now + Sync <= WindowEnd
    /\ onward' = onward \cup {t}
    /\ paidAt' = [paidAt EXCEPT ![t] = now]
    /\ UNCHANGED <<now, locked, holds, sig, hasRel, hasVoid, arb, log>>

\* The onward payee syncs and records the claim, if nothing beat it.
RecordOnward(t) ==
    /\ t \in onward /\ log[t] = "none"
    /\ ClaimDeadline => now <= WindowEnd
    /\ log' = [log EXCEPT ![t] = "other"]
    /\ UNCHANGED <<now, locked, holds, sig, hasRel, hasVoid, arb, onward, paidAt>>

VoidReady(t) ==
    /\ Owner(t) \in locked
    /\ \E x \in P : IF MutualVoid THEN hasVoid[x] = P ELSE Owner(t) \in hasVoid[x]

RecordVoid(t) ==
    /\ log[t] = "none" /\ VoidReady(t)
    /\ log' = [log EXCEPT ![t] = "back"]
    /\ UNCHANGED <<now, locked, holds, sig, hasRel, hasVoid, arb, onward, paidAt>>

\* Party p presents both locks and its own release; the arbiter completes.
ArbComplete(p) ==
    /\ arb = "none" /\ holds[p] = Toks /\ p \in hasRel[p]
    /\ FollowRecorded => \A t \in Toks : log[t] # "back"
    /\ arb' = "complete"
    /\ log' = [t \in Toks |-> IF log[t] = "none" THEN "other" ELSE log[t]]
    /\ UNCHANGED <<now, locked, holds, sig, hasRel, hasVoid, onward, paidAt>>

\* After the appeal window, party p asks the arbiter to unwind.
ArbUnwind(p) ==
    /\ arb = "none" /\ now > WindowEnd /\ p \in locked
    /\ FollowRecorded => \A t \in Toks : log[t] # "other"
    /\ arb' = "unwind"
    /\ log' = [t \in Toks |-> IF log[t] = "none" /\ Owner(t) \in locked THEN "back" ELSE log[t]]
    /\ UNCHANGED <<now, locked, holds, sig, hasRel, hasVoid, onward, paidAt>>

Next ==
    \/ Tick
    \/ \E p \in P :
         \/ Lock(p) \/ SendLock(p) \/ SendRel(p) \/ SendVoid(p)
         \/ ArbComplete(p) \/ ArbUnwind(p)
         \/ \E k \in {"rel", "void"} : Sign(p, k)
    \/ \E t \in Toks : RecordClaim(t) \/ Onward(t) \/ RecordOnward(t) \/ RecordVoid(t)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* Evidence against p: its lock key signed twice.
Evidence(p) == Cardinality(sig[p]) >= 2

\* No evidence against an honest party.
NoFraming == \A p \in P : Evidence(p) => p \in Dishonest

\* On schema hardware a lock key signs once.
HWOnce == \A p \in HW : Cardinality(sig[p]) <= 1

\* An honest party never ends with its token gone and the other party's
\* token returned to it.
Fair ==
    \A p \in P : Honest(p) => ~(log[Tok(p)] = "other" /\ log[Tok(Other(p))] = "back")

\* An honest party whose token went to the counterparty can always get the
\* counterparty's token, while it isn't recorded.
CanComplete ==
    \A p \in P : (Honest(p) /\ log[Tok(p)] = "other" /\ log[Tok(Other(p))] = "none") =>
        (ENABLED ArbComplete(p) \/ ENABLED RecordClaim(Tok(Other(p))))

\* An honest party is never stuck after the appeal window: it can complete
\* or unwind.
NotStuck ==
    \A p \in P : (Honest(p) /\ p \in locked /\ log[Tok(p)] = "none" /\ arb = "none" /\ now > WindowEnd) =>
        (ENABLED ArbComplete(p) \/ ENABLED ArbUnwind(p))

\* A later payee that accepted a claimed token offline keeps it, or holds
\* evidence against the token's owner, as for any offline payment.
OnwardSafe == \A t \in onward : log[t] = "back" => Evidence(Owner(t))

\* On schema hardware for both parties, no onward payee loses.
SchemaOnwardSafe == HW = P => \A t \in onward : log[t] # "back"

\* Whatever anyone signs, no agreement ends half completed and half unwound
\* unless a lock key signed twice.
OneOutcome ==
    (\E t, u \in Toks : log[t] = "other" /\ log[u] = "back") => \E p \in P : Evidence(p)

=============================================================================
