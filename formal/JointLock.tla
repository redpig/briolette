---------------------------- MODULE JointLock ----------------------------
(*
 * A joint transfer by locks, in the Briolette v2 core design: two parties
 * exchange tokens offline, with a swapper as arbiter only on appeal.
 *
 * Party A holds token a, party B token b. Each signs the joint agreement and
 * locks its own token by a self-transfer under the agreement's tag (Lock), so
 * the token's next entry is constrained by the tag. The parties hand each
 * other their lock entries (SendLock). Each token's lock point selects one
 * key on its owner's ticket, its lock key, which signs one of:
 *   "rel"  a release: the claim of the token to the counterparty;
 *   "void" a void: its half of a mutual void, which is also its request to
 *          the swapper to unwind the agreement after the expiry.
 * An honest party releases only while it holds both locks, by the
 * agreement's expiry, and voids only if it hasn't released or used the
 * counterparty's token.
 *
 * Outcomes for each token, the first recorded from its lock point:
 *   "other"  moved to the counterparty: by an offline claim (Claim), which
 *            needs both releases, or by the swapper completing (SwComplete);
 *   "back"   returned to its owner: by a mutual void (RecordVoid), which
 *            needs both void signatures, or by the swapper unwinding
 *            (SwUnwind).
 * The swapper settles each agreement once: it completes for anyone holding
 * both locks and presenting its own release, and unwinds, after the expiry,
 * for a party presenting its own void signature. Its decision covers every token
 * of the agreement not yet recorded.
 *
 * A later payee may accept a claimed token offline (Onward), on the same
 * evidence as the claim: both releases and the agreement.
 *
 * A dishonest party signs anything its hardware lets it and withholds what
 * it likes; on schema hardware (HW), a lock key signs once.
 *
 * Sanity variants, each switching off one rule:
 *   CrossBind = FALSE         a claim needs only the token's owner's release;
 *   OwnerSignsUnwind = FALSE  an unwind request needs no void signature;
 *   MutualVoid = FALSE        one void signature returns a token.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Dishonest,        \* Parties that sign anything their hardware lets them
    HW,               \* Parties on schema hardware: a lock key signs once
    Expiry,           \* The agreement's expiry, in epochs
    MaxTime,          \* Bound on time
    CrossBind,        \* A claim needs both releases
    OwnerSignsUnwind, \* An unwind request presents the requester's void signature
    MutualVoid        \* A void needs both parties' void signatures

P == {"A", "B"}
Toks == {"a", "b"}
Tok(p) == IF p = "A" THEN "a" ELSE "b"
Owner(t) == IF t = "a" THEN "A" ELSE "B"
Other(p) == IF p = "A" THEN "B" ELSE "A"
Honest(p) == p \notin Dishonest

VARIABLES
    now,      \* Current epoch
    locked,   \* Parties that locked their token
    holds,    \* holds[p]: lock entries p holds
    sig,      \* sig[p]: what p's lock key signed
    hasRel,   \* hasRel[p]: releases p holds, by party
    hasVoid,  \* hasVoid[p]: void signatures p holds, by party
    sw,       \* The swapper's decision: "none", "complete" or "unwind"
    log,      \* log[t]: "none", "other" or "back"
    onward    \* Tokens a later payee accepted offline from their claimant

vars == <<now, locked, holds, sig, hasRel, hasVoid, sw, log, onward>>

Init ==
    /\ now = 0
    /\ locked = {}
    /\ holds = [p \in P |-> {}]
    /\ sig = [p \in P |-> {}]
    /\ hasRel = [p \in P |-> {}]
    /\ hasVoid = [p \in P |-> {}]
    /\ sw = "none"
    /\ log = [t \in Toks |-> "none"]
    /\ onward = {}

Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<locked, holds, sig, hasRel, hasVoid, sw, log, onward>>

Lock(p) ==
    /\ p \notin locked /\ now <= Expiry
    /\ locked' = locked \cup {p}
    /\ holds' = [holds EXCEPT ![p] = @ \cup {Tok(p)}]
    /\ UNCHANGED <<now, sig, hasRel, hasVoid, sw, log, onward>>

SendLock(p) ==
    /\ p \in locked /\ Tok(p) \notin holds[Other(p)]
    /\ holds' = [holds EXCEPT ![Other(p)] = @ \cup {Tok(p)}]
    /\ UNCHANGED <<now, locked, sig, hasRel, hasVoid, sw, log, onward>>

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
    /\ UNCHANGED <<now, locked, holds, sw, log, onward>>

SendRel(p) ==
    /\ "rel" \in sig[p] /\ p \notin hasRel[Other(p)]
    /\ hasRel' = [hasRel EXCEPT ![Other(p)] = @ \cup {p}]
    /\ UNCHANGED <<now, locked, holds, sig, hasVoid, sw, log, onward>>

SendVoid(p) ==
    /\ "void" \in sig[p] /\ p \notin hasVoid[Other(p)]
    /\ hasVoid' = [hasVoid EXCEPT ![Other(p)] = @ \cup {p}]
    /\ UNCHANGED <<now, locked, holds, sig, hasRel, sw, log, onward>>

\* The evidence the counterparty of t's owner needs to claim t offline.
ClaimEvidence(t) ==
    LET q == Other(Owner(t)) IN
    /\ Owner(t) \in locked /\ Tok(q) \in holds[q] /\ t \in holds[q]
    /\ IF CrossBind THEN hasRel[q] = P ELSE Owner(t) \in hasRel[q]

Claim(t) ==
    /\ log[t] = "none" /\ ClaimEvidence(t)
    /\ log' = [log EXCEPT ![t] = "other"]
    /\ UNCHANGED <<now, locked, holds, sig, hasRel, hasVoid, sw, onward>>

\* The claimant pays t on, offline, to a payee that checks the same evidence.
\* An honest claimant does so only if it hasn't voided.
Onward(t) ==
    /\ t \notin onward /\ ClaimEvidence(t)
    /\ Honest(Other(Owner(t))) => "void" \notin sig[Other(Owner(t))]
    /\ onward' = onward \cup {t}
    /\ UNCHANGED <<now, locked, holds, sig, hasRel, hasVoid, sw, log>>

VoidReady(t) ==
    /\ Owner(t) \in locked
    /\ \E x \in P : IF MutualVoid THEN hasVoid[x] = P ELSE Owner(t) \in hasVoid[x]

RecordVoid(t) ==
    /\ log[t] = "none" /\ VoidReady(t)
    /\ log' = [log EXCEPT ![t] = "back"]
    /\ UNCHANGED <<now, locked, holds, sig, hasRel, hasVoid, sw, onward>>

\* Party p presents both locks and its own release; the swapper completes.
SwComplete(p) ==
    /\ sw = "none" /\ holds[p] = Toks /\ p \in hasRel[p]
    /\ sw' = "complete"
    /\ log' = [t \in Toks |-> IF log[t] = "none" THEN "other" ELSE log[t]]
    /\ UNCHANGED <<now, locked, holds, sig, hasRel, hasVoid, onward>>

\* After the expiry, party p asks the swapper to unwind the agreement,
\* presenting its void signature.
SwUnwind(p) ==
    /\ sw = "none" /\ now > Expiry /\ p \in locked
    /\ OwnerSignsUnwind => "void" \in sig[p]
    /\ sw' = "unwind"
    /\ log' = [t \in Toks |-> IF log[t] = "none" /\ Owner(t) \in locked THEN "back" ELSE log[t]]
    /\ UNCHANGED <<now, locked, holds, sig, hasRel, hasVoid, onward>>

Next ==
    \/ Tick
    \/ \E p \in P :
         \/ Lock(p) \/ SendLock(p) \/ SendRel(p) \/ SendVoid(p)
         \/ SwComplete(p) \/ SwUnwind(p)
         \/ \E k \in {"rel", "void"} : Sign(p, k)
    \/ \E t \in Toks : Claim(t) \/ Onward(t) \/ RecordVoid(t)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* Evidence against p: its lock key signed twice. Whoever holds both
\* signatures holds the evidence.
Evidence(p) == Cardinality(sig[p]) >= 2

\* No evidence against an honest party.
NoFraming == \A p \in P : Evidence(p) => p \in Dishonest

\* On schema hardware a lock key signs once.
HWOnce == \A p \in HW : Cardinality(sig[p]) <= 1

\* An honest party never ends with its token gone and the other party's
\* token returned to it, unless it holds evidence against that party.
Fair ==
    \A p \in P : Honest(p) =>
        ~(log[Tok(p)] = "other" /\ log[Tok(Other(p))] = "back" /\ ~Evidence(Other(p)))

\* An honest party whose token went to the counterparty can always get the
\* counterparty's token, while it isn't recorded.
CanComplete ==
    \A p \in P : (Honest(p) /\ log[Tok(p)] = "other" /\ log[Tok(Other(p))] = "none") =>
        (ENABLED SwComplete(p) \/ ENABLED Claim(Tok(Other(p))))

\* An honest party is never stuck after the expiry: it can complete, or
\* unwind (possibly after signing its void).
NotStuck ==
    \A p \in P : (Honest(p) /\ p \in locked /\ log[Tok(p)] = "none" /\ sw = "none" /\ now > Expiry) =>
        (ENABLED SwComplete(p) \/ ENABLED SwUnwind(p) \/ ENABLED Sign(p, "void"))

\* A later payee that accepted a claimed token offline keeps it, or holds
\* evidence against the party that paid it or the token's owner.
OnwardSafe ==
    \A t \in onward : log[t] = "back" => (Evidence(Owner(t)) \/ Evidence(Other(Owner(t))))

\* On schema hardware for both parties, nobody loses: no party's token goes
\* to the other while the other's returns, and no onward payee loses.
SchemaNoLoss ==
    HW = P =>
        /\ \A p \in P : ~(log[Tok(p)] = "other" /\ log[Tok(Other(p))] = "back")
        /\ \A t \in onward : log[t] # "back"

=============================================================================
