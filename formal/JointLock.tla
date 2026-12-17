---------------------------- MODULE JointLock ----------------------------
(*
 * A joint transfer by locks, in the Briolette v2 core design: two parties
 * exchange tokens offline; if one withholds or walks away, each token's
 * shard settles it from the tokenmap's record, read by a verifier, with no
 * arbiter. Nothing goes back: an exchange completes, or, if it never got
 * both commitments, a locked token times out to the swap service.
 *
 * Party A holds token a, party B token b; each token lives in its own shard
 * of the tokenmap. Each party locks its own token by a self-transfer under
 * the agreement's joint tag (Lock), naming the counterparty's destination,
 * the expiry and a payout tag for a timeout, and they hand each other their
 * lock entries (SendLock). A dishonest party may lock a token it already
 * spent elsewhere (Lock with isBad): that lock loses to the earlier entry,
 * so it is never recorded. Each token's lock key signs only a release, the
 * claim of the token to the counterparty (Release).
 *
 * Each shard starts each epoch when the clerk's epoch update reaches it
 * (StartEpoch); the clerk rolls no epoch forward while a shard hasn't
 * started the current one, so a shard is at most one epoch behind the
 * network. A shard's cut-off is the epoch after the expiry starting there.
 * A shard records a lock under the agreement until its cut-off
 * (RecordLock), by anyone holding the lock entry, which is all recording it
 * needs. A lock is the token's commitment: the counterparty's claim needs
 * it.
 *
 * Outcomes for each token, recorded in its own shard:
 *   "other"  moved to the counterparty: by its claim, the owner's release
 *            (RecordClaim, RecordOwn, RecordOnward), or by a completion
 *            (Complete), the same claim entry carrying as grounds the other
 *            token's claim recorded in the other token's shard. Either is
 *            recorded only once the counterparty's lock is recorded, and
 *            then at any time: claims have no cut-off, though a lost
 *            owner's token is recovered from its soft-expiry deadline if no
 *            claim of it is recorded by then. Recording a claim records its
 *            own lock with it, if that lock is still recordable;
 *   "swap"   moved to the swap service (Timeout), an unsigned entry the
 *            owner presents with the agreement's and payout tag's openings,
 *            whose grounds are the counterparty's shard past its cut-off
 *            with no lock under the agreement recorded there, or, under
 *            LateTimeout, the token's own lock not recorded by its own
 *            shard's cut-off, whatever the counterparty's shard holds; the
 *            swap service pays the owner fresh tokens of equal value under
 *            the lock's payout tag. A lock recorded together with its
 *            timeout grounds no claim and doesn't count as a commitment,
 *            whenever it is recorded;
 *   "rec"    recovered by the lost owner's recovery wallet (RecoverLost),
 *            from the token's soft-expiry deadline, SoftDeadline, which
 *            falls after the expiry, if no claim of it is recorded by then:
 *            from the lock point if the lock is recorded, or else from the
 *            point before it, one hop to the recovery wallet, needing no
 *            openings.
 * A claim needs the counterparty's lock recorded and a timeout needs it
 * absent at the counterparty's cut-off, after which no lock is recorded
 * there, or the token's own lock absent at its own cut-off, after which no
 * claim of either token can be recorded, so exactly one is ever possible.
 * Once both locks are recorded, both tokens are terminal: neither ever goes
 * to the swap service (Terminal), and only a lost owner's recovery wallet
 * takes one elsewhere than its agreed destination, from the soft-expiry
 * deadline. A verifier reports truthfully what each shard recorded; shards
 * check every ground; no party or service decides anything.
 *
 * An honest party in Lost may lose its wallet (Lose), after which it does
 * nothing more, and its token can't time out, since a timeout needs the
 * owner's openings; the counterparty, or an onward payee, may still record
 * the lost party's lock, which it holds, and anyone may ask for a
 * completion. No one chooses a new destination: a lost owner's token goes
 * to its agreed destination by a claim recorded before its soft-expiry
 * deadline, or back to its owner's recovery wallet after it. So a
 * counterparty that hasn't finished by then loses that token, as a payee
 * that didn't sync; under FinishBySoft an honest party, and an onward
 * payee, records the claims it holds before the soft-expiry deadline.
 *
 * An honest party records its own lock by the expiry (PartiesSync). It
 * releases while its token is unsettled, once it holds both locks (or sees
 * the other's recorded, asking a verifier by the lock point the agreement
 * names), even before the other's lock is recorded, since its claim isn't
 * recorded until then; under CheckLock it releases, and pays on, only once
 * the other's lock is recorded, which protects its onward payees from a
 * lock over a spent token (OnwardKeeps). The counterparty may pay a claimed
 * token on offline (Onward), carrying both locks, in an entry dated by its
 * seen root, which the payee accepts up to Stale epochs older than its own
 * newest learned epoch. The onward payee receives on a ticket of its own,
 * unexpired in the payee's newest learned epoch and expiring within
 * TicketLife epochs of it, and only in an entry dated at least G epochs
 * before that ticket's expiry, its sync deadline (the receiving margin).
 * Under TimingRule it accepts only if the agreement's expiry falls after
 * its sync deadline; both are fixed epoch numbers, so the check needs no
 * view of the current epoch. Under PayeesSync it records both locks by its
 * sync deadline; the claim itself it may record at any time until the
 * soft-expiry deadline (RecordOnward).
 *
 * Each lock is dated by its seen root, and the agreement's expiry falls at
 * least G epochs after it: an honest party's seen root is its own newest
 * learned epoch, while a dishonest party may backdate its lock up to Stale
 * epochs older than that, as far as the counterparty accepts.
 *
 * Epochs are sequence numbers. The clerk advances the epoch, now, by one at
 * each regular update (Tick), and early on new evidence of a double spend
 * (Roll), at most RollBudget times between two regular updates. No rule
 * depends on which: a party or payee sees neither now nor which updates
 * were early, only its newest learned epoch, up to PayeeLag behind now. A
 * party or onward payee that syncs records by its deadline: the epoch
 * doesn't pass that deadline with a lock it must record unrecorded while it
 * can still be recorded, nor pass the epoch before the soft-expiry deadline
 * with a claim it holds unrecorded (Overdue). The timing rule alone keeps
 * the onward payee safe, since its deadline falls before the expiry, and a
 * lock's shard records locks until the epoch after the expiry starts there.
 * The receiving margin gives it the time to do so: its entry is dated at
 * least G epochs before its sync deadline and at most Stale + PayeeLag
 * epochs before now, and two regular updates, with the early rolls before
 * each, bring at most 2 * (RollBudget + 1) epochs, so with
 * G >= 2 * (RollBudget + 1) + Stale + PayeeLag every onward payment leaves
 * its payee at least one whole regular interval, two regular updates,
 * before its sync deadline. An honest party's lock, dated by its own newest
 * learned epoch, likewise leaves it at least one whole regular interval
 * before the expiry whenever G >= 2 * (RollBudget + 1) + PayeeLag
 * (HasIntervalOnward and HasIntervalLock; HasInterval states both).
 *
 * Sanity variants, each switching off one rule:
 *   TimingRule = FALSE        a payee accepts a claimed token whatever its
 *                             sync deadline;
 *   PayeesSync = FALSE        a payee may let its receiving ticket expire
 *                             without recording the locks, a late payee;
 *   PartiesSync = FALSE       an honest party may let the cut-off pass
 *                             without recording its own lock;
 *   OwnGrounds = TRUE         a completion's ground is the requester's own
 *                             release, not a recorded claim;
 *   OtherCutOff = FALSE       a timeout's grounds are its own shard past the
 *                             cut-off with no lock recorded in the other
 *                             shard, which may still record one;
 *   ClaimEarly = TRUE         a claim is recorded before the counterparty's
 *                             lock is;
 *   OwnerSignsTimeout = TRUE  a timeout is signed by the owner's lock key
 *                             instead of being an unsigned entry checked
 *                             against its grounds;
 *   LateTimeout = FALSE       a lock not recorded by its own shard's cut-off
 *                             times out only on the counterparty's grounds;
 *   RecoverFromLock = FALSE   a lost owner's recovery wallet doesn't recover
 *                             its token;
 *   FinishBySoft = FALSE      an honest party, or an onward payee, may leave
 *                             a claim it holds unrecorded past the
 *                             soft-expiry deadline.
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
    PayeesSync,  \* Onward payees record both locks by their sync deadline
    PartiesSync, \* Honest parties record their own lock by the expiry
    OwnGrounds,  \* Sanity: a completion grounded by the requester's own release
    CheckLock,   \* An honest party releases, and pays on, only against a recorded lock
    OtherCutOff, \* A timeout waits for the counterparty's shard to pass the cut-off
    ClaimEarly,  \* Sanity: a claim is recorded without the counterparty's lock recorded
    OwnerSignsTimeout, \* Sanity: the owner's lock key signs a timeout
    Lost,        \* Honest parties that may lose their wallet
    SoftDeadline, \* Both tokens' soft-expiry deadline, after the agreement's expiry
    RecoverFromLock, \* A lost owner's recovery wallet recovers its token from the soft-expiry deadline
    FinishBySoft, \* Honest parties and onward payees record the claims they hold before the soft-expiry deadline
    LateTimeout   \* A lock not recorded by its own shard's cut-off times out on that ground alone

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
    toSig,    \* Parties whose lock key signed a timeout (only under OwnerSignsTimeout)
    hasRel,   \* hasRel[p]: releases p holds, by party
    lockRec,  \* lockRec[t]: t's lock is recorded in t's shard
    log,      \* log[t]: in t's shard: "none", "other", "swap" or "rec"
    ep,       \* ep[t]: the epoch t's shard has started, now or one behind it
    onward,   \* Tokens a later payee accepted offline from their claimant
    syncBy,   \* syncBy[t]: the sync deadline of t's onward payee, its receiving ticket's expiry
    onUpd,    \* onUpd[t]: regular updates since t's onward payee was paid, counted up to two
    lockUpd,  \* lockUpd[p]: regular updates since p locked, counted up to two
    gone      \* Parties whose wallet is lost

vars == <<now, rolls, locked, bad, holds, rel, toSig, hasRel, lockRec, log, ep,
          onward, syncBy, onUpd, lockUpd, gone>>

\* A lock and an onward payment are possible: dated by a fresh root, G
\* epochs before the expiry, and to a payee with a fresh view on a ticket
\* expiring G epochs after its entry, before the expiry.
ASSUME G < Expiry /\ G <= TicketLife
\* An onward payee's sync deadline is never already past when it is paid:
\* G covers at least the backdating and the lag. Beyond that, no safety
\* property depends on G; HasInterval does.
ASSUME G >= Stale + PayeeLag
\* No agreement outlasts either token's soft-expiry deadline, so no recovery
\* opens on either token before the cut-off.
ASSUME SoftDeadline > Expiry
ASSUME Lost \subseteq P /\ Lost \cap Dishonest = {}

\* p still acts: its wallet isn't lost.
Active(p) == p \notin gone

Init ==
    /\ now = 0 /\ rolls = 0 /\ locked = {} /\ bad = {}
    /\ holds = [p \in P |-> {}]
    /\ rel = {} /\ toSig = {} /\ hasRel = [p \in P |-> {}]
    /\ lockRec = [t \in Toks |-> FALSE]
    /\ log = [t \in Toks |-> "none"] /\ ep = [t \in Toks |-> 0]
    /\ onward = {} /\ syncBy = [t \in Toks |-> 0] /\ onUpd = [t \in Toks |-> 0]
    /\ lockUpd = [p \in P |-> 0] /\ gone = {}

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

\* t's lock can still be recorded: it is sound, unrecorded, and t's shard
\* hasn't passed the cut-off.
LockRecordable(t) ==
    /\ Owner(t) \in locked /\ Owner(t) \notin bad
    /\ ~lockRec[t] /\ log[t] = "none" /\ ~PastCutOff(t)

\* A claim of t, by release or completion, can be recorded: t's lock is
\* recorded, or is recorded with it, and the counterparty's lock is recorded.
ClaimGate(t) ==
    /\ log[t] = "none"
    /\ lockRec[t] \/ LockRecordable(t)
    /\ ClaimEarly \/ lockRec[OtherTok(t)]

\* Recording t's claim, with its lock if not yet recorded.
Settle(t) ==
    /\ log' = [log EXCEPT ![t] = "other"]
    /\ lockRec' = [lockRec EXCEPT ![t] = TRUE]

\* Under PartiesSync an honest party whose wallet isn't lost records its own
\* lock by the expiry, and under PayeesSync an onward payee records both
\* locks by its sync deadline: the epoch doesn't pass that deadline with
\* such a lock unrecorded while it can still be recorded. (A lock over a
\* spent token, which can never be recorded, doesn't hold the epoch back.)
\* Under FinishBySoft the epoch doesn't pass the one before the soft-expiry
\* deadline while an honest party whose wallet isn't lost, with both locks
\* recorded, hasn't got the other token (it releases, records its own
\* claim, and the other token completes to it), or while an onward payee's
\* claim can be recorded and isn't.
Overdue ==
    \/ PartiesSync /\ \E p \in P : Honest(p) /\ Active(p) /\ now >= Expiry /\ LockRecordable(Tok(p))
    \/ PayeesSync /\ \E t \in onward : now >= syncBy[t] /\ \E u \in Toks : LockRecordable(u)
    \/ /\ FinishBySoft /\ now + 1 >= SoftDeadline
       /\ \/ \E p \in P : /\ Honest(p) /\ Active(p)
                         /\ lockRec[Tok(p)] /\ lockRec[Tok(Other(p))]
                         /\ log[Tok(Other(p))] = "none"
          \/ \E t \in onward : ClaimGate(t)

\* The clerk rolls no epoch forward while a shard hasn't started the current
\* one.
AllStarted == \A t \in Toks : ep[t] = now

\* The next epoch, at a regular update.
Tick ==
    /\ now < MaxTime /\ ~Overdue /\ AllStarted
    /\ now' = now + 1 /\ rolls' = 0
    /\ onUpd' = [t \in Toks |-> IF t \in onward /\ onUpd[t] < 2 THEN onUpd[t] + 1 ELSE onUpd[t]]
    /\ lockUpd' = [p \in P |-> IF p \in locked /\ lockUpd[p] < 2 THEN lockUpd[p] + 1 ELSE lockUpd[p]]
    /\ UNCHANGED <<locked, bad, holds, rel, toSig, hasRel, lockRec, log, ep, onward, syncBy, gone>>

\* The next epoch, rolled early, within the roll budget.
Roll ==
    /\ now < MaxTime /\ ~Overdue /\ AllStarted /\ rolls < RollBudget
    /\ now' = now + 1 /\ rolls' = rolls + 1
    /\ UNCHANGED <<locked, bad, holds, rel, toSig, hasRel, lockRec, log, ep, onward, syncBy, onUpd, lockUpd, gone>>

\* The clerk's epoch update reaches t's shard, which starts the current
\* epoch.
StartEpoch(t) ==
    /\ ep[t] < now
    /\ ep' = [ep EXCEPT ![t] = now]
    /\ UNCHANGED <<now, rolls, locked, bad, holds, rel, toSig, hasRel, lockRec, log, onward, syncBy, onUpd, lockUpd, gone>>

\* An honest party in Lost loses its wallet.
Lose(p) ==
    /\ p \in Lost /\ Active(p)
    /\ gone' = gone \cup {p}
    /\ UNCHANGED <<now, rolls, locked, bad, holds, rel, toSig, hasRel, lockRec, log, ep, onward, syncBy, onUpd, lockUpd>>

\* p locks its token, dated by a seen root at least G epochs before the
\* agreement's expiry: an honest party's own newest learned epoch, or for a
\* dishonest one any date its counterparty accepts.
Lock(p, isBad) ==
    /\ Active(p) /\ p \notin locked
    /\ IF Honest(p) THEN \E v \in Views : v + G <= Expiry
                     ELSE \E v \in Views : \E d \in Dates(v) : d + G <= Expiry
    /\ isBad => p \in Dishonest
    /\ locked' = locked \cup {p}
    /\ bad' = IF isBad THEN bad \cup {p} ELSE bad
    /\ holds' = [holds EXCEPT ![p] = @ \cup {Tok(p)}]
    /\ UNCHANGED <<now, rolls, rel, toSig, hasRel, lockRec, log, ep, onward, syncBy, onUpd, lockUpd, gone>>

SendLock(p) ==
    /\ Active(p) /\ p \in locked /\ Tok(p) \notin holds[Other(p)]
    /\ holds' = [holds EXCEPT ![Other(p)] = @ \cup {Tok(p)}]
    /\ UNCHANGED <<now, rolls, locked, bad, rel, toSig, hasRel, lockRec, log, ep, onward, syncBy, onUpd, lockUpd, gone>>

\* t's lock is recorded in t's shard, through a verifier, until the cut-off,
\* by its owner, which always holds it, by the counterparty if it holds it,
\* or by an onward payee of either token, which carries both locks.
RecordLock(t) ==
    /\ LockRecordable(t)
    /\ Active(Owner(t)) \/ t \in holds[Other(Owner(t))] \/ onward # {}
    /\ lockRec' = [lockRec EXCEPT ![t] = TRUE]
    /\ UNCHANGED <<now, rolls, locked, bad, holds, rel, toSig, hasRel, log, ep, onward, syncBy, onUpd, lockUpd, gone>>

\* p's lock key signs its release. An honest party releases while its token
\* is unsettled, once it holds both locks or sees the other's recorded, and
\* under CheckLock only once the other's is recorded.
Release(p) ==
    /\ Active(p) /\ p \in locked /\ p \notin rel
    /\ Honest(p) => /\ log[Tok(p)] = "none"
                    /\ holds[p] = Toks \/ lockRec[Tok(Other(p))]
                    /\ CheckLock => lockRec[Tok(Other(p))]
    /\ rel' = rel \cup {p}
    /\ hasRel' = [hasRel EXCEPT ![p] = @ \cup {p}]
    /\ UNCHANGED <<now, rolls, locked, bad, holds, toSig, lockRec, log, ep, onward, syncBy, onUpd, lockUpd, gone>>

SendRel(p) ==
    /\ Active(p) /\ p \in rel /\ p \notin hasRel[Other(p)]
    /\ hasRel' = [hasRel EXCEPT ![Other(p)] = @ \cup {p}]
    /\ UNCHANGED <<now, rolls, locked, bad, holds, rel, toSig, lockRec, log, ep, onward, syncBy, onUpd, lockUpd, gone>>

\* The counterparty holds t's lock and its owner's release; an honest one
\* takes t only once it released its own token, or its own token is
\* already claimed.
CanClaim(t) ==
    LET q == Other(Owner(t)) IN
    /\ t \in holds[q] /\ Owner(t) \in hasRel[q]
    /\ Honest(q) => (q \in rel \/ log[Tok(q)] = "other")

RecordClaim(t) ==
    /\ ClaimGate(t) /\ CanClaim(t) /\ Active(Other(Owner(t)))
    /\ Settle(t)
    /\ UNCHANGED <<now, rolls, locked, bad, holds, rel, toSig, hasRel, ep, onward, syncBy, onUpd, lockUpd, gone>>

\* The owner of t can always record its own release itself.
RecordOwn(t) ==
    /\ ClaimGate(t) /\ Owner(t) \in rel /\ Active(Owner(t))
    /\ Settle(t)
    /\ UNCHANGED <<now, rolls, locked, bad, holds, rel, toSig, hasRel, ep, onward, syncBy, onUpd, lockUpd, gone>>

\* The claimant of t pays it on, offline, with both locks, in an entry
\* dated d, to a payee whose newest learned epoch is v and whose sync
\* deadline is te; under TimingRule the payee accepts only if the
\* agreement's expiry falls after te. Under CheckLock an honest claimant
\* pays on only once both locks are recorded. (That the entry's seen root
\* is no earlier than the claim's, the lock's, isn't modelled, which only
\* widens the dates a payer may use. The payee applies its acceptance rules
\* to both locks' tokens; under TimingRule the soft-expiry rule it applies
\* to each always passes, since its sync deadline falls before the expiry
\* and both tokens' soft-expiry deadline after it.)
Onward(t) ==
    LET q == Other(Owner(t)) IN
    /\ Active(q)
    /\ t \notin onward /\ Owner(t) \in locked /\ q \in locked /\ CanClaim(t)
    /\ (Honest(q) /\ CheckLock) => (lockRec[t] /\ lockRec[Tok(q)])
    /\ \E v \in Views : \E d \in Dates(v) : \E te \in Deadlines(v, d) :
         /\ TimingRule => te < Expiry
         /\ syncBy' = [syncBy EXCEPT ![t] = te]
    /\ onward' = onward \cup {t}
    /\ onUpd' = [onUpd EXCEPT ![t] = 0]
    /\ UNCHANGED <<now, rolls, locked, bad, holds, rel, toSig, hasRel, lockRec, log, ep, lockUpd, gone>>

\* The onward payee records the claim, at any time once it can be.
RecordOnward(t) ==
    /\ t \in onward /\ ClaimGate(t)
    /\ Settle(t)
    /\ UNCHANGED <<now, rolls, locked, bad, holds, rel, toSig, hasRel, ep, onward, syncBy, onUpd, lockUpd, gone>>

\* t completes to its counterparty once a verifier finds the other token's
\* claim recorded in the other token's shard: t's claim entry, carrying
\* those grounds instead of the owner's signature, at anyone's request.
\* Under OwnGrounds, the requester's own release suffices.
Complete(t) ==
    LET q == Other(Owner(t)) IN
    /\ ClaimGate(t)
    /\ IF OwnGrounds THEN q \in rel ELSE log[OtherTok(t)] = "other"
    /\ Settle(t)
    /\ UNCHANGED <<now, rolls, locked, bad, holds, rel, toSig, hasRel, ep, onward, syncBy, onUpd, lockUpd, gone>>

\* t goes to the swap service, online, once a verifier finds the
\* counterparty's shard past its cut-off with no lock under the agreement
\* recorded there, or, under LateTimeout, t's own shard past its cut-off
\* with t's lock unrecorded: an unsigned entry, checked against those
\* grounds, which the owner presents with the agreement's and payout tag's
\* openings; the swap service pays the owner under the lock's payout tag.
\* If t's lock isn't recorded, the timeout carries it, and a lock recorded
\* that way grounds no claim, so lockRec stays as it was. Under
\* OtherCutOff = FALSE, the counterparty's grounds are read once t's own
\* shard is past the cut-off. Under OwnerSignsTimeout, t's lock key signs
\* it.
Timeout(t) ==
    /\ log[t] = "none" /\ Owner(t) \in locked /\ Owner(t) \notin bad /\ Active(Owner(t))
    /\ \/ /\ IF OtherCutOff THEN PastCutOff(OtherTok(t)) ELSE PastCutOff(t)
          /\ ~lockRec[OtherTok(t)]
       \/ LateTimeout /\ PastCutOff(t) /\ ~lockRec[t]
    /\ log' = [log EXCEPT ![t] = "swap"]
    /\ toSig' = IF OwnerSignsTimeout THEN toSig \cup {Owner(t)} ELSE toSig
    /\ UNCHANGED <<now, rolls, locked, bad, holds, rel, hasRel, lockRec, ep, onward, syncBy, onUpd, lockUpd, gone>>

\* From t's soft-expiry deadline in its shard, the recovery wallet of t's
\* lost owner recovers t, one hop to the recovery wallet, if no claim of t
\* is recorded by then: from the lock point if t's lock is recorded, or
\* else from the point before it. It needs no openings.
RecoverLost(t) ==
    /\ RecoverFromLock /\ Owner(t) \in gone /\ Owner(t) \in locked
    /\ ep[t] >= SoftDeadline /\ log[t] = "none"
    /\ log' = [log EXCEPT ![t] = "rec"]
    /\ UNCHANGED <<now, rolls, locked, bad, holds, rel, toSig, hasRel, lockRec, ep, onward, syncBy, onUpd, lockUpd, gone>>

Next ==
    \/ Tick \/ Roll
    \/ \E p \in P : Lose(p) \/ SendLock(p) \/ Release(p) \/ SendRel(p) \/ \E x \in BOOLEAN : Lock(p, x)
    \/ \E t \in Toks :
         \/ StartEpoch(t) \/ RecordLock(t) \/ RecordClaim(t) \/ RecordOwn(t)
         \/ Onward(t) \/ RecordOnward(t) \/ Complete(t) \/ Timeout(t) \/ RecoverLost(t)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* An honest party never loses its token without getting, or still being
\* able to get, the other's: it never ends with its token gone to the
\* counterparty and the other's gone to the swap service, nor with its token
\* gone and the other's lock unsound, nor with both locks recorded, so that
\* its token can go only to the counterparty unless its own wallet is lost
\* too, and the other's recovered by its lost owner's recovery wallet. A
\* timeout pays the owner fresh tokens of equal value, so a token gone to
\* the swap service is no loss. Expected to FAIL with FinishBySoft = FALSE
\* and a lost party.
Fair ==
    \A p \in P : Honest(p) =>
        /\ ~(log[Tok(p)] = "other" /\ (log[Tok(Other(p))] = "swap" \/ Other(p) \in bad))
        /\ ~(/\ log[Tok(Other(p))] = "rec" /\ lockRec[Tok(p)] /\ lockRec[Tok(Other(p))]
             /\ (Active(p) \/ log[Tok(p)] = "other"))

\* No agreement ends half claimed and half timed out.
OneOutcome == ~(\E t, u \in Toks : log[t] = "other" /\ log[u] = "swap")

\* Exactly one of claim and timeout is ever possible for a token: never both
\* a claim or completion and a timeout enabled.
ClaimExit(t) ==
    RecordClaim(t) \/ RecordOwn(t) \/ RecordOnward(t) \/ Complete(t)
OneExit == \A t \in Toks : ~(ENABLED ClaimExit(t) /\ ENABLED Timeout(t))

\* Once both locks are recorded, both tokens are terminal: neither ever goes
\* to the swap service. (A lost owner's token may still go back to its
\* recovery wallet from its soft-expiry deadline, if no claim of it is
\* recorded by then.)
Terminal == (\A t \in Toks : lockRec[t]) => \A t \in Toks : log[t] # "swap"

\* An honest party's lock key signs one entry: never both a release and a
\* timeout, which would be two entries from the lock point under one key,
\* evidence against it. Has content only under OwnerSignsTimeout.
LockKeyOnce == \A p \in P : Honest(p) => ~(p \in rel /\ p \in toSig)

\* A later payee that accepted a claimed token offline is displaced by a
\* timeout, or by a lost owner's recovery, only when the claimant's own
\* lock, the counterparty commitment the claim needs, is over a spent token:
\* the payee absorbs a double spend with evidence against the claimant, as
\* with any offline payment. A claim from a lock over a spent token is
\* never recorded at all: its payee holds a token that lost to the earlier
\* entry, with evidence against the locker.
OnwardSafe == \A t \in onward : log[t] \in {"swap", "rec"} => Other(Owner(t)) \in bad

\* A later payee that accepted a claimed token offline keeps it: both locks
\* the claim rests on are sound, and the token neither times out nor goes
\* back to its owner's recovery wallet. Holds while
\* a dishonest party's lock is claimed or relied on only by an honest party
\* that saw it recorded (CheckLock); expected to FAIL when both parties are
\* dishonest, or with CheckLock = FALSE.
OnwardKeeps ==
    \A t \in onward : Owner(t) \notin bad /\ Other(Owner(t)) \notin bad /\ log[t] \notin {"swap", "rec"}

\* A later payee that accepted a claimed token offline, both locks its claim
\* rests on sound, can record the claim once both shards are past the
\* cut-off, if it isn't recorded already: the claim's own lock, not only the
\* counterparty's, is recorded by then.
OnwardRecordable ==
    \A t \in onward :
        (/\ \A u \in Toks : PastCutOff(u)
         /\ Owner(t) \notin bad /\ Other(Owner(t)) \notin bad)
            => (log[t] = "other" \/ ENABLED RecordOnward(t))

\* Every onward payment leaves its payee at least one whole regular interval
\* to record the locks: by the time the epoch reaches its sync deadline, two
\* regular updates have come since it was paid. Expected to FAIL with a
\* margin below 2 * (RollBudget + 1) + Stale + PayeeLag, the onward payee's
\* need.
HasIntervalOnward == \A t \in onward : now >= syncBy[t] => onUpd[t] >= 2

\* Every honest party's lock leaves it at least one whole regular interval
\* before the expiry. Expected to FAIL with a margin below
\* 2 * (RollBudget + 1) + PayeeLag, an honest lock's need.
HasIntervalLock == \A p \in locked : (Honest(p) /\ now >= Expiry) => lockUpd[p] >= 2

HasInterval == HasIntervalOnward /\ HasIntervalLock

\* A party that never released has its token moved to the counterparty only
\* by a completion, once the other token's claim is recorded: nobody can
\* claim it.
NoClaimWithoutRelease ==
    \A t \in Toks : (log[t] = "other" /\ Owner(t) \notin rel)
        => log[OtherTok(t)] = "other"

\* Once both locks are recorded, an honest party with its token unsettled
\* finishes alone, at any time: it can release, and once it has, record its
\* own claim, after which the other token completes to it (CanComplete).
LockHolderCanSettle ==
    \A p \in P :
        (/\ Honest(p) /\ Active(p) /\ p \in locked /\ log[Tok(p)] = "none"
         /\ lockRec[Tok(p)] /\ lockRec[Tok(Other(p))])
            => ENABLED (Release(p) \/ RecordOwn(Tok(p)))

\* Nobody is stuck: once both shards are past the cut-off, an honest party's
\* unsettled token can time out, or both locks are recorded, and the party
\* finishes alone (LockHolderCanSettle). A lost party's token has its exit
\* from its soft-expiry deadline (LostOwnerHasExit). Expected to FAIL with
\* PartiesSync = FALSE and LateTimeout = FALSE.
NotStuck ==
    \A p \in P :
        (/\ Honest(p) /\ Active(p) /\ p \in locked /\ log[Tok(p)] = "none"
         /\ \A u \in Toks : PastCutOff(u))
            => (ENABLED Timeout(Tok(p)) \/ (lockRec[Tok(p)] /\ lockRec[Tok(Other(p))]))

\* An honest party whose token went to the counterparty can get the other's,
\* once its own claim is recorded.
CanComplete ==
    \A p \in P : (Honest(p) /\ log[Tok(p)] = "other" /\ log[Tok(Other(p))] = "none") =>
        ENABLED Complete(Tok(Other(p)))

\* A locked token whose owner's wallet is lost has an exit: from its
\* soft-expiry deadline it is settled (claimed, or timed out before the
\* loss) or its owner's recovery wallet can recover it. Expected to FAIL
\* with RecoverFromLock = FALSE, against a counterparty that never
\* releases.
LostOwnerHasExit ==
    \A p \in gone :
        (p \in locked /\ ep[Tok(p)] >= SoftDeadline)
            => (log[Tok(p)] # "none" \/ ENABLED RecoverLost(Tok(p)))

=============================================================================
