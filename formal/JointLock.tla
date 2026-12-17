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
 * claim of the token to the counterparty (Release). Each party backs up the
 * agreement with its own lock, and under BackupRelease its release.
 *
 * Each shard starts each epoch when the clerk's epoch update reaches it
 * (StartEpoch); the clerk rolls no epoch forward while a shard hasn't
 * started the current one, so a shard is at most one epoch behind the
 * network. A shard's cut-off is the epoch after the expiry starting there.
 * A shard records a lock under the agreement until its cut-off
 * (RecordLock), by anyone holding the lock entry, which is all recording it
 * needs; a lock recorded by its cut-off is the token's commitment. After
 * the cut-off a lock is recorded only late, together with its own timeout
 * or with a completion to a releaser, never both, and a late lock is no
 * commitment.
 *
 * Outcomes for each token, recorded in its own shard:
 *   "other"  moved to the counterparty: by its claim, the owner's release
 *            (RecordClaim, RecordOwn, RecordOnward), recorded once the
 *            token's own lock is recorded by its cut-off, and then at any
 *            time, with no check of the counterparty's lock, unless a
 *            timeout of the counterparty's token has barred it; in a mutual
 *            release each side records the release it received. Or by a
 *            completion (Complete), the same claim entry carrying as grounds
 *            the agreement and the releaser's claim of the other token,
 *            recorded in the other token's shard: the releaser shows the
 *            agreement, its released token and this token's lock, and the
 *            verifier records this lock with the completion, late if need
 *            be. A releaser that lost its wallet shows the agreement from
 *            its backup, and the lock only as the tokenmap records it.
 *            Recording a claim records its own lock with it, if that lock is
 *            still recordable;
 *   "swap"   moved to the swap service (Timeout), an unsigned entry the
 *            owner, online, presents with the agreement and the payout tag's
 *            opening, while no claim is recorded on the counterparty's lock,
 *            whose grounds are the counterparty's shard past its cut-off
 *            with no lock under the agreement recorded there, or, under
 *            LateTimeout, the token's own lock not recorded by its own
 *            shard's cut-off, whatever the counterparty's shard holds, in
 *            which case the lock is recorded with the timeout and grounds no
 *            claim; the swap service pays the owner fresh tokens of equal
 *            value under the lock's payout tag. Since the agreement is shown,
 *            under TimeoutBars the timeout bars the claim of the
 *            counterparty's lock;
 *   "rec"    recovered by its owner's recovery wallet (RecoverLost), from
 *            the token's soft-expiry deadline, SoftDeadline, which falls
 *            after the expiry, if no claim of it is recorded by then: from
 *            the lock point if the lock is recorded, or else from the point
 *            before it, one hop to the recovery wallet, needing no
 *            agreement. Here an honest owner does so only once its wallet
 *            is lost; a dishonest owner may whenever the shard allows it.
 * A recorded claim bars the counterparty's timeout, and a timeout bars the
 * counterparty's claim, so no exchange ends half claimed and half swapped.
 * Once both locks are recorded by the cut-off, both tokens are terminal:
 * neither ever goes to the swap service (Terminal), and only its owner's
 * recovery wallet takes one elsewhere than its agreed destination, from the
 * soft-expiry deadline. A verifier reports truthfully what each shard
 * recorded; shards check every ground; no party or service decides
 * anything.
 *
 * An honest party in Lost may lose its wallet (Lose), after which it does
 * nothing more but, from its backup, record its own release (under
 * BackupRelease) and complete the counterparty's token whose lock is
 * recorded, once its own claim is recorded; its token can't time out. The
 * counterparty, or an onward payee, may still record the lost party's
 * lock, which it holds. No one chooses a new destination: a lost owner's token goes to its agreed destination by a
 * claim recorded before its soft-expiry deadline, or back to its owner's
 * recovery wallet after it. So a counterparty that hasn't finished by then
 * loses that token, as a payee that didn't sync; under FinishBySoft an
 * honest party, a lost releaser restoring from its backup included, and an
 * onward payee finish before the soft-expiry deadline: each records the
 * claims it holds, and a releaser completes the counterparty's token.
 *
 * An honest party records its own lock (PartiesSync) and the counterparty's
 * lock it holds (OtherSync) by the expiry. It releases while its token is
 * unsettled, at the exchange, by the expiry, once it holds both locks (or
 * sees the other's recorded, asking a verifier by the lock point the
 * agreement names), even before the other's lock is recorded; its claim
 * then records on its own lock alone, so a release against a lock over a
 * spent token loses its token to a double spend, with evidence against the
 * locker. Under CheckLock it releases, and pays on, only once the other's
 * lock is recorded, which guards it (NoDoubleSpendLoss) and its onward
 * payees (OnwardKeeps). Having released, it records its own release only
 * to finish the exchange, and times out only when it can't finish. The
 * counterparty may pay a claimed token on offline (Onward), carrying both
 * locks, in an entry dated by its seen root, which the payee accepts up to
 * Stale epochs older than its own newest learned epoch. The onward payee
 * receives on a ticket of its own, unexpired in the payee's newest learned
 * epoch and expiring within TicketLife epochs of it, and only in an entry
 * dated at least G epochs before that ticket's expiry, its sync deadline
 * (the receiving margin). Under TimingRule it accepts only if the
 * agreement's expiry falls after its sync deadline; both are fixed epoch
 * numbers, so the check needs no view of the current epoch. Under
 * PayeesSync it records both locks by its sync deadline, and the claim with
 * them (RecordOnward).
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
 * doesn't pass that deadline with a lock or claim it must record unrecorded
 * while it can still be recorded, nor pass the epoch before the soft-expiry
 * deadline with an exchange it can finish unfinished (Overdue). The timing
 * rule alone keeps the onward payee safe, since its deadline falls before
 * the expiry, and a lock's shard records locks until the epoch after the
 * expiry starts there. The receiving margin gives it the time to do so: its
 * entry is dated at least G epochs before its sync deadline and at most
 * Stale + PayeeLag epochs before now, and two regular updates, with the
 * early rolls before each, bring at most 2 * (RollBudget + 1) epochs, so
 * with G >= 2 * (RollBudget + 1) + Stale + PayeeLag every onward payment
 * leaves its payee at least one whole regular interval, two regular
 * updates, before its sync deadline. An honest party's lock, dated by its
 * own newest learned epoch, likewise leaves it at least one whole regular
 * interval before the expiry whenever G >= 2 * (RollBudget + 1) + PayeeLag
 * (HasIntervalOnward and HasIntervalLock; HasInterval states both).
 *
 * Sanity variants, each switching off one rule:
 *   TimingRule = FALSE        a payee accepts a claimed token whatever its
 *                             sync deadline;
 *   PayeesSync = FALSE        a payee may let its receiving ticket expire
 *                             without recording the locks, a late payee;
 *   PartiesSync = FALSE       an honest party may let the cut-off pass
 *                             without recording its own lock;
 *   OtherSync = FALSE         an honest party may let the cut-off pass
 *                             without recording the counterparty's lock it
 *                             holds;
 *   OwnGrounds = TRUE         a completion's ground is the requester's own
 *                             release, not a recorded claim;
 *   OtherCutOff = FALSE       a timeout's grounds are its own shard past the
 *                             cut-off with no lock recorded in the other
 *                             shard, which may still record one;
 *   TimeoutBars = FALSE       a timeout doesn't bar the counterparty's
 *                             claim;
 *   OwnerSignsTimeout = TRUE  a timeout is signed by the owner's lock key
 *                             instead of being an unsigned entry checked
 *                             against its grounds;
 *   LateTimeout = FALSE       a lock not recorded by its own shard's cut-off
 *                             times out only on the counterparty's grounds;
 *   RecoverFromLock = FALSE   a lost owner's recovery wallet doesn't recover
 *                             its token;
 *   FinishBySoft = FALSE      an honest party, or an onward payee, may leave
 *                             an exchange it can finish unfinished past the
 *                             soft-expiry deadline;
 *   BackupRelease = FALSE     a wallet backs up the agreement and its lock,
 *                             not its release, so a lost releaser completes
 *                             only once the counterparty records its claim.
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
    PayeesSync,  \* Onward payees record both locks, and the claim with them, by their sync deadline
    PartiesSync, \* Honest parties record their own lock by the expiry
    OtherSync,   \* Honest parties record the counterparty's lock they hold by the expiry
    OwnGrounds,  \* Sanity: a completion grounded by the requester's own release
    CheckLock,   \* An honest party releases, and pays on, only against a recorded lock
    OtherCutOff, \* A timeout waits for the counterparty's shard to pass the cut-off
    TimeoutBars, \* A timeout bars the counterparty's claim
    OwnerSignsTimeout, \* Sanity: the owner's lock key signs a timeout
    Lost,        \* Honest parties that may lose their wallet
    SoftDeadline, \* Both tokens' soft-expiry deadline, after the agreement's expiry
    RecoverFromLock, \* A lost owner's recovery wallet recovers its token from the soft-expiry deadline
    FinishBySoft, \* Honest parties and onward payees finish what they can before the soft-expiry deadline
    LateTimeout,  \* A lock not recorded by its own shard's cut-off times out on that ground alone
    BackupRelease \* A wallet backs up its release with the agreement, so a lost releaser presents its claim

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
    lockRec,  \* lockRec[t]: t's lock is recorded in t's shard by its cut-off, a commitment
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

\* t's lock can still be recorded as a commitment: it is sound, unrecorded,
\* and t's shard hasn't passed the cut-off.
LockRecordable(t) ==
    /\ Owner(t) \in locked /\ Owner(t) \notin bad
    /\ ~lockRec[t] /\ log[t] = "none" /\ ~PastCutOff(t)

\* t's claim is barred: under TimeoutBars, the counterparty's token timed
\* out.
Barred(t) == TimeoutBars /\ log[OtherTok(t)] = "swap"

\* A claim of t, by release, can be recorded: t's lock is recorded by its
\* cut-off, or is recorded with the claim before it, and no timeout of the
\* counterparty's token has barred it. The counterparty's lock isn't
\* checked.
ClaimGate(t) ==
    /\ log[t] = "none"
    /\ lockRec[t] \/ LockRecordable(t)
    /\ ~Barred(t)

\* Recording t's claim, with its lock if not yet recorded.
Settle(t) ==
    /\ log' = [log EXCEPT ![t] = "other"]
    /\ lockRec' = [lockRec EXCEPT ![t] = TRUE]

\* t can complete to its counterparty, the releaser q: t's lock is sound
\* and t unsettled; q's claim of its own token is recorded (under
\* OwnGrounds, q released); and the verifier has t's lock, recorded in t's
\* shard or shown by q, which holds it while its wallet isn't lost. A lost
\* releaser shows the agreement from its backup, which holds its own lock,
\* not the counterparty's.
CompleteOK(t) ==
    LET q == Other(Owner(t)) IN
    /\ log[t] = "none" /\ Owner(t) \in locked /\ Owner(t) \notin bad
    /\ IF OwnGrounds THEN q \in rel ELSE log[Tok(q)] = "other"
    /\ lockRec[t] \/ (Active(q) /\ t \in holds[q])

\* An honest party p can finish the exchange and hasn't: the counterparty's
\* token is unsettled, and p, its wallet not lost, holds both locks
\* recorded; or p released with its claim still recordable, from its wallet
\* or, under BackupRelease, from its backup once the other's lock is
\* recorded; or p's own claim is recorded and the counterparty's token can
\* complete to it, from p's wallet or, once p's wallet is lost, from its
\* backup.
FinishPending(p) ==
    /\ Honest(p) /\ log[Tok(Other(p))] = "none"
    /\ \/ Active(p) /\ lockRec[Tok(p)] /\ lockRec[Tok(Other(p))]
       \/ /\ p \in rel /\ ClaimGate(Tok(p))
          /\ Active(p) \/ (BackupRelease /\ lockRec[Tok(Other(p))])
       \/ log[Tok(p)] = "other" /\ CompleteOK(Tok(Other(p)))

\* Under PartiesSync an honest party whose wallet isn't lost records its own
\* lock by the expiry, under OtherSync the counterparty's lock it holds, and
\* under PayeesSync an onward payee records both locks, and the claim with
\* them, by its sync deadline: the epoch doesn't pass that deadline with
\* such a lock or claim unrecorded while it can still be recorded. (A lock
\* over a spent token, which can never be recorded, doesn't hold the epoch
\* back.) Under FinishBySoft the epoch doesn't pass the one before the
\* soft-expiry deadline while an honest party can finish the exchange and
\* hasn't, or while an onward payee's claim can be recorded and isn't.
Overdue ==
    \/ PartiesSync /\ \E p \in P : Honest(p) /\ Active(p) /\ now >= Expiry /\ LockRecordable(Tok(p))
    \/ OtherSync /\ \E p \in P : /\ Honest(p) /\ Active(p) /\ now >= Expiry
                                /\ Tok(Other(p)) \in holds[p] /\ LockRecordable(Tok(Other(p)))
    \/ PayeesSync /\ \E t \in onward : now >= syncBy[t] /\ (ClaimGate(t) \/ \E u \in Toks : LockRecordable(u))
    \/ /\ FinishBySoft /\ now + 1 >= SoftDeadline
       /\ \/ \E p \in P : FinishPending(p)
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
    /\ \/ Active(Owner(t))
       \/ Active(Other(Owner(t))) /\ t \in holds[Other(Owner(t))]
       \/ onward # {}
    /\ lockRec' = [lockRec EXCEPT ![t] = TRUE]
    /\ UNCHANGED <<now, rolls, locked, bad, holds, rel, toSig, hasRel, log, ep, onward, syncBy, onUpd, lockUpd, gone>>

\* p's lock key signs its release. An honest party releases while its token
\* is unsettled, once it holds both locks or sees the other's recorded, and
\* under CheckLock only once the other's is recorded; and, unless the
\* other's lock is recorded, only by the expiry, at the exchange.
Release(p) ==
    /\ Active(p) /\ p \in locked /\ p \notin rel
    /\ Honest(p) => /\ log[Tok(p)] = "none"
                    /\ holds[p] = Toks \/ lockRec[Tok(Other(p))]
                    /\ CheckLock => lockRec[Tok(Other(p))]
                    /\ lockRec[Tok(Other(p))] \/ now <= Expiry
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

\* The counterparty records the release it received.
RecordClaim(t) ==
    /\ ClaimGate(t) /\ CanClaim(t) /\ Active(Other(Owner(t)))
    /\ Settle(t)
    /\ UNCHANGED <<now, rolls, locked, bad, holds, rel, toSig, hasRel, ep, onward, syncBy, onUpd, lockUpd, gone>>

\* The owner of t can always record its own release itself; once its
\* wallet is lost, under BackupRelease, from its backup. An honest owner
\* does so to finish the exchange, while the other token is unsettled or
\* already its own.
RecordOwn(t) ==
    /\ ClaimGate(t) /\ Owner(t) \in rel /\ (Active(Owner(t)) \/ BackupRelease)
    /\ Honest(Owner(t)) => log[OtherTok(t)] \in {"none", "other"}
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

\* The onward payee records the claim, once it can be.
RecordOnward(t) ==
    /\ t \in onward /\ ClaimGate(t)
    /\ Settle(t)
    /\ UNCHANGED <<now, rolls, locked, bad, holds, rel, toSig, hasRel, ep, onward, syncBy, onUpd, lockUpd, gone>>

\* t completes to its counterparty, the releaser, which shows a verifier the
\* agreement, its released token with its claim recorded in the other
\* token's shard, and t's lock: t's claim entry, carrying those grounds
\* instead of the owner's signature. The verifier records t's lock with it
\* if it isn't recorded yet: a commitment before t's shard's cut-off, and
\* after it a late lock, recorded with the completion. Under OwnGrounds, the
\* releaser's release suffices.
Complete(t) ==
    /\ CompleteOK(t)
    /\ log' = [log EXCEPT ![t] = "other"]
    /\ lockRec' = [lockRec EXCEPT ![t] = @ \/ ~PastCutOff(t)]
    /\ UNCHANGED <<now, rolls, locked, bad, holds, rel, toSig, hasRel, ep, onward, syncBy, onUpd, lockUpd, gone>>

\* t goes to the swap service, online, by its owner, which shows the
\* agreement, once a verifier finds no claim recorded on the counterparty's
\* lock and either the counterparty's shard past its cut-off with no lock
\* under the agreement recorded there, or, under LateTimeout, t's own shard
\* past its cut-off with t's lock unrecorded: an unsigned entry, checked
\* against those grounds, presented with the payout tag's opening; the swap
\* service pays the owner under the lock's payout tag. If t's lock isn't
\* recorded, the timeout carries it, and a lock recorded that way grounds no
\* claim and is no commitment, so lockRec stays as it was. The timeout bars
\* the counterparty's claim (Barred). An honest owner that released times
\* out only when it can't finish instead: its own claim can't be recorded,
\* or the counterparty's lock is over a spent token, which the verifier
\* finds when that lock loses to the earlier entry. Under OtherCutOff =
\* FALSE, the counterparty's grounds are read once t's own shard is past
\* the cut-off. Under OwnerSignsTimeout, t's lock key signs it.
Timeout(t) ==
    /\ log[t] = "none" /\ Owner(t) \in locked /\ Owner(t) \notin bad /\ Active(Owner(t))
    /\ (Honest(Owner(t)) /\ Owner(t) \in rel) => (~ClaimGate(t) \/ Other(Owner(t)) \in bad)
    /\ log[OtherTok(t)] # "other"
    /\ \/ /\ IF OtherCutOff THEN PastCutOff(OtherTok(t)) ELSE PastCutOff(t)
          /\ ~lockRec[OtherTok(t)]
       \/ LateTimeout /\ PastCutOff(t) /\ ~lockRec[t]
    /\ log' = [log EXCEPT ![t] = "swap"]
    /\ toSig' = IF OwnerSignsTimeout THEN toSig \cup {Owner(t)} ELSE toSig
    /\ UNCHANGED <<now, rolls, locked, bad, holds, rel, hasRel, lockRec, ep, onward, syncBy, onUpd, lockUpd, gone>>

\* From t's soft-expiry deadline in its shard, the recovery wallet of t's
\* owner recovers t, one hop to the recovery wallet, if no claim of t is
\* recorded by then: from the lock point if t's lock is recorded, or else
\* from the point before it. It needs no agreement. An honest owner does so
\* once its wallet is lost; a dishonest one whenever the shard allows it.
RecoverLost(t) ==
    /\ RecoverFromLock /\ (Owner(t) \in gone \/ ~Honest(Owner(t)))
    /\ Owner(t) \in locked /\ Owner(t) \notin bad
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
\* counterparty and the other's gone to the swap service or back to its
\* owner's recovery wallet, nor with both locks recorded, so that its token
\* can go only to the counterparty unless its own wallet is lost too, and
\* the other's recovered. A timeout pays the owner fresh tokens of equal
\* value, so a token gone to the swap service is no loss. A token lost to a
\* double spend, the counterparty's lock over a spent token, is
\* NoDoubleSpendLoss's case. Rests on the timeout's bar on the
\* counterparty's claim (expected to FAIL without it), and on the honest
\* party, a lost releaser restoring from its backup included, finishing
\* before the soft-expiry deadline (FinishBySoft; expected to FAIL without
\* it beside a lost party, and beside a lost releaser whose backup doesn't
\* hold its release). It doesn't rest on the honest party recording the
\* counterparty's lock by the expiry (OtherSync): one that doesn't may lose
\* the exchange (ReleaseCompletes), keeping its own token's timeout.
Fair ==
    \A p \in P : Honest(p) =>
        /\ ~(log[Tok(p)] = "other" /\ log[Tok(Other(p))] \in {"swap", "rec"})
        /\ ~(/\ log[Tok(Other(p))] = "rec" /\ lockRec[Tok(p)] /\ lockRec[Tok(Other(p))]
             /\ Active(p))

\* An honest party never gives its token against a lock over a spent token:
\* holds while it releases only once the other's lock is recorded
\* (CheckLock). A claim records on its own lock alone, so without CheckLock
\* a release against a lock that is never recorded is a double spend's loss,
\* with evidence against the locker, the risk of any offline payment;
\* expected to FAIL there.
NoDoubleSpendLoss ==
    \A p \in P : Honest(p) => ~(log[Tok(p)] = "other" /\ Other(p) \in bad)

\* An honest party's release against a sound lock is honored: neither token
\* goes to the swap service, so the exchange completes. Holds while it
\* records both locks it holds by the expiry (PartiesSync, OtherSync) and
\* keeps its wallet; expected to FAIL when it may let the cut-off pass
\* without the counterparty's lock: the counterparty records its own lock
\* late with its timeout, which bars the release, and the releaser keeps
\* only its own token's timeout.
ReleaseCompletes ==
    \A p \in P : (Honest(p) /\ p \in rel /\ Other(p) \notin bad)
        => \A t \in Toks : log[t] # "swap"

\* No agreement ends half claimed and half timed out.
OneOutcome == ~(\E t, u \in Toks : log[t] = "other" /\ log[u] = "swap")

\* Claims and timeouts.
ClaimExit(t) ==
    RecordClaim(t) \/ RecordOwn(t) \/ RecordOnward(t) \/ Complete(t)

\* One exit is decided for both tokens: once either token's claim is
\* recorded, neither can time out, and once either has timed out, neither
\* can be claimed. Until then a token may have both its claim and its
\* timeout enabled, and whichever is recorded first decides. Expected to
\* FAIL without the timeout's bar on the counterparty's claim.
OneExit ==
    \A t \in Toks :
        /\ log[t] = "other" => \A u \in Toks : ~ENABLED Timeout(u)
        /\ log[t] = "swap" => \A u \in Toks : ~ENABLED ClaimExit(u)

\* Once both locks are recorded by the cut-off, both tokens are terminal:
\* neither ever goes to the swap service. (A token may still go back to its
\* owner's recovery wallet from its soft-expiry deadline, if no claim of it
\* is recorded by then.)
Terminal == (\A t \in Toks : lockRec[t]) => \A t \in Toks : log[t] # "swap"

\* An honest party's lock key signs one entry: never both a release and a
\* timeout, which would be two entries from the lock point under one key,
\* evidence against it. Has content only under OwnerSignsTimeout.
LockKeyOnce == \A p \in P : Honest(p) => ~(p \in rel /\ p \in toSig)

\* A later payee that accepted a claimed token offline is never displaced
\* by a timeout or by a recovery: it records both locks and the claim by its
\* sync deadline, before either shard's cut-off, and the recorded claim bars
\* the counterparty's timeout. (A claim from a lock over a spent token is
\* never recorded at all: its payee holds a token that lost to the earlier
\* entry, with evidence against the locker; OnwardKeeps.)
OnwardSafe == \A t \in onward : log[t] \notin {"swap", "rec"}

\* A later payee that accepted a claimed token offline keeps it: the lock
\* the claim rests on is sound, and the token neither times out nor goes
\* back to its owner's recovery wallet. Holds while a dishonest party's
\* lock is claimed or relied on only by an honest party that saw it
\* recorded (CheckLock); expected to FAIL when both parties are dishonest,
\* or with CheckLock = FALSE.
OnwardKeeps ==
    \A t \in onward : Owner(t) \notin bad /\ log[t] \notin {"swap", "rec"}

\* A later payee that accepted a claimed token offline, the lock its claim
\* rests on sound, has the claim recorded once both shards are past the
\* cut-off, or can record it.
OnwardRecordable ==
    \A t \in onward :
        (/\ \A u \in Toks : PastCutOff(u)
         /\ Owner(t) \notin bad)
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

\* Nobody is stuck: once both shards are past the cut-off, an honest
\* party's unsettled token can time out, or the party already has the other
\* token, or it released and records its own claim, after which the other
\* token completes to it (CanComplete), or both locks are recorded and the
\* party finishes alone (LockHolderCanSettle). A lost party's token has its exit from its
\* soft-expiry deadline (LostOwnerHasExit). Expected to FAIL with
\* PartiesSync = FALSE and LateTimeout = FALSE.
NotStuck ==
    \A p \in P :
        (/\ Honest(p) /\ Active(p) /\ p \in locked /\ log[Tok(p)] = "none"
         /\ \A u \in Toks : PastCutOff(u))
            => \/ ENABLED Timeout(Tok(p))
               \/ log[Tok(Other(p))] = "other"
               \/ ENABLED RecordOwn(Tok(p))
               \/ lockRec[Tok(p)] /\ lockRec[Tok(Other(p))]

\* An honest party whose token went to the counterparty, against a sound
\* lock, can get the other's: the verifier records the other's lock with
\* the completion, late if need be.
CanComplete ==
    \A p \in P :
        (/\ Honest(p) /\ Other(p) \notin bad
         /\ log[Tok(p)] = "other" /\ log[Tok(Other(p))] = "none")
            => ENABLED Complete(Tok(Other(p)))

\* A locked token whose owner's wallet is lost has an exit: from its
\* soft-expiry deadline it is settled (claimed, or timed out before the
\* loss) or its owner's recovery wallet can recover it. Expected to FAIL
\* with RecoverFromLock = FALSE, against a counterparty that never
\* releases.
LostOwnerHasExit ==
    \A p \in gone :
        (p \in locked /\ ep[Tok(p)] >= SoftDeadline)
            => (log[Tok(p)] # "none" \/ ENABLED RecoverLost(Tok(p)))

\* A lost releaser, its own claim recorded, can complete the counterparty's
\* token from its backup while that token is unsettled, once the
\* counterparty's lock is recorded, which it records by the expiry while it
\* keeps its wallet.
LostReleaserCompletes ==
    \A p \in gone :
        (/\ log[Tok(p)] = "other" /\ log[Tok(Other(p))] = "none"
         /\ lockRec[Tok(Other(p))])
            => ENABLED Complete(Tok(Other(p)))

=============================================================================
