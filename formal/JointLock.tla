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
 * lock entries (SendLock). The agreement has one salt, and each lock's tag
 * carries the commitment H(agreement || side), so a verifier shown the
 * agreement computes the commitment the counterparty's lock must carry and
 * finds that lock from the named point the agreement gives; the timing-out
 * owner supplies nothing that picks the lock. A lock is a party's
 * commitment only if its tag and amount match the agreement's fields. A
 * dishonest party may lock a token it already spent elsewhere (Lock with
 * "spent"): that lock loses to the earlier entry, so it is never recorded.
 * Under Malformed it may instead lock under a tag whose fields don't match
 * the agreement (Lock with "malformed"), for instance naming its own ticket
 * as destination: the shard, which records a lock without the agreement,
 * records it, but it is no commitment, and its claim pays where its own tag
 * says, not to the counterparty. Each token's lock key signs only a
 * release, the claim of the token (Release). Each party backs up the
 * agreement with its own lock, the counterparty's lock entry once it holds
 * it, and under BackupRelease its release.
 *
 * Each shard starts each epoch when the clerk's epoch update reaches it
 * (StartEpoch); the clerk rolls no epoch forward while a shard hasn't
 * started the current one, so a shard is at most one epoch behind the
 * network. A shard's cut-off is the epoch after the expiry starting there.
 * A shard records a lock until its cut-off (RecordLock), by anyone holding
 * the lock entry, which is all recording it needs; a lock under the
 * agreement recorded by its cut-off is the token's commitment (Commit).
 * After the cut-off a lock is recorded only late, together with its own
 * timeout or with a completion to a releaser, never both, and a late lock
 * is no commitment.
 *
 * Outcomes for each token, recorded in its own shard:
 *   "other"  moved to the counterparty: by its claim, the owner's release
 *            (RecordClaim, RecordOwn, RecordOnward), recorded once the
 *            token's own lock is recorded by its cut-off, and then at any
 *            time before the token's soft-expiry deadline, with no check of
 *            the counterparty's lock, unless a timeout's bar stands at the
 *            token's lock point; in a mutual release each side records the
 *            release it received. Or by a completion (Complete), the same
 *            claim entry carrying as grounds the agreement and the
 *            releaser's claim of the other token, which must be recorded
 *            first, from the releaser's own lock point: the releaser shows
 *            the agreement, its released token, its claim recorded, and this
 *            token's lock, and the verifier, which checks that lock is a
 *            commitment, records it with the completion, late if need be,
 *            before this token's soft-expiry deadline. A releaser that lost
 *            its wallet shows the agreement and this lock from its backup.
 *            Recording a claim records its own lock with it, if that lock is
 *            still recordable;
 *   "self"   the claim of a malformed lock, paying where its tag says: not
 *            to the counterparty;
 *   "swap"   moved to the swap service, an unsigned entry the owner, online,
 *            presents with the agreement and the payout tag's opening, while
 *            no claim is recorded on the counterparty's lock, whose grounds
 *            are the counterparty's shard past its cut-off with no
 *            commitment under the agreement recorded there, a malformed
 *            lock counting as none, or, under LateTimeout, the token's own
 *            lock not recorded by its own shard's cut-off, whatever the
 *            counterparty's shard holds, in which case the lock is recorded
 *            with the timeout and grounds no claim; the swap service pays
 *            the owner fresh tokens of equal value under the lock's payout
 *            tag. Under TimeoutBars the verifier, on those grounds, first
 *            writes a bar at the counterparty's lock point in the
 *            counterparty's shard, keyed by that named point and this
 *            agreement's commitment, whether or not a lock is recorded there
 *            yet, so it also binds a lock recorded there later under that
 *            commitment; the shard records it only if no claim is recorded
 *            on that lock, the first write there winning (BarTimeout); only
 *            with the bar as grounds does the owner's shard record the
 *            timeout, if nothing is recorded from the owner's lock point yet
 *            (RecordTimeout). A claim that meets a bar is settled by the
 *            owner's lock point: refused while no claim is recorded there,
 *            and the bar void once one is, the timeout having lost its race;
 *   "rec"    recovered by its owner's recovery wallet (Recover), from the
 *            token's soft-expiry deadline, SoftDeadline, if no claim of it
 *            is recorded by then: from the lock point if the lock is
 *            recorded, or else from the point before it, one hop to the
 *            recovery wallet, needing no agreement. From that deadline no
 *            claim of the token records, so the recovery wins. Any owner's
 *            recovery wallet may, an honest owner's included, whether or not
 *            its wallet is lost.
 * A recorded claim bars the counterparty's timeout, and a timeout's bar the
 * counterparty's claim, so no exchange ends half claimed and half swapped.
 * Once both commitments are recorded by the cut-off, both tokens are
 * terminal: neither ever goes to the swap service (Terminal), and only its
 * owner's recovery wallet takes one elsewhere than its agreed destination,
 * from the soft-expiry deadline. A verifier reports truthfully what each
 * shard recorded; shards check every ground; no party or service decides
 * anything.
 *
 * An honest party in Lost may lose its wallet (Lose), after which it does
 * nothing more but, from its backup, record its own release (under
 * BackupRelease) and complete the counterparty's token, once its own claim
 * is recorded, showing the counterparty's lock from the backup; it presents
 * no timeout. The counterparty, or the onward payee of the lost party's
 * token, may still record the lost party's lock, which it holds. No one
 * chooses a new destination: a lost owner's token goes to its agreed
 * destination by a claim recorded before its soft-expiry deadline, or back
 * to its owner's recovery wallet after it. So a counterparty that hasn't
 * finished by then loses that token, as a payee that didn't sync.
 *
 * An honest party records its own lock (PartiesSync) and the counterparty's
 * lock it holds (OtherSync) by the expiry. It releases while its token is
 * unsettled, once it holds both locks and has checked the counterparty's
 * against the agreement, or sees the counterparty's commitment recorded,
 * asking a verifier, which checks it against the agreement. Offline, at the
 * exchange, it releases only while its own newest learned epoch is at least
 * the tolerated lag, PayeeLag, before the expiry (ByOwnExpiry): a wallet
 * sees no other clock, and its newest learned epoch may be that far behind
 * the network's. Online, it also releases after the expiry, once a verifier
 * finds both commitments recorded by the cut-off, while at least
 * ReleaseRoom epochs remain before the soft-expiry deadline, counted in the
 * network's newest epoch, which the verifier knows (LateRelease,
 * OnlineRelease, RoomLeft); a release signed that way goes to the verifier
 * only, never to the counterparty. A release made before the other's lock
 * is recorded records on its own lock alone, so a release against a lock
 * over a spent token loses its token to a double spend, with evidence
 * against the locker. Under CheckLock it
 * releases, and pays on, only once the counterparty's commitment is
 * recorded, which guards it (NoDoubleSpendLoss) and its onward payees
 * (OnwardKeeps). Having released, it records its own release only to finish
 * the exchange, through a verifier. Given a release for a one-sided finish,
 * the counterparty's token unsettled, the verifier refuses unless the
 * counterparty's lock is recorded or still recordable and at least
 * ReleaseRoom epochs remain before the soft-expiry deadline in the
 * network's newest epoch; it then records the release in the releaser's
 * token's shard (RecordOwn) and the completion in the counterparty token's
 * shard (Complete). The two writes are steps of their own, in two shards
 * that don't coordinate: epoch updates arrive between them, at most
 * VisitRolls, and each shard starts each epoch on its own (visit,
 * visitUpd). A releaser the verifier refuses times out, if its timeout's
 * grounds stand, and otherwise times out only when it can't finish.
 * Under FinishBySoft an honest party that released by the expiry finishes
 * what it can within one whole regular interval, two regular updates, of
 * its release: it records the claims it holds, and, its own claim recorded,
 * completes the counterparty's token; a lost releaser restoring from its
 * backup does so while the room lasts; and the verifier that recorded an
 * honest party's release for a one-sided finish records the completion
 * before more than VisitRolls epoch updates have arrived. The counterparty
 * may pay a claimed
 * token on offline (Onward), carrying that token's own lock, not its own:
 * the payee's claim needs only that lock recorded by its cut-off, and once
 * the claim is recorded no timeout can bar it. The entry is dated by the
 * payer's seen root, which the payee accepts up to Stale epochs older than
 * its own newest learned epoch. The onward payee receives on a ticket of
 * its own, unexpired in the payee's newest learned epoch and expiring within
 * TicketLife epochs of it, and only in an entry dated at least G epochs
 * before that ticket's expiry, its sync deadline (the receiving margin).
 * Under TimingRule it accepts only if the agreement's expiry falls after
 * its sync deadline; both are fixed epoch numbers, so the check needs no
 * view of the current epoch. Under PayeesSync it records its token's lock
 * by its sync deadline, and the claim with it (RecordOnward).
 *
 * Each lock is dated by its seen root, and the agreement's expiry falls at
 * least G epochs after it: an honest party's seen root is its own newest
 * learned epoch, while a dishonest party may backdate its lock up to Stale
 * epochs older than that, as far as the counterparty accepts. Both tokens'
 * soft-expiry deadline, SoftDeadline, falls after the expiry, and the
 * passing configs take it 2 * (RollBudget + 1) + 1 + ReleaseRoom epochs
 * after the expiry, so the cut-off, the epoch after the expiry, leaves a
 * party one whole regular interval before the last epoch in which a
 * verifier begins a one-sided finish, ReleaseRoom epochs before that
 * deadline (HasIntervalCutOff), and an honest release, by the expiry, one
 * epoch more than that (HasIntervalFinish).
 *
 * Epochs are sequence numbers. The clerk advances the epoch, now, by one at
 * each regular update (Tick), and early on new evidence of a double spend
 * (Roll), at most RollBudget times between two regular updates. No rule
 * depends on which: a party or payee sees neither now nor which updates
 * were early, only its newest learned epoch, up to PayeeLag behind now. A
 * party or onward payee that syncs records by its deadline: the epoch
 * doesn't pass that deadline with a lock or claim it must record unrecorded
 * while it can still be recorded (Overdue). An honest party that released
 * by the expiry finishes by the second regular update after its release:
 * the epoch doesn't move past it with an exchange the party can finish
 * unfinished (Overdue); nothing ties that to the soft-expiry deadline, so
 * Fair rests on the deadline's margin after the expiry. A lost releaser
 * restoring from its backup finishes while the room lasts: the epoch
 * doesn't pass the last one in which a verifier begins a one-sided finish
 * while it can. Between the two writes of a one-sided finish at most
 * VisitRolls epoch updates arrive: the epoch doesn't move past that with
 * the completion still to record (Overdue). Nothing else holds the epoch
 * for a party that releases online after the expiry, so there Fair rests
 * on the room, read in the network's epoch when the verifier records the
 * release, exceeding VisitRolls. The timing rule alone keeps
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
 * before the expiry whenever G >= 2 * (RollBudget + 1) + PayeeLag, and an
 * honest release by the expiry, made while the party's newest learned epoch
 * is at least its lag before it, one before the last epoch in which a
 * verifier begins a one-sided finish, ReleaseRoom epochs before the
 * soft-expiry deadline, whenever that deadline falls at least
 * 2 * (RollBudget + 1) + ReleaseRoom epochs after the expiry, and the
 * cut-off, the epoch after the expiry, likewise whenever it falls at
 * least 2 * (RollBudget + 1) + 1 + ReleaseRoom epochs after the expiry
 * (HasIntervalOnward, HasIntervalLock, HasIntervalFinish and
 * HasIntervalCutOff; HasInterval states all four).
 *
 * Sanity variants, each switching off one rule:
 *   TimingRule = FALSE        a payee accepts a claimed token whatever its
 *                             sync deadline;
 *   PayeesSync = FALSE        a payee may let its receiving ticket expire
 *                             without recording its token's lock, a late
 *                             payee;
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
 *   BarFirst = FALSE          the owner's shard records the timeout first,
 *                             and the bar is written at the counterparty's
 *                             lock point after it;
 *   OwnerSignsTimeout = TRUE  a timeout is signed by the owner's lock key
 *                             instead of being an unsigned entry checked
 *                             against its grounds;
 *   LateTimeout = FALSE       a lock not recorded by its own shard's cut-off
 *                             times out only on the counterparty's grounds;
 *   RecoverFromLock = FALSE   an owner's recovery wallet doesn't recover a
 *                             locked token;
 *   FinishBySoft = FALSE      an honest party, a lost releaser included, may
 *                             leave an exchange it can finish unfinished;
 *   BackupRelease = FALSE     a wallet backs up the agreement and the locks,
 *                             not its release, so a lost releaser completes
 *                             only once the counterparty records its claim;
 *   FieldsChecked = FALSE     a verifier takes any lock recorded from the
 *                             named point under the agreement's commitment
 *                             as the counterparty's commitment, without
 *                             checking its fields against the agreement;
 *   OwnerNamesCommitment = TRUE  a dishonest owner's timeout names the
 *                             counterparty's lock by a commitment the owner
 *                             supplies, so a false one finds no lock at the
 *                             counterparty's point, and the bar, written for
 *                             that commitment, bars nothing;
 *   LateRelease = FALSE       an honest party releases only by the expiry,
 *                             so once both commitments are recorded and the
 *                             expiry has passed, one that hasn't released
 *                             waits for its token's soft-expiry deadline;
 *   ReleaseRoom = 1           the room a verifier requires before a
 *                             one-sided finish covers no epoch update
 *                             between its two writes;
 *   RoomAtShard = TRUE        the room is counted in each shard's epoch,
 *                             which may trail the network's by one;
 *   VisitRolls = 2            two epoch updates may arrive between the two
 *                             writes of a one-sided finish;
 *   LagGuard = FALSE          an honest party releases offline by the expiry
 *                             in its own newest learned epoch, with no
 *                             allowance for its lag.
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
    PayeesSync,  \* Onward payees record their token's lock, and the claim with it, by their sync deadline
    PartiesSync, \* Honest parties record their own lock by the expiry
    OtherSync,   \* Honest parties record the counterparty's lock they hold by the expiry
    OwnGrounds,  \* Sanity: a completion grounded by the requester's own release
    CheckLock,   \* An honest party releases, and pays on, only against a recorded commitment
    OtherCutOff, \* A timeout waits for the counterparty's shard to pass the cut-off
    TimeoutBars, \* A timeout bars the counterparty's claim
    BarFirst,    \* The bar is written before the owner's shard records the timeout
    OwnerSignsTimeout, \* Sanity: the owner's lock key signs a timeout
    Lost,        \* Honest parties that may lose their wallet
    SoftDeadline, \* Both tokens' soft-expiry deadline, after the agreement's expiry
    RecoverFromLock, \* An owner's recovery wallet recovers its locked token from the soft-expiry deadline
    FinishBySoft, \* Honest parties finish what they can within an interval of releasing, a lost releaser while the room lasts,
                  \* and a one-sided finish's completion follows its release within VisitRolls epoch updates
    LateTimeout,  \* A lock not recorded by its own shard's cut-off times out on that ground alone
    BackupRelease, \* A wallet backs up its release with the agreement, so a lost releaser presents its claim
    Malformed,   \* A dishonest party may lock under a tag whose fields don't match the agreement
    FieldsChecked, \* A verifier counts a lock as a commitment only if its fields match the agreement
    OwnerNamesCommitment, \* Sanity: a dishonest owner's timeout names the counterparty's commitment itself
    LateRelease,  \* An honest party also releases online after the expiry, once both commitments are recorded
    ReleaseRoom,  \* Fewest epochs an online release, and a verifier beginning a one-sided finish, leave before the soft-expiry deadline
    LagGuard,     \* An honest party releases offline only while its newest learned epoch is PayeeLag before the expiry
    RoomAtShard,  \* Sanity: ReleaseRoom is counted in each shard's epoch instead of the network's
    VisitRolls    \* Most epoch updates that arrive between the two writes of a one-sided finish

P == {"A", "B"}
Toks == {"a", "b"}
Tok(p) == IF p = "A" THEN "a" ELSE "b"
Owner(t) == IF t = "a" THEN "A" ELSE "B"
Other(p) == IF p = "A" THEN "B" ELSE "A"
OtherTok(t) == Tok(Other(Owner(t)))
Honest(p) == p \notin Dishonest

\* How a party locks: soundly, over a token already spent elsewhere, or
\* under a tag that doesn't match the agreement.
LockKinds == {"sound", "spent", "malformed"}

VARIABLES
    now,      \* Current epoch, the network's
    rolls,    \* Early rolls since the last regular update
    locked,   \* Parties that locked their token
    bad,      \* Parties whose lock is over a token already spent elsewhere
    malformed, \* Parties whose lock's tag doesn't match the agreement
    holds,    \* holds[p]: lock entries p holds, kept in its backup
    rel,      \* Parties whose lock key signed a release
    toSig,    \* Parties whose lock key signed a timeout (only under OwnerSignsTimeout)
    hasRel,   \* hasRel[p]: releases p holds, by party
    lockRec,  \* lockRec[t]: t's lock is recorded in t's shard by its cut-off
    log,      \* log[t]: in t's shard: "none", "other", "self", "swap" or "rec"
    ep,       \* ep[t]: the epoch t's shard has started, now or one behind it
    onward,   \* Tokens a later payee accepted offline from their claimant
    syncBy,   \* syncBy[t]: the sync deadline of t's onward payee, its receiving ticket's expiry
    onUpd,    \* onUpd[t]: regular updates since t's onward payee was paid, counted up to two
    lockUpd,  \* lockUpd[p]: regular updates since p locked, counted up to two
    relUpd,   \* relUpd[p]: regular updates since honest p released, counted up to two
    relLate,  \* Honest parties that released online, after the expiry
    cutUpd,   \* Regular updates since the epoch after the expiry started, counted up to two
    gone,     \* Parties whose wallet is lost
    bar,      \* Lock points holding a timeout's bar: u \in bar bars the claim of u's lock,
              \* pending the timeout of the counterparty's token
    visit,    \* Honest parties whose release a verifier recorded for a one-sided finish, the completion not yet recorded
    visitUpd  \* visitUpd[p]: epoch updates since that release was recorded, counted up to VisitRolls

vars == <<now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, lockRec, log, ep,
          onward, syncBy, onUpd, lockUpd, relUpd, relLate, cutUpd, gone, bar, visit, visitUpd>>

\* A lock and an onward payment are possible: dated by a fresh root, G
\* epochs before the expiry, and to a payee with a fresh view on a ticket
\* expiring G epochs after its entry, before the expiry.
ASSUME G < Expiry /\ G <= TicketLife
\* An onward payee's sync deadline is never already past when it is paid:
\* G covers at least the backdating and the lag. Beyond that, no safety
\* property depends on G; HasInterval does.
ASSUME G >= Stale + PayeeLag
\* The soft-expiry deadline falls after the expiry. How far after is the
\* finishing margin, on which Fair and HasIntervalFinish rest.
ASSUME SoftDeadline > Expiry
ASSUME Lost \subseteq P /\ Lost \cap Dishonest = {}

\* p still acts: its wallet isn't lost.
Active(p) == p \notin gone

Init ==
    /\ now = 0 /\ rolls = 0 /\ locked = {} /\ bad = {} /\ malformed = {}
    /\ holds = [p \in P |-> {}]
    /\ rel = {} /\ toSig = {} /\ hasRel = [p \in P |-> {}]
    /\ lockRec = [t \in Toks |-> FALSE]
    /\ log = [t \in Toks |-> "none"] /\ ep = [t \in Toks |-> 0]
    /\ onward = {} /\ syncBy = [t \in Toks |-> 0] /\ onUpd = [t \in Toks |-> 0]
    /\ lockUpd = [p \in P |-> 0] /\ relUpd = [p \in P |-> 0] /\ relLate = {}
    /\ cutUpd = 0 /\ gone = {} /\ bar = {}
    /\ visit = {} /\ visitUpd = [p \in P |-> 0]

Max2(a, b) == IF a >= b THEN a ELSE b
Minus(a, b) == IF a >= b THEN a - b ELSE 0

\* A party's or payee's newest learned epoch: up to PayeeLag behind now.
Views == Minus(now, PayeeLag)..now

\* An honest party may act offline against the expiry: its own newest
\* learned epoch is at least the tolerated lag, PayeeLag, before it. Under
\* LagGuard = FALSE, its newest learned epoch is no later than the expiry.
ByOwnExpiry ==
    \E v \in Views : v + (IF LagGuard THEN PayeeLag ELSE 0) <= Expiry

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

\* t's lock can still be recorded by its cut-off: it is not over a spent
\* token, unrecorded, and t's shard hasn't passed the cut-off. The shard
\* records a lock without the agreement, so a malformed lock records too.
LockRecordable(t) ==
    /\ Owner(t) \in locked /\ Owner(t) \notin bad
    /\ ~lockRec[t] /\ log[t] = "none" /\ ~PastCutOff(t)

\* t's lock is its owner's commitment under the agreement: recorded by its
\* cut-off, and, under FieldsChecked, its tag and amount the agreed ones, as
\* a verifier shown the agreement checks.
Commit(t) == lockRec[t] /\ (FieldsChecked => Owner(t) \notin malformed)

\* Where t's claim entry moves t: to the counterparty, or, for a malformed
\* lock, where its own tag says.
ClaimOut(t) == IF Owner(t) \in malformed THEN "self" ELSE "other"

\* t's claim is barred: under TimeoutBars, a bar stands at t's lock point,
\* pending the timeout of the counterparty's token, and no claim is
\* recorded at that token's lock point, which would void it.
Barred(t) == TimeoutBars /\ t \in bar /\ log[OtherTok(t)] # "other"

\* t's shard hasn't reached t's soft-expiry deadline, which a claim of t
\* carries: from it no claim of t records, and only a recovery from the
\* lock point takes t elsewhere than the swap service.
BeforeSoft(t) == ep[t] < SoftDeadline

\* A claim of t, by release, can be recorded: before t's soft-expiry
\* deadline, t's lock is recorded by its cut-off, or is recorded with the
\* claim before it, and no bar stands at t's lock point. The
\* counterparty's lock isn't checked.
ClaimGate(t) ==
    /\ log[t] = "none" /\ BeforeSoft(t)
    /\ lockRec[t] \/ LockRecordable(t)
    /\ ~Barred(t)

\* Recording t's claim, with its lock if not yet recorded.
Settle(t) ==
    /\ log' = [log EXCEPT ![t] = ClaimOut(t)]
    /\ lockRec' = [lockRec EXCEPT ![t] = TRUE]

\* t can complete to its counterparty, the releaser q, before t's
\* soft-expiry deadline: t's lock is not over a spent token, and under
\* FieldsChecked matches the agreement, and t is unsettled; q's claim of its
\* own token is recorded first, from q's lock point, under the ordinary
\* claim rule (under OwnGrounds, q released, with no claim recorded); and
\* the verifier has t's lock, recorded in t's shard or shown by q, from its
\* wallet or, once that is lost, from its backup, which holds the
\* counterparty's lock entry. A bar at t's lock point is void once q's
\* claim is recorded, so a completion never meets one.
CompleteOK(t) ==
    LET q == Other(Owner(t)) IN
    /\ log[t] = "none" /\ BeforeSoft(t) /\ Owner(t) \in locked /\ Owner(t) \notin bad
    /\ FieldsChecked => Owner(t) \notin malformed
    /\ IF OwnGrounds THEN q \in rel ELSE log[Tok(q)] = "other"
    /\ lockRec[t] \/ t \in holds[q]

\* At least ReleaseRoom epochs remain before the soft-expiry deadline, as
\* a verifier counts them before an online release and before it records a
\* release for a one-sided finish: in the network's newest epoch, which it
\* knows. Under RoomAtShard, in the epoch each shard has started, which may
\* be one behind.
RoomLeft ==
    IF RoomAtShard THEN \A u \in Toks : ep[u] + ReleaseRoom <= SoftDeadline
                   ELSE now + ReleaseRoom <= SoftDeadline

\* An honest party p that released can finish the exchange and hasn't: the
\* counterparty's token is unsettled, and p's own claim is still
\* recordable, from its wallet or, under BackupRelease, from its backup,
\* against a lock not over a spent token, while the room its verifier
\* requires lasts; or p's own claim is recorded and the counterparty's
\* token can complete to it, from p's wallet or, once p's wallet is lost,
\* from its backup.
FinishPending(p) ==
    /\ Honest(p) /\ p \in rel /\ log[Tok(Other(p))] = "none"
    /\ \/ /\ ClaimGate(Tok(p)) /\ Other(p) \notin bad
          /\ Active(p) \/ BackupRelease
          /\ RoomLeft
       \/ log[Tok(p)] = "other" /\ CompleteOK(Tok(Other(p)))

\* A verifier recorded p's release for a one-sided finish, its first write,
\* and the completion of the counterparty's token, its second, can still
\* be recorded and isn't.
VisitOpen(p) == p \in visit /\ FinishPending(p)

\* Under PartiesSync an honest party whose wallet isn't lost records its own
\* lock by the expiry, under OtherSync the counterparty's lock it holds, and
\* under PayeesSync an onward payee records its token's lock, and the claim
\* with it, by its sync deadline: the epoch doesn't pass that deadline with
\* such a lock or claim unrecorded while it can still be recorded. (A lock
\* over a spent token, which can never be recorded, doesn't hold the epoch
\* back.) Under FinishBySoft an honest party that released by the expiry
\* finishes by the second regular update after its release: the epoch
\* doesn't move past it while that party can finish the exchange and hasn't;
\* a lost releaser, restoring from its backup, finishes while the room
\* lasts: the epoch doesn't pass the last one in which a verifier begins a
\* one-sided finish while that releaser can finish; and the verifier that
\* recorded a release for a one-sided finish records the completion before
\* more than VisitRolls epoch updates have arrived: the epoch doesn't move
\* past that with the completion still to record. A party that released
\* online after the expiry has no other hold: between its release and the
\* verifier's first write, and between the two writes up to VisitRolls,
\* the epoch moves freely, and each shard starts each epoch on its own.
Overdue ==
    \/ PartiesSync /\ \E p \in P : Honest(p) /\ Active(p) /\ now >= Expiry /\ LockRecordable(Tok(p))
    \/ OtherSync /\ \E p \in P : /\ Honest(p) /\ Active(p) /\ now >= Expiry
                                /\ Tok(Other(p)) \in holds[p] /\ LockRecordable(Tok(Other(p)))
    \/ PayeesSync /\ \E t \in onward : now >= syncBy[t] /\ (ClaimGate(t) \/ LockRecordable(t))
    \/ /\ FinishBySoft
       /\ \E p \in P : /\ FinishPending(p)
                       /\ \/ p \in visit /\ visitUpd[p] >= VisitRolls
                          \/ ~Active(p) /\ now + ReleaseRoom >= SoftDeadline
                          \/ Active(p) /\ p \notin relLate /\ relUpd[p] >= 2

\* The clerk rolls no epoch forward while a shard hasn't started the current
\* one.
AllStarted == \A t \in Toks : ep[t] = now

\* An epoch update, regular or early, arrives between the two writes of
\* each one-sided finish under way.
VisitCount ==
    visitUpd' = [p \in P |-> IF VisitOpen(p) /\ visitUpd[p] < VisitRolls
                             THEN visitUpd[p] + 1 ELSE visitUpd[p]]

\* The next epoch, at a regular update.
Tick ==
    /\ now < MaxTime /\ ~Overdue /\ AllStarted
    /\ now' = now + 1 /\ rolls' = 0
    /\ onUpd' = [t \in Toks |-> IF t \in onward /\ onUpd[t] < 2 THEN onUpd[t] + 1 ELSE onUpd[t]]
    /\ lockUpd' = [p \in P |-> IF p \in locked /\ lockUpd[p] < 2 THEN lockUpd[p] + 1 ELSE lockUpd[p]]
    /\ relUpd' = [p \in P |-> IF p \in rel /\ Honest(p) /\ relUpd[p] < 2 THEN relUpd[p] + 1 ELSE relUpd[p]]
    /\ cutUpd' = IF now > Expiry /\ cutUpd < 2 THEN cutUpd + 1 ELSE cutUpd
    /\ VisitCount
    /\ UNCHANGED <<visit, locked, bad, malformed, holds, rel, toSig, hasRel, lockRec, log, ep, onward, syncBy, gone, bar, relLate>>

\* The next epoch, rolled early, within the roll budget.
Roll ==
    /\ now < MaxTime /\ ~Overdue /\ AllStarted /\ rolls < RollBudget
    /\ now' = now + 1 /\ rolls' = rolls + 1
    /\ VisitCount
    /\ UNCHANGED <<visit, locked, bad, malformed, holds, rel, toSig, hasRel, lockRec, log, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate>>

\* The clerk's epoch update reaches t's shard, which starts the current
\* epoch.
StartEpoch(t) ==
    /\ ep[t] < now
    /\ ep' = [ep EXCEPT ![t] = now]
    /\ UNCHANGED <<visit, visitUpd, now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, lockRec, log, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate>>

\* An honest party in Lost loses its wallet.
Lose(p) ==
    /\ p \in Lost /\ Active(p)
    /\ gone' = gone \cup {p}
    /\ UNCHANGED <<visit, visitUpd, now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, lockRec, log, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, bar, relLate>>

\* p locks its token, dated by a seen root at least G epochs before the
\* agreement's expiry: an honest party's own newest learned epoch, or for a
\* dishonest one any date its counterparty accepts. Only a dishonest party
\* locks a token already spent, or, under Malformed, under a tag that
\* doesn't match the agreement.
Lock(p, kind) ==
    /\ Active(p) /\ p \notin locked
    /\ IF Honest(p) THEN \E v \in Views : v + G <= Expiry
                     ELSE \E v \in Views : \E d \in Dates(v) : d + G <= Expiry
    /\ kind # "sound" => p \in Dishonest
    /\ kind = "malformed" => Malformed
    /\ locked' = locked \cup {p}
    /\ bad' = IF kind = "spent" THEN bad \cup {p} ELSE bad
    /\ malformed' = IF kind = "malformed" THEN malformed \cup {p} ELSE malformed
    /\ holds' = [holds EXCEPT ![p] = @ \cup {Tok(p)}]
    /\ UNCHANGED <<visit, visitUpd, now, rolls, rel, toSig, hasRel, lockRec, log, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate>>

SendLock(p) ==
    /\ Active(p) /\ p \in locked /\ Tok(p) \notin holds[Other(p)]
    /\ holds' = [holds EXCEPT ![Other(p)] = @ \cup {Tok(p)}]
    /\ UNCHANGED <<visit, visitUpd, now, rolls, locked, bad, malformed, rel, toSig, hasRel, lockRec, log, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate>>

\* t's lock is recorded in t's shard, through a verifier, until the cut-off,
\* by its owner, which always holds it, by the counterparty if it holds it,
\* or by t's onward payee, which carries it.
RecordLock(t) ==
    /\ LockRecordable(t)
    /\ \/ Active(Owner(t))
       \/ Active(Other(Owner(t))) /\ t \in holds[Other(Owner(t))]
       \/ t \in onward
    /\ lockRec' = [lockRec EXCEPT ![t] = TRUE]
    /\ UNCHANGED <<visit, visitUpd, now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, log, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate>>

\* An honest party p may release online, after the expiry: a verifier
\* finds both commitments recorded by the cut-off, and the network's
\* newest epoch, which it knows, leaves at least ReleaseRoom epochs before
\* the soft-expiry deadline.
OnlineRelease(p) ==
    /\ LateRelease
    /\ Commit(Tok(p)) /\ Commit(Tok(Other(p)))
    /\ RoomLeft

\* p's lock key signs its release. An honest party releases while its token
\* is unsettled, once it holds both locks and the counterparty's matches the
\* agreement, or sees the counterparty's commitment recorded; under
\* CheckLock only once it sees that commitment recorded; and either
\* offline, while its own newest learned epoch is at least the tolerated lag
\* before the expiry, or online, once both commitments are recorded,
\* whatever the expiry (relLate, when only the second holds).
Release(p) ==
    /\ Active(p) /\ p \in locked /\ p \notin rel
    /\ Honest(p) => /\ log[Tok(p)] = "none"
                    /\ \/ holds[p] = Toks /\ Other(p) \notin malformed
                       \/ Commit(Tok(Other(p)))
                    /\ CheckLock => Commit(Tok(Other(p)))
                    /\ ByOwnExpiry \/ OnlineRelease(p)
    /\ rel' = rel \cup {p}
    /\ relLate' = IF Honest(p) /\ ~ByOwnExpiry THEN relLate \cup {p} ELSE relLate
    /\ hasRel' = [hasRel EXCEPT ![p] = @ \cup {p}]
    /\ UNCHANGED <<visit, visitUpd, now, rolls, locked, bad, malformed, holds, toSig, lockRec, log, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar>>

\* p hands its release to the counterparty. A release an honest party
\* signed online after the expiry, for a finish alone, goes to its verifier
\* only: recorded or refused, the counterparty never holds it.
SendRel(p) ==
    /\ Active(p) /\ p \in rel /\ p \notin hasRel[Other(p)]
    /\ p \notin relLate
    /\ hasRel' = [hasRel EXCEPT ![Other(p)] = @ \cup {p}]
    /\ UNCHANGED <<visit, visitUpd, now, rolls, locked, bad, malformed, holds, rel, toSig, lockRec, log, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate>>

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
    /\ UNCHANGED <<visit, visitUpd, now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate>>

\* The owner of t can always record its own release itself; once its
\* wallet is lost, under BackupRelease, from its backup. An honest owner
\* does so to finish the exchange, while the other token is unsettled or
\* already its own, and its verifier, given the release for a one-sided
\* finish, the other token unsettled, first checks that the counterparty's
\* lock is recorded or still recordable as the first entry from its point,
\* not over a spent token, and that the room before the soft-expiry
\* deadline is left (RoomLeft), and refuses otherwise. This is the first of
\* its two writes, in t's shard; the completion of the other token, in
\* that token's shard, is the second (Complete), a step of its own.
RecordOwn(t) ==
    /\ ClaimGate(t) /\ Owner(t) \in rel /\ (Active(Owner(t)) \/ BackupRelease)
    /\ Honest(Owner(t)) => /\ log[OtherTok(t)] \in {"none", "other"}
                           /\ Other(Owner(t)) \notin bad
                           /\ log[OtherTok(t)] = "none" => RoomLeft
    /\ Settle(t)
    /\ visit' = IF Honest(Owner(t)) /\ log[OtherTok(t)] = "none"
                THEN visit \cup {Owner(t)} ELSE visit
    /\ UNCHANGED <<visitUpd, now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate>>

\* The claimant of t pays it on, offline, with t's lock, in an entry dated
\* d, to a payee whose newest learned epoch is v and whose sync deadline is
\* te; under TimingRule the payee accepts only if the agreement's expiry
\* falls after te. The payee checks the owner's release against the tag, so
\* it never accepts the claim of a malformed lock, which doesn't pay its
\* payer. It carries no lock of the claimant's own token: in a plain joint
\* transfer its claim needs only t's lock recorded by t's cut-off. Under
\* CheckLock an honest claimant pays on only once t's commitment is
\* recorded. (That the entry's seen root is no earlier than the claim's,
\* the lock's, isn't modelled, which only widens the dates a payer may use.
\* Under TimingRule the soft-expiry rule the payee applies always passes,
\* since its sync deadline falls before the expiry and t's soft-expiry
\* deadline after it.)
Onward(t) ==
    LET q == Other(Owner(t)) IN
    /\ Active(q)
    /\ t \notin onward /\ Owner(t) \in locked /\ Owner(t) \notin malformed /\ CanClaim(t)
    /\ (Honest(q) /\ CheckLock) => Commit(t)
    /\ \E v \in Views : \E d \in Dates(v) : \E te \in Deadlines(v, d) :
         /\ TimingRule => te < Expiry
         /\ syncBy' = [syncBy EXCEPT ![t] = te]
    /\ onward' = onward \cup {t}
    /\ onUpd' = [onUpd EXCEPT ![t] = 0]
    /\ UNCHANGED <<visit, visitUpd, now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, lockRec, log, ep, lockUpd, relUpd, cutUpd, gone, bar, relLate>>

\* The onward payee records its token's lock, if not yet recorded, and the
\* claim with it, once the claim can be recorded.
RecordOnward(t) ==
    /\ t \in onward /\ ClaimGate(t)
    /\ Settle(t)
    /\ UNCHANGED <<visit, visitUpd, now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate>>

\* t completes to its counterparty, the releaser, which shows a verifier the
\* agreement, its released token with its claim recorded in the other
\* token's shard, and t's lock (given a release not recorded yet, the
\* verifier records it first, as RecordOwn, and refuses the completion if
\* it can't): t's claim entry, carrying those grounds
\* instead of the owner's signature. The verifier records t's lock with it
\* if it isn't recorded yet: a commitment before t's shard's cut-off, and
\* after it a late lock, recorded with the completion. For a one-sided
\* finish this is the verifier's second write, which ends its visit. Under
\* OwnGrounds, the
\* releaser's release suffices. (Under FieldsChecked = FALSE a malformed
\* lock completes too, and its claim entry pays where its tag says.)
Complete(t) ==
    /\ CompleteOK(t)
    /\ log' = [log EXCEPT ![t] = ClaimOut(t)]
    /\ lockRec' = [lockRec EXCEPT ![t] = @ \/ ~PastCutOff(t)]
    /\ visit' = visit \ {Other(Owner(t))}
    /\ visitUpd' = [visitUpd EXCEPT ![Other(Owner(t))] = 0]
    /\ UNCHANGED <<now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate>>

\* The grounds a verifier checks for t's timeout to the swap service,
\* presented online by t's owner, which shows the agreement: t's own lock
\* is not over a spent token and, under FieldsChecked, matches the
\* agreement; no claim is recorded on the counterparty's lock; and either
\* the counterparty's shard is past its cut-off with no commitment under the
\* agreement recorded there, the verifier computing the commitment the
\* counterparty's lock must carry from the agreement and checking that
\* lock's fields, so a malformed lock counts as none, or, under LateTimeout,
\* t's own shard is past its cut-off with t's lock unrecorded. The timeout
\* is an unsigned entry, checked against those grounds, presented with the
\* payout tag's opening; the swap service pays the owner under the lock's
\* payout tag. If t's lock isn't recorded, the timeout carries it, and a
\* lock recorded that way grounds no claim and is no commitment, so lockRec
\* stays as it was. An honest owner that released times out only when it
\* can't finish instead: its own claim can't be recorded, or the
\* counterparty's lock is over a spent token, which the verifier finds when
\* that lock loses to the earlier entry, or its verifier refuses a
\* one-sided finish for the room. Under OtherCutOff = FALSE, the
\* counterparty's grounds are read once t's own shard is past the cut-off.
\* (The payout's check against the old ticket's policy isn't modelled:
\* every payout passes it.)
TimeoutGrounds(t) ==
    /\ log[t] = "none" /\ Owner(t) \in locked /\ Owner(t) \notin bad /\ Active(Owner(t))
    /\ FieldsChecked => Owner(t) \notin malformed
    /\ (Honest(Owner(t)) /\ Owner(t) \in rel)
           => (~ClaimGate(t) \/ Other(Owner(t)) \in bad \/ ~RoomLeft)
    /\ log[OtherTok(t)] # "other"
    /\ \/ /\ IF OtherCutOff THEN PastCutOff(OtherTok(t)) ELSE PastCutOff(t)
          /\ ~Commit(OtherTok(t))
       \/ LateTimeout /\ PastCutOff(t) /\ ~lockRec[t]

\* The owner presents t's timeout; under OwnerSignsTimeout, t's lock key
\* signs it.
Present(t) == toSig' = IF OwnerSignsTimeout THEN toSig \cup {Owner(t)} ELSE toSig

\* The bar is written before the timeout.
BarsFirst == TimeoutBars /\ BarFirst

\* The verifier, on t's timeout's grounds, writes the bar at the
\* counterparty's lock point, in that token's shard, pending the timeout of
\* t from its lock point: a backend record, not an entry of the token,
\* keyed by that named point and this agreement's commitment, written
\* whether or not a lock is recorded there yet. That shard records it only
\* if no claim is recorded on the counterparty's lock, which TimeoutGrounds
\* reads in the same step, so the first write there wins.
BarTimeout(t) ==
    /\ BarsFirst /\ OtherTok(t) \notin bar
    /\ TimeoutGrounds(t)
    /\ bar' = bar \cup {OtherTok(t)}
    /\ Present(t)
    /\ UNCHANGED <<visit, visitUpd, now, rolls, locked, bad, malformed, holds, rel, hasRel, lockRec, log, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, relLate>>

\* t's shard records t's timeout, the token's entry to the swap service,
\* if nothing is recorded from t's lock point yet: under BarsFirst, only
\* with the bar at the counterparty's lock point as grounds, which the
\* verifier wrote on the timeout's grounds; otherwise on the grounds
\* themselves, read in the same step.
RecordTimeout(t) ==
    /\ log[t] = "none"
    /\ IF BarsFirst THEN OtherTok(t) \in bar ELSE TimeoutGrounds(t)
    /\ log' = [log EXCEPT ![t] = "swap"]
    /\ IF BarsFirst THEN UNCHANGED toSig ELSE Present(t)
    /\ UNCHANGED <<visit, visitUpd, now, rolls, locked, bad, malformed, holds, rel, hasRel, lockRec, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate>>

\* Sanity, under TimeoutBars with BarFirst = FALSE: the bar is written at
\* the counterparty's lock point only after t's timeout is recorded, if no
\* claim is recorded on that lock by then.
BarAfter(t) ==
    /\ TimeoutBars /\ ~BarFirst
    /\ log[t] = "swap" /\ OtherTok(t) \notin bar /\ log[OtherTok(t)] # "other"
    /\ bar' = bar \cup {OtherTok(t)}
    /\ UNCHANGED <<visit, visitUpd, now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, lockRec, log, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, relLate>>

\* Sanity, under OwnerNamesCommitment: a dishonest owner presents t's
\* timeout once the counterparty's shard is past its cut-off, naming the
\* counterparty's lock by a commitment of its own choosing; with a false
\* one the verifier finds no lock under the agreement at the counterparty's
\* point, whatever is recorded there, and the bar it writes, for that
\* commitment, bars nothing, so the owner's shard records the timeout.
MisstatedTimeout(t) ==
    /\ OwnerNamesCommitment /\ ~Honest(Owner(t))
    /\ log[t] = "none" /\ Owner(t) \in locked /\ Owner(t) \notin bad /\ Active(Owner(t))
    /\ PastCutOff(OtherTok(t))
    /\ log' = [log EXCEPT ![t] = "swap"]
    /\ UNCHANGED <<visit, visitUpd, now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, lockRec, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate>>

\* t's timeout, any step.
Timeout(t) == BarTimeout(t) \/ RecordTimeout(t) \/ MisstatedTimeout(t)

\* From t's soft-expiry deadline in its shard, the recovery wallet of t's
\* owner recovers t, one hop to the recovery wallet, if no claim of t is
\* recorded by then: from the lock point if t's lock is recorded, or else
\* from the point before it. It needs no agreement, and carries every tag
\* but the joint tag (tags aren't modelled). From that deadline no claim of
\* t records (BeforeSoft), so the recovery wins. A timeout recorded before
\* the deadline, or a bar at t's lock point, doesn't stop it. Any owner's
\* recovery wallet may, honest or not, its wallet lost or not.
Recover(t) ==
    /\ RecoverFromLock
    /\ Owner(t) \in locked /\ Owner(t) \notin bad
    /\ ep[t] >= SoftDeadline /\ log[t] = "none"
    /\ log' = [log EXCEPT ![t] = "rec"]
    /\ UNCHANGED <<visit, visitUpd, now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, lockRec, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate>>

Next ==
    \/ Tick \/ Roll
    \/ \E p \in P : Lose(p) \/ SendLock(p) \/ Release(p) \/ SendRel(p) \/ \E k \in LockKinds : Lock(p, k)
    \/ \E t \in Toks :
         \/ StartEpoch(t) \/ RecordLock(t) \/ RecordClaim(t) \/ RecordOwn(t)
         \/ Onward(t) \/ RecordOnward(t) \/ Complete(t) \/ Recover(t)
         \/ BarTimeout(t) \/ RecordTimeout(t) \/ BarAfter(t) \/ MisstatedTimeout(t)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* An honest party never loses its token without getting, or still being
\* able to get, the other's: it never ends with its token gone to the
\* counterparty and the other's gone to the swap service, back to its
\* owner's recovery wallet, or, by a malformed lock's claim, where that
\* lock's tag says. A timeout pays the owner fresh tokens of equal value, so
\* a token gone to the swap service is no loss, and an unclaimed token goes
\* back to its owner's recovery wallet from its soft-expiry deadline, so a
\* party that didn't finish loses the exchange, not value, unless its own
\* token was claimed. A token lost to a double spend, the counterparty's
\* lock over a spent token, is NoDoubleSpendLoss's case. Rests on the
\* timeout's bar on the counterparty's claim, written before the timeout
\* (expected to FAIL without it, or with the bar written after the
\* timeout); on a verifier checking the counterparty's lock against the
\* agreement and finding it by the commitment the agreement fixes (expected
\* to FAIL with FieldsChecked = FALSE or OwnerNamesCommitment); on the
\* honest party finishing within one regular interval of its release, and
\* a lost releaser restoring from its backup while the room lasts
\* (FinishBySoft; expected to FAIL without it beside a lost party,
\* and beside a lost releaser whose backup doesn't hold its release); on
\* the soft-expiry deadline falling far enough after the expiry for that
\* interval (expected to FAIL with it one epoch after the expiry); and on
\* the room a verifier requires before the first write of a one-sided
\* finish, counted in the network's epoch, exceeding the epoch updates that
\* arrive before its second (expected to FAIL with ReleaseRoom = 1, with
\* RoomAtShard, and with VisitRolls = 2). It
\* doesn't rest on the honest party recording the counterparty's lock by
\* the expiry (OtherSync): one that doesn't may lose the exchange
\* (ReleaseCompletes), keeping its own token's timeout.
Fair ==
    \A p \in P : Honest(p) =>
        ~(log[Tok(p)] = "other" /\ log[Tok(Other(p))] \in {"swap", "rec", "self"})

\* An honest party never gives its token against a lock over a spent token:
\* holds while it releases only once the other's commitment is recorded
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
\* timeout enabled, and whichever is recorded first decides; a timeout is
\* enabled from the bar's write on (Timeout), and once the bar is written,
\* the counterparty's claim waits on the owner's lock point. Expected to
\* FAIL without the timeout's bar on the counterparty's claim, or with the
\* bar written after the timeout.
OneExit ==
    \A t \in Toks :
        /\ log[t] = "other" => \A u \in Toks : ~ENABLED Timeout(u)
        /\ log[t] = "swap" => \A u \in Toks : ~ENABLED ClaimExit(u)

\* Once both commitments are recorded by the cut-off, both tokens are
\* terminal: neither ever goes to the swap service. (A token may still go
\* back to its owner's recovery wallet from its soft-expiry deadline, if no
\* claim of it is recorded by then.)
Terminal == (\A t \in Toks : Commit(t)) => \A t \in Toks : log[t] # "swap"

\* An honest party's lock key signs one entry: never both a release and a
\* timeout, which would be two entries from the lock point under one key,
\* evidence against it. Has content only under OwnerSignsTimeout.
LockKeyOnce == \A p \in P : Honest(p) => ~(p \in rel /\ p \in toSig)

\* A later payee that accepted a claimed token offline is never displaced
\* by a timeout or by a recovery: it records its token's lock and the claim
\* by its sync deadline, before either shard's cut-off, so before any bar or
\* timeout, and with no lock of the counterparty's token; the recorded
\* claim is its token's next entry, and bars the counterparty's timeout.
\* (A claim from a lock over a spent token is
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
\* to record its token's lock: by the time the epoch reaches its sync deadline, two
\* regular updates have come since it was paid. Expected to FAIL with a
\* margin below 2 * (RollBudget + 1) + Stale + PayeeLag, the onward payee's
\* need.
HasIntervalOnward == \A t \in onward : now >= syncBy[t] => onUpd[t] >= 2

\* Every honest party's lock leaves it at least one whole regular interval
\* before the expiry. Expected to FAIL with a margin below
\* 2 * (RollBudget + 1) + PayeeLag, an honest lock's need.
HasIntervalLock == \A p \in locked : (Honest(p) /\ now >= Expiry) => lockUpd[p] >= 2

\* Every honest party's release by the expiry, the one a party makes
\* offline, leaves it at least one whole regular interval to finish the
\* exchange: by the time the epoch reaches the last one in which a verifier
\* begins a one-sided finish, ReleaseRoom epochs before the soft-expiry
\* deadline, two regular updates have come since it released. Expected to
\* FAIL with the soft-expiry deadline less than
\* 2 * (RollBudget + 1) + ReleaseRoom epochs after the expiry. A release
\* made online after the expiry needs no interval: its party is with a
\* verifier, which records it at once or refuses it.
HasIntervalFinish ==
    \A p \in rel \ relLate :
        (Honest(p) /\ now + ReleaseRoom >= SoftDeadline) => relUpd[p] >= 2

\* The stretch after the cut-off in which a party that hasn't released
\* still finishes alone, by an online release, holds at least one whole
\* regular interval: by the time the epoch reaches the last one in which
\* an online release is allowed, ReleaseRoom epochs before the soft-expiry
\* deadline, two regular updates have come since the epoch after the
\* expiry started, the first shard's cut-off; the last shard's comes in
\* that same epoch, so a party that learns only then that both commitments
\* are recorded still has that interval. Expected to FAIL with the
\* soft-expiry deadline less than 2 * (RollBudget + 1) + 1 + ReleaseRoom
\* epochs after the expiry.
HasIntervalCutOff == now + ReleaseRoom >= SoftDeadline => cutUpd >= 2

HasInterval == HasIntervalOnward /\ HasIntervalLock /\ HasIntervalFinish /\ HasIntervalCutOff

\* A party that never released has its token moved to the counterparty only
\* by a completion, once the other token's claim is recorded: nobody can
\* claim it.
NoClaimWithoutRelease ==
    \A t \in Toks : (log[t] = "other" /\ Owner(t) \notin rel)
        => log[OtherTok(t)] = "other"

\* Once both commitments are recorded, an honest party with its token
\* unsettled finishes alone, while the counterparty's token hasn't gone
\* elsewhere, until ReleaseRoom epochs before the soft-expiry deadline:
\* while it may still release, offline by the expiry or online while that
\* room is left, it can release, and once it has, record its own claim
\* while the room is left, after which the other token completes to it
\* (CanComplete); with the counterparty's token already its own, it
\* records its own claim at any time before its token's soft-expiry
\* deadline.
LockHolderCanSettle ==
    \A p \in P :
        (/\ Honest(p) /\ Active(p) /\ p \in locked /\ log[Tok(p)] = "none"
         /\ log[Tok(Other(p))] \in {"none", "other"}
         /\ Commit(Tok(p)) /\ Commit(Tok(Other(p))) /\ BeforeSoft(Tok(p))
         /\ \/ p \in rel /\ log[Tok(Other(p))] = "other"
            \/ p \notin rel /\ ByOwnExpiry
            \/ (p \in rel \/ LateRelease) /\ RoomLeft)
            => ENABLED (Release(p) \/ RecordOwn(Tok(p)))

\* Nobody is stuck: once both shards are past the cut-off, an honest
\* party whose token is unsettled has an exit it can take: its token times
\* out; or it already has the other token; or it released and records its
\* own claim, after which the other token completes to it (CanComplete); or
\* it releases, online, both commitments recorded (LockHolderCanSettle); or
\* its recovery wallet recovers its token, from the soft-expiry deadline,
\* or will within ReleaseRoom epochs: both commitments recorded, the room
\* for an online release, or for the verifier to record one signed
\* online, has run out, and the party waits those epochs. Both
\* commitments recorded is no exit by itself. A lost party's token has its
\* exit from its soft-expiry deadline (LostOwnerHasExit). Expected to FAIL
\* with PartiesSync = FALSE and LateTimeout = FALSE, and with
\* LateRelease = FALSE: both commitments recorded and the expiry past, a
\* party that hasn't released can neither time out, release nor claim, and
\* waits for its token's soft-expiry deadline.
NotStuck ==
    \A p \in P :
        (/\ Honest(p) /\ Active(p) /\ p \in locked /\ log[Tok(p)] = "none"
         /\ \A u \in Toks : PastCutOff(u))
            => \/ ENABLED Timeout(Tok(p))
               \/ log[Tok(Other(p))] = "other"
               \/ ENABLED RecordOwn(Tok(p))
               \/ ENABLED Release(p)
               \/ ENABLED Recover(Tok(p))
               \/ /\ Commit(Tok(p)) /\ Commit(Tok(Other(p)))
                  /\ p \notin rel \/ p \in relLate
                  /\ ~RoomLeft

\* An honest party whose token went to the counterparty, against a sound
\* lock, can get the other's before that token's soft-expiry deadline: the
\* verifier records the other's lock with the completion, late if need be.
CanComplete ==
    \A p \in P :
        (/\ Honest(p) /\ Other(p) \notin bad
         /\ log[Tok(p)] = "other" /\ log[Tok(Other(p))] = "none"
         /\ BeforeSoft(Tok(Other(p))))
            => ENABLED Complete(Tok(Other(p)))

\* A locked token whose owner's wallet is lost has an exit: from its
\* soft-expiry deadline it is settled (claimed, or timed out before the
\* loss) or its owner's recovery wallet can recover it. Expected to FAIL
\* with RecoverFromLock = FALSE, against a counterparty that never
\* releases.
LostOwnerHasExit ==
    \A p \in gone :
        (p \in locked /\ ep[Tok(p)] >= SoftDeadline)
            => (log[Tok(p)] # "none" \/ ENABLED Recover(Tok(p)))

\* A lost releaser, its own claim recorded, can complete the counterparty's
\* token from its backup while that token is unsettled, before its
\* soft-expiry deadline, whenever the counterparty's lock is sound and
\* either recorded or held in the backup, which keeps the counterparty's
\* lock entry: it needn't have seen that lock recorded.
LostReleaserCompletes ==
    \A p \in gone :
        (/\ log[Tok(p)] = "other" /\ log[Tok(Other(p))] = "none"
         /\ Other(p) \in locked /\ Other(p) \notin bad /\ Other(p) \notin malformed
         /\ lockRec[Tok(Other(p))] \/ Tok(Other(p)) \in holds[p]
         /\ BeforeSoft(Tok(Other(p))))
            => ENABLED Complete(Tok(Other(p)))

\* Reachability, expected to FAIL: an honest party releases online after the
\* expiry.
NeverLateRelease == relLate = {}

\* Reachability, expected to FAIL: an epoch update arrives between the two
\* writes of a one-sided finish begun in the last epoch the room allows,
\* and carries the epoch to the one before the soft-expiry deadline with
\* the completion still to record.
NeverVisitAtEdge ==
    ~(\E p \in P : VisitOpen(p) /\ visitUpd[p] > 0 /\ now + 1 >= SoftDeadline)

=============================================================================
