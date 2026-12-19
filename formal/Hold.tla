------------------------------- MODULE Hold -------------------------------
(*
 * A hold in the Briolette v2 core design, as at a fuel pump: a joint
 * transfer whose billing side, the merchant, is a zero-value lock, settled
 * by the shards from the tokenmap's record, read by a verifier, with no
 * arbiter (as in JointLock.tla). Either side can be any member: "merchant"
 * names only the side that bills.
 *
 * The payer locks NLocks of its tokens, one lock each, and the merchant
 * token m, a zero-value split of one of its own tokens; each lives in its
 * own shard of the tokenmap. Each shard starts each epoch when the clerk's
 * epoch update reaches it (StartEpoch); the clerk rolls no epoch forward
 * while a shard hasn't started the current one. A shard's cut-off is the
 * epoch after the expiry starting there. Each payer lock is recorded in its
 * token's shard until that shard's cut-off (RecordLock), by the payer or by
 * the merchant, which holds it from tap 1. A dishonest payer may lock tokens
 * it already spent elsewhere (bad): such a lock loses to the earlier entry,
 * so it is never recorded, and has no claim, timeout or recovery.
 *
 * Tap 1 (Lock): the merchant's terms (the unit price, Price, and the
 * maximum, Max) go into the agreement; the payer locks Max over its tokens,
 * each by a self-transfer under the joint tag, naming the merchant,
 * committing to the terms, and naming where the remainder goes, and the
 * merchant locks m under the same agreement. The merchant delivers some
 * quantity of goods (Pump), and m's lock key signs the bill (SignBill): a
 * quantity at a unit price. The bill is the merchant's release, the claim
 * of m, and m's lock key signs nothing else, so two bills are that key
 * signing twice: evidence against the merchant on a default ticket, and
 * refused by the hardware when the merchant's ticket is under a schema with
 * genuine hardware (MerchSchema), whose lock key signs at most one bill. A
 * bill is paid only from the locked tokens, so it never exceeds Max; it
 * lists every payer lock under the agreement with the amount it takes from
 * that lock point, zero included, here taking from the locks in order, each
 * up to what it holds. Tap 2 (Release): each lock's key signs that lock's
 * claim of a bill: the claim entry fixed by the lock and that bill alone,
 * the amount the bill takes from that lock to the merchant and the rest to
 * the remainder destination and key index the lock names.
 *
 * The bill is the merchant's commitment, the counterparty commitment each
 * payer lock's claim needs. It is the claim of m's lock, recorded in m's
 * shard (RecordBill), through a verifier, by either side, once m's lock is
 * recorded, which the model records with it, and until m's shard's cut-off.
 * It waits for no payer lock. The log keeps only a commitment to it, and
 * the verifier records it only after checking it against the terms the
 * payer's locks commit to (BillChecked), so a recorded bill is always one
 * the terms allow. A hold settles per lock: each payer lock recorded by its
 * own shard's cut-off completes from the recorded bill for the share the
 * bill takes from it. Under BillCompletes the verifier that records the
 * bill records the completion of each payer lock already recorded, unless
 * that lock's claim is recorded first: as writes of its own, in each lock's
 * shard, steps after the bill's (Capture), between which the epoch moves
 * and each shard starts epochs on its own, or, under SameStep, in the
 * bill's own step. A lock recorded after the bill is completed by a later
 * request. A payer lock differs here from a lock of a plain joint transfer
 * (JointLock.tla's Complete, which records the counterparty's lock late if
 * need be): a payer lock that missed its own shard's cut-off has no
 * completion, whatever bill is recorded, and is recorded only together
 * with its timeout (LockOK). Outcomes for each payer lock, recorded in
 * its shard, the first recorded winning:
 *   "claim"    the claim entry of the recorded bill, recorded either with
 *              the payer's release of that bill (RecordRelease, by
 *              "release"), or by a completion (Capture, or RecordBill under
 *              SameStep, by "capture"), whose ground is the recorded bill;
 *              the lock's shard completes from it without checking it
 *              again, and auditors replaying the log, with the openings,
 *              check it too (PriceAudited). Either is recorded once the bill
 *              is, on a lock recorded by its own shard's cut-off, or
 *              recorded with the claim before it, and until the lock's
 *              claim close, ClaimClose, which falls after the expiry and
 *              no later than the token's soft-expiry deadline. Both append
 *              the same entry for the same bill, so
 *              whatever was paid on offline from the payer's release, the
 *              merchant's proceeds or the payer's change, stays valid
 *              whichever way the claim is recorded. A zero bill cancels:
 *              its claim pays everything to the remainder destination;
 *   "swap"     the lock's token goes to the swap service (Timeout),
 *              online, an unsigned entry presented with the agreement, on
 *              either of two grounds: no bill, the claim of m's lock, is
 *              recorded and m's shard is past its cut-off; or the lock
 *              wasn't recorded by its own shard's cut-off, whether or not a
 *              bill is recorded. The swap service pays the payer fresh
 *              tokens of equal value under the lock's payout tag. A lock not
 *              recorded by its shard's cut-off is recorded only together
 *              with its timeout, and a lock recorded that way grounds no
 *              claim;
 *   "rec"      recovered by the payer's recovery wallet (Recover), from the
 *              lock's token's soft-expiry deadline, SoftDeadline, if no
 *              claim of it is recorded by then: from the lock point, or
 *              from the point before a lock never recorded, needing no
 *              agreement. Any payer's recovery wallet may, honest or not.
 *              A lock recorded by its cut-off under a recorded bill and
 *              not claimed by its claim close waits for that deadline.
 * A hold's timeout writes no bar. A lock's claim and its timeout are decided
 * in the lock's own shard, by whether the lock was recorded by its cut-off,
 * and by one fact of m's shard that never changes once m's shard is past
 * its cut-off, whether a bill was recorded by then: a lock recorded by its
 * cut-off is claimed only under a recorded bill and times out only with
 * none recorded by m's cut-off, and a lock that missed its cut-off grounds
 * no claim and times out on that alone. So a lock's claim and its timeout
 * are never both recordable (OneExit): over time a lock may have had each
 * open, as when, under a recorded bill, it can be completed until its
 * shard's cut-off and times out after it, but never the two at once. A
 * lock over a spent token costs the merchant its
 * own share of the bill and nothing of the other locks' (MerchantPaid,
 * LosesOnlySpent).
 * m is worth nothing, so its own settlement moves no value and isn't
 * modelled beyond its bill; m's lock is recorded with the bill, and a fork
 * of m's token isn't modelled. Disputes about the quantity delivered, and a
 * network's refunds, happen after settlement and aren't modelled.
 *
 * An honest merchant delivers once while the payer's locks are unsettled,
 * and signs one bill for what it delivered at the agreed price. An honest
 * payer releases, from each lock, only the merchant's bill for what was
 * delivered, while that lock is unsettled. A dishonest party signs
 * anything its hardware lets it: a dishonest merchant under MerchSchema
 * signs at most one bill.
 *
 * The agreement's expiry is the parties' own deadline for recording the
 * payer's locks and the bill. Each lock is dated by its seen root, and the
 * expiry falls at least G epochs after it, so rolls can't take a party's
 * room to record. An honest party's seen root is its own newest learned
 * epoch; a dishonest party may backdate its lock up to Stale epochs older
 * than that, as far as the counterparty accepts. An honest merchant
 * delivers, offline, only while its own newest learned epoch is at least
 * the tolerated lag, PayeeLag, before the expiry (ByOwnExpiry): a wallet
 * sees no other clock, and its newest learned epoch may be that far behind
 * the network's. Under MerchSyncs it then records the payer's locks and its
 * bill by the expiry, and has each recorded lock completed from the bill
 * within one whole regular interval, two regular updates, of the cut-off.
 * Without MerchSyncs it may record at any time, or let a cut-off or a
 * claim close pass.
 *
 * A hold writes no completion mark (JointLock.tla's mark): a payer lock's
 * completion is grounded on the bill, recorded in m's shard by its
 * cut-off, and nothing binds the payer's recovery to it. So a completion
 * records only until its own lock's claim close, and what
 * keeps a merchant that syncs paid is that it has each recorded lock
 * completed within one whole regular interval of the cut-off, for which
 * the claim close's margin after the expiry leaves the time
 * (HasIntervalCutOff). No property here needs a mark under that
 * assumption; a merchant that leaves a completion later than the
 * claim close loses that lock's share to the payer's recovery, from the
 * token's soft-expiry deadline, as a payee that didn't sync
 * (BillCompletes = FALSE).
 *
 * Epochs are sequence numbers. The clerk advances the epoch, now, by one at
 * each regular update (Tick), and early on new evidence of a double spend
 * (Roll), at most RollBudget times between two regular updates. No rule
 * depends on which: a party sees neither now nor which updates were early,
 * only its newest learned epoch, up to PayeeLag behind now. Under
 * MerchSyncs the epoch doesn't pass the expiry with the merchant's bill for
 * a delivery or a payer lock unrecorded while it can still be recorded, nor
 * move past the second regular update after the epoch after the expiry
 * started with a recorded lock's completion from the recorded bill
 * unrecorded while it can still be recorded (Overdue). Each shard's
 * cut-off comes only after the expiry, so recording the locks and the
 * bill by the expiry is safe whatever G; the completions are held to no
 * deadline, only to that interval, so the merchant's payment rests on the
 * claim close's margin after the expiry: with the claim close at
 * least 2 * (RollBudget + 1) + 2 epochs after the expiry, the cut-off,
 * the epoch after the expiry, leaves one whole regular interval before
 * the last epoch in which a completion surely records, the one before
 * the claim close (HasIntervalCutOff), which is the page's G + 2 where the
 * age limit and the lag are none, and less than it otherwise. G gives a party the time to record: an honest
 * party's lock is dated by its own newest learned epoch, at least G epochs
 * before the expiry and at most PayeeLag epochs before now, and two regular
 * updates, with the early rolls before each, bring at most
 * 2 * (RollBudget + 1) epochs, so with G >= 2 * (RollBudget + 1) + PayeeLag
 * every honest lock leaves its party at least one whole regular interval,
 * two regular updates, before the expiry (HasInterval), counted from its
 * own lock. A merchant delivers and bills only once it holds the payer's
 * lock, which a dishonest payer may date up to Stale epochs before the
 * merchant's newest learned epoch, so that bound leaves the merchant its
 * interval only if it locks after the payer, as at tap 1, which the model
 * doesn't enforce; otherwise the page's single G, which adds the age limit,
 * covers it.
 *
 * Sanity variants, each switching off one rule:
 *   SeparateSuccessors = TRUE a payer lock has two successors, a release entry
 *                             and a different capture entry, even for the
 *                             same bill;
 *   BillChecked = FALSE       the verifier records a bill at a price other
 *                             than the terms', which the payer's shards
 *                             then capture;
 *   ByExpiry = FALSE          the payer's tokens may time out before m's
 *                             shard's cut-off, while the merchant could
 *                             still record its bill;
 *   LockRespected = FALSE     payees accept a locked token, so the payer can
 *                             spend it elsewhere;
 *   ReleaseNeedsBill = FALSE  a lock's shard records the payer's release of
 *                             any amount, with no bill m's lock key signed;
 *   ClaimEarly = TRUE         a lock's shard records the payer's release of
 *                             a bill m's lock key signed before the bill is
 *                             recorded;
 *   AllLocks = TRUE           m's shard records a bill only once every
 *                             payer lock under the agreement is recorded,
 *                             so one lock that never records voids the
 *                             whole bill;
 *   BillCompletes = FALSE     the verifier that records the bill records no
 *                             completion, so each payer lock's claim is a
 *                             later request, by release or capture, at any
 *                             time, which a merchant that syncs may leave
 *                             past the claim close;
 *   OwnCutOffAlone = FALSE    a lock that missed its own shard's cut-off
 *                             times out only while no bill is recorded;
 *   LagGuard = FALSE          an honest merchant delivers by the expiry in
 *                             its own newest learned epoch, with no
 *                             allowance for its lag.
 *)
EXTENDS Integers, FiniteSets

CONSTANTS
    Max,              \* The maximum held, from the merchant's terms
    Price,            \* The unit price, from the merchant's terms
    NLocks,           \* How many of the payer's tokens the hold locks, one lock each
    DishonestPayer,   \* Whether the payer signs anything
    DishonestMerch,   \* Whether the merchant signs anything
    Expiry,           \* The agreement's expiry, in epochs: the parties' deadline for recording
    MerchSyncs,       \* An honest merchant delivers, and records the payer's locks and its bill, by the expiry,
                      \* and has each recorded lock completed within one whole regular interval of the cut-off
    Stale,            \* Seen-root age limit: a lock dated up to Stale epochs before the checker's newest learned epoch is accepted
    PayeeLag,         \* Most epochs a party's newest learned epoch may be behind now
    RollBudget,       \* Most early rolls between two regular updates
    G,                \* Margin: the agreement's expiry falls at least G epochs after each lock's date
    MaxTime,          \* Bound on time
    ByExpiry,         \* A timeout waits for m's shard to pass the cut-off
    LockRespected,    \* Payees refuse a locked token
    ReleaseNeedsBill, \* A lock's shard records a release only of a bill m's lock key signed
    MerchSchema,      \* The merchant's lock key is under a schema whose hardware signs at most one bill
    SeparateSuccessors, \* Sanity: a release and a capture are different entries
    BillChecked,      \* A bill is recorded only after a verifier checks it against the terms
    ClaimEarly,       \* Sanity: claims are recorded without the counterparty's commitment recorded
    AllLocks,         \* Sanity: a bill is recorded only once every payer lock under the agreement is
    SoftDeadline,     \* The payer's tokens' soft-expiry deadline, after the agreement's expiry
    ClaimClose,       \* The payer's locks' claim close: the epoch from which, at a lock's shard, no claim of it
                      \* records; after the expiry, no later than the soft-expiry deadline
    BillCompletes,    \* The verifier that records the bill records each recorded payer lock's completion: within an
                      \* interval of the cut-off for a merchant that syncs, or under SameStep with the bill
    SameStep,         \* Those completions are recorded in the bill's own step, not as writes after it
    OwnCutOffAlone,   \* A lock that missed its own shard's cut-off times out on that ground alone, bill or no bill
    LagGuard          \* An honest merchant delivers offline only while its newest learned epoch is PayeeLag before the expiry

Parties == {"P", "M"}
\* The payer's locks, each on its own token in its own shard, and the
\* shards: lock i's is i, the merchant's, MS, is 0.
Locks == 1..NLocks
MS == 0
Shards == {MS} \cup Locks
ASSUME NLocks >= 1 /\ Max % NLocks = 0
\* What each lock holds: the maximum, spread evenly.
Cap == Max \div NLocks
Prices == {Price, Price + 1}   \* Price + 1 lets a dishonest merchant bill above the terms
Bills == {b \in [q : 0..Max, p : Prices] : b.q * b.p <= Max}   \* payable from the locked tokens
Amt(b) == b.q * b.p
\* The amount a bill takes from lock i's point, as the bill lists it: here
\* it takes from the locks in order, each up to what it holds.
Take(b, i) ==
    LET before == (i - 1) * Cap IN
    IF Amt(b) <= before THEN 0
    ELSE IF Amt(b) - before >= Cap THEN Cap ELSE Amt(b) - before
NoBill == [q |-> -1, p |-> Price]
\* A lock's outcome: its kind, the bill its claim entry carries, and how the
\* claim was recorded. The entry is fixed by the lock and the bill; "by" is
\* only what authorized it, the payer's signature or the grounds.
NoOut == [kind |-> "none", bill |-> NoBill, by |-> "none"]
ClaimOf(x, how) == [kind |-> "claim", bill |-> x, by |-> how]

VARIABLES
    now,       \* Current epoch, the network's
    rolls,     \* Early rolls since the last regular update
    upd,       \* upd[p]: regular updates since p locked, counted up to two
    locked,    \* Parties that locked their tokens
    bad,       \* The payer's locks over tokens already spent elsewhere, which never record
    pumped,    \* Goods delivered (-1 before delivery)
    bills,     \* Bills m's lock key signed
    rel,       \* rel[i]: the bill lock i's key released (NoBill if none)
    lockA,     \* lockA[i]: the payer's lock i is recorded in its shard
    logA,      \* logA[i]: lock i's outcome in its shard: [kind, bill, by], kind "none" before settlement
    logM,      \* The bill recorded as m's claim in m's shard (NoBill if none)
    ep,        \* ep[s]: the epoch shard s has started, now or one behind it
    cutUpd     \* Regular updates since the epoch after the expiry started, counted up to two

vars == <<now, rolls, upd, locked, bad, pumped, bills, rel, lockA, logA, logM, ep, cutUpd>>

Init ==
    /\ now = 0 /\ rolls = 0 /\ upd = [p \in Parties |-> 0]
    /\ locked = {} /\ bad = {} /\ pumped = -1 /\ bills = {}
    /\ rel = [i \in Locks |-> NoBill] /\ lockA = [i \in Locks |-> FALSE]
    /\ logA = [i \in Locks |-> NoOut] /\ logM = NoBill
    /\ ep = [s \in Shards |-> 0] /\ cutUpd = 0

Settled(i) == logA[i].kind # "none"
NoneSettled == \A i \in Locks : ~Settled(i)
\* Every lock that can have an outcome has one: a lock over a spent token
\* has none.
AllSettled == \A i \in Locks \ bad : Settled(i)
Released(i) == rel[i] # NoBill
\* What the merchant receives from lock i, and from the hold.
Got(i) == IF logA[i].kind = "claim" THEN Take(logA[i].bill, i) ELSE 0
RECURSIVE SumGot(_)
SumGot(k) == IF k = 0 THEN 0 ELSE Got(k) + SumGot(k - 1)
ToM == SumGot(NLocks)

\* Shard s is past the cut-off: the epoch after the expiry has started
\* there.
PastCutOff(s) == ep[s] > Expiry

\* Lock i's shard hasn't reached its token's soft-expiry deadline: from it
\* the payer's recovery wallet may recover the token from the lock point.
BeforeSoft(i) == ep[i] < SoftDeadline

\* Lock i's claim close hasn't passed at its shard, which counts it by its
\* own epochs: the shard hasn't started the epoch ClaimClose. Until then a
\* claim of the lock records, by release or by completion; from it none
\* does, and the token, unclaimed, waits for its soft-expiry deadline.
BeforeClose(i) == ep[i] < ClaimClose

\* Lock i's claim can extend it: the lock isn't over a spent token, it is
\* recorded, or is recorded with the claim, before its shard's cut-off, and
\* the claim comes before the lock's claim close. A payer lock
\* that missed its own cut-off has no claim, by release or by completion,
\* whatever bill is recorded: a hold's completion never records a payer
\* lock late, where a plain joint transfer's completion to a releaser does.
LockOK(i) == i \notin bad /\ (lockA[i] \/ ~PastCutOff(i)) /\ BeforeClose(i)

\* Lock i can still be recorded by its cut-off: it isn't over a spent
\* token, and it is unrecorded and unsettled before its shard's cut-off.
Recordable(i) ==
    "P" \in locked /\ i \notin bad /\ ~lockA[i] /\ ~Settled(i) /\ ~PastCutOff(i)

\* The payer's locks a bill needs recorded before it is: none. Under
\* AllLocks, every lock it lists, which is every payer lock under the
\* agreement, zero shares included (Take lists one amount for each lock).
BillGate == AllLocks => \A i \in Locks : lockA[i]

\* The same, for locks recorded or still recordable.
BillReachable == AllLocks => \A i \in Locks : lockA[i] \/ Recordable(i)

Minus(a, b) == IF a >= b THEN a - b ELSE 0

Honest(p) == IF p = "P" THEN ~DishonestPayer ELSE ~DishonestMerch

\* A lock is possible: dated by a fresh root, G epochs before the expiry.
ASSUME G <= Expiry
\* The soft-expiry deadline falls after the expiry, and the claim close
\* after the expiry and never after that deadline.
ASSUME SoftDeadline > Expiry
ASSUME ClaimClose > Expiry /\ ClaimClose <= SoftDeadline

\* A party's newest learned epoch: up to PayeeLag behind now.
Views == Minus(now, PayeeLag)..now

\* An honest party may act offline against the expiry: its own newest
\* learned epoch is at least the tolerated lag, PayeeLag, before it. Under
\* LagGuard = FALSE, its newest learned epoch is no later than the expiry.
ByOwnExpiry ==
    \E v \in Views : v + (IF LagGuard THEN PayeeLag ELSE 0) <= Expiry

\* The dates, seen roots, a checker whose newest learned epoch is v accepts:
\* no more than Stale epochs older than v, and no later than now.
Dates(v) == Minus(v, Stale)..now

\* An honest merchant under MerchSyncs records by the expiry: the epoch
\* doesn't pass it, after a delivery, with a payer lock unrecorded that can
\* still be recorded, or with its bill unrecorded while it can still be
\* recorded. Under BillCompletes it has each recorded payer lock completed
\* from the recorded bill within one whole regular interval of the
\* cut-off: the epoch doesn't move past the second regular update after
\* the epoch after the expiry started with such a lock uncompleted while
\* its completion can still record. Nothing ties that to the claim
\* close, so the merchant's payment rests on the claim close's margin
\* after the expiry, and nothing else holds the epoch between the bill's
\* recording and a completion.
Overdue ==
    /\ MerchSyncs /\ ~DishonestMerch /\ pumped >= 0
    /\ \/ /\ now >= Expiry
          /\ \/ \E i \in Locks : Recordable(i)
             \/ logM = NoBill /\ ~PastCutOff(MS) /\ BillReachable
       \/ /\ BillCompletes /\ logM # NoBill /\ cutUpd >= 2
          /\ \E i \in Locks : ~Settled(i) /\ lockA[i] /\ BeforeClose(i)

\* The clerk rolls no epoch forward while a shard hasn't started the current
\* one.
AllStarted == \A s \in Shards : ep[s] = now

\* The next epoch, at a regular update.
Tick ==
    /\ now < MaxTime /\ ~Overdue /\ AllStarted
    /\ now' = now + 1 /\ rolls' = 0
    /\ upd' = [p \in Parties |-> IF p \in locked /\ upd[p] < 2 THEN upd[p] + 1 ELSE upd[p]]
    /\ cutUpd' = IF now > Expiry /\ cutUpd < 2 THEN cutUpd + 1 ELSE cutUpd
    /\ UNCHANGED <<locked, pumped, bills, rel, lockA, logA, logM, ep, bad>>

\* The next epoch, rolled early, within the roll budget.
Roll ==
    /\ now < MaxTime /\ ~Overdue /\ AllStarted /\ rolls < RollBudget
    /\ now' = now + 1 /\ rolls' = rolls + 1
    /\ UNCHANGED <<upd, locked, pumped, bills, rel, lockA, logA, logM, ep, bad, cutUpd>>

\* The clerk's epoch update reaches shard s, which starts the current
\* epoch.
StartEpoch(s) ==
    /\ ep[s] < now
    /\ ep' = [ep EXCEPT ![s] = now]
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, bills, rel, lockA, logA, logM, bad, cutUpd>>

\* Tap 1: the payer locks Max under the joint tag, over its NLocks tokens,
\* one lock each; the merchant locks a zero-value split under the same
\* agreement. Each lock is dated by a seen root at least G epochs before the
\* expiry: an honest party's own newest learned epoch, or for a dishonest
\* one any date its counterparty accepts. A dishonest payer may lock, among
\* its tokens, any it already spent elsewhere.
Lock(p) ==
    /\ p \notin locked
    /\ IF Honest(p) THEN \E v \in Views : v + G <= Expiry
                     ELSE \E v \in Views : \E d \in Dates(v) : d + G <= Expiry
    /\ locked' = locked \cup {p}
    /\ \E B \in SUBSET Locks :
         /\ B # {} => (p = "P" /\ DishonestPayer)
         /\ bad' = bad \cup B
    /\ UNCHANGED <<now, rolls, upd, pumped, bills, rel, lockA, logA, logM, ep, cutUpd>>

\* The payer's lock i is recorded in its shard, through a verifier, by the
\* payer or the merchant, until that shard's cut-off. A lock over a spent
\* token never records.
RecordLock(i) ==
    /\ Recordable(i)
    /\ lockA' = [lockA EXCEPT ![i] = TRUE]
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, bills, rel, logA, logM, ep, bad, cutUpd>>

\* The merchant delivers. An honest merchant delivers once it has locked,
\* while the payer's locks are unsettled, and, offline, only while its own
\* newest learned epoch is at least the tolerated lag before the expiry.
Pump(q) ==
    /\ "P" \in locked /\ pumped = -1 /\ now <= Expiry + PayeeLag /\ q \in 0..(Max \div Price)
    /\ ~DishonestMerch => ("M" \in locked /\ NoneSettled /\ ByOwnExpiry)
    /\ pumped' = q
    /\ UNCHANGED <<now, rolls, upd, locked, bills, rel, lockA, logA, logM, ep, bad, cutUpd>>

\* m's lock key signs a bill: the merchant's release. Schema hardware never
\* lets it sign a second.
SignBill(x) ==
    /\ "M" \in locked /\ x \notin bills
    /\ ~DishonestMerch => (pumped >= 0 /\ x = [q |-> pumped, p |-> Price] /\ bills = {})
    /\ MerchSchema => bills = {}
    /\ bills' = bills \cup {x}
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, rel, lockA, logA, logM, ep, bad, cutUpd>>

\* Tap 2: lock i's key signs one release, the claim of a bill to the
\* merchant. An honest payer releases only the merchant's bill for what was
\* delivered, while the lock is unsettled; a dishonest one signs any amount.
Release(i, x) ==
    /\ "P" \in locked /\ ~Released(i)
    /\ ~DishonestPayer => (x \in bills /\ x = [q |-> pumped, p |-> Price] /\ ~Settled(i))
    /\ rel' = [rel EXCEPT ![i] = x]
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, bills, lockA, logA, logM, ep, bad, cutUpd>>

\* A dishonest payer spends lock i's token elsewhere, if payees accept a
\* locked token: that entry, carrying the lock, is recorded first from the
\* lock point.
SpendLocked(i) ==
    /\ "P" \in locked /\ ~LockRespected /\ DishonestPayer /\ ~Released(i) /\ ~Settled(i)
    /\ LockOK(i)
    /\ lockA' = [lockA EXCEPT ![i] = TRUE]
    /\ logA' = [logA EXCEPT ![i] = [kind |-> "spent", bill |-> NoBill, by |-> "none"]]
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, bills, rel, logM, ep, bad, cutUpd>>

\* The claim entry of the bill lock i's key released, with that release, at
\* any time once that bill is recorded in m's shard as the merchant's
\* commitment. Under ClaimEarly, the shard records the release of any bill
\* m's lock key signed, recorded or not; under ReleaseNeedsBill = FALSE, of
\* any amount.
RecordRelease(i) ==
    /\ ~Settled(i) /\ Released(i) /\ LockOK(i)
    /\ IF ~ReleaseNeedsBill THEN TRUE
       ELSE IF ClaimEarly THEN rel[i] \in bills
       ELSE logM = rel[i]
    /\ lockA' = [lockA EXCEPT ![i] = TRUE]
    /\ logA' = [logA EXCEPT ![i] = ClaimOf(rel[i], "release")]
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, bills, rel, logM, ep, bad, cutUpd>>

\* The merchant's bill, as m's claim, recorded through a verifier, by either
\* side, with m's lock, until m's shard's cut-off, whatever payer locks are
\* recorded (under AllLocks, once every one is: BillGate). Under BillChecked
\* the verifier records it only after checking it against the terms (Bills
\* keeps it within the maximum); the log keeps a commitment to it, and the
\* opening stays with the operator for auditors. Under BillCompletes the
\* verifier then records the completion, the claim entry of this bill, of
\* each payer lock already recorded and unsettled: as writes of its own
\* after this one (Capture), or, under SameStep, in this step.
RecordBill(x) ==
    /\ logM = NoBill /\ "M" \in locked /\ x \in bills /\ ~PastCutOff(MS)
    /\ BillGate
    /\ BillChecked => x.p = Price
    /\ logM' = x
    /\ LET due == {i \in Locks : ~Settled(i) /\ lockA[i] /\ BeforeClose(i)} IN
       IF BillCompletes /\ SameStep
       THEN logA' = [i \in Locks |-> IF i \in due THEN ClaimOf(x, "capture") ELSE logA[i]]
       ELSE logA' = logA
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, bills, rel, lockA, ep, bad, cutUpd>>

\* Lock i completes to the merchant once a verifier finds the merchant's
\* bill recorded in m's shard: the claim entry of that bill, carrying its
\* grounds instead of the payer's signature, on a lock recorded by its own
\* shard's cut-off, or recorded with the completion before it, and until
\* the lock's claim close. The lock's shard doesn't check the bill
\* again. It is the write the bill's verifier makes for each lock recorded
\* before the bill, and anyone's request for a lock recorded after it. A
\* lock that missed its own cut-off isn't completed (LockOK): the verifier
\* doesn't record a payer lock late with a completion.
Capture(i, x) ==
    /\ ~Settled(i) /\ "P" \in locked /\ LockOK(i)
    /\ x # NoBill /\ logM = x
    /\ lockA' = [lockA EXCEPT ![i] = TRUE]
    /\ logA' = [logA EXCEPT ![i] = ClaimOf(x, "capture")]
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, bills, rel, logM, ep, bad, cutUpd>>

\* Lock i's token goes to the swap service, online, by the payer showing
\* the agreement, once a verifier finds either no bill recorded and m's
\* shard past its cut-off, or lock i's own shard past its cut-off with the
\* lock unrecorded, whether or not a bill is recorded: an unsigned entry,
\* checked against those grounds; the swap service pays the payer fresh
\* tokens of equal value under the lock's payout tag. If the lock isn't
\* recorded, the timeout carries it, and a lock recorded that way grounds no
\* claim, so lockA stays as it was. A lock over a spent token has no
\* timeout: it never records. Under ByExpiry = FALSE, the first ground
\* doesn't wait for m's shard's cut-off; under OwnCutOffAlone = FALSE, the
\* second stands only while no bill is recorded.
Timeout(i) ==
    /\ ~Settled(i) /\ "P" \in locked /\ i \notin bad
    /\ \/ logM = NoBill /\ (ByExpiry => PastCutOff(MS))
       \/ PastCutOff(i) /\ ~lockA[i] /\ (OwnCutOffAlone \/ logM = NoBill)
    /\ logA' = [logA EXCEPT ![i] = [kind |-> "swap", bill |-> NoBill, by |-> "none"]]
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, bills, rel, lockA, logM, ep, bad, cutUpd>>

\* From lock i's token's soft-expiry deadline in its shard, the payer's
\* recovery wallet recovers the token, one hop to the recovery wallet, if
\* nothing is recorded from the lock point by then: from the lock point if
\* the lock is recorded, or else from the point before it, needing no
\* agreement. No claim of the lock records from its claim close, which
\* never falls after that deadline (LockOK), so the recovery wins.
Recover(i) ==
    /\ "P" \in locked /\ i \notin bad /\ ~Settled(i) /\ ep[i] >= SoftDeadline
    /\ logA' = [logA EXCEPT ![i] = [kind |-> "rec", bill |-> NoBill, by |-> "none"]]
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, bills, rel, lockA, logM, ep, bad, cutUpd>>

Next ==
    \/ Tick \/ Roll
    \/ \E p \in Parties : Lock(p)
    \/ \E s \in Shards : StartEpoch(s)
    \/ \E q \in 0..Max : Pump(q)
    \/ \E x \in Bills : SignBill(x) \/ RecordBill(x)
    \/ \E i \in Locks :
         \/ RecordLock(i) \/ SpendLocked(i) \/ RecordRelease(i) \/ Timeout(i) \/ Recover(i)
         \/ \E x \in Bills : Release(i, x) \/ Capture(i, x)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* Evidence against the merchant: m's lock key signed two bills (only on a
\* default ticket, since schema hardware never signs two).
MerchEvidence == Cardinality(bills) >= 2

\* No evidence against an honest merchant.
NoFraming == ~DishonestMerch => ~MerchEvidence

\* The merchant never receives more than the maximum; the payer gets the rest.
MerchantBounded == ToM <= Max

\* What a bill for q units at the terms' unit price takes from lock i.
AtPrice(b, i) == Take([q |-> b.q, p |-> Price], i)

\* A capture charges the bill's quantity at the terms' unit price.
PriceHonored == \A i \in Locks : logA[i].by = "capture" => Got(i) = AtPrice(logA[i].bill, i)

\* A capture at a price other than the terms' is grounded on a bill recorded
\* in m's shard that the terms don't allow, which auditors replaying the log,
\* with the opening the operator keeps, find: proof against the operator.
PriceAudited ==
    \A i \in Locks :
        (logA[i].by = "capture" /\ Got(i) # AtPrice(logA[i].bill, i))
            => (logM # NoBill /\ logM.p # Price)

\* A hold settles per lock, and consistently without a bar: a payer lock
\* recorded by its own cut-off never goes to the swap service while a bill
\* is recorded, and once any lock is claimed, the only locks that have gone
\* to the swap service are those that missed their own cut-off.
OneOutcome ==
    \A i \in Locks :
        /\ logA[i].kind = "swap" => (logM = NoBill \/ ~lockA[i])
        /\ logA[i].kind = "claim" =>
               \A j \in Locks : logA[j].kind = "swap" => ~lockA[j]

\* A lock's claim and its timeout are never both recordable: never both a
\* claim, by release or completion, and a timeout enabled in one state.
OneExit ==
    \A i \in Locks :
        ~(ENABLED (RecordRelease(i) \/ \E x \in Bills : Capture(i, x)) /\ ENABLED Timeout(i))

\* An honest payer that released a bill pays that bill, unless it holds
\* evidence against the merchant.
ReleaseHonored ==
    \A i \in Locks :
        (~DishonestPayer /\ Released(i) /\ logA[i].kind = "claim")
            => (Got(i) = Take(rel[i], i) \/ MerchEvidence)

\* The entry a claim appends: the bill's claim entry, whichever way it is
\* recorded; under SeparateSuccessors, a different entry for each way.
Entry(x, how) == IF SeparateSuccessors THEN <<x, how>> ELSE x

\* Each payer lock has one successor besides a timeout: if its key released
\* a bill m's lock key signed, a recorded claim is that same entry, so
\* whatever was paid on offline from the release stays valid, unless the
\* merchant's lock key signed two bills, which is evidence against it on a
\* default ticket and can't happen under MerchSchema. Expected to FAIL with
\* SeparateSuccessors.
ClaimIsCompletion ==
    \A i \in Locks :
        (Released(i) /\ rel[i] \in bills /\ logA[i].kind = "claim")
            => \/ Entry(logA[i].bill, logA[i].by) = Entry(rel[i], "release")
               \/ MerchEvidence

\* An honest payer pays only for what was delivered. Expected to FAIL with a
\* dishonest merchant: the quantity delivered stays the merchant's claim,
\* bounded by the maximum, so it can bill more than it delivered.
PaysForDelivered ==
    (~DishonestPayer /\ ~NoneSettled) => ToM <= (IF pumped > 0 THEN pumped ELSE 0) * Price

\* The honest merchant's bill for what it delivered.
Due == [q |-> pumped, p |-> Price]

\* An honest merchant that delivered goods is paid, from each payer lock not
\* over a spent token, the share its bill takes from that lock, once the
\* lock is settled, unless, not recording by the expiry (~MerchSyncs), it
\* let a deadline pass and that lock's token went to the swap service or
\* the payer's recovery wallet: m's cut-off without its bill, the lock's own
\* cut-off without the lock, or the lock's claim close without its
\* completion, the token then recovered from its soft-expiry deadline. So
\* a lock over a spent token, which never records, costs the
\* merchant that lock's share and no other's (LosesOnlySpent). It rests on
\* each shard's cut-off coming after the expiry, whatever G; on the bill
\* waiting for no payer lock (expected to FAIL with AllLocks, where one
\* lock over a spent token voids the bill for every lock); on each
\* recorded lock's completion being recorded within one whole regular
\* interval of the cut-off, the one thing a merchant that syncs is assumed
\* to see done after the expiry (expected to FAIL without BillCompletes,
\* with a merchant that leaves a capture past the claim close); and on
\* the claim close falling far enough after the expiry for that
\* interval (expected to FAIL with it less than 2 * (RollBudget + 1) + 2
\* epochs after the expiry: the claim close passes at a recorded lock's
\* shard before the merchant, at the end of its interval, has it
\* completed, and the payer's recovery wallet recovers the token from its
\* soft-expiry deadline).
MerchantPaid ==
    (~DishonestMerch /\ pumped > 0) =>
        \A i \in Locks \ bad :
            Settled(i) =>
                \/ Got(i) = Take(Due, i)
                \/ /\ ~MerchSyncs
                   /\ logA[i].kind \in {"swap", "rec"}
                   /\ \/ logM = NoBill /\ PastCutOff(MS)
                      \/ PastCutOff(i) /\ ~lockA[i]
                      \/ ep[i] >= SoftDeadline

\* What the honest merchant's bill takes from the locks over spent tokens.
RECURSIVE SumSpent(_)
SumSpent(k) ==
    IF k = 0 THEN 0 ELSE (IF k \in bad THEN Take(Due, k) ELSE 0) + SumSpent(k - 1)

\* An honest merchant that records by the expiry loses only the shares its
\* bill takes from locks over spent tokens: once every other lock is
\* settled, it holds the rest of what it delivered.
LosesOnlySpent ==
    (~DishonestMerch /\ MerchSyncs /\ pumped > 0 /\ AllSettled)
        => ToM + SumSpent(NLocks) = pumped * Price

\* Sanity, expected to FAIL without MerchSyncs: an honest merchant that
\* delivered goods is paid each sound lock's share even if it doesn't record
\* in time.
MerchantPaidEvenLate ==
    (~DishonestMerch /\ pumped > 0) =>
        \A i \in Locks \ bad : Settled(i) => Got(i) = Take(Due, i)

\* An honest merchant that delivered goods and signed its bill can record
\* each unsettled payer lock not over a spent token until its shard's
\* cut-off, its bill until m's cut-off, whatever locks are recorded (under
\* AllLocks, once all are), and, once the bill is recorded, capture each
\* such lock recorded by its cut-off, or still recordable, until its
\* claim close.
CanCapture ==
    (~DishonestMerch /\ pumped > 0 /\ bills # {}) =>
        /\ \A i \in Locks \ bad :
             (~Settled(i) /\ ~lockA[i] /\ ~PastCutOff(i)) => ENABLED RecordLock(i)
        /\ (logM = NoBill /\ BillGate /\ ~PastCutOff(MS)) => ENABLED RecordBill(Due)
        /\ \A i \in Locks \ bad :
             (/\ ~Settled(i) /\ logM = Due
              /\ lockA[i] \/ ~PastCutOff(i)
              /\ BeforeClose(i)) => ENABLED Capture(i, Due)

\* Every honest party's lock leaves it at least one whole regular interval
\* before the expiry: by the time the epoch reaches the expiry, two regular
\* updates have come since it locked. Expected to FAIL with a margin below
\* 2 * (RollBudget + 1) + PayeeLag.
HasInterval ==
    \A p \in locked : (Honest(p) /\ now >= Expiry) => upd[p] >= 2

\* The stretch after the cut-off in which a recorded lock still completes
\* from the recorded bill holds at least one whole regular interval: by
\* the time the epoch reaches the last one in which a completion surely
\* records, the epoch before the claim close, when no shard has started
\* the claim close's, two regular updates have come since the epoch
\* after the expiry started, the first shard's cut-off. Expected to FAIL
\* with a claim close less than 2 * (RollBudget + 1) + 2 epochs after the
\* expiry.
HasIntervalCutOff == now + 1 >= ClaimClose => cutUpd >= 2

\* Nobody is stuck: once m's shard is past its cut-off, or a payer lock
\* missed its own, that lock, unsettled and not over a spent token, can be
\* captured, times out, or, from its token's soft-expiry deadline, is
\* recovered; or, recorded by its cut-off under a recorded bill and not
\* completed by its claim close, it waits for that deadline, with nothing
\* else to wait for: the merchant that left the completion loses that
\* lock's share, and the payer its token for the epochs between. Expected
\* to FAIL with OwnCutOffAlone = FALSE: a bill recorded while a lock is
\* unrecorded leaves that lock, once its shard passes the cut-off, with
\* neither a claim, its lock late, nor a timeout, the bill recorded, from
\* the cut-off until its soft-expiry deadline.
NotStuck ==
    \A i \in Locks \ bad :
        (/\ "P" \in locked /\ ~Settled(i)
         /\ PastCutOff(MS) \/ (PastCutOff(i) /\ ~lockA[i]))
            => \/ ENABLED (Timeout(i) \/ Recover(i) \/ \E x \in Bills : Capture(i, x))
               \/ lockA[i] /\ logM # NoBill /\ ~BeforeClose(i) /\ BeforeSoft(i)

\* Reachability, each expected to FAIL where its config says: the payer's
\* release is recorded as a lock's claim; a completion from the recorded
\* bill is enabled as a step of its own; a lock that missed its own cut-off
\* times out under a recorded bill; and an honest merchant that records by
\* the expiry ends short of what it delivered, by a lock over a spent
\* token. The first two show OneExit is checked against claims that can be
\* recorded. And a payer lock recorded by its cut-off under a recorded
\* bill, not completed by its claim close, is recovered by the payer's
\* recovery wallet from its token's soft-expiry deadline.
NeverReleaseRecorded == \A i \in Locks : logA[i].by # "release"
NeverCaptureEnabled == \A i \in Locks : ~ENABLED (\E x \in Bills : Capture(i, x))
NeverLateSwapUnderBill == \A i \in Locks : ~(logA[i].kind = "swap" /\ logM # NoBill)
NeverShort ==
    (~DishonestMerch /\ MerchSyncs /\ pumped > 0 /\ AllSettled) => ToM = pumped * Price
NeverClosedRecovered ==
    \A i \in Locks : ~(lockA[i] /\ logM # NoBill /\ logA[i].kind = "rec")

=============================================================================
