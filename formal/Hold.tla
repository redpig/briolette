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
 * the merchant, which holds it from tap 1.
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
 * payer lock's claim needs. It is recorded in m's shard (RecordBill),
 * through a verifier, by either side, once every payer lock it lists, which
 * is every payer lock under the agreement, is recorded (AllLocks), and
 * until m's shard's cut-off; the log keeps only a commitment to it, and the
 * verifier records it only after checking it against the terms the payer's
 * locks commit to (BillChecked), so a recorded bill is always one the terms
 * allow. Under BillCompletes, recording the bill also records, in the same
 * step, each recorded payer lock's completion, unless that lock's claim is
 * already recorded, so once the bill is recorded every payer lock is
 * settled. Outcomes for each payer lock, recorded in its shard, the first
 * recorded winning:
 *   "claim"    the claim entry of the recorded bill, recorded either with
 *              the payer's release of that bill (RecordRelease, by
 *              "release"), or by a completion (RecordBill under
 *              BillCompletes, or Capture, by "capture"), whose ground is
 *              the recorded bill; the lock's shard completes from it
 *              without checking it again, and auditors replaying the log,
 *              with the openings, check it too (PriceAudited). Either is
 *              recorded once the bill is and before the lock's token's
 *              soft-expiry deadline, SoftDeadline, which falls after the
 *              expiry. Both append the same entry for the same bill, so
 *              whatever was paid on offline from the payer's release, the
 *              merchant's proceeds or the payer's change, stays valid
 *              whichever way the claim is recorded. A zero bill cancels:
 *              its claim pays everything to the remainder destination;
 *   "swap"     the lock's token goes to the swap service (Timeout),
 *              online, an unsigned entry presented with the agreement while
 *              no bill, the claim of m's lock, is recorded, whose grounds
 *              are m's shard past its cut-off with no bill recorded, or the
 *              lock not recorded by its own shard's cut-off; the swap
 *              service pays the payer fresh tokens of equal value under the
 *              lock's payout tag. A lock not recorded by its shard's cut-off
 *              is recorded only together with its timeout, and a lock
 *              recorded that way grounds no claim. Since the agreement is
 *              shown, the timeout bars the claim of m's lock: no bill is
 *              recorded after it;
 *   "rec"      recovered by the payer's recovery wallet (Recover), from the
 *              lock's token's soft-expiry deadline, if no claim of it is
 *              recorded by then: from the lock point, or from the point
 *              before a lock never recorded, needing no agreement. Any
 *              payer's recovery wallet may, honest or not.
 * A claim needs the bill recorded and a timeout needs it absent, and bars
 * it, so exactly one is ever possible. Since the bill waits for every lock
 * it lists, each of them is completed with it. (The bar removes no
 * reachable state in the passing configs: a timeout needs m's shard past
 * its cut-off, after which no bill records, or its own lock missing its
 * own cut-off, after which the bill, waiting for every lock, never
 * records.) m is worth nothing, so its own
 * settlement moves no value and isn't modelled beyond its bill; m's lock is
 * recorded with the bill. A lock over a token already spent elsewhere is
 * JointLock.tla's case, and isn't modelled here. Disputes about the
 * quantity delivered, and a network's refunds, happen after settlement and
 * aren't modelled.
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
 * than that, as far as the counterparty accepts. Under MerchSyncs, an
 * honest merchant delivers by the expiry, and records the payer's locks and
 * its bill by it. Without MerchSyncs it may deliver by the expiry in its own
 * newest learned epoch, record at any time, or let m's shard pass the
 * cut-off without its bill.
 *
 * Epochs are sequence numbers. The clerk advances the epoch, now, by one at
 * each regular update (Tick), and early on new evidence of a double spend
 * (Roll), at most RollBudget times between two regular updates. No rule
 * depends on which: a party sees neither now nor which updates were early,
 * only its newest learned epoch, up to PayeeLag behind now. Under
 * MerchSyncs the epoch doesn't pass the expiry with the merchant's bill for
 * a delivery unrecorded while it can still be recorded (Overdue); m's
 * shard's cut-off comes only after the expiry, so the merchant's safety
 * doesn't depend on the margin. The margin gives it the time: an honest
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
 *                             shard's cut-off, barring the bill the merchant
 *                             could still record;
 *   LockRespected = FALSE     payees accept a locked token, so the payer can
 *                             spend it elsewhere;
 *   ReleaseNeedsBill = FALSE  a lock's shard records the payer's release of
 *                             any amount, with no bill m's lock key signed;
 *   ClaimEarly = TRUE         a lock's shard records the payer's release of
 *                             a bill m's lock key signed before the bill is
 *                             recorded, and m's shard records a bill before
 *                             the payer's locks are;
 *   AllLocks = FALSE          m's shard records a bill once any one of the
 *                             payer's locks is recorded;
 *   BillCompletes = FALSE     recording the bill records no completion, so
 *                             each payer lock's claim is a later step, by
 *                             release or capture.
 *)
EXTENDS Integers, FiniteSets

CONSTANTS
    Max,              \* The maximum held, from the merchant's terms
    Price,            \* The unit price, from the merchant's terms
    NLocks,           \* How many of the payer's tokens the hold locks, one lock each
    DishonestPayer,   \* Whether the payer signs anything
    DishonestMerch,   \* Whether the merchant signs anything
    Expiry,           \* The agreement's expiry, in epochs: the parties' deadline for recording
    MerchSyncs,       \* An honest merchant delivers, and records the payer's locks and its bill, by the expiry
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
    AllLocks,         \* A bill, which lists every payer lock under the agreement, is recorded only once all are
    SoftDeadline,     \* The payer's tokens' soft-expiry deadline, after the agreement's expiry
    BillCompletes     \* Recording the bill records each recorded payer lock's completion in the same step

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
    pumped,    \* Goods delivered (-1 before delivery)
    bills,     \* Bills m's lock key signed
    rel,       \* rel[i]: the bill lock i's key released (NoBill if none)
    lockA,     \* lockA[i]: the payer's lock i is recorded in its shard
    logA,      \* logA[i]: lock i's outcome in its shard: [kind, bill, by], kind "none" before settlement
    logM,      \* The bill recorded as m's claim in m's shard (NoBill if none)
    ep         \* ep[s]: the epoch shard s has started, now or one behind it

vars == <<now, rolls, upd, locked, pumped, bills, rel, lockA, logA, logM, ep>>

Init ==
    /\ now = 0 /\ rolls = 0 /\ upd = [p \in Parties |-> 0]
    /\ locked = {} /\ pumped = -1 /\ bills = {}
    /\ rel = [i \in Locks |-> NoBill] /\ lockA = [i \in Locks |-> FALSE]
    /\ logA = [i \in Locks |-> NoOut] /\ logM = NoBill
    /\ ep = [s \in Shards |-> 0]

Settled(i) == logA[i].kind # "none"
NoneSettled == \A i \in Locks : ~Settled(i)
AllSettled == \A i \in Locks : Settled(i)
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
\* no claim of the lock records, and only a recovery from the lock point
\* takes the token elsewhere than the swap service.
BeforeSoft(i) == ep[i] < SoftDeadline

\* Lock i's claim can extend it: the lock is recorded, or is recorded with
\* the claim, before its shard's cut-off, and the claim comes before the
\* token's soft-expiry deadline.
LockOK(i) == (lockA[i] \/ ~PastCutOff(i)) /\ BeforeSoft(i)

\* The payer's locks a bill needs recorded before it is: every lock it
\* lists, which is every payer lock under the agreement, zero shares
\* included (Take lists one amount for each lock); under AllLocks = FALSE,
\* any one.
BillGate ==
    IF AllLocks THEN \A i \in Locks : lockA[i] ELSE \E i \in Locks : lockA[i]

\* The same, for locks recorded or still recordable.
BillReachable ==
    LET ok(i) == lockA[i] \/ (~Settled(i) /\ ~PastCutOff(i)) IN
    IF AllLocks THEN \A i \in Locks : ok(i) ELSE \E i \in Locks : ok(i)

Minus(a, b) == IF a >= b THEN a - b ELSE 0

Honest(p) == IF p = "P" THEN ~DishonestPayer ELSE ~DishonestMerch

\* A lock is possible: dated by a fresh root, G epochs before the expiry.
ASSUME G <= Expiry
\* The soft-expiry deadline falls after the expiry.
ASSUME SoftDeadline > Expiry

\* A party's newest learned epoch: up to PayeeLag behind now.
Views == Minus(now, PayeeLag)..now

\* The dates, seen roots, a checker whose newest learned epoch is v accepts:
\* no more than Stale epochs older than v, and no later than now.
Dates(v) == Minus(v, Stale)..now

\* An honest merchant under MerchSyncs records its bill by the expiry: the
\* epoch doesn't pass it with its bill for a delivery unrecorded while the
\* bill, after the payer's locks, can still be recorded.
Overdue ==
    /\ MerchSyncs /\ ~DishonestMerch
    /\ pumped >= 0 /\ logM = NoBill /\ now >= Expiry
    /\ ~PastCutOff(MS) /\ BillReachable

\* The clerk rolls no epoch forward while a shard hasn't started the current
\* one.
AllStarted == \A s \in Shards : ep[s] = now

\* The next epoch, at a regular update.
Tick ==
    /\ now < MaxTime /\ ~Overdue /\ AllStarted
    /\ now' = now + 1 /\ rolls' = 0
    /\ upd' = [p \in Parties |-> IF p \in locked /\ upd[p] < 2 THEN upd[p] + 1 ELSE upd[p]]
    /\ UNCHANGED <<locked, pumped, bills, rel, lockA, logA, logM, ep>>

\* The next epoch, rolled early, within the roll budget.
Roll ==
    /\ now < MaxTime /\ ~Overdue /\ AllStarted /\ rolls < RollBudget
    /\ now' = now + 1 /\ rolls' = rolls + 1
    /\ UNCHANGED <<upd, locked, pumped, bills, rel, lockA, logA, logM, ep>>

\* The clerk's epoch update reaches shard s, which starts the current
\* epoch.
StartEpoch(s) ==
    /\ ep[s] < now
    /\ ep' = [ep EXCEPT ![s] = now]
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, bills, rel, lockA, logA, logM>>

\* Tap 1: the payer locks Max under the joint tag, over its NLocks tokens,
\* one lock each; the merchant locks a zero-value split under the same
\* agreement. Each lock is dated by a seen root at least G epochs before the
\* expiry: an honest party's own newest learned epoch, or for a dishonest
\* one any date its counterparty accepts.
Lock(p) ==
    /\ p \notin locked
    /\ IF Honest(p) THEN \E v \in Views : v + G <= Expiry
                     ELSE \E v \in Views : \E d \in Dates(v) : d + G <= Expiry
    /\ locked' = locked \cup {p}
    /\ UNCHANGED <<now, rolls, upd, pumped, bills, rel, lockA, logA, logM, ep>>

\* The payer's lock i is recorded in its shard, through a verifier, by the
\* payer or the merchant, until that shard's cut-off.
RecordLock(i) ==
    /\ "P" \in locked /\ ~lockA[i] /\ ~Settled(i) /\ ~PastCutOff(i)
    /\ lockA' = [lockA EXCEPT ![i] = TRUE]
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, bills, rel, logA, logM, ep>>

\* The merchant delivers, by the expiry in its newest learned epoch; under
\* MerchSyncs an honest merchant delivers by the expiry.
Pump(q) ==
    /\ "P" \in locked /\ pumped = -1 /\ now <= Expiry + PayeeLag /\ q \in 0..(Max \div Price)
    /\ ~DishonestMerch => ("M" \in locked /\ NoneSettled)
    /\ (MerchSyncs /\ ~DishonestMerch) => now <= Expiry
    /\ pumped' = q
    /\ UNCHANGED <<now, rolls, upd, locked, bills, rel, lockA, logA, logM, ep>>

\* m's lock key signs a bill: the merchant's release. Schema hardware never
\* lets it sign a second.
SignBill(x) ==
    /\ "M" \in locked /\ x \notin bills
    /\ ~DishonestMerch => (pumped >= 0 /\ x = [q |-> pumped, p |-> Price] /\ bills = {})
    /\ MerchSchema => bills = {}
    /\ bills' = bills \cup {x}
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, rel, lockA, logA, logM, ep>>

\* Tap 2: lock i's key signs one release, the claim of a bill to the
\* merchant. An honest payer releases only the merchant's bill for what was
\* delivered, while the lock is unsettled; a dishonest one signs any amount.
Release(i, x) ==
    /\ "P" \in locked /\ ~Released(i)
    /\ ~DishonestPayer => (x \in bills /\ x = [q |-> pumped, p |-> Price] /\ ~Settled(i))
    /\ rel' = [rel EXCEPT ![i] = x]
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, bills, lockA, logA, logM, ep>>

\* A dishonest payer spends lock i's token elsewhere, if payees accept a
\* locked token: that entry, carrying the lock, is recorded first from the
\* lock point.
SpendLocked(i) ==
    /\ "P" \in locked /\ ~LockRespected /\ DishonestPayer /\ ~Released(i) /\ ~Settled(i)
    /\ LockOK(i)
    /\ lockA' = [lockA EXCEPT ![i] = TRUE]
    /\ logA' = [logA EXCEPT ![i] = [kind |-> "spent", bill |-> NoBill, by |-> "none"]]
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, bills, rel, logM, ep>>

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
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, bills, rel, logM, ep>>

\* The merchant's bill, as m's claim, recorded through a verifier, by either
\* side, once every payer lock under the agreement, each of which it lists,
\* is recorded (BillGate), until m's shard's cut-off, and unless a payer
\* lock's timeout has barred it. Under BillChecked
\* the verifier records it only after checking it against the terms (Bills
\* keeps it within the maximum); the log keeps a commitment to it, and the
\* opening stays with the operator for auditors. Under BillCompletes the
\* verifier records, in the same step, each recorded payer lock's
\* completion, the claim entry of this bill, unless that lock is already
\* settled.
RecordBill(x) ==
    /\ logM = NoBill /\ "M" \in locked /\ x \in bills /\ ~PastCutOff(MS)
    /\ \A i \in Locks : logA[i].kind # "swap"
    /\ ClaimEarly \/ BillGate
    /\ BillChecked => x.p = Price
    /\ logM' = x
    /\ logA' = IF BillCompletes
                THEN [i \in Locks |-> IF ~Settled(i) /\ lockA[i] /\ BeforeSoft(i)
                                      THEN ClaimOf(x, "capture") ELSE logA[i]]
                ELSE logA
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, bills, rel, lockA, ep>>

\* Lock i completes to the merchant once a verifier finds the merchant's
\* bill recorded in m's shard: the claim entry of that bill, carrying its
\* grounds instead of the payer's signature, before the token's soft-expiry
\* deadline. The lock's shard doesn't check the bill again. Under
\* BillCompletes the bill's recording already completed every recorded
\* lock.
Capture(i, x) ==
    /\ ~Settled(i) /\ "P" \in locked /\ LockOK(i)
    /\ x # NoBill /\ logM = x
    /\ lockA' = [lockA EXCEPT ![i] = TRUE]
    /\ logA' = [logA EXCEPT ![i] = ClaimOf(x, "capture")]
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, bills, rel, logM, ep>>

\* Lock i's token goes to the swap service, online, by the payer showing
\* the agreement, once a verifier finds no bill recorded and either m's
\* shard past its cut-off or lock i's own shard past its cut-off with the
\* lock unrecorded: an unsigned entry, checked against those grounds; the
\* swap service pays the payer fresh tokens of equal value under the lock's
\* payout tag. If the lock isn't recorded, the timeout carries it, and a
\* lock recorded that way grounds no claim, so lockA stays as it was. The
\* timeout bars the bill (RecordBill). Under ByExpiry = FALSE, without
\* waiting for m's shard's cut-off.
Timeout(i) ==
    /\ ~Settled(i) /\ "P" \in locked /\ logM = NoBill
    /\ \/ ByExpiry => PastCutOff(MS)
       \/ PastCutOff(i) /\ ~lockA[i]
    /\ logA' = [logA EXCEPT ![i] = [kind |-> "swap", bill |-> NoBill, by |-> "none"]]
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, bills, rel, lockA, logM, ep>>

\* From lock i's token's soft-expiry deadline in its shard, the payer's
\* recovery wallet recovers the token, one hop to the recovery wallet, if
\* nothing is recorded from the lock point by then: from the lock point if
\* the lock is recorded, or else from the point before it, needing no
\* agreement. From that deadline no claim of the lock records (LockOK), so
\* the recovery wins.
Recover(i) ==
    /\ "P" \in locked /\ ~Settled(i) /\ ep[i] >= SoftDeadline
    /\ logA' = [logA EXCEPT ![i] = [kind |-> "rec", bill |-> NoBill, by |-> "none"]]
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, bills, rel, lockA, logM, ep>>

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

\* A hold never ends with a payer's token gone to the swap service while a
\* bill is recorded on m's lock, or while another of its locks is claimed.
OneOutcome ==
    \A i \in Locks : logA[i].kind = "swap" =>
        (logM = NoBill /\ \A j \in Locks : logA[j].kind # "claim")

\* Exactly one of claim and timeout is ever possible for each lock: never
\* both a claim, by release or completion, and a timeout enabled.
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

\* An honest merchant that delivered goods is paid for them once the hold is
\* settled, unless, not recording the payer's locks and its bill by the
\* expiry (~MerchSyncs), it let a cut-off pass without them, and the payer's
\* tokens went to the swap service or, from their soft-expiry deadline, to
\* the payer's recovery wallet. It rests on each shard's cut-off coming
\* after the expiry, not on the margin, and on the bill's recording
\* completing every payer lock in the same step (expected to FAIL without
\* it, with a merchant that captures after the soft-expiry deadline).
MerchantPaid ==
    (~DishonestMerch /\ pumped > 0 /\ AllSettled)
        => \/ ToM = pumped * Price
           \/ /\ ~MerchSyncs /\ logM = NoBill
              /\ PastCutOff(MS) \/ \E i \in Locks : PastCutOff(i) /\ ~lockA[i]
              /\ \A i \in Locks : logA[i].kind \in {"swap", "rec"}

\* Sanity, expected to FAIL without MerchSyncs: an honest merchant that
\* delivered goods is paid for them even if it doesn't record its bill in
\* time.
MerchantPaidEvenLate ==
    (~DishonestMerch /\ pumped > 0 /\ AllSettled) => ToM = pumped * Price

\* An honest merchant that delivered goods and signed its bill can record
\* each unsettled payer lock until its shard's cut-off, its bill once the
\* locks it lists are recorded, until m's cut-off and unless a payer lock's
\* timeout has barred it, and capture each lock with it once it is
\* recorded: under BillCompletes in the same step, and otherwise any time
\* before the lock's token's soft-expiry deadline, which is expected to
\* FAIL for a merchant that waits past it.
CanCapture ==
    LET b == [q |-> pumped, p |-> Price] IN
    (~DishonestMerch /\ pumped > 0 /\ bills # {}) =>
        /\ \A i \in Locks : (~Settled(i) /\ ~lockA[i] /\ ~PastCutOff(i)) => ENABLED RecordLock(i)
        /\ (/\ logM = NoBill /\ BillGate /\ ~PastCutOff(MS)
            /\ \A i \in Locks : logA[i].kind # "swap") => ENABLED RecordBill(b)
        /\ \A i \in Locks : (~Settled(i) /\ logM = b) => ENABLED Capture(i, b)

\* Every honest party's lock leaves it at least one whole regular interval
\* before the expiry: by the time the epoch reaches the expiry, two regular
\* updates have come since it locked. Expected to FAIL with a margin below
\* 2 * (RollBudget + 1) + PayeeLag.
HasInterval ==
    \A p \in locked : (Honest(p) /\ now >= Expiry) => upd[p] >= 2

\* Nobody is stuck: once m's shard is past the cut-off, each unsettled
\* payer lock can be captured, times out, or, from its token's soft-expiry
\* deadline, is recovered. Expected to FAIL with AllLocks = FALSE and two
\* payer locks: a bill recorded while one lock is unrecorded leaves that
\* lock, once its shard passes the cut-off, with neither a claim, its lock
\* late, nor a timeout, the bill recorded, until its soft-expiry deadline.
NotStuck ==
    \A i \in Locks :
        ("P" \in locked /\ ~Settled(i) /\ PastCutOff(MS))
            => ENABLED (Timeout(i) \/ Recover(i) \/ \E x \in Bills : Capture(i, x))

=============================================================================
