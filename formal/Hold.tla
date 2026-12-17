------------------------------- MODULE Hold -------------------------------
(*
 * A hold in the Briolette v2 core design, as at a fuel pump: a joint
 * transfer whose merchant side is a zero-value lock, settled by the shards
 * from the tokenmap's record, read by a verifier, with no arbiter (as in
 * JointLock.tla).
 *
 * The payer holds token a, the merchant token m, a zero-value split of one
 * of its own tokens; each lives in its own shard of the tokenmap. Each
 * shard starts each epoch when the clerk's epoch update reaches it
 * (StartEpoch); the clerk rolls no epoch forward while a shard hasn't
 * started the current one. A shard's cut-off is the epoch after the expiry
 * starting there: it records claims under the agreement until then.
 *
 * Tap 1 (Lock): the merchant's terms (the unit price, Price, and the
 * maximum, Max) go into the agreement; the payer locks Max as token a by a
 * self-transfer under the joint tag, naming the merchant and committing to
 * the terms, and the merchant locks m under the same agreement. The
 * merchant delivers some quantity of goods (Pump), and m's lock key signs
 * the bill (SignBill): a quantity at a unit price. The bill is the
 * merchant's release, the claim of m, and m's lock key signs nothing else,
 * so two bills are that key signing twice: evidence against the merchant on
 * a default ticket, and refused by the hardware when the merchant's ticket
 * is under a schema with genuine hardware (MerchSchema), whose lock key
 * signs at most one bill. A bill is paid only from the locked tokens, so it
 * never exceeds Max. Tap 2 (Release): a's lock key signs a's claim of a
 * bill: the claim entry fixed by the lock and that bill alone, the bill's
 * amount to the merchant and the rest back to the payer on the key the
 * payer chose at tap 1.
 *
 * a's lock has one successor besides its return: the claim entry fixed by
 * the lock and the merchant's bill. Outcomes for a, recorded in a's shard,
 * the first recorded winning:
 *   "claim"    the claim entry of a bill, recorded either with the payer's
 *              release (RecordRelease, by "release"), until a's shard's
 *              cut-off, which the shard records only if it carries a bill
 *              signed by m's lock key (ReleaseNeedsBill); or by a
 *              completion (Capture, by "capture"), whose ground is the
 *              merchant's bill, m's claim, recorded in m's shard
 *              (RecordBill, through a verifier, until m's shard's cut-off).
 *              m's shard records a bill only opened, with the terms, and
 *              checks it against them itself (MerchShardChecks), so a
 *              recorded bill is always one the terms allow; a's shard
 *              completes from the recorded bill without checking it again,
 *              and auditors replaying the log check it too (PriceAudited).
 *              Both append the same entry for the same bill, so whatever was
 *              paid on offline from the payer's release, the merchant's
 *              proceeds or the payer's change, stays valid whichever way the
 *              claim is recorded;
 *   "unwind"   everything back to the payer (Unwind), whose grounds are both
 *              shards past the cut-off, with no bill recorded on m's lock.
 * m is worth nothing, so its own settlement moves no value and isn't
 * modelled beyond its claim. A lock over a token already spent elsewhere is
 * JointLock.tla's case, and isn't modelled here. Disputes about the quantity
 * delivered, and a network's refunds, happen after settlement and aren't
 * modelled.
 *
 * An honest merchant delivers once while a is unsettled, and signs one bill
 * for what it delivered at the agreed price. An honest payer releases only
 * the merchant's bill for what was delivered. A dishonest party signs
 * anything its hardware lets it: a dishonest merchant under MerchSchema
 * signs at most one bill.
 *
 * The agreement's expiry is the parties' own deadline for recording. Each
 * lock is dated by its seen root, and the expiry falls at least G epochs
 * after it, so rolls can't take a party's room to record. An honest
 * party's seen root is its own newest learned epoch; a dishonest party may
 * backdate its lock up to Stale epochs older than that, as far as the
 * counterparty accepts. Under MerchSyncs, an honest merchant delivers,
 * bills and records its bill by the expiry. Without MerchSyncs it may
 * deliver by the expiry in its own newest learned epoch, record at any
 * time, or let its shard pass the cut-off without its bill.
 *
 * Epochs are sequence numbers. The epoch signer advances the epoch, now, by
 * one at each regular update (Tick), and early on new evidence of a double
 * spend (Roll), at most RollBudget times between two regular updates. No
 * rule depends on which: a party sees neither now nor which updates were
 * early, only its newest learned epoch, up to PayeeLag behind now. Under
 * MerchSyncs the epoch doesn't pass the expiry with the merchant's bill for
 * a delivery unrecorded (Overdue); its shard's cut-off comes only after the
 * expiry, so the merchant's safety doesn't depend on the margin. The margin gives
 * it the time: an honest party's lock is dated by its own newest learned
 * epoch, at least G epochs before the expiry and at most PayeeLag epochs
 * before now, and two regular updates, with the early rolls before each,
 * bring at most 2 * (RollBudget + 1) epochs, so with G >= 2 * (RollBudget +
 * 1) + PayeeLag every honest lock leaves its party at least one whole
 * regular interval, two regular updates, before the expiry (HasInterval),
 * within which a merchant delivers and bills. A hold needs no Stale term:
 * the page's single G, which adds it for payees of others' entries, is
 * conservative here.
 *
 * Sanity variants, each switching off one rule:
 *   SeparateSuccessors = TRUE a's lock has two successors, a release entry
 *                             and a different capture entry, even for the
 *                             same bill;
 *   MerchShardChecks = FALSE  m's shard records a bill at a price other than
 *                             the terms', which a's shard then captures;
 *   ByExpiry = FALSE          the payer may unwind before the shards' cut-off,
 *                             while the merchant may still record its bill;
 *   LockRespected = FALSE     payees accept a locked token, so the payer can
 *                             spend it elsewhere;
 *   ReleaseNeedsBill = FALSE  a's shard records the payer's release of any
 *                             amount, not only a bill m's lock key signed.
 *)
EXTENDS Integers, FiniteSets

CONSTANTS
    Max,              \* The maximum held, from the merchant's terms
    Price,            \* The unit price, from the merchant's terms
    DishonestPayer,   \* Whether the payer signs anything
    DishonestMerch,   \* Whether the merchant signs anything
    Expiry,           \* The agreement's expiry, in epochs: the parties' deadline for recording
    MerchSyncs,       \* An honest merchant delivers, bills and records its bill by the expiry
    Stale,            \* Seen-root age limit: a lock dated up to Stale epochs before the checker's newest learned epoch is accepted
    PayeeLag,         \* Most epochs a party's newest learned epoch may be behind now
    RollBudget,       \* Most early rolls between two regular updates
    G,                \* Margin: the agreement's expiry falls at least G epochs after each lock's date
    MaxTime,          \* Bound on time
    ByExpiry,         \* An unwind waits for both shards to pass the cut-off
    LockRespected,    \* Payees refuse a locked token
    ReleaseNeedsBill, \* a's shard records only a release of a merchant-signed bill
    MerchSchema,      \* The merchant's lock key is under a schema whose hardware signs at most one bill
    SeparateSuccessors, \* Sanity: a release and a capture are different entries
    MerchShardChecks  \* m's shard records only a bill the terms allow

Parties == {"P", "M"}
Toks == {"a", "m"}
Prices == {Price, Price + 1}   \* Price + 1 lets a dishonest merchant bill above the terms
Bills == {b \in [q : 0..Max, p : Prices] : b.q * b.p <= Max}   \* payable from the locked tokens
Amt(b) == b.q * b.p
NoBill == [q |-> -1, p |-> Price]
\* a's outcome: its kind, the bill its claim entry carries, and how the
\* claim was recorded. The entry is fixed by the lock and the bill; "by" is
\* only what authorized it, the payer's signature or the grounds.
NoOut == [kind |-> "none", bill |-> NoBill, by |-> "none"]
ClaimOf(x, how) == [kind |-> "claim", bill |-> x, by |-> how]

VARIABLES
    now,       \* Current epoch, the network's
    rolls,     \* Early rolls since the last regular update
    upd,       \* upd[p]: regular updates since p locked, counted up to two
    locked,    \* Parties that locked their token
    pumped,    \* Goods delivered (-1 before delivery)
    bills,     \* Bills m's lock key signed
    rel,       \* The bill a's lock key released (NoBill if none)
    logA,      \* a's outcome in its shard: [kind, bill, by], kind "none" before settlement
    logM,      \* The bill recorded as m's claim in m's shard (NoBill if none)
    ep         \* ep[t]: the epoch t's shard has started, now or one behind it

vars == <<now, rolls, upd, locked, pumped, bills, rel, logA, logM, ep>>

Init ==
    /\ now = 0 /\ rolls = 0 /\ upd = [p \in Parties |-> 0]
    /\ locked = {} /\ pumped = -1 /\ bills = {}
    /\ rel = NoBill
    /\ logA = NoOut /\ logM = NoBill
    /\ ep = [t \in Toks |-> 0]

Settled == logA.kind # "none"
Released == rel # NoBill
\* What the merchant receives from a.
ToM == IF logA.kind = "claim" THEN Amt(logA.bill) ELSE 0

\* t's shard is past the cut-off: the epoch after the expiry has started
\* there.
PastCutOff(t) == ep[t] > Expiry

Minus(a, b) == IF a >= b THEN a - b ELSE 0

Honest(p) == IF p = "P" THEN ~DishonestPayer ELSE ~DishonestMerch

\* A lock is possible: dated by a fresh root, G epochs before the expiry.
ASSUME G <= Expiry

\* A party's newest learned epoch: up to PayeeLag behind now.
Views == Minus(now, PayeeLag)..now

\* The dates, seen roots, a checker whose newest learned epoch is v accepts:
\* no more than Stale epochs older than v, and no later than now.
Dates(v) == Minus(v, Stale)..now

\* An honest merchant under MerchSyncs records its bill by the expiry: the
\* epoch doesn't pass it with its bill for a delivery unrecorded.
Overdue ==
    /\ MerchSyncs /\ ~DishonestMerch
    /\ pumped >= 0 /\ logM = NoBill /\ now >= Expiry

\* The clerk rolls no epoch forward while a shard hasn't started the current
\* one.
AllStarted == \A t \in Toks : ep[t] = now

\* The next epoch, at a regular update.
Tick ==
    /\ now < MaxTime /\ ~Overdue /\ AllStarted
    /\ now' = now + 1 /\ rolls' = 0
    /\ upd' = [p \in Parties |-> IF p \in locked /\ upd[p] < 2 THEN upd[p] + 1 ELSE upd[p]]
    /\ UNCHANGED <<locked, pumped, bills, rel, logA, logM, ep>>

\* The next epoch, rolled early, within the roll budget.
Roll ==
    /\ now < MaxTime /\ ~Overdue /\ AllStarted /\ rolls < RollBudget
    /\ now' = now + 1 /\ rolls' = rolls + 1
    /\ UNCHANGED <<upd, locked, pumped, bills, rel, logA, logM, ep>>

\* The clerk's epoch update reaches t's shard, which starts the current
\* epoch.
StartEpoch(t) ==
    /\ ep[t] < now
    /\ ep' = [ep EXCEPT ![t] = now]
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, bills, rel, logA, logM>>

\* Tap 1: the payer locks Max under the joint tag; the merchant locks a
\* zero-value split under the same agreement. Each lock is dated by a seen
\* root at least G epochs before the expiry: an honest party's own newest
\* learned epoch, or for a dishonest one any date its counterparty accepts.
Lock(p) ==
    /\ p \notin locked
    /\ IF Honest(p) THEN \E v \in Views : v + G <= Expiry
                     ELSE \E v \in Views : \E d \in Dates(v) : d + G <= Expiry
    /\ locked' = locked \cup {p}
    /\ UNCHANGED <<now, rolls, upd, pumped, bills, rel, logA, logM, ep>>

\* The merchant delivers, by the expiry in its newest learned epoch; under
\* MerchSyncs an honest merchant delivers by the expiry.
Pump(q) ==
    /\ "P" \in locked /\ pumped = -1 /\ now <= Expiry + PayeeLag /\ q \in 0..(Max \div Price)
    /\ ~DishonestMerch => ("M" \in locked /\ ~Settled)
    /\ (MerchSyncs /\ ~DishonestMerch) => now <= Expiry
    /\ pumped' = q
    /\ UNCHANGED <<now, rolls, upd, locked, bills, rel, logA, logM, ep>>

\* m's lock key signs a bill: the merchant's release. Schema hardware never
\* lets it sign a second.
SignBill(x) ==
    /\ "M" \in locked /\ x \notin bills
    /\ ~DishonestMerch => (pumped >= 0 /\ x = [q |-> pumped, p |-> Price] /\ bills = {})
    /\ MerchSchema => bills = {}
    /\ bills' = bills \cup {x}
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, rel, logA, logM, ep>>

\* Tap 2: a's lock key signs one release, the claim of a bill to the
\* merchant. An honest payer releases only the merchant's bill for what was
\* delivered; a dishonest one signs any amount.
Release(x) ==
    /\ "P" \in locked /\ ~Released /\ now <= Expiry + PayeeLag
    /\ ~DishonestPayer => (x \in bills /\ x = [q |-> pumped, p |-> Price])
    /\ rel' = x
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, bills, logA, logM, ep>>

\* a dishonest payer spends a elsewhere, if payees accept a locked token:
\* that entry is recorded first from a's point.
SpendLocked ==
    /\ "P" \in locked /\ ~LockRespected /\ DishonestPayer /\ ~Released /\ ~Settled
    /\ logA' = [kind |-> "spent", bill |-> NoBill, by |-> "none"]
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, bills, rel, logM, ep>>

\* The claim entry of the released bill, with the payer's release, until
\* a's shard's cut-off; the shard checks that it carries a bill m's lock
\* key signed.
RecordRelease ==
    /\ ~Settled /\ Released /\ ~PastCutOff("a")
    /\ ReleaseNeedsBill => rel \in bills
    /\ logA' = ClaimOf(rel, "release")
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, bills, rel, logM, ep>>

\* The merchant's bill, as m's claim, recorded through a verifier until m's
\* shard's cut-off. m's shard records it opened, with the terms, and checks
\* it against them (Bills keeps it within the maximum).
RecordBill(x) ==
    /\ logM = NoBill /\ "M" \in locked /\ x \in bills /\ ~PastCutOff("m")
    /\ MerchShardChecks => x.p = Price
    /\ logM' = x
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, bills, rel, logA, ep>>

\* a completes to the merchant once a verifier finds the merchant's bill
\* recorded in m's shard: the claim entry of that bill, carrying its
\* grounds instead of the payer's signature. a's shard doesn't check the
\* bill again.
Capture(x) ==
    /\ ~Settled /\ "P" \in locked
    /\ x # NoBill /\ logM = x
    /\ logA' = ClaimOf(x, "capture")
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, bills, rel, logM, ep>>

\* a returns to the payer once both shards are past the cut-off with no bill
\* recorded on m's lock (a's own shard holds no claim, as a is unsettled).
\* Under ByExpiry = FALSE, without waiting for the cut-off.
Unwind ==
    /\ ~Settled /\ "P" \in locked
    /\ ByExpiry => \A t \in Toks : PastCutOff(t)
    /\ logM = NoBill
    /\ logA' = [kind |-> "unwind", bill |-> NoBill, by |-> "none"]
    /\ UNCHANGED <<now, rolls, upd, locked, pumped, bills, rel, logM, ep>>

Next ==
    \/ Tick \/ Roll \/ SpendLocked \/ RecordRelease \/ Unwind
    \/ \E p \in Parties : Lock(p)
    \/ \E t \in Toks : StartEpoch(t)
    \/ \E q \in 0..Max : Pump(q)
    \/ \E x \in Bills : SignBill(x) \/ Release(x) \/ RecordBill(x) \/ Capture(x)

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

\* A capture charges the bill's quantity at the terms' unit price.
PriceHonored == logA.by = "capture" => ToM = logA.bill.q * Price

\* A capture at a price other than the terms' is grounded on a bill recorded
\* in m's shard that the terms don't allow, which auditors replaying the log,
\* with the opening the shard keeps, find: proof against the operator.
PriceAudited ==
    (logA.by = "capture" /\ ToM # logA.bill.q * Price) => (logM # NoBill /\ logM.p # Price)

\* A hold never ends with the payer's tokens returned while a bill is
\* recorded on m's lock.
OneOutcome == logA.kind = "unwind" => logM = NoBill

\* An honest payer that released a bill pays that bill, unless it holds
\* evidence against the merchant.
ReleaseHonored ==
    (~DishonestPayer /\ Released /\ logA.kind = "claim")
        => (ToM = Amt(rel) \/ MerchEvidence)

\* The entry a claim appends: the bill's claim entry, whichever way it is
\* recorded; under SeparateSuccessors, a different entry for each way.
Entry(x, how) == IF SeparateSuccessors THEN <<x, how>> ELSE x

\* a's lock has one successor: if a's lock key signed a release the shard
\* would record, a recorded claim is that same entry, so whatever was paid
\* on offline from the release stays valid, unless the merchant's lock key
\* signed two bills, which is evidence against it on a default ticket and
\* can't happen under MerchSchema. Expected to FAIL with SeparateSuccessors.
ClaimIsCompletion ==
    (Released /\ rel \in bills /\ logA.kind = "claim")
        => \/ Entry(logA.bill, logA.by) = Entry(rel, "release")
           \/ MerchEvidence

\* An honest payer pays only for what was delivered. Expected to FAIL with a
\* dishonest merchant: the quantity delivered stays the merchant's claim,
\* bounded by the maximum, so it can bill more than it delivered.
PaysForDelivered ==
    (~DishonestPayer /\ Settled) => ToM <= (IF pumped > 0 THEN pumped ELSE 0) * Price

\* An honest merchant that delivered goods is paid for them, unless, not
\* recording its bill by the expiry (~MerchSyncs), it let its shard pass the
\* cut-off without it. It rests on the shards' cut-off coming after the
\* expiry, not on the margin.
MerchantPaid ==
    (~DishonestMerch /\ pumped > 0 /\ Settled)
        => \/ ToM = pumped * Price
           \/ (~MerchSyncs /\ logA.kind = "unwind" /\ PastCutOff("m") /\ logM = NoBill)

\* Sanity, expected to FAIL without MerchSyncs: an honest merchant that
\* delivered goods is paid for them even if it doesn't record its bill in
\* time.
MerchantPaidEvenLate ==
    (~DishonestMerch /\ pumped > 0 /\ Settled) => ToM = pumped * Price

\* An honest merchant that delivered goods and signed its bill can record it
\* until its shard's cut-off, and capture with it once it is recorded.
CanCapture ==
    LET b == [q |-> pumped, p |-> Price] IN
    (~DishonestMerch /\ pumped > 0 /\ ~Settled /\ bills # {}) =>
        /\ (logM = NoBill /\ ~PastCutOff("m")) => ENABLED RecordBill(b)
        /\ logM = b => ENABLED Capture(b)

\* Every honest party's lock leaves it at least one whole regular interval
\* before the expiry: by the time the epoch reaches the expiry, two regular
\* updates have come since it locked. Expected to FAIL with a margin below
\* 2 * (RollBudget + 1) + PayeeLag.
HasInterval ==
    \A p \in locked : (Honest(p) /\ now >= Expiry) => upd[p] >= 2

\* Nobody is stuck: once both shards are past the cut-off, an unsettled lock
\* can be captured or unwound.
NotStuck ==
    ("P" \in locked /\ ~Settled /\ \A t \in Toks : PastCutOff(t))
        => ENABLED (Unwind \/ \E x \in Bills : Capture(x))

=============================================================================
