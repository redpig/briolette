------------------------------- MODULE Hold -------------------------------
(*
 * A hold in the Briolette v2 core design: a joint transfer against goods,
 * as at a fuel pump, settled by the shards from checkable grounds.
 *
 * Tap 1 (Lock): the merchant's terms (the unit price, Price, and the
 * maximum, Max) go into the agreement, and the payer locks Max by a
 * self-transfer under the joint tag, committing to the terms; the merchant
 * locks a zero-value split of its own token under the same agreement. The
 * merchant delivers some quantity of goods (Pump) and its lock key signs a
 * bill (SignBill), its release: a quantity at a unit price. Two bills are
 * that key signing twice. A bill is paid only from the locked tokens, so it
 * never exceeds Max. Tap 2 (Release): the payer's lock key signs the claim of
 * a merchant-signed bill, and the rest returns to the payer; the lock key
 * signs nothing else.
 *
 * Settlement, the first recorded winning:
 *   "release"  the payer's release of a bill (RecordRelease);
 *   "capture"  by the expiry, the merchant's bill recorded against the lock,
 *              which the shard checks against the terms (Capture);
 *   "unwind"   after the expiry, with nothing recorded, everything back to
 *              the payer (Unwind).
 * Disputes about the quantity delivered, and a network's refunds, happen
 * after settlement and aren't modelled.
 *
 * An honest merchant delivers once while the lock is unsettled, and signs one
 * bill for what it delivered at the agreed price. An honest payer releases
 * only the bill for what was delivered. A dishonest party signs anything.
 *
 * Sanity variants, each switching off one rule:
 *   BillChecked = FALSE     the shard records a bill at a price other than
 *                           the terms';
 *   ByExpiry = FALSE        the payer may unwind before the expiry, while the
 *                           merchant may still record its bill;
 *   LockRespected = FALSE   payees accept a locked token, so the payer can
 *                           spend it elsewhere.
 *)
EXTENDS Integers, FiniteSets

CONSTANTS
    Max,             \* The maximum held, from the merchant's terms
    Price,           \* The unit price, from the merchant's terms
    DishonestPayer,  \* Whether the payer signs anything
    DishonestMerch,  \* Whether the merchant signs anything
    Expiry,          \* The agreement's expiry
    MaxTime,         \* Bound on time
    BillChecked,     \* The shard records only bills at the terms' unit price
    ByExpiry,        \* Captures by the expiry; unwinds only after it
    LockRespected    \* Payees refuse a locked token

Prices == {Price, Price + 1}   \* Price + 1 lets a dishonest merchant bill above the terms
Bills == {b \in [q : 0..Max, p : Prices] : b.q * b.p <= Max}   \* payable from the locked tokens
Amt(b) == b.q * b.p
NoRel == [q |-> -1, p |-> Price]

VARIABLES
    now,       \* Current epoch
    locked,    \* Whether the payer locked Max
    pumped,    \* Goods delivered (-1 before delivery)
    bills,     \* Bills the merchant signed
    rel,       \* The bill the payer released (quantity -1 if none)
    spent,     \* Whether the payer spent the locked tokens elsewhere
    out        \* Settlement: [kind, toM, p], kind "none" before settlement

vars == <<now, locked, pumped, bills, rel, spent, out>>

Init ==
    /\ now = 0 /\ locked = FALSE /\ pumped = -1 /\ bills = {}
    /\ rel = NoRel /\ spent = FALSE
    /\ out = [kind |-> "none", toM |-> 0, p |-> Price]

Settled == out.kind # "none"
Released == rel.q >= 0

Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<locked, pumped, bills, rel, spent, out>>

Lock ==
    /\ ~locked /\ now <= Expiry
    /\ locked' = TRUE
    /\ UNCHANGED <<now, pumped, bills, rel, spent, out>>

Pump(q) ==
    /\ locked /\ pumped = -1 /\ now <= Expiry /\ q \in 0..(Max \div Price)
    /\ ~DishonestMerch => ~Settled
    /\ pumped' = q
    /\ UNCHANGED <<now, locked, bills, rel, spent, out>>

SignBill(x) ==
    /\ locked /\ x \notin bills
    /\ ~DishonestMerch => (pumped >= 0 /\ x = [q |-> pumped, p |-> Price] /\ bills = {})
    /\ bills' = bills \cup {x}
    /\ UNCHANGED <<now, locked, pumped, rel, spent, out>>

\* The payer's lock key signs one release, of a merchant-signed bill.
Release(x) ==
    /\ locked /\ ~Released /\ ~spent /\ x \in bills /\ now <= Expiry
    /\ ~DishonestPayer => x = [q |-> pumped, p |-> Price]
    /\ rel' = x
    /\ UNCHANGED <<now, locked, pumped, bills, spent, out>>

\* A dishonest payer spends the locked tokens elsewhere, if payees accept
\* them: its lock key then never signs a release.
SpendLocked ==
    /\ locked /\ ~LockRespected /\ DishonestPayer /\ ~Released /\ ~spent /\ ~Settled
    /\ spent' = TRUE
    /\ out' = [kind |-> "spent", toM |-> 0, p |-> Price]
    /\ UNCHANGED <<now, locked, pumped, bills, rel>>

Settle(kind, toM, p) == out' = [kind |-> kind, toM |-> toM, p |-> p]

RecordRelease ==
    /\ ~Settled /\ Released
    /\ Settle("release", Amt(rel), rel.p)
    /\ UNCHANGED <<now, locked, pumped, bills, rel, spent>>

\* By the expiry, the merchant records a signed bill against the lock; the
\* shard checks it against the terms the lock commits to.
Capture(x) ==
    /\ ~Settled /\ locked /\ x \in bills
    /\ ByExpiry => now <= Expiry
    /\ BillChecked => x.p = Price
    /\ Settle("capture", Amt(x), x.p)
    /\ UNCHANGED <<now, locked, pumped, bills, rel, spent>>

\* After the expiry, with nothing recorded, the payer takes its tokens back.
Unwind ==
    /\ ~Settled /\ locked
    /\ ByExpiry => now > Expiry
    /\ Settle("unwind", 0, Price)
    /\ UNCHANGED <<now, locked, pumped, bills, rel, spent>>

Next ==
    \/ Tick \/ Lock \/ SpendLocked \/ RecordRelease \/ Unwind
    \/ \E q \in 0..Max : Pump(q)
    \/ \E x \in Bills : SignBill(x) \/ Release(x) \/ Capture(x)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* Evidence against the merchant: its lock key signed two bills.
MerchEvidence == Cardinality(bills) >= 2

\* No evidence against an honest merchant.
NoFraming == ~DishonestMerch => ~MerchEvidence

\* The merchant never receives more than the maximum; the payer gets the rest.
MerchantBounded == Settled => out.toM <= Max

\* A settlement charges the terms' unit price.
PriceHonored == out.kind = "capture" => out.p = Price

\* An honest payer that released a bill pays that bill, unless it holds
\* evidence against the merchant.
ReleaseHonored ==
    (~DishonestPayer /\ Released /\ out.kind \in {"release", "capture"})
        => (out.toM = Amt(rel) \/ MerchEvidence)

\* An honest merchant that delivered goods is paid for them, unless it let
\* the expiry pass without recording its bill.
MerchantPaid ==
    (~DishonestMerch /\ pumped > 0 /\ Settled)
        => \/ out.toM = pumped * Price
           \/ (out.kind = "unwind" /\ now > Expiry)

\* An honest merchant that delivered goods can record its bill until the expiry.
CanCapture ==
    (~DishonestMerch /\ pumped > 0 /\ ~Settled /\ now <= Expiry /\ bills # {})
        => ENABLED Capture([q |-> pumped, p |-> Price])

\* Nobody is stuck: after the expiry, an unsettled lock can be unwound.
NotStuck == (locked /\ ~Settled /\ now > Expiry) => ENABLED Unwind

=============================================================================
