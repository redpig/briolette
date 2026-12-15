------------------------------- MODULE Hold -------------------------------
(*
 * A hold in the Briolette v2 core design: a joint transfer against goods,
 * as at a fuel pump. The payer locks the maximum on its own ticket; the
 * merchant delivers goods and signs a bill; the payer releases the bill, or
 * an arbiter settles after the expiry.
 *
 * Tap 1 (Lock): the merchant's terms (the unit price, Price, and the
 * maximum, Max) go into the agreement, and the payer locks Max by a self-transfer under the
 * joint tag. The merchant delivers some quantity of goods (Pump) and signs a
 * bill (SignBill): a quantity at a unit price. A bill is paid only from the
 * locked tokens, so it never exceeds Max. Tap 2 (Release): the payer's lock key signs the claim of
 * a merchant-signed bill; the rest returns to the payer. The lock key signs
 * a release or a void, never both, unless the payer is dishonest on a
 * default ticket (evidence) - schema hardware (HW) refuses.
 *
 * Settlement, the first recorded winning:
 *   "release"  the payer's release of a bill (RecordRelease);
 *   "void"     a mutual void, both parties' void signatures (RecordVoid);
 *   "capture"  after the expiry and within the merchant's appeal window, the
 *              arbiter pays a merchant-signed bill whose unit price it checked
 *              against the terms (ArbCapture);
 *   "unwind"   after the appeal window, the arbiter returns everything to a
 *              payer presenting its void signature (ArbUnwind).
 * Disputes about the quantity delivered, and a network arbiter's reversals,
 * happen after settlement and aren't modelled.
 *
 * An honest merchant delivers once while the lock is unsettled, signs one
 * bill for what it delivered at the agreed price,
 * signs a void only if it delivered nothing, and appeals within its window.
 * An honest payer releases only the bill for what was delivered, and voids
 * only if it hasn't released. A dishonest party signs anything its hardware
 * lets it.
 *
 * Sanity variants, each switching off one rule:
 *   BillChecked = FALSE     the arbiter pays a bill at a price other than the
 *                           terms';
 *   MerchantWindow = FALSE  the payer may unwind right after the expiry;
 *   LockRespected = FALSE   payees accept a locked token, so the payer can
 *                           spend it elsewhere.
 *)
EXTENDS Integers, FiniteSets

CONSTANTS
    Max,             \* The maximum held, from the merchant's terms
    Price,           \* The unit price, from the merchant's terms
    DishonestPayer,  \* Whether the payer signs anything its hardware lets it
    DishonestMerch,  \* Whether the merchant signs anything
    HW,              \* Whether the payer's lock key is on schema hardware
    Expiry,          \* The agreement's expiry
    Window,          \* The merchant's appeal window after the expiry
    MaxTime,         \* Bound on time
    BillChecked,     \* The arbiter pays only bills at the terms' unit price
    MerchantWindow,  \* Only the merchant may act during the appeal window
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
    psig,      \* What the payer's lock key signed: subset of {"rel", "void", "spend"}
    rel,       \* The bill the payer released (quantity -1 if none)
    mvoid,     \* Whether the merchant signed a void
    out        \* Settlement: [kind, toM, p, at], kind "none" before settlement

vars == <<now, locked, pumped, bills, psig, rel, mvoid, out>>

Init ==
    /\ now = 0 /\ locked = FALSE /\ pumped = -1 /\ bills = {}
    /\ psig = {} /\ rel = NoRel /\ mvoid = FALSE
    /\ out = [kind |-> "none", toM |-> 0, p |-> Price, at |-> 0]

Settled == out.kind # "none"
Released == rel.q >= 0

Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<locked, pumped, bills, psig, rel, mvoid, out>>

Lock ==
    /\ ~locked /\ now <= Expiry
    /\ locked' = TRUE
    /\ UNCHANGED <<now, pumped, bills, psig, rel, mvoid, out>>

Pump(q) ==
    /\ locked /\ pumped = -1 /\ now <= Expiry /\ q \in 0..(Max \div Price)
    /\ ~DishonestMerch => (~Settled /\ ~mvoid)
    /\ pumped' = q
    /\ UNCHANGED <<now, locked, bills, psig, rel, mvoid, out>>

SignBill(x) ==
    /\ locked /\ x \notin bills
    /\ ~DishonestMerch => (pumped >= 0 /\ x = [q |-> pumped, p |-> Price] /\ bills = {})
    /\ bills' = bills \cup {x}
    /\ UNCHANGED <<now, locked, pumped, psig, rel, mvoid, out>>

PayerMay(k) == /\ HW => psig = {}
               /\ ~DishonestPayer => psig = {}

Release(x) ==
    /\ locked /\ "rel" \notin psig /\ x \in bills /\ now <= Expiry
    /\ PayerMay("rel")
    /\ ~DishonestPayer => x = [q |-> pumped, p |-> Price]
    /\ psig' = psig \cup {"rel"} /\ rel' = x
    /\ UNCHANGED <<now, locked, pumped, bills, mvoid, out>>

PayerVoid ==
    /\ locked /\ "void" \notin psig
    /\ PayerMay("void")
    /\ psig' = psig \cup {"void"}
    /\ UNCHANGED <<now, locked, pumped, bills, rel, mvoid, out>>

MerchVoid ==
    /\ locked /\ ~mvoid
    /\ ~DishonestMerch => pumped <= 0
    /\ mvoid' = TRUE
    /\ UNCHANGED <<now, locked, pumped, bills, psig, rel, out>>

\* A dishonest payer spends the locked tokens elsewhere, if payees accept them.
SpendLocked ==
    /\ locked /\ ~LockRespected /\ DishonestPayer /\ "spend" \notin psig /\ ~Settled
    /\ PayerMay("spend")
    /\ psig' = psig \cup {"spend"}
    /\ out' = [kind |-> "spent", toM |-> 0, p |-> Price, at |-> now]
    /\ UNCHANGED <<now, locked, pumped, bills, rel, mvoid>>

Settle(kind, toM, p) == out' = [kind |-> kind, toM |-> toM, p |-> p, at |-> now]

RecordRelease ==
    /\ ~Settled /\ Released
    /\ Settle("release", Amt(rel), rel.p)
    /\ UNCHANGED <<now, locked, pumped, bills, psig, rel, mvoid>>

RecordVoid ==
    /\ ~Settled /\ "void" \in psig /\ mvoid
    /\ Settle("void", 0, Price)
    /\ UNCHANGED <<now, locked, pumped, bills, psig, rel, mvoid>>

InWindow == now > Expiry /\ now <= Expiry + Window

\* The merchant appeals with a signed bill; an honest merchant appeals with its one bill.
ArbCapture(x) ==
    /\ ~Settled /\ InWindow /\ x \in bills
    /\ BillChecked => x.p = Price
    /\ Settle("capture", Amt(x), x.p)
    /\ UNCHANGED <<now, locked, pumped, bills, psig, rel, mvoid>>

ArbUnwind ==
    /\ ~Settled /\ locked /\ "void" \in psig
    /\ now > Expiry + (IF MerchantWindow THEN Window ELSE 0)
    /\ Settle("unwind", 0, Price)
    /\ UNCHANGED <<now, locked, pumped, bills, psig, rel, mvoid>>

Next ==
    \/ Tick \/ Lock \/ PayerVoid \/ MerchVoid \/ SpendLocked
    \/ RecordRelease \/ RecordVoid \/ ArbUnwind
    \/ \E q \in 0..Max : Pump(q)
    \/ \E x \in Bills : SignBill(x) \/ Release(x) \/ ArbCapture(x)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

PayerEvidence == Cardinality(psig) >= 2
MerchEvidence == Cardinality(bills) >= 2

\* No evidence against an honest party.
NoFraming ==
    /\ ~DishonestPayer => ~PayerEvidence
    /\ ~DishonestMerch => ~MerchEvidence

\* The merchant never receives more than the maximum; the payer gets the rest.
MerchantBounded == Settled => out.toM <= Max

\* An arbiter's settlement charges the terms' unit price.
PriceHonored == out.kind = "capture" => out.p = Price

\* An honest payer that released a bill pays that bill, unless it holds
\* evidence against the merchant.
ReleaseHonored ==
    (~DishonestPayer /\ Released /\ out.kind \in {"release", "capture"})
        => (out.toM = Amt(rel) \/ MerchEvidence)

\* An honest merchant that delivered goods is paid for them, unless it let
\* its appeal window pass, or holds evidence against the payer.
MerchantPaid ==
    (~DishonestMerch /\ pumped > 0 /\ Settled)
        => \/ out.toM = pumped * Price
           \/ (out.kind = "unwind" /\ out.at > Expiry + Window)
           \/ PayerEvidence

\* An honest merchant that delivered goods can always appeal within its window.
CanAppeal ==
    (~DishonestMerch /\ pumped > 0 /\ ~Settled /\ InWindow /\ bills # {})
        => ENABLED ArbCapture([q |-> pumped, p |-> Price])

\* An honest payer is never stuck: after the window it can unwind, or the
\* merchant's bill settles it.
NotStuck ==
    (~DishonestPayer /\ locked /\ ~Settled /\ now > Expiry + Window /\ ~Released)
        => (ENABLED ArbUnwind \/ ENABLED PayerVoid)

=============================================================================
