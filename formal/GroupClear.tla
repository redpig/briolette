---------------------------- MODULE GroupClear ----------------------------
(*
 * Clearing a revoked group number, in the Briolette v2 core design ("Group
 * numbers on tickets", "The bitfield gossips as before", "The cascade" and
 * "Bystanders by number" under Revocation and gossip on the page).
 *
 * Group numbers have two levels. The coarse level is public, what a payee and
 * the value clerk see: a vendor security class owns a block of group numbers,
 * its vendor block (VBlock). The fine level is private: within the vendor
 * block, the device registrar pins each device to an attribute sub-block of
 * its device family, its schema version, and the device's own credential, its
 * NAC and the registrar's attestation, authorizes that sub-block. Sub-blocks
 * within a vendor block overlap, each sharing numbers with others of the
 * vendor and holding numbers no other draws. A wallet draws its tickets'
 * numbers at random within its own sub-block by default; its credential
 * authorizes the whole vendor block, so it may draw from the rest of the
 * block as fallback when its sub-block's numbers are revoked (under Confined
 * it draws within its sub-block only, with no fallback). The operator's own
 * ticket, the swap service's (s), carries a number the clerk assigns outside
 * every vendor block.
 *
 * The offender's family's sub-block is OffSub and a bystander's family's is
 * BysSub, both within the one vendor block modelled. The offender holds
 * tickets o1 and o2, from the evidenced request and a request linked to it
 * under the same basename at the clerk, expiring at O1Expiry and O2Expiry,
 * each carrying a number drawn within OffSub; a bystander, a holder in
 * another NAC group of the other family, holds ticket b, expiring at
 * BysExpiry, carrying a number within BysSub. A ticket is valid through its
 * expiry epoch and expired from the next. Init draws every number, so every
 * draw is checked, an offender aiming at a bystander's overlap number
 * included.
 *
 * Revocation. A plain fork (HWFailure = FALSE) revokes the offender's own
 * numbers: those its tickets carry that haven't expired by R, since a bit for
 * expired tickets would stop nothing. A hardware failure (HWFailure = TRUE)
 * revokes the offender's family's whole sub-block, which the device registrar
 * names from its attribute-to-sub-block mapping. Either way the offender is
 * only a source of revoked numbers here; the NAC-group challenge that catches
 * it is Rejoin.tla's. Evidence reaches the value clerk and the epoch update R
 * revokes the numbers. A revoked number's bit is set in the epoch updates
 * from R until the tickets carrying it have all expired, the expiration v1's
 * revocation record carries for each number, and clear from the epoch after;
 * the family's tickets that keep a number's bit set are the offender's in the
 * model (OldRule extends the basis to the bystander's ticket).
 *
 * A payee whose newest learned epoch is v, up to Lag behind the network's
 * epoch now, is offered a payment that a ticket signs. The entry is dated
 * by a seen root up to Stale epochs older than v, and no later than the
 * ticket's expiry: no entry a ticket signs dated after its expiry is valid,
 * except one to the swap service, which no payee accepts. After evidence is
 * published anyone may forge the offender's exposed key, and backdate. The
 * payee refuses a payment from a ticket whose number's bit is set in its
 * epoch update, and, under ExpiredCheck, one signed by a ticket that has
 * expired by v. The model records the payments payees accept from the
 * offender's tickets (Pay), and the epochs in which a payee refuses, for
 * its number's bit alone, a payment the bystander's unexpired ticket signs
 * (Refuse).
 *
 * The swap service, online, records an entry from a ticket whose number's
 * bit is set in the current epoch update only once the clerk has recorded
 * that ticket's clearance (Swap); any other entry to it, from a ticket
 * expired or not, it records as any. Each ticket's tokens leave by one
 * entry to the swap service. The bystander has the clerk record its
 * clearance (Clear) in a ticket request, showing in the batch statement
 * that its TTC holds the ticket. The offender makes no ticket request, its
 * NAC group quarantined (Rejoin.tla), so its tickets get no clearance.
 *
 * Redraw. Every honest device that is not the offender -- a non-offender of
 * the broken family (sib), or a bystander of another family in the same
 * vendor block (bys, which holds ticket b) -- requests fresh tickets, drawing
 * from the unrevoked numbers its credential authorizes: its vendor block, or,
 * under Confined, its sub-block alone. AlwaysCanRedraw checks each such device
 * still has a number it may draw. Whether the device also answers a clerk
 * challenge first is Rejoin.tla's: on a hardware failure the broken family
 * (sib) proves it is not the offender, while the other-family bystander (bys)
 * answers nothing; this model is the number layer and doesn't turn on that.
 *
 * Only payments the tickets sign are modelled. A token whose history passed
 * through a revoked number earlier is covered, as any unrecorded earlier hop
 * is, by the payee's policy for offline hops, or by asking a verifier; that
 * isn't modelled here, nor are redemption periods.
 *
 * Sanity variants: ExpiredCheck = FALSE, a payee accepts a payment from a
 * ticket that has expired by its newest learned epoch; OldRule = TRUE, a bit
 * stays set until every ticket carrying its number has expired, the
 * bystander's included; Confined = TRUE with a hardware failure, a
 * broken-family non-offender drawing within its revoked sub-block only has no
 * number left to draw (AlwaysCanRedraw fails).
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    R,            \* First epoch whose update sets the bits of the revoked numbers
    O1Expiry,     \* Expiry of the offender's ticket o1
    O2Expiry,     \* Expiry of the offender's ticket o2
    BysExpiry,    \* Expiry of the bystander's ticket b
    VBlock,       \* The vendor class's block of group numbers (public, coarse)
    OffSub,       \* The offender's family's attribute sub-block within VBlock
    BysSub,       \* The bystander's family's attribute sub-block within VBlock
    HWFailure,    \* The revocation revokes the offender's family's whole sub-block, not just its numbers
    Confined,     \* Wallets draw within their sub-block only, with no vendor-block fallback
    Lag,          \* Most epochs a payee's newest learned epoch may be behind now
    Stale,        \* Seen-root age limit: a payee accepts an entry dated up to Stale epochs before its newest learned epoch
    MaxTime,      \* Bound on time
    ExpiredCheck, \* A payee refuses a payment signed by a ticket expired by its newest learned epoch
    OldRule       \* A bit stays set until every ticket carrying its number has expired

\* The operator's numbers, outside every vendor block, and the sub-blocks
\* within the vendor block.
OpNumbers == {0}
ASSUME OffSub \subseteq VBlock /\ BysSub \subseteq VBlock
ASSUME OpNumbers \cap VBlock = {}

OffTix == {"o1", "o2"}
WalletTix == OffTix \cup {"b"}
Tix == WalletTix \cup {"s"}
Exp(t) == CASE t = "o1" -> O1Expiry
            [] t = "o2" -> O2Expiry
            [] t = "b"  -> BysExpiry
            [] t = "s"  -> MaxTime + 1

\* The honest devices. The offender (o) and a non-offender of its family (sib)
\* draw from the offender's sub-block; a bystander of the other family (bys)
\* draws from the other sub-block. All are in the one vendor block.
Devices == {"o", "sib", "bys"}
Offender == "o"
DevSub(d) == IF d = "bys" THEN BysSub ELSE OffSub
DevBlock(d) == VBlock
\* The numbers a device may draw from: its vendor block, or, under Confined,
\* its sub-block alone.
Draws(d) == IF Confined THEN DevSub(d) ELSE DevBlock(d)

VARIABLES
    now,      \* Current epoch, the network's
    num,      \* num[t]: ticket t's group number
    acc,      \* Payments payees accepted from the offender's tickets: [t, v], the signing
              \* ticket and the payee's newest learned epoch
    refused,  \* Newest learned epochs of payees that refused the bystander's payment for its bit
    cleared,  \* Whether the clerk has recorded the clearance of the bystander's ticket
    swapped   \* Entries the swap service recorded: [t, e], the signing ticket and the epoch

vars == <<now, num, acc, refused, cleared, swapped>>

Minus(a, b) == IF a >= b THEN a - b ELSE 0
Max(S) == CHOOSE x \in S : \A y \in S : y <= x

\* The numbers the revocation targets: the offender's family's whole sub-block
\* on a hardware failure, else the offender's own unexpired numbers.
Revoked == IF HWFailure
           THEN OffSub
           ELSE {num[t] : t \in {u \in OffTix : Exp(u) >= R}}

\* The last epoch whose update sets number n's bit: the expiry of the last
\* ticket carrying it, among the offender's, or, under OldRule, every ticket's.
\* A number no such ticket carries has no bit set, since it stops nothing.
LastSet(n) ==
    LET C == {u \in (IF OldRule THEN WalletTix ELSE OffTix) : num[u] = n}
    IN IF C = {} THEN 0 ELSE Max({Exp(t) : t \in C})

\* Number n's bit is set in epoch v's update.
Bit(v, n) == n \in Revoked /\ R <= v /\ v <= LastSet(n)

Init ==
    /\ now = 0
    /\ num \in {f \in [Tix -> VBlock \cup OpNumbers] :
                   /\ \A t \in OffTix : f[t] \in OffSub
                   /\ f["b"] \in BysSub
                   /\ f["s"] \in OpNumbers}
    /\ acc = {}
    /\ refused = {}
    /\ cleared = FALSE
    /\ swapped = {}

\* The next epoch.
Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<num, acc, refused, cleared, swapped>>

\* A payee whose newest learned epoch is v accepts a payment the offender's
\* ticket t signs, dated d, no later than t's expiry and no more than Stale
\* epochs before v.
Pay(t) ==
    \E v \in Minus(now, Lag)..now : \E d \in Minus(v, Stale)..now :
        /\ d <= Exp(t)
        /\ ~Bit(v, num[t])
        /\ ExpiredCheck => v <= Exp(t)
        /\ acc' = acc \cup {[t |-> t, v |-> v]}
        /\ UNCHANGED <<now, num, refused, cleared, swapped>>

\* A payee whose newest learned epoch is v refuses a payment the bystander's
\* ticket signs, which it would accept but for the ticket's number's bit.
Refuse ==
    \E v \in Minus(now, Lag)..now :
        /\ v <= Exp("b")
        /\ Bit(v, num["b"])
        /\ refused' = refused \cup {v}
        /\ UNCHANGED <<now, num, acc, cleared, swapped>>

\* The bystander, online, shows in its ticket request that its TTC holds
\* ticket b, whose number is revoked, and the clerk records the clearance.
Clear ==
    /\ ~cleared
    /\ Bit(now, num["b"])
    /\ cleared' = TRUE
    /\ UNCHANGED <<now, num, acc, refused, swapped>>

\* The swap service records an entry ticket t signs to it.
Swap(t) ==
    /\ ~\E s \in swapped : s.t = t
    /\ Bit(now, num[t]) => (t = "b" /\ cleared)
    /\ swapped' = swapped \cup {[t |-> t, e |-> now]}
    /\ UNCHANGED <<now, num, acc, refused, cleared>>

Next ==
    \/ Tick \/ Clear \/ Refuse
    \/ \E t \in OffTix : Pay(t)
    \/ \E t \in WalletTix : Swap(t)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* No payee that has learned an epoch at or after the revocation accepts a
\* payment an offender's ticket signs: while its number's bit is set, by
\* the bit, and once it clears, by the ticket having expired. Expected to
\* FAIL with ExpiredCheck = FALSE.
NoRevokedSigner == \A a \in acc : a.t \in OffTix => a.v < R

\* The operator's own ticket is never stopped: its number, outside every
\* vendor block, is never revoked.
OperatorNeverRevoked == num["s"] \notin Revoked

\* A revocation reaches only the offender's family's sub-block, never the rest
\* of the vendor block or another block: a plain fork revokes the offender's
\* own numbers, all drawn within its sub-block, and a hardware failure that
\* sub-block itself. The rest of the vendor block stays unrevoked, which is
\* what leaves a redrawing device a number (AlwaysCanRedraw).
RevokedInSubBlock == Revoked \subseteq OffSub

\* A payee refuses the bystander's payment for its number's bit only in an
\* epoch in which one of the offender's tickets carrying that number is
\* unexpired. Expected to FAIL with OldRule = TRUE: the bystander's
\* ticket, expiring later, is refused for longer.
NoBlockAfterOffender ==
    \A v \in refused : \E t \in OffTix : num[t] = num["b"] /\ v <= Exp(t)

\* The swap service records an entry from a ticket whose number's bit is
\* set only from the bystander, once its clearance is recorded; so never
\* from an offender's ticket while its number is revoked.
SwapGate == \A s \in swapped : Bit(s.e, num[s.t]) => (s.t = "b" /\ cleared)

\* After any revocation, every honest device that is not the offender has at
\* least one unrevoked number its credential authorizes, so it is never
\* stranded for lack of a number: the broken family's non-offender and a
\* bystander of another family both redraw. Expected to FAIL under Confined
\* with a hardware failure: the broken family's non-offender, drawing within
\* its revoked sub-block only, has none.
AlwaysCanRedraw == \A d \in Devices \ {Offender} : Draws(d) \ Revoked # {}

\* Reachability, expected to FAIL: the bystander moves a token to the swap
\* service while its number is revoked, once its clearance is recorded.
NeverBystanderSwapped == ~\E s \in swapped : s.t = "b" /\ Bit(s.e, num["b"])

=============================================================================
