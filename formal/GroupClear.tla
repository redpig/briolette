---------------------------- MODULE GroupClear ----------------------------
(*
 * Clearing a revoked group number, in the Briolette v2 core design ("Group
 * numbers on tickets", "The bitfield gossips as before", "Revocation is
 * immediate" and "Bystanders by number" under Revocation and gossip on the
 * page).
 *
 * Group numbers are 0..2. Each NAC security class draws from one of two
 * nested ranges: a class with no hardware enforcement ("sw") from {1}, a
 * hardware-endorsed class ("hw") from {1, 2}. Each wallet picks its
 * tickets' numbers within its class's range (Init chooses them, so every
 * choice is checked, an offender aiming at a bystander's number included).
 * The operator's own ticket, the swap service's (s), carries 0, outside
 * every class's range, which the clerk assigns.
 *
 * The offender, in class OffClass, holds tickets o1 and o2, from the
 * evidenced request and a request linked to it under the same basename at
 * the clerk, expiring at O1Expiry and O2Expiry; a bystander, a holder in
 * another NAC group in class BysClass, holds ticket b, expiring at
 * BysExpiry. A ticket is valid through its expiry epoch and expired from
 * the next. Evidence reaches the value clerk and the epoch update R revokes
 * the offender's numbers: those its tickets carry that haven't expired by
 * R, since a bit for expired tickets would stop nothing. A revoked number's
 * bit is set in the epoch updates from R until the offender's tickets
 * carrying it have all expired, the expiration v1's revocation record
 * carries for each number, and clear from the epoch after.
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
 * Only payments the tickets sign are modelled. A token whose history passed
 * through a revoked number earlier is covered, as any unrecorded earlier hop
 * is, by the payee's policy for offline hops, or by asking a verifier; that
 * isn't modelled here, nor are redemption periods.
 *
 * Sanity variants: ExpiredCheck = FALSE, a payee accepts a payment from a
 * ticket that has expired by its newest learned epoch; OldRule = TRUE, a
 * bit stays set until every ticket carrying its number has expired, the
 * bystander's included.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    R,            \* First epoch whose update sets the bits of the offender's numbers
    O1Expiry,     \* Expiry of the offender's ticket o1
    O2Expiry,     \* Expiry of the offender's ticket o2
    BysExpiry,    \* Expiry of the bystander's ticket b
    OffClass,     \* The offender's class, "sw" or "hw"
    BysClass,     \* The bystander's class, "sw" or "hw"
    Lag,          \* Most epochs a payee's newest learned epoch may be behind now
    Stale,        \* Seen-root age limit: a payee accepts an entry dated up to Stale epochs before its newest learned epoch
    MaxTime,      \* Bound on time
    ExpiredCheck, \* A payee refuses a payment signed by a ticket expired by its newest learned epoch
    OldRule       \* A bit stays set until every ticket carrying its number has expired

ASSUME OffClass \in {"sw", "hw"} /\ BysClass \in {"sw", "hw"}

\* The nested ranges, and the operator's numbers, outside both.
Range(c) == IF c = "sw" THEN {1} ELSE {1, 2}
OpNumbers == {0}
OffTix == {"o1", "o2"}
WalletTix == OffTix \cup {"b"}
Tix == WalletTix \cup {"s"}
Exp(t) == CASE t = "o1" -> O1Expiry
            [] t = "o2" -> O2Expiry
            [] t = "b"  -> BysExpiry
            [] t = "s"  -> MaxTime + 1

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

\* The numbers epoch update R revokes.
Revoked == {num[t] : t \in {u \in OffTix : Exp(u) >= R}}

\* The last epoch whose update sets number n's bit: the expiry of the
\* offender's last ticket carrying it, or, under OldRule, of every ticket's.
LastSet(n) == Max({Exp(t) : t \in {u \in (IF OldRule THEN WalletTix ELSE OffTix) : num[u] = n}})

\* Number n's bit is set in epoch v's update.
Bit(v, n) == n \in Revoked /\ R <= v /\ v <= LastSet(n)

Init ==
    /\ now = 0
    /\ num \in {f \in [Tix -> 0..2] :
                   /\ \A t \in OffTix : f[t] \in Range(OffClass)
                   /\ f["b"] \in Range(BysClass)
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

\* The operator's own ticket is never stopped: no fork revokes its number.
OperatorNeverRevoked == num["s"] \notin Revoked

\* A fork revokes only numbers in its offender's class's range, so it stops
\* only tickets that drew a number in that range.
RevokedInRange == Revoked \subseteq Range(OffClass)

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

\* Reachability, expected to FAIL: the bystander moves a token to the swap
\* service while its number is revoked, once its clearance is recorded.
NeverBystanderSwapped == ~\E s \in swapped : s.t = "b" /\ Bit(s.e, num["b"])

=============================================================================
