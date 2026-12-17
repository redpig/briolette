---------------------------- MODULE GroupClear ----------------------------
(*
 * Clearing a revoked group's bit, in the Briolette v2 core design
 * (Revocation and gossip on the page).
 *
 * Ticket T sits in a revocation group whose bit the epoch update sets from
 * epoch R, when evidence against the group reaches the value clerk. T
 * expires at epoch ET. The bit stays set until every ticket issued into
 * the group has expired, and is clear in epoch updates from ClearAt on,
 * after T's expiry.
 *
 * A payee whose newest learned epoch is v, up to Lag behind the network's
 * epoch now, is offered a payment that T signs (Pay). T dates it by a seen
 * root of its choosing (after evidence is published anyone may forge T's
 * exposed key, and backdate), but no entry T signs dated after its expiry
 * is valid, except one to the swap service, which no payee accepts; the
 * payee accepts a date up to Stale epochs older than v. The payee refuses a
 * payment from a ticket whose group's bit is set in its epoch update, and,
 * under ExpiredCheck, one signed by a ticket that has expired by v.
 *
 * Only payments T signs are modelled. A token whose history passed through
 * the group earlier is covered, as any unrecorded earlier hop is, by the
 * payee's policy for offline hops, or by asking a verifier; that isn't
 * modelled here.
 *
 * Sanity variant: ExpiredCheck = FALSE, a payee accepts a payment from a
 * ticket that has expired by its newest learned epoch.
 *)
EXTENDS Naturals

CONSTANTS
    R,            \* First epoch whose update sets the group's bit
    ET,           \* T's expiry
    ClearAt,      \* First epoch whose update has the bit clear again
    Lag,          \* Most epochs a payee's newest learned epoch may be behind now
    Stale,        \* Seen-root age limit: a payee accepts an entry dated up to Stale epochs before its newest learned epoch
    MaxTime,      \* Bound on time
    ExpiredCheck  \* A payee refuses a payment signed by a ticket expired by its newest learned epoch

\* The bit is set at the revocation, and clears only after T's expiry.
ASSUME R <= ET /\ ET < ClearAt

VARIABLES
    now,   \* Current epoch, the network's
    acc    \* Payments T signs that a payee accepted: the payee's newest learned epoch

vars == <<now, acc>>

Minus(a, b) == IF a >= b THEN a - b ELSE 0

\* The group's bit is set in epoch v's update.
Bit(v) == R <= v /\ v < ClearAt

Init == now = 0 /\ acc = {}

\* The next epoch.
Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED acc

\* A payee whose newest learned epoch is v accepts a payment T signs, dated
\* d, no later than T's expiry and no more than Stale epochs before v.
Pay ==
    \E v \in Minus(now, Lag)..now : \E d \in Minus(v, Stale)..now :
        /\ d <= ET
        /\ ~Bit(v)
        /\ ExpiredCheck => v <= ET
        /\ acc' = acc \cup {v}
        /\ UNCHANGED now

Next == Tick \/ Pay

Spec == Init /\ [][Next]_vars

\* No payee that has learned an epoch at or after the revocation accepts a
\* payment the revoked ticket signs: while the bit is set, by the bit, and
\* once it clears, by the ticket having expired. Expected to FAIL with
\* ExpiredCheck = FALSE.
NoRevokedSigner == \A v \in acc : v < R

=============================================================================
