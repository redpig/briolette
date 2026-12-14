--------------------------- MODULE JointTransfer ---------------------------
(*
 * A joint transfer in the Briolette v2 core design: an atomic exchange.
 *
 * Two parties each hold one token, a and b, on their own ticket. A joint
 * transfer is one transfer tree holding both entries, a to party B and b to
 * party A; each party's selected key signs the same root. It counts only if
 * both signatures are present and the tokenmap records the whole tree by its
 * Deadline. Once the deadline has passed unrecorded, the joint transfer is
 * void, and each party moves its token on with a backup key (to the
 * swapper, or anywhere its schema allows), so its transfer key, having
 * signed only the void root, never signs again.
 *
 * A dishonest party (Dishonest) may also sign its token's key over a second
 * root, spending the token elsewhere: an ordinary double spend.
 *
 * Unit = FALSE is a sanity variant in which the tokenmap records each half
 * on its own, as soon as its signature is present.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Dishonest,  \* Parties ("A", "B") that may sign their key twice
    Deadline,   \* Last epoch in which the joint tree may be recorded
    Unit,       \* Whether the tokenmap records the tree only as a unit
    MaxTime

Parties == {"A", "B"}
Tok(p) == IF p = "A" THEN "a" ELSE "b"
Other(p) == IF p = "A" THEN "B" ELSE "A"

VARIABLES
    now,
    signed,     \* Parties whose key signed the joint root
    recorded,   \* Parties whose half of the joint tree is recorded
    elsewhere,  \* Parties whose token's key also signed another root
    backup      \* Parties that moved their token on with a backup key

vars == <<now, signed, recorded, elsewhere, backup>>

Init ==
    /\ now = 0 /\ signed = {} /\ recorded = {} /\ elsewhere = {} /\ backup = {}

Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<signed, recorded, elsewhere, backup>>

\* A party signs the joint root, while the exchange is still open.
Sign(p) ==
    /\ p \notin signed /\ p \notin backup
    /\ now <= Deadline
    /\ p \notin elsewhere \/ p \in Dishonest
    /\ signed' = signed \cup {p}
    /\ UNCHANGED <<now, recorded, elsewhere, backup>>

\* The tokenmap records the joint tree: both halves at once, by the
\* deadline, and only with both signatures (or, without Unit, each half as
\* soon as it is signed).
RecordUnit ==
    /\ Unit
    /\ recorded = {}
    /\ now <= Deadline
    /\ signed = Parties
    /\ recorded' = Parties
    /\ UNCHANGED <<now, signed, elsewhere, backup>>

RecordHalf(p) ==
    /\ ~Unit
    /\ p \in signed /\ p \notin recorded
    /\ now <= Deadline
    /\ recorded' = recorded \cup {p}
    /\ UNCHANGED <<now, signed, elsewhere, backup>>

\* A dishonest party signs its token's key over another root: a second
\* signature by that key.
SpendElsewhere(p) ==
    /\ p \in Dishonest
    /\ p \notin elsewhere
    /\ elsewhere' = elsewhere \cup {p}
    /\ UNCHANGED <<now, signed, recorded, backup>>

\* Once the deadline has passed with the joint tree unrecorded, a party
\* moves its token on with a backup key.
Backup(p) ==
    /\ now > Deadline
    /\ p \notin recorded
    /\ p \notin backup
    /\ backup' = backup \cup {p}
    /\ UNCHANGED <<now, signed, recorded, elsewhere>>

Next ==
    \/ Tick
    \/ RecordUnit
    \/ \E p \in Parties : Sign(p) \/ RecordHalf(p) \/ SpendElsewhere(p) \/ Backup(p)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* All or nothing: either both halves are recorded or neither is.
Atomic == recorded = {} \/ recorded = Parties

\* No party gives its token without receiving the other's.
NoTheft == \A p \in Parties : p \in recorded => Other(p) \in recorded

\* No burn: once the deadline has passed with its half unrecorded, a party
\* can always move its token on with a backup key, and an honest party's
\* transfer key never signs twice.
NoBurn ==
    /\ \A p \in Parties :
         (now > Deadline /\ p \notin recorded) => (p \in backup \/ ENABLED Backup(p))
    /\ \A p \in Parties \ Dishonest : p \notin elsewhere

\* Every second signature by a party's key is that party's own double spend.
CheatIsEvidence == \A p \in elsewhere : p \in Dishonest

\* A token is never both recorded in the joint transfer and moved on with a
\* backup key.
NoDoubleMove == recorded \cap backup = {}

=============================================================================
