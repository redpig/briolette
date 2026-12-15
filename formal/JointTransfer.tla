--------------------------- MODULE JointTransfer ---------------------------
(*
 * A joint transfer in the Briolette v2 core design: an atomic exchange, in
 * one tokenmap shard (JointShards.tla models a joint tree across shards).
 *
 * Party A puts the tokens ToksA into one joint transfer tree and party B the
 * tokens ToksB. Each token's selected transfer key signs the joint root
 * (SignJoint). The tree counts only if every key signed and the tokenmap
 * records the whole tree by Deadline (RecordJoint): all of its entries, or
 * none. The log records the first entry from each token's point: the joint
 * entry, an entry spending the token elsewhere, or a backup entry.
 *
 * Once the deadline passes unrecorded, the joint transfer is void, and each
 * party moves its tokens on with backup keys (SignBackup), until its ticket
 * closes (CloseA, CloseB). An honest party, and genuine schema hardware
 * (SchemaP), move a token with a backup key only once the deadline has
 * passed with the tree unrecorded and the token's transfer key signed
 * nothing else. The tokenmap records a backup entry only with its stranded
 * proof, the void joint root: after the deadline, with the tree unrecorded.
 *
 * A dishonest party (Dishonest) signs anything its hardware lets it: its
 * transfer key over another root (SignOther), a backup entry at any time,
 * and, as the recipient of the other party's joint entries, pays them on
 * offline (Onward). Schema hardware never lets a transfer key sign two roots.
 *
 * The design's rules, each with a constant that switches it off for a
 * sanity variant:
 *   JointMarked          a joint entry's keys sign a marked, dated message,
 *                        so a joint entry never passes as an ordinary one.
 *                        Without it, a dishonest recipient submits one entry
 *                        of the joint tree alone, as an ordinary transfer
 *                        (RecordAlone).
 *   PayeeChecksRecorded  a payee accepts a joint entry only with proof it was
 *                        recorded by its deadline.
 *   VoidIsNoEntry        a void joint entry counts as no entry, for evidence:
 *                        a void joint entry and a backup entry signed after
 *                        the deadline are not a fork.
 * A joint deadline falls before every signing ticket closes; CloseA or
 * CloseB at or before Deadline is a sanity variant.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    ToksA, ToksB,        \* Tokens each party puts into the joint tree
    Dishonest,           \* Parties that sign anything their hardware lets them
    SchemaP,             \* Parties whose ticket is under a schema with genuine hardware
    Deadline,            \* Last epoch in which the joint tree may be recorded
    MaxTime,             \* Bound on time
    CloseA, CloseB,      \* Each party's ticket closes then: no backup move after it
    JointMarked,         \* Joint entries sign a marked, dated message
    PayeeChecksRecorded, \* A payee accepts a joint entry only with proof it was recorded by its deadline
    VoidIsNoEntry        \* A void joint entry counts as no entry, for evidence

Parties == {"A", "B"}
Toks == ToksA \cup ToksB
Owner(t) == IF t \in ToksA THEN "A" ELSE "B"
Other(p) == IF p = "A" THEN "B" ELSE "A"
Close(p) == IF p = "A" THEN CloseA ELSE CloseB
Enforced(p) == p \in SchemaP

VARIABLES
    now,     \* Current epoch
    jsig,    \* Tokens whose selected transfer key signed the joint root
    osig,    \* Tokens whose selected transfer key signed another root (spent elsewhere)
    bsig,    \* Tokens with a signed backup entry
    bearly,  \* Tokens whose backup entry was signed by the deadline
    log,     \* The first recorded entry from each token's point: "none", "joint", "other" or "backup"
    onward   \* Tokens the joint recipient paid on, offline, to a payee who accepted

vars == <<now, jsig, osig, bsig, bearly, log, onward>>

Init ==
    /\ now = 0
    /\ jsig = {} /\ osig = {} /\ bsig = {} /\ bearly = {} /\ onward = {}
    /\ log = [t \in Toks |-> "none"]

Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<jsig, osig, bsig, bearly, log, onward>>

JointRecorded == \A t \in Toks : log[t] = "joint"

\* t's selected transfer key signs the joint root, by the deadline. An honest
\* party, and schema hardware, refuse a key that signed another root; an
\* honest party also refuses a token it moved with a backup key.
SignJoint(t) ==
    /\ t \notin jsig /\ now <= Deadline
    /\ (Owner(t) \notin Dishonest \/ Enforced(Owner(t))) => t \notin osig
    /\ Owner(t) \notin Dishonest => t \notin bsig
    /\ jsig' = jsig \cup {t}
    /\ UNCHANGED <<now, osig, bsig, bearly, log, onward>>

\* A dishonest party spends t elsewhere: its transfer key signs another root.
SignOther(t) ==
    /\ Owner(t) \in Dishonest /\ t \notin osig
    /\ Enforced(Owner(t)) => t \notin jsig
    /\ osig' = osig \cup {t}
    /\ UNCHANGED <<now, jsig, bsig, bearly, log, onward>>

\* A backup entry for t, until its ticket closes. An honest party, and
\* schema hardware, wait for the deadline to pass with the tree
\* unrecorded; a dishonest default-schema party signs when it likes.
SignBackup(t) ==
    /\ t \notin bsig /\ now <= Close(Owner(t))
    /\ (Owner(t) \notin Dishonest \/ Enforced(Owner(t))) =>
          (now > Deadline /\ t \in jsig /\ log[t] # "joint" /\ t \notin osig)
    /\ bsig' = bsig \cup {t}
    /\ bearly' = IF now <= Deadline THEN bearly \cup {t} ELSE bearly
    /\ UNCHANGED <<now, jsig, osig, log, onward>>

\* The tokenmap records the joint tree as a unit: every key signed, by the
\* deadline, and no entry from any of its points recorded.
RecordJoint ==
    /\ now <= Deadline /\ jsig = Toks
    /\ \A t \in Toks : log[t] = "none"
    /\ log' = [t \in Toks |-> "joint"]
    /\ UNCHANGED <<now, jsig, osig, bsig, bearly, onward>>

\* Without the mark, a dishonest recipient submits one signed entry of the
\* joint tree, with its path, as an ordinary transfer.
RecordAlone(t) ==
    /\ ~JointMarked
    /\ Other(Owner(t)) \in Dishonest
    /\ t \in jsig /\ log[t] = "none"
    /\ log' = [log EXCEPT ![t] = "joint"]
    /\ UNCHANGED <<now, jsig, osig, bsig, bearly, onward>>

RecordOther(t) ==
    /\ t \in osig /\ log[t] = "none"
    /\ log' = [log EXCEPT ![t] = "other"]
    /\ UNCHANGED <<now, jsig, osig, bsig, bearly, onward>>

\* Only with its stranded proof: the deadline passed with the tree unrecorded.
RecordBackup(t) ==
    /\ t \in bsig /\ log[t] = "none"
    /\ now > Deadline
    /\ log' = [log EXCEPT ![t] = "backup"]
    /\ UNCHANGED <<now, jsig, osig, bsig, bearly, onward>>

\* The dishonest recipient of t's joint entry pays t on, offline. The payee
\* accepts the joint entry only with proof it was recorded.
Onward(t) ==
    /\ Other(Owner(t)) \in Dishonest
    /\ t \in jsig /\ t \notin onward
    /\ (JointMarked /\ PayeeChecksRecorded) => log[t] = "joint"
    /\ onward' = onward \cup {t}
    /\ UNCHANGED <<now, jsig, osig, bsig, bearly, log>>

Next ==
    \/ Tick
    \/ RecordJoint
    \/ \E t \in Toks :
         \/ SignJoint(t) \/ SignOther(t) \/ SignBackup(t)
         \/ RecordAlone(t) \/ RecordOther(t) \/ RecordBackup(t) \/ Onward(t)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

JointOf(p) == {t \in Toks : Owner(t) = p}

\* All or nothing: if any joint entry is recorded, the whole tree is.
Atomic == (\E t \in Toks : log[t] = "joint") => JointRecorded

\* An honest party whose tokens moved in the joint transfer received the
\* other party's.
NoTheft ==
    \A p \in Parties \ Dishonest :
        (\E t \in JointOf(p) : log[t] = "joint") =>
            \A u \in JointOf(Other(p)) : log[u] = "joint"

\* No burn: an honest party whose joint transfer is void can still move
\* each of its tokens with a backup key.
NoBurn ==
    \A t \in Toks :
        (/\ Owner(t) \notin Dishonest /\ now > Deadline
         /\ t \in jsig /\ log[t] = "none" /\ t \notin bsig)
            => ENABLED SignBackup(t)

\* An honest party's backup entry is never beaten by another entry.
BackupWins ==
    \A t \in Toks : (Owner(t) \notin Dishonest /\ t \in bsig) => log[t] \in {"none", "backup"}

\* The joint transfer is void for t: the deadline passed with t's joint
\* entry unrecorded.
VoidJoint(t) == now > Deadline /\ log[t] # "joint"

\* Evidence against t's owner: two signed entries from t's point. A void
\* joint entry counts as no entry, unless the backup entry was signed while
\* the joint tree could still be recorded.
Evidence(t) ==
    \/ t \in jsig /\ t \in osig
    \/ t \in osig /\ t \in bsig
    \/ t \in jsig /\ t \in bsig /\ (VoidIsNoEntry => (~VoidJoint(t) \/ t \in bearly))

\* No evidence against an honest party.
NoFraming == \A t \in Toks : Evidence(t) => Owner(t) \in Dishonest

\* On schema hardware no token has two entries.
SchemaNoFork ==
    \A t \in Toks : Enforced(Owner(t)) =>
        /\ ~(t \in jsig /\ t \in osig)
        /\ ~(t \in bsig /\ log[t] = "joint")

\* An onward payee whose joint entry lost holds evidence against somebody.
OnwardSafe == \A t \in onward : log[t] \in {"backup", "other"} => Evidence(t)

=============================================================================
