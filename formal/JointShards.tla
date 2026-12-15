---------------------------- MODULE JointShards ----------------------------
(*
 * A joint transfer tree across two tokenmap shards, in the Briolette v2
 * core design: what recording the tree as a unit by its deadline needs
 * from the shards.
 *
 * Token a, A's, lives in the coordinating shard (the shard of the tree's
 * first entry); token b, B's, lives in a second shard. Both parties signed
 * the joint root. The second shard says ready (Ready); the coordinating
 * shard, holding every shard's readiness, records the tree, and its sealed
 * head settles it (CoordRecord); the second shard then records b's joint
 * entry (PartLearn). If the deadline passes with the tree unrecorded in the
 * coordinating shard's sealed head, the joint transfer is void, and B moves
 * b on with a backup key (BackupB), which b's shard records (PartRecordBackup).
 * A dishonest B (DishonestB) signs a rival entry for b, a backup entry or a
 * second spend, whenever it likes.
 *
 * The design's rules, each with a constant that switches it off for a
 * sanity variant:
 *   Lock               a shard that has said ready records no rival entry
 *                      from those points until the coordinating shard's
 *                      sealed head settles the tree.
 *   PartyReadsCoord    a party judges the tree void only from the
 *                      coordinating shard's sealed head, not from its own
 *                      token's shard.
 *   SealerRefusesLate  the epoch signer refuses to seal a joint tree
 *                      recorded after its deadline.
 *)
EXTENDS Naturals

CONSTANTS
    Deadline,          \* Last epoch in which the joint tree may be recorded
    MaxTime,           \* Bound on time
    Lock,              \* A shard that said ready locks those points until the tree is settled
    PartyReadsCoord,   \* A party judges voidness from the coordinating shard's sealed head
    SealerRefusesLate, \* The epoch signer refuses a joint tree recorded after its deadline
    DishonestB         \* B signs a rival entry for b whenever it likes

VARIABLES
    now,       \* Current epoch
    ready,     \* Whether b's shard has said ready
    coordRec,  \* Whether the coordinating shard's sealed head holds the joint tree
    partRec,   \* The first entry b's shard recorded from b's point: "none", "joint" or "backup"
    bsig       \* Whether B signed a rival entry for b

vars == <<now, ready, coordRec, partRec, bsig>>

Init ==
    /\ now = 0 /\ ready = FALSE /\ coordRec = FALSE /\ partRec = "none" /\ bsig = FALSE

Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<ready, coordRec, partRec, bsig>>

\* b's shard says ready, by the deadline, while b's point has no entry.
Ready ==
    /\ now <= Deadline /\ ~ready /\ partRec = "none"
    /\ ready' = TRUE
    /\ UNCHANGED <<now, coordRec, partRec, bsig>>

\* The coordinating shard records the tree once every shard is ready, and
\* the epoch signer seals it.
CoordRecord ==
    /\ ready /\ ~coordRec
    /\ SealerRefusesLate => now <= Deadline
    /\ coordRec' = TRUE
    /\ UNCHANGED <<now, ready, partRec, bsig>>

\* b's shard learns the outcome and records b's joint entry.
PartLearn ==
    /\ coordRec /\ partRec = "none"
    /\ partRec' = "joint"
    /\ UNCHANGED <<now, ready, coordRec, bsig>>

\* B signs a rival entry for b. An honest B signs a backup entry only once
\* it judges the tree void: after the deadline, from the coordinating
\* shard's sealed head, or from b's own shard.
BackupB ==
    /\ ~bsig
    /\ ~DishonestB =>
         (now > Deadline /\ IF PartyReadsCoord THEN ~coordRec ELSE partRec # "joint")
    /\ bsig' = TRUE
    /\ UNCHANGED <<now, ready, coordRec, partRec>>

\* b's shard records B's rival entry; a shard that said ready waits until
\* the coordinating shard's sealed head shows the tree void.
PartRecordBackup ==
    /\ bsig /\ partRec = "none"
    /\ Lock => (~ready \/ (now > Deadline /\ ~coordRec))
    /\ partRec' = "backup"
    /\ UNCHANGED <<now, ready, coordRec, bsig>>

Next == Tick \/ Ready \/ CoordRecord \/ PartLearn \/ BackupB \/ PartRecordBackup

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* All or nothing: a moved to B in the coordinating shard never while b
\* moved elsewhere in its own shard.
Atomic == ~(coordRec /\ partRec = "backup")

\* An honest B never signs a backup entry beside a recorded joint entry.
NoFraming == ~DishonestB => ~(bsig /\ coordRec)

=============================================================================
