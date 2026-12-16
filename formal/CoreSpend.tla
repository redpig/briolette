----------------------------- MODULE CoreSpend -----------------------------
(*
 * Model of transfers in the Briolette v2 core protocol.
 *
 * Tokens and histories, as in v1. The mint creates tokens, each bound to a
 * first holder's ticket. A transfer appends an entry to a token's history,
 * binding it to the next holder's ticket. A point of a token's history is
 * the token with its latest entry; an entry extends one point and creates
 * the next. A split entry creates children instead: each keeps the token's
 * identity, as in v1, and has its own point, from the splitting entry and
 * its position. A point is <<token, entry, position>>.
 *
 * Key selection. A point selects one key index of its holder's ticket,
 * H(token identity, point) mod N. The model draws that index
 * nondeterministically when the entry is made (so every collision is
 * explored), except that an honest interactive recipient uses its nonce to
 * steer it away from indices it has already used. The entry that extends a
 * point is signed by the key that point selects. Entries made together form
 * one transfer tree, and each key involved signs the tree's root once. The
 * tree is keyed by point, so it holds at most one entry from each point.
 *
 * Keys. LM-OTS is unforgeable under one signature per key: once a key has
 * signed two different roots, anyone may forge further signatures by it
 * (Forge). An honest holder signs each key once, never extends a point it
 * already extended, and transfers together all the tokens it holds whose
 * points select the same key. A dishonest holder signs anything its
 * hardware lets it.
 *
 * Schemas. Every ticket names a schema. Under the default value schema its
 * keys are in software. A ticket in Schema is under a schema whose hardware
 * never lets a key sign two roots, whoever holds it, unless the hardware is
 * Broken. Prevention is a run of hops by such tickets.
 *
 * Multi-level key trees (UpperLevels = TRUE). Key indices are grouped under
 * upper keys, LowerSize indices each. A dishonest holder of a default-schema
 * ticket can make an upper key sign a second lower root (ExposeUpper);
 * anyone can then certify a second key at any index below it and forge with
 * that. An upper key that signed twice is evidence against its ticket.
 *
 * The log. The tokenmap records an entry only together with its history:
 * the entry that made its point must be recorded already (or the point is a
 * minted token), and no entry from the same point may be recorded (first
 * from each point). It checkpoints only points whose every entry back to the
 * mint is recorded.
 *
 * Backup keys (NBackup > 0). Every ticket also has NBackup backup keys, at
 * indices NKeys+1 .. NKeys+NBackup, which sign only to the swapper's ticket
 * (Swapper). A stranded point's backup key is selected by the point, as its
 * transfer key is (BackupSelected; with it off, the holder picks). An honest
 * holder moves only a stranded point: one whose selected key has signed for
 * other points and which the holder never extended, with a backup key that
 * hasn't signed. A schema ticket's genuine hardware tracks keys, not points:
 * it refuses only a backup key that has already signed. A
 * backup entry counts only with its stranded proof (BackupNeedsStranded): a
 * signature by the point's selected key over a root that holds no entry
 * from that point. Anyone holding two signatures by a backup key forges
 * with it (ForgeBackup).
 *
 * Evidence is computed from what anyone can see: two entries from one point
 * (a fork), or one key, or upper key, that signed two different roots.
 *
 * Sanity variants: HolderSelects = TRUE lets the holder pick which of its
 * keys signs, as in the selections the design dropped; KeyedTree = FALSE
 * lets a dishonest holder put two entries from one point in one tree, under
 * one signature (DupTransfer); BackupNeedsStranded = FALSE lets a backup
 * entry count without its stranded proof.
 *
 * Not modelled: expiry, leftovers and recovery (Expiry.tla), joint
 * transfers (JointLock.tla), restrictions
 * (Restricted.tla), the sharded log (Log.tla), revocation groups, member
 * credentials, seen roots.
 *)
EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS
    Tickets,        \* Ticket identifiers
    Dishonest,      \* Tickets whose holder signs anything its hardware lets it
    Schema,         \* Tickets under a schema whose hardware signs each key once
    Broken,         \* Schema tickets whose hardware signs anything
    Static,         \* Tickets that receive without a nonce
    NKeys,          \* Key indices per ticket (small, so selections collide)
    MintTicket,     \* First holder of every minted token
    NMinted,        \* Number of minted tokens
    MintAmount,     \* Amount of each minted token
    AllowSplits,    \* Whether entries may split
    MaxEntries,     \* Bound on entries
    MaxBatch,       \* Bound on tokens per transfer tree
    UseLog,         \* Whether the tokenmap records entries and checkpoints
    HolderSelects,  \* Sanity variant: the holder chooses the signing key
    KeyedTree,      \* Transfer trees hold at most one entry from each point
    UpperLevels,    \* Whether key indices sit under upper keys that can sign twice
    LowerSize,      \* Key indices under each upper key
    NBackup,        \* Backup key indices per ticket, after the transfer keys
    BackupSelected, \* A stranded point's backup key is selected by the point, not picked by the holder
    Swapper,        \* The swapper's ticket: backup keys sign only to it
    BackupNeedsStranded  \* A backup entry counts only with its stranded proof

ASSUME Dishonest \subseteq Tickets /\ Schema \subseteq Tickets /\ Broken \subseteq Schema
ASSUME Static \subseteq Tickets /\ MintTicket \in Tickets

None == <<>>   \* no parent (a minted token)

\* A ticket whose hardware lets each key sign only once.
Enforced(t) == t \in Schema \ Broken

MintPoints ==
    {[p |-> <<<<"m", n>>, 0, 0>>, tok |-> <<"m", n>>, dest |-> MintTicket,
      idx |-> ((n - 1) % NKeys) + 1, amt |-> MintAmount, parent |-> None] : n \in 1..NMinted}

VARIABLES
    points,     \* Set of point records [p, tok, dest, idx, amt, parent]
    entries,    \* Set of entries [eid, pt, key, root, forged]
    sigs,       \* Set of signatures [key, root, forged]
    recorded,   \* Entry ids the tokenmap has recorded
    cps,        \* Checkpointed points
    nextId,     \* Next entry id; a tree's root id is its first entry's id
    upper       \* Upper keys <<t, u>> that have signed two lower roots

vars == <<points, entries, sigs, recorded, cps, nextId, upper>>

AllPts == {q.p : q \in points}
Info(p) == CHOOSE q \in points : q.p = p
Holder(p) == Info(p).dest
SelKey(p) == <<Holder(p), Info(p).idx>>
Rivals(p) == {e \in entries : e.pt = p}
Fork(p) == Cardinality(Rivals(p)) >= 2
OwnerExtended(p) == \E e \in Rivals(p) : ~e.forged
KeyRoots(k) == {s.root : s \in {x \in sigs : x.key = k}}
OwnerUsedIdx(t) == {s.key[2] : s \in {x \in sigs : x.key[1] = t /\ ~x.forged}}
Exposed(k) == Cardinality(KeyRoots(k)) >= 2
\* The upper key above index i.
Up(i) == (i - 1) \div LowerSize
\* A key is forgeable if it signed two roots, or it is a transfer key whose
\* upper key signed two.
Exposure(k) == Exposed(k) \/ (k[2] <= NKeys /\ <<k[1], Up(k[2])>> \in upper)
Held(t) == {q.p : q \in {x \in points : x.dest = t}}

RECURSIVE SetSum(_)
SetSum(S) == IF S = {} THEN 0
             ELSE LET x == CHOOSE y \in S : TRUE IN x.amt + SetSum(S \ {x})

\* The points on p's history, from its minted token up to and including p.
RECURSIVE AncOrSelf(_)
AncOrSelf(p) == IF Info(p).parent = None THEN {p} ELSE {p} \cup AncOrSelf(Info(p).parent)

\* Key indices a new point bound to d may select: an honest interactive
\* recipient steers away from indices it has used.
IdxFor(d) ==
    IF d \notin Dishonest /\ d \notin Static /\ ~HolderSelects
    THEN (1..NKeys) \ OwnerUsedIdx(d)
    ELSE 1..NKeys

OutRec(x) == UNION {{[dest |-> d, idx |-> i, amt |-> x] : i \in IdxFor(d)} : d \in Tickets}

\* How the entry extending p may continue it: one successor, or a split into two.
Specs(p) ==
    LET a == Info(p).amt IN
    {<<o>> : o \in OutRec(a)} \cup
    (IF AllowSplits
     THEN UNION {{<<o1, o2>> : o1 \in OutRec(x), o2 \in OutRec(a - x)} : x \in 0..a}
     ELSE {})

\* Every way to continue each point of P.
RECURSIVE SpecFuns(_)
SpecFuns(P) ==
    IF P = {} THEN {[x \in {} |-> 0]}
    ELSE LET p == CHOOSE x \in P : TRUE IN
         {f @@ (p :> s) : f \in SpecFuns(P \ {p}), s \in Specs(p)}

Init ==
    /\ points = MintPoints
    /\ entries = {}
    /\ sigs = {}
    /\ recorded = {}
    /\ cps = {}
    /\ nextId = 1
    /\ upper = {}

\* The key at index i of ticket t, or (alt) a second key a forger certified
\* there under an exposed upper key.
KeyT(t, i, alt) == IF alt THEN <<t, i, "alt">> ELSE <<t, i>>

\* Build a transfer tree extending the points in P: keyOf gives each point's
\* signing index, spec its continuation. Every key involved signs the root.
MakeTree(t, P, keyOf, spec, forged, alt) ==
    LET n    == Cardinality(P)
        ord  == CHOOSE f \in [1..n -> P] : \A i, j \in 1..n : i # j => f[i] # f[j]
        root == nextId
        eid(k) == nextId + k - 1
        newPts == UNION {
            {[p |-> <<Info(ord[k]).tok, eid(k), IF Len(spec[ord[k]]) = 1 THEN 0 ELSE j>>,
              tok |-> Info(ord[k]).tok,
              dest |-> spec[ord[k]][j].dest, idx |-> spec[ord[k]][j].idx,
              amt |-> spec[ord[k]][j].amt,
              parent |-> ord[k]] : j \in 1..Len(spec[ord[k]])} : k \in 1..n}
        newEntries == {[eid |-> eid(k), pt |-> ord[k], key |-> KeyT(t, keyOf[ord[k]], alt),
                        root |-> root, forged |-> forged] : k \in 1..n}
    IN
    /\ points' = points \cup newPts
    /\ entries' = entries \cup newEntries
    /\ sigs' = sigs \cup {[key |-> KeyT(t, keyOf[p], alt), root |-> root, forged |-> forged] : p \in P}
    /\ nextId' = nextId + n
    /\ UNCHANGED <<recorded, cps, upper>>

\* Points a transfer tree may extend together: one entry from each point.
Batches(S) == {P \in SUBSET S : P # {} /\ Cardinality(P) <= MaxBatch}

\* The holder of ticket t transfers the tokens at points P. Schema hardware
\* refuses a key that has signed; an honest holder also keeps its record.
Transfer(t) ==
    /\ nextId <= MaxEntries
    /\ \E P \in Batches(Held(t)) :
       \E keyOf \in IF HolderSelects THEN [P -> 1..NKeys]
                    ELSE {[p \in P |-> Info(p).idx]} :
       LET keys == {keyOf[p] : p \in P} IN
       /\ nextId + Cardinality(P) - 1 <= MaxEntries
       /\ (t \notin Dishonest \/ Enforced(t)) => keys \cap OwnerUsedIdx(t) = {}
       /\ t \notin Dishonest =>
            /\ \A p \in P : ~OwnerExtended(p)
            /\ ~HolderSelects =>
                 \A q \in Held(t) \ P : ~(~OwnerExtended(q) /\ Info(q).idx \in keys)
       /\ \E spec \in SpecFuns(P) : MakeTree(t, P, keyOf, spec, FALSE, FALSE)

\* Anyone holding two signatures by key <<t, i>> forges a tree with it. It can
\* extend only points that key may sign for. Under an upper key that signed
\* two lower roots, anyone can also certify a second key at index i and sign
\* with that.
Forge(t) ==
    /\ nextId <= MaxEntries
    /\ \E i \in 1..NKeys, alt \in BOOLEAN :
       /\ IF alt THEN UpperLevels /\ <<t, Up(i)>> \in upper ELSE Exposed(<<t, i>>)
       /\ \E P \in Batches(IF HolderSelects THEN Held(t)
                           ELSE {p \in Held(t) : Info(p).idx = i}) :
          /\ nextId + Cardinality(P) - 1 <= MaxEntries
          /\ \E spec \in SpecFuns(P) : MakeTree(t, P, [p \in P |-> i], spec, TRUE, alt)

\* A dishonest holder of a ticket without enforcing hardware makes upper key
\* u sign a second lower root.
ExposeUpper(t) ==
    /\ UpperLevels
    /\ t \in Dishonest /\ ~Enforced(t)
    /\ \E u \in 0..Up(NKeys) :
       /\ <<t, u>> \notin upper
       /\ upper' = upper \cup {<<t, u>>}
    /\ UNCHANGED <<points, entries, sigs, recorded, cps, nextId>>

\* Sanity variant (KeyedTree = FALSE): a dishonest holder puts two entries
\* from one point in one tree not keyed by point. One signature covers the root, so
\* schema hardware signs the key only once.
DupTransfer(t) ==
    /\ ~KeyedTree
    /\ t \in Dishonest
    /\ nextId + 1 <= MaxEntries
    /\ \E p \in Held(t) :
       /\ Enforced(t) => Info(p).idx \notin OwnerUsedIdx(t)
       /\ \E o1, o2 \in OutRec(Info(p).amt) :
          LET key == <<t, Info(p).idx>> IN
          /\ points' = points \cup
               {[p |-> <<Info(p).tok, nextId, 0>>, tok |-> Info(p).tok, dest |-> o1.dest,
                 idx |-> o1.idx, amt |-> o1.amt, parent |-> p],
                [p |-> <<Info(p).tok, nextId + 1, 0>>, tok |-> Info(p).tok, dest |-> o2.dest,
                 idx |-> o2.idx, amt |-> o2.amt, parent |-> p]}
          /\ entries' = entries \cup
               {[eid |-> nextId, pt |-> p, key |-> key, root |-> nextId, forged |-> FALSE],
                [eid |-> nextId + 1, pt |-> p, key |-> key, root |-> nextId, forged |-> FALSE]}
          /\ sigs' = sigs \cup {[key |-> key, root |-> nextId, forged |-> FALSE]}
          /\ nextId' = nextId + 2
          /\ UNCHANGED <<recorded, cps, upper>>

\* The tokenmap records an entry together with its history: the entry that
\* made its point is recorded (or the point is a minted token), and no entry
\* from its point is recorded.
Record(e) ==
    /\ UseLog
    /\ e.eid \notin recorded
    /\ Info(e.pt).parent = None \/ e.pt[2] \in recorded
    /\ \A r \in Rivals(e.pt) : r.eid \notin recorded
    /\ recorded' = recorded \cup {e.eid}
    /\ UNCHANGED <<points, entries, sigs, cps, nextId, upper>>

\* The point p is reached by recorded entries only (x[2] is the entry that made x).
RecChain(p) == \A x \in AncOrSelf(p) : Info(x).parent # None => x[2] \in recorded

\* The tokenmap checkpoints a point reached by recorded entries only; the
\* epoch signer re-verifies it.
Checkpoint(p) ==
    /\ UseLog
    /\ p \notin cps
    /\ Info(p).parent # None
    /\ RecChain(p)
    /\ cps' = cps \cup {p}
    /\ UNCHANGED <<points, entries, sigs, recorded, nextId, upper>>

BackupIdx == (NKeys + 1)..(NKeys + NBackup)
\* The backup key a stranded point selects, as its transfer key is selected.
BackupSel(p) == NKeys + 1 + (Info(p).idx % NBackup)
IsBackup(e) == e.key[2] \in BackupIdx

\* Stranded proof for p: p's selected key signed a root that holds no entry
\* from p.
StrandedProof(p) == \E r \in KeyRoots(SelKey(p)) : ~\E e \in Rivals(p) : e.root = r

\* Continuations of the points in P, each a single entry to the swapper.
ToSwapper(P) == {f \in SpecFuns(P) : \A p \in P : Len(f[p]) = 1 /\ f[p][1].dest = Swapper}

\* The holder of ticket t moves a point to the swapper with backup key b.
\* An honest holder, and genuine schema hardware, move only
\* a stranded point it never extended, with a backup key that hasn't signed.
BackupMove(t) ==
    /\ nextId <= MaxEntries /\ t # Swapper
    /\ \E p \in Held(t), b \in BackupIdx :
       /\ BackupSelected => b = BackupSel(p)
       /\ Enforced(t) => b \notin OwnerUsedIdx(t)
       /\ t \notin Dishonest =>
             (b \notin OwnerUsedIdx(t) /\ ~OwnerExtended(p) /\ Info(p).idx \in OwnerUsedIdx(t))
       /\ BackupNeedsStranded => StrandedProof(p)
       /\ \E spec \in ToSwapper({p}) : MakeTree(t, {p}, (p :> b), spec, FALSE, FALSE)

\* Anyone holding two signatures by a backup key forges with it, to the
\* swapper, for any point of that ticket, with its stranded proof if the
\* rule applies.
ForgeBackup(t) ==
    /\ nextId <= MaxEntries /\ t # Swapper
    /\ \E p \in Held(t), b \in BackupIdx :
       /\ Exposed(<<t, b>>)
       /\ BackupSelected => b = BackupSel(p)
       /\ BackupNeedsStranded => StrandedProof(p)
       /\ \E spec \in ToSwapper({p}) : MakeTree(t, {p}, (p :> b), spec, TRUE, FALSE)

Next ==
    \/ \E t \in Tickets : Transfer(t) \/ Forge(t) \/ DupTransfer(t) \/ ExposeUpper(t)
    \/ \E t \in Tickets : BackupMove(t) \/ ForgeBackup(t)
    \/ \E e \in entries : Record(e)
    \/ \E p \in AllPts : Checkpoint(p)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

Evidence(t) ==
    \/ \E p \in AllPts : Fork(p) /\ Holder(p) = t
    \/ \E i \in 1..(NKeys + NBackup) : Exposed(<<t, i>>)
    \/ \E u \in 0..Up(NKeys) : <<t, u>> \in upper

\* Every entry is signed by a key of the ticket its point is bound to, and,
\* unless it is a backup entry or the holder selects, by the key that point
\* selects.
EntriesSignedBySelectedKey ==
    \A e \in entries :
        /\ e.key[1] = Holder(e.pt)
        /\ (~HolderSelects /\ ~IsBackup(e)) => e.key[2] = Info(e.pt).idx

\* Claim 3: every fork is one key that signed two different roots, or a
\* fork under an upper key that signed two lower roots, or a fork with a
\* backup entry (its backup key and the point's transfer key are both in
\* the ticket's key tree).
EvidenceComplete ==
    \A p \in AllPts : Fork(p) => (Exposure(SelKey(p)) \/ \E e \in Rivals(p) : IsBackup(e))

\* Claim 3 counting only leaf keys. Expected to FAIL with UpperLevels.
EvidenceLeafOnly ==
    \A p \in AllPts : Fork(p) => Exposed(SelKey(p))

\* Claim 5: no evidence against an honest ticket, and no forgery by its keys.
NoFraming ==
    /\ \A t \in Tickets : Evidence(t) => t \in Dishonest
    /\ \A s \in sigs : s.forged => s.key[1] \in Dishonest

\* Claim 4: a forger can fork a point only if the transfer key that signed
\* the holder's own entry from that point is itself exposed, or sits under
\* an upper key that is. (With one level and no backup keys, the forge guard
\* implies this; it has content with UpperLevels, with backup keys, and in
\* the HolderSelects variant.)
EarlierTransfersSafe ==
    \A f \in entries : f.forged =>
        \A e \in Rivals(f.pt) : (~e.forged /\ ~IsBackup(e)) => Exposure(e.key)

\* Claim 4 counting only leaf keys. Expected to FAIL with UpperLevels: a
\* forger forks a point whose own key signed once.
EarlierTransfersSafeLeafOnly ==
    \A f \in entries : f.forged =>
        \A e \in Rivals(f.pt) : ~e.forged => Exposed(e.key)

\* Claim 4 as first worded: forgeries are only more forks of the point that
\* was double spent. Expected to FAIL when a dishonest holder signs one key
\* for two tokens, or two tokens select one key.
ForgeOnlyForkedPoint ==
    \A f \in entries : f.forged =>
        Cardinality({e \in Rivals(f.pt) : ~e.forged}) >= 2

\* Every forgery is evidence against a dishonest ticket.
ForgeryIsEvidence ==
    \A f \in entries : f.forged => (Exposure(f.key) /\ f.key[1] \in Dishonest)

\* No honest key, and no key of a ticket with enforcing hardware, signs two roots.
KeysOnce ==
    \A s1, s2 \in sigs :
        (s1.key = s2.key /\ (s1.key[1] \notin Dishonest \/ Enforced(s1.key[1])))
            => s1.root = s2.root

\* Claim 6: without a fork, the value at the tips equals what was minted.
SupplyConserved ==
    (\A p \in AllPts : ~Fork(p)) =>
        SetSum({q \in points : Rivals(q.p) = {}}) = NMinted * MintAmount

\* A point bound to a schema ticket is never forked unless its hardware is broken.
SchemaNoFork ==
    \A p \in AllPts : (Fork(p) /\ Holder(p) \in Schema) => Holder(p) \in Broken

\* The run from c up to q: the points whose entries lead from c to q.
Run(c, q) == {x \in AncOrSelf(q) : x # q /\ c \in AncOrSelf(x)}

\* q loses: some point on its history has a recorded entry that isn't on it.
Loses(q) ==
    \E x \in AncOrSelf(q) \ {q} :
        \E r \in Rivals(x) :
            r.eid \in recorded /\ ~\E y \in AncOrSelf(q) : y[2] = r.eid

Starts == {q.p : q \in MintPoints} \cup cps

\* Claim 9: a payee holding q, whose every hop since a minted token or
\* checkpoint was signed by a ticket under a schema with genuine hardware,
\* never loses.
RunSafe ==
    \A q \in AllPts : \A c \in Starts \cap AncOrSelf(q) :
        (\A x \in Run(c, q) : Enforced(Holder(x)))
            => (~Loses(q) /\ \A x \in Run(c, q) : ~Fork(x))

\* Sanity, expected to FAIL with a dishonest default-schema holder: a run of
\* schema hops may not start at any point, because a fork may lie before it.
RunFromAnyPoint ==
    \A q \in AllPts : \A c \in AncOrSelf(q) \ {q} :
        (\A x \in Run(c, q) : Enforced(Holder(x))) => ~Loses(q)

\* Claim 8: a payee whose own entry is recorded never loses, because the
\* tokenmap records an entry only with its history.
RecordedSafe ==
    \A q \in AllPts : (Info(q).parent # None /\ q[2] \in recorded) => ~Loses(q)

\* At most one recorded entry from each point.
OneRecordedPerPoint ==
    \A p \in AllPts : Cardinality({e \in Rivals(p) : e.eid \in recorded}) <= 1

\* No checkpoint is on a losing branch.
CheckpointSound == \A c \in cps : ~Loses(c)

\* The value at the tips of the recorded history equals what was minted,
\* forks or not.
RecordedTips == {q \in points : RecChain(q.p) /\ ~\E e \in Rivals(q.p) : e.eid \in recorded}
RecordedConserved == SetSum(RecordedTips) = NMinted * MintAmount

\* Sanity, expected to FAIL with a dishonest default-schema holder.
NoFork == \A p \in AllPts : ~Fork(p)

=============================================================================
