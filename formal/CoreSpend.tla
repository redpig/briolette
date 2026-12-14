----------------------------- MODULE CoreSpend -----------------------------
(*
 * Model of transfers in the Briolette v2 core protocol.
 *
 * Tokens and histories, as in v1. The mint creates tokens, each bound to a
 * first holder's ticket. A transfer appends an entry to a token's history,
 * binding it to the next holder's ticket. A point of a token's history is
 * the token with its latest entry; an entry extends one point and creates
 * the next. A split entry creates children instead, each a new token whose
 * identity comes from the splitting entry and its position.
 *
 * Key selection. A point selects one key index of its holder's ticket,
 * H(token identity, latest entry) mod 2^h. The model draws that index
 * nondeterministically when the entry is made (so every collision is
 * explored), except that an honest interactive recipient uses its nonce to
 * steer it away from indices it has already used. The entry that extends a
 * point is signed by the key that point selects. Entries made together form
 * one transfer tree, and each key involved signs the tree's root once. The
 * tree is keyed by token identity, so it holds at most one entry per token.
 *
 * Keys. LM-OTS is unforgeable under one signature per key: once a key has
 * signed two different roots, anyone may forge further signatures by it
 * (Forge). An honest holder signs each key once, never extends a point it
 * already extended, and transfers together all the tokens it holds whose
 * points select the same key. A dishonest holder signs anything with its own
 * keys.
 *
 * Locks. An entry may lock the token for its recipient, under one of the
 * recipient ticket's lock keys: a stateful key (one per ticket, which keeps
 * the set of points it has released, up to LockCap) or a stateless
 * single-use key. Only a recipient that takes part names a lock, so payments
 * to a static ticket are unlocked; an honest recipient names its stateful
 * key only while the key has room for every token locked to it. Extending a
 * locked point needs that key's endorsement. Genuine hardware endorses under
 * its schema's rule; broken hardware endorses anything.
 *
 * Multi-level key trees (UpperLevels = TRUE). Key indices are grouped under
 * upper keys, LowerSize indices each. A dishonest holder can make an upper
 * key sign a second lower root (ExposeUpper); anyone can then certify a
 * second key at any index below it and forge with that. An upper key that
 * signed twice is evidence against its ticket, as the ticket map shows.
 *
 * The log. The tokenmap records an entry only together with its history:
 * the entry that made its point must be recorded already (or the point is a
 * minted token), and no entry from the same point may be recorded (first
 * from each point). It checkpoints only points whose every entry back to the
 * mint is recorded. A run of locked hops starts
 * at a minted token or a checkpoint.
 *
 * Evidence is computed from what anyone can see: two entries from one point
 * (a fork), or one key that signed two different roots (the ticket map).
 *
 * StaticLocks = TRUE is a sanity variant in which a payer names the lock
 * for a static ticket, which it can't know is full.
 *
 * HolderSelects = TRUE is a sanity variant in which the holder picks which
 * of its keys signs, as in the selections the design dropped on 2026-12-13.
 * ReleaseByPoint chooses what a stateful lock key records: token identities
 * (FALSE, an earlier rule) or points (TRUE, the design). KeyedTree = FALSE is a sanity variant in which
 * the transfer tree isn't keyed, so a dishonest holder can put two entries
 * from one point in one tree, under one signature and one endorsement
 * (DupTransfer).
 *
 * Not modelled: expiry and the post-spend sweep (Sweep.tla), restrictions
 * (Restricted.tla), revocation groups, member credentials, seen roots.
 *)
EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS
    Tickets,        \* Ticket identifiers
    Dishonest,      \* Tickets whose holder signs anything with its own keys
    Broken,         \* Tickets whose lock hardware endorses anything
    Static,         \* Tickets that receive without a nonce
    NKeys,          \* Key indices per ticket (small, so selections collide)
    NStateless,     \* Stateless lock keys committed per ticket
    MintTicket,     \* First holder of every minted token
    NMinted,        \* Number of minted tokens
    MintAmount,     \* Amount of each minted token
    LockedMint,     \* Minted tokens (by number) locked to MintTicket's stateful key
    AllowSplits,    \* Whether entries may split
    MaxEntries,     \* Bound on entries
    MaxBatch,       \* Bound on tokens per transfer tree
    UseLog,         \* Whether the tokenmap records entries and checkpoints
    HolderSelects,  \* Sanity variant: the holder chooses the signing key
    ReleaseByPoint, \* Stateful lock keys record points instead of identities
    KeyedTree,      \* Transfer trees hold at most one entry per token
    LockCap,        \* Points a stateful lock key can record
    UpperLevels,    \* Whether key indices sit under upper keys that can sign twice
    LowerSize,      \* Key indices under each upper key
    StaticLocks     \* Sanity variant: a payer may lock a payment to a static ticket

ASSUME Dishonest \subseteq Tickets /\ Broken \subseteq Tickets /\ Static \subseteq Tickets
ASSUME MintTicket \in Tickets /\ LockedMint \subseteq 1..NMinted

None == <<>>   \* no lock, or no parent (a minted token)
LockKeys(u) == {<<u, 0>>} \cup {<<u, k>> : k \in 1..NStateless}
Stateful(l) == l[2] = 0

MintPoints ==
    {[p |-> <<<<"m", n>>, 0>>, tok |-> <<"m", n>>, dest |-> MintTicket, idx |-> 1,
      lock |-> IF n \in LockedMint THEN <<MintTicket, 0>> ELSE None,
      amt |-> MintAmount, parent |-> None] : n \in 1..NMinted}

VARIABLES
    points,     \* Set of point records [p, tok, dest, idx, lock, amt, parent]
    entries,    \* Set of entries [eid, pt, key, root, forged]
    sigs,       \* Set of signatures [key, root, forged]
    released,   \* released[u]: what u's stateful lock key has released
    usedSL,     \* Stateless lock keys that have endorsed
    recorded,   \* Entry ids the tokenmap has recorded
    cps,        \* Checkpointed points
    nextId,     \* Next entry id; a tree's root id is its first entry's id
    upper       \* Upper keys <<t, u>> that have signed two lower roots

vars == <<points, entries, sigs, released, usedSL, recorded, cps, nextId, upper>>

AllPts == {q.p : q \in points}
Info(p) == CHOOSE q \in points : q.p = p
Holder(p) == Info(p).dest
SelKey(p) == <<Holder(p), Info(p).idx>>
Rivals(p) == {e \in entries : e.pt = p}
Fork(p) == Cardinality(Rivals(p)) >= 2
OwnerExtended(p) == \E e \in Rivals(p) : ~e.forged
EntryById(i) == CHOOSE e \in entries : e.eid = i
KeyRoots(k) == {s.root : s \in {x \in sigs : x.key = k}}
OwnerRoots(k) == {s.root : s \in {x \in sigs : x.key = k /\ ~x.forged}}
OwnerUsedIdx(t) == {s.key[2] : s \in {x \in sigs : x.key[1] = t /\ ~x.forged}}
Exposed(k) == Cardinality(KeyRoots(k)) >= 2
\* The upper key above index i.
Up(i) == (i - 1) \div LowerSize
\* A key is forgeable if it signed two roots, or its upper key signed two.
Exposure(k) == Exposed(k) \/ <<k[1], Up(k[2])>> \in upper
Held(t) == {q.p : q \in {x \in points : x.dest = t}}

RECURSIVE SetSum(_)
SetSum(S) == IF S = {} THEN 0
             ELSE LET x == CHOOSE y \in S : TRUE IN x.amt + SetSum(S \ {x})

\* The points on p's history, from its minted token up to and including p.
RECURSIVE AncOrSelf(_)
AncOrSelf(p) == IF Info(p).parent = None THEN {p} ELSE {p} \cup AncOrSelf(Info(p).parent)

\* What a stateful lock key records when it releases point p.
RelTag(p) == IF ReleaseByPoint THEN p ELSE Info(p).tok

\* Whether the lock on point p can endorse extending it now.
CanRelease(p) ==
    LET l == Info(p).lock IN
    IF l = None \/ l[1] \in Broken THEN TRUE
    ELSE IF Stateful(l) THEN RelTag(p) \notin released[l[1]]
    ELSE l \notin usedSL

\* Key indices a new point bound to d may select: an honest interactive
\* recipient steers away from indices it has used.
IdxFor(d) ==
    IF d \notin Dishonest /\ d \notin Static /\ ~HolderSelects
    THEN (1..NKeys) \ OwnerUsedIdx(d)
    ELSE 1..NKeys

\* Points locked to stateful key l that it hasn't released yet.
Outstanding(l) == {q \in points : q.lock = l /\ Rivals(q.p) = {}}

\* Lock keys a new point bound to d may name. Only a recipient that takes
\* part names a lock, so a static ticket gets none. An honest recipient names
\* a stateless key only if no token has been locked to it before, and its
\* stateful key only while it has room for every token locked to it.
LocksFor(d) ==
    IF d \in Static THEN (IF StaticLocks THEN {None} \cup LockKeys(d) ELSE {None})
    ELSE IF d \in Dishonest THEN {None} \cup LockKeys(d)
    ELSE {None} \cup {l \in LockKeys(d) :
                        IF Stateful(l)
                        THEN Cardinality(released[d]) + Cardinality(Outstanding(l)) < LockCap
                        ELSE ~\E q \in points : q.lock = l}

OutRec(x) == UNION {{[dest |-> d, idx |-> i, lock |-> l, amt |-> x] :
                       i \in IdxFor(d), l \in LocksFor(d)} : d \in Tickets}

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
    /\ released = [u \in Tickets |-> {}]
    /\ usedSL = {}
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
            {[p |-> <<IF Len(spec[ord[k]]) = 1 THEN Info(ord[k]).tok
                                              ELSE <<"c", eid(k), j>>, eid(k)>>,
              tok |-> IF Len(spec[ord[k]]) = 1 THEN Info(ord[k]).tok
                                              ELSE <<"c", eid(k), j>>,
              dest |-> spec[ord[k]][j].dest, idx |-> spec[ord[k]][j].idx,
              lock |-> spec[ord[k]][j].lock, amt |-> spec[ord[k]][j].amt,
              parent |-> ord[k]] : j \in 1..Len(spec[ord[k]])} : k \in 1..n}
        newEntries == {[eid |-> eid(k), pt |-> ord[k], key |-> KeyT(t, keyOf[ord[k]], alt),
                        root |-> root, forged |-> forged] : k \in 1..n}
        locked == {p \in P : Info(p).lock # None}
        sfRel  == [u \in Tickets |->
                     {RelTag(p) : p \in {x \in locked : Stateful(Info(x).lock) /\ Info(x).lock[1] = u}}]
    IN
    \* an honest recipient names a different stateless key for each token
    /\ \A a, b \in newPts :
         (a # b /\ a.lock = b.lock /\ a.lock # None /\ ~Stateful(a.lock))
            => a.dest \in Dishonest
    /\ points' = points \cup newPts
    /\ entries' = entries \cup newEntries
    /\ sigs' = sigs \cup {[key |-> KeyT(t, keyOf[p], alt), root |-> root, forged |-> forged] : p \in P}
    /\ released' = [u \in Tickets |-> released[u] \cup sfRel[u]]
    /\ usedSL' = usedSL \cup {Info(p).lock : p \in {x \in locked : ~Stateful(Info(x).lock)}}
    /\ nextId' = nextId + n
    /\ UNCHANGED <<recorded, cps, upper>>

\* Points a transfer tree may extend together: at most one per token.
Batches(S) == {P \in SUBSET S :
                 /\ P # {} /\ Cardinality(P) <= MaxBatch
                 /\ \A p, q \in P : p # q => Info(p).tok # Info(q).tok}

\* The holder of ticket t transfers the tokens at points P.
Transfer(t) ==
    /\ nextId <= MaxEntries
    /\ \E P \in Batches(Held(t)) :
       \E keyOf \in IF HolderSelects THEN [P -> 1..NKeys]
                    ELSE {[p \in P |-> Info(p).idx]} :
       LET keys == {keyOf[p] : p \in P} IN
       /\ nextId + Cardinality(P) - 1 <= MaxEntries
       /\ \A p \in P : CanRelease(p)
       /\ t \notin Dishonest =>
            /\ keys \cap OwnerUsedIdx(t) = {}
            /\ \A p \in P : ~OwnerExtended(p)
            /\ ~HolderSelects =>
                 \A q \in Held(t) \ P : ~(~OwnerExtended(q) /\ Info(q).idx \in keys)
       /\ \E spec \in SpecFuns(P) : MakeTree(t, P, keyOf, spec, FALSE, FALSE)

\* Anyone holding two signatures by key <<t, i>> forges a tree with it. It can
\* extend only points that key may sign for, and locked points only with an
\* endorsement the lock hardware gives. Under an upper key that signed two
\* lower roots, anyone can also certify a second key at index i and sign
\* with that.
Forge(t) ==
    /\ nextId <= MaxEntries
    /\ \E i \in 1..NKeys, alt \in BOOLEAN :
       /\ IF alt THEN UpperLevels /\ <<t, Up(i)>> \in upper ELSE Exposed(<<t, i>>)
       /\ \E P \in Batches(IF HolderSelects THEN Held(t)
                           ELSE {p \in Held(t) : Info(p).idx = i}) :
          /\ nextId + Cardinality(P) - 1 <= MaxEntries
          /\ \A p \in P : CanRelease(p)
          /\ \E spec \in SpecFuns(P) : MakeTree(t, P, [p \in P |-> i], spec, TRUE, alt)

\* A dishonest holder makes upper key u of its ticket sign a second lower root.
ExposeUpper(t) ==
    /\ UpperLevels
    /\ t \in Dishonest
    /\ \E u \in 0..Up(NKeys) :
       /\ <<t, u>> \notin upper
       /\ upper' = upper \cup {<<t, u>>}
    /\ UNCHANGED <<points, entries, sigs, released, usedSL, recorded, cps, nextId>>

\* Sanity variant (KeyedTree = FALSE): a dishonest holder puts two entries
\* from one point in one unkeyed tree. One signature covers the root, and one
\* endorsement releases the token once.
DupTransfer(t) ==
    /\ ~KeyedTree
    /\ t \in Dishonest
    /\ nextId + 1 <= MaxEntries
    /\ \E p \in Held(t) :
       /\ CanRelease(p)
       /\ \E o1, o2 \in OutRec(Info(p).amt) :
          LET l == Info(p).lock
              key == <<t, Info(p).idx>> IN
          /\ points' = points \cup
               {[p |-> <<Info(p).tok, nextId>>, tok |-> Info(p).tok, dest |-> o1.dest,
                 idx |-> o1.idx, lock |-> o1.lock, amt |-> o1.amt, parent |-> p],
                [p |-> <<Info(p).tok, nextId + 1>>, tok |-> Info(p).tok, dest |-> o2.dest,
                 idx |-> o2.idx, lock |-> o2.lock, amt |-> o2.amt, parent |-> p]}
          /\ entries' = entries \cup
               {[eid |-> nextId, pt |-> p, key |-> key, root |-> nextId, forged |-> FALSE],
                [eid |-> nextId + 1, pt |-> p, key |-> key, root |-> nextId, forged |-> FALSE]}
          /\ sigs' = sigs \cup {[key |-> key, root |-> nextId, forged |-> FALSE]}
          /\ released' = IF l # None /\ Stateful(l)
                         THEN [released EXCEPT ![l[1]] = @ \cup {RelTag(p)}] ELSE released
          /\ usedSL' = IF l # None /\ ~Stateful(l) THEN usedSL \cup {l} ELSE usedSL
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
    /\ UNCHANGED <<points, entries, sigs, released, usedSL, cps, nextId, upper>>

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
    /\ UNCHANGED <<points, entries, sigs, released, usedSL, recorded, nextId, upper>>

Next ==
    \/ \E t \in Tickets : Transfer(t) \/ Forge(t) \/ DupTransfer(t) \/ ExposeUpper(t)
    \/ \E e \in entries : Record(e)
    \/ \E p \in AllPts : Checkpoint(p)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

Evidence(t) ==
    \/ \E p \in AllPts : Fork(p) /\ Holder(p) = t
    \/ \E i \in 1..NKeys : Exposed(<<t, i>>)
    \/ \E u \in 0..Up(NKeys) : <<t, u>> \in upper

\* Every entry is signed by a key of the ticket its point is bound to, and,
\* unless the holder selects, by the key that point selects.
EntriesSignedBySelectedKey ==
    \A e \in entries :
        /\ e.key[1] = Holder(e.pt)
        /\ ~HolderSelects => e.key[2] = Info(e.pt).idx

\* Claim 3: every fork is one key that signed two different roots, or a
\* fork under an upper key that signed two lower roots.
EvidenceComplete ==
    \A p \in AllPts : Fork(p) => Exposure(SelKey(p))

\* Claim 3 counting only leaf keys. Expected to FAIL with UpperLevels: a
\* fork under an exposed upper key is two leaf keys each signing once.
EvidenceLeafOnly ==
    \A p \in AllPts : Fork(p) => Exposed(SelKey(p))

\* Claim 5: no evidence against an honest ticket, and no forgery by its keys.
NoFraming ==
    /\ \A t \in Tickets : Evidence(t) => t \in Dishonest
    /\ \A s \in sigs : s.forged => s.key[1] \in Dishonest

\* Claim 4: a forger can fork a point only if the key that signed the
\* holder's own entry from that point is itself exposed, or sits under an
\* upper key that is. (With one level, the forge guard implies this; it has
\* content with UpperLevels and in the HolderSelects variant.)
EarlierTransfersSafe ==
    \A f \in entries : f.forged =>
        \A e \in Rivals(f.pt) : ~e.forged => Exposure(e.key)

\* Claim 4 counting only leaf keys. Expected to FAIL with UpperLevels: a
\* forger forks a point whose own key signed once.
EarlierTransfersSafeLeafOnly ==
    \A f \in entries : f.forged =>
        \A e \in Rivals(f.pt) : ~e.forged => Exposed(e.key)

\* Every forgery is evidence against a dishonest ticket.
ForgeryIsEvidence ==
    \A f \in entries : f.forged => (Exposure(f.key) /\ f.key[1] \in Dishonest)

\* No honest key signs two roots.
HonestKeysOnce ==
    \A s1, s2 \in sigs : (s1.key = s2.key /\ s1.key[1] \notin Dishonest) => s1.root = s2.root

\* Claim 4 as the page words it: forgeries are only more forks of the point
\* that was double spent. Expected to FAIL when a dishonest holder signs one
\* key for two tokens, or two tokens select one key.
ForgeOnlyForkedPoint ==
    \A f \in entries : f.forged =>
        Cardinality({e \in Rivals(f.pt) : ~e.forged}) >= 2

\* Claim 6: without a fork, the value at the tips equals what was minted.
SupplyConserved ==
    (\A p \in AllPts : ~Fork(p)) =>
        SetSum({q \in points : Rivals(q.p) = {}}) = NMinted * MintAmount

\* A locked point is never forked unless its lock hardware is broken.
LockedNoFork ==
    \A p \in AllPts :
        (Fork(p) /\ Info(p).lock # None) => Info(p).lock[1] \in Broken

\* The run from c up to q: the points whose entries lead from c to q.
Run(c, q) == {x \in AncOrSelf(q) : x # q /\ c \in AncOrSelf(x)}

\* q loses: some point on its history has a recorded entry that isn't on it.
Loses(q) ==
    \E x \in AncOrSelf(q) \ {q} :
        \E r \in Rivals(x) :
            r.eid \in recorded /\ ~\E y \in AncOrSelf(q) : y[2] = r.eid

Starts == {q.p : q \in MintPoints} \cup cps

\* Claim 9: a payee holding q, whose every hop since a minted token or
\* checkpoint released a locked token on genuine hardware, never loses.
RunSafe ==
    \A q \in AllPts : \A c \in Starts \cap AncOrSelf(q) :
        (\A x \in Run(c, q) : Info(x).lock # None /\ Info(x).lock[1] \notin Broken)
            => (~Loses(q) /\ \A x \in Run(c, q) : ~Fork(x))

\* Sanity, expected to FAIL with a dishonest holder: a run of at least one
\* locked hop may not start at any locked point, because a fork may lie
\* before it.
RunFromAnyLock ==
    \A q \in AllPts : \A c \in AncOrSelf(q) \ {q} :
        (\A x \in Run(c, q) : Info(x).lock # None /\ Info(x).lock[1] \notin Broken)
            => ~Loses(q)

\* An honest holder with genuine hardware can release every locked token it
\* holds and hasn't transferred. Expected to FAIL with ReleaseByPoint = FALSE,
\* when a token comes back to a ticket whose stateful key released it before.
LockedReleasable ==
    \A p \in AllPts :
        (/\ Holder(p) \notin Dishonest
         /\ Info(p).lock # None
         /\ Info(p).lock[1] \notin Broken
         /\ Rivals(p) = {})
            => CanRelease(p)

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

\* Sanity, expected to FAIL with a dishonest holder.
NoFork == \A p \in AllPts : ~Fork(p)

=============================================================================
