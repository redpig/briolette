------------------------------ MODULE Log ------------------------------
(*
 * One shard of the Briolette v2 tokenmap, which may lie, with an honest
 * epoch signer.
 *
 * Entries a and b are rivals from one point of a token's history; c is from
 * another point. A head is the sequence of entries the shard has recorded.
 * The shard signs every head it shows. An online payee accepts once it holds
 * a signed head that includes its entry first from its point and extends
 * the newest sealed head it holds. The epoch
 * signer seals a signed head only if it extends the last sealed head and
 * holds at most one entry from each point.
 *
 * A lying shard (Honest = FALSE) may sign any head, show different heads to
 * different payees, and leave entries out. The question is whether every
 * online payee it displaces holds proof against it, from its own signed head.
 * Leaving an entry out is not provable; a submitter that doesn't see its
 * entry included resubmits or presents it elsewhere, and an online payee
 * doesn't accept.
 *
 * SealerVerifies = FALSE is a sanity variant in which the epoch signer seals
 * blind; CheckSealed = FALSE one in which a payee accepts without checking
 * that the shard's head extends the newest sealed head it holds.
 *
 * Shards: a token's whole history lives in one shard, so one shard is enough
 * for which entry is first from a point. Sealing across shards and the
 * destination index aren't modelled.
 *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Payees,          \* Payees, each submitting one entry
    Honest,          \* Whether the shard follows the rules
    SealerVerifies,  \* Whether the epoch signer checks before sealing
    CheckSealed,     \* Whether a payee checks that its head extends the newest sealed head
    MaxSigned        \* Bound on signed heads

Ents == {"a", "b", "c"}
Pt(e) == IF e = "c" THEN "q" ELSE "p"
Heads == {<<>>} \cup {<<x>> : x \in Ents}
         \cup {<<x, y>> : x, y \in Ents} \cup {<<x, y, z>> : x, y, z \in Ents}
NoDup(h) == \A i, j \in DOMAIN h : i # j => h[i] # h[j]
OnePerPoint(h) == \A i, j \in DOMAIN h : i # j => Pt(h[i]) # Pt(h[j])
Prefix(g, h) == Len(g) <= Len(h) /\ \A i \in DOMAIN g : g[i] = h[i]
Consistent(g, h) == Prefix(g, h) \/ Prefix(h, g)
FirstIn(e, h) == \E i \in DOMAIN h : h[i] = e /\ \A j \in 1..(i-1) : Pt(h[j]) # Pt(e)
\* A head that has some entry first from e's point other than e.
RivalFirst(e, h) == \E i \in DOMAIN h : h[i] # e /\ FirstIn(h[i], h) /\ Pt(h[i]) = Pt(e)

VARIABLES
    signed,     \* Heads the shard has signed
    sealed,     \* The last head the epoch signer sealed
    submitted,  \* Submissions <<payee, entry>>
    acc         \* Online acceptances [x, e, h, s]: payee, entry, signed head, newest sealed head then

vars == <<signed, sealed, submitted, acc>>

Init ==
    /\ signed = {<<>>}
    /\ sealed = <<>>
    /\ submitted = {}
    /\ acc = {}

Latest == CHOOSE h \in signed : \A g \in signed : Len(g) <= Len(h)

Submit(x, e) ==
    /\ ~\E s \in submitted : s[1] = x
    /\ submitted' = submitted \cup {<<x, e>>}
    /\ UNCHANGED <<signed, sealed, acc>>

\* The shard signs a head of submitted entries; an honest shard only the
\* next one, first from each point.
Sign(h) ==
    /\ Cardinality(signed) < MaxSigned
    /\ h \notin signed /\ NoDup(h)
    /\ \A i \in DOMAIN h : \E s \in submitted : s[2] = h[i]
    /\ Honest => OnePerPoint(h) /\ Prefix(Latest, h) /\ Len(h) = Len(Latest) + 1
    /\ signed' = signed \cup {h}
    /\ UNCHANGED <<sealed, submitted, acc>>

\* An online payee accepts on a signed head that includes its entry first
\* from its point and extends the newest sealed head it holds.
Accept(x, h) ==
    /\ h \in signed
    /\ CheckSealed => Prefix(sealed, h)
    /\ ~\E a \in acc : a.x = x
    /\ \E s \in submitted :
         /\ s[1] = x /\ FirstIn(s[2], h)
         /\ acc' = acc \cup {[x |-> x, e |-> s[2], h |-> h, s |-> sealed]}
    /\ UNCHANGED <<signed, sealed, submitted>>

Seal(h) ==
    /\ h \in signed /\ Prefix(sealed, h) /\ h # sealed
    /\ SealerVerifies => OnePerPoint(h)
    /\ sealed' = h
    /\ UNCHANGED <<signed, submitted, acc>>

Next ==
    \/ \E x \in Payees, e \in Ents : Submit(x, e)
    \/ \E h \in Heads : Sign(h) \/ Seal(h)
    \/ \E x \in Payees, h \in Heads : Accept(x, h)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* Proof against the shard, from heads it signed.
Proof == (\E g, h \in signed : ~Consistent(g, h)) \/ (\E h \in signed : ~OnePerPoint(h))

\* The sealed log never holds two entries from one point.
SealedSound == OnePerPoint(sealed)

\* An honest shard is never proven against.
HonestNoProof == Honest => ~Proof

\* An online payee displaced in the sealed log holds proof against the shard
\* by itself: its own signed head is inconsistent with the sealed head, or
\* holds two entries from one point. (This follows from heads being
\* sequences; what the model checks is that it holds for every behaviour of
\* a lying shard.)
PayeeHoldsProof ==
    \A a \in acc : RivalFirst(a.e, sealed) => (~Consistent(a.h, sealed) \/ ~OnePerPoint(a.h))

\* A payee never accepts an entry whose rival the newest sealed head it holds
\* already has first from its point. Expected to FAIL without CheckSealed.
NotLostAtAccept == \A a \in acc : ~RivalFirst(a.e, a.s)

\* An honest shard never displaces a payee that accepted: its entry stays
\* first from its point in the shard's latest head and in the sealed log.
HonestNeverDisplaces ==
    Honest => \A a \in acc : ~RivalFirst(a.e, sealed) /\ FirstIn(a.e, Latest)

=============================================================================
