------------------------------ MODULE Log ------------------------------
(*
 * One shard of the Briolette v2 tokenmap, which may lie, with an honest
 * epoch signer.
 *
 * Entries a and b are rivals from one point of a token's history; c is from
 * another point. A head is the sequence of entries the shard has recorded.
 * The shard signs every head it shows, and it answers each submission with
 * a signed receipt promising that the entry will be the first from its point
 * in some head it signs within Delay more heads. An online payee accepts
 * once it holds its receipt and a signed head that includes its entry first
 * from its point. The epoch signer seals a signed head only if it extends the
 * last sealed head and holds at most one entry from each point.
 *
 * A lying shard (Honest = FALSE) may sign any head and receipt, show
 * different heads to different payees, and leave entries out. The question
 * is whether every payee it harms holds proof against it.
 *
 * Receipts = FALSE is the variant without receipts: the payee holds only a
 * signed head, so omission leaves no proof. SealerVerifies = FALSE is a
 * sanity variant in which the epoch signer seals blind.
 *
 * Shards: a point belongs to one token, and a token to one shard, so one
 * shard is enough for which entry is first from a point. Sealing across
 * shards, the ticket map and the convenience indexes aren't modelled.
 *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Payees,          \* Payees, each submitting one entry
    Honest,          \* Whether the shard follows the rules
    Receipts,        \* Whether the shard gives signed receipts
    SealerVerifies,  \* Whether the epoch signer checks before sealing
    Delay,           \* Heads within which a receipt promises inclusion
    MaxSigned        \* Bound on signed heads

Ents == {"a", "b", "c"}
Pt(e) == IF e = "c" THEN "q" ELSE "p"
Heads == {<<>>} \cup {<<x>> : x \in Ents}
         \cup {<<x, y>> : x, y \in Ents} \cup {<<x, y, z>> : x, y, z \in Ents}
NoDup(h) == \A i, j \in DOMAIN h : i # j => h[i] # h[j]
OnePerPoint(h) == \A i, j \in DOMAIN h : i # j => Pt(h[i]) # Pt(h[j])
Prefix(g, h) == Len(g) <= Len(h) /\ \A i \in DOMAIN g : g[i] = h[i]
Consistent(g, h) == Prefix(g, h) \/ Prefix(h, g)
In(e, h) == \E i \in DOMAIN h : h[i] = e
FirstIn(e, h) == \E i \in DOMAIN h : h[i] = e /\ \A j \in 1..(i-1) : Pt(h[j]) # Pt(e)
\* A head that has some entry first from e's point other than e.
RivalFirst(e, h) == \E i \in DOMAIN h : h[i] # e /\ FirstIn(h[i], h) /\ Pt(h[i]) = Pt(e)

VARIABLES
    signed,     \* Heads the shard has signed
    sealed,     \* The last head the epoch signer sealed
    submitted,  \* Submissions <<payee, entry, order>>
    receipts,   \* Signed receipts [x, e, by]: e first from its point within head length by
    acc         \* Online acceptances [x, e, h]

vars == <<signed, sealed, submitted, receipts, acc>>

Init ==
    /\ signed = {<<>>}
    /\ sealed = <<>>
    /\ submitted = {}
    /\ receipts = {}
    /\ acc = {}

Latest == CHOOSE h \in signed : \A g \in signed : Len(g) <= Len(h)

\* A payee submits its entry. With receipts, the shard answers with one; an
\* honest shard only for an entry whose point is still free.
Submit(x, e) ==
    /\ ~\E s \in submitted : s[1] = x
    /\ submitted' = submitted \cup {<<x, e, Cardinality(submitted) + 1>>}
    /\ IF Receipts /\ (Honest => ~\E r \in receipts : Pt(r.e) = Pt(e))
       THEN receipts' = receipts \cup {[x |-> x, e |-> e, by |-> Len(Latest) + Delay]}
       ELSE UNCHANGED receipts
    /\ UNCHANGED <<signed, sealed, acc>>

\* The shard signs a head of submitted entries; an honest shard only the
\* next one, first from each point, keeping its receipts.
Sign(h) ==
    /\ Cardinality(signed) < MaxSigned
    /\ h \notin signed /\ NoDup(h)
    /\ \A i \in DOMAIN h : \E s \in submitted : s[2] = h[i]
    /\ Honest => /\ OnePerPoint(h) /\ Prefix(Latest, h) /\ Len(h) = Len(Latest) + 1
                 /\ \A i \in DOMAIN h : \A r \in receipts : Pt(r.e) = Pt(h[i]) => r.e = h[i]
                 /\ \A r \in receipts : Len(h) >= r.by => FirstIn(r.e, h)
    /\ signed' = signed \cup {h}
    /\ UNCHANGED <<sealed, submitted, receipts, acc>>

\* An online payee accepts on its receipt and a signed head that includes its
\* entry first from its point.
Accept(x, h) ==
    /\ h \in signed
    /\ ~\E a \in acc : a.x = x
    /\ \E s \in submitted :
         /\ s[1] = x /\ FirstIn(s[2], h)
         /\ Receipts => \E r \in receipts : r.x = x /\ r.e = s[2]
         /\ acc' = acc \cup {[x |-> x, e |-> s[2], h |-> h]}
    /\ UNCHANGED <<signed, sealed, submitted, receipts>>

Seal(h) ==
    /\ h \in signed /\ Prefix(sealed, h) /\ h # sealed
    /\ SealerVerifies => OnePerPoint(h)
    /\ sealed' = h
    /\ UNCHANGED <<signed, submitted, receipts, acc>>

Next ==
    \/ \E x \in Payees, e \in Ents : Submit(x, e)
    \/ \E h \in Heads : Sign(h) \/ Seal(h)
    \/ \E x \in Payees, h \in Heads : Accept(x, h)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Proof against the shard, from what it signed
\* -----------------------------------------------------------------------

Equivocation == \E g, h \in signed : ~Consistent(g, h)
RuleBreak == \E h \in signed : ~OnePerPoint(h)
\* A receipt it broke: a signed head with a rival first from the receipt's
\* point, or a signed head past the deadline without the entry first.
Broken(r) == \E h \in signed : RivalFirst(r.e, h) \/ (Len(h) >= r.by /\ ~FirstIn(r.e, h))
ReceiptConflict == \E r1, r2 \in receipts : r1.e # r2.e /\ Pt(r1.e) = Pt(r2.e)
Proof == Equivocation \/ RuleBreak \/ ReceiptConflict \/ \E r \in receipts : Broken(r)

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* The sealed log never holds two entries from one point.
SealedSound == OnePerPoint(sealed)

\* An honest shard is never proven against.
HonestNoProof == Honest => ~Proof

\* An online payee displaced in the sealed log holds proof against the shard.
DisplacedHasProof ==
    \A a \in acc : RivalFirst(a.e, sealed) => Proof

\* The entry submitted first from its point, if it loses in the sealed log,
\* leaves proof against the shard. Expected to FAIL with Receipts = FALSE and
\* a lying shard: omission without a receipt leaves no proof.
OmissionProvable ==
    \A s \in submitted :
        (/\ ~\E s2 \in submitted : s2[3] < s[3] /\ Pt(s2[2]) = Pt(s[2])
         /\ RivalFirst(s[2], sealed))
            => Proof

=============================================================================
