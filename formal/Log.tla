------------------------------ MODULE Log ------------------------------
(*
 * One shard of the Briolette v2 tokenmap, which may lie, read by honest
 * verifiers and auditors.
 *
 * Entries a and b are rivals from one point of a token's history; c is from
 * another point. A head is the sequence of entries the shard has recorded,
 * in order. The shard signs every head it shows, for verifiers and
 * auditors; wallets never see heads. An honest shard records an entry only
 * as the first from its point and never removes or reorders what it
 * recorded: each head it signs extends the last by one entry, with at most
 * one entry from each point.
 *
 * A verifier holds the newest head the shard showed it, and keeps every
 * head it was shown. Under CheckExtends it takes a newly shown head only if
 * it extends the head it holds (a consistency check). It reports an entry
 * recorded once the head it holds has that entry first from its point, and
 * an online payee accepts on that report. Auditors replay the log head by
 * head: under AuditorChecks they advance only to a signed head that extends
 * the last one they replayed and holds at most one entry from each point.
 *
 * A lying shard (Honest = FALSE) may sign any head, show different heads to
 * different verifiers, and leave entries out. The question is whether every
 * online payee it displaces, an entry whose rival some verifier or the
 * auditors hold first from its point, has proof against the shard in the
 * signed heads its verifier and they hold. Leaving an entry out is not
 * provable; a verifier that doesn't see an entry recorded says so, the
 * submitter resubmits through another verifier, and an online payee doesn't
 * accept.
 *
 * Sanity variants: AuditorChecks = FALSE, auditors replay a head without
 * checking that it holds one entry from each point; CheckExtends = FALSE, a
 * verifier takes any signed head the shard shows it.
 *
 * Shards: a token's whole history lives in one shard, so one shard is enough
 * for which entry is first from a point. The destination index isn't
 * modelled.
 *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Payees,          \* Payees, each submitting one entry
    Verifiers,       \* Verifiers, which report truthfully what the heads they hold show
    Honest,          \* Whether the shard follows the rules
    AuditorChecks,   \* Whether auditors check one entry per point as they replay
    CheckExtends,    \* Whether a verifier takes only a head that extends the one it holds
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
    held,       \* held[v]: the newest head verifier v holds
    seen,       \* seen[v]: every head the shard showed verifier v
    audited,    \* The last head the auditors replayed
    submitted,  \* Submissions <<payee, entry>>
    acc         \* Online acceptances [x, e, v, h, s]: payee, entry, its verifier,
                \* the head the verifier held, and every head it had been shown

vars == <<signed, held, seen, audited, submitted, acc>>

Init ==
    /\ signed = {<<>>}
    /\ held = [v \in Verifiers |-> <<>>]
    /\ seen = [v \in Verifiers |-> {<<>>}]
    /\ audited = <<>>
    /\ submitted = {}
    /\ acc = {}

Latest == CHOOSE h \in signed : \A g \in signed : Len(g) <= Len(h)

\* The signed heads verifiers and auditors hold, which they compare.
HeldHeads == UNION {seen[v] : v \in Verifiers} \cup {audited}

Submit(x, e) ==
    /\ ~\E s \in submitted : s[1] = x
    /\ submitted' = submitted \cup {<<x, e>>}
    /\ UNCHANGED <<signed, held, seen, audited, acc>>

\* The shard signs a head of submitted entries; an honest shard only the
\* next one, first from each point.
Sign(h) ==
    /\ Cardinality(signed) < MaxSigned
    /\ h \notin signed /\ NoDup(h)
    /\ \A i \in DOMAIN h : \E s \in submitted : s[2] = h[i]
    /\ Honest => OnePerPoint(h) /\ Prefix(Latest, h) /\ Len(h) = Len(Latest) + 1
    /\ signed' = signed \cup {h}
    /\ UNCHANGED <<held, seen, audited, submitted, acc>>

\* The shard shows verifier v a signed head; under CheckExtends, v takes it
\* only if it extends the head v holds.
Show(v, h) ==
    /\ h \in signed /\ h # held[v]
    /\ CheckExtends => Prefix(held[v], h)
    /\ held' = [held EXCEPT ![v] = h]
    /\ seen' = [seen EXCEPT ![v] = @ \cup {h}]
    /\ UNCHANGED <<signed, audited, submitted, acc>>

\* An online payee accepts once its verifier reports its entry recorded: the
\* head the verifier holds has it first from its point.
Accept(x, v) ==
    /\ ~\E a \in acc : a.x = x
    /\ \E s \in submitted :
         /\ s[1] = x /\ FirstIn(s[2], held[v])
         /\ acc' = acc \cup {[x |-> x, e |-> s[2], v |-> v, h |-> held[v], s |-> seen[v]]}
    /\ UNCHANGED <<signed, held, seen, audited, submitted>>

\* Auditors replay the log up to a signed head that extends the last one
\* they replayed, checking, under AuditorChecks, one entry from each point.
Audit(h) ==
    /\ h \in signed /\ Prefix(audited, h) /\ h # audited
    /\ AuditorChecks => OnePerPoint(h)
    /\ audited' = h
    /\ UNCHANGED <<signed, held, seen, submitted, acc>>

Next ==
    \/ \E x \in Payees, e \in Ents : Submit(x, e)
    \/ \E h \in Heads : Sign(h) \/ Audit(h)
    \/ \E v \in Verifiers, h \in Heads : Show(v, h)
    \/ \E x \in Payees, v \in Verifiers : Accept(x, v)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* Proof against the shard, from the signed heads verifiers and auditors
\* hold: two inconsistent heads, or a head with two entries from one point.
Proof == (\E g, h \in HeldHeads : ~Consistent(g, h)) \/ (\E h \in HeldHeads : ~OnePerPoint(h))

\* The log as the auditors replayed it never holds two entries from one
\* point. Expected to FAIL without AuditorChecks.
AuditedSound == OnePerPoint(audited)

\* An honest shard is never proven against.
HonestNoProof == Honest => ~Proof

\* An online payee displaced, its entry's rival first from its point in a
\* head some verifier or the auditors hold, has proof against the shard:
\* its own verifier's head is inconsistent with that head, or one of them
\* holds two entries from one point. (This holds of any two heads, since
\* heads are sequences, whatever the shard does: it states what the proof
\* is, two heads held by two parties, found when they compare. The payee
\* holds no proof of its own; its protection rests on A5.)
PayeeHoldsProof ==
    \A a \in acc : \A g \in HeldHeads :
        RivalFirst(a.e, g) => (~Consistent(a.h, g) \/ ~OnePerPoint(a.h) \/ ~OnePerPoint(g))

\* A verifier never reports recorded an entry whose rival a head it was
\* shown earlier already has first from its point. Expected to FAIL without
\* CheckExtends.
NotLostAtAccept == \A a \in acc : \A g \in a.s : ~RivalFirst(a.e, g)

\* An honest shard never displaces a payee that accepted: its entry stays
\* first from its point in the shard's latest head and in every head
\* verifiers and auditors hold.
HonestNeverDisplaces ==
    Honest => \A a \in acc : FirstIn(a.e, Latest) /\ \A g \in HeldHeads : ~RivalFirst(a.e, g)

=============================================================================
