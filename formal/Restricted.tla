----------------------------- MODULE Restricted -----------------------------
(*
 * Restricted tokens (conditional money) in the Briolette v2 core design.
 *
 * A restriction is a tag on entries naming a restricting issuer: each entry
 * of a restricted branch carries it forward to the point it creates (a
 * point's r), and the verifier checks it at every hop. The model lets any
 * holder propose any entry (any destinations, amounts, and restrictions)
 * and applies the verifier's rules (Kind); only valid entries are kept, as
 * recipients refuse the rest; proposals have one or two children, or
 * three in an unencumbering split's place (see Transfer). The properties
 * state the goals globally, in terms of value, so the check is that the
 * local rules reach them:
 *   - a restriction is added only by an entry from a ticket carrying that
 *     issuer's issuing mark;
 *   - restricted tokens may go to any ticket under a schema the issuer allows
 *     (static or not), and stay restricted;
 *   - they become ordinary money only through a split by a ticket carrying
 *     the issuer's enrolled-payee mark, of a fixed shape: a fee child paying
 *     the issuer's rate on the unencumbered child, rounded up, to a ticket
 *     carrying the issuer's fee-ticket mark; the unencumbered child; and at
 *     most one child left restricted, which pays nothing yet. Every child's
 *     leaf is disclosed, so the verifier sees the whole split.
 *
 * Two issuers, A and B, so a fee paid to the wrong issuer, or a restriction
 * moved from one issuer to the other, would show. Each point is extended at
 * most once: forks are CoreSpend.tla's concern. Sanity variants:
 *   NoFee = TRUE         unencumbering without the fee check;
 *   FeeOnParent = TRUE   the fee charged on the whole split token, the fee
 *                        child and the child left restricted included;
 *   FixedShape = FALSE   the third child of an unencumbering split may be
 *                        unencumbered too, beside the child the fee is
 *                        computed on.
 *)
EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS
    Tickets,
    IssuingA, IssuingB,     \* Tickets with each issuer's issuing mark
    EnrolledA, EnrolledB,   \* Tickets with each issuer's enrolled-payee mark
    FeeA, FeeB,             \* Tickets with each issuer's fee-ticket mark
    Allowed,                \* Tickets under a schema the issuers allow
    MintTicket, MintAmount, NMinted,
    RateNum, RateDen,       \* The rate to unencumber, RateNum / RateDen
    MaxEntries,
    NoFee,                  \* Sanity variant: unencumbering without the fee check
    FeeOnParent,            \* Sanity variant: the fee on the whole split token
    FixedShape              \* Whether an unencumbering split leaves its third child restricted

Issuers == {"A", "B"}
None == "-"
Issuing(i)  == IF i = "A" THEN IssuingA  ELSE IssuingB
Enrolled(i) == IF i = "A" THEN EnrolledA ELSE EnrolledB
FeeT(i)     == IF i = "A" THEN FeeA      ELSE FeeB

\* The fee on amount a: the rate, rounded up.
Fee(a) == (RateNum * a + RateDen - 1) \div RateDen

VARIABLES
    points,     \* [p, dest, amt, r, parent]
    entries,    \* [eid, pt, signer, kind] where kind is "keep", "restrict" or "unencumber"
    nextId

vars == <<points, entries, nextId>>

MintPoints == {[p |-> <<"m", n, 0>>, dest |-> MintTicket, amt |-> MintAmount,
                r |-> None, parent |-> <<>>] : n \in 1..NMinted}

Info(p) == CHOOSE q \in points : q.p = p
Extended(p) == \E e \in entries : e.pt = p
Tips == {q \in points : ~Extended(q.p)}

RECURSIVE SetSum(_)
SetSum(S) == IF S = {} THEN 0
             ELSE LET x == CHOOSE y \in S : TRUE IN x.amt + SetSum(S \ {x})

\* The verifier's rules for an entry by the holder of parent point q with
\* children cs (a sequence of one to three outputs [dest, amt, r]). Returns
\* the entry's kind, or "invalid". A restricted output may go only to a
\* ticket under a schema the issuer allows. An unencumbering split's
\* children are, in order, the fee child, to the issuer's fee ticket, paying
\* the rate on the unencumbered child, rounded up; the unencumbered child;
\* and at most one child left restricted.
Kind(q, cs) ==
    LET n    == Len(cs)
        sum  == IF n = 1 THEN cs[1].amt
                ELSE IF n = 2 THEN cs[1].amt + cs[2].amt
                ELSE cs[1].amt + cs[2].amt + cs[3].amt
        t    == q.dest
        i    == q.r
        restrictedOK == \A k \in DOMAIN cs : cs[k].r # None => cs[k].dest \in Allowed
        feeBase == IF FeeOnParent THEN q.amt ELSE cs[2].amt
    IN
    IF sum # q.amt \/ ~restrictedOK THEN "invalid"
    ELSE IF i = None THEN
        IF \A k \in DOMAIN cs : cs[k].r = None THEN "keep"
        ELSE IF \A k \in DOMAIN cs : cs[k].r = None \/ t \in Issuing(cs[k].r)
             THEN "restrict" ELSE "invalid"
    ELSE \* q is restricted to issuer i
        IF \A k \in DOMAIN cs : cs[k].r = i THEN "keep"
        ELSE IF /\ t \in Enrolled(i)
                /\ n >= 2
                /\ cs[1].r = None /\ cs[1].dest \in FeeT(i)
                /\ cs[2].r = None
                /\ n = 3 => (cs[3].r = i \/ (~FixedShape /\ cs[3].r = None))
                /\ NoFee \/ cs[1].amt = Fee(feeBase)
             THEN "unencumber" ELSE "invalid"

\* The ways to split amount a among n children.
Splits(a, n) == {f \in [1..n -> 0..a] :
                   a = IF n = 1 THEN f[1] ELSE IF n = 2 THEN f[1] + f[2]
                       ELSE f[1] + f[2] + f[3]}

\* The restrictions proposed for n children: any for one or two; for three,
\* none on the first two.
Restrictions(n) ==
    IF n < 3 THEN [1..n -> Issuers \cup {None}]
    ELSE {f \in [1..3 -> Issuers \cup {None}] : f[1] = None /\ f[2] = None}

Init ==
    /\ points = MintPoints
    /\ entries = {}
    /\ nextId = 1

\* The holder of point p appends an entry; recipients refuse invalid ones.
\* It proposes one or two children, or three from a restricted point with
\* the first two unrestricted, as an unencumbering split's are: a keep or
\* restrict entry with three children reaches nothing that two-child
\* entries in sequence don't.
Transfer(p) ==
    /\ nextId <= MaxEntries
    /\ ~Extended(p)
    /\ LET q == Info(p) IN
       \E n \in IF q.r = None THEN 1..2 ELSE 1..3 :
       \E amts \in Splits(q.amt, n), ds \in [1..n -> Tickets], rs \in Restrictions(n) :
         LET cs   == [k \in 1..n |-> [dest |-> ds[k], amt |-> amts[k], r |-> rs[k]]]
             kind == Kind(q, cs)
         IN
         /\ kind # "invalid"
         /\ entries' = entries \cup {[eid |-> nextId, pt |-> p, signer |-> q.dest,
                                      kind |-> kind]}
         /\ points' = points \cup
              {[p |-> <<"e", nextId, k>>, dest |-> cs[k].dest, amt |-> cs[k].amt,
                r |-> cs[k].r, parent |-> p] : k \in DOMAIN cs}
         /\ nextId' = nextId + 1

Next == \E q \in points : Transfer(q.p)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

EntryOf(p) == CHOOSE e \in entries : e.pt = p
Children(p) == {q \in points : q.parent = p}
EntriesOf(kind) == {e \in entries : e.kind = kind}

\* Issuer i's unencumbering entries; in each, the fee child (the first
\* child) and the children that left the restriction besides it.
UnencOf(i) == {e \in EntriesOf("unencumber") : Info(e.pt).r = i}
FeeChild(e) == CHOOSE c \in Children(e.pt) : c.p[3] = 1
Freed(e) == {c \in Children(e.pt) : c.p[3] # 1 /\ c.r = None}

\* Value restricted to i entering through restricting entries, and leaving
\* through unencumbering ones (the fee child included).
RestrictedIn(i) ==
    SetSum(UNION {{c \in Children(e.pt) : c.r = i} : e \in EntriesOf("restrict")})
Released(i) ==
    SetSum(UNION {{c \in Children(e.pt) : c.r = None} : e \in UnencOf(i)})

\* Value is conserved.
SupplyConserved == SetSum(Tips) = NMinted * MintAmount

\* Restricted value of issuer i is what i's issuing tickets restricted, less
\* what i's enrolled payees unencumbered: it can't appear, change issuer or
\* leave any other way.
RestrictedAccounted ==
    \A i \in Issuers :
        SetSum({q \in Tips : q.r = i}) = RestrictedIn(i) - Released(i)

\* Every restriction was added by a ticket carrying that issuer's issuing mark.
OnlyIssuerRestricts ==
    \A e \in EntriesOf("restrict") :
        \A c \in Children(e.pt) : c.r # None => e.signer \in Issuing(c.r)

\* Every unencumbering was by an enrolled payee of the token's issuer, and
\* paid at least the rate, rounded up, on all the value it unencumbered to
\* that issuer's fee ticket. Expected to FAIL with NoFee or ~FixedShape.
FeesPaid ==
    \A e \in EntriesOf("unencumber") :
        LET i == Info(e.pt).r IN
        /\ e.signer \in Enrolled(i)
        /\ FeeChild(e).dest \in FeeT(i)
        /\ FeeChild(e).amt >= Fee(SetSum(Freed(e)))

\* The fee is on the unencumbered value alone: no unencumbering pays more
\* than the rate, rounded up, on the value it unencumbered besides the fee
\* child, so neither the fee child nor a child left restricted is charged.
\* Expected to FAIL with FeeOnParent.
FeeOnlyOnUnencumbered ==
    \A e \in EntriesOf("unencumber") : FeeChild(e).amt <= Fee(SetSum(Freed(e)))

\* Unencumbering in stages, or splitting before unencumbering, never lowers
\* the fee: the fees issuer i collects are at least the rate, rounded up, on
\* all the value its enrolled payees unencumbered.
FeeFloor ==
    \A i \in Issuers :
        SetSum({FeeChild(e) : e \in UnencOf(i)})
            >= Fee(SetSum(UNION {Freed(e) : e \in UnencOf(i)}))

\* Sanity, expected to FAIL where a token can be unencumbered in stages
\* (RestrictedStagesReached): no issuer sees two unencumberings that each
\* free value, so FeeFloor would be FeesPaid on a single entry.
UnencumberedOnce ==
    \A i \in Issuers :
        Cardinality({e \in UnencOf(i) : SetSum(Freed(e)) > 0}) <= 1

\* Every restricted token is held by a ticket under an allowed schema.
RestrictedOnAllowed ==
    \A q \in points : q.r # None => q.dest \in Allowed

=============================================================================
