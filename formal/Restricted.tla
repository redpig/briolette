----------------------------- MODULE Restricted -----------------------------
(*
 * Restricted tokens (conditional money) in the Briolette v2 core design.
 *
 * A restriction is a tag on entries naming a restricting issuer: each entry
 * of a restricted branch carries it forward to the point it creates (a
 * point's r), and the verifier checks it at every hop. The model lets any
 * holder propose any entry (any destinations, amounts, and restrictions)
 * and applies the verifier's rules (Kind); only valid entries are kept, as
 * recipients refuse the rest. The properties state the goals globally, in
 * terms of value, so the check is that the local rules reach them:
 *   - a restriction is added only by an entry from a ticket carrying that
 *     issuer's issuing mark;
 *   - restricted tokens may go to any ticket under a schema the issuer allows
 *     (static or not), and stay restricted;
 *   - they become ordinary money only through a split by a ticket carrying
 *     the issuer's enrolled-payee mark, one child paying the rate, rounded
 *     up, to a ticket carrying the issuer's fee-ticket mark.
 *
 * Two issuers, A and B, so a fee paid to the wrong issuer, or a restriction
 * moved from one issuer to the other, would show. Each point is extended at
 * most once: forks are CoreSpend.tla's concern. NoFee = TRUE is a sanity
 * variant without the fee check.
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
    NoFee                   \* Sanity variant: unencumbering without the fee check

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

\* A restricted output may go only to a ticket under a schema the issuer
\* allows.
Out == [dest : Tickets, amt : 0..MintAmount, r : Issuers \cup {None}]

\* The verifier's rules for an entry by the holder of parent point q with
\* children cs (a sequence of one or two outputs). Returns the entry's kind,
\* or "invalid".
Kind(q, cs) ==
    LET kids == {cs[k] : k \in DOMAIN cs}
        sum  == IF Len(cs) = 1 THEN cs[1].amt ELSE cs[1].amt + cs[2].amt
        t    == q.dest
        restrictedOK == \A k \in DOMAIN cs : cs[k].r # None => cs[k].dest \in Allowed
    IN
    IF sum # q.amt \/ ~restrictedOK THEN "invalid"
    ELSE IF q.r = None THEN
        IF \A k \in DOMAIN cs : cs[k].r = None THEN "keep"
        ELSE IF \A k \in DOMAIN cs : cs[k].r = None \/ t \in Issuing(cs[k].r)
             THEN "restrict" ELSE "invalid"
    ELSE \* q is restricted to issuer q.r
        IF \A k \in DOMAIN cs : cs[k].r = q.r THEN "keep"
        ELSE IF /\ t \in Enrolled(q.r)
                /\ Len(cs) = 2
                /\ \A k \in DOMAIN cs : cs[k].r = None
                /\ \E k \in 1..2 : cs[k].dest \in FeeT(q.r) /\ (NoFee \/ cs[k].amt >= Fee(q.amt))
             THEN "unencumber" ELSE "invalid"

Seqs == {<<o>> : o \in Out} \cup {<<o1, o2>> : o1 \in Out, o2 \in Out}

Init ==
    /\ points = MintPoints
    /\ entries = {}
    /\ nextId = 1

\* The holder of point p appends an entry; recipients refuse invalid ones.
Transfer(p) ==
    /\ nextId <= MaxEntries
    /\ ~Extended(p)
    /\ LET q == Info(p) IN
       \E cs \in Seqs :
         LET kind == Kind(q, cs) IN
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

\* Value restricted to i entering through restricting entries, and leaving
\* through unencumbering ones.
RestrictedIn(i) ==
    SetSum(UNION {{c \in Children(e.pt) : c.r = i} : e \in EntriesOf("restrict")})
Unencumbered(i) ==
    SetSum({Info(e.pt) : e \in {x \in EntriesOf("unencumber") : Info(x.pt).r = i}})

\* Value is conserved.
SupplyConserved == SetSum(Tips) = NMinted * MintAmount

\* Restricted value of issuer i is what i's issuing tickets restricted, less
\* what i's enrolled payees unencumbered: it can't appear, change issuer or
\* leave any other way.
RestrictedAccounted ==
    \A i \in Issuers :
        SetSum({q \in Tips : q.r = i}) = RestrictedIn(i) - Unencumbered(i)

\* Every restriction was added by a ticket carrying that issuer's issuing mark.
OnlyIssuerRestricts ==
    \A e \in EntriesOf("restrict") :
        \A c \in Children(e.pt) : c.r # None => e.signer \in Issuing(c.r)

\* Every unencumbering was by an enrolled payee of the token's issuer, and
\* paid at least the rate, rounded up, to that issuer's fee ticket.
FeesPaid ==
    \A e \in EntriesOf("unencumber") :
        LET i == Info(e.pt).r IN
        /\ e.signer \in Enrolled(i)
        /\ \E c \in Children(e.pt) : c.dest \in FeeT(i) /\ c.amt >= Fee(Info(e.pt).amt)

\* The fee children of issuer i's unencumbering entries.
FeeChildren(i) ==
    UNION {{c \in Children(e.pt) : c.dest \in FeeT(i)} :
           e \in {x \in EntriesOf("unencumber") : Info(x.pt).r = i}}

\* Splitting restricted value before unencumbering it never lowers the fee:
\* the fees issuer i collects are at least the rate, rounded up, on all the
\* value its enrolled payees unencumbered.
FeeFloor == \A i \in Issuers : SetSum(FeeChildren(i)) >= Fee(Unencumbered(i))

\* Every restricted token is held by a ticket under an allowed schema.
RestrictedOnAllowed ==
    \A q \in points : q.r # None => q.dest \in Allowed

=============================================================================
