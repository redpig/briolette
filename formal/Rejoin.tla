------------------------------ MODULE Rejoin ------------------------------
(*
 * The rejoin in the Briolette v2 core design, which follows the hierarchy:
 * the clerk challenges a quarantined NAC group's ticket requests for the
 * rest of the epoch, and a device registrar challenges every reissuance
 * ("The cascade", "Who can connect what", "Exclusion follows the device",
 * "Every wallet has a registrar" and "Only a quarantined group's ticket
 * requests carry a challenge" under Revocation and gossip on the page; the
 * answer to the clerk's challenge and the challenge at reissuance among the
 * zero-knowledge statements; A8 and A9; Flows; the gap under What these
 * sketches don't cover).
 *
 * Members are devices, each with one NAC secret, kept for good: a member is
 * its secret. Pseudonyms are values and proofs are guards: an answer to the
 * clerk's challenge is the answering TTC's own nym_T for the evidenced
 * ticket's key-tree root, which matches the offender's exactly when the
 * answering TTC is the evidenced ticket's; a device's NAC pseudonym under
 * the basename of the offender's access-ticket request is the offender's
 * exactly when the device holds the offender's NAC secret.
 *
 * NAC groups. Two lines of NAC groups, each a device registrar's groups in
 * one NAC security class: L1, sealed by registrar r1, in class c1, and L2,
 * sealed by registrar r2, which may disappear (R2Mortal), in class L2Class
 * (c1 or c2). A line's groups are numbered 0..MaxIdx; cur[l] is the line's
 * open group, which takes new NACs, and a group below it is closed. A
 * line's open group may stop taking members as it fills (Fill, for lines in
 * Retires), and the next one opens; a closed group's lifetime may end
 * (EndLife), oldest first. The trust bundle dates each quarantined group by
 * the epoch of its quarantine, qd (0: not quarantined); the group is
 * revoked at the end of that epoch, by the update that starts the next. A
 * NAC group works while its lifetime hasn't ended and it isn't revoked:
 * every service, the clerk included, takes an access ticket naming it, one
 * issued ahead included, and refuses one naming a revoked group or a group
 * whose lifetime has ended.
 *
 * NACs and access tickets. A member's current NAC, nac[m], is in a NAC
 * group, records how many challenges had been proven when it was issued
 * (n), and works from the epoch its leaf is sealed into its group's root,
 * the next epoch to start, as roots are sealed at each epoch start (from).
 * A member requests access tickets ahead for every NAC it holds, so it
 * holds one naming its NAC's group for every epoch its NAC works in; the
 * NAC clerk gives a quarantined group no more, and those issued ahead work
 * until the group is revoked. A member's earlier NACs, old[m], and the
 * access tickets issued to them, keep working while their groups work: no
 * service learns that a member took its next NAC. A member takes its next
 * NAC only when its NAC group is quarantined or its lifetime has ended.
 *
 * Evidence (Prove). A dishonest member's ticket was requested under its TTC
 * on an access ticket naming a NAC group; a fork of it, at any time, is
 * proven as a challenge naming that TTC (its nym_T for the ticket's
 * key-tree root), the NAC group its access ticket names, and, through the
 * NAC clerk, the NAC secret behind that access ticket, which the request's
 * batch statement binds to the TTC. Evidence rolls a new epoch, whose
 * update publishes it and dates its quarantine; evidence on a ticket
 * requested in an earlier epoch may also arrive without a roll (its
 * tickets' numbers already revoked or the tickets expired), quarantining
 * for the rest of the current epoch. The challenge quarantines the
 * challenged group if it isn't quarantined, and, if that group is closed,
 * every later group of its line up to the open one (Reach); a fork under a
 * hardware schema (hw, for classes in HWClasses) is a break of the class,
 * and also quarantines every group of the class. A quarantined open group
 * is replaced by the next one, so a line always has an open group. A
 * repairing update exists for broken classes in Repairable only.
 *
 * The clerk. The value clerk issues tickets to a TTC on an access ticket
 * issued to a NAC over the NAC secret the TTC is bound to (the batch
 * statement), the NAC working. In the epoch of the access ticket's group's
 * quarantine it challenges the request with every challenge that
 * quarantined the group: the request carries the answering TTC's nym_T for
 * each evidenced ticket's key-tree root (AnswerProved: the batch statement
 * proves it from the TTC secret the request is made under), and the clerk
 * gives no tickets on a match. A member outside a quarantined group is
 * never asked.
 *
 * The device registrar (Reissue). A member takes its next NAC, a fresh
 * leaf over the same NAC secret, from a device registrar: an honest member
 * from its own, or from the other if its own is gone; a dishonest member
 * from any that is still there. The registrar asks the device, for every
 * challenge proven since its current NAC was issued, on any NAC group, to
 * prove that its NAC pseudonym under the basename of the offender's
 * access-ticket request isn't the offender's (device registrars keep every
 * proven challenge), and issues the NAC, in the open group of its line,
 * only on that proof and, if the device's class or the new group's is
 * broken, only if an update repairs the break. A TTC is bound to its NAC
 * secret, the TTC registrar issuing one TTC per NAC secret (OneTTC), so it
 * works with every NAC over that secret; the TTC registrar only issues
 * TTCs. Only the dishonest members' tickets are recorded: an honest member
 * never forks.
 *
 * The adversary, the members in Dishonest (an offender and an accomplice),
 * may: fork any ticket it holds at any time, after an earlier rejoin
 * included; withhold or delay any step; take its next NAC at any registrar
 * still there; ask for a second TTC for one NAC secret; ask for its next
 * NAC early; use any access ticket it holds, those issued ahead included;
 * and answer the clerk's challenge with any of its TTCs' nym_T, so relay an
 * answer for another.
 *
 * Rule switches (the draft's rule first): ClerkChallenges TRUE, or FALSE
 * (the clerk asks nothing in the quarantine epoch); DRScope "all", or
 * "current" (the device registrar asks only the challenges on the device's
 * current NAC group); Reach "line", or "open" (a challenge on a closed group
 * also quarantines only its line's open group); ReissueWhen "rule", or
 * "any" (a device registrar issues a dishonest device its next NAC at any
 * time); RevokeAtOnce FALSE, or TRUE (a quarantined group is revoked at
 * once, so the clerk's challenge is never asked); AnswerProved TRUE, or
 * FALSE (the clerk takes the nym_T a request shows); OneTTC TRUE, or FALSE
 * (the TTC registrar issues a second TTC for one NAC secret); AheadChecked
 * TRUE, or FALSE (services take an access ticket issued ahead that names a
 * revoked group); LeafAtOnce FALSE, or TRUE (a fresh NAC works in the epoch
 * it is issued); DRSince "issue", or "sealed" (a device registrar asks the
 * challenges dated no earlier than the epoch the device's NAC leaf is
 * sealed in) or "issued" (dated no earlier than the epoch it was issued
 * in), where a challenge proven without a roll is dated by the epoch it is
 * proven in.
 *
 * Not modelled: the cryptography; group numbers, the bitfield and a
 * bystander's clearance (GroupClear.tla); the roll budget (evidence beyond
 * it waits for the next update, which publishes it as a roll does); the
 * epochs and lifetimes of single access tickets and tickets, and the
 * overlap of consecutive epochs; the TTC form of the challenge on every
 * request; the device's attestation, beyond the
 * repairing update; the device registrar's out-of-band path; a fresh
 * registration with a fresh secret, which is the device registrar's
 * responsibility; recovery, beyond an honest member being left with no
 * rejoin (Stranded).
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Members,         \* Devices, each with its own NAC secret
    Dishonest,       \* The adversary's members: an offender and an accomplice
    StartL2,         \* Members whose first NAC is in line L2's group 0; the others start in L1's
    L2Class,         \* Line L2's NAC security class, "c1" or "c2"; L1's is "c1"
    R2Mortal,        \* Whether registrar r2 may disappear
    Retires,         \* Lines whose open group may fill and whose closed groups' lifetimes may end
    HWClasses,       \* Classes whose tickets may be under a hardware schema, a fork being a class break
    Repairable,      \* Broken classes for which an update repairs the break
    MaxIdx,          \* Groups per line: 0..MaxIdx (a bound, so also on the evidence the model proves)
    MaxTime,         \* Bound on epochs
    MaxProofs,       \* Bound on challenges
    ClerkChallenges, \* Whether the clerk challenges requests naming a group quarantined in the current epoch
    DRScope,         \* "all" or "current": which challenges since its current NAC a device registrar asks
    Reach,           \* "line" or "open": what a challenge on a closed group also quarantines
    ReissueWhen,     \* "rule" or "any": when a device registrar issues a dishonest device its next NAC
    RevokeAtOnce,    \* Whether a quarantined group is revoked at once rather than at the end of the epoch
    AnswerProved,    \* Whether the clerk checks that an answer is the requesting TTC's own nym_T
    OneTTC,          \* Whether the TTC registrar issues one TTC per NAC secret
    AheadChecked,    \* Whether services refuse an access ticket issued ahead that names a revoked group
    LeafAtOnce,      \* Whether a fresh NAC works in the epoch it is issued, not from the next
    DRSince          \* "issue", "sealed" or "issued": how a device registrar tells the challenges
                     \* proven since a device's current NAC was issued

ASSUME Dishonest \subseteq Members /\ StartL2 \subseteq Members
ASSUME L2Class \in {"c1", "c2"}
ASSUME HWClasses \subseteq {"c1", "c2"} /\ Repairable \subseteq HWClasses
ASSUME Retires \subseteq {"L1", "L2"}
ASSUME DRScope \in {"all", "current"}
ASSUME Reach \in {"line", "open"}
ASSUME ReissueWhen \in {"rule", "any"}
ASSUME DRSince \in {"issue", "sealed", "issued"} /\ (DRSince # "issue" => ~LeafAtOnce)

Honest == Members \ Dishonest
Lines == {"L1", "L2"}
LineReg(l) == IF l = "L1" THEN "r1" ELSE "r2"
LineClass(l) == IF l = "L1" THEN "c1" ELSE L2Class
Mortal == IF R2Mortal THEN {"r2"} ELSE {}
Groups == Lines \X (0..MaxIdx)
Line(g) == g[1]
Class(g) == LineClass(g[1])
Reg(g) == LineReg(g[1])
\* A TTC, <<m, k>>: the k-th TTC the TTC registrar issued for member m's NAC
\* secret. Sec(t) is that secret. Honest members hold their first only.
TTCs == Members \X {1, 2}
Sec(t) == t[1]

VARIABLES
    now,           \* The network's epoch, from 1
    cur,           \* cur[l]: index of line l's open group
    endIdx,        \* endIdx[l]: line l's groups below this index have reached the end of their lifetime
    qd,            \* qd[g]: epoch of g's quarantine in the trust bundle; 0 if not quarantined
    broken,        \* Classes broken by a fork under a hardware schema
    gone,          \* Device registrars that have disappeared
    nac,           \* nac[m]: member m's current NAC [g, n, from]: its group, the number of
                   \* challenges proven when it was issued, and the epoch it works from
    old,           \* old[m]: m's earlier NACs [g, from] whose groups still work
    ttc,           \* ttc[t]: "live" or "none"
    chal,          \* Proven challenges [t, g, n, d, hw, hit]: the evidenced ticket's TTC, the NAC
                   \* group its access ticket names, the challenge's sequence number, the epoch of
                   \* its quarantine, whether it is a class break, and the groups it quarantines
    got,           \* <<t, g, e>>: tickets issued to dishonest TTC t on an access ticket naming
                   \* group g, first in epoch e
    asked,         \* asked[m]: sequence numbers of the challenges device registrars asked m
    dup,           \* Whether a device registrar asked a device a challenge it had answered
    clerkAns,      \* <<n, e>>: the clerk asked challenge n of a request in epoch e
    badGot,        \* Whether an offender got tickets after its challenge, outside the gap
    gapGot,        \* Offenders that got tickets after their challenge, in the gap
    honestRefused  \* Whether the clerk refused an honest member's request on its answer

vars == <<now, cur, endIdx, qd, broken, gone, nac, old, ttc, chal, got, asked, dup,
          clerkAns, badGot, gapGot, honestRefused>>

Open(l) == <<l, cur[l]>>
Closed(g) == g[2] < cur[Line(g)]
Quar(g) == qd[g] # 0
Ended(g) == g[2] < endIdx[Line(g)]

\* Group g works in epoch e, under quarantine dates q and lifetime ends en.
WorksIn(g, e, q, en) ==
    /\ g[2] >= en[Line(g)]
    /\ AheadChecked => ~(q[g] # 0 /\ (RevokeAtOnce \/ e > q[g]))
Works(g) == WorksIn(g, now, qd, endIdx)

\* Member m's earlier NACs that still work in epoch e, under q and en.
Prune(e, q, en) == [m \in Members |-> {x \in old[m] : WorksIn(x.g, e, q, en)}]

Cur(m) == [g |-> nac[m].g, from |-> nac[m].from]
\* The NACs member m holds that work in the current epoch.
WorkingNACs(m) == {x \in old[m] \cup {Cur(m)} : x.from <= now /\ Works(x.g)}
WorkingGroups(m) == {x.g : x \in WorkingNACs(m)}
\* The groups of member m's current NAC and of its earlier NACs that still work.
NACGroups(m) == {x.g : x \in old[m]} \cup {nac[m].g}

\* A class broken by a fork under a hardware schema, with no update that repairs it.
Unrepaired(c) == c \in broken /\ c \notin Repairable
\* A member whose class broke with no update: it can't pass a reissuance.
Stranded(m) == Unrepaired(Class(nac[m].g))

\* The rule: a device takes its next NAC only when its NAC group is
\* quarantined or its lifetime has ended.
MustReissue(m) == Quar(nac[m].g) \/ Ended(nac[m].g)
MayReissue(m) == IF m \in Honest \/ ReissueWhen = "rule" THEN MustReissue(m) ELSE TRUE

\* The lines a member may take its next NAC in: an honest member its own
\* registrar's, or the other's if its own is gone; a dishonest member any
\* registrar's that is still there.
RejoinLines(m) ==
    {l \in Lines : /\ LineReg(l) \notin gone
                   /\ m \in Honest => (LineReg(l) = Reg(nac[m].g) \/ Reg(nac[m].g) \in gone)}

\* Challenge c was proven since member m's current NAC was issued, as a
\* device registrar tells it: by the order of the two ("issue"), or by c's
\* epoch, no earlier than the epoch the NAC's leaf is sealed in ("sealed")
\* or the epoch it was issued in ("issued").
Since(c, m) ==
    CASE DRSince = "issue"  -> c.n > nac[m].n
      [] DRSince = "sealed" -> c.d >= nac[m].from
      [] DRSince = "issued" -> c.d >= nac[m].from - 1
\* The challenges a device registrar asks member m at its reissuance.
DRAsks(m) == {c \in chal : Since(c, m) /\ (DRScope = "all" \/ c.g = nac[m].g)}
\* m proves its NAC pseudonym under each asked basename isn't the offender's.
Proves(m) == ~\E c \in DRAsks(m) : Sec(c.t) = m
\* A device registrar of line l would issue member m its next NAC.
IssueOK(m, l) ==
    /\ ~Unrepaired(Class(nac[m].g))
    /\ ~Unrepaired(LineClass(l))
    /\ Proves(m)

\* The challenges that quarantined group g, which the clerk asks of a request
\* naming g in the epoch of its quarantine.
Questions(g) == {c \in chal : g \in c.hit}
ClerkAsks(g) == ClerkChallenges /\ qd[g] = now

\* The gap the page states: a NAC group in another line than challenge c's
\* group, and, for a class break, in another class.
InGap(c, g) == Line(g) # Line(c.g) /\ ~(c.hw /\ Class(g) = Class(c.g))

Init ==
    /\ now = 1
    /\ cur = [l \in Lines |-> 0]
    /\ endIdx = [l \in Lines |-> 0]
    /\ qd = [g \in Groups |-> 0]
    /\ broken = {}
    /\ gone = {}
    /\ nac = [m \in Members |->
                [g |-> IF m \in StartL2 THEN <<"L2", 0>> ELSE <<"L1", 0>>, n |-> 0, from |-> 1]]
    /\ old = [m \in Members |-> {}]
    /\ ttc = [t \in TTCs |-> IF t[2] = 1 THEN "live" ELSE "none"]
    /\ chal = {}
    /\ got = {}
    /\ asked = [m \in Members |-> {}]
    /\ dup = FALSE
    /\ clerkAns = {}
    /\ badGot = FALSE
    /\ gapGot = {}
    /\ honestRefused = FALSE

\* The next epoch, at a regular update.
Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ old' = Prune(now + 1, qd, endIdx)
    /\ UNCHANGED <<cur, endIdx, qd, broken, gone, nac, ttc, chal, got, asked, dup,
                   clerkAns, badGot, gapGot, honestRefused>>

\* Line l's open group fills and stops taking members; the next one opens.
Fill(l) ==
    /\ l \in Retires
    /\ cur[l] < MaxIdx
    /\ cur' = [cur EXCEPT ![l] = @ + 1]
    /\ UNCHANGED <<now, endIdx, qd, broken, gone, nac, old, ttc, chal, got, asked, dup,
                   clerkAns, badGot, gapGot, honestRefused>>

\* The lifetime of line l's oldest closed group that hasn't ended ends.
EndLife(l) ==
    /\ l \in Retires
    /\ endIdx[l] < cur[l]
    /\ LET en == [endIdx EXCEPT ![l] = @ + 1]
       IN /\ endIdx' = en
          /\ old' = Prune(now, qd, en)
    /\ UNCHANGED <<now, cur, qd, broken, gone, nac, ttc, chal, got, asked, dup,
                   clerkAns, badGot, gapGot, honestRefused>>

\* A device registrar disappears.
Disappear(r) ==
    /\ r \in Mortal \ gone
    /\ gone' = gone \cup {r}
    /\ UNCHANGED <<now, cur, endIdx, qd, broken, nac, old, ttc, chal, got, asked, dup,
                   clerkAns, badGot, gapGot, honestRefused>>

\* Evidence of a fork of a ticket TTC t was issued on an access ticket
\* naming group g, under a hardware schema if hw, published by a roll if
\* roll, or else for the rest of the current epoch.
Prove(t, g, hw, roll) ==
    /\ \E x \in got : x[1] = t /\ x[2] = g /\ (roll \/ x[3] < now)
    /\ ~\E c \in chal : c.t = t /\ c.g = g
    /\ Cardinality(chal) < MaxProofs
    /\ roll => now < MaxTime
    /\ hw => Class(g) \in HWClasses
    /\ LET d == IF roll THEN now + 1 ELSE now
           l == Line(g)
           Reached ==
               IF ~Closed(g) THEN {g}
               ELSE IF Reach = "line"
                    THEN {h \in Groups : Line(h) = l /\ g[2] <= h[2] /\ h[2] <= cur[l]}
                    ELSE {g, Open(l)}
           BrokenGroups ==
               IF hw THEN {h \in Groups : Class(h) = Class(g) /\ h[2] <= cur[Line(h)]} ELSE {}
           Hit == Reached \cup BrokenGroups
           Moved == {k \in Lines : Open(k) \in Hit}
           q == [h \in Groups |-> IF h \in Hit /\ qd[h] = 0 THEN d ELSE qd[h]]
       IN /\ \A k \in Moved : cur[k] < MaxIdx
          /\ qd' = q
          /\ cur' = [k \in Lines |-> IF k \in Moved THEN cur[k] + 1 ELSE cur[k]]
          /\ chal' = chal \cup {[t |-> t, g |-> g, n |-> Cardinality(chal) + 1, d |-> d,
                                 hw |-> hw, hit |-> Hit]}
          /\ broken' = IF hw THEN broken \cup {Class(g)} ELSE broken
          /\ now' = d
          /\ old' = Prune(d, q, endIdx)
    /\ UNCHANGED <<endIdx, gone, nac, ttc, got, asked, dup, clerkAns, badGot, gapGot,
                   honestRefused>>

\* The value clerk issues tickets to dishonest TTC t on an access ticket
\* naming group g, the request showing TTC ans's nym_T as its answer.
Request(t, g, ans) ==
    /\ Sec(t) \in Dishonest
    /\ ttc[t] = "live"
    /\ g \in WorkingGroups(Sec(t))
    /\ Sec(ans) \in Dishonest /\ ttc[ans] = "live"
    /\ (AnswerProved \/ ~ClerkAsks(g)) => ans = t
    /\ LET Q == IF ClerkAsks(g) THEN Questions(g) ELSE {}
           Against == {c \in chal : Sec(c.t) = Sec(t)}
       IN /\ ~\E c \in Q : c.t = ans
          /\ got' = IF \E x \in got : x[1] = t /\ x[2] = g THEN got ELSE got \cup {<<t, g, now>>}
          /\ clerkAns' = clerkAns \cup {<<c.n, now>> : c \in Q}
          /\ badGot' = (badGot \/ \E c \in Against : ~InGap(c, g))
          /\ gapGot' = IF \E c \in Against : InGap(c, g) THEN gapGot \cup {Sec(t)} ELSE gapGot
    /\ UNCHANGED <<now, cur, endIdx, qd, broken, gone, nac, old, ttc, chal, asked, dup,
                   honestRefused>>

\* An honest member's ticket request on an access ticket naming group g,
\* quarantined in the current epoch, answered under its TTC (a request the
\* clerk doesn't challenge changes nothing the model records).
HonestRequest(m, g) ==
    /\ m \in Honest
    /\ g \in WorkingGroups(m)
    /\ ClerkAsks(g)
    /\ clerkAns' = clerkAns \cup {<<c.n, now>> : c \in Questions(g)}
    /\ honestRefused' = (honestRefused \/ \E c \in Questions(g) : c.t = <<m, 1>>)
    /\ UNCHANGED <<now, cur, endIdx, qd, broken, gone, nac, old, ttc, chal, got, asked, dup,
                   badGot, gapGot>>

\* The TTC registrar issues TTC t for a dishonest member's NAC secret, to a
\* member holding a working NAC.
IssueTTC(t) ==
    /\ Sec(t) \in Dishonest
    /\ ttc[t] = "none"
    /\ WorkingNACs(Sec(t)) # {}
    /\ OneTTC => \A k \in {1, 2} : ttc[<<Sec(t), k>>] = "none"
    /\ ttc' = [ttc EXCEPT ![t] = "live"]
    /\ UNCHANGED <<now, cur, endIdx, qd, broken, gone, nac, old, chal, got, asked, dup,
                   clerkAns, badGot, gapGot, honestRefused>>

\* A device registrar of line l issues member m its next NAC, a fresh leaf
\* over the same NAC secret, in the line's open group.
Reissue(m, l) ==
    /\ MayReissue(m)
    /\ l \in RejoinLines(m)
    /\ IssueOK(m, l)
    /\ nac' = [nac EXCEPT ![m] = [g |-> Open(l), n |-> Cardinality(chal),
                                  from |-> IF LeafAtOnce THEN now ELSE now + 1]]
    /\ old' = [old EXCEPT ![m] = {x \in @ \cup {Cur(m)} : Works(x.g)}]
    /\ asked' = [asked EXCEPT ![m] = @ \cup {c.n : c \in DRAsks(m)}]
    /\ dup' = (dup \/ \E c \in DRAsks(m) : c.n \in asked[m])
    /\ UNCHANGED <<now, cur, endIdx, qd, broken, gone, ttc, chal, got, clerkAns, badGot,
                   gapGot, honestRefused>>

Next ==
    \/ Tick
    \/ \E l \in Lines : Fill(l) \/ EndLife(l)
    \/ \E r \in Mortal : Disappear(r)
    \/ \E t \in TTCs, g \in Groups, hw, roll \in BOOLEAN : Prove(t, g, hw, roll)
    \/ \E t, ans \in TTCs, g \in Groups : Request(t, g, ans)
    \/ \E m \in Honest, g \in Groups : HonestRequest(m, g)
    \/ \E t \in TTCs : IssueTTC(t)
    \/ \E m \in Members, l \in Lines : Reissue(m, l)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* (1) Once its fork is evidenced, every NAC the offender holds that still
\* works, outside the gap, is in a group the challenge quarantined in the
\* current epoch: it stops working at the end of the epoch, and until then
\* the clerk asks the challenge of every request on it.
OffenderExcluded ==
    \A c \in chal : \A g \in NACGroups(Sec(c.t)) :
        Works(g) => (InGap(c, g) \/ (g \in c.hit /\ qd[g] = now))

\* (1) No ticket is issued to an offender's TTC after its challenge, except
\* in the gap.
OffenderNoTickets == ~badGot

\* (1), (6) Once its challenge is proven, the offender takes no new NAC at
\* any registrar: its tickets in the gap come on a NAC it held when the
\* challenge was proven, and end when that NAC's group is revoked or its
\* lifetime ends. An action property.
GapBounded == [][\A c \in chal : nac'[Sec(c.t)] = nac[Sec(c.t)]]_vars

\* (5) A challenge reaches every member whose NAC, issued before the
\* challenge, is in the challenged group's line at or after that group,
\* a member that moved on through an intermediate group included.
LineReached ==
    \A c \in chal : \A m \in Members :
        (nac[m].n < c.n /\ Line(nac[m].g) = Line(c.g) /\ nac[m].g[2] >= c.g[2])
            => Quar(nac[m].g)

\* (2) An honest member that must take its next NAC, unless its class broke
\* with no update, finds a device registrar that issues it one.
HonestCanRejoin ==
    \A m \in Honest :
        (MustReissue(m) /\ ~Stranded(m)) => \E l \in RejoinLines(m) : IssueOK(m, l)

\* (2) The clerk never refuses an honest member's request on its answer.
HonestNeverRefused == ~honestRefused

\* (2) An honest member whose NAC group is quarantined in the current epoch
\* gets tickets on the access tickets it holds for that epoch: its group
\* still works, and its answer matches no challenge.
HonestServedInQuarantine ==
    \A m \in Honest :
        LET g == nac[m].g IN
        (qd[g] = now /\ nac[m].from <= now /\ ~Ended(g)) =>
            (Works(g) /\ ~\E c \in Questions(g) : c.t = <<m, 1>>)

\* (2) No device registrar asks a device a challenge it has answered.
AskedOnce == ~dup

\* (3) One TTC per NAC secret.
OneTTCPerSecret ==
    \A m \in Members : Cardinality({k \in {1, 2} : ttc[<<m, k>>] = "live"}) <= 1

\* (4) No device holds two working NACs.
OneWorkingNAC == \A m \in Members : Cardinality(WorkingNACs(m)) <= 1

\* (7) The clerk asks a challenge only in the epoch of its quarantine, so a
\* member's answers link its requests within that epoch only.
ClerkAsksInQuarantineEpoch ==
    \A x \in clerkAns : \E c \in chal : c.n = x[1] /\ c.d = x[2]

\* -----------------------------------------------------------------------
\* Reachability, each expected to FAIL where listed
\* -----------------------------------------------------------------------

\* (6) The gap: an offender gets tickets after its challenge, on a NAC in
\* another line than the challenged group.
NeverGapTickets == gapGot = {}

\* (6) The gap ends: an offender that got tickets in the gap holds no NAC
\* that works or will.
NeverGapEnds ==
    ~\E o \in gapGot : \A g \in NACGroups(o) : ~Works(g)

\* (2) An honest member that must take its next NAC is in a class broken
\* with no update: it can't pass a reissuance, and its tokens leave only by
\* recovery.
NeverStranded == ~\E m \in Honest : MustReissue(m) /\ Stranded(m)

=============================================================================
