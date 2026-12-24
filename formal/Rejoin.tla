------------------------------ MODULE Rejoin ------------------------------
(*
 * The rejoin in the Briolette v2 core design, which follows the hierarchy:
 * the clerk challenges a quarantined NAC group's ticket requests for the
 * rest of the epoch, and a device registrar challenges every reissuance
 * ("Group numbers on tickets", "The cascade", "Who can connect what",
 * "Exclusion follows the device", "Every wallet has a registrar" and "Only
 * a quarantined group's ticket requests carry a challenge" under Revocation
 * and gossip on the page; the answer to the clerk's challenge and the
 * challenge at reissuance among the zero-knowledge statements; A8 and A9;
 * Flows; the gap under What these sketches don't cover).
 *
 * Members are devices, each with one NAC secret, kept for good: a member is
 * its secret. Each device is in one NAC security class, the class of the
 * registrar's line it joined in (DevClass). Pseudonyms are values and
 * proofs are guards: an answer to the clerk's challenge is the answering
 * TTC's own nym_T for the evidenced ticket's key-tree root, which matches
 * the offender's exactly when the answering TTC is the evidenced ticket's;
 * a device's NAC pseudonym under the basename of the offender's
 * access-ticket request is the offender's exactly when the device holds
 * the offender's NAC secret.
 *
 * NAC groups. Two lines of NAC groups, each a device registrar's groups in
 * one NAC security class: L1, sealed by registrar r1, in class c1, and L2,
 * sealed by registrar r2, which may cease (R2Mortal), in class L2Class (c1
 * or c2). Each line is also a device family, the registrar's hardware
 * generation, identified by its schema version (Family); a NAC security
 * class spans both families when L2Class is c1. A line's groups are
 * numbered 0..MaxIdx; cur[l] is the line's open
 * group, which takes new NACs, and a group below it is closed to new NACs.
 * A line in Retires has groups that fill, the next one opening (Fill), and,
 * with Life > 0, a lifetime of Life epochs counted from the epoch its first
 * leaves are sealed in (op). The trust bundle dates each quarantined group
 * by the epoch of its quarantine, qd (0: not quarantined), and dead[g] is
 * the first epoch in which g is revoked or closed (0: neither). A NAC group
 * works while its lifetime hasn't ended and it isn't revoked or closed:
 * every service, the clerk included, takes an access ticket naming it, one
 * issued ahead included, and refuses one naming a group that doesn't work.
 *
 * Epoch updates. Every change to the trust bundle and every challenge is
 * published with an epoch update, which starts the next epoch: a regular
 * update or one rolled early (Tick), an update publishing a challenge
 * (Prove), and an update closing a ceased registrar's groups (Cease). An
 * update publishes at most one new challenge; the roll budget isn't
 * modelled.
 *
 * NACs and access tickets. A member's current NAC, nac[m], is in a NAC
 * group and works from the epoch its leaf is sealed into its group's root,
 * the next epoch to start (from). A member holds an access ticket for epoch
 * e naming its NAC's group if it requested it ahead, during an epoch its
 * leaf was sealed in and before its group's quarantine (a member's first
 * NAC holds its access tickets from before the network starts), or if its
 * leaf was sealed at e's start and its group isn't quarantined then: each
 * epoch start seals the member roots first and then that epoch's access
 * tickets, issued against them (AccessAfterSeal). A member's earlier NACs,
 * old[m], and the access tickets issued to them, keep working while their
 * groups work. A member takes its next NAC only when its NAC group is
 * quarantined, revoked or closed, or its lifetime has ended.
 *
 * Evidence (Prove). A dishonest member's batch of tickets was requested
 * under its TTC on an access ticket naming a NAC group; a fork of one of
 * its tickets is proven as a challenge naming that TTC (its nym_T for the
 * ticket's key-tree root), the NAC group its access ticket names, and,
 * through the NAC clerk, the NAC secret behind that access ticket, which
 * the request's batch statement binds to the TTC. A TTC's tickets on one
 * NAC group are one batch, and there is one challenge for each evidenced
 * batch. The update that publishes a challenge dates it by the epoch it
 * starts, d. The challenge quarantines its group for epoch d if the group
 * works then and isn't already quarantined; with SoftEpoch the group is
 * revoked at the end of d, and without it at once, by that update.
 * Evidence on a group already quarantined, revoked or closed, or past the
 * end of its lifetime, quarantines nothing more; its challenge is kept by
 * the device registrars all the same. A quarantined or revoked open group
 * is replaced by the next one. The clerk may judge a fork under a hardware
 * schema (for classes in HWClasses) a hardware failure (hw): the forking
 * ticket's schema version, its device family (Family, a hardware
 * generation within the class), is marked unendorsed, and the clerk
 * challenges every ticket request whose access ticket names a NAC group of
 * that family in epoch d; only the challenge's own group is quarantined. A
 * second double spend from the same family, by an offender other than the
 * first failure's (SecondOffender), revokes every NAC group of the family
 * at once, by the update that publishes it, and its devices come back with
 * a fresh NAC issued on an attestation of the update that repairs the
 * break, which exists for the families in Repairable only; where no update
 * repairs it, the family's holders recover their value through a recovery
 * wallet or seed phrase. A NAC security class may span both families, and a
 * failure in one leaves the other untouched (HWScope "family"; "class" is
 * the withdrawn rule that reached the whole class). Group numbers and the
 * bitfield, and the family's revoked numbers, are GroupClear.tla's.
 *
 * The clerk. The value clerk issues tickets to a TTC on an access ticket
 * issued to a NAC over the NAC secret the TTC is bound to (the batch
 * statement), the group working. It challenges a request whose access
 * ticket names a group quarantined in the current epoch with the challenge
 * that quarantined it, and, in the epoch of a hardware failure's
 * challenge, a request naming a group of that device family with that challenge:
 * the request carries the answering TTC's nym_T for each evidenced
 * ticket's key-tree root (AnswerProved: the batch statement proves it from
 * the TTC secret the request is made under), and the clerk gives no
 * tickets on a match. A member outside them is never asked.
 *
 * Device registrars (Reissue). A member takes its next NAC, a fresh leaf
 * over the same NAC secret, in the open group of a line of its own class:
 * from its own registrar while that registrar exists, and, once its
 * registrar has ceased and the operator has closed its NAC groups, from
 * another registrar of its class, which records it as its device. A
 * registrar records each device's latest NAC and keys its rules on that
 * record: at a reissuance it asks the device, for every challenge proven
 * dated no earlier than the epoch the device's current NAC leaf was sealed
 * in, on any NAC group, to prove that its NAC pseudonym under the basename
 * of the offender's access-ticket request isn't the offender's (device
 * registrars keep every proven challenge). A registration at another
 * registrar over the device's existing NAC secret, which that registrar has
 * no record of, is keyed on the leaf the device shows, its latest (a
 * dishonest device may show an earlier one it holds, which only adds
 * challenges), and asks the same, every challenge dated no earlier than
 * the epoch that leaf was sealed in (Registration "sealed"). A registrar
 * issues the NAC only on that proof and, after every NAC group of the
 * device's class was revoked, only if an update repairs the break. A TTC
 * is bound to its NAC secret, the TTC registrar issuing one TTC per NAC
 * secret (OneTTC), so it works with every NAC over that secret; the TTC
 * registrar only issues TTCs. Only the dishonest members' tickets are
 * recorded: an honest member never forks.
 *
 * Proven challenges. A member checks a challenge's proof before it
 * answers, at the clerk and at the device registrar (ChecksProof). A
 * dishonest clerk or NAC clerk may name an honest member's ticket in a
 * challenge with no fork behind it (FakeChallenge, at most one): an honest
 * member that checks the proof never answers it, and a registrar keeps
 * only proven challenges. Decision 117 adds a second, independent gate: the
 * NAC clerk's pseudonym hand-off to a registrar is recorded in the log bound
 * to its fork, so an auditor rejects any identification not backed by a logged
 * fork (AuditLog), even where a member fails to check the proof.
 *
 * The adversary, the members in Dishonest (an offender and an accomplice),
 * may: fork any ticket it holds at any time, after an earlier rejoin
 * included; withhold or delay any step; ask for a second TTC for one NAC
 * secret; ask a registrar for its next NAC early, showing any leaf it
 * holds; use any access ticket it holds, those issued ahead included; and
 * answer the clerk's challenge with any of its TTCs' nym_T, so relay an
 * answer for another.
 *
 * Rule switches (the draft's rule first): ClerkChallenges TRUE, or FALSE
 * (the clerk asks nothing); FamilyChallenge TRUE, or FALSE (after a
 * hardware failure the clerk asks only the quarantined group's requests,
 * not the device family's); FamilyRevoke TRUE, or FALSE (a second double
 * spend from an unendorsed family revokes only its own group); HWScope
 * "family", or "class" (a hardware failure and its escalation reach the
 * whole NAC security class, the withdrawn rule); SecondOffender TRUE, or
 * FALSE (the escalation fires on any further double spend from the family,
 * the first failure's own offender included); Repeats FALSE, or TRUE
 * (evidence against a batch already named raises a further challenge);
 * DRScope
 * "all", or "current" (a device registrar asks only the challenges on the
 * device's current NAC group); DRSince "sealed", or "issued" (the
 * challenges dated no earlier than the epoch before the device's current
 * leaf was sealed in, the epoch it was issued in) or "after" (dated after
 * the epoch it was sealed in); Registration "sealed", or "lifetime" (a
 * registration at another registrar asks the challenges dated within one
 * NAC lifetime before it); ReissueWhen
 * "rule", or "any" (a device registrar issues a dishonest device its next
 * NAC at any time); OwnRegistrar TRUE, or FALSE (another registrar of its
 * class takes a dishonest device while its own exists, keying on the leaf
 * it shows); KeyOnRecord TRUE, or FALSE (a registrar keys its rules on the
 * leaf the device shows); CloseOnCease TRUE, or FALSE (the operator doesn't
 * close a ceased registrar's groups, and its devices register elsewhere);
 * AnswerProved TRUE, or FALSE (the clerk takes the nym_T a request shows);
 * OneTTC TRUE, or FALSE (the TTC registrar issues a second TTC for one NAC
 * secret); AheadChecked TRUE, or FALSE (services take an access ticket
 * issued ahead that names a revoked group); LeafAtOnce FALSE, or TRUE (a
 * fresh NAC works in the epoch it is issued); AccessAfterSeal TRUE, or
 * FALSE (access tickets for an epoch are issued only to NACs whose leaves
 * were sealed before it starts); ChecksProof TRUE, or FALSE (a member
 * answers a challenge without checking its proof). SoftEpoch is the
 * operator's policy, either value the draft's.
 *
 * Not modelled: the cryptography; group numbers, the bitfield and a
 * bystander's clearance (GroupClear.tla); the roll budget; the overlap of
 * consecutive epochs and the epochs of single tickets; the TTC form of the
 * challenge on every request; the device's attestation, beyond the
 * repairing update; when the operator lifts an unendorsed mark; the device
 * registrar's out-of-band path; a registration with a fresh secret, which
 * gets a fresh TTC and is the device registrar's responsibility; a member
 * changing class or family; recovery, beyond an honest member that recovers
 * its value through a recovery wallet or seed phrase when it has no next
 * NAC.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Members,         \* Devices, each with its own NAC secret
    Dishonest,       \* The adversary's members: an offender and an accomplice
    StartL2,         \* Members whose first NAC is in line L2's group 0; the others start in L1's
    L2Class,         \* Line L2's NAC security class, "c1" or "c2"; L1's is "c1"
    R2Mortal,        \* Whether registrar r2 may cease
    Retires,         \* Lines whose open group may fill, and whose groups have a lifetime
    Life,            \* A retiring line's NAC group lifetime in epochs (0: unbounded)
    HWClasses,       \* Classes whose tickets may be under a hardware schema
    Repairable,      \* Device families for which an update repairs a hardware break
    MaxIdx,          \* Groups per line: 0..MaxIdx (a bound, so also on the evidence the model proves)
    MaxTime,         \* Bound on epochs
    MaxProofs,       \* Bound on challenges
    SoftEpoch,       \* Whether a quarantined group keeps the rest of its epoch (the operator's policy)
    ClerkChallenges, \* Whether the clerk challenges requests naming a group quarantined in the current epoch
    FamilyChallenge, \* Whether, after a hardware failure, the clerk challenges the device family's requests in its epoch
    FamilyRevoke,    \* Whether a second double spend from an unendorsed family revokes all its NAC groups
    HWScope,         \* "family" or "class": the scope a hardware failure and its escalation reach
    SecondOffender,  \* Whether the escalation needs a second double spend by an offender other than the first
    Repeats,         \* Whether evidence against a batch already named raises a further challenge
    DRScope,         \* "all" or "current": which challenges a device registrar asks
    DRSince,         \* "sealed", "issued" or "after": from which date a device registrar asks them
    Registration,    \* "sealed" or "lifetime": what a registration at another registrar asks
    ReissueWhen,     \* "rule" or "any": when a device registrar issues a dishonest device its next NAC
    OwnRegistrar,    \* Whether a device registers only at its own registrar while it exists
    KeyOnRecord,     \* Whether a registrar keys its rules on its record of the device's latest NAC
    CloseOnCease,    \* Whether the operator closes a ceased registrar's NAC groups
    AnswerProved,    \* Whether the clerk checks that an answer is the requesting TTC's own nym_T
    OneTTC,          \* Whether the TTC registrar issues one TTC per NAC secret
    AheadChecked,    \* Whether services refuse an access ticket issued ahead that names a revoked group
    LeafAtOnce,      \* Whether a fresh NAC works in the epoch it is issued, not from the next
    AccessAfterSeal, \* Whether a freshly sealed leaf gets its access tickets for the epoch it is sealed at
    FakeChallenge,   \* Whether a dishonest clerk or NAC clerk may issue an unproven challenge
    ChecksProof,     \* Whether a member checks a challenge's proof before it answers
    AuditLog         \* (D117) Whether the NAC clerk's pseudonym hand-off is logged bound to its fork, so an auditor rejects any identification not backed by a logged fork

ASSUME Dishonest \subseteq Members /\ StartL2 \subseteq Members
ASSUME L2Class \in {"c1", "c2"}
ASSUME HWClasses \subseteq {"c1", "c2"} /\ Repairable \subseteq {"L1", "L2"}
ASSUME HWScope \in {"family", "class"}
ASSUME Retires \subseteq {"L1", "L2"} /\ Life \in Nat
ASSUME DRScope \in {"all", "current"}
ASSUME DRSince \in {"sealed", "issued", "after"}
ASSUME Registration \in {"sealed", "lifetime"}
ASSUME ReissueWhen \in {"rule", "any"}

Honest == Members \ Dishonest
Lines == {"L1", "L2"}
LineReg(l) == IF l = "L1" THEN "r1" ELSE "r2"
LineClass(l) == IF l = "L1" THEN "c1" ELSE L2Class
Mortal == IF R2Mortal THEN {"r2"} ELSE {}
Groups == Lines \X (0..MaxIdx)
Line(g) == g[1]
Class(g) == LineClass(g[1])
\* A device family: a hardware generation that shares a vulnerability,
\* identified by its schema version. The model names a family by its line,
\* each registrar's groups being one hardware generation; a NAC security
\* class spans both families when L2Class = "c1".
Family(g) == Line(g)
\* A device's class: the class of the line it joined in.
DevClass(m) == IF m \in StartL2 THEN L2Class ELSE "c1"
\* A TTC, <<m, k>>: the k-th TTC the TTC registrar issued for member m's NAC
\* secret. Sec(t) is that secret. Honest members hold their first only.
TTCs == Members \X {1, 2}
Sec(t) == t[1]
\* Whether line l's groups have a lifetime.
Lives(l) == l \in Retires /\ Life > 0

VARIABLES
    now,           \* The network's epoch, from 1
    cur,           \* cur[l]: index of line l's open group
    op,            \* op[g]: the first epoch in which g's leaves can be sealed; 0 if g hasn't opened
    qd,            \* qd[g]: epoch of g's quarantine in the trust bundle; 0 if not quarantined
    dead,          \* dead[g]: the first epoch in which g is revoked or closed; 0 if neither
    unendorsed,    \* Classes whose hardware is marked unendorsed after a hardware failure
    crv,           \* <<c, d>>: every NAC group of class c was revoked by the update starting d
    gone,          \* Device registrars that have ceased
    nac,           \* nac[m]: member m's current NAC [g, from]: its group, and the epoch it works from
    reg,           \* reg[m]: the device registrar that holds m's record
    old,           \* old[m]: m's earlier NACs [g, from] whose groups still work
    ttc,           \* ttc[t]: "live" or "none"
    chal,          \* Proven challenges [t, g, n, d, hw, hit]: the evidenced ticket's TTC, the NAC
                   \* group its access ticket names, the challenge's sequence number, the epoch
                   \* of the update that published it, whether the clerk judged a hardware
                   \* failure, and the groups it quarantined
    got,           \* <<t, g>>: a batch of tickets issued to dishonest TTC t on an access ticket
                   \* naming group g
    asked,         \* asked[m]: sequence numbers of the challenges device registrars asked m
    dup,           \* Whether a device registrar asked a device a challenge it had answered
    clerkAns,      \* <<n, e>>: the clerk asked challenge n of a request in epoch e
    badGot,        \* Whether an offender got tickets after its challenge, outside the gap
    gapGot,        \* Offenders that got tickets after their challenge, in the gap
    honestRefused, \* Whether the clerk refused an honest member's request on its answer
    fake           \* Honest members an unproven challenge names

vars == <<now, cur, op, qd, dead, unendorsed, crv, gone, nac, reg, old, ttc, chal, got,
          asked, dup, clerkAns, badGot, gapGot, honestRefused, fake>>

Open(l) == <<l, cur[l]>>
\* Group g's lifetime has ended by epoch e.
EndedAt(g, e) == Lives(Line(g)) /\ e >= op[g] + Life
Ended(g) == EndedAt(g, now)
Quar(g) == qd[g] # 0

\* Group g works in epoch e, under revocation and closing epochs dv.
WorksIn(g, e, dv) ==
    /\ ~EndedAt(g, e)
    /\ AheadChecked => (dv[g] = 0 \/ e < dv[g])
Works(g) == WorksIn(g, now, dead)

\* Member m's earlier NACs that still work in epoch e, under dv.
Prune(e, dv) == [m \in Members |-> {x \in old[m] : WorksIn(x.g, e, dv)}]

\* The NACs member m holds that work in the current epoch.
WorkingNACs(m) == {x \in old[m] \cup {nac[m]} : x.from <= now /\ Works(x.g)}
\* The groups of member m's current NAC and of its earlier NACs that still work.
NACGroups(m) == {x.g : x \in old[m]} \cup {nac[m].g}
\* Member m's device family: the family of the line it is in now.
DevFamily(m) == Family(nac[m].g)

\* NAC x holds an access ticket for epoch e: requested ahead during the
\* epoch its leaf was sealed in (a first NAC's before the network starts),
\* before its group's quarantine, or issued at e's start, right after its
\* leaf was sealed then, if its group isn't quarantined at e.
AccessIssued(x, e) ==
    /\ x.from <= e
    /\ \/ (x.from < e \/ x.from = 1) /\ (qd[x.g] = 0 \/ qd[x.g] > x.from)
       \/ AccessAfterSeal /\ x.from = e /\ (qd[x.g] = 0 \/ qd[x.g] > e)
\* ... and a service takes it in e.
AccessFor(x, e) == AccessIssued(x, e) /\ WorksIn(x.g, e, dead)
\* The groups member m holds an access ticket for, taken in the current epoch.
AccessGroups(m) == {x.g : x \in {y \in old[m] \cup {nac[m]} : AccessFor(y, now)}}

\* Every NAC group of device family fm was revoked, and no update repairs
\* the break.
Unrepaired(fm) == (\E p \in crv : p[1] = fm) /\ fm \notin Repairable
\* Member m's registrar has ceased and no registrar serves its class.
Orphaned(m) ==
    /\ reg[m] \in gone
    /\ ~\E l \in Lines : LineReg(l) \notin gone /\ LineClass(l) = DevClass(m)
\* A member whose family's break no update repairs, or whose registrar is
\* gone with no other for its class, recovers its value through a recovery
\* wallet or seed phrase.
Stranded(m) == Unrepaired(DevFamily(m)) \/ Orphaned(m)

\* The rule: a device takes its next NAC only when the group of its NAC x
\* is quarantined, revoked or closed, or its lifetime has ended, or the
\* registrar that sealed it has ceased.
MustAt(x) ==
    Quar(x.g) \/ dead[x.g] # 0 \/ Ended(x.g) \/ LineReg(Line(x.g)) \in gone
MustReissue(m) == MustAt(nac[m])

\* The lines member m may take its next NAC in: its own registrar's while
\* that registrar exists, and another registrar's of its class once its
\* own has ceased (and its groups are closed, under CloseOnCease); under
\* OwnRegistrar FALSE a dishonest member may go to any registrar of its
\* class.
RegLines(m) ==
    {l \in Lines :
        /\ LineReg(l) \notin gone
        /\ LineClass(l) = DevClass(m)
        /\ \/ LineReg(l) = reg[m]
           \/ reg[m] \in gone
           \/ ~OwnRegistrar /\ m \in Dishonest}

\* Challenge c is asked at a reissuance keyed on NAC x: dated no earlier
\* than the epoch x's leaf was sealed in ("sealed"), than the epoch before
\* ("issued"), or dated after it ("after").
Since(c, x) ==
    CASE DRSince = "sealed" -> c.d >= x.from
      [] DRSince = "issued" -> c.d >= x.from - 1
      [] DRSince = "after"  -> c.d > x.from
\* Challenge c is dated within one NAC lifetime before the current epoch,
\* for a device showing NAC x.
InWindow(c, x) == ~Lives(Line(x.g)) \/ c.d >= now - Life
\* The proven challenges a registrar asks a device, keyed on NAC x, at a
\* reissuance at its own registrar (own) or a registration at another: the
\* same at both ("sealed"), or at a registration those within one NAC
\* lifetime ("lifetime").
Asks(x, own) ==
    IF own \/ Registration = "sealed"
    THEN {c \in chal : Since(c, x) /\ (DRScope = "all" \/ c.g = x.g)}
    ELSE {c \in chal : InWindow(c, x)}
\* Member m answers an unproven challenge naming it.
FakeAsked(m) == m \in fake /\ ~ChecksProof /\ ~AuditLog
\* A registrar issues member m a NAC on its answers to the challenges A.
IssueOK(m, A) ==
    /\ ~Unrepaired(DevFamily(m))
    /\ ~\E c \in A : Sec(c.t) = m
    /\ ~FakeAsked(m)
\* Line l's open group still works when a leaf issued in the current epoch
\* is sealed.
OpenFresh(l) == ~EndedAt(Open(l), now + 1) /\ dead[Open(l)] = 0

\* The scope a hardware failure reaches from its challenge's group: the
\* device family, or the whole NAC security class under HWScope "class".
HWInScope(g, cg) == IF HWScope = "class" THEN Class(g) = Class(cg)
                                         ELSE Family(g) = Family(cg)

\* The challenges the clerk asks of a request on an access ticket naming
\* group g: the one that quarantined g, in its quarantine epoch, and a
\* hardware failure's of every group of its device family, in its epoch.
Questions(g) ==
    IF ~ClerkChallenges \/ ~Works(g) THEN {}
    ELSE {c \in chal : \/ g \in c.hit /\ qd[g] = now
                       \/ FamilyChallenge /\ c.hw /\ c.d = now /\ HWInScope(g, c.g)}

\* The gap the page states: a NAC group other than challenge c's group,
\* and, for a hardware failure, outside its device family in the epoch it
\* was published.
InGap(c, g) == g # c.g /\ ~(c.hw /\ HWInScope(g, c.g) /\ now = c.d)

Init ==
    /\ now = 1
    /\ cur = [l \in Lines |-> 0]
    /\ op = [g \in Groups |-> IF g[2] = 0 THEN 1 ELSE 0]
    /\ qd = [g \in Groups |-> 0]
    /\ dead = [g \in Groups |-> 0]
    /\ unendorsed = {}
    /\ crv = {}
    /\ gone = {}
    /\ nac = [m \in Members |->
                [g |-> IF m \in StartL2 THEN <<"L2", 0>> ELSE <<"L1", 0>>, from |-> 1]]
    /\ reg = [m \in Members |-> IF m \in StartL2 THEN "r2" ELSE "r1"]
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
    /\ fake = {}

\* The next epoch, at an update that publishes no challenge.
Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ old' = Prune(now + 1, dead)
    /\ UNCHANGED <<cur, op, qd, dead, unendorsed, crv, gone, nac, reg, ttc, chal, got,
                   asked, dup, clerkAns, badGot, gapGot, honestRefused, fake>>

\* Line l's open group fills and stops taking members; the next one opens.
Fill(l) ==
    /\ l \in Retires
    /\ LineReg(l) \notin gone
    /\ cur[l] < MaxIdx
    /\ cur' = [cur EXCEPT ![l] = @ + 1]
    /\ op' = [op EXCEPT ![<<l, cur[l] + 1>>] = now + 1]
    /\ UNCHANGED <<now, qd, dead, unendorsed, crv, gone, nac, reg, old, ttc, chal, got,
                   asked, dup, clerkAns, badGot, gapGot, honestRefused, fake>>

\* Device registrar r ceases; the update that starts the next epoch closes
\* its NAC groups (under CloseOnCease).
Cease(r) ==
    /\ r \in Mortal \ gone
    /\ now < MaxTime
    /\ LET d == now + 1
           dv == [h \in Groups |->
                    IF CloseOnCease /\ LineReg(Line(h)) = r /\ (dead[h] = 0 \/ dead[h] > d)
                    THEN d ELSE dead[h]]
       IN /\ gone' = gone \cup {r}
          /\ dead' = dv
          /\ now' = d
          /\ old' = Prune(d, dv)
    /\ UNCHANGED <<cur, op, qd, unendorsed, crv, nac, reg, ttc, chal, got, asked, dup,
                   clerkAns, badGot, gapGot, honestRefused, fake>>

\* Evidence of a fork of a ticket of batch <<t, g>>, the clerk judging it a
\* hardware failure if hw, published by the update that starts the next
\* epoch.
Prove(t, g, hw) ==
    /\ <<t, g>> \in got
    /\ ~Repeats => ~\E c \in chal : c.t = t /\ c.g = g
    /\ Cardinality(chal) < MaxProofs
    /\ now < MaxTime
    /\ hw => Class(g) \in HWClasses
    /\ LET d == now + 1
           fam == Family(g)
           \* The hardware-failure offenders in g's scope (its device family,
           \* or its class under HWScope "class").
           ScopeOffenders == {Sec(c.t) : c \in {cc \in chal :
                                cc.hw /\ HWInScope(g, cc.g)}}
           \* g's scope holds a hardware failure the clerk judged.
           ScopeUnendorsed == \E fm \in unendorsed : HWInScope(g, <<fm, 0>>)
           \* A second double spend from the same device family, by an
           \* offender other than the first failure's: it escalates.
           further == FamilyRevoke /\ ScopeUnendorsed
                      /\ (SecondOffender => Sec(t) \notin ScopeOffenders)
           \* The group quarantined: g, if it works at d and isn't quarantined,
           \* unless the escalation revokes its device family.
           Q == IF qd[g] = 0 /\ dead[g] = 0 /\ ~EndedAt(g, d) /\ ~further THEN {g} ELSE {}
           \* Every NAC group of the device family, on an escalation, or of
           \* the whole class under HWScope "class".
           CG == IF further THEN {h \in Groups : HWInScope(h, g) /\ h[2] <= cur[Line(h)]} ELSE {}
           \* The device families the escalation revokes in full.
           RF == {Family(h) : h \in CG}
           dv == [h \in Groups |->
                    IF h \in CG /\ (dead[h] = 0 \/ dead[h] > d) THEN d
                    ELSE IF h \in Q THEN (IF SoftEpoch THEN d + 1 ELSE d)
                    ELSE dead[h]]
           Moved == {k \in Lines : Open(k) \in Q \cup CG /\ LineReg(k) \notin gone}
       IN /\ \A k \in Moved : cur[k] < MaxIdx
          /\ qd' = [h \in Groups |-> IF h \in Q THEN d ELSE qd[h]]
          /\ dead' = dv
          /\ cur' = [k \in Lines |-> IF k \in Moved THEN cur[k] + 1 ELSE cur[k]]
          /\ op' = [h \in Groups |->
                      IF \E k \in Moved : h = <<k, cur[k] + 1>> THEN d + 1 ELSE op[h]]
          /\ chal' = chal \cup {[t |-> t, g |-> g, n |-> Cardinality(chal) + 1, d |-> d,
                                 hw |-> hw, hit |-> Q]}
          /\ unendorsed' = IF hw THEN unendorsed \cup {fam} ELSE unendorsed
          /\ crv' = crv \cup {<<f, d>> : f \in RF}
          /\ now' = d
          /\ old' = Prune(d, dv)
    /\ UNCHANGED <<gone, nac, reg, ttc, got, asked, dup, clerkAns, badGot, gapGot,
                   honestRefused, fake>>

\* A dishonest clerk or NAC clerk names honest member m's ticket and secret
\* in a challenge with no fork behind it.
Fake(m) ==
    /\ FakeChallenge
    /\ m \in Honest
    /\ fake = {}
    /\ fake' = {m}
    /\ UNCHANGED <<now, cur, op, qd, dead, unendorsed, crv, gone, nac, reg, old, ttc, chal,
                   got, asked, dup, clerkAns, badGot, gapGot, honestRefused>>

\* The value clerk issues a batch of tickets to dishonest TTC t on an access
\* ticket naming group g, the request showing TTC ans's nym_T as its answer.
Request(t, g, ans) ==
    /\ Sec(t) \in Dishonest
    /\ ttc[t] = "live"
    /\ g \in AccessGroups(Sec(t))
    /\ Sec(ans) \in Dishonest /\ ttc[ans] = "live"
    /\ (AnswerProved \/ Questions(g) = {}) => ans = t
    /\ LET Q == Questions(g)
           Against == {c \in chal : Sec(c.t) = Sec(t)}
       IN /\ ~\E c \in Q : c.t = ans
          /\ got' = got \cup {<<t, g>>}
          /\ clerkAns' = clerkAns \cup {<<c.n, now>> : c \in Q}
          /\ badGot' = (badGot \/ \E c \in Against : ~InGap(c, g))
          /\ gapGot' = IF \E c \in Against : InGap(c, g) THEN gapGot \cup {Sec(t)} ELSE gapGot
    /\ UNCHANGED <<now, cur, op, qd, dead, unendorsed, crv, gone, nac, reg, old, ttc, chal,
                   asked, dup, honestRefused, fake>>

\* An honest member's ticket request on an access ticket naming group g that
\* the clerk challenges, answered under its TTC (a request the clerk doesn't
\* challenge changes nothing the model records); it answers an unproven
\* challenge only if it doesn't check the proof.
HonestRequest(m, g) ==
    /\ m \in Honest
    /\ g \in AccessGroups(m)
    /\ Questions(g) # {} \/ FakeAsked(m)
    /\ clerkAns' = clerkAns \cup {<<c.n, now>> : c \in Questions(g)}
    /\ honestRefused' = (honestRefused \/ FakeAsked(m) \/ \E c \in Questions(g) : c.t = <<m, 1>>)
    /\ UNCHANGED <<now, cur, op, qd, dead, unendorsed, crv, gone, nac, reg, old, ttc, chal,
                   got, asked, dup, badGot, gapGot, fake>>

\* The TTC registrar issues TTC t for a dishonest member's NAC secret, to a
\* member holding a working NAC.
IssueTTC(t) ==
    /\ Sec(t) \in Dishonest
    /\ ttc[t] = "none"
    /\ WorkingNACs(Sec(t)) # {}
    /\ OneTTC => \A k \in {1, 2} : ttc[<<Sec(t), k>>] = "none"
    /\ ttc' = [ttc EXCEPT ![t] = "live"]
    /\ UNCHANGED <<now, cur, op, qd, dead, unendorsed, crv, gone, nac, reg, old, chal, got,
                   asked, dup, clerkAns, badGot, gapGot, honestRefused, fake>>

\* A device registrar of line l issues member m its next NAC, a fresh leaf
\* over the same NAC secret, in the line's open group, the device showing
\* NAC x: its own registrar keys its rules on its record of m's latest NAC
\* (under KeyOnRecord), another on the leaf shown.
Reissue(m, l, x) ==
    /\ x \in old[m] \cup {nac[m]}
    /\ m \in Honest => x = nac[m]
    /\ l \in RegLines(m)
    /\ LET own == LineReg(l) = reg[m]
           key == IF own /\ KeyOnRecord THEN nac[m] ELSE x
           A == Asks(key, own)
       IN /\ (own /\ KeyOnRecord) => x = nac[m]
          /\ (m \in Honest \/ ReissueWhen = "rule") => MustAt(key)
          /\ IssueOK(m, A)
          /\ OpenFresh(l)
          /\ nac' = [nac EXCEPT ![m] = [g |-> Open(l),
                                        from |-> IF LeafAtOnce THEN now ELSE now + 1]]
          /\ reg' = [reg EXCEPT ![m] = LineReg(l)]
          /\ old' = [old EXCEPT ![m] = {y \in @ \cup {nac[m]} : Works(y.g)}]
          /\ asked' = [asked EXCEPT ![m] = @ \cup {c.n : c \in A}]
          /\ dup' = (dup \/ \E c \in A : c.n \in asked[m])
    /\ UNCHANGED <<now, cur, op, qd, dead, unendorsed, crv, gone, ttc, chal, got, clerkAns,
                   badGot, gapGot, honestRefused, fake>>

Next ==
    \/ Tick
    \/ \E l \in Lines : Fill(l)
    \/ \E r \in Mortal : Cease(r)
    \/ \E t \in TTCs, g \in Groups, hw \in BOOLEAN : Prove(t, g, hw)
    \/ \E m \in Honest : Fake(m)
    \/ \E t, ans \in TTCs, g \in Groups : Request(t, g, ans)
    \/ \E m \in Honest, g \in Groups : HonestRequest(m, g)
    \/ \E t \in TTCs : IssueTTC(t)
    \/ \E m \in Members, l \in Lines : \E x \in old[m] \cup {nac[m]} : Reissue(m, l, x)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* (1) Once its fork is evidenced, every NAC group the offender holds a NAC
\* in that still works, outside the gap, is one whose requests the clerk
\* challenges with it in the current epoch: the group the challenge
\* quarantined, until it is revoked, or, after a hardware failure, a group
\* of its device family, in the challenge's epoch.
OffenderExcluded ==
    \A c \in chal : \A g \in NACGroups(Sec(c.t)) :
        Works(g) => (InGap(c, g) \/ c \in Questions(g))

\* (1) No ticket is issued to an offender's TTC after its challenge, except
\* in the gap.
OffenderNoTickets == ~badGot

\* (1), (6) Once its challenge is proven, the offender takes no new NAC at
\* any registrar: its tickets in the gap come on a NAC it held when the
\* challenge was published, and end when that NAC's group is quarantined,
\* revoked or closed, or its lifetime ends, at the latest. An action
\* property.
GapBounded == [][\A c \in chal : nac'[Sec(c.t)] = nac[Sec(c.t)]]_vars

\* (2) An honest member that must take its next NAC, unless it must recover
\* (its device family's groups all revoked with no update, or its registrar
\* gone with none other for its class), finds a device registrar that would
\* issue it one, given an open group.
HonestCanRejoin ==
    \A m \in Honest :
        (MustReissue(m) /\ ~Stranded(m)) =>
            \E l \in RegLines(m) : IssueOK(m, Asks(nac[m], LineReg(l) = reg[m]))

\* (2) The clerk never refuses an honest member's request on its answer.
HonestNeverRefused == ~honestRefused

\* (2) An honest member holding an access ticket for its NAC group's
\* quarantine epoch gets tickets on it: its group still works, and its
\* answer matches no challenge.
HonestServedInQuarantine ==
    \A m \in Honest : \A x \in old[m] \cup {nac[m]} :
        (qd[x.g] = now /\ AccessIssued(x, now)) =>
            (Works(x.g) /\ ~\E c \in Questions(x.g) : Sec(c.t) = m)

\* (2) An honest member whose current NAC works, and whose group isn't
\* quarantined, holds an access ticket for the current epoch, also in the
\* epoch its fresh leaf is sealed at.
HonestServedAfterRejoin ==
    \A m \in Honest :
        (~MustReissue(m) /\ nac[m].from <= now) => AccessFor(nac[m], now)

\* (2) No device registrar asks a device a challenge it has answered, at a
\* reissuance or at a registration at another registrar.
AskedOnce == ~dup

\* (3) One TTC per NAC secret.
OneTTCPerSecret ==
    \A m \in Members : Cardinality({k \in {1, 2} : ttc[<<m, k>>] = "live"}) <= 1

\* (4) No device holds two working NACs.
OneWorkingNAC == \A m \in Members : Cardinality(WorkingNACs(m)) <= 1

\* (4) Every device's NAC is in a group of its own class.
NACInClass == \A m \in Members : Class(nac[m].g) = DevClass(m)

\* (7) The clerk asks a challenge only in the epoch of its publication, so
\* a member's answers link its requests within that epoch only.
ClerkAsksInQuarantineEpoch ==
    \A x \in clerkAns : \E c \in chal : c.n = x[1] /\ c.d = x[2]

\* (8) After a hardware failure the clerk judged and a second double spend
\* by another offender of the same device family, no device of that family
\* holds a working NAC sealed before the update that published the second.
FamilyFixed ==
    \A c1, c2 \in chal :
        (/\ c1.hw /\ c1.n < c2.n /\ Family(c1.g) = Family(c2.g)
         /\ Sec(c1.t) # Sec(c2.t)) =>
            \A m \in Members :
                DevFamily(m) = Family(c1.g) => \A x \in WorkingNACs(m) : x.from > c2.d

\* (8) Every NAC group of a device family is revoked only on a second double
\* spend by an offender other than the hardware failure's, from another
\* batch of the same family.
FamilyRevokedOnTwoOffenders ==
    \A p \in crv : \E c1, c2 \in chal :
        /\ c1.hw /\ c1.n < c2.n /\ c2.d = p[2]
        /\ Family(c1.g) = p[1] /\ Family(c2.g) = p[1]
        /\ Sec(c1.t) # Sec(c2.t)

\* (8) The escalation revokes a device family's groups only if that family
\* had a hardware failure of its own: a failure in one family never revokes
\* another family of the same NAC security class.
FailureStaysInFamily ==
    \A p \in crv : \E c \in chal : c.hw /\ Family(c.g) = p[1]

\* (Decision 117) No device is identified as an offender without a logged,
\* published, fork-backed challenge. A challenge in chal is an opening the NAC
\* clerk recorded in the log bound to its fork, created only by a real fork
\* (Prove); a fake challenge (Fake) carries no fork and is never logged, so an
\* auditor rejects any identification it would drive (AuditLog), independently
\* of whether the member checked the proof (ChecksProof). Hence no honest
\* member is refused as an offender, and every family revocation is grounded in
\* a logged fork-backed challenge. Fails when neither gate holds (RejoinUnproven:
\* the member doesn't check and the opening isn't audited); the audit gate alone
\* suffices (RejoinAuditOnly: the member doesn't check but the opening is).
IdentifiedByLoggedFork ==
    /\ ~honestRefused
    /\ \A p \in crv : \E c \in chal : c.hw /\ Family(c.g) = p[1]

\* -----------------------------------------------------------------------
\* Reachability, each expected to FAIL where listed
\* -----------------------------------------------------------------------

\* (6) The gap: an offender gets tickets after its challenge, on a NAC in
\* another group than the challenged one.
NeverGapTickets == gapGot = {}

\* (6) The gap ends: an offender that got tickets in the gap holds no NAC
\* that works.
NeverGapEnds ==
    ~\E o \in gapGot : \A g \in NACGroups(o) : ~Works(g)

\* (2) An honest member that must take its next NAC is in a device family
\* whose groups were all revoked with no update that repairs the break: it
\* recovers its value through a recovery wallet or seed phrase.
NeverStranded == ~\E m \in Honest : MustReissue(m) /\ Unrepaired(DevFamily(m))

\* (2) An honest member that must take its next NAC has lost its registrar,
\* and no registrar serves its class: it recovers its value through a
\* recovery wallet or seed phrase.
NeverOrphaned == ~\E m \in Honest : MustReissue(m) /\ Orphaned(m)

=============================================================================
