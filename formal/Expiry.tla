------------------------------ MODULE Expiry ------------------------------
(*
 * Ticket expiry, leftovers and recovery in the Briolette v2 core design.
 *
 * Tokens are bound to one ticket. Its expiry ends receiving; before it, the
 * holder pays tokens on, each under the key its point selects. An entry is
 * dated by its seen root, which may lag by up to Stale epochs, so a payment
 * dated by Expiry may be made until Expiry + Stale. After expiry, the
 * ticket's transfer keys still sign, but only to the swap service. A payee
 * that syncs does so within Sync epochs of being paid; one that doesn't may
 * still sync late, or never. The tokenmap records an entry unless the token
 * already has a recorded entry from that point.
 *
 * One deadline: a token's value lasts until its redemption period ends,
 * RedeemEnd; after it the token is worthless. Until then, a token left on
 * the expired ticket stays movable to the swap service, as the first entry
 * from its point, by the holder (Leftover), by a recovery wallet (Recover),
 * or by a payee whose entry was dated before expiry and reaches the log
 * late (Record). There is no ticket close.
 *
 * Ways a token leaves the ticket:
 *   Spend     a payment dated by expiry, under the token's transfer key.
 *   Leftover  a move to the swap service after expiry, under the same key.
 *   Recover   a recovery wallet the ticket names moves a token to the swap
 *             service with a fresh recovery ticket, from the token's
 *             soft-expiry deadline: any token of a lost device's ticket, or,
 *             for a holder that isn't lost, a token stranded on a key that
 *             already signed for another token (Stranded), by the holder's
 *             own recovery wallet, which has the holder's record. A schema's
 *             recovery rule governs only the recovery after a loss of tokens
 *             whose tags name the schema (Tagged: the ticket's tokens carry
 *             its schema's tag): those move after a loss only if the schema
 *             allows recovery (SchemaRecovery). Every other token, even on a
 *             schema ticket, recovers after a loss like any token, and a
 *             stranded token always leaves by the holder's own recovery
 *             wallet, whatever the schema. A token whose tag names a schema
 *             that forbids recovery can leave only that way, so a shard
 *             accepts its recovery entry from the holder's own recovery nym;
 *             it can't tell whether the token is stranded, so a dishonest
 *             holder's own recovery wallet may move any such token. A
 *             recovery displaces only a payment whose payee didn't sync,
 *             which is no one's double spend.
 * A key that signs twice is evidence. On a ticket under a schema with
 * genuine hardware (SchemaTicket, ~BrokenHW), no key signs twice.
 *
 * A token's soft-expiry deadline is the earliest expiry of any ticket in
 * its history, EarlierExpiry (this ticket's, or an earlier-expiring one's),
 * plus SoftExpiry, or its token expiry, TokenExpiry, if that is earlier.
 * Recovery opens at it. A payment is dated by the token expiry. Under v1's
 * soft-expiry rule a payee refuses a token whose soft-expiry deadline falls
 * at or before its own sync deadline: a later payee in an offline chain
 * (SoftExpiryRule), and the first payee (FirstPayeeRule). A payee that won't
 * sync may pay a token on, offline, to a later payee who will (Relay).
 * Sanity variants: RefuseAtDeadline = FALSE, payees refuse only a deadline
 * strictly before their sync deadline; RuleCapped = FALSE, payees test the
 * soft-expiry deadline without the token expiry's cap.
 *
 * Early epoch rolls: evidence may roll an epoch early (Roll), up to
 * RollBudget times per scheduled epoch, advancing the epoch count, now,
 * without advancing scheduled time, sched, a payee's own reckoning. An
 * offline party can't see a roll: it knows the newest epoch update it has
 * seen, view (an epoch and the scheduled epoch it saw it in), and its own
 * clock. Under OfflineViews the holder and its offline payees see a new
 * update only when they get one (SeeUpdate); a first payee's view is the
 * newest the holder and it have (view), and a later payee in an offline
 * chain may have only the one its payer had when it was paid (the
 * payment's view) or a newer one. Without OfflineViews every view is
 * current. A payee counts its sync deadline from its view, as the design's
 * rule says: the scheduled epochs since that update and its sync span, with
 * the budget's early rolls in every scheduled epoch they touch, including
 * the one the update came in (CountBudget, CountFromView). CountFromView =
 * FALSE is a sanity variant: the payee reckons the current epoch from its
 * view by its own clock but counts the budget only from acceptance, so it
 * misses the rolls since its view.
 *
 * RecordEnd is the last epoch in which the tokenmap
 * records an entry from a point on this ticket: RedeemEnd in the design,
 * earlier in a sanity variant.
 *
 * Holders: "honest" keeps its record and never moves a token it paid out;
 * "lost" does so until it loses its device, after which only its recovery
 * wallets act; "dishonest" signs anything its hardware lets it, and may
 * claim recovery as if its device were lost, or, for a token whose tag
 * names a schema that forbids recovery, have its own recovery wallet move
 * it from the holder's own recovery nym, stranded or not.
 *
 * One global clock; partitions and the swap service's payout aren't
 * modelled.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Toks,            \* Tokens bound to the ticket
    Stranded,        \* Tokens whose key already signed for another token
    SchemaTicket,    \* Whether the ticket is under a schema other than the default
    BrokenHW,        \* Whether that schema's hardware signs anything
    HolderKind,      \* "honest", "lost" or "dishonest"
    Expiry,          \* Last epoch in which the ticket may receive or pay anyone but the swap service
    Sync,            \* Payee sync deadline, in scheduled epochs
    RollBudget,      \* Early epoch rolls allowed per scheduled epoch (a policy knob)
    CountBudget,     \* Whether payees count the roll budget into their sync deadline
    SoftExpiry,      \* Soft-expiry epochs, counted from EarlierExpiry
    SoftExpiryRule,  \* Whether later payees apply the soft-expiry rule
    FirstPayeeRule,  \* Whether the first payee applies the soft-expiry rule
    RefuseAtDeadline, \* Whether payees also refuse a soft-expiry deadline equal to their sync deadline
    EarlierExpiry,   \* Earliest expiry of any ticket in the tokens' history
    Stale,           \* Epochs a seen root may lag: a payment dated by Expiry is made by Expiry + Stale
    SchemaRecovery,  \* Whether the schema allows recovery after a loss of tokens it tags
    Tagged,          \* Whether the ticket's tokens carry its schema's tag, so its recovery rule applies
    RedeemEnd,       \* The tokens' redemption period ends then; after it they are worthless
    RecordEnd,       \* Last epoch in which an entry from a point on this ticket is recorded
    MaxTime,         \* Bound on time
    OfflineViews,    \* Whether offline parties' newest epoch update may lag the current epoch
    CountFromView,   \* Whether a payee counts the roll budget from its view, not from acceptance
    TokenExpiry,     \* The tokens' own expiry; it caps their soft-expiry deadline
    RuleCapped       \* Whether payees test the soft-expiry deadline with that cap

ASSUME Stranded \subseteq Toks
ASSUME HolderKind \in {"honest", "lost", "dishonest"}
ASSUME EarlierExpiry <= Expiry
ASSUME RecordEnd <= RedeemEnd
ASSUME TokenExpiry <= RedeemEnd
ASSUME Tagged => SchemaTicket

VARIABLES
    now,        \* Current epoch, scheduled and early rolls together
    sched,      \* Scheduled epochs elapsed: a payee's own sense of time
    rolls,      \* Early rolls in the current scheduled epoch
    spends,     \* Payments: set of [o, made, madeS, syncs, v], v the view the payee had
    recorded,   \* Tokens whose payment is recorded
    moved,      \* Moves to the swap service: set of [o, how] with how in {"leftover", "recovery"}
    relays,     \* Later payees of unrecorded payments: set of [o, at]
    lost,       \* Whether the holder's device is lost
    view        \* The newest epoch update the offline parties have seen: [e, s]

vars == <<now, sched, rolls, spends, recorded, moved, relays, lost, view>>

Paid == {s.o : s \in spends}
MovedToks == {m.o : m \in moved}
Gone == recorded \cup MovedToks
HasRecord == HolderKind # "dishonest" /\ ~lost
Enforced == SchemaTicket /\ ~BrokenHW
\* The holder may make o's transfer key sign again: only if nobody stops it.
MaySignAgain(o) == ~HasRecord /\ ~Enforced

\* The tokens' soft-expiry deadline, capped by their token expiry; recovery
\* opens at it. Under RuleCapped = FALSE payees test only the uncapped one.
UncappedDeadline == EarlierExpiry + SoftExpiry
SoftDeadline == IF TokenExpiry < UncappedDeadline THEN TokenExpiry ELSE UncappedDeadline
RuleDeadline == IF RuleCapped THEN SoftDeadline ELSE UncappedDeadline

\* A span of n scheduled epochs in epochs: n, plus the early rolls the budget
\* allows within it, if it is counted. A span that starts partway through a
\* scheduled epoch touches n + 1 of them.
Span(n) == IF CountBudget THEN n + (n + 1) * RollBudget ELSE n
SyncSpan == Span(Sync)

\* A payee's sync deadline in epochs, as it reckons it from its view v: from
\* the newest epoch update it has seen, the scheduled epochs since and its
\* sync span, each with the budget counted. Under CountFromView = FALSE it
\* counts the budget only from acceptance. With a current view both are
\* now + SyncSpan.
SyncDeadline(v) ==
    IF CountFromView THEN v.e + Span((sched - v.s) + Sync)
    ELSE v.e + (sched - v.s) + SyncSpan

\* A payee with view v accepts now under the soft-expiry rule.
RuleAccepts(v) ==
    IF RefuseAtDeadline THEN SyncDeadline(v) < RuleDeadline ELSE SyncDeadline(v) <= RuleDeadline

Current == [e |-> now, s |-> sched]

Init ==
    /\ now = 0 /\ sched = 0 /\ rolls = 0
    /\ spends = {}
    /\ recorded = {}
    /\ moved = {}
    /\ relays = {}
    /\ lost = FALSE
    /\ view = [e |-> 0, s |-> 0]

\* A payee that syncs does so within Sync scheduled epochs: scheduled time
\* doesn't pass its deadline unrecorded. Early rolls aren't held back.
Overdue ==
    \/ \E s \in spends : s.syncs /\ s.o \notin Gone /\ s.madeS + Sync <= sched
    \/ \E r \in relays : r.o \notin Gone /\ r.atS + Sync <= sched

Tick ==
    /\ now < MaxTime
    /\ ~Overdue
    /\ now' = now + 1 /\ sched' = sched + 1 /\ rolls' = 0
    /\ view' = IF OfflineViews THEN view ELSE [e |-> now + 1, s |-> sched + 1]
    /\ UNCHANGED <<spends, recorded, moved, relays, lost>>

\* Evidence rolls an epoch early, within the budget, whatever payees are doing.
Roll ==
    /\ now < MaxTime /\ rolls < RollBudget
    /\ now' = now + 1 /\ rolls' = rolls + 1
    /\ view' = IF OfflineViews THEN view ELSE [e |-> now + 1, s |-> sched]
    /\ UNCHANGED <<sched, spends, recorded, moved, relays, lost>>

\* Under OfflineViews, the offline parties get the current epoch update.
SeeUpdate ==
    /\ OfflineViews /\ view # Current
    /\ view' = Current
    /\ UNCHANGED <<now, sched, rolls, spends, recorded, moved, relays, lost>>

\* A payment dated by expiry, under o's transfer key, to a first payee who
\* applies the soft-expiry rule if FirstPayeeRule, and dated by the token
\* expiry. (A stranded token may have been paid in the same transfer tree as
\* the token that used its key.) An honest holder never pays a token it
\* moved; schema hardware refuses a key that signed.
Spend(o) ==
    /\ ~lost
    /\ now <= Expiry + Stale
    /\ now <= TokenExpiry + Stale
    /\ FirstPayeeRule => RuleAccepts(view)
    /\ o \notin Paid
    /\ o \in MovedToks => MaySignAgain(o)
    /\ o \notin Gone \/ ~HasRecord
    /\ \E syncs \in BOOLEAN :
         spends' = spends \cup {[o |-> o, made |-> now, madeS |-> sched, syncs |-> syncs, v |-> view]}
    /\ UNCHANGED <<now, sched, rolls, recorded, moved, relays, lost, view>>

\* The views a later payee of payment s may have: the one its payer had when
\* paid, offline since, or a newer one.
RelayViews(s) == IF OfflineViews THEN {s.v, view} ELSE {view}

\* A payee that won't sync pays o on, offline, to a later payee who will,
\* under the soft-expiry rule if it applies.
Relay(o) ==
    /\ \E s \in spends :
         /\ s.o = o /\ ~s.syncs
         /\ SoftExpiryRule => \E v \in RelayViews(s) : RuleAccepts(v)
    /\ ~\E r \in relays : r.o = o
    /\ o \notin Gone
    /\ relays' = relays \cup {[o |-> o, at |-> now, atS |-> sched]}
    /\ UNCHANGED <<now, sched, rolls, spends, recorded, moved, lost, view>>

\* The payee or a later payee syncs, in time or late, or the holder
\* submits; the tokenmap records it if the token has no recorded entry from
\* that point, until RecordEnd.
Record(s) ==
    /\ s \in spends
    /\ now <= RecordEnd
    /\ s.o \notin Gone
    /\ recorded' = recorded \cup {s.o}
    /\ UNCHANGED <<now, sched, rolls, spends, moved, relays, lost, view>>

LoseDevice ==
    /\ HolderKind = "lost"
    /\ ~lost
    /\ lost' = TRUE
    /\ UNCHANGED <<now, sched, rolls, spends, recorded, moved, relays, view>>

\* After expiry, until RecordEnd, the holder moves a leftover to the swap
\* service under the same transfer key as any payment of it. A stranded
\* token leaves by Recover instead.
Leftover(o) ==
    /\ now > Expiry /\ now <= RecordEnd
    /\ ~lost
    /\ o \notin Stranded
    /\ o \notin Gone
    /\ o \in Paid => MaySignAgain(o)
    /\ moved' = moved \cup {[o |-> o, how |-> "leftover"]}
    /\ UNCHANGED <<now, sched, rolls, spends, recorded, relays, lost, view>>

\* From the soft-expiry deadline, until RecordEnd, a recovery wallet moves
\* a token to the swap service with a fresh recovery ticket: any token of a
\* lost device's ticket (or a dishonest holder claims to be one), unless its
\* tag names a schema that doesn't allow recovery; or, whatever the schema,
\* a stranded token the holder never paid out, by the holder's own recovery
\* wallet; or a token whose tag names a schema that forbids recovery, by a
\* dishonest holder's own recovery wallet, which the shard accepts from the
\* holder's own recovery nym without knowing whether the token is stranded.
Recover(o) ==
    /\ now >= SoftDeadline /\ now <= RecordEnd
    /\ \/ (lost \/ HolderKind = "dishonest") /\ (Tagged => SchemaRecovery)
       \/ HasRecord /\ o \in Stranded /\ o \notin Paid
       \/ HolderKind = "dishonest" /\ Tagged /\ ~SchemaRecovery
    /\ o \notin Gone
    /\ moved' = moved \cup {[o |-> o, how |-> "recovery"]}
    /\ UNCHANGED <<now, sched, rolls, spends, recorded, relays, lost, view>>

Next ==
    \/ Tick \/ Roll \/ SeeUpdate
    \/ LoseDevice
    \/ \E o \in Toks : Spend(o) \/ Relay(o) \/ Leftover(o) \/ Recover(o)
    \/ \E s \in spends : Record(s)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* Moving leftovers never pays twice without evidence: a token both paid out
\* and moved by its holder under its transfer key is that key signing twice,
\* by a dishonest holder of a ticket whose hardware doesn't stop it.
LeftoverForkIsDoubleSpend ==
    \A m \in moved : (m.how = "leftover" /\ m.o \in Paid)
        => (HolderKind = "dishonest" /\ ~Enforced)

\* No free money from schema tickets: on genuine hardware no token is both
\* paid out and moved by its holder under its transfer key, so no payee loses
\* to a double spend. A recovery may still displace a payee that didn't
\* sync, also of a token whose tag names a schema that forbids recovery,
\* which the holder's own recovery wallet can move: for such a token only
\* payees that sync are protected. Expected to FAIL with BrokenHW.
NoFreeMoney ==
    SchemaTicket =>
        \A m \in moved : m.how # "recovery" => m.o \notin Paid

\* An honest holder never forks a token, whether or not its payees sync.
HonestNoFork ==
    HolderKind = "honest" => Paid \cap MovedToks = {}

\* A payee who synced in time is never displaced, unless by a dishonest
\* holder of a default-schema ticket, as by any double spend.
SyncedPayeeSafe ==
    (HolderKind # "dishonest" \/ Enforced) =>
        \A s \in spends : s.syncs => s.o \notin MovedToks

\* No recovery entry ever displaces a payee, or a later payee in an offline
\* chain, that synced in time. Expected to FAIL without the soft-expiry rule.
RecoveryNeverDisplacesSynced ==
    \A m \in moved : m.how = "recovery" =>
        /\ \A s \in spends : (s.o = m.o) => ~s.syncs
        /\ \A r \in relays : r.o # m.o

\* Every fork is a double spend by a dishonest holder, or a recovery entry
\* (displacing only a payee that didn't sync).
ForkIsDoubleSpendOrRecovery ==
    \A m \in moved : m.o \in Paid => (HolderKind = "dishonest" \/ m.how = "recovery")

\* On a schema ticket with genuine hardware no payee, synced or not, is
\* displaced, when its tokens carry a tag naming a schema that doesn't allow
\* recovery and its holder isn't dishonest. Expected to FAIL with
\* SchemaRecovery: a schema that allows recovery gives detection, not
\* prevention; and with a dishonest holder, whose own recovery wallet moves
\* a token whose payee didn't sync.
SchemaPayeeKeeps ==
    Enforced => Paid \cap MovedToks = {}

\* Sanity, expected to FAIL with HolderKind = "lost": a recovery forks a
\* token whose payee never synced.
NoForkEver ==
    Paid \cap MovedToks = {}

\* Every payee displaced, whether it synced in time, late or never, is
\* displaced by a dishonest holder of a ticket whose hardware doesn't stop
\* it, as by any double spend, or by a recovery entry, and then only if
\* neither it nor a later payee in an offline chain synced in time.
PayeeDisplacedOnlyByFault ==
    \A s \in spends : \A m \in moved : m.o = s.o =>
        \/ HolderKind = "dishonest" /\ ~Enforced /\ m.how # "recovery"
        \/ /\ m.how = "recovery"
           /\ ~s.syncs
           /\ \A r \in relays : r.o # s.o

\* Nothing is lost before RedeemEnd. Until then:
\*   - a payee whose token hasn't moved elsewhere can still have its entry
\*     recorded;
\*   - after expiry, a holder with its record can still move every token it
\*     never paid out as a leftover, unless the token is stranded;
\*   - from the soft-expiry deadline, a recovery wallet can still move every
\*     token not yet moved or recorded of a lost holder, unless its tag
\*     names a schema that doesn't allow recovery, and every stranded token
\*     a holder with its record never paid out.
\* Expected to FAIL with RecordEnd < RedeemEnd.
NoLossBeforeRedeemEnd ==
    now <= RedeemEnd =>
        /\ \A s \in spends : s.o \notin Gone => ENABLED Record(s)
        /\ \A o \in Toks \ (Stranded \cup Paid \cup Gone) :
             (HasRecord /\ now > Expiry) => ENABLED Leftover(o)
        /\ \A o \in Toks \ Gone :
             (/\ now >= SoftDeadline
              /\ \/ lost /\ (Tagged => SchemaRecovery)
                 \/ HasRecord /\ o \in Stranded \ Paid) =>
                 ENABLED Recover(o)

\* A stranded token always has an exit: from its soft-expiry deadline until
\* RedeemEnd, the holder's own recovery wallet can move every stranded token
\* a holder with its record never paid out, whatever the ticket's schema.
StrandedHasExit ==
    \A o \in Stranded \ (Paid \cup Gone) :
        (HasRecord /\ now >= SoftDeadline /\ now <= RedeemEnd) => ENABLED Recover(o)

=============================================================================
