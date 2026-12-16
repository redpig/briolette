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
 *             own recovery wallet, which has the holder's record. A schema
 *             ticket's tokens move this way only if its schema allows
 *             recovery (SchemaRecovery). A recovery displaces only a
 *             payment whose payee didn't sync, which is no one's double
 *             spend.
 * A key that signs twice is evidence. On a ticket under a schema with
 * genuine hardware (SchemaTicket, ~BrokenHW), no key signs twice.
 *
 * A token's soft-expiry deadline is the earliest expiry of any ticket in
 * its history, EarlierExpiry (this ticket's, or an earlier-expiring one's),
 * plus SoftExpiry. Recovery opens at it. Under v1's soft-expiry rule a payee
 * refuses a token whose soft-expiry deadline falls at or before its own sync
 * deadline: a later payee in an offline chain (SoftExpiryRule), and the
 * first payee (FirstPayeeRule). A payee that won't sync may pay a token on,
 * offline, to a later payee who will (Relay). RefuseAtDeadline = FALSE is a
 * sanity variant in which payees refuse only a deadline strictly before
 * their sync deadline. RecordEnd is the last epoch in which the tokenmap
 * records an entry from a point on this ticket: RedeemEnd in the design,
 * earlier in a sanity variant.
 *
 * Holders: "honest" keeps its record and never moves a token it paid out;
 * "lost" does so until it loses its device, after which only its recovery
 * wallets act; "dishonest" signs anything its hardware lets it, and may
 * claim recovery as if its device were lost.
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
    SchemaRecovery,  \* Whether the schema allows recovery without its hardware
    RedeemEnd,       \* The tokens' redemption period ends then; after it they are worthless
    RecordEnd,       \* Last epoch in which an entry from a point on this ticket is recorded
    MaxTime          \* Bound on time

ASSUME Stranded \subseteq Toks
ASSUME HolderKind \in {"honest", "lost", "dishonest"}
ASSUME EarlierExpiry <= Expiry
ASSUME RecordEnd <= RedeemEnd
ASSUME EarlierExpiry + SoftExpiry <= RedeemEnd

VARIABLES
    now,        \* Current epoch, scheduled and early rolls together
    sched,      \* Scheduled epochs elapsed: a payee's own sense of time
    rolls,      \* Early rolls in the current scheduled epoch
    spends,     \* Payments: set of [o, made, syncs]
    recorded,   \* Tokens whose payment is recorded
    moved,      \* Moves to the swap service: set of [o, how] with how in {"leftover", "recovery"}
    relays,     \* Later payees of unrecorded payments: set of [o, at]
    lost        \* Whether the holder's device is lost

vars == <<now, sched, rolls, spends, recorded, moved, relays, lost>>

Paid == {s.o : s \in spends}
MovedToks == {m.o : m \in moved}
Gone == recorded \cup MovedToks
HasRecord == HolderKind # "dishonest" /\ ~lost
Enforced == SchemaTicket /\ ~BrokenHW
\* The holder may make o's transfer key sign again: only if nobody stops it.
MaySignAgain(o) == ~HasRecord /\ ~Enforced

\* The tokens' soft-expiry deadline; recovery opens at it.
SoftDeadline == EarlierExpiry + SoftExpiry

\* A payee's sync deadline in epochs: its sync span, plus the early rolls the
\* budget allows within it, if it counts them. A span of Sync scheduled epochs
\* that starts partway through one touches Sync + 1 of them.
SyncSpan == IF CountBudget THEN Sync + (Sync + 1) * RollBudget ELSE Sync

\* A payee paid now accepts under the soft-expiry rule.
RuleAccepts ==
    IF RefuseAtDeadline THEN now + SyncSpan < SoftDeadline ELSE now + SyncSpan <= SoftDeadline

Init ==
    /\ now = 0 /\ sched = 0 /\ rolls = 0
    /\ spends = {}
    /\ recorded = {}
    /\ moved = {}
    /\ relays = {}
    /\ lost = FALSE

\* A payee that syncs does so within Sync scheduled epochs: scheduled time
\* doesn't pass its deadline unrecorded. Early rolls aren't held back.
Overdue ==
    \/ \E s \in spends : s.syncs /\ s.o \notin Gone /\ s.madeS + Sync <= sched
    \/ \E r \in relays : r.o \notin Gone /\ r.atS + Sync <= sched

Tick ==
    /\ now < MaxTime
    /\ ~Overdue
    /\ now' = now + 1 /\ sched' = sched + 1 /\ rolls' = 0
    /\ UNCHANGED <<spends, recorded, moved, relays, lost>>

\* Evidence rolls an epoch early, within the budget, whatever payees are doing.
Roll ==
    /\ now < MaxTime /\ rolls < RollBudget
    /\ now' = now + 1 /\ rolls' = rolls + 1
    /\ UNCHANGED <<sched, spends, recorded, moved, relays, lost>>

\* A payment dated by expiry, under o's transfer key, to a first payee who
\* applies the soft-expiry rule if FirstPayeeRule. (A stranded token may have
\* been paid in the same transfer tree as the token that used its key.) An
\* honest holder never pays a token it moved; schema hardware refuses a key
\* that signed.
Spend(o) ==
    /\ ~lost
    /\ now <= Expiry + Stale
    /\ FirstPayeeRule => RuleAccepts
    /\ o \notin Paid
    /\ o \in MovedToks => MaySignAgain(o)
    /\ o \notin Gone \/ ~HasRecord
    /\ \E syncs \in BOOLEAN :
         spends' = spends \cup {[o |-> o, made |-> now, madeS |-> sched, syncs |-> syncs]}
    /\ UNCHANGED <<now, sched, rolls, recorded, moved, relays, lost>>

\* A payee that won't sync pays o on, offline, to a later payee who will,
\* under the soft-expiry rule if it applies.
Relay(o) ==
    /\ \E s \in spends : s.o = o /\ ~s.syncs
    /\ ~\E r \in relays : r.o = o
    /\ o \notin Gone
    /\ SoftExpiryRule => RuleAccepts
    /\ relays' = relays \cup {[o |-> o, at |-> now, atS |-> sched]}
    /\ UNCHANGED <<now, sched, rolls, spends, recorded, moved, lost>>

\* The payee or a later payee syncs, in time or late, or the holder
\* submits; the tokenmap records it if the token has no recorded entry from
\* that point, until RecordEnd.
Record(s) ==
    /\ s \in spends
    /\ now <= RecordEnd
    /\ s.o \notin Gone
    /\ recorded' = recorded \cup {s.o}
    /\ UNCHANGED <<now, sched, rolls, spends, moved, relays, lost>>

LoseDevice ==
    /\ HolderKind = "lost"
    /\ ~lost
    /\ lost' = TRUE
    /\ UNCHANGED <<now, sched, rolls, spends, recorded, moved, relays>>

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
    /\ UNCHANGED <<now, sched, rolls, spends, recorded, relays, lost>>

\* From the soft-expiry deadline, until RecordEnd, a recovery wallet moves
\* a token to the swap service with a fresh recovery ticket: any token of a
\* lost device's ticket (or a dishonest holder claims to be one), or a
\* stranded token the holder never paid out, by the holder's own recovery
\* wallet; a schema ticket's only if its schema allows recovery.
Recover(o) ==
    /\ SchemaTicket => SchemaRecovery
    /\ now >= SoftDeadline /\ now <= RecordEnd
    /\ \/ lost \/ HolderKind = "dishonest"
       \/ HasRecord /\ o \in Stranded /\ o \notin Paid
    /\ o \notin Gone
    /\ moved' = moved \cup {[o |-> o, how |-> "recovery"]}
    /\ UNCHANGED <<now, sched, rolls, spends, recorded, relays, lost>>

Next ==
    \/ Tick \/ Roll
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
\* paid out and moved by its holder, so even a payee who never syncs keeps
\* its token. Expected to FAIL with BrokenHW.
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
\* displaced. Expected to FAIL with SchemaRecovery: a schema that allows
\* recovery gives detection, not prevention.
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
\*     token not yet moved or recorded of a lost holder, and every stranded
\*     token a holder with its record never paid out, unless the ticket's
\*     schema doesn't allow recovery.
\* Expected to FAIL with RecordEnd < RedeemEnd.
NoLossBeforeRedeemEnd ==
    now <= RedeemEnd =>
        /\ \A s \in spends : s.o \notin Gone => ENABLED Record(s)
        /\ \A o \in Toks \ (Stranded \cup Paid \cup Gone) :
             (HasRecord /\ now > Expiry) => ENABLED Leftover(o)
        /\ \A o \in Toks \ Gone :
             (/\ now >= SoftDeadline
              /\ SchemaTicket => SchemaRecovery
              /\ lost \/ (HasRecord /\ o \in Stranded \ Paid)) =>
                 ENABLED Recover(o)

=============================================================================
