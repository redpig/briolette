------------------------------ MODULE Expiry ------------------------------
(*
 * Ticket expiry, leftovers and recovery in the Briolette v2 core design.
 *
 * Tokens are bound to one ticket. Its expiry ends receiving; before it, the
 * holder pays tokens on, each under the key its point selects. An entry is
 * dated by its seen root, which may lag by up to Stale epochs, so a payment
 * dated by Expiry may be made until Expiry + Stale. After expiry, the
 * ticket's transfer keys still sign, but only to the swapper, until the
 * ticket closes at Close. A payee that syncs does so within Sync epochs of
 * being paid; one that doesn't may still sync late, or never. The tokenmap
 * records an entry unless the token already has a recorded entry from that
 * point.
 *
 * Close ends circulation, not ownership: tokens still on the ticket then
 * become dormant, and stay redeemable through a swapper, as the first entry
 * from their point, until the end of the tokens' redemption period,
 * RedeemEnd; after it they are worthless. A dormant token is redeemed by the
 * holder (Dormant, under the key its point selects, or Backup for a
 * stranded token), by a recovery wallet (Recover), or by a payee whose entry
 * was dated before close and reaches the log after it (Record).
 *
 * Ways a token leaves the ticket:
 *   Spend     a payment dated by expiry, under the token's transfer key.
 *   Leftover  a move to the swapper after expiry, under the same key.
 *   Backup    a token stranded on a key that already signed for another
 *             token (Stranded) moves with a backup key, at any time until
 *             the ticket closes, with its stranded proof: the token's
 *             selected key signed a root with no entry from its point. On
 *             a schema whose hardware signs each key once, that proof shows
 *             the token was never paid out from that point (BackupUnchecked
 *             skips it); on a default-schema ticket a dishonest holder can
 *             still make the key sign again and fork, as evidence.
 *   Recover   a recovery ticket moves tokens of a lost device's ticket, from
 *             each token's soft-expiry deadline; a schema ticket's tokens
 *             only if its schema allows recovery without its hardware
 *             (SchemaRecovery). It displaces only a payment whose payee
 *             didn't sync, which is no one's double spend.
 *   Dormant   after close, until RedeemEnd, the holder redeems a dormant
 *             token under the same key as any payment of it.
 * Backup and Recover also reach dormant tokens, until RedeemEnd.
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
 * their sync deadline. DormantRedemption = FALSE is a sanity variant in which
 * nothing is recorded or moved after Close.
 *
 * Holders: "honest" keeps its record and never moves a token it paid out;
 * "lost" does so until it loses its device, after which only its recovery
 * tickets act; "dishonest" signs anything its hardware lets it.
 *
 * One global clock; partitions and the swapper's payout aren't modelled.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Toks,            \* Tokens bound to the ticket
    Stranded,        \* Tokens whose key already signed for another token
    SchemaTicket,    \* Whether the ticket is under a schema other than the default
    BrokenHW,        \* Whether that schema's hardware signs anything
    BackupUnchecked, \* Sanity variant: backup keys move tokens without a stranded proof
    HolderKind,      \* "honest", "lost" or "dishonest"
    Expiry,          \* Last epoch in which the ticket may receive or pay anyone but the swapper
    Sync,            \* Payee sync deadline, in scheduled epochs
    RollBudget,      \* Early epoch rolls allowed per scheduled epoch (a policy knob)
    CountBudget,     \* Whether payees count the roll budget into their sync deadline
    SoftExpiry,      \* Soft-expiry epochs, counted from EarlierExpiry
    Close,           \* The ticket closes then
    SoftExpiryRule,  \* Whether later payees apply the soft-expiry rule
    FirstPayeeRule,  \* Whether the first payee applies the soft-expiry rule
    RefuseAtDeadline, \* Whether payees also refuse a soft-expiry deadline equal to their sync deadline
    EarlierExpiry,   \* Earliest expiry of any ticket in the tokens' history
    Stale,           \* Epochs a seen root may lag: a payment dated by Expiry is made by Expiry + Stale
    SchemaRecovery,  \* Whether the schema allows recovery without its hardware
    RedeemEnd,       \* The tokens' redemption period ends then; after it they are worthless
    DormantRedemption, \* Whether tokens still on the ticket at close stay redeemable until RedeemEnd
    MaxTime          \* Bound on time

ASSUME Stranded \subseteq Toks
ASSUME HolderKind \in {"honest", "lost", "dishonest"}
ASSUME EarlierExpiry <= Expiry
ASSUME Close <= RedeemEnd
ASSUME DormantRedemption \in BOOLEAN

VARIABLES
    now,        \* Current epoch, scheduled and early rolls together
    sched,      \* Scheduled epochs elapsed: a payee's own sense of time
    rolls,      \* Early rolls in the current scheduled epoch
    spends,     \* Payments: set of [o, made, syncs]
    recorded,   \* Tokens whose payment is recorded
    moved,      \* Moves to the swapper: set of [o, how] with how in {"leftover", "backup", "recovery", "dormant"}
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

\* The last epoch in which an entry from a point on this ticket is recorded.
LastEntry == IF DormantRedemption THEN RedeemEnd ELSE Close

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
\* that point. After close this is a dormant redemption by a payee whose
\* entry was dated before close, until RedeemEnd.
Record(s) ==
    /\ s \in spends
    /\ now <= LastEntry
    /\ s.o \notin Gone
    /\ recorded' = recorded \cup {s.o}
    /\ UNCHANGED <<now, sched, rolls, spends, moved, relays, lost>>

LoseDevice ==
    /\ HolderKind = "lost"
    /\ ~lost
    /\ lost' = TRUE
    /\ UNCHANGED <<now, sched, rolls, spends, recorded, moved, relays>>

\* After expiry the holder moves a leftover to the swapper under the same
\* transfer key as any payment of it.
Leftover(o) ==
    /\ now > Expiry /\ now <= Close
    /\ ~lost
    /\ o \notin Stranded
    /\ o \notin Gone
    /\ o \in Paid => MaySignAgain(o)
    /\ moved' = moved \cup {[o |-> o, how |-> "leftover"]}
    /\ UNCHANGED <<now, sched, rolls, spends, recorded, relays, lost>>

\* A stranded token moves with a backup key, at any time until the ticket
\* closes, and after it as a dormant token until RedeemEnd, with its
\* stranded proof, which on hardware that signs each key once shows the
\* token was never paid out from that point. An honest holder moves only
\* tokens it never paid out.
Backup(o) ==
    /\ now <= LastEntry
    /\ ~lost
    /\ o \in Stranded
    /\ o \notin Gone
    /\ (Enforced /\ ~BackupUnchecked) => o \notin Paid
    /\ HasRecord => o \notin Paid
    /\ moved' = moved \cup {[o |-> o, how |-> "backup"]}
    /\ UNCHANGED <<now, sched, rolls, spends, recorded, relays, lost>>

\* A recovery ticket moves a lost device's ticket's tokens (or a dishonest
\* holder claims to be one), from the soft-expiry deadline, and after close
\* as dormant tokens until RedeemEnd; a schema ticket's only if its schema
\* allows recovery.
Recover(o) ==
    /\ SchemaTicket => SchemaRecovery
    /\ now >= SoftDeadline /\ now <= LastEntry
    /\ lost \/ HolderKind = "dishonest"
    /\ o \notin Gone
    /\ moved' = moved \cup {[o |-> o, how |-> "recovery"]}
    /\ UNCHANGED <<now, sched, rolls, spends, recorded, relays, lost>>

\* After close, until RedeemEnd, the holder redeems a dormant token through
\* the swapper under the same transfer key as any payment of it, as the
\* first entry from its point. A stranded token is redeemed by Backup.
Dormant(o) ==
    /\ DormantRedemption
    /\ now > Close /\ now <= RedeemEnd
    /\ ~lost
    /\ o \notin Stranded
    /\ o \notin Gone
    /\ o \in Paid => MaySignAgain(o)
    /\ moved' = moved \cup {[o |-> o, how |-> "dormant"]}
    /\ UNCHANGED <<now, sched, rolls, spends, recorded, relays, lost>>

Next ==
    \/ Tick \/ Roll
    \/ LoseDevice
    \/ \E o \in Toks :
         Spend(o) \/ Relay(o) \/ Leftover(o) \/ Backup(o) \/ Recover(o) \/ Dormant(o)
    \/ \E s \in spends : Record(s)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* Moving leftovers, or redeeming dormant tokens, never pays twice without
\* evidence: a token both paid out and moved by its holder under its
\* transfer key is that key signing twice, by a dishonest holder of a ticket
\* whose hardware doesn't stop it.
LeftoverForkIsDoubleSpend ==
    \A m \in moved : (m.how \in {"leftover", "dormant"} /\ m.o \in Paid)
        => (HolderKind = "dishonest" /\ ~Enforced)

\* A backup key never moves a token that was paid out, unless a dishonest
\* holder of a default-schema ticket does it, as evidence.
BackupNeverForks ==
    (HolderKind # "dishonest" \/ Enforced) =>
        \A m \in moved : m.how = "backup" => m.o \notin Paid

\* No free money from schema tickets: on genuine hardware no token is both
\* paid out and moved by its holder, so even a payee who never syncs keeps
\* its token. Expected to FAIL with BackupUnchecked or BrokenHW.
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
\*     recorded, after close as a dormant redemption;
\*   - after expiry, a holder with its record can still move every token it
\*     never paid out (as a leftover, by a backup key, or as a dormant token);
\*   - from the soft-expiry deadline, a lost holder's recovery wallet can
\*     still move every token not yet moved or recorded, unless the ticket's
\*     schema doesn't allow recovery.
\* Expected to FAIL with DormantRedemption = FALSE.
NoLossBeforeRedeemEnd ==
    now <= RedeemEnd =>
        /\ \A s \in spends : s.o \notin Gone => ENABLED Record(s)
        /\ \A o \in Toks \ (Paid \cup Gone) :
             (HasRecord /\ now > Expiry) =>
                 ENABLED (Leftover(o) \/ Backup(o) \/ Dormant(o))
        /\ \A o \in Toks \ Gone :
             (lost /\ now >= SoftDeadline /\ (SchemaTicket => SchemaRecovery)) =>
                 ENABLED Recover(o)

=============================================================================
