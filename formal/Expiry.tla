------------------------------ MODULE Expiry ------------------------------
(*
 * Ticket expiry, leftovers and recovery in the Briolette v2 core design.
 *
 * Tokens are bound to one ticket. Its expiry ends receiving; before it, the
 * holder pays tokens on, each under the key its point selects. An entry is
 * dated by its seen root, which may lag by up to Stale epochs, so a payment
 * dated by Expiry may be made until Expiry + Stale. After expiry, the
 * ticket's transfer keys still sign, but only to the swap service. A payee
 * receives on a ticket of its own, unexpired when it is paid and expiring
 * within TicketLife epochs; that ticket's expiry is the payee's sync
 * deadline. A payee that syncs records what it received by then; a late
 * payee doesn't, and may still sync late, or never. The tokenmap records an
 * entry unless the token already has a recorded entry from that point.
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
 *             own recovery wallet, which has the holder's record. Recovery
 *             wallets are the holder's own ("own") and the others the ticket
 *             names ("other"). A schema's recovery rule governs only tokens
 *             whose tags name the schema (Tagged: the ticket's tokens carry
 *             its schema's tag), and binds only the other recovery wallets:
 *             they move such a token after a loss only if the schema allows
 *             recovery (SchemaRecovery). Every other token, even on a schema
 *             ticket, recovers after a loss like any token. The holder's own
 *             recovery wallet can always move a tagged token, since a shard
 *             accepts its recovery entry from the holder's own recovery nym
 *             and can't tell whether the token is stranded: after a loss,
 *             once the member restores its TTC secret, or for a dishonest
 *             holder, stranded or not. So for a token whose tag names a
 *             schema that forbids recovery, as for any token, only payees
 *             that sync are protected. A recovery displaces only a payment
 *             whose payee didn't sync, which is no one's double spend.
 * A key that signs twice is evidence. On a ticket under a schema with
 * genuine hardware (SchemaTicket, ~BrokenHW), no key signs twice.
 *
 * A token's soft-expiry deadline is the earliest expiry of any ticket in
 * its history, EarlierExpiry (this ticket's, or an earlier-expiring one's),
 * plus SoftExpiry, or its token expiry, TokenExpiry, if that is earlier.
 * Recovery opens at it. A payment is dated by the token expiry. Under v1's
 * soft-expiry rule a payee refuses a token whose soft-expiry deadline falls
 * at or before its own sync deadline, the expiry of the ticket it receives
 * on: a later payee in an offline chain (SoftExpiryRule), and the first
 * payee (FirstPayeeRule). Both are fixed epoch numbers, from the payee's
 * ticket and the token, so the check needs no view of the current epoch. A
 * payee that won't sync may pay a token on, offline, to a later payee who
 * will (Relay). Sanity variants: RefuseAtDeadline = FALSE, payees refuse
 * only a deadline strictly before their sync deadline; RuleCapped = FALSE,
 * payees test the soft-expiry deadline without the token expiry's cap.
 *
 * Epochs are sequence numbers: Tick advances the epoch, now, by one,
 * whether the epoch signer rolls it regularly or early on new evidence of
 * a double spend. No rule depends on which, since a roll brings every
 * expiry and deadline closer alike; the epoch advances freely, except that
 * a payee that syncs records before the epoch passes its sync deadline.
 *
 * RecordEnd is the last epoch in which the tokenmap
 * records an entry from a point on this ticket: RedeemEnd in the design,
 * earlier in a sanity variant.
 *
 * Holders: "honest" keeps its record and never moves a token it paid out;
 * "lost" does so until it loses its device, after which only its recovery
 * wallets act, its own among them once it restores its TTC secret;
 * "dishonest" signs anything its hardware lets it, and may claim recovery
 * as if its device were lost, through any of its recovery wallets.
 *
 * One epoch count for everyone; partitions and the swap service's payout
 * aren't modelled.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Toks,            \* Tokens bound to the ticket
    Stranded,        \* Tokens whose key already signed for another token
    SchemaTicket,    \* Whether the ticket is under a schema other than the default
    BrokenHW,        \* Whether that schema's hardware signs anything
    HolderKind,      \* "honest", "lost" or "dishonest"
    Expiry,          \* Last epoch in which the ticket may receive or pay anyone but the swap service
    TicketLife,      \* Most epochs a payee's receiving ticket has left before its expiry when paid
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
    TokenExpiry,     \* The tokens' own expiry; it caps their soft-expiry deadline
    RuleCapped       \* Whether payees test the soft-expiry deadline with that cap

ASSUME Stranded \subseteq Toks
ASSUME HolderKind \in {"honest", "lost", "dishonest"}
ASSUME EarlierExpiry <= Expiry
ASSUME RecordEnd <= RedeemEnd
ASSUME TokenExpiry <= RedeemEnd
ASSUME Tagged => SchemaTicket

VARIABLES
    now,        \* Current epoch
    spends,     \* Payments: set of [o, te, syncs], te the payee's sync deadline
    recorded,   \* Tokens whose payment is recorded
    moved,      \* Moves to the swap service: set of [o, how, by], how in {"leftover", "recovery"},
                \* by the recovery wallet in Wallets, or "holder" for a leftover
    relays,     \* Later payees of unrecorded payments: set of [o, te], te as in spends
    lost        \* Whether the holder's device is lost

vars == <<now, spends, recorded, moved, relays, lost>>

\* The holder's own recovery wallet, and the other recovery wallets its
\* ticket names.
Wallets == {"own", "other"}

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

\* The sync deadlines a payee paid now may have: the expiry of the ticket it
\* receives on, which is unexpired and expires within TicketLife epochs.
Deadlines == now..(now + TicketLife)

\* A payee whose sync deadline is te accepts the token under the soft-expiry
\* rule: the token's soft-expiry deadline falls after te.
RuleAccepts(te) ==
    IF RefuseAtDeadline THEN te < RuleDeadline ELSE te <= RuleDeadline

Init ==
    /\ now = 0
    /\ spends = {}
    /\ recorded = {}
    /\ moved = {}
    /\ relays = {}
    /\ lost = FALSE

\* A payee that syncs records by its sync deadline: the epoch doesn't pass
\* that deadline with its payment unrecorded.
Overdue ==
    \/ \E s \in spends : s.syncs /\ s.o \notin Gone /\ s.te <= now
    \/ \E r \in relays : r.o \notin Gone /\ r.te <= now

\* The next epoch, rolled regularly or early.
Tick ==
    /\ now < MaxTime
    /\ ~Overdue
    /\ now' = now + 1
    /\ UNCHANGED <<spends, recorded, moved, relays, lost>>

\* A payment dated by expiry, under o's transfer key, to a first payee who
\* applies the soft-expiry rule to its sync deadline if FirstPayeeRule, and
\* dated by the token expiry. (A stranded token may have been paid in the same transfer tree as
\* the token that used its key.) An honest holder never pays a token it
\* moved; schema hardware refuses a key that signed.
Spend(o) ==
    /\ ~lost
    /\ now <= Expiry + Stale
    /\ now <= TokenExpiry + Stale
    /\ o \notin Paid
    /\ o \in MovedToks => MaySignAgain(o)
    /\ o \notin Gone \/ ~HasRecord
    /\ \E te \in Deadlines, syncs \in BOOLEAN :
         /\ FirstPayeeRule => RuleAccepts(te)
         /\ spends' = spends \cup {[o |-> o, te |-> te, syncs |-> syncs]}
    /\ UNCHANGED <<now, recorded, moved, relays, lost>>

\* A payee that won't sync pays o on, offline, before its receiving ticket
\* expires, to a later payee who will, under the soft-expiry rule if it
\* applies.
Relay(o) ==
    /\ \E s \in spends : s.o = o /\ ~s.syncs /\ now <= s.te
    /\ ~\E r \in relays : r.o = o
    /\ o \notin Gone
    /\ \E te \in Deadlines :
         /\ SoftExpiryRule => RuleAccepts(te)
         /\ relays' = relays \cup {[o |-> o, te |-> te]}
    /\ UNCHANGED <<now, spends, recorded, moved, lost>>

\* The payee or a later payee syncs, by its sync deadline or late, or the
\* holder submits; the tokenmap records it if the token has no recorded
\* entry from that point, until RecordEnd.
Record(s) ==
    /\ s \in spends
    /\ now <= RecordEnd
    /\ s.o \notin Gone
    /\ recorded' = recorded \cup {s.o}
    /\ UNCHANGED <<now, spends, moved, relays, lost>>

LoseDevice ==
    /\ HolderKind = "lost"
    /\ ~lost
    /\ lost' = TRUE
    /\ UNCHANGED <<now, spends, recorded, moved, relays>>

\* After expiry, until RecordEnd, the holder moves a leftover to the swap
\* service under the same transfer key as any payment of it. A stranded
\* token leaves by Recover instead.
Leftover(o) ==
    /\ now > Expiry /\ now <= RecordEnd
    /\ ~lost
    /\ o \notin Stranded
    /\ o \notin Gone
    /\ o \in Paid => MaySignAgain(o)
    /\ moved' = moved \cup {[o |-> o, how |-> "leftover", by |-> "holder"]}
    /\ UNCHANGED <<now, spends, recorded, relays, lost>>

\* From the soft-expiry deadline, until RecordEnd, recovery wallet w moves
\* a token to the swap service with a fresh recovery ticket. Without the
\* holder's record (a lost device, or a dishonest holder claiming to be
\* one), the holder's own recovery wallet moves any token, whatever its
\* tags, since the shard accepts it from the holder's own recovery nym
\* without knowing whether the token is stranded; another recovery wallet
\* moves any token unless its tag names a schema that doesn't allow
\* recovery. With the record, the holder's own recovery wallet moves a
\* stranded token the holder never paid out, whatever the schema.
Recover(o, w) ==
    /\ now >= SoftDeadline /\ now <= RecordEnd
    /\ \/ w = "own" /\ ~HasRecord
       \/ w = "own" /\ HasRecord /\ o \in Stranded /\ o \notin Paid
       \/ w = "other" /\ ~HasRecord /\ (Tagged => SchemaRecovery)
    /\ o \notin Gone
    /\ moved' = moved \cup {[o |-> o, how |-> "recovery", by |-> w]}
    /\ UNCHANGED <<now, spends, recorded, relays, lost>>

Next ==
    \/ Tick
    \/ LoseDevice
    \/ \E o \in Toks : Spend(o) \/ Relay(o) \/ Leftover(o) \/ \E w \in Wallets : Recover(o, w)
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
\* which the holder's own recovery wallet can always move (SchemaPayeeKeeps).
\* Expected to FAIL with BrokenHW.
NoFreeMoney ==
    SchemaTicket =>
        \A m \in moved : m.how # "recovery" => m.o \notin Paid

\* An honest holder never forks a token, whether or not its payees sync.
HonestNoFork ==
    HolderKind = "honest" => Paid \cap MovedToks = {}

\* A payee who synced by its sync deadline is never displaced, unless by a
\* dishonest holder of a default-schema ticket, as by any double spend.
SyncedPayeeSafe ==
    (HolderKind # "dishonest" \/ Enforced) =>
        \A s \in spends : s.syncs => s.o \notin MovedToks

\* No recovery entry ever displaces a payee, or a later payee in an offline
\* chain, that synced by its sync deadline. Expected to FAIL without the
\* soft-expiry rule.
RecoveryNeverDisplacesSynced ==
    \A m \in moved : m.how = "recovery" =>
        /\ \A s \in spends : (s.o = m.o) => ~s.syncs
        /\ \A r \in relays : r.o # m.o

\* Every fork is a double spend by a dishonest holder, or a recovery entry
\* (displacing only a payee that didn't sync).
ForkIsDoubleSpendOrRecovery ==
    \A m \in moved : m.o \in Paid => (HolderKind = "dishonest" \/ m.how = "recovery")

\* On a schema ticket with genuine hardware, whatever the holder and whatever
\* the tokens' tags, a payee is displaced only by a recovery entry, and then
\* only if neither it nor a later payee in an offline chain synced by its
\* sync deadline: prevention holds for every payee that syncs.
SchemaPayeeKeeps ==
    Enforced =>
        \A s \in spends : s.o \in MovedToks =>
            /\ \A m \in moved : m.o = s.o => m.how = "recovery"
            /\ ~s.syncs
            /\ \A r \in relays : r.o # s.o

\* A schema's recovery rule binds the holder's other recovery wallets: a
\* token whose tag names a schema that doesn't allow recovery is recovered
\* only by the holder's own recovery wallet.
SchemaRuleBindsOthers ==
    \A m \in moved : (m.how = "recovery" /\ Tagged /\ ~SchemaRecovery) => m.by = "own"

\* Sanity, expected to FAIL wherever a recovery may act after a loss: a
\* recovery forks a token whose payee didn't sync by its sync deadline, a
\* late payee; also on a schema ticket with genuine hardware for a token
\* whose tag names a schema that forbids recovery, which the holder's own
\* recovery wallet moves once the member restores its TTC secret.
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
\*     token not yet moved or recorded of a lost holder, whatever its tags,
\*     and every stranded token a holder with its record never paid out.
\* Expected to FAIL with RecordEnd < RedeemEnd.
NoLossBeforeRedeemEnd ==
    now <= RedeemEnd =>
        /\ \A s \in spends : s.o \notin Gone => ENABLED Record(s)
        /\ \A o \in Toks \ (Stranded \cup Paid \cup Gone) :
             (HasRecord /\ now > Expiry) => ENABLED Leftover(o)
        /\ \A o \in Toks \ Gone :
             (/\ now >= SoftDeadline
              /\ \/ lost
                 \/ HasRecord /\ o \in Stranded \ Paid) =>
                 ENABLED (\E w \in Wallets : Recover(o, w))

\* A stranded token always has an exit: from its soft-expiry deadline until
\* RedeemEnd, the holder's own recovery wallet can move every stranded token
\* a holder with its record never paid out, whatever the ticket's schema.
StrandedHasExit ==
    \A o \in Stranded \ (Paid \cup Gone) :
        (HasRecord /\ now >= SoftDeadline /\ now <= RedeemEnd) => ENABLED Recover(o, "own")

=============================================================================
