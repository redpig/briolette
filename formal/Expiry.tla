------------------------------ MODULE Expiry ------------------------------
(*
 * Ticket expiry, leftovers and recovery in the Briolette v2 core design.
 *
 * Tokens are bound to one ticket. Until its expiry the holder pays tokens
 * on, each under the key its point selects; after it, the ticket's transfer
 * keys still sign, but only to the swap service. An entry is dated by its
 * seen root, at most Expiry, which a payee accepts up to Stale epochs older
 * than its own newest learned epoch; a payee refuses a payment signed by a
 * ticket that has expired by its newest learned epoch, except an entry to
 * the swap service. A payee receives on a ticket of its own, unexpired in the
 * payee's newest learned epoch and expiring within TicketLife epochs of it;
 * that ticket's expiry is the payee's sync deadline. A ticket receives only
 * in an entry dated at least G epochs before its expiry, the receiving
 * margin. A payee that syncs records what it received by its sync deadline;
 * a late payee doesn't, and may still sync late, or never. The tokenmap
 * records an entry unless the token already has a recorded entry from that
 * point.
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
 * A leftover and a recovery are the ticket's exits: each moves its token
 * whole to the swap service, which pays it out. A recovery entry obeys the
 * old ticket's policy as if that ticket had signed it; of that policy the
 * model has the maximum per entry and the return destination. The maximum
 * per entry bounds what one signature sends to anyone but the return
 * destination. An exit's signer, the holder for a leftover and a recovery
 * wallet for a recovery, names where the exit is paid out: a holder with
 * its record, and its own recovery wallet acting on that record, name the
 * return destination of a ticket that has one (ReturnDest); a dishonest
 * holder, and any recovery wallet acting without the record, name what
 * they like. The shard refuses an exit of a ticket that names a return
 * destination paid out anywhere else (ReturnEnforced), and holds such an
 * exit to no maximum, so every exit of that ticket pays the return
 * destination, whole, whoever signs it (ExitsToReturn), a token above the
 * maximum (Big) leaves whole, and no payout is capped or split. A
 * ticket with a maximum per entry always names one, so its leftovers always
 * have an exit (CappedHasExit) and no exit carries more than the maximum
 * anywhere else (MaxBounds). A ticket that names none has each exit paid out
 * under the entry's own payout tag, wherever its signer chose.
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
 * payees test the soft-expiry deadline without the token expiry's cap;
 * ReturnEnforced = FALSE, a shard records an exit of a ticket that names a
 * return destination wherever its signer had it paid out;
 * ReturnDest = FALSE with a token above the maximum per entry, a ticket
 * with a maximum that names no return destination: the maximum caps its
 * exits, which pay where their signer chose, so that token can't leave
 * (CapExits), or it doesn't, and an exit carries more than the maximum
 * there (CapExits = FALSE).
 *
 * Epochs are sequence numbers. The clerk advances the epoch, now, by one at
 * each regular update (Tick), and early on new evidence of a double spend
 * (Roll), at most RollBudget times between two regular updates. No
 * rule depends on which: a payee sees neither now nor which updates were
 * early, only its newest learned epoch, up to PayeeLag behind now when it
 * is paid, since a payer can withhold newer updates from it. A payee that
 * syncs records by its sync deadline: the epoch doesn't pass that deadline
 * with its entry unrecorded (Overdue). Its safety rests on the soft-expiry
 * rule alone, since recovery opens only after that deadline. The receiving
 * margin gives it the time to do so: its entry is dated at least G epochs
 * before its sync deadline and at most Stale + PayeeLag epochs before now,
 * and two regular updates, with the early rolls before each, bring at most
 * 2 * (RollBudget + 1) epochs, so with
 * G >= 2 * (RollBudget + 1) + Stale + PayeeLag every payment leaves its
 * payee at least one whole regular interval, two regular updates, before
 * its sync deadline (HasInterval). Sanity variants take G one below that,
 * or a payee whose lag is one more than the margin leaves room for: the
 * interval is lost, and safety still holds.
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
 * One epoch count for the network; partitions aren't modelled, and of the
 * swap service's payout only where it goes: the key it lands on at the
 * return destination isn't modelled.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Toks,            \* Tokens bound to the ticket
    Stranded,        \* Tokens whose key already signed for another token
    SchemaTicket,    \* Whether the ticket is under a schema other than the default
    BrokenHW,        \* Whether that schema's hardware signs anything
    HolderKind,      \* "honest", "lost" or "dishonest"
    Expiry,          \* Last epoch in which the ticket may pay anyone but the swap service
    TicketLife,      \* Most epochs a payee's receiving ticket has left, from the payee's newest learned epoch, when paid
    SoftExpiry,      \* Soft-expiry epochs, counted from EarlierExpiry
    SoftExpiryRule,  \* Whether later payees apply the soft-expiry rule
    FirstPayeeRule,  \* Whether the first payee applies the soft-expiry rule
    RefuseAtDeadline, \* Whether payees also refuse a soft-expiry deadline equal to their sync deadline
    EarlierExpiry,   \* Earliest expiry of any ticket in the tokens' history
    Stale,           \* Seen-root age limit: a payee accepts an entry dated up to Stale epochs before its newest learned epoch
    PayeeLag,        \* Most epochs a payee's newest learned epoch may be behind now when it is paid
    RollBudget,      \* Most early rolls between two regular updates
    G,               \* Receiving margin: an entry to a ticket is dated at least G epochs before its expiry
    SchemaRecovery,  \* Whether the schema allows recovery after a loss of tokens it tags
    Tagged,          \* Whether the ticket's tokens carry its schema's tag, so its recovery rule applies
    RedeemEnd,       \* The tokens' redemption period ends then; after it they are worthless
    RecordEnd,       \* Last epoch in which an entry from a point on this ticket is recorded
    MaxTime,         \* Bound on time
    TokenExpiry,     \* The tokens' own expiry; it caps their soft-expiry deadline
    RuleCapped,      \* Whether payees test the soft-expiry deadline with that cap
    Big,             \* Tokens whose amount exceeds the ticket's maximum per entry
    ReturnDest,      \* Whether the ticket names a return destination, the one place a shard lets its exits pay, whole
    CapExits,        \* Whether the maximum per entry caps an exit that pays anywhere but a return destination
    ReturnEnforced   \* Whether a shard refuses an exit of a ticket that names a return destination paid out anywhere else

ASSUME Stranded \subseteq Toks
ASSUME Big \subseteq Toks
ASSUME HolderKind \in {"honest", "lost", "dishonest"}
ASSUME EarlierExpiry <= Expiry
ASSUME RecordEnd <= RedeemEnd
ASSUME TokenExpiry <= RedeemEnd
ASSUME Tagged => SchemaTicket

VARIABLES
    now,        \* Current epoch, the network's
    rolls,      \* Early rolls since the last regular update
    spends,     \* Payments: set of [o, te, syncs, upd], te the payee's sync deadline, upd
                \* the regular updates since it was paid, counted up to two (HasInterval)
    recorded,   \* Tokens whose payment is recorded
    moved,      \* Moves to the swap service: set of [o, how, by, to], how in {"leftover", "recovery"},
                \* by the recovery wallet in Wallets, or "holder" for a leftover, to where its
                \* signer had the swap service pay it out: "return", the ticket's return
                \* destination, or "tag", a payout tag of the signer's own choosing
    relays,     \* Later payees of unrecorded payments: set of [o, te, upd], as in spends
    lost        \* Whether the holder's device is lost

vars == <<now, rolls, spends, recorded, moved, relays, lost>>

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

\* Where the signer of an exit, a leftover or a recovery entry, may have it
\* paid out: under a payout tag of its own choosing, or, if the ticket
\* names one, to its return destination.
Dests == IF ReturnDest THEN {"return", "tag"} ELSE {"tag"}

\* A signer acting on the holder's record, the holder or its own recovery
\* wallet, names the return destination of a ticket that has one. Any other
\* signer, a dishonest holder or a recovery wallet after a loss, names
\* either.
SignerNames(to) == (HasRecord /\ ReturnDest) => to = "return"

\* The shard records o's exit paid out to `to`: under ReturnEnforced it
\* refuses an exit of a ticket that names a return destination paid out
\* anywhere else; an exit paid out to the return destination moves any
\* token whole; one paid out anywhere else is held to the maximum per entry
\* under CapExits.
ExitAllowed(o, to) ==
    /\ (ReturnDest /\ ReturnEnforced) => to = "return"
    /\ to = "return" \/ (o \in Big => ~CapExits)

\* The tokens' soft-expiry deadline, capped by their token expiry; recovery
\* opens at it. Under RuleCapped = FALSE payees test only the uncapped one.
UncappedDeadline == EarlierExpiry + SoftExpiry
SoftDeadline == IF TokenExpiry < UncappedDeadline THEN TokenExpiry ELSE UncappedDeadline
RuleDeadline == IF RuleCapped THEN SoftDeadline ELSE UncappedDeadline

\* The holder itself received the tokens under the soft-expiry rule, so their
\* soft-expiry deadline falls after this ticket's expiry.
ASSUME SoftDeadline > Expiry
\* A payment is possible: dated by a fresh root, to a payee with a fresh view
\* on a ticket expiring G epochs later, before the soft-expiry deadline.
ASSUME G <= TicketLife /\ G < SoftDeadline
\* A payee's sync deadline is never already past when it is paid: G covers
\* at least the backdating and the lag. Beyond that, no safety property
\* depends on G; HasInterval does.
ASSUME G >= Stale + PayeeLag

Max2(a, b) == IF a >= b THEN a ELSE b
Minus(a, b) == IF a >= b THEN a - b ELSE 0

\* A payee's newest learned epoch when it is paid: up to PayeeLag behind now.
Views == Minus(now, PayeeLag)..now

\* The dates, seen roots, a payee whose newest learned epoch is v accepts:
\* no more than Stale epochs older than v, and no later than now. A payer
\* that has a newer root than v teaches the payee its epoch.
Dates(v) == Minus(v, Stale)..now

\* The sync deadlines a payee whose newest learned epoch is v may have, for
\* an entry dated d: the expiry of the ticket it receives on, unexpired in
\* the payee's newest learned epoch, max(v, d), and expiring within
\* TicketLife epochs of it, and at least G epochs after d (the receiving
\* margin).
Deadlines(v, d) == {te \in (d + G)..(Max2(v, d) + TicketLife) : te >= v}

\* A payee whose sync deadline is te accepts the token under the soft-expiry
\* rule: the token's soft-expiry deadline falls after te.
RuleAccepts(te) ==
    IF RefuseAtDeadline THEN te < RuleDeadline ELSE te <= RuleDeadline

Init ==
    /\ now = 0
    /\ rolls = 0
    /\ spends = {}
    /\ recorded = {}
    /\ moved = {}
    /\ relays = {}
    /\ lost = FALSE

\* A payee that syncs, and a later payee in an offline chain, records by its
\* sync deadline: the epoch doesn't pass that deadline with its payment
\* unrecorded.
Overdue ==
    \/ \E s \in spends : s.syncs /\ now >= s.te /\ s.o \notin Gone
    \/ \E r \in relays : now >= r.te /\ r.o \notin Gone

\* One more regular update since a payment, counted up to two.
Bump(n) == IF n >= 2 THEN 2 ELSE n + 1

\* The next epoch, at a regular update.
Tick ==
    /\ now < MaxTime
    /\ ~Overdue
    /\ now' = now + 1
    /\ rolls' = 0
    /\ spends' = {[s EXCEPT !.upd = Bump(@)] : s \in spends}
    /\ relays' = {[r EXCEPT !.upd = Bump(@)] : r \in relays}
    /\ UNCHANGED <<recorded, moved, lost>>

\* The next epoch, rolled early, within the roll budget.
Roll ==
    /\ now < MaxTime
    /\ ~Overdue
    /\ rolls < RollBudget
    /\ now' = now + 1
    /\ rolls' = rolls + 1
    /\ UNCHANGED <<spends, recorded, moved, relays, lost>>

\* A payment under o's transfer key, dated d by expiry and by the token
\* expiry, to a first payee whose newest learned epoch is v, by which the
\* paying ticket hasn't expired, which accepts the date, receives on a
\* ticket with at least G epochs left after it, and applies the soft-expiry
\* rule to its sync deadline if FirstPayeeRule. (A
\* stranded token may have been paid in the same transfer tree as the token
\* that used its key.) An honest holder never pays a token it moved; schema
\* hardware refuses a key that signed, as it did for a leftover move. A
\* recovery entry is signed by a recovery ticket, not the transfer key, so
\* a dishonest holder may still pay a token its own recovery wallet moved:
\* that payment loses to the recovery, and the payee's rules, not the
\* hardware, keep a payee that syncs from accepting it, since its sync
\* deadline falls before the soft-expiry deadline and not before the epoch
\* it is paid in.
Spend(o) ==
    /\ ~lost
    /\ o \notin Paid
    /\ (\E m \in moved : m.o = o /\ m.how = "leftover") => MaySignAgain(o)
    /\ o \notin Gone \/ ~HasRecord
    /\ \E v \in Views : \E d \in Dates(v) :
         /\ d <= Expiry /\ d <= TokenExpiry /\ v <= Expiry
         /\ \E te \in Deadlines(v, d), syncs \in BOOLEAN :
              /\ FirstPayeeRule => RuleAccepts(te)
              /\ spends' = spends \cup {[o |-> o, te |-> te, syncs |-> syncs, upd |-> 0]}
    /\ UNCHANGED <<now, rolls, recorded, moved, relays, lost>>

\* A payee that won't sync pays o on, offline, in an entry dated by its
\* receiving ticket's expiry, to a later payee who will, by whose newest
\* learned epoch that ticket hasn't expired, under the same checks as a
\* first payee's, with the soft-expiry rule if it applies. (That
\* the entry's seen root is no earlier than the one it extends isn't
\* modelled, which only widens the dates a payer may use.)
Relay(o) ==
    /\ ~\E r \in relays : r.o = o
    /\ o \notin Gone
    /\ \E s \in spends : \E v \in Views : \E d \in Dates(v) :
         /\ s.o = o /\ ~s.syncs /\ d <= s.te /\ v <= s.te
         /\ \E te \in Deadlines(v, d) :
              /\ SoftExpiryRule => RuleAccepts(te)
              /\ relays' = relays \cup {[o |-> o, te |-> te, upd |-> 0]}
    /\ UNCHANGED <<now, rolls, spends, recorded, moved, lost>>

\* The payee or a later payee syncs, in time or late, or the
\* holder submits; the tokenmap records it if the token has no recorded
\* entry from that point, until RecordEnd.
Record(s) ==
    /\ s \in spends
    /\ now <= RecordEnd
    /\ s.o \notin Gone
    /\ recorded' = recorded \cup {s.o}
    /\ UNCHANGED <<now, rolls, spends, moved, relays, lost>>

LoseDevice ==
    /\ HolderKind = "lost"
    /\ ~lost
    /\ lost' = TRUE
    /\ UNCHANGED <<now, rolls, spends, recorded, moved, relays>>

\* After expiry, until RecordEnd, the holder moves a leftover to the swap
\* service under the same transfer key as any payment of it, whole, paid
\* out where the holder names (SignerNames), if the shard records an exit
\* paid out there (ExitAllowed). A stranded token leaves by Recover instead.
Leftover(o) ==
    /\ now > Expiry /\ now <= RecordEnd
    /\ ~lost
    /\ o \notin Stranded
    /\ o \notin Gone
    /\ o \in Paid => MaySignAgain(o)
    /\ \E to \in Dests :
         /\ SignerNames(to) /\ ExitAllowed(o, to)
         /\ moved' = moved \cup {[o |-> o, how |-> "leftover", by |-> "holder", to |-> to]}
    /\ UNCHANGED <<now, rolls, spends, recorded, relays, lost>>

\* From the soft-expiry deadline, until RecordEnd, recovery wallet w moves
\* a token to the swap service with a fresh recovery ticket. Without the
\* holder's record (a lost device, or a dishonest holder claiming to be
\* one), the holder's own recovery wallet moves any token, whatever its
\* tags, since the shard accepts it from the holder's own recovery nym
\* without knowing whether the token is stranded; another recovery wallet
\* moves any token unless its tag names a schema that doesn't allow
\* recovery. With the record, the holder's own recovery wallet moves a
\* stranded token the holder never paid out, whatever the schema. The entry
\* obeys the old ticket's policy: it moves the token whole, paid out where
\* the recovery wallet names (SignerNames), and the shard records it only
\* if the old ticket's policy lets an exit pay there, whichever recovery
\* wallet signs (ExitAllowed).
Recover(o, w) ==
    /\ now >= SoftDeadline /\ now <= RecordEnd
    /\ \/ w = "own" /\ ~HasRecord
       \/ w = "own" /\ HasRecord /\ o \in Stranded /\ o \notin Paid
       \/ w = "other" /\ ~HasRecord /\ (Tagged => SchemaRecovery)
    /\ o \notin Gone
    /\ \E to \in Dests :
         /\ SignerNames(to) /\ ExitAllowed(o, to)
         /\ moved' = moved \cup {[o |-> o, how |-> "recovery", by |-> w, to |-> to]}
    /\ UNCHANGED <<now, rolls, spends, recorded, relays, lost>>

Next ==
    \/ Tick \/ Roll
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

\* A payee that syncs, recording by its sync deadline, is never displaced,
\* unless by a dishonest holder of a default-schema ticket, as by any double
\* spend. It rests on the soft-expiry rule, not on the receiving margin.
SyncedPayeeSafe ==
    (HolderKind # "dishonest" \/ Enforced) =>
        \A s \in spends : s.syncs => s.o \notin MovedToks

\* No recovery entry ever displaces a payee, or a later payee in an offline
\* chain, that syncs by its sync deadline. Expected to FAIL without the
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
\* only if neither it nor a later payee in an offline chain syncs:
\* prevention holds for every payee that syncs.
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
\* recovery forks a token whose payee didn't sync, a
\* late payee; also on a schema ticket with genuine hardware for a token
\* whose tag names a schema that forbids recovery, which the holder's own
\* recovery wallet moves once the member restores its TTC secret.
NoForkEver ==
    Paid \cap MovedToks = {}

\* Every payee displaced, whether it syncs in time, late or never, is
\* displaced by a dishonest holder of a ticket whose hardware doesn't stop
\* it, as by any double spend, or by a recovery entry, and then only if
\* neither it nor a later payee in an offline chain syncs by its sync
\* deadline.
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
\*     never paid out as a leftover, unless the token is stranded, also a
\*     token above the ticket's maximum per entry;
\*   - from the soft-expiry deadline, a recovery wallet can still move every
\*     token not yet moved or recorded of a lost holder, whatever its tags,
\*     and every stranded token a holder with its record never paid out,
\*     also a token above the old ticket's maximum per entry.
\* Expected to FAIL with RecordEnd < RedeemEnd, or with a token above the
\* maximum per entry on a ticket that names no return destination and whose
\* maximum caps its exits.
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

\* A capped ticket's leftovers always have an exit. Until RedeemEnd, every
\* token above the ticket's maximum per entry, not yet moved or recorded,
\* can leave whole: after expiry, as a leftover, if a holder with its record
\* never paid it out and it isn't stranded; and from the soft-expiry
\* deadline, by a recovery wallet, if the holder's device is lost or the
\* token is stranded and never paid out. Expected to FAIL on a ticket with a
\* maximum per entry that names no return destination, whose maximum caps
\* its exits.
CappedHasExit ==
    \A o \in Big \ Gone :
        now <= RedeemEnd =>
            /\ (HasRecord /\ now > Expiry /\ o \notin Stranded \cup Paid) => ENABLED Leftover(o)
            /\ (/\ now >= SoftDeadline
                /\ \/ lost
                   \/ HasRecord /\ o \in Stranded \ Paid) =>
                   ENABLED (\E w \in Wallets : Recover(o, w))

\* The maximum per entry bounds what one signature sends to anyone but the
\* return destination: no exit carries a token above it anywhere else,
\* whoever signs and whatever destination the signer names, a dishonest
\* holder or a recovery wallet included. Expected to FAIL on a ticket with
\* a maximum per entry that names no return destination, whose maximum
\* doesn't cap its exits, and on one that names a return destination whose
\* shard records an exit paid out anywhere else (ReturnEnforced = FALSE,
\* with no cap on exits).
MaxBounds ==
    \A m \in moved : m.o \in Big => m.to = "return"

\* Every exit of a ticket that names a return destination is paid out to
\* it, a token within the maximum per entry included, whoever signs and
\* whatever destination the signer names: the shard refuses any other.
\* Expected to FAIL with ReturnEnforced = FALSE.
ExitsToReturn ==
    ReturnDest => \A m \in moved : m.to = "return"

\* Every payment leaves its payee, and every later payee in an offline chain,
\* at least one whole regular interval to sync: by the time the epoch
\* reaches its sync deadline, two regular updates have come since it was
\* paid, however the early rolls fell. Expected to FAIL with a receiving
\* margin below 2 * (RollBudget + 1) + Stale + PayeeLag.
HasInterval ==
    /\ \A s \in spends : now >= s.te => s.upd >= 2
    /\ \A r \in relays : now >= r.te => r.upd >= 2

=============================================================================
