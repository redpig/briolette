---------------------------- MODULE StaticPickup ----------------------------
(*
 * A payment to a static address in the Briolette v2 core design: a hold
 * with one side (Hold.tla), settled by the token's shard from the
 * tokenmap's record, read by a verifier, with no arbiter.
 *
 * A static address commits to a many-time hash-based signing key of its
 * owner's own; the address is the hash of that key's public key and a
 * salt. The payer takes the address from a code or link and locks one
 * token to it (Lock): a self-transfer under a joint tag naming the address
 * in place of a destination ticket, an expiry, the transaction hash of the
 * token's claim, which the payer salts itself, and a payout tag for a
 * timeout. One signature, offline if need be; the token stays on the
 * paying ticket. The token lives in one shard of the tokenmap, which
 * starts each epoch when the clerk's epoch update reaches it (StartEpoch);
 * the clerk rolls no epoch forward while the shard hasn't started the
 * current one. The lock's cut-off is the epoch after its expiry starting
 * at the shard.
 *
 * The lock's amount and expiry. The shard records a lock only if its
 * amount is within the paying ticket's maximum per entry, which doesn't
 * depend on the destination, so an oversized lock is refused at the lock,
 * and its expiry is within the margins of any agreement (LockValid): at
 * least G epochs after the lock's seen root, no later than the paying
 * ticket's expiry or the token's expiry, at least G + 2 epochs before the
 * token's soft-expiry deadline, and with the token's redemption period
 * ending at least G + 1 epochs after its claim close, the expiry plus
 * G + 2. The paying wallet's rule is that the lock lasts as long as it
 * can: an honest payer locks, within its ticket's maximum per entry, to the
 * latest expiry those margins allow (MaxExp); a dishonest one to any expiry
 * they allow, a shorter one included, and any amount. The shard can't tell
 * a shorter expiry from the wallet rule's: the rule is the paying wallet's,
 * and an owner reads the expiry in the posted lock before it delivers.
 *
 * Posting (Post). The payer records the lock through a verifier, until
 * its cut-off. Recording a lock needs only its entry, which only the
 * payer holds: a payment with no reply has no channel to the owner. An
 * honest payer posts by the expiry (Overdue). A dishonest payer may sign a
 * second entry from the lock point, another lock or a spend elsewhere,
 * and the shard records whichever comes first from the point; two entries
 * from the point are the payer's key signing twice, evidence against it.
 * A spend elsewhere recorded first leaves a lock over a spent token, which
 * never records and has no pickup, timeout or recovery.
 *
 * Pickup. The owner, having found the posted lock through a verifier,
 * signs a pickup with the address key (SignPickup), over the lock point
 * and the destination ticket and key index it names, and has it recorded
 * (RecordPickup) once the lock is recorded and before the cut-off. The
 * shard checks the signature against the key's public key and the salt the
 * pickup shows, records only the first pickup of a lock, refusing a
 * second, and refuses a pickup whose claim would fail the checks of any
 * entry to the named ticket (ClaimPasses): those that depend on the
 * destination (DestPasses), the token's restriction tags, the paying
 * ticket's allowed destinations and, for a ticket whose group number is
 * revoked, a date at or after the revocation; and the paying ticket's
 * maximum per entry, which a recorded lock already passed. A refused
 * pickup isn't recorded, so another may follow before the cut-off. In the
 * same step the shard records the lock's claim, completed from the pickup:
 * the one entry the lock and the pickup fix, with the lock's seen root,
 * landing on the named ticket under the named key index. The claim records
 * in the pickup's own step, before the cut-off, so the claim close plays
 * no part.
 *
 * Destination tickets: "own", a ticket of the owner's; "alt", any other
 * ticket the owner names, another of its own or an accomplice's; and
 * "thief", the ticket of a thief holding the address key. From ExcludeAt
 * the owner is excluded: "own" carries a revoked group number, and an
 * entry to it dated at or after ExcludeAt is refused, the claim being
 * dated by the lock's seen root; its other tickets ("alt") keep working.
 * The address key is the owner's own, so an excluded owner still picks up
 * onto any ticket the checks let through.
 *
 * Outcomes, recorded in the token's shard, the first recorded winning:
 *   "claim"  the claim to the ticket the first recorded pickup names;
 *   "swap"   the timeout (Timeout): the payer, online, shows its payout
 *            tag's opening, and the token goes to the swap service, which
 *            pays the payer under that tag; on either ground: the lock
 *            recorded and past its cut-off with no pickup recorded, or the
 *            lock missing its own cut-off, recorded together with the
 *            timeout. No timeout from a listed ticket's lock records (the
 *            paying ticket on the clerk's list of tickets named by
 *            evidence from ListedAt), nor one whose committed payout fails
 *            the paying ticket's policy (badPayout, a dishonest payer's);
 *   "rec"    recovered from the lock point, or from the point before a
 *            lock never recorded, from the token's soft-expiry deadline:
 *            by the payer's recovery wallet, or, from a listed ticket, by
 *            the authority's legal-identity recovery, which settles with
 *            the holder; either way the payer's side (Recover);
 *   "spent"  a spend elsewhere from the lock point, recorded first.
 * A static payment writes no bars and no marks. A pickup records only
 * before the cut-off and a timeout only after it, and the lock's expiry
 * falls G + 2 epochs before the soft-expiry deadline, so a recordable
 * pickup never meets a recordable timeout or recovery (OneExit).
 *
 * The owner. An honest owner signs one pickup, to a ticket of its own
 * whose claim passes the checks that depend on the destination, which it
 * reads offline from the lock entry (the paying ticket's leaf, with its
 * allowed destinations, and the token's tags) before it names one; the
 * amount within the paying ticket's maximum per entry it leaves to the
 * shard, which checked it at the lock. It delivers only by its own policy
 * (Deliver): under OwnerWaits only once its own pickup is recorded;
 * otherwise once a verifier confirms the lock posted with no pickup
 * recorded, while its newest learned epoch is at least the tolerated lag,
 * PayeeLag, before the posted lock's expiry, and only if it can name a
 * ticket of its own that those checks let through. Under OwnerSyncs an
 * owner that delivered against a posted lock has its pickup recorded by
 * the lock's expiry (Overdue). A dishonest owner signs pickups to "own"
 * and "alt", as many as it likes. A thief holding the address key
 * (KeyStolen) signs pickups to its own ticket: a stolen address key is the
 * owner's loss, like any stolen key, and payers keep paying the address;
 * an owner that delivers only once its own pickup is recorded (OwnerWaits)
 * is never short.
 *
 * Onward payees (Onward). Whoever holds a pickup, the owner or the thief,
 * holds the claim entry it fixes and may pay the token on from it. A claim
 * is a completion: it carries no signature and is valid only by the
 * tokenmap's record, so a later payee can check it only online, through a
 * verifier that reports it recorded; an online payee accepts only then.
 * An offline payee checks nothing about it, at its own risk. The onward
 * payee's own entry, recorded first from the claim's point (Claim 8),
 * isn't modelled: only the claim it rests on.
 *
 * Epochs are sequence numbers. The clerk advances the epoch, now, by one
 * at each update (Tick); regular and early updates aren't told apart,
 * since no property here counts regular intervals (Hold.tla checks a
 * party's interval before the expiry and after the cut-off). A party's
 * newest learned epoch is up to PayeeLag behind now; a dishonest payer may
 * date its lock up to Stale epochs older than that.
 *
 * Not modelled: the swap service's payout, the key indices themselves
 * (the claim's next key is the index the pickup names, which the shard
 * checks is in the named ticket's tree), the address key's own signing
 * state, and splits: the payer locks one token whole.
 *
 * Sanity variants, each switching off one rule:
 *   MaxAtLock = FALSE           a shard records a lock above the paying
 *                               ticket's maximum per entry, and refuses
 *                               only its pickups, so the lock times out;
 *   ShardChecksExpiry = FALSE   a shard records a lock whatever its expiry,
 *                               so long as it falls G epochs after the
 *                               lock's seen root;
 *   ShardChecksPolicy = FALSE   a shard records a pickup whose claim fails
 *                               the checks of an entry to its ticket;
 *   FirstPickupOnly = FALSE     a shard records a second pickup of a lock,
 *                               and its claim, beside the first;
 *   TimeoutAfterCutOff = FALSE  a shard records a timeout before the
 *                               lock's cut-off.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    DishonestPayer,     \* The payer signs anything its key lets it, withholds the post, presents a timeout at any time
    DishonestOwner,     \* The owner signs pickups to any ticket it names, as many as it likes
    KeyStolen,          \* A thief holds the address key and picks up to its own ticket
    OwnerWaits,         \* An honest owner delivers only once its own pickup is recorded
    OwnerSyncs,         \* An honest owner that delivered against a posted lock has its pickup recorded by the expiry
    PayerMayLose,       \* The payer may lose its wallet, after which only its recovery acts for it
    PolicyDests,        \* Destination tickets the paying ticket's allowed destinations let through
    TagDests,           \* Destination tickets the token's restriction tags allow
    ExcludeAt,          \* From this epoch the owner is excluded: an entry to "own" dated at or after it is refused
    ListedAt,           \* From this epoch the paying ticket is on the clerk's list of tickets named by evidence
    TicketExp,          \* The paying ticket's expiry
    SoftDeadline,       \* The token's soft-expiry deadline
    TokenExpiry,        \* The token's own expiry, at or after its soft-expiry deadline
    RedeemEnd,          \* The end of the token's redemption period
    G,                  \* Margin: a lock's expiry falls at least G epochs after its seen root
    Stale,              \* Seen-root age limit: a lock dated up to Stale epochs before the payer's newest learned epoch
    PayeeLag,           \* Most epochs a party's newest learned epoch may be behind now
    MaxTime,            \* Bound on time
    MaxAtLock,          \* A shard records a lock only within the paying ticket's maximum per entry
    ShardChecksExpiry,  \* A shard records a lock only within the margins of an agreement
    ShardChecksPolicy,  \* A shard refuses a pickup whose claim would fail the checks of an entry to its ticket
    FirstPickupOnly,    \* A shard records only the first pickup of a lock
    TimeoutAfterCutOff  \* A shard records a timeout only after the lock's cut-off

\* The tickets a pickup may name: the owner's, another the owner names, the
\* thief's.
Dests == {"own", "alt", "thief"}
OwnerDests == {"own", "alt"}

ASSUME PolicyDests \subseteq Dests /\ TagDests \subseteq Dests
ASSUME SoftDeadline <= TokenExpiry /\ TokenExpiry < RedeemEnd
\* A party's view is never so far behind, nor a date so old, that G can't
\* cover it.
ASSUME G >= Stale + PayeeLag

Min2(a, b) == IF a <= b THEN a ELSE b
Minus(a, b) == IF a >= b THEN a - b ELSE 0

\* The latest expiry the margins allow, the paying wallet's rule: no later
\* than the paying ticket's expiry or the token's expiry, at least G + 2
\* epochs before the token's soft-expiry deadline, and with the token's
\* redemption period ending at least G + 1 epochs after the claim close,
\* the expiry plus G + 2.
MaxExp ==
    Min2(Min2(TicketExp, TokenExpiry),
         Min2(Minus(SoftDeadline, G + 2), Minus(RedeemEnd, (G + 1) + (G + 2))))

\* A lock is possible: dated by a fresh root, G epochs before MaxExp.
ASSUME MaxExp >= G

\* An entry the payer's key signs from the token's point: a lock to the
\* static address ("addr"), or a spend elsewhere ("else"); over: its amount
\* is above the paying ticket's maximum per entry.
NoLock == [exp |-> 0, date |-> 0, to |-> "none", over |-> FALSE]

VARIABLES
    now,       \* Current epoch, the network's
    ep,        \* The epoch the token's shard has started, now or one behind it
    signed,    \* Entries the payer's key signed from the token's point: [exp, date, to, over]
    lock,      \* The lock recorded in the shard (NoLock if none)
    out,       \* What is recorded from the lock point: "none", "claim", "swap", "rec" or "spent"
    picks,     \* Destination tickets of pickups the address key signed
    pickRec,   \* Destination tickets of recorded pickups, each recorded with its claim
    pickEp,    \* The shard's epoch when the first pickup was recorded
    delivered, \* The honest owner delivered against the payment
    lost,      \* The payer's wallet is lost
    badPayout, \* The payer committed a payout tag its ticket's policy refuses
    onward     \* Later payees of the token, each [d, online]: paid on from the claim to d

vars == <<now, ep, signed, lock, out, picks, pickRec, pickEp, delivered, lost, badPayout, onward>>

Init ==
    /\ now = 0 /\ ep = 0
    /\ signed = {} /\ lock = NoLock /\ out = "none"
    /\ picks = {} /\ pickRec = {} /\ pickEp = 0
    /\ delivered = FALSE /\ lost = FALSE /\ badPayout = FALSE
    /\ onward = {}

\* A party's newest learned epoch: up to PayeeLag behind now.
Views == Minus(now, PayeeLag)..now

\* The dates a lock may carry for a payer whose newest learned epoch is v:
\* no more than Stale epochs older than v, and no later than now.
Dates(v) == Minus(v, Stale)..now

\* The shard records lock l: a lock to the static address, at least G
\* epochs after its seen root, dated before the paying ticket is listed,
\* under MaxAtLock within the paying ticket's maximum per entry, and, under
\* ShardChecksExpiry, within the margins (MaxExp).
LockValid(l) ==
    /\ l.to = "addr"
    /\ l.date + G <= l.exp
    /\ l.date < ListedAt
    /\ MaxAtLock => ~l.over
    /\ ShardChecksExpiry => l.exp <= MaxExp

\* The shard is past lock l's cut-off: the epoch after its expiry has
\* started there.
PastCutOff(l) == ep > l.exp

\* The claim a pickup naming ticket d fixes passes the checks of any entry
\* to d that depend on its destination: the token's restriction tags, the
\* paying ticket's allowed destinations, and no entry to the excluded
\* owner's revoked ticket dated at or after its revocation (the claim
\* carries the lock's seen root).
DestPasses(d) ==
    /\ d \in PolicyDests /\ d \in TagDests
    /\ ~(d = "own" /\ lock.date >= ExcludeAt)

\* The claim passes every check of an entry to d: those, and the paying
\* ticket's maximum per entry.
ClaimPasses(d) == DestPasses(d) /\ ~lock.over

\* A pickup could still record: the lock is recorded and before its
\* cut-off, nothing is recorded from its point, and some pickup passes the
\* shard's checks.
PickupOpen ==
    /\ lock # NoLock /\ ~PastCutOff(lock) /\ out = "none"
    /\ ShardChecksPolicy => \E d \in Dests : ClaimPasses(d)

\* An honest party may act offline against expiry e: its own newest
\* learned epoch is at least the tolerated lag before it.
ByOwnExpiry(e) == \E v \in Views : v + PayeeLag <= e

\* An honest payer posts its lock by the expiry; an honest owner that
\* delivered against a posted lock, under OwnerSyncs, has its pickup
\* recorded by the lock's expiry: the epoch doesn't pass the expiry with
\* either still to do.
Overdue ==
    \/ /\ ~DishonestPayer /\ ~lost /\ lock = NoLock /\ out = "none"
       /\ \E l \in signed : LockValid(l) /\ now >= l.exp /\ ~PastCutOff(l)
    \/ /\ ~DishonestOwner /\ ~OwnerWaits /\ OwnerSyncs /\ delivered
       /\ PickupOpen /\ now >= lock.exp

\* The next epoch, once the shard has started the current one.
Tick ==
    /\ now < MaxTime /\ ~Overdue /\ ep = now
    /\ now' = now + 1
    /\ UNCHANGED <<ep, signed, lock, out, picks, pickRec, pickEp, delivered, lost, badPayout, onward>>

\* The clerk's epoch update reaches the shard, which starts the current
\* epoch.
StartEpoch ==
    /\ ep < now
    /\ ep' = now
    /\ UNCHANGED <<now, signed, lock, out, picks, pickRec, pickEp, delivered, lost, badPayout, onward>>

\* The payer's key signs an entry from the token's point. An honest payer
\* signs one lock, within its ticket's maximum per entry, to the latest
\* expiry the margins allow, dated by its own newest learned epoch. A
\* dishonest payer signs up to two entries: a lock of any amount, above its
\* ticket's maximum per entry or within it, to any expiry the shard records,
\* dated up to Stale epochs before its newest learned epoch (under
\* ShardChecksExpiry = FALSE, any expiry up to MaxTime), or a spend
\* elsewhere; and it may commit a payout tag its ticket's policy refuses.
Lock ==
    /\ ~lost /\ out = "none"
    /\ IF DishonestPayer
       THEN /\ Cardinality(signed) < 2
            /\ \/ \E v \in Views : \E d \in Dates(v) : \E o \in BOOLEAN :
                    \E e \in (d + G)..(IF ShardChecksExpiry THEN MaxExp ELSE MaxTime) :
                       signed' = signed \cup {[exp |-> e, date |-> d, to |-> "addr", over |-> o]}
               \/ signed' = signed \cup {[exp |-> 0, date |-> 0, to |-> "else", over |-> FALSE]}
            /\ \E b \in BOOLEAN : badPayout' = (badPayout \/ b)
       ELSE /\ signed = {}
            /\ \E v \in Views :
                 /\ v + G <= MaxExp
                 /\ signed' = {[exp |-> MaxExp, date |-> v, to |-> "addr", over |-> FALSE]}
            /\ UNCHANGED badPayout
    /\ signed' # signed
    /\ UNCHANGED <<now, ep, lock, out, picks, pickRec, pickEp, delivered, lost, onward>>

\* The payer posts an entry it signed, through a verifier, as the first
\* entry from the token's point: a lock only if the shard's checks pass and
\* before its own cut-off; a spend elsewhere recorded first leaves a lock
\* over a spent token, which never records.
Post(l) ==
    /\ l \in signed /\ ~lost /\ lock = NoLock /\ out = "none"
    /\ IF l.to = "else"
       THEN out' = "spent" /\ UNCHANGED lock
       ELSE /\ LockValid(l) /\ ~PastCutOff(l)
            /\ lock' = l /\ UNCHANGED out
    /\ UNCHANGED <<now, ep, signed, picks, pickRec, pickEp, delivered, lost, badPayout, onward>>

\* The address key signs a pickup of the posted lock, naming ticket d: the
\* honest owner one, to a ticket of its own whose claim passes the checks
\* that depend on the destination; a dishonest owner any of its tickets or
\* an accomplice's, as many as it likes; a thief holding the key, its own
\* ticket.
SignPickup(d) ==
    /\ lock # NoLock /\ d \notin picks
    /\ \/ d \in OwnerDests /\ DishonestOwner
       \/ d \in OwnerDests /\ ~DishonestOwner /\ picks \cap OwnerDests = {} /\ DestPasses(d)
       \/ d = "thief" /\ KeyStolen
    /\ picks' = picks \cup {d}
    /\ UNCHANGED <<now, ep, signed, lock, out, pickRec, pickEp, delivered, lost, badPayout, onward>>

\* A verifier records the pickup to d, once the lock is recorded and before
\* its cut-off, as the first pickup of the lock (under FirstPickupOnly =
\* FALSE, a further one beside it), if its claim passes the checks of an
\* entry to d (under ShardChecksPolicy), and in the same step the lock's
\* claim, completed from the pickup, to d.
RecordPickup(d) ==
    /\ d \in picks /\ lock # NoLock /\ ~PastCutOff(lock)
    /\ \/ out = "none"
       \/ ~FirstPickupOnly /\ out = "claim" /\ d \notin pickRec
    /\ ShardChecksPolicy => ClaimPasses(d)
    /\ pickRec' = pickRec \cup {d}
    /\ out' = "claim"
    /\ pickEp' = IF pickRec = {} THEN ep ELSE pickEp
    /\ UNCHANGED <<now, ep, signed, lock, picks, delivered, lost, badPayout, onward>>

\* The honest owner delivers, by its own policy: under OwnerWaits once its
\* own pickup is recorded; otherwise once a verifier confirms the lock
\* posted with no pickup recorded, while its newest learned epoch is at
\* least its lag before the posted lock's expiry, and only if it can name
\* a ticket of its own whose claim passes the checks that depend on the
\* destination.
Deliver ==
    /\ ~DishonestOwner /\ ~delivered
    /\ IF OwnerWaits
       THEN out = "claim" /\ pickRec \cap OwnerDests # {}
       ELSE /\ lock # NoLock /\ out = "none" /\ ByOwnExpiry(lock.exp)
            /\ \E d \in OwnerDests : DestPasses(d)
    /\ delivered' = TRUE
    /\ UNCHANGED <<now, ep, signed, lock, out, picks, pickRec, pickEp, lost, badPayout, onward>>

\* The payer, online, presents the timeout with its payout tag's opening:
\* the token's entry to the swap service, which pays the payer under that
\* tag. The shard records it, until the token's redemption period ends,
\* while nothing is recorded from the lock point, unless the paying
\* ticket is listed or the committed payout fails its policy, on either
\* ground: the lock recorded and the shard past its cut-off (no pickup
\* recorded, since nothing is), or a lock the payer signed missing its own
\* cut-off, recorded together with the timeout. Under TimeoutAfterCutOff =
\* FALSE the shard doesn't wait for the cut-off, and a dishonest payer
\* presents the timeout whenever it likes; an honest one only after the
\* cut-off.
Timeout ==
    /\ ~lost /\ out = "none" /\ ~badPayout
    /\ ep <= RedeemEnd /\ ep < ListedAt
    /\ \/ /\ lock # NoLock
          /\ (TimeoutAfterCutOff \/ ~DishonestPayer) => PastCutOff(lock)
       \/ /\ lock = NoLock
          /\ \E l \in signed :
               /\ LockValid(l)
               /\ (TimeoutAfterCutOff \/ ~DishonestPayer) => PastCutOff(l)
    /\ out' = "swap"
    /\ UNCHANGED <<now, ep, signed, lock, picks, pickRec, pickEp, delivered, lost, badPayout, onward>>

\* From the token's soft-expiry deadline at its shard, until its
\* redemption period ends, with nothing recorded from the lock point, the
\* token is recovered on the payer's side: by its recovery wallet, or from
\* a listed ticket by the authority's legal-identity recovery; from the
\* lock point if the lock is recorded, or else from the point before it.
Recover ==
    /\ signed # {} /\ out = "none"
    /\ ep >= SoftDeadline /\ ep <= RedeemEnd
    /\ out' = "rec"
    /\ UNCHANGED <<now, ep, signed, lock, picks, pickRec, pickEp, delivered, lost, badPayout, onward>>

\* The payer loses its wallet: it posts nothing more and presents no
\* timeout.
LoseWallet ==
    /\ PayerMayLose /\ ~lost
    /\ lost' = TRUE
    /\ UNCHANGED <<now, ep, signed, lock, out, picks, pickRec, pickEp, delivered, badPayout, onward>>

\* Whoever holds a pickup to d, the owner or the thief, pays the token on
\* from the claim it fixes: to an online payee, which accepts only once a
\* verifier reports that claim recorded, or to an offline one, which can
\* check nothing about it.
Onward(d, online) ==
    /\ d \in picks
    /\ [d |-> d, online |-> online] \notin onward
    /\ online => d \in pickRec
    /\ onward' = onward \cup {[d |-> d, online |-> online]}
    /\ UNCHANGED <<now, ep, signed, lock, out, picks, pickRec, pickEp, delivered, lost, badPayout>>

Next ==
    \/ Tick \/ StartEpoch \/ Lock \/ LoseWallet \/ Deliver \/ Timeout \/ Recover
    \/ \E l \in signed : Post(l)
    \/ \E d \in Dests : SignPickup(d) \/ RecordPickup(d) \/ \E b \in BOOLEAN : Onward(d, b)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* The token leaves the payer's side only by a recorded pickup, and never
\* comes back after one: a claim is recorded exactly when a pickup is, and
\* is then the token's next entry, so no timeout or recovery follows it.
PickupFinal == (pickRec # {}) = (out = "claim")

\* A pickup and a timeout or recovery are never both recordable. Expected
\* to FAIL with TimeoutAfterCutOff = FALSE (a timeout while a pickup may
\* still record), and with ShardChecksExpiry = FALSE (a lock whose expiry
\* reaches the soft-expiry deadline, so the payer's recovery opens while a
\* pickup may still record).
OneExit == ~(PickupOpen /\ ENABLED (Timeout \/ Recover))

\* Nobody strands the payer: once the shard is past the cut-off of a lock
\* the payer signed, recorded or not, with nothing recorded from its point,
\* the payer can time out or recover, or waits for the token's soft-expiry
\* deadline because its wallet is lost, its ticket is listed or its payout
\* tag is refused.
NotStuck ==
    (/\ out = "none" /\ ep <= RedeemEnd
     /\ IF lock # NoLock THEN PastCutOff(lock)
        ELSE \E l \in signed : LockValid(l) /\ PastCutOff(l))
        => \/ ENABLED (Timeout \/ Recover)
           \/ ep < SoftDeadline /\ (lost \/ ep >= ListedAt \/ badPayout)

\* An honest owner that delivered gets the claim, to a ticket of its own.
\* Rests on the owner's own policy: delivering only against a posted lock
\* it can still pick up, and picking up by its expiry, or only once its
\* own pickup is recorded. Expected to FAIL with a thief holding the
\* address key and an owner that delivers against a posted lock (the
\* thief's pickup is recorded first), with ShardChecksExpiry = FALSE (the
\* payer's recovery beats a pickup made by the lock's expiry), and with
\* MaxAtLock = FALSE (a lock above the paying ticket's maximum per entry is
\* posted, the owner delivers against it, every pickup is refused and the
\* lock times out).
OwnerPaid ==
    (~DishonestOwner /\ delivered /\ out # "none")
        => (out = "claim" /\ pickRec # {} /\ pickRec \subseteq OwnerDests)

\* The first recorded pickup wins: no lock is picked up twice. Expected to
\* FAIL with FirstPickupOnly = FALSE.
FirstPickupWins == Cardinality(pickRec) <= 1

\* A recorded pickup's claim passes the checks of any entry to its ticket:
\* the token's restriction tags, the paying ticket's allowed destinations
\* and maximum per entry, and the excluded owner's revoked ticket. Expected
\* to FAIL with ShardChecksPolicy = FALSE.
ClaimValid == \A d \in pickRec : ClaimPasses(d)

\* An onward payee that checked online holds a token whose claim, to its
\* payer, is the one recorded, so it never loses it. Expected to FAIL with
\* FirstPickupOnly = FALSE.
OnwardOnlineSafe == \A x \in onward : x.online => pickRec = {x.d}

\* The recorded lock is within the paying ticket's maximum per entry.
\* Expected to FAIL with MaxAtLock = FALSE.
LockWithinMax == lock # NoLock => ~lock.over

\* The recorded lock lasts at least G epochs past its seen root and at most
\* until the paying ticket's expiry or G + 2 epochs before the token's
\* soft-expiry deadline, whichever comes first, within the other margins.
\* Expected to FAIL with ShardChecksExpiry = FALSE.
LockBounded == lock # NoLock => (lock.date + G <= lock.exp /\ lock.exp <= MaxExp)

\* An honest payer's lock lasts as long as the margins allow: the paying
\* wallet's rule, restated.
HonestLockMax == ~DishonestPayer => \A l \in signed : l.exp = MaxExp

\* Reachability, each expected to FAIL where its config says: a pickup is
\* recorded, and a timeout, so OneExit is checked against both; a thief
\* holding the address key picks up a pending payment to its own ticket;
\* an offline onward payee holds a token whose recorded claim went to
\* another ticket; a payer's shorter lock times out, after the owner
\* delivered and didn't pick up, in an epoch in which a lock by the wallet
\* rule would still take the pickup; an excluded owner's pickup is
\* recorded after its exclusion.
NeverPickedUp == pickRec = {}
NeverTimedOut == out # "swap"
NeverThiefPicksUp == "thief" \notin pickRec
NeverOfflineLoses == \A x \in onward : ~x.online => (pickRec = {} \/ x.d \in pickRec)
NeverRenegesEarly ==
    ~(delivered /\ out = "swap" /\ lock # NoLock /\ lock.exp < MaxExp /\ ep <= MaxExp)
NeverPickupAfterExclusion == ~(pickRec # {} /\ pickEp >= ExcludeAt)

=============================================================================
