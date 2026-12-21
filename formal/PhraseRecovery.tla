--------------------------- MODULE PhraseRecovery ---------------------------
(*
 * Recovery after a lost device in the Briolette v2 core design, by the
 * recoveries a holder's tickets commit to: its own recovery wallet, a
 * recovery seed phrase, a further recovery wallet it names and, where an
 * authority stands over the currency, legal-identity recovery.
 *
 * The holder holds one token on each of its tickets (Toks: a token stands
 * for its ticket). Each ticket commits to recovery nyms: the holder's own
 * recovery wallet's, derived from its TTC secret, which every ticket
 * carries first; the seed phrase's (PhraseToks), the hash of the phrase
 * key's public key and a salt the phrase derives for that ticket; a named
 * recovery wallet's (Named); and the legal-identity nym (LegalToks),
 * derived from the opening of a salted commitment to the holder's legal
 * identity, which the wallet keeps privately. A token's tag may name a
 * schema that forbids recovery (Restricted); a ticket may have a maximum
 * per entry, and so name a return destination (Capped); and a ticket may
 * be on the clerk's list of tickets named by evidence, from ListedAt
 * (Listed). Every token has the same soft-expiry deadline and redemption
 * period; recovery opens at the deadline, and ListedAt falls no later, so
 * every recovery of a listed ticket's token meets the list.
 *
 * Legal identity. The holder keeps its commitment's opening offline with
 * its seed phrase, so it survives losing the device (OpeningSurvives), and
 * gives it to the authority when it claims (Open), with its device or
 * after losing it; from then on the authority can find the tickets that
 * commit to that commitment and recover their tokens. After a claim the
 * holder re-commits (Recommit): the tickets it takes after its claim
 * (Later), while it holds its device (TakeLater), commit to a fresh salted
 * commitment, whose opening the authority hasn't seen. Later tickets
 * aren't on the list.
 *
 * Recovery wallets (Acts):
 *   "own"    the holder's own recovery wallet: after a loss only once the
 *            holder restores its TTC secret (OwnRestorable), which a secret
 *            held in hardware that can't export it rules out;
 *   "phrase" the holder's other wallet, under its own access ticket, with
 *            the phrase key's signature over the request, showing the
 *            phrase key's public key and each ticket's salt;
 *   "named"  the named recovery wallet: after the holder's loss, or at any
 *            time if it is dishonest (NamedDishonest);
 *   "thief"  a thief of the phrase key (PhraseStolen), with a wallet of its
 *            own, making a phrase recovery to its own ticket;
 *   "auth"   the authority's legal-identity recovery wallet, its recovery
 *            ticket marked by the value clerk, for a ticket that commits to
 *            a commitment the holder has opened to the authority;
 *   "self"   a party other than the authority that holds an opening and
 *            asks the value clerk itself for a recovery ticket marked for a
 *            legal-identity claim: a dishonest holder, which holds its own
 *            openings, or a phrase thief, which holds the opening kept with
 *            the phrase. The value clerk marks a recovery ticket for a
 *            legal-identity claim only on a request from the authority's
 *            legal-identity recovery wallet, authenticated by a key the
 *            trust bundle lists for it (MarkForAuthority), so it marks none
 *            for them.
 * A dishonest holder claims recovery as if its device were lost, through
 * its own recovery wallet, its phrase, its named wallet or its own
 * legal-identity claim.
 *
 * A shard records a recovery entry (Recover) from the token's soft-expiry
 * deadline until its redemption period ends, only as the first recovery
 * entry from its point (FirstRecoveryOnly), and checks (Allowed): from a
 * listed ticket, only from a marked recovery ticket (ShardChecksMark),
 * whatever its date and whenever that ticket was issued; for a token whose
 * tag names a schema that forbids recovery, only from the holder's own
 * recovery wallet, the phrase key, which counts as the holder's own
 * (PhraseAsOwn), or, from a listed ticket, a marked recovery ticket; that
 * its destination satisfies the token's tags, so a restricted token lands
 * only on a ticket under a schema its tag allows, which the recovering
 * wallet must hold (TagWallets), unless it pays a return destination,
 * which the treasury checks at issuance can hold whatever its capped
 * ticket can; and the old ticket's policy: from a capped ticket, the
 * return destination only, whole, through the swap service ("ret"),
 * except that from a listed ticket a marked recovery takes the token.
 *
 * Where a recovery lands (Dest): the holder's own recovery wallet and its
 * phrase recovery pay the swap service under a payout tag naming a ticket
 * of the holder's other wallet, the restored one for its own recovery
 * wallet (RecoveryViaSwap), so the value arrives there as a fresh token,
 * with a fresh soft-expiry deadline ("home"), and nothing they recover is
 * left past its soft-expiry deadline on a ticket that commits to the same
 * phrase. From a capped ticket a recovery pays the return destination
 * through the swap service ("ret"), but for a marked recovery from a
 * listed ticket. The named wallet, the thief, the authority and a
 * self-claim land the token on their own tickets.
 *
 * Under RecoveryViaSwap = FALSE the holder's own recovery wallet and its
 * phrase recovery land the token on a ticket of the holder's other wallet
 * ("land"), from which the holder exchanges it at the swap service
 * (Exchange, "home"). The token is past its soft-expiry deadline there too,
 * since each hop can only bring the deadline closer, so a recovery from its
 * new point is open at once to every recovery nym that ticket carries;
 * where the other wallet's tickets commit to the same phrase
 * (LandingPhrase), as one phrase for the holder's wallets does, a phrase
 * thief may recover the token from there (Recover from "land").
 *
 * The holder: "lost", honest, pays while it holds its device and may lose
 * it (LoseDevice); "dishonest", the offender, keeps its device and pays at
 * any time. A holder opens its legal-identity commitment to the authority
 * when it likes (Open); after a loss only if the opening survives the
 * device (OpeningSurvives). Whoever brings the opening forward, the
 * authority settles with the holder outside the protocol.
 *
 * Payees, as in Expiry.tla: a payment dated by the ticket's expiry, and
 * before the listing for a listed ticket, to a payee whose newest learned
 * epoch is v, which accepts the date, receives on a ticket with at least G
 * epochs left after it, and applies the soft-expiry rule: its sync
 * deadline, that ticket's expiry, falls before the token's soft-expiry
 * deadline. A payee that syncs records by its sync deadline (Overdue); a
 * late payee may record late or never. The tokenmap records a payment if
 * nothing is recorded from the token's point.
 *
 * Epochs are sequence numbers; one epoch count for the network. The clerk
 * advances the epoch, now, by one at each update (Tick); regular and early
 * updates aren't told apart, since no property here counts regular
 * intervals (Expiry.tla checks HasInterval). Not modelled: leftovers and
 * stranded tokens (Expiry.tla), recovery from a lock point (JointLock.tla,
 * Hold.tla, StaticPickup.tla), the fresh recovery ticket's issuance, the
 * swap service's payout, the fresh token's later life on the other
 * wallet's ticket, which the holder moves as it moves any token it holds,
 * a claim on the fresh commitment, and recovery from the landing ticket by
 * its other recovery wallets, which the holder trusts as it trusts any.
 *
 * Sanity variants, each switching off one rule:
 *   ShardChecksMark = FALSE    a shard records a recovery entry from a
 *                              listed ticket from any recovery ticket;
 *   PhraseAsOwn = FALSE        the phrase doesn't count as the holder's own
 *                              recovery for a token whose tag names a
 *                              schema that forbids recovery;
 *   FirstRecoveryOnly = FALSE  a shard records a second recovery entry from
 *                              a point a recovery entry already left;
 *   MarkForAuthority = FALSE   the value clerk marks the recovery ticket a
 *                              legal-identity proof binds, whoever asks;
 *   RecoveryViaSwap = FALSE    the holder's own recovery wallet and its
 *                              phrase recovery land the token on a ticket
 *                              of the holder's other wallet, still past its
 *                              soft-expiry deadline;
 *   Recommit = FALSE           the tickets the holder takes after its claim
 *                              commit to the commitment it opened;
 *   OpeningSurvives = FALSE    the opening is kept only on the device;
 *   "auth" \notin TagWallets   the authority's recovery wallet holds no
 *                              ticket a restricted token's tag allows.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Toks,              \* The holder's tokens, one on each of its tickets
    Restricted,        \* Tokens whose tag names a schema that forbids recovery
    Capped,            \* Tokens whose ticket has a maximum per entry, so names a return destination
    Listed,            \* Tokens whose ticket is on the clerk's list of tickets named by evidence from ListedAt
    PhraseToks,        \* Tokens whose ticket commits to the seed phrase's nym
    Named,             \* Tokens whose ticket names a further recovery wallet
    LegalToks,         \* Tokens whose ticket commits to the legal-identity nym
    Later,             \* Tokens on tickets the holder takes after its legal-identity claim
    HolderKind,        \* "lost" or "dishonest"
    OwnRestorable,     \* A lost holder can restore its TTC secret, so its own recovery wallet acts
    OpeningSurvives,   \* The holder keeps its legal-identity opening offline with its seed phrase, so it survives the device
    PhraseStolen,      \* A thief holds the phrase key
    NamedDishonest,    \* The named recovery wallet acts whether or not the holder lost anything
    LandingPhrase,     \* The tickets of the holder's other wallet commit to the same phrase
    TagWallets,        \* Recovery wallets holding a ticket under a schema the restricted tokens' tag allows
    Recommit,          \* After a claim the holder's later tickets commit to a fresh salted commitment
    Expiry,            \* The tickets' expiry: last epoch in which they may pay anyone but the swap service
    TicketLife,        \* Most epochs a payee's receiving ticket has left, from the payee's newest learned epoch
    SoftDeadline,      \* The tokens' soft-expiry deadline, from which recovery opens
    ListedAt,          \* The epoch from which the listed tickets are on the clerk's list
    RedeemEnd,         \* The tokens' redemption period ends then
    Stale,             \* Seen-root age limit: a payee accepts an entry dated up to Stale epochs before its view
    PayeeLag,          \* Most epochs a payee's newest learned epoch may be behind now
    G,                 \* Receiving margin: an entry to a ticket is dated at least G epochs before its expiry
    MaxTime,           \* Bound on time
    ShardChecksMark,   \* A shard records a recovery from a listed ticket only from a marked recovery ticket
    PhraseAsOwn,       \* The phrase counts as the holder's own recovery for a token whose schema forbids recovery
    FirstRecoveryOnly, \* A shard records only the first recovery entry from a point
    MarkForAuthority,  \* The value clerk marks a recovery ticket only on the authority's wallet's request
    RecoveryViaSwap    \* The holder's own and phrase recoveries pay out through the swap service

Wallets == {"own", "phrase", "named", "thief", "auth", "self"}

\* Recovery entries carrying the value clerk's mark for a legal-identity
\* claim, and those authorized by the phrase key.
Marked(w) == w \in {"auth", "self"}
PhraseKey(w) == w \in {"phrase", "thief"}

\* The honest recoveries a lost holder can call on.
Rescuers == {"own", "phrase", "named", "auth"}

ASSUME HolderKind \in {"lost", "dishonest"}
ASSUME (Restricted \cup Capped \cup Listed \cup PhraseToks \cup Named \cup LegalToks \cup Later) \subseteq Toks
\* Later tickets aren't on the clerk's list.
ASSUME Later \cap Listed = {}
ASSUME TagWallets \subseteq Wallets
ASSUME SoftDeadline > Expiry /\ SoftDeadline < RedeemEnd
\* Every recovery of a listed ticket's token meets the list.
ASSUME ListedAt <= SoftDeadline
\* A payment is possible: dated by a fresh root, to a payee with a fresh
\* view on a ticket expiring G epochs later, before the soft-expiry
\* deadline; and a payee's sync deadline is never already past when it is
\* paid.
ASSUME G <= TicketLife /\ G < SoftDeadline /\ G >= Stale + PayeeLag

Max2(a, b) == IF a >= b THEN a ELSE b
Minus(a, b) == IF a >= b THEN a - b ELSE 0

VARIABLES
    now,      \* Current epoch, the network's
    spends,   \* Payments: set of [o, te, syncs], te the payee's sync deadline
    pos,      \* pos[o]: "orig" on its ticket, "paid" its payment recorded, "home" a fresh token on the holder's
              \* other wallet, paid by the swap service, "land" on a ticket of that wallet after the holder's recovery
              \* under RecoveryViaSwap = FALSE, "ret" paid to the return destination, or the wallet that took it:
              \* "named", "thief", "auth" or "self"
    recs,     \* Recovery entries recorded: set of [o, by, from, to], from "orig" or "land"
    lost,     \* The holder's device is lost
    opened,   \* The holder has opened its legal-identity commitment to the authority
    later     \* The holder has taken its later tickets, after its claim

vars == <<now, spends, pos, recs, lost, opened, later>>

Init ==
    /\ now = 0 /\ spends = {} /\ pos = [o \in Toks |-> "orig"]
    /\ recs = {} /\ lost = FALSE /\ opened = FALSE /\ later = FALSE

\* o's ticket has been issued: a later ticket only once the holder takes it.
Exists(o) == o \in Later => later

\* o's ticket commits to the fresh commitment the holder made after its
\* claim, whose opening the authority hasn't seen.
FreshCommit(o) == o \in Later /\ Recommit

Paid == {s.o : s \in spends}

\* A payee's newest learned epoch when it is paid, the dates it accepts,
\* and the sync deadlines it may have, as in Expiry.tla.
Views == Minus(now, PayeeLag)..now
Dates(v) == Minus(v, Stale)..now
Deadlines(v, d) == {te \in (d + G)..(Max2(v, d) + TicketLife) : te >= v}

\* A payee that syncs records by its sync deadline: the epoch doesn't pass
\* it with its payment unrecorded while it can be recorded.
Overdue == \E s \in spends : s.syncs /\ now >= s.te /\ pos[s.o] = "orig"

\* The next epoch.
Tick ==
    /\ now < MaxTime /\ ~Overdue
    /\ now' = now + 1
    /\ UNCHANGED <<spends, pos, recs, lost, opened, later>>

\* The holder, with its device, pays o once, in an entry dated d by the
\* ticket's expiry, and before the listing for a listed ticket, to a payee
\* whose newest learned epoch is v, by which the ticket hasn't expired,
\* which receives on a ticket with at least G epochs left after d, and
\* refuses a token whose soft-expiry deadline falls at or before its sync
\* deadline. An honest holder pays only a token still on its ticket; a
\* dishonest one pays whatever it likes, and that payment loses to any
\* entry recorded first.
Spend(o) ==
    /\ ~lost /\ o \notin Paid /\ Exists(o)
    /\ HolderKind # "dishonest" => pos[o] = "orig"
    /\ \E v \in Views : \E d \in Dates(v) :
         /\ d <= Expiry /\ v <= Expiry
         /\ o \in Listed => d < ListedAt
         /\ \E te \in Deadlines(v, d), syncs \in BOOLEAN :
              /\ te < SoftDeadline
              /\ spends' = spends \cup {[o |-> o, te |-> te, syncs |-> syncs]}
    /\ UNCHANGED <<now, pos, recs, lost, opened, later>>

\* The payee, in time or late, or the holder, submits the payment; the
\* tokenmap records it if nothing is recorded from the token's point, until
\* the redemption period ends.
Record(s) ==
    /\ s \in spends /\ pos[s.o] = "orig" /\ now <= RedeemEnd
    /\ pos' = [pos EXCEPT ![s.o] = "paid"]
    /\ UNCHANGED <<now, spends, recs, lost, opened, later>>

LoseDevice ==
    /\ HolderKind = "lost" /\ ~lost
    /\ lost' = TRUE
    /\ UNCHANGED <<now, spends, pos, recs, opened, later>>

\* The holder opens its legal-identity commitment to the authority, which
\* from then on can find the tickets committing to it and claim a marked
\* recovery ticket for them: with its device, or after a loss only if the
\* opening survives it.
Open ==
    /\ ~opened /\ (~lost \/ OpeningSurvives)
    /\ opened' = TRUE
    /\ UNCHANGED <<now, spends, pos, recs, lost, later>>

\* After its claim, while it holds its device, the holder takes its later
\* tickets, each committing to the fresh commitment under Recommit, and
\* otherwise to the opened one. Every ticket here has the same expiry and
\* deadlines, so the holder takes them, and receives their tokens, while an
\* entry to them can still be dated G epochs before that expiry.
TakeLater ==
    /\ Later # {} /\ opened /\ ~lost /\ ~later /\ now + G <= Expiry
    /\ later' = TRUE
    /\ UNCHANGED <<now, spends, pos, recs, lost, opened>>

\* Recovery wallet w may make a recovery request for o's ticket, from o's
\* original point or from the landing ticket of the holder's other wallet.
Acts(w, o, from) ==
    CASE w = "own"    -> from = "orig" /\ (HolderKind = "dishonest" \/ (lost /\ OwnRestorable))
      [] w = "phrase" -> from = "orig" /\ o \in PhraseToks /\ (HolderKind = "dishonest" \/ lost)
      [] w = "named"  -> from = "orig" /\ o \in Named /\ (HolderKind = "dishonest" \/ lost \/ NamedDishonest)
      [] w = "thief"  -> PhraseStolen /\ IF from = "orig" THEN o \in PhraseToks ELSE LandingPhrase
      [] w = "auth"   -> from = "orig" /\ o \in LegalToks /\ opened /\ ~FreshCommit(o)
      [] w = "self"   -> /\ from = "orig" /\ o \in LegalToks /\ ~MarkForAuthority
                         /\ \/ HolderKind = "dishonest"
                            \/ PhraseStolen /\ ~FreshCommit(o)

\* The recovery entry pays o's return destination, through the swap
\* service: from a capped ticket, but for a marked recovery from a listed
\* ticket.
ToReturn(o, w, from) == from = "orig" /\ o \in Capped /\ ~(o \in Listed /\ Marked(w))

\* The shard's checks of a recovery entry for o by w, besides its timing
\* and its point: the list, the schema rule, the tags and the old ticket's
\* policy (ToReturn, in Dest).
Allowed(o, w, from) ==
    LET listed == from = "orig" /\ o \in Listed IN
        /\ (listed /\ ShardChecksMark) => Marked(w)
        /\ o \in Restricted =>
             \/ w = "own"
             \/ PhraseKey(w) /\ PhraseAsOwn
             \/ listed /\ Marked(w)
        /\ (o \in Restricted /\ ~ToReturn(o, w, from)) => w \in TagWallets

\* Where the recovery entry lands.
Dest(o, w, from) ==
    IF ToReturn(o, w, from) THEN "ret"
    ELSE IF w \in {"own", "phrase"} THEN (IF RecoveryViaSwap THEN "home" ELSE "land")
    ELSE w

\* The point the recovery extends is open: nothing recorded from it yet;
\* under FirstRecoveryOnly = FALSE, from the original point also once only
\* recovery entries are recorded there.
PointOpen(o, from) ==
    IF from = "land" THEN pos[o] = "land"
    ELSE \/ pos[o] = "orig"
         \/ /\ ~FirstRecoveryOnly /\ pos[o] # "paid"
            /\ \E r \in recs : r.o = o /\ r.from = "orig"

\* From the soft-expiry deadline, until the redemption period ends, w's
\* fresh recovery ticket moves o, one entry, from its point, if the shard's
\* checks pass.
Recover(o, w, from) ==
    /\ now >= SoftDeadline /\ now <= RedeemEnd
    /\ Exists(o) /\ PointOpen(o, from)
    /\ Acts(w, o, from)
    /\ Allowed(o, w, from)
    /\ pos' = [pos EXCEPT ![o] = Dest(o, w, from)]
    /\ recs' = recs \cup {[o |-> o, by |-> w, from |-> from, to |-> Dest(o, w, from)]}
    /\ UNCHANGED <<now, spends, lost, opened, later>>

\* The holder's other wallet exchanges o, recovered onto its ticket, at the
\* swap service, by an entry its ticket's key signs.
Exchange(o) ==
    /\ pos[o] = "land" /\ now <= RedeemEnd
    /\ pos' = [pos EXCEPT ![o] = "home"]
    /\ UNCHANGED <<now, spends, recs, lost, opened, later>>

Next ==
    \/ Tick \/ LoseDevice \/ Open \/ TakeLater
    \/ \E o \in Toks :
         \/ Spend(o) \/ Exchange(o)
         \/ \E w \in Wallets, from \in {"orig", "land"} : Recover(o, w, from)
    \/ \E s \in spends : Record(s)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* Claim 10's recovery part, as Expiry.tla states it: no recovery entry
\* displaces a payee that syncs by its sync deadline.
RecoveryNeverDisplacesSynced ==
    \A r \in recs : \A s \in spends : s.o = r.o => ~s.syncs

\* A shard records at most one recovery entry from each point. Expected to
\* FAIL with FirstRecoveryOnly = FALSE.
OnePerPoint ==
    \A o \in Toks : \A f \in {"orig", "land"} :
        Cardinality({r \in recs : r.o = o /\ r.from = f}) <= 1

\* A token recovers once: its history holds at most one recovery entry.
\* Expected to FAIL with FirstRecoveryOnly = FALSE, and with
\* RecoveryViaSwap = FALSE and a phrase thief where the other wallet's
\* tickets commit to the same phrase (a recovery from the landing point).
RecoversOnce == \A o \in Toks : Cardinality({r \in recs : r.o = o}) <= 1

\* From a listed ticket only the authority's marked recovery moves tokens.
\* Expected to FAIL with ShardChecksMark = FALSE, and with
\* MarkForAuthority = FALSE and a legal-identity claim of a dishonest
\* holder's own or of a phrase thief's.
ListedOnlyAuthority ==
    \A r \in recs : (r.o \in Listed /\ r.from = "orig") => r.by = "auth"

\* The authority recovers no token before the holder opens its
\* commitment.
AuthNeedsOpening == \A r \in recs : r.by = "auth" => opened

\* The authority recovers only from tickets the holder took before its
\* claim, which commit to the commitment it opened. Expected to FAIL with
\* Recommit = FALSE: a ticket the holder takes after its claim commits to
\* the opened commitment, and the authority finds it and recovers its
\* token.
AuthOnlyClaimed == \A r \in recs : r.by = "auth" => r.o \notin Later

\* A token whose tag names a schema that forbids recovery leaves only by
\* the holder's own recovery wallet or the phrase key, or, from a listed
\* ticket, by the authority's recovery.
SchemaRule ==
    \A r \in recs : r.o \in Restricted =>
        \/ r.by = "own" \/ PhraseKey(r.by)
        \/ r.o \in Listed /\ r.from = "orig" /\ r.by = "auth"

\* A recovery from a ticket that names a return destination pays only the
\* return destination, but the authority's from a listed ticket.
CappedToReturn ==
    \A r \in recs : (r.o \in Capped /\ r.from = "orig") =>
        (r.to = "ret" \/ (r.o \in Listed /\ r.by = "auth"))

\* Claim 9: every token of a holder that lost its device can be recovered
\* until its redemption period ends: from its soft-expiry deadline, one of
\* the holder's recoveries can move it from its ticket, or, from a listed
\* ticket, the holder can open its commitment for the authority's; and a
\* token recovered onto the other wallet's ticket can be exchanged.
\* Expected to FAIL with PhraseAsOwn = FALSE for a restricted token whose
\* holder can't restore its TTC secret, with OpeningSurvives = FALSE for a
\* listed ticket, and with an authority that holds no ticket a listed
\* restricted token's tag allows.
LostHasExit ==
    (HolderKind = "lost" /\ lost /\ SoftDeadline <= now /\ now <= RedeemEnd) =>
        \A o \in Toks :
            /\ (pos[o] = "orig" /\ Exists(o)) =>
                 \/ ENABLED (\E w \in Rescuers : Recover(o, w, "orig"))
                 \/ o \in Listed /\ ~opened /\ ENABLED Open
            /\ pos[o] = "land" => ENABLED Exchange(o)

\* A phrase thief gets at most one sweep of what the phrase covers: it
\* recovers only tokens whose tickets commit to the phrase, each once, and
\* never a token another recovery already moved. Expected to FAIL with
\* RecoveryViaSwap = FALSE where the other wallet's tickets commit to the
\* same phrase.
PhraseOneSweep ==
    \A r \in recs : r.by = "thief" =>
        /\ r.o \in PhraseToks
        /\ \A q \in recs : q.o = r.o => q = r

\* Reachability, each expected to FAIL where its config says: a recovery
\* displaces a payee that didn't sync; the thief sweeps a token from its
\* original ticket; the authority's marked recovery moves a listed token;
\* once opened, the authority recovers from a ticket that isn't listed; a
\* token on a ticket the holder took after its claim is recovered.
NeverDisplaced == \A r \in recs : \A s \in spends : s.o # r.o
NeverThiefRecovers == \A r \in recs : r.by # "thief"
NeverAuthRecovers == \A r \in recs : r.by = "auth" => r.o \notin Listed
NeverAuthUnlisted == \A r \in recs : r.by = "auth" => r.o \in Listed
NeverLaterRecovered == \A r \in recs : r.o \notin Later

=============================================================================
