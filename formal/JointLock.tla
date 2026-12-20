---------------------------- MODULE JointLock ----------------------------
(*
 * A joint transfer by locks, in the Briolette v2 core design: two parties
 * exchange tokens offline; if one withholds or walks away, each token's
 * shard settles it from the tokenmap's record, read by a verifier, with no
 * arbiter. Nothing goes back: an exchange completes, or, if it never got
 * both commitments, a locked token times out to the swap service.
 *
 * Party A holds token a, party B token b; each token lives in its own shard
 * of the tokenmap. Each party locks its own token by a self-transfer under
 * the agreement's joint tag (Lock), naming the counterparty's destination,
 * the expiry and a payout tag for a timeout, and they hand each other their
 * lock entries (SendLock). The agreement has one salt, and each lock's tag
 * carries the commitment H(agreement || side), so a verifier shown the
 * agreement computes the commitment the counterparty's lock must carry and
 * finds that lock from the named point the agreement gives; the timing-out
 * owner supplies nothing that picks the lock. A lock is a party's
 * commitment only if its tag and amount match the agreement's fields. A
 * dishonest party may lock a token it already spent elsewhere (Lock with
 * "spent"), or spend it elsewhere from the point its lock extends at any
 * time afterwards while that lock is unrecorded and nothing else is
 * recorded there (Spend): the lock loses to that entry, so it is never
 * recorded.
 * Under Malformed it may instead lock under a tag whose fields don't match
 * the agreement (Lock with "malformed"), for instance naming its own ticket
 * as destination: the shard, which records a lock without the agreement,
 * records it, but it is no commitment, and its claim pays where its own tag
 * says, not to the counterparty. Each token's lock key signs only a
 * release, the claim of the token (Release). Each party backs up the
 * agreement with its own lock, the counterparty's lock entry once it holds
 * it, and under BackupRelease its release.
 *
 * Each shard starts each epoch when the clerk's epoch update reaches it
 * (StartEpoch); the clerk rolls no epoch forward while a shard hasn't
 * started the current one, so a shard is at most one epoch behind the
 * network. A shard's cut-off is the epoch after the expiry starting there.
 * A shard records a lock until its cut-off (RecordLock), by anyone holding
 * the lock entry, which is all recording it needs; a lock under the
 * agreement recorded by its cut-off is the token's commitment (Commit).
 * After the cut-off a lock is recorded only late, together with its own
 * timeout or with a completion to a releaser, never both, and a late lock
 * is no commitment.
 *
 * Outcomes for each token, recorded in its own shard:
 *   "other"  moved to the counterparty: by its claim, the owner's release
 *            (RecordClaim, RecordOwn, RecordOnward), recorded once the
 *            token's own lock is recorded by its cut-off, and then until
 *            the token's claim close, ClaimClose, the same epoch number
 *            for both tokens, each shard counting by its own epochs, with
 *            no check of the counterparty's lock, unless a timeout's bar
 *            stands at the token's lock point; in a mutual release each side records the
 *            release it received. Or by a completion (Complete), the same
 *            claim entry carrying as grounds the agreement and the
 *            releaser's claim of the other token, which must be recorded
 *            first, from the releaser's own lock point: the releaser shows
 *            the agreement, its released token, its claim recorded, and this
 *            token's lock, and the verifier, which checks that lock is a
 *            commitment, records it with the completion, late if need be,
 *            until this token's claim close, or, with a completion mark
 *            at this token's lock point, whenever it arrives until this
 *            token's redemption period ends. A releaser that lost its wallet shows the agreement
 *            and this lock from its backup. Recording a claim records its
 *            own lock with it, if that lock is still recordable;
 *   "self"   the claim of a malformed lock, paying where its tag says: not
 *            to the counterparty;
 *   "swap"   moved to the swap service, an unsigned entry the owner, online,
 *            presents with the agreement and the payout tag's opening, while
 *            no claim is recorded on the counterparty's lock, whose grounds
 *            are the counterparty's shard past its cut-off with no
 *            commitment under the agreement recorded there, a malformed
 *            lock counting as none, or, under LateTimeout, the token's own
 *            lock not recorded by its own shard's cut-off, whatever the
 *            counterparty's shard holds, in which case the lock is recorded
 *            with the timeout and grounds no claim; the swap service pays
 *            the owner fresh tokens of equal value under the lock's payout
 *            tag. Under TimeoutBars the verifier, on those grounds, first
 *            writes a bar at the counterparty's lock point in the
 *            counterparty's shard, keyed by that named point and this
 *            agreement's commitment, whether or not a lock is recorded there
 *            yet, so it also binds a lock recorded there later under that
 *            commitment; the shard records it only if no claim is recorded
 *            on that lock, the first write there winning (BarTimeout); only
 *            with the bar as grounds does the owner's shard record the
 *            timeout, if nothing is recorded from the owner's lock point yet
 *            (RecordTimeout). A claim that meets a bar is settled by the
 *            owner's lock point: refused while no claim is recorded there,
 *            and the bar void once one is, the timeout having lost its race;
 *   "rec"    recovered by its owner's recovery wallet (Recover), from the
 *            token's soft-expiry deadline, SoftDeadline for a and SoftB for
 *            b, until its redemption period ends, RedeemA for a and RedeemB
 *            for b, if no claim of it is recorded by then: from the lock
 *            point if the lock is recorded, or else from the point before
 *            it, one hop to the recovery wallet, needing no agreement. No
 *            claim of the token by release records from its claim close,
 *            which never falls after that deadline, so between the two an
 *            unclaimed token only waits. A recovery
 *            that meets a completion mark is settled by the releaser's lock
 *            point, the counterparty token's, which the mark names:
 *            refused if the release is recorded there, the completion then
 *            recording whenever it arrives, until the token's redemption
 *            period ends; proceeding, the mark void, if anything else is
 *            recorded there, or if the claim close has passed at that
 *            token's shard with no release recorded; and waiting until one
 *            of the two is so, at most the epoch that shard is behind,
 *            never for that token's own soft-expiry deadline. Any owner's
 *            recovery wallet may, an honest owner's included, whether or
 *            not its wallet is lost.
 * A recorded claim bars the counterparty's timeout, and a timeout's bar the
 * counterparty's claim, so no exchange ends half claimed and half swapped.
 * Once both commitments are recorded by the cut-off, both tokens are
 * terminal: neither ever goes to the swap service (Terminal), and only its
 * owner's recovery wallet takes one elsewhere than its agreed destination,
 * from the soft-expiry deadline: with nothing recorded from either lock
 * point by the claim close, each token goes back to its owner that way
 * (ClosedBothRecover). A verifier reports truthfully what each
 * shard recorded; shards check every ground; no party or service decides
 * anything.
 *
 * An honest party in Lost may lose its wallet (Lose), after which it does
 * nothing more but, from its backup, have a verifier record its own
 * release (under BackupRelease), the mark written first, and complete the
 * counterparty's token, once its own claim is recorded, showing the
 * counterparty's lock from the backup; it presents no timeout. The
 * counterparty, or the onward payee of the lost party's token, may still
 * record the lost party's lock, which it holds. No one chooses a new
 * destination: a lost owner's token goes to its agreed destination by a
 * claim recorded until its claim close, or by a completion under a mark
 * after it, or else back to its owner's recovery wallet. So a
 * counterparty that hasn't gone to a verifier by the claim close loses
 * that token, as a payee that didn't sync.
 *
 * An honest party records its own lock (PartiesSync) and the counterparty's
 * lock it holds (OtherSync) by the expiry. It releases while its token is
 * unsettled, once it holds both locks and has checked the counterparty's
 * against the agreement, or sees the counterparty's commitment recorded,
 * asking a verifier, which checks it against the agreement. Offline, at the
 * exchange, it releases only while its own newest learned epoch is at least
 * the tolerated lag, PayeeLag, before the expiry (ByOwnExpiry): a wallet
 * sees no other clock, and its newest learned epoch may be that far behind
 * the network's. Online, it also releases after the expiry, once a verifier
 * finds both commitments recorded by the cut-off, until the claim close,
 * while it has passed at neither token's shard (LateRelease,
 * OnlineRelease); a release signed that way goes to the verifier only,
 * never to the counterparty. A release made before the other's lock is
 * recorded records on its own lock alone, so a release against a lock over
 * a spent token loses its token to a double spend, with evidence against
 * the locker. Under CheckLock it releases, and pays on, only once the
 * counterparty's commitment is recorded, which guards it
 * (NoDoubleSpendLoss) and its onward payees (OnwardKeeps). Having
 * released, it records its own release only to finish the exchange,
 * through a verifier.
 *
 * A one-sided finish is three writes by the verifier, in two shards that
 * don't coordinate (MarkFinish, RecordOwn, Complete). Given a release not
 * recorded yet, the counterparty's token unsettled, the verifier first
 * checks the releaser's own lock point: it asks for a mark only for a
 * releaser whose own lock is recorded by its cut-off, is its commitment
 * under the agreement and is not barred, and at whose shard the claim
 * close hasn't passed, from which the mark would be void at once
 * (ReleaserHeld). It then reads the counterparty token's shard and
 * refuses unless the counterparty's lock is the agreed one, recorded or
 * shown, nothing else is recorded from its point, a spend to elsewhere
 * included, and that token's claim close hasn't passed there.
 * It then has that shard write a completion mark at the counterparty's
 * lock point (mark): a backend record like a bar, not an entry of the
 * token, keyed by the named point and the agreement's commitment, so
 * written whether or not the lock is recorded yet, and naming the
 * releaser's lock point; the shard writes it only while nothing but the
 * lock is recorded from that point and the token's claim close hasn't
 * passed there (MarkGate). A mark reserves its point: while it
 * stands, written and not void, the shard records from the point only
 * the agreed lock and what may follow that lock, its claim or
 * completion, its timeout, or its owner's recovery under the mark's
 * rule, and refuses a spend signed from the point (Spend). Only with the
 * mark written does the verifier record the release in the releaser's
 * token's shard, under the ordinary claim rule, and last the completion
 * in the counterparty token's shard. Any number of epoch updates arrive
 * between the first two writes, and each shard starts each epoch on its
 * own: nothing holds the epoch from the first write until the release is
 * recorded (visit). If the release
 * can't be recorded, the mark stays, void once the claim close has
 * passed at the releaser's token's shard; a release recorded by then
 * lets the completion under the mark record afterwards, until the marked
 * token's redemption period ends, from which that token is worth
 * nothing. A dishonest party asks for
 * marks too (MarkAsk), on the same conditions: with the agreement and a
 * lock, its entry in hand or the lock recorded, it has a verifier write
 * the mark at that lock's point, its own or the counterparty's, each
 * party at the other's if it likes, with no release to follow, or before
 * it times its own token out or lets it be recovered; the party the mark
 * is written for, the owner of the other token, is held by its own
 * recorded lock for as long as the mark stands (MarkerHeld, MarkerMoves).
 * A releaser the verifier refuses times out, if its timeout's grounds
 * stand, and otherwise times out only when it can't finish. Under
 * FinishBySoft an honest party that released by the expiry is with a
 * verifier, and that verifier's first write is made, within one whole
 * regular interval, two regular updates, of its release: by then the
 * verifier has written the mark, or, a mark already standing, recorded
 * the release, or, the release recorded by the counterparty, has
 * recorded the completion, which no mark covers; a lost releaser
 * restoring from its backup has that first write made before the
 * claim close. Under CompleteWithin an honest party whose release is
 * recorded, by its verifier, by the counterparty or by an onward payee,
 * its wallet lost or not, has the completion under a mark at the
 * counterparty's lock point recorded within one whole regular interval,
 * two regular updates, of that, while the completion can be recorded. A
 * release the counterparty recorded is covered too: a counterparty that
 * records the release it was handed and then has a mark written at its
 * own lock point takes the completion out of FinishBySoft's hold, which
 * covers only a completion no mark covers.
 * The counterparty may pay a claimed token
 * on offline (Onward), carrying that token's own lock, not its own:
 * the payee's claim needs only that lock recorded by its cut-off, and once
 * the claim is recorded no timeout can bar it. The entry is dated by the
 * payer's seen root, which the payee accepts up to Stale epochs older than
 * its own newest learned epoch. The onward payee receives on a ticket of
 * its own, unexpired in the payee's newest learned epoch and expiring within
 * TicketLife epochs of it, and only in an entry dated at least G epochs
 * before that ticket's expiry, its sync deadline (the receiving margin).
 * Under TimingRule it accepts only if the agreement's expiry falls after
 * its sync deadline; both are fixed epoch numbers, so the check needs no
 * view of the current epoch. Under PayeesSync it records its token's lock
 * by its sync deadline, and the claim with it (RecordOnward).
 *
 * Each lock is dated by its seen root, and the agreement's expiry falls at
 * least G epochs after it: an honest party's seen root is its own newest
 * learned epoch, while a dishonest party may backdate its lock up to Stale
 * epochs older than that, as far as the counterparty accepts. Each token
 * has its own soft-expiry deadline, at or after the claim close, and its
 * own redemption period, which ends after that deadline; nothing ties one
 * token's deadline or redemption period to the other's. The passing
 * configs take the claim close 2 * (RollBudget + 1) + 2 epochs after the
 * expiry, so the cut-off, the epoch after the expiry, leaves a party one
 * whole regular interval before the last epoch in which a claim surely
 * records and a one-sided finish can surely begin, the one before the
 * claim close (HasIntervalCutOff), and an honest release, by the expiry,
 * one epoch more than that (HasIntervalFinish). On the page the claim
 * close is G + 2 epochs after the expiry, which with
 * G = 2 * (RollBudget + 1) + Stale + PayeeLag is that number where the
 * age limit and the lag are none, and more than it otherwise. The passing
 * configs take each token's redemption period ending
 * 2 * (RollBudget + 1) + 1 epochs after the claim close (RedeemMargin), or
 * in the epoch after its soft-expiry deadline where that is later, so a
 * release recorded by the claim close leaves its completion under a mark
 * one whole regular interval before the marked token's redemption period
 * ends (FairRedeemed). On the page that margin is G + 1 epochs, likewise
 * that number where the age limit and the lag are none, and more than it
 * otherwise; one passing config takes the page's margin.
 *
 * Epochs are sequence numbers. The clerk advances the epoch, now, by one at
 * each regular update (Tick), and early on new evidence of a double spend
 * (Roll), at most RollBudget times between two regular updates. No rule
 * depends on which: a party or payee sees neither now nor which updates
 * were early, only its newest learned epoch, up to PayeeLag behind now. A
 * party or onward payee that syncs records by its deadline: the epoch
 * doesn't pass that deadline with a lock or claim it must record unrecorded
 * while it can still be recorded (Overdue). An honest party that released
 * by the expiry has its verifier's first write made by the second regular
 * update after its release: the epoch doesn't move past it with an
 * exchange the party can finish and no first write made (Overdue);
 * nothing ties that to the claim close, so Fair rests on the claim
 * close's margin after the expiry. A lost releaser restoring from its
 * backup has it made before the claim close: the epoch doesn't reach it
 * while it can. Nothing holds the epoch from a verifier's first write
 * until the release is recorded, nor for a party that releases online
 * after the expiry, so there Fair rests on the completion mark alone.
 * Under CompleteWithin an honest party whose release is recorded has the
 * completion under a mark recorded by the second regular update after
 * that: the epoch doesn't move past it while that completion can be
 * recorded (Overdue); nothing ties that to the end of the marked token's
 * redemption period, from which the completion doesn't record and the
 * releaser's token went to the counterparty for a token worth nothing,
 * so FairRedeemed rests on the redemption margin. Without it nothing
 * holds the epoch between the release and the completion, and no margin
 * keeps the completion ahead of that end. The timing rule alone keeps
 * the onward payee safe, since its deadline falls before the expiry, and a
 * lock's shard records locks until the epoch after the expiry starts there.
 * The receiving margin gives it the time to do so: its entry is dated at
 * least G epochs before its sync deadline and at most Stale + PayeeLag
 * epochs before now, and two regular updates, with the early rolls before
 * each, bring at most 2 * (RollBudget + 1) epochs, so with
 * G >= 2 * (RollBudget + 1) + Stale + PayeeLag every onward payment leaves
 * its payee at least one whole regular interval, two regular updates,
 * before its sync deadline. An honest party's lock, dated by its own newest
 * learned epoch, likewise leaves it at least one whole regular interval
 * before the expiry whenever G >= 2 * (RollBudget + 1) + PayeeLag, and an
 * honest release by the expiry, made while the party's newest learned epoch
 * is at least its lag before it, one before the last epoch in which a
 * one-sided finish can surely begin, the epoch before the claim close,
 * whenever the claim close falls at least
 * 2 * (RollBudget + 1) + 1 epochs after the expiry, and the cut-off, the
 * epoch after the expiry, likewise whenever it falls at least
 * 2 * (RollBudget + 1) + 2 epochs after the expiry (HasIntervalOnward,
 * HasIntervalLock, HasIntervalFinish and HasIntervalCutOff; HasInterval
 * states all four). A release records only until the claim close at its
 * own token's shard, so in the claim close's epoch at the latest, and its
 * completion under a mark, made by the second regular update after it
 * under CompleteWithin, records whenever each token's redemption period
 * ends at least 2 * (RollBudget + 1) + 1 epochs after the claim close,
 * whatever the age limit and the lag, which bear on no verifier's write
 * (FairRedeemed).
 *
 * Sanity variants, each switching off one rule:
 *   TimingRule = FALSE        a payee accepts a claimed token whatever its
 *                             sync deadline;
 *   PayeesSync = FALSE        a payee may let its receiving ticket expire
 *                             without recording its token's lock, a late
 *                             payee;
 *   PartiesSync = FALSE       an honest party may let the cut-off pass
 *                             without recording its own lock;
 *   OtherSync = FALSE         an honest party may let the cut-off pass
 *                             without recording the counterparty's lock it
 *                             holds;
 *   OwnGrounds = TRUE         a completion's ground is the requester's own
 *                             release, not a recorded claim;
 *   OtherCutOff = FALSE       a timeout's grounds are its own shard past the
 *                             cut-off with no lock recorded in the other
 *                             shard, which may still record one;
 *   TimeoutBars = FALSE       a timeout doesn't bar the counterparty's
 *                             claim;
 *   BarFirst = FALSE          the owner's shard records the timeout first,
 *                             and the bar is written at the counterparty's
 *                             lock point after it;
 *   OwnerSignsTimeout = TRUE  a timeout is signed by the owner's lock key
 *                             instead of being an unsigned entry checked
 *                             against its grounds;
 *   LateTimeout = FALSE       a lock not recorded by its own shard's cut-off
 *                             times out only on the counterparty's grounds;
 *   RecoverFromLock = FALSE   an owner's recovery wallet doesn't recover a
 *                             locked token;
 *   FinishBySoft = FALSE      an honest party, a lost releaser included, may
 *                             leave an exchange it can finish with no
 *                             verifier's write made;
 *   CompleteWithin = FALSE    an honest party whose release is recorded may
 *                             leave the completion under a mark unmade for
 *                             any number of epoch updates;
 *   RedeemMargin = 1          an agreement is valid whatever its tokens'
 *                             redemption periods, each of which ends after
 *                             its soft-expiry deadline, so at least an
 *                             epoch after the claim close;
 *   BackupRelease = FALSE     a wallet backs up the agreement and the locks,
 *                             not its release, so a lost releaser completes
 *                             only once the counterparty records its claim;
 *   FieldsChecked = FALSE     a verifier takes any lock recorded from the
 *                             named point under the agreement's commitment
 *                             as the counterparty's commitment, without
 *                             checking its fields against the agreement;
 *   OwnerNamesCommitment = TRUE  a dishonest owner's timeout names the
 *                             counterparty's lock by a commitment the owner
 *                             supplies, so a false one finds no lock at the
 *                             counterparty's point, and the bar, written for
 *                             that commitment, bars nothing;
 *   LateRelease = FALSE       an honest party releases only by the expiry,
 *                             so once both commitments are recorded and the
 *                             expiry has passed, one that hasn't released
 *                             waits for its token's soft-expiry deadline;
 *   MarkRule = "none"         a one-sided finish writes no mark: the
 *                             verifier reads the counterparty token's
 *                             shard, records the release, then the
 *                             completion, until that token's claim close;
 *   MarkRule = "after"        the verifier writes the mark after it
 *                             records the release;
 *   MarkRule = "ignored"      a recovery ignores marks;
 *   MarkRule = "lockpoint"    a recovery meets a mark only from a recorded
 *                             lock, not from the point before a lock never
 *                             recorded;
 *   MarkRule = "unsettled"    a mark is void whenever no release is
 *                             recorded at the releaser's lock point yet;
 *   MarkRule = "anyclaim"     a recovery that meets a mark takes any claim
 *                             recorded at the releaser's lock point for the
 *                             release, a malformed lock's included;
 *   MarkRule = "softvoid"     a mark with no release recorded is void once
 *                             the releaser's token's own soft-expiry
 *                             deadline has started at its shard, not once
 *                             the claim close has passed there;
 *   MarkReserves = FALSE      a mark doesn't reserve its point: a spend
 *                             signed from the named point of a lock not
 *                             recorded yet records while the mark stands;
 *   MarkAsker = "recorded"    a mark is written for a releaser whose own
 *                             lock is recorded by its cut-off, whatever
 *                             its fields;
 *   MarkAsker = "any"         a mark is written for any releaser, with no
 *                             check of its own lock point;
 *   LagGuard = FALSE          an honest party releases offline by the expiry
 *                             in its own newest learned epoch, with no
 *                             allowance for its lag.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Dishonest,   \* Parties that sign anything and withhold what they like
    Expiry,      \* The agreement's expiry, in epochs
    TicketLife,  \* Most epochs an onward payee's receiving ticket has left, from its newest learned epoch, when paid
    Stale,       \* Seen-root age limit: an entry dated up to Stale epochs before the checker's newest learned epoch is accepted
    PayeeLag,    \* Most epochs a party's or payee's newest learned epoch may be behind now
    RollBudget,  \* Most early rolls between two regular updates
    G,           \* Receiving margin: an entry to a ticket is dated at least G epochs before its expiry,
                 \* and the agreement's expiry falls at least G epochs after each lock's date
    MaxTime,     \* Bound on time
    TimingRule,  \* Payees accept a claimed token only if the expiry falls after their sync deadline
    PayeesSync,  \* Onward payees record their token's lock, and the claim with it, by their sync deadline
    PartiesSync, \* Honest parties record their own lock by the expiry
    OtherSync,   \* Honest parties record the counterparty's lock they hold by the expiry
    OwnGrounds,  \* Sanity: a completion grounded by the requester's own release
    CheckLock,   \* An honest party releases, and pays on, only against a recorded commitment
    OtherCutOff, \* A timeout waits for the counterparty's shard to pass the cut-off
    TimeoutBars, \* A timeout bars the counterparty's claim
    BarFirst,    \* The bar is written before the owner's shard records the timeout
    OwnerSignsTimeout, \* Sanity: the owner's lock key signs a timeout
    Lost,        \* Honest parties that may lose their wallet
    SoftDeadline, \* Token a's soft-expiry deadline, at or after the claim close
    SoftB,        \* Token b's soft-expiry deadline, at or after the claim close
    RecoverFromLock, \* An owner's recovery wallet recovers its locked token from the soft-expiry deadline
    FinishBySoft, \* An honest party's verifier makes the first write of a one-sided finish, or completes against a
                  \* release the counterparty recorded, within an interval of the release, a lost releaser's before
                  \* the claim close
    CompleteWithin, \* An honest party whose release is recorded has the completion under a mark at the
                    \* counterparty's lock point recorded within an interval of that
    LateTimeout,  \* A lock not recorded by its own shard's cut-off times out on that ground alone
    BackupRelease, \* A wallet backs up its release with the agreement, so a lost releaser presents its claim
    Malformed,   \* A dishonest party may lock under a tag whose fields don't match the agreement
    FieldsChecked, \* A verifier counts a lock as a commitment only if its fields match the agreement
    OwnerNamesCommitment, \* Sanity: a dishonest owner's timeout names the counterparty's commitment itself
    LateRelease,  \* An honest party also releases online after the expiry, once both commitments are recorded
    LagGuard,     \* An honest party releases offline only while its newest learned epoch is PayeeLag before the expiry
    MarkRule,     \* The completion mark's rule: "first", or a sanity variant: "none", "after", "ignored",
                  \* "unsettled", "anyclaim", "lockpoint" or "softvoid"
    MarkReserves, \* A mark reserves its point: while it stands, a spend signed from the point is refused
    MarkAsker,    \* For whom a mark is written: "commit", a releaser whose own lock is its commitment, recorded
                  \* by its cut-off, and not barred; or a sanity variant: "recorded", whose own lock is recorded,
                  \* whatever its fields, or "any"
    RedeemA,      \* The end of token a's redemption period, after its soft-expiry deadline
    RedeemB,      \* The end of token b's redemption period, after its soft-expiry deadline
    RedeemMargin, \* Redemption margin: the agreement is valid only if each token's redemption period ends
                  \* at least RedeemMargin epochs after the claim close
    ClaimClose    \* The claim close of both locks: the epoch from which, at a token's shard, no claim of it
                  \* records, and no completion but one under a mark; after the expiry, no later than
                  \* either soft-expiry deadline

P == {"A", "B"}
Toks == {"a", "b"}
Tok(p) == IF p = "A" THEN "a" ELSE "b"
Owner(t) == IF t = "a" THEN "A" ELSE "B"
Other(p) == IF p = "A" THEN "B" ELSE "A"
OtherTok(t) == Tok(Other(Owner(t)))
Honest(p) == p \notin Dishonest

\* How a party locks: soundly, over a token already spent elsewhere, or
\* under a tag that doesn't match the agreement.
LockKinds == {"sound", "spent", "malformed"}

VARIABLES
    now,      \* Current epoch, the network's
    rolls,    \* Early rolls since the last regular update
    locked,   \* Parties that locked their token
    bad,      \* Parties whose lock is over a token already spent elsewhere
    malformed, \* Parties whose lock's tag doesn't match the agreement
    holds,    \* holds[p]: lock entries p holds, kept in its backup
    rel,      \* Parties whose lock key signed a release
    toSig,    \* Parties whose lock key signed a timeout (only under OwnerSignsTimeout)
    hasRel,   \* hasRel[p]: releases p holds, by party
    lockRec,  \* lockRec[t]: t's lock is recorded in t's shard by its cut-off
    log,      \* log[t]: in t's shard: "none", "other", "self", "swap" or "rec"
    ep,       \* ep[t]: the epoch t's shard has started, now or one behind it
    onward,   \* Tokens a later payee accepted offline from their claimant
    syncBy,   \* syncBy[t]: the sync deadline of t's onward payee, its receiving ticket's expiry
    onUpd,    \* onUpd[t]: regular updates since t's onward payee was paid, counted up to two
    lockUpd,  \* lockUpd[p]: regular updates since p locked, counted up to two
    relUpd,   \* relUpd[p]: regular updates since honest p released, counted up to two
    relLate,  \* Honest parties that released online, after the expiry
    cutUpd,   \* Regular updates since the epoch after the expiry started, counted up to two
    gone,     \* Parties whose wallet is lost
    bar,      \* Lock points holding a timeout's bar: u \in bar bars the claim of u's lock,
              \* pending the timeout of the counterparty's token
    mark,     \* Lock points holding a completion mark: u \in mark names the counterparty token's lock
              \* point as the releaser's, and binds a recovery of u
    visit,    \* Honest parties whose verifier made the first write of their one-sided finish, the completion not yet recorded
    claimUpd  \* claimUpd[p]: regular updates since p's token's claim was recorded, counted up to two

vars == <<now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, lockRec, log, ep,
          onward, syncBy, onUpd, lockUpd, relUpd, relLate, cutUpd, gone, bar, mark, visit, claimUpd>>

\* A lock and an onward payment are possible: dated by a fresh root, G
\* epochs before the expiry, and to a payee with a fresh view on a ticket
\* expiring G epochs after its entry, before the expiry.
ASSUME G < Expiry /\ G <= TicketLife
\* An onward payee's sync deadline is never already past when it is paid:
\* G covers at least the backdating and the lag. Beyond that, no safety
\* property depends on G; HasInterval does.
ASSUME G >= Stale + PayeeLag
\* Each soft-expiry deadline falls after the expiry.
ASSUME SoftDeadline > Expiry /\ SoftB > Expiry
\* The claim close falls after the expiry, and never after either token's
\* soft-expiry deadline. How far after the expiry is the finishing margin,
\* on which Fair, HasIntervalFinish and HasIntervalCutOff rest.
ASSUME ClaimClose > Expiry /\ ClaimClose <= SoftDeadline /\ ClaimClose <= SoftB
ASSUME MarkRule \in {"first", "none", "after", "ignored", "unsettled", "anyclaim", "lockpoint", "softvoid"}
ASSUME MarkAsker \in {"commit", "recorded", "any"}
\* Each token's redemption period ends after its soft-expiry deadline.
ASSUME RedeemA > SoftDeadline /\ RedeemB > SoftB
\* The agreement is valid: each token's redemption period ends at least
\* RedeemMargin epochs after the claim close. An honest party makes no other
\* agreement, and a shard writes a completion mark under no other, so the
\* configs take only valid ones. With RedeemMargin = 1 no rule applies: every
\* redemption period ends after its soft-expiry deadline, at or after the
\* claim close. How far after the claim close is the redemption margin, on
\* which FairRedeemed rests.
ASSUME RedeemMargin >= 1
ASSUME RedeemA >= ClaimClose + RedeemMargin /\ RedeemB >= ClaimClose + RedeemMargin
ASSUME Lost \subseteq P /\ Lost \cap Dishonest = {}

\* p still acts: its wallet isn't lost.
Active(p) == p \notin gone

Init ==
    /\ now = 0 /\ rolls = 0 /\ locked = {} /\ bad = {} /\ malformed = {}
    /\ holds = [p \in P |-> {}]
    /\ rel = {} /\ toSig = {} /\ hasRel = [p \in P |-> {}]
    /\ lockRec = [t \in Toks |-> FALSE]
    /\ log = [t \in Toks |-> "none"] /\ ep = [t \in Toks |-> 0]
    /\ onward = {} /\ syncBy = [t \in Toks |-> 0] /\ onUpd = [t \in Toks |-> 0]
    /\ lockUpd = [p \in P |-> 0] /\ relUpd = [p \in P |-> 0] /\ relLate = {}
    /\ cutUpd = 0 /\ gone = {} /\ bar = {}
    /\ mark = {} /\ visit = {} /\ claimUpd = [p \in P |-> 0]

Max2(a, b) == IF a >= b THEN a ELSE b
Minus(a, b) == IF a >= b THEN a - b ELSE 0

\* A party's or payee's newest learned epoch: up to PayeeLag behind now.
Views == Minus(now, PayeeLag)..now

\* An honest party may act offline against the expiry: its own newest
\* learned epoch is at least the tolerated lag, PayeeLag, before it. Under
\* LagGuard = FALSE, its newest learned epoch is no later than the expiry.
ByOwnExpiry ==
    \E v \in Views : v + (IF LagGuard THEN PayeeLag ELSE 0) <= Expiry

\* The dates, seen roots, a checker whose newest learned epoch is v accepts:
\* no more than Stale epochs older than v, and no later than now.
Dates(v) == Minus(v, Stale)..now

\* The sync deadlines an onward payee whose newest learned epoch is v may
\* have, for an entry dated d: the expiry of the ticket it receives on,
\* unexpired in the payee's newest learned epoch, max(v, d), and expiring
\* within TicketLife epochs of it, and at least G epochs after d (the
\* receiving margin).
Deadlines(v, d) == {te \in (d + G)..(Max2(v, d) + TicketLife) : te >= v}

\* t's shard is past the cut-off: the epoch after the expiry has started
\* there.
PastCutOff(t) == ep[t] > Expiry

\* t's lock can still be recorded by its cut-off: it is not over a spent
\* token, unrecorded, and t's shard hasn't passed the cut-off. The shard
\* records a lock without the agreement, so a malformed lock records too.
LockRecordable(t) ==
    /\ Owner(t) \in locked /\ Owner(t) \notin bad
    /\ ~lockRec[t] /\ log[t] = "none" /\ ~PastCutOff(t)

\* t's lock is its owner's commitment under the agreement: recorded by its
\* cut-off, and, under FieldsChecked, its tag and amount the agreed ones, as
\* a verifier shown the agreement checks.
Commit(t) == lockRec[t] /\ (FieldsChecked => Owner(t) \notin malformed)

\* Where t's claim entry moves t: to the counterparty, or, for a malformed
\* lock, where its own tag says.
ClaimOut(t) == IF Owner(t) \in malformed THEN "self" ELSE "other"

\* t's claim is barred: under TimeoutBars, a bar stands at t's lock point,
\* pending the timeout of the counterparty's token, and no claim is
\* recorded at that token's lock point, which would void it.
Barred(t) == TimeoutBars /\ t \in bar /\ log[OtherTok(t)] # "other"

\* t's soft-expiry deadline.
Soft(t) == IF t = "a" THEN SoftDeadline ELSE SoftB

\* t's shard hasn't reached t's soft-expiry deadline: from it t's owner's
\* recovery wallet may recover t.
BeforeSoft(t) == ep[t] < Soft(t)

\* t's claim close hasn't passed at t's shard, which counts it by its own
\* epochs: the shard hasn't started the epoch ClaimClose. Until then a
\* claim of t records, by release or by completion; from it only a
\* completion under a mark does, and t, unclaimed, waits for its
\* soft-expiry deadline and its owner's recovery.
BeforeClose(t) == ep[t] < ClaimClose

\* The end of t's redemption period, and t's shard not having reached it:
\* from it t is worth nothing, and neither a recovery nor a timeout of t
\* records.
Redeem(t) == IF t = "a" THEN RedeemA ELSE RedeemB
InRedemption(t) == ep[t] < Redeem(t)

\* A claim of t, by release, can be recorded: until t's claim close, t's
\* lock is recorded by its cut-off, or is recorded with the claim before
\* it, and no bar stands at t's lock point. The counterparty's lock isn't
\* checked.
ClaimGate(t) ==
    /\ log[t] = "none" /\ BeforeClose(t)
    /\ lockRec[t] \/ LockRecordable(t)
    /\ ~Barred(t)

\* Recording t's claim, with its lock if not yet recorded.
Settle(t) ==
    /\ log' = [log EXCEPT ![t] = ClaimOut(t)]
    /\ lockRec' = [lockRec EXCEPT ![t] = TRUE]

\* A one-sided finish writes a completion mark, and writes it before the
\* release is recorded. (Sanity: under "none" it writes no mark, and under
\* "after" it writes the mark once the release is recorded.)
Marking == MarkRule # "none"
MarkFirst == MarkRule \notin {"none", "after"}

\* t's shard writes a completion mark at t's lock point only while nothing
\* but the lock is recorded from that point, no spend to elsewhere
\* included, and t's claim close hasn't passed there. This is also what a
\* verifier reads of t's shard before it begins a one-sided finish that
\* takes t.
MarkGate(t) == log[t] = "none" /\ Owner(t) \notin bad /\ BeforeClose(t)

\* The lookup a mark at t's lock point asks for finds the release recorded
\* at the releaser's lock point, the counterparty token's: the claim the
\* agreement fixes for that lock. The claim of a malformed lock, which pays
\* where its own tag says, is no release. (Sanity: under "anyclaim" any
\* claim recorded there counts.)
ReleaseAt(t) ==
    IF MarkRule = "anyclaim" THEN log[OtherTok(t)] \in {"other", "self"}
                             ELSE log[OtherTok(t)] = "other"

\* The releaser's shard is past the point from which a mark naming its
\* lock point is void with no release recorded there: the claim close has
\* passed at that shard, from which no release records there. (Sanity:
\* under "softvoid" the releaser's token's own soft-expiry deadline has
\* started there.)
ReleaseShut(r) == IF MarkRule = "softvoid" THEN ~BeforeSoft(r) ELSE ~BeforeClose(r)

\* The mark at t's lock point is void: no release is recorded at the
\* releaser's lock point, and either something else is recorded there, a
\* timeout, a recovery, a claim that is no release, or a spend to elsewhere
\* from the point of a lock never recorded, or the claim close has passed
\* at the releaser's shard (ReleaseShut). Neither condition changes
\* afterwards while t is unsettled. (Sanity: under "unsettled" the mark is
\* void whenever no release is recorded there yet.)
MarkVoid(t) ==
    LET r == OtherTok(t) IN
    /\ ~ReleaseAt(t)
    /\ MarkRule # "unsettled" => (log[r] # "none" \/ Owner(r) \in bad \/ ReleaseShut(r))

\* A mark stands at t's lock point: written there, and not void.
MarkStands(t) == Marking /\ t \in mark /\ ~MarkVoid(t)

\* A recovery of t meets a mark: one is written for t's named point and the
\* agreement's commitment, whether or not t's lock is recorded, so a
\* recovery from the point before a lock never recorded meets it too.
\* (Sanity: under "ignored" a recovery meets no mark, and under "lockpoint"
\* only a recovery from a recorded lock does.)
MarkMet(t) ==
    /\ Marking /\ t \in mark /\ MarkRule # "ignored"
    /\ MarkRule = "lockpoint" => lockRec[t]

\* t can complete to its counterparty, the releaser q: t's lock is not
\* over a spent token, and under FieldsChecked matches the agreement, and t
\* is unsettled; q's claim of its own token is recorded first, from q's
\* lock point, under the ordinary claim rule (under OwnGrounds, q released,
\* with no claim recorded); the verifier has t's lock, recorded in t's
\* shard or shown by q, from its wallet or, once that is lost, from its
\* backup, which holds the counterparty's lock entry; and either t's
\* claim close hasn't passed at t's shard, or a mark is written at t's
\* lock point, under which the completion records whenever it arrives
\* until t's redemption period ends there. A bar at t's lock point is void
\* once q's claim is recorded, so a completion never meets one.
CompleteOK(t) ==
    LET q == Other(Owner(t)) IN
    /\ log[t] = "none" /\ Owner(t) \in locked /\ Owner(t) \notin bad
    /\ BeforeClose(t) \/ (Marking /\ t \in mark /\ InRedemption(t))
    /\ FieldsChecked => Owner(t) \notin malformed
    /\ IF OwnGrounds THEN q \in rel ELSE log[Tok(q)] = "other"
    /\ lockRec[t] \/ t \in holds[q]

\* What a verifier asked for a mark at u's lock point checks of u's shard,
\* and that shard of its own record: u's lock is the agreed one, recorded
\* or shown by q, the party that asks, and u's shard writes the mark
\* (MarkGate), which it doesn't at a point a spend to elsewhere is
\* recorded from, nor once u's claim close has passed there.
MarkPoint(u, q) ==
    /\ Marking /\ u \notin mark /\ MarkGate(u)
    /\ Owner(u) \in locked
    /\ FieldsChecked => Owner(u) \notin malformed
    /\ lockRec[u] \/ u \in holds[q]

\* What the verifier checks first, of the releaser's lock point, the
\* counterparty token's, which the mark at u names: the releaser's own lock
\* is recorded there by its cut-off and is its commitment under the
\* agreement, and its release is recorded, or would record under the
\* ordinary claim rule: nothing else recorded from that lock point, the
\* claim close not passed there, from which a mark would be void at once,
\* and no bar standing. So the party a mark is written for is itself
\* held: its token leaves its recorded lock only by its release, by a
\* timeout, or by its own recovery, from its soft-expiry deadline, by
\* which the mark is void. (Sanity: under "recorded" any lock recorded
\* there counts, a malformed one included, and under "any" the verifier
\* checks nothing of that point.)
ReleaserHeld(u) ==
    LET r == OtherTok(u) IN
    \/ MarkAsker = "any"
    \/ /\ IF MarkAsker = "commit" THEN Commit(r) ELSE lockRec[r]
       /\ \/ log[r] = "other"
          \/ log[r] = "none" /\ BeforeClose(r) /\ ~Barred(r)

\* A verifier asked by q for a mark at u's lock point has u's shard write
\* it.
CanMark(u, q) == MarkPoint(u, q) /\ ReleaserHeld(u)

\* What a verifier needs of u's shard before it records a release for a
\* one-sided finish that takes u: the mark written at u's lock point.
\* (Sanity: with no mark, or the mark written after the release, what it
\* reads there: nothing but the lock recorded from u's point, and u's
\* claim close not passed.)
FinishGate(u) == IF MarkFirst THEN u \in mark ELSE MarkGate(u)

\* A verifier doesn't refuse a one-sided finish that takes u: the mark is
\* written at u's lock point, or u's shard would write it.
FinishOpen(u) == FinishGate(u) \/ MarkGate(u)

\* An honest party p that released can finish the exchange, and its
\* verifier hasn't made the first write of a one-sided finish for it: the
\* counterparty's token is unsettled, and either p's own claim is still
\* recordable, from its wallet or, under BackupRelease, from its backup,
\* against a lock not over a spent token, and the verifier's first write,
\* the mark, or with the mark written the release, can be made, p's own
\* lock recorded first if it isn't yet, which a recordable claim allows;
\* or p's own claim is recorded, by the counterparty, no mark stands at the
\* counterparty's lock point, and the counterparty's token can complete to
\* p, from p's wallet or, once p's wallet is lost, from its backup.
FinishPending(p) ==
    LET u == Tok(Other(p)) IN
    /\ Honest(p) /\ p \in rel /\ p \notin visit /\ log[u] = "none"
    /\ \/ /\ ClaimGate(Tok(p)) /\ Other(p) \notin bad
          /\ Active(p) \/ BackupRelease
          /\ FinishGate(u) \/ (MarkFirst /\ MarkPoint(u, p))
       \/ log[Tok(p)] = "other" /\ u \notin mark /\ CompleteOK(u)

\* Under PartiesSync an honest party whose wallet isn't lost records its own
\* lock by the expiry, under OtherSync the counterparty's lock it holds, and
\* under PayeesSync an onward payee records its token's lock, and the claim
\* with it, by its sync deadline: the epoch doesn't pass that deadline with
\* such a lock or claim unrecorded while it can still be recorded. (A lock
\* over a spent token, which can never be recorded, doesn't hold the epoch
\* back.) Under FinishBySoft an honest party that released by the expiry
\* has its verifier's first write made by the second regular update after
\* its release: the epoch doesn't move past it while that party can finish
\* the exchange and its verifier hasn't made the first write of a
\* one-sided finish, its own lock recorded first if need be, or,
\* its release recorded by the counterparty with no mark at the
\* counterparty's lock point, hasn't recorded the completion; a lost
\* releaser, restoring from its backup, does so before
\* the claim close: the epoch doesn't reach the claim close
\* while it can. Once a verifier has made its first write nothing holds
\* the epoch until the release is recorded: any number of epoch updates
\* arrive before its next write, and each shard starts each epoch on its
\* own. Nothing holds the epoch for a party that released online after
\* the expiry either, until its release is recorded. Under CompleteWithin
\* an honest party whose release is recorded, by whoever recorded it, has
\* the completion under a mark at the counterparty's lock point recorded
\* by the second regular update after that, from its wallet or its
\* backup: the epoch doesn't move past it while that completion can be
\* recorded.
Overdue ==
    \/ PartiesSync /\ \E p \in P : Honest(p) /\ Active(p) /\ now >= Expiry /\ LockRecordable(Tok(p))
    \/ OtherSync /\ \E p \in P : /\ Honest(p) /\ Active(p) /\ now >= Expiry
                                /\ Tok(Other(p)) \in holds[p] /\ LockRecordable(Tok(Other(p)))
    \/ PayeesSync /\ \E t \in onward : now >= syncBy[t] /\ (ClaimGate(t) \/ LockRecordable(t))
    \/ /\ FinishBySoft
       /\ \E p \in P : /\ FinishPending(p)
                       /\ IF Active(p) THEN p \notin relLate /\ relUpd[p] >= 2
                                       ELSE now + 1 >= ClaimClose
    \/ /\ CompleteWithin
       /\ \E p \in P : /\ Honest(p) /\ log[Tok(p)] = "other" /\ claimUpd[p] >= 2
                       /\ Tok(Other(p)) \in mark /\ CompleteOK(Tok(Other(p)))

\* The clerk rolls no epoch forward while a shard hasn't started the current
\* one.
AllStarted == \A t \in Toks : ep[t] = now

\* The next epoch, at a regular update.
Tick ==
    /\ now < MaxTime /\ ~Overdue /\ AllStarted
    /\ now' = now + 1 /\ rolls' = 0
    /\ onUpd' = [t \in Toks |-> IF t \in onward /\ onUpd[t] < 2 THEN onUpd[t] + 1 ELSE onUpd[t]]
    /\ lockUpd' = [p \in P |-> IF p \in locked /\ lockUpd[p] < 2 THEN lockUpd[p] + 1 ELSE lockUpd[p]]
    /\ relUpd' = [p \in P |-> IF p \in rel /\ Honest(p) /\ relUpd[p] < 2 THEN relUpd[p] + 1 ELSE relUpd[p]]
    /\ cutUpd' = IF now > Expiry /\ cutUpd < 2 THEN cutUpd + 1 ELSE cutUpd
    /\ claimUpd' = [p \in P |-> IF log[Tok(p)] = "other" /\ claimUpd[p] < 2 THEN claimUpd[p] + 1 ELSE claimUpd[p]]
    /\ UNCHANGED <<visit, mark, locked, bad, malformed, holds, rel, toSig, hasRel, lockRec, log, ep, onward, syncBy, gone, bar, relLate>>

\* The next epoch, rolled early, within the roll budget.
Roll ==
    /\ now < MaxTime /\ ~Overdue /\ AllStarted /\ rolls < RollBudget
    /\ now' = now + 1 /\ rolls' = rolls + 1
    /\ UNCHANGED <<visit, mark, locked, bad, malformed, holds, rel, toSig, hasRel, lockRec, log, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate, claimUpd>>

\* The clerk's epoch update reaches t's shard, which starts the current
\* epoch.
StartEpoch(t) ==
    /\ ep[t] < now
    /\ ep' = [ep EXCEPT ![t] = now]
    /\ UNCHANGED <<visit, mark, now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, lockRec, log, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate, claimUpd>>

\* An honest party in Lost loses its wallet.
Lose(p) ==
    /\ p \in Lost /\ Active(p)
    /\ gone' = gone \cup {p}
    /\ UNCHANGED <<visit, mark, now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, lockRec, log, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, bar, relLate, claimUpd>>

\* p locks its token, dated by a seen root at least G epochs before the
\* agreement's expiry: an honest party's own newest learned epoch, or for a
\* dishonest one any date its counterparty accepts. Only a dishonest
\* party locks a token already spent, or, under Malformed, under a tag
\* that doesn't match the agreement.
Lock(p, kind) ==
    /\ Active(p) /\ p \notin locked
    /\ IF Honest(p) THEN \E v \in Views : v + G <= Expiry
                     ELSE \E v \in Views : \E d \in Dates(v) : d + G <= Expiry
    /\ kind # "sound" => p \in Dishonest
    /\ kind = "malformed" => Malformed
    /\ locked' = locked \cup {p}
    /\ bad' = IF kind = "spent" THEN bad \cup {p} ELSE bad
    /\ malformed' = IF kind = "malformed" THEN malformed \cup {p} ELSE malformed
    /\ holds' = [holds EXCEPT ![p] = @ \cup {Tok(p)}]
    /\ UNCHANGED <<visit, mark, now, rolls, rel, toSig, hasRel, lockRec, log, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate, claimUpd>>

SendLock(p) ==
    /\ Active(p) /\ p \in locked /\ Tok(p) \notin holds[Other(p)]
    /\ holds' = [holds EXCEPT ![Other(p)] = @ \cup {Tok(p)}]
    /\ UNCHANGED <<visit, mark, now, rolls, locked, bad, malformed, rel, toSig, hasRel, lockRec, log, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate, claimUpd>>

\* t's lock is recorded in t's shard, through a verifier, until the cut-off,
\* by its owner, which always holds it, by the counterparty if it holds it,
\* or by t's onward payee, which carries it. A releaser that lost its
\* wallet has it recorded from its backup, under BackupRelease, by the
\* verifier it gives its release, which asks for no mark before the
\* releaser's own lock is recorded.
RecordLock(t) ==
    /\ LockRecordable(t)
    /\ \/ Active(Owner(t))
       \/ Owner(t) \in rel /\ BackupRelease
       \/ Active(Other(Owner(t))) /\ t \in holds[Other(Owner(t))]
       \/ t \in onward
    /\ lockRec' = [lockRec EXCEPT ![t] = TRUE]
    /\ UNCHANGED <<visit, mark, now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, log, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate, claimUpd>>

\* An honest party p may release online, after the expiry, until the
\* claim close: a verifier finds both commitments recorded by the cut-off,
\* and the claim close passed at neither token's shard.
OnlineRelease(p) ==
    /\ LateRelease
    /\ Commit(Tok(p)) /\ Commit(Tok(Other(p)))
    /\ BeforeClose(Tok(p)) /\ BeforeClose(Tok(Other(p)))

\* p's lock key signs its release. An honest party releases while its token
\* is unsettled, once it holds both locks and the counterparty's matches the
\* agreement, or sees the counterparty's commitment recorded; under
\* CheckLock only once it sees that commitment recorded; and either
\* offline, while its own newest learned epoch is at least the tolerated lag
\* before the expiry, or online, once both commitments are recorded,
\* whatever the expiry (relLate, when only the second holds).
Release(p) ==
    /\ Active(p) /\ p \in locked /\ p \notin rel
    /\ Honest(p) => /\ log[Tok(p)] = "none"
                    /\ \/ holds[p] = Toks /\ Other(p) \notin malformed
                       \/ Commit(Tok(Other(p)))
                    /\ CheckLock => Commit(Tok(Other(p)))
                    /\ ByOwnExpiry \/ OnlineRelease(p)
    /\ rel' = rel \cup {p}
    /\ relLate' = IF Honest(p) /\ ~ByOwnExpiry THEN relLate \cup {p} ELSE relLate
    /\ hasRel' = [hasRel EXCEPT ![p] = @ \cup {p}]
    /\ UNCHANGED <<visit, mark, now, rolls, locked, bad, malformed, holds, toSig, lockRec, log, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, claimUpd>>

\* p hands its release to the counterparty. A release an honest party
\* signed online after the expiry, for a finish alone, goes to its verifier
\* only: recorded or refused, the counterparty never holds it.
SendRel(p) ==
    /\ Active(p) /\ p \in rel /\ p \notin hasRel[Other(p)]
    /\ p \notin relLate
    /\ hasRel' = [hasRel EXCEPT ![Other(p)] = @ \cup {p}]
    /\ UNCHANGED <<visit, mark, now, rolls, locked, bad, malformed, holds, rel, toSig, lockRec, log, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate, claimUpd>>

\* The counterparty holds t's lock and its owner's release; an honest one
\* takes t only once it released its own token, or its own token is
\* already claimed.
CanClaim(t) ==
    LET q == Other(Owner(t)) IN
    /\ t \in holds[q] /\ Owner(t) \in hasRel[q]
    /\ Honest(q) => (q \in rel \/ log[Tok(q)] = "other")

\* The counterparty records the release it received.
RecordClaim(t) ==
    /\ ClaimGate(t) /\ CanClaim(t) /\ Active(Other(Owner(t)))
    /\ Settle(t)
    /\ UNCHANGED <<visit, mark, now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate, claimUpd>>

\* A verifier begins an honest releaser's one-sided finish that takes u:
\* given q's release, not recorded yet, it checks q's own lock point
\* first, and asks for no mark unless q's lock is recorded there by its
\* cut-off, not barred, and the claim close hasn't passed there
\* (ReleaserHeld); it then reads u's shard, and unless u's lock isn't the
\* agreed one, is neither recorded nor shown, something else is recorded
\* from u's point, a spend to elsewhere included, or u's claim close has
\* passed there, it has u's shard write the completion mark at u's lock
\* point, naming q's lock point. This is the
\* first of its three writes; the second, q's release, is still refused
\* if q's claim can't record by then. (Sanity: under "after" the mark is
\* its second write, made once the release is recorded.)
MarkFinish(u) ==
    LET q == Other(Owner(u)) IN
    /\ Honest(q) /\ q \in rel /\ (Active(q) \/ BackupRelease)
    /\ CanMark(u, q)
    /\ IF MarkFirst THEN log[Tok(q)] = "none" ELSE log[Tok(q)] = "other" /\ q \in visit
    /\ mark' = mark \cup {u}
    /\ visit' = visit \cup {q}
    /\ UNCHANGED <<now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, lockRec, log, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate, claimUpd>>

\* A dishonest party has a verifier write a mark at u's lock point: anyone
\* with the agreement and u's lock, the entry in hand or the lock
\* recorded, may ask, with or without a release that follows, at its own
\* lock point or the counterparty's, on the conditions an honest
\* releaser's verifier asks on (CanMark): the verifier checks the
\* releaser's lock point, the counterparty token's, first, and the lock at
\* u against the agreement, and u's shard writes the mark on its own
\* condition (MarkGate), so not at a point a spend is recorded from. A
\* mark may also be asked for once the release is recorded at the
\* releaser's lock point, where the page's verifier, with the completion
\* to record at once, has no need of one. (Sanity: under "after", only
\* once the release is recorded.)
MarkAsk(u) ==
    /\ \E d \in Dishonest : CanMark(u, d)
    /\ MarkFirst \/ log[OtherTok(u)] = "other"
    /\ mark' = mark \cup {u}
    /\ UNCHANGED <<visit, now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, lockRec, log, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate, claimUpd>>

\* The owner of t can always record its own release itself; once its
\* wallet is lost, under BackupRelease, from its backup. An honest owner
\* does so to finish the exchange, while the other token is unsettled or
\* already its own, through a verifier, which, given the release for a
\* one-sided finish, the other token unsettled, records it only once the
\* mark is written at the other token's lock point (FinishGate), and only
\* against a lock not over a spent token. The release records under the
\* ordinary claim rule, in t's shard, whatever epoch the other token's
\* shard has started since the mark was written; the completion of the
\* other token, in that token's shard, is the verifier's last write
\* (Complete), a step of its own.
RecordOwn(t) ==
    LET u == OtherTok(t) IN
    /\ ClaimGate(t) /\ Owner(t) \in rel /\ (Active(Owner(t)) \/ BackupRelease)
    /\ Honest(Owner(t)) => /\ log[u] \in {"none", "other"}
                           /\ Other(Owner(t)) \notin bad
                           /\ log[u] = "none" => FinishGate(u)
    /\ Settle(t)
    /\ visit' = IF Honest(Owner(t)) /\ log[u] = "none"
                THEN visit \cup {Owner(t)} ELSE visit
    /\ UNCHANGED <<mark, now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate, claimUpd>>

\* The claimant of t pays it on, offline, with t's lock, in an entry dated
\* d, to a payee whose newest learned epoch is v and whose sync deadline is
\* te; under TimingRule the payee accepts only if the agreement's expiry
\* falls after te. The payee checks the owner's release against the tag, so
\* it never accepts the claim of a malformed lock, which doesn't pay its
\* payer. It carries no lock of the claimant's own token: in a plain joint
\* transfer its claim needs only t's lock recorded by t's cut-off. Under
\* CheckLock an honest claimant pays on only once t's commitment is
\* recorded. (That the entry's seen root is no earlier than the claim's,
\* the lock's, isn't modelled, which only widens the dates a payer may use.
\* Under TimingRule the soft-expiry rule the payee applies always passes,
\* since its sync deadline falls before the expiry and t's soft-expiry
\* deadline after it.)
Onward(t) ==
    LET q == Other(Owner(t)) IN
    /\ Active(q)
    /\ t \notin onward /\ Owner(t) \in locked /\ Owner(t) \notin malformed /\ CanClaim(t)
    /\ (Honest(q) /\ CheckLock) => Commit(t)
    /\ \E v \in Views : \E d \in Dates(v) : \E te \in Deadlines(v, d) :
         /\ TimingRule => te < Expiry
         /\ syncBy' = [syncBy EXCEPT ![t] = te]
    /\ onward' = onward \cup {t}
    /\ onUpd' = [onUpd EXCEPT ![t] = 0]
    /\ UNCHANGED <<visit, mark, now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, lockRec, log, ep, lockUpd, relUpd, cutUpd, gone, bar, relLate, claimUpd>>

\* The onward payee records its token's lock, if not yet recorded, and the
\* claim with it, once the claim can be recorded.
RecordOnward(t) ==
    /\ t \in onward /\ ClaimGate(t)
    /\ Settle(t)
    /\ UNCHANGED <<visit, mark, now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate, claimUpd>>

\* t completes to its counterparty, the releaser, which shows a verifier the
\* agreement, its released token with its claim recorded in the other
\* token's shard, and t's lock: t's claim entry, carrying those grounds
\* instead of the owner's signature. The verifier records t's lock with it
\* if it isn't recorded yet: a commitment before t's shard's cut-off, and
\* after it a late lock, recorded with the completion. For a one-sided
\* finish this is the verifier's last write: with a mark at t's lock point
\* it records whether or not t's claim close has passed or its
\* soft-expiry deadline started, until t's redemption period ends, and
\* under CompleteWithin it is made by the second regular update after the
\* release was recorded (Overdue); with none, as when the counterparty
\* recorded the release, until t's claim close. Under
\* OwnGrounds, the releaser's release suffices. (Under FieldsChecked =
\* FALSE a malformed lock completes too, and its claim entry pays where
\* its tag says.)
Complete(t) ==
    /\ CompleteOK(t)
    /\ log' = [log EXCEPT ![t] = ClaimOut(t)]
    /\ lockRec' = [lockRec EXCEPT ![t] = @ \/ ~PastCutOff(t)]
    /\ visit' = visit \ {Other(Owner(t))}
    /\ UNCHANGED <<mark, now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate, claimUpd>>

\* The grounds a verifier checks for t's timeout to the swap service,
\* presented online by t's owner, which shows the agreement: t's own lock
\* is not over a spent token and, under FieldsChecked, matches the
\* agreement; no claim is recorded on the counterparty's lock; and either
\* the counterparty's shard is past its cut-off with no commitment under the
\* agreement recorded there, the verifier computing the commitment the
\* counterparty's lock must carry from the agreement and checking that
\* lock's fields, so a malformed lock counts as none, or, under LateTimeout,
\* t's own shard is past its cut-off with t's lock unrecorded. The timeout
\* is an unsigned entry, checked against those grounds, presented with the
\* payout tag's opening; the swap service pays the owner under the lock's
\* payout tag. If t's lock isn't recorded, the timeout carries it, and a
\* lock recorded that way grounds no claim and is no commitment, so lockRec
\* stays as it was. An honest owner that released times out only when it
\* can't finish instead: its own claim can't be recorded, or the
\* counterparty's lock is over a spent token, which the verifier finds when
\* that lock loses to the earlier entry, or its verifier refuses a
\* one-sided finish, no mark written at the counterparty's lock point and
\* that shard writing none. Under OtherCutOff = FALSE, the
\* counterparty's grounds are read once t's own shard is past the cut-off.
\* (The payout's check against the old ticket's policy isn't modelled:
\* every payout passes it.)
TimeoutGrounds(t) ==
    /\ log[t] = "none" /\ Owner(t) \in locked /\ Owner(t) \notin bad /\ Active(Owner(t))
    /\ InRedemption(t)
    /\ FieldsChecked => Owner(t) \notin malformed
    /\ (Honest(Owner(t)) /\ Owner(t) \in rel)
           => (~ClaimGate(t) \/ Other(Owner(t)) \in bad \/ ~FinishOpen(OtherTok(t)))
    /\ log[OtherTok(t)] # "other"
    /\ \/ /\ IF OtherCutOff THEN PastCutOff(OtherTok(t)) ELSE PastCutOff(t)
          /\ ~Commit(OtherTok(t))
       \/ LateTimeout /\ PastCutOff(t) /\ ~lockRec[t]

\* The owner presents t's timeout; under OwnerSignsTimeout, t's lock key
\* signs it.
Present(t) == toSig' = IF OwnerSignsTimeout THEN toSig \cup {Owner(t)} ELSE toSig

\* The bar is written before the timeout.
BarsFirst == TimeoutBars /\ BarFirst

\* The verifier, on t's timeout's grounds, writes the bar at the
\* counterparty's lock point, in that token's shard, pending the timeout of
\* t from its lock point: a backend record, not an entry of the token,
\* keyed by that named point and this agreement's commitment, written
\* whether or not a lock is recorded there yet. That shard records it only
\* if no claim is recorded on the counterparty's lock, which TimeoutGrounds
\* reads in the same step, so the first write there wins.
BarTimeout(t) ==
    /\ BarsFirst /\ OtherTok(t) \notin bar
    /\ TimeoutGrounds(t)
    /\ bar' = bar \cup {OtherTok(t)}
    /\ Present(t)
    /\ UNCHANGED <<visit, mark, now, rolls, locked, bad, malformed, holds, rel, hasRel, lockRec, log, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, relLate, claimUpd>>

\* t's shard records t's timeout, the token's entry to the swap service,
\* if nothing is recorded from t's lock point yet: under BarsFirst, only
\* with the bar at the counterparty's lock point as grounds, which the
\* verifier wrote on the timeout's grounds; otherwise on the grounds
\* themselves, read in the same step.
RecordTimeout(t) ==
    /\ log[t] = "none" /\ InRedemption(t)
    /\ IF BarsFirst THEN OtherTok(t) \in bar ELSE TimeoutGrounds(t)
    /\ log' = [log EXCEPT ![t] = "swap"]
    /\ IF BarsFirst THEN UNCHANGED toSig ELSE Present(t)
    /\ UNCHANGED <<visit, mark, now, rolls, locked, bad, malformed, holds, rel, hasRel, lockRec, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate, claimUpd>>

\* Sanity, under TimeoutBars with BarFirst = FALSE: the bar is written at
\* the counterparty's lock point only after t's timeout is recorded, if no
\* claim is recorded on that lock by then.
BarAfter(t) ==
    /\ TimeoutBars /\ ~BarFirst
    /\ log[t] = "swap" /\ OtherTok(t) \notin bar /\ log[OtherTok(t)] # "other"
    /\ bar' = bar \cup {OtherTok(t)}
    /\ UNCHANGED <<visit, mark, now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, lockRec, log, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, relLate, claimUpd>>

\* Sanity, under OwnerNamesCommitment: a dishonest owner presents t's
\* timeout once the counterparty's shard is past its cut-off, naming the
\* counterparty's lock by a commitment of its own choosing; with a false
\* one the verifier finds no lock under the agreement at the counterparty's
\* point, whatever is recorded there, and the bar it writes, for that
\* commitment, bars nothing, so the owner's shard records the timeout.
MisstatedTimeout(t) ==
    /\ OwnerNamesCommitment /\ ~Honest(Owner(t))
    /\ log[t] = "none" /\ Owner(t) \in locked /\ Owner(t) \notin bad /\ Active(Owner(t))
    /\ InRedemption(t)
    /\ PastCutOff(OtherTok(t))
    /\ log' = [log EXCEPT ![t] = "swap"]
    /\ UNCHANGED <<visit, mark, now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, lockRec, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate, claimUpd>>

\* t's timeout, any step.
Timeout(t) == BarTimeout(t) \/ RecordTimeout(t) \/ MisstatedTimeout(t)

\* From t's soft-expiry deadline in its shard, and until t's redemption
\* period ends there, the recovery wallet of t's owner recovers t, one hop
\* to the recovery wallet, if no claim of t is recorded by then: from the
\* lock point if t's lock is recorded, or else from the point before it. It needs no agreement, and carries every tag
\* but the joint tag (tags aren't modelled). No claim of t by release
\* records from t's claim close, which never falls after that deadline
\* (BeforeClose). A timeout recorded before the deadline, or a bar at t's
\* lock point, doesn't stop it. A recovery that meets a completion mark
\* is settled by the releaser's lock point, which t's shard looks up:
\* refused while the release is recorded there, the completion then
\* recording whenever it arrives, until t's redemption period ends;
\* proceeding once the mark is void (MarkVoid), which it is once the claim
\* close has passed at the releaser's shard with no release recorded; and
\* waiting until one of the two is so, which the releaser's shard starting
\* the claim close's epoch ends, whatever that token's own deadline. Any
\* owner's recovery wallet may, honest or not, its wallet lost or not.
\* (The lookup is read in the same step as the recovery is recorded: what
\* lets a recovery proceed, and what refuses it, never changes afterwards
\* while t is unsettled, so an older answer decides the same.)
Recover(t) ==
    /\ RecoverFromLock
    /\ Owner(t) \in locked /\ Owner(t) \notin bad
    /\ ep[t] >= Soft(t) /\ InRedemption(t) /\ log[t] = "none"
    /\ MarkMet(t) => MarkVoid(t)
    /\ log' = [log EXCEPT ![t] = "rec"]
    /\ UNCHANGED <<visit, mark, now, rolls, locked, bad, malformed, holds, rel, toSig, hasRel, lockRec, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate, claimUpd>>

\* A dishonest party spends its token elsewhere from the point its lock
\* extends, the entry recorded there as the first from that point: at any
\* time while its lock is unrecorded and nothing else is recorded from the
\* point. From then the lock is one over a spent token, and never records.
\* Under MarkReserves a mark standing at the point reserves it: the shard
\* records from it only the agreed lock and what may follow that lock, and
\* refuses the spend, which is evidence against its signer beside the
\* lock. (A lock recorded is the first entry from its point, so no spend
\* records after it, mark or no mark.)
Spend(p) ==
    LET t == Tok(p) IN
    /\ p \in Dishonest /\ p \in locked /\ p \notin bad
    /\ ~lockRec[t] /\ log[t] = "none"
    /\ MarkReserves => ~MarkStands(t)
    /\ bad' = bad \cup {p}
    /\ UNCHANGED <<visit, mark, now, rolls, locked, malformed, holds, rel, toSig, hasRel, lockRec, log, ep, onward, syncBy, onUpd, lockUpd, relUpd, cutUpd, gone, bar, relLate, claimUpd>>

Next ==
    \/ Tick \/ Roll
    \/ \E p \in P : Lose(p) \/ SendLock(p) \/ Release(p) \/ SendRel(p) \/ Spend(p) \/ \E k \in LockKinds : Lock(p, k)
    \/ \E t \in Toks :
         \/ StartEpoch(t) \/ RecordLock(t) \/ RecordClaim(t) \/ RecordOwn(t)
         \/ MarkFinish(t) \/ MarkAsk(t)
         \/ Onward(t) \/ RecordOnward(t) \/ Complete(t) \/ Recover(t)
         \/ BarTimeout(t) \/ RecordTimeout(t) \/ BarAfter(t) \/ MisstatedTimeout(t)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* An honest party never loses its token without getting, or still being
\* able to get, the other's: it never ends with its token gone to the
\* counterparty and the other's gone to the swap service, back to its
\* owner's recovery wallet, or, by a malformed lock's claim, where that
\* lock's tag says. A timeout pays the owner fresh tokens of equal value, so
\* a token gone to the swap service is no loss, and an unclaimed token goes
\* back to its owner's recovery wallet from its soft-expiry deadline, so a
\* party that didn't finish loses the exchange, not value, unless its own
\* token was claimed. A token lost to a double spend, the counterparty's
\* lock over a spent token, is NoDoubleSpendLoss's case. Rests on the
\* timeout's bar on the counterparty's claim, written before the timeout
\* (expected to FAIL without it, or with the bar written after the
\* timeout); on a verifier checking the counterparty's lock against the
\* agreement and finding it by the commitment the agreement fixes (expected
\* to FAIL with FieldsChecked = FALSE or OwnerNamesCommitment); on the
\* honest party's verifier making its first write within one regular
\* interval of the release, and a lost releaser's, restoring from its
\* backup, before the claim close (FinishBySoft; expected to FAIL without it
\* beside a lost party, and beside a lost releaser whose backup doesn't
\* hold its release); on the claim close falling far enough after
\* the expiry for that interval (expected to FAIL with it one epoch after
\* the expiry); and on the completion mark, written before the release is
\* recorded and binding the counterparty token's recovery to the
\* releaser's lock point, with no bound on the epoch updates between the
\* verifier's first write and the release, nor, without CompleteWithin,
\* between the release and the completion (expected to FAIL with no mark,
\* with the mark written
\* after the release, with a recovery that ignores marks or meets one only
\* at a recorded lock, and with a mark void whenever no release is recorded
\* yet). Fair doesn't tell a token whose redemption period has ended from
\* one still to come: FairRedeemed does. It doesn't rest on the honest party recording the counterparty's
\* lock by the expiry (OtherSync): one that doesn't may lose the exchange
\* (ReleaseCompletes), keeping its own token's timeout. And an honest
\* party whose release was recorded through its own verifier, for a
\* one-sided finish, or never left its hands for the counterparty's, never
\* has its token gone to a counterparty whose own token was spent
\* elsewhere: the verifier asks for the mark only while no spend is
\* recorded from the counterparty's named point, and the mark reserves
\* that point from then on (expected to FAIL with a mark that doesn't
\* reserve its point: the counterparty spends its token between the
\* verifier's release and its completion). A release the party handed
\* over, which the counterparty records against a lock never recorded, is
\* NoDoubleSpendLoss's case, the risk of any offline payment.
Fair ==
    \A p \in P : Honest(p) =>
        /\ ~(log[Tok(p)] = "other" /\ log[Tok(Other(p))] \in {"swap", "rec", "self"})
        /\ ~(/\ log[Tok(p)] = "other" /\ Other(p) \in bad
             /\ p \notin hasRel[Other(p)] \/ p \in visit)

\* An honest party whose token went to the counterparty never ends with the
\* counterparty's token unsettled once that token's redemption period has
\* ended at its shard, from which it is worth nothing and nothing of it
\* records: the releaser would have given its token for a worthless one,
\* which Fair, counting only where each token went, doesn't tell from a
\* token still to come. A lock over a spent token, which never completes,
\* is Fair's and NoDoubleSpendLoss's case. Rests on the completion under a
\* mark being recorded within one whole regular interval of the release
\* (CompleteWithin; expected to FAIL without it, whatever the redemption
\* margin), and on the redemption margin: a release records only until the
\* claim close at its own token's shard, at most one epoch behind the
\* network, and two regular updates, with the early rolls before each,
\* bring at most 2 * (RollBudget + 1) epochs, so each token's redemption
\* period ending at least 2 * (RollBudget + 1) + 1 epochs after the claim
\* close leaves the completion its interval (expected to FAIL with a margin
\* one less, and with no margin rule). Rests too, as Fair does, on the
\* claim close's margin after the expiry: with one less than an honest
\* release needs, a counterparty that recorded the release it was handed
\* may leave its own token unrecovered, the completion refused at the
\* claim close, until that token's redemption period ends.
FairRedeemed ==
    \A p \in P :
        LET u == Tok(Other(p)) IN
        (Honest(p) /\ log[Tok(p)] = "other" /\ Other(p) \notin bad)
            => (log[u] # "none" \/ InRedemption(u))

\* An honest party never gives its token against a lock over a spent token:
\* holds while it releases only once the other's commitment is recorded
\* (CheckLock). A claim records on its own lock alone, so without CheckLock
\* a release against a lock that is never recorded is a double spend's loss,
\* with evidence against the locker, the risk of any offline payment;
\* expected to FAIL there.
NoDoubleSpendLoss ==
    \A p \in P : Honest(p) => ~(log[Tok(p)] = "other" /\ Other(p) \in bad)

\* An honest party's release against a sound lock is honored: neither token
\* goes to the swap service, so the exchange completes. Holds while it
\* records both locks it holds by the expiry (PartiesSync, OtherSync) and
\* keeps its wallet; expected to FAIL when it may let the cut-off pass
\* without the counterparty's lock: the counterparty records its own lock
\* late with its timeout, which bars the release, and the releaser keeps
\* only its own token's timeout.
ReleaseCompletes ==
    \A p \in P : (Honest(p) /\ p \in rel /\ Other(p) \notin bad)
        => \A t \in Toks : log[t] # "swap"

\* No agreement ends half claimed and half timed out.
OneOutcome == ~(\E t, u \in Toks : log[t] = "other" /\ log[u] = "swap")

\* Claims and timeouts.
ClaimExit(t) ==
    RecordClaim(t) \/ RecordOwn(t) \/ RecordOnward(t) \/ Complete(t)

\* One exit is decided for both tokens: once either token's claim is
\* recorded, neither can time out, and once either has timed out, neither
\* can be claimed. Until then a token may have both its claim and its
\* timeout enabled, and whichever is recorded first decides; a timeout is
\* enabled from the bar's write on (Timeout), and once the bar is written,
\* the counterparty's claim waits on the owner's lock point. A completion
\* under a mark, past the claim close, is a claim like any other
\* here. Expected to FAIL without the timeout's bar on the counterparty's
\* claim, or with the bar written after the timeout.
OneExit ==
    \A t \in Toks :
        /\ log[t] = "other" => \A u \in Toks : ~ENABLED Timeout(u)
        /\ log[t] = "swap" => \A u \in Toks : ~ENABLED ClaimExit(u)

\* Once both commitments are recorded by the cut-off, both tokens are
\* terminal: neither ever goes to the swap service. (A token may still go
\* back to its owner's recovery wallet from its soft-expiry deadline, if no
\* claim of it is recorded by then and no mark refuses the recovery.)
Terminal == (\A t \in Toks : Commit(t)) => \A t \in Toks : log[t] # "swap"

\* An honest party's lock key signs one entry: never both a release and a
\* timeout, which would be two entries from the lock point under one key,
\* evidence against it. Has content only under OwnerSignsTimeout.
LockKeyOnce == \A p \in P : Honest(p) => ~(p \in rel /\ p \in toSig)

\* A later payee that accepted a claimed token offline is never displaced
\* by a timeout or by a recovery: it records its token's lock and the claim
\* by its sync deadline, before either shard's cut-off, so before any bar or
\* timeout, and with no lock of the counterparty's token; the recorded
\* claim is its token's next entry, and bars the counterparty's timeout.
\* (A claim from a lock over a spent token is
\* never recorded at all: its payee holds a token that lost to the earlier
\* entry, with evidence against the locker; OnwardKeeps.)
OnwardSafe == \A t \in onward : log[t] \notin {"swap", "rec"}

\* A later payee that accepted a claimed token offline keeps it: the lock
\* the claim rests on is sound, and the token neither times out nor goes
\* back to its owner's recovery wallet. Holds while a dishonest party's
\* lock is claimed or relied on only by an honest party that saw it
\* recorded (CheckLock); expected to FAIL when both parties are dishonest,
\* or with CheckLock = FALSE.
OnwardKeeps ==
    \A t \in onward : Owner(t) \notin bad /\ log[t] \notin {"swap", "rec"}

\* A later payee that accepted a claimed token offline, the lock its claim
\* rests on sound, has the claim recorded once both shards are past the
\* cut-off, or can record it.
OnwardRecordable ==
    \A t \in onward :
        (/\ \A u \in Toks : PastCutOff(u)
         /\ Owner(t) \notin bad)
            => (log[t] = "other" \/ ENABLED RecordOnward(t))

\* Every onward payment leaves its payee at least one whole regular interval
\* to record its token's lock: by the time the epoch reaches its sync deadline, two
\* regular updates have come since it was paid. Expected to FAIL with a
\* margin below 2 * (RollBudget + 1) + Stale + PayeeLag, the onward payee's
\* need.
HasIntervalOnward == \A t \in onward : now >= syncBy[t] => onUpd[t] >= 2

\* Every honest party's lock leaves it at least one whole regular interval
\* before the expiry. Expected to FAIL with a margin below
\* 2 * (RollBudget + 1) + PayeeLag, an honest lock's need.
HasIntervalLock == \A p \in locked : (Honest(p) /\ now >= Expiry) => lockUpd[p] >= 2

\* Every honest party's release by the expiry, the one a party makes
\* offline, leaves it at least one whole regular interval to go to a
\* verifier: by the time the epoch reaches the last one in which a claim
\* surely records and a one-sided finish can surely begin, the epoch
\* before the claim close, when neither shard has started the claim
\* close's, two regular updates have come since it released. Expected to
\* FAIL with a claim close less than 2 * (RollBudget + 1) + 1 epochs after
\* the expiry. A release made online after the expiry needs no interval:
\* its party is with a verifier.
HasIntervalFinish ==
    \A p \in rel \ relLate :
        (Honest(p) /\ now + 1 >= ClaimClose) => relUpd[p] >= 2

\* The stretch after the cut-off in which a party that hasn't released
\* still finishes alone, by an online release, holds at least one whole
\* regular interval: by the time the epoch reaches the last one in which
\* an online release is surely allowed, the epoch before the claim
\* close, two regular updates have come since the epoch
\* after the expiry started, the first shard's cut-off; the last shard's
\* comes in that same epoch, so a party that learns only then that both
\* commitments are recorded still has that interval. Expected to FAIL with
\* a claim close less than 2 * (RollBudget + 1) + 2 epochs after
\* the expiry.
HasIntervalCutOff == now + 1 >= ClaimClose => cutUpd >= 2

HasInterval == HasIntervalOnward /\ HasIntervalLock /\ HasIntervalFinish /\ HasIntervalCutOff

\* A party that never released has its token moved to the counterparty only
\* by a completion, once the other token's claim is recorded: nobody can
\* claim it.
NoClaimWithoutRelease ==
    \A t \in Toks : (log[t] = "other" /\ Owner(t) \notin rel)
        => log[OtherTok(t)] = "other"

\* Once both commitments are recorded, an honest party with its token
\* unsettled finishes alone, while the counterparty's token hasn't gone
\* elsewhere and the claim close has passed at neither token's
\* shard: while it may still release, offline by the expiry or online
\* until then, it can release, and once it has, its verifier writes the
\* mark and then records its claim, the mark once written standing in for
\* the counterparty token's claim close, after which the other token
\* completes to it (CanComplete); with the counterparty's token already
\* its own, it records its own claim at any time until its token's
\* claim close.
LockHolderCanSettle ==
    \A p \in P :
        LET u == Tok(Other(p)) IN
        (/\ Honest(p) /\ Active(p) /\ p \in locked /\ log[Tok(p)] = "none"
         /\ log[u] \in {"none", "other"}
         /\ Commit(Tok(p)) /\ Commit(u) /\ BeforeClose(Tok(p))
         /\ \/ p \in rel /\ log[u] = "other"
            \/ p \notin rel /\ ByOwnExpiry
            \/ p \notin rel /\ LateRelease /\ BeforeClose(u)
            \/ p \in rel /\ (BeforeClose(u) \/ u \in mark))
            => ENABLED (Release(p) \/ MarkFinish(u) \/ RecordOwn(Tok(p)))

\* Nobody is stuck: once both shards are past the cut-off, an honest
\* party whose token is unsettled has an exit it can take: its token times
\* out; or it already has the other token; or it released and its verifier
\* writes the mark or records its own claim, after which the other token
\* completes to it (CanComplete); or it releases, online, both commitments
\* recorded (LockHolderCanSettle); or its recovery wallet recovers its
\* token, from the soft-expiry deadline; or it waits for that recovery, in
\* one of two cases. Both commitments recorded, so that neither token
\* times out, it hasn't finished by the claim close: the claim close has
\* passed at its own token's shard, so its release doesn't record, or at
\* the counterparty token's, so no online release is allowed and no
\* verifier begins a one-sided finish, with no mark written there under
\* which a release it made would still finish; and its token waits for
\* its own soft-expiry deadline, as the counterparty's does for its own
\* (ClosedBothRecover). Or its own token's deadline has started, a mark
\* stands at its lock point, and nothing is recorded at the releaser's
\* lock point, where the claim close hasn't passed: the recovery waits
\* for that shard to start the claim close's epoch (MarkDelayBounded,
\* MarkWaitIsLag). Both commitments recorded is no exit by itself. A
\* lost party's token has its exit from its soft-expiry deadline
\* (LostOwnerHasExit). Expected to FAIL with PartiesSync = FALSE and
\* LateTimeout = FALSE, and with LateRelease = FALSE: both commitments
\* recorded and the expiry past, a party that hasn't released can neither
\* time out, release nor claim before the claim close has passed, and
\* waits for its token's soft-expiry deadline from the cut-off on. Stated
\* while the token's redemption period hasn't ended at its shard: after it
\* nothing is left to exit with, and a recovery that waited on a mark
\* until then is MarkWithinRedemption's case.
NotStuck ==
    \A p \in P :
        LET t == Tok(p)
            u == Tok(Other(p)) IN
        (/\ Honest(p) /\ Active(p) /\ p \in locked /\ log[t] = "none"
         /\ InRedemption(t)
         /\ \A w \in Toks : PastCutOff(w))
            => \/ ENABLED Timeout(t)
               \/ log[u] = "other"
               \/ ENABLED RecordOwn(t)
               \/ ENABLED MarkFinish(u)
               \/ ENABLED Release(p)
               \/ ENABLED Recover(t)
               \/ /\ Commit(t) /\ Commit(u) /\ BeforeSoft(t)
                  /\ \/ ~BeforeClose(t)
                     \/ ~BeforeClose(u) /\ (p \notin rel \/ u \notin mark)
               \/ /\ t \in mark /\ ~BeforeSoft(t)
                  /\ log[u] = "none" /\ BeforeClose(u)

\* Both commitments recorded and nothing recorded from either lock point
\* by the claim close, each token goes back to its owner: from a token's
\* own soft-expiry deadline, the claim close passed at both shards and
\* neither token claimed, its owner's recovery wallet recovers it, while
\* its redemption period lasts, whatever marks were written and whatever
\* the other token's deadline. Nobody loses a token by not finishing: the
\* exchange is lost, not value.
ClosedBothRecover ==
    \A t \in Toks :
        (/\ \A w \in Toks : Commit(w) /\ ~BeforeClose(w) /\ log[w] \notin {"other", "self"}
         /\ log[t] = "none" /\ ~BeforeSoft(t) /\ InRedemption(t))
            => ENABLED Recover(t)

\* An honest party whose token went to the counterparty, against a sound
\* lock, can get the other's until that token's claim close, and with a
\* mark at that token's lock point until its redemption period ends: the
\* verifier records the other's lock with the completion, late if need be.
CanComplete ==
    \A p \in P :
        LET u == Tok(Other(p)) IN
        (/\ Honest(p) /\ Other(p) \notin bad
         /\ log[Tok(p)] = "other" /\ log[u] = "none"
         /\ BeforeClose(u) \/ (u \in mark /\ InRedemption(u)))
            => ENABLED Complete(u)

\* A locked token whose owner's wallet is lost has an exit: from its
\* soft-expiry deadline until its redemption period ends it is settled (claimed, or timed out before the
\* loss), or its owner's recovery wallet can recover it, or, a mark at its
\* lock point, it completes to the releaser, whose release is recorded, or
\* its recovery waits on the releaser's lock point, nothing recorded there
\* and the claim close not passed at that token's shard.
\* Expected to FAIL with RecoverFromLock = FALSE, against a counterparty
\* that never releases.
LostOwnerHasExit ==
    \A p \in gone :
        LET t == Tok(p)
            u == Tok(Other(p)) IN
        (p \in locked /\ ~BeforeSoft(t) /\ InRedemption(t))
            => \/ log[t] # "none"
               \/ ENABLED Recover(t)
               \/ ENABLED Complete(t)
               \/ t \in mark /\ log[u] = "none" /\ BeforeClose(u)

\* A mark never leaves a token stuck: once its own soft-expiry deadline
\* has started at its shard and the claim close has passed at the other
\* token's, a locked token still unsettled, its lock not over a spent
\* token and its redemption period not ended, is recovered by its owner's
\* recovery wallet, or, the release recorded at the releaser's lock point,
\* completes to the releaser; nothing else is left to wait for, the other
\* token's own soft-expiry deadline included. The completion
\* needs the token's lock, recorded or in the releaser's hands: a party
\* that has a mark written at its own lock point and gives no one its lock
\* entry keeps the completion of its own token to itself. Expected to FAIL
\* when a recovery takes any claim recorded at the releaser's lock point
\* for the release: the claim of a malformed lock there refuses the
\* recovery for good, and grounds no completion; and with a mark void only
\* from the releaser's token's own soft-expiry deadline.
MarkedHasExit ==
    \A t \in Toks :
        (/\ Owner(t) \in locked /\ Owner(t) \notin bad /\ log[t] = "none"
         /\ lockRec[t] \/ t \in holds[Other(Owner(t))]
         /\ InRedemption(t)
         /\ ~BeforeSoft(t) /\ ~BeforeClose(OtherTok(t)))
            => (ENABLED Recover(t) \/ ENABLED Complete(t))

\* A mark whose release never follows delays the recovery of the token at
\* its lock point no later than the claim close passing at the releaser's
\* shard: from a token's own soft-expiry deadline, with no release
\* recorded at the counterparty token's lock point, its owner's recovery
\* wallet recovers it as soon as anything else is recorded there or the
\* claim close has passed at the counterparty token's shard, while its own
\* redemption period lasts. Expected to FAIL with a mark void only from the
\* releaser's token's own soft-expiry deadline, where that deadline is
\* after the claim close.
MarkDelayBounded ==
    \A t \in Toks :
        LET u == OtherTok(t) IN
        (/\ Owner(t) \in locked /\ Owner(t) \notin bad /\ log[t] = "none"
         /\ ~BeforeSoft(t) /\ InRedemption(t) /\ log[u] # "other"
         /\ log[u] # "none" \/ ~BeforeClose(u))
            => ENABLED Recover(t)

\* A recovery that waits on a mark waits for shard lag alone: a locked
\* token whose own soft-expiry deadline has started at its shard, and whose
\* recovery meets a mark that isn't void, with no release recorded at the
\* releaser's lock point, is found only while the network's epoch is no
\* later than the claim close, so while the releaser's shard, an epoch
\* behind, hasn't started the claim close's. From the epoch after the
\* claim close no recovery waits, whatever the two soft-expiry deadlines
\* and redemption periods are. Expected to FAIL with a mark void only from
\* the releaser's token's own soft-expiry deadline, where that deadline
\* is the later one.
MarkWaitIsLag ==
    \A t \in Toks :
        (/\ Owner(t) \in locked /\ Owner(t) \notin bad /\ log[t] = "none"
         /\ ~BeforeSoft(t)
         /\ MarkMet(t) /\ ~MarkVoid(t) /\ ~ReleaseAt(t))
            => now <= ClaimClose

\* No recovery still waits on a mark when its token's redemption period
\* ends: a locked token, unsettled, whose recovery meets a mark that isn't
\* void, with no release recorded at the releaser's lock point, is in its
\* redemption period at its shard. What voids a mark stays so
\* (MarkSettles), so the recovery was open before that shard started the
\* epoch its redemption period ends in: no owner's token is left
\* unrecovered and unclaimed at the end of its redemption period because
\* of a mark. The wait is one epoch of shard lag, the releaser's token's
\* shard starting the claim close's epoch after the marked token's, and
\* the claim close never falls after the marked token's soft-expiry
\* deadline, so before its redemption period ends, whatever the other
\* token's deadline and redemption period are. Expected to FAIL with a
\* mark void only from the releaser's token's own soft-expiry deadline,
\* and that deadline in the very epoch the marked token's redemption
\* period ends.
MarkWithinRedemption ==
    \A t \in Toks :
        (/\ Owner(t) \in locked /\ Owner(t) \notin bad /\ log[t] = "none"
         /\ MarkMet(t) /\ ~MarkVoid(t) /\ ~ReleaseAt(t))
            => InRedemption(t)

\* A token's recovery is open before its redemption period can end: in
\* the last epoch of that period at its shard, every shard having started
\* the network's epoch, so that the clerk may roll the next, a locked
\* token still unsettled, its soft-expiry deadline started and no release
\* recorded at the other token's lock point, is recovered by its owner's
\* recovery wallet, mark or no mark. So no owner's token is unrecovered at
\* the end of its redemption period because of a mark, even with that end
\* one epoch after the token's soft-expiry deadline and the claim close at
\* that deadline.
RecoveryOpenAtEnd ==
    \A t \in Toks :
        (/\ Owner(t) \in locked /\ Owner(t) \notin bad /\ log[t] = "none"
         /\ ~BeforeSoft(t) /\ ep[t] + 1 = Redeem(t) /\ AllStarted
         /\ ~ReleaseAt(t))
            => ENABLED Recover(t)

\* The party a mark was written for is itself held while the mark stands
\* at the counterparty's lock point, that token unsettled: its own lock is
\* recorded by its cut-off and is its commitment under the agreement, and
\* its token is at that lock, or released. Expected to FAIL with a mark
\* written for any releaser, one that never locked or never recorded its
\* lock included, and for one whose recorded lock is malformed.
MarkerHeld ==
    \A u \in Toks :
        LET r == OtherTok(u) IN
        (MarkStands(u) /\ log[u] = "none")
            => /\ Commit(r) /\ Owner(r) \notin bad
               /\ log[r] \in {"none", "other"}

\* While a mark stands at the counterparty's lock point, that token
\* unsettled, the token of the party it was written for moves from its
\* lock point only to the counterparty, by its release, or to the swap
\* service, by a timeout, whose grounds are the counterparty's lock not
\* being its commitment by its shard's cut-off, the mark written at a
\* lock never recorded; a timeout voids the mark, as the claim close
\* does once it has passed at that token's shard with no release
\* recorded. It is never spent elsewhere, nor claimed to its owner's own
\* ticket. Expected to FAIL with a mark written for a releaser whose lock
\* isn't recorded, which spends its token elsewhere, and for one whose
\* recorded lock is malformed, which claims it where its own tag says.
MarkerMoves ==
    [][\A u \in Toks :
          LET r == OtherTok(u) IN
          (MarkStands(u) /\ log[u] = "none" /\ log[r] = "none") =>
              /\ log'[r] \in {"none", "other", "swap"}
              /\ Owner(r) \in bad' <=> Owner(r) \in bad]_vars

\* What a recovery that meets a mark finds at the releaser's lock point
\* never changes while the marked token is unsettled: once the mark is
\* void it stays void, and once the release is recorded there it stays
\* recorded. So the lookup, an answer read from the other shard, decides
\* the same however old it is, and Recover reads it in the step that
\* records the recovery. Expected to FAIL with a mark void whenever no
\* release is recorded yet.
MarkSettles ==
    [][\A t \in Toks :
          (MarkMet(t) /\ log[t] = "none") =>
              /\ MarkVoid(t) => (MarkVoid(t)' \/ log'[t] # "none")
              /\ ReleaseAt(t) => ReleaseAt(t)']_vars

\* A lost releaser, its own claim recorded, can complete the counterparty's
\* token from its backup while that token is unsettled, until its claim
\* close, or with a mark at its lock point until its redemption period ends,
\* whenever the counterparty's lock is sound and either recorded or held
\* in the backup, which keeps the counterparty's lock entry: it needn't
\* have seen that lock recorded.
LostReleaserCompletes ==
    \A p \in gone :
        LET u == Tok(Other(p)) IN
        (/\ log[Tok(p)] = "other" /\ log[u] = "none"
         /\ Other(p) \in locked /\ Other(p) \notin bad /\ Other(p) \notin malformed
         /\ lockRec[u] \/ u \in holds[p]
         /\ BeforeClose(u) \/ (u \in mark /\ InRedemption(u)))
            => ENABLED Complete(u)

\* Reachability, expected to FAIL: an honest party releases online after the
\* expiry.
NeverLateRelease == relLate = {}

\* Reachability, expected to FAIL: an honest party's recovery waits on a
\* mark: its token's soft-expiry deadline has started at its shard, a mark
\* stands at its lock point, nothing is recorded at the releaser's lock
\* point, and the releaser's shard hasn't started the claim close's epoch.
\* Reached only where the token's deadline is the claim close, in the one
\* epoch its shard is ahead of the releaser's.
NeverRecoveryWaits ==
    ~(\E t \in mark : /\ Honest(Owner(t)) /\ log[t] = "none" /\ ~BeforeSoft(t)
                      /\ log[OtherTok(t)] = "none" /\ BeforeClose(OtherTok(t)))

\* Reachability, expected to FAIL: a verifier records an honest party's
\* release for a one-sided finish with the counterparty token's claim
\* close already passed at its shard, which had not passed when the mark
\* was written there.
NeverSlowRelease ==
    [][\A t \in Toks : ~(/\ RecordOwn(t) /\ Honest(Owner(t))
                         /\ log[OtherTok(t)] = "none" /\ ~BeforeClose(OtherTok(t)))]_vars

\* Reachability, expected to FAIL: the completion of a one-sided finish
\* records, under its mark, with its token's claim close passed at its
\* shard, at least two epoch updates after the claim close, by which the
\* release was recorded: a release records only until the claim close at
\* its own shard, which is at most one epoch behind the network.
NeverSlowCompletion ==
    [][\A t \in Toks : ~(/\ Complete(t) /\ Other(Owner(t)) \in visit
                         /\ ~BeforeClose(t) /\ now >= ClaimClose + 2)]_vars

\* Reachability, expected to FAIL: a dishonest party's spend from its named
\* point is recorded while an honest releaser's verifier would still have
\* had the mark written there; after it the shard writes no mark, the
\* verifier refuses the one-sided finish and records no release.
NeverSpendBeforeMark ==
    [][\A p \in P : ~(Spend(p) /\ ENABLED MarkFinish(Tok(p)))]_vars

\* Reachability, expected to FAIL: a dishonest party's token times out
\* while a mark written for it stands at the counterparty's lock point.
NeverMarkerTimeout ==
    [][\A t \in Toks : ~(/\ RecordTimeout(t) /\ Owner(t) \in Dishonest
                         /\ MarkStands(OtherTok(t)))]_vars

\* Reachability, expected to FAIL: a recovery still waits on a mark, the
\* claim close not passed at the releaser's shard, when the network is in
\* the last epoch before the marked token's redemption period ends: the
\* recovery opens only within that epoch (RecoveryOpenAtEnd). Reached only
\* where the marked token's soft-expiry deadline is the claim close and
\* its redemption period ends in the next epoch.
NeverWaitsToLastEpoch ==
    ~(\E t \in mark : /\ Owner(t) \in locked /\ Owner(t) \notin bad /\ log[t] = "none"
                      /\ ~BeforeSoft(t) /\ MarkMet(t) /\ ~MarkVoid(t) /\ ~ReleaseAt(t)
                      /\ now + 1 >= Redeem(t))

\* A completion never records once its token's redemption period has
\* ended at its shard: a completion with no mark records until the claim
\* close, and one under a mark until that end. Restates the completion's
\* rule.
NeverRedeemedCompletion ==
    [][\A t \in Toks : ~(Complete(t) /\ ~InRedemption(t))]_vars

\* Reachability, expected to FAIL: both commitments recorded, nobody
\* finishes by the claim close, and each token is later recovered by its
\* owner's recovery wallet.
NeverBothRecovered ==
    ~(\A t \in Toks : Commit(t) /\ log[t] = "rec")

=============================================================================
