# Briolette Formal Verification (TLA+)

TLA+ specifications of briolette's core protocol properties, checked with the
TLC model checker.

## Prerequisites

- Java 11+ (for TLC model checker)
- TLA+ tools: download `tla2tools.jar` from
  https://github.com/tlaplus/tlaplus/releases

Or use the VS Code TLA+ extension for an integrated experience.

## Specifications

| Module | File | Source Code | Properties Verified |
|--------|------|-------------|---------------------|
| Fork Detection | `ForkDetection.tla` | `src/tokenmap/src/server.rs`, `Token::effective_amount_at` in `src/proto/src/briolette/token.rs` | Exhaustive classification, split bounds on stored views, split conservation at the fork point, at most two branches per fork, double-spend detection, no false revocation |
| Token Lifecycle | `TokenLifecycle.tla` | `src/mint/src/server.rs`, `src/wallet/src/lib.rs` | Value conservation, split correctness, unique ownership, history bounds |
| Gossip Convergence | `GossipConvergence.tla` | `src/simulation/briolettesim/src/main.rs`, `src/receiver/src/server.rs` | Epoch monotonicity, bounded convergence (diameter), eventual convergence |
| P2P Transaction | `P2PTransaction.tla` | `src/receiver/src/server.rs` | Valid state transitions, amount matching, peer binding, at-most-once completion, every transaction completes or times out |
| Expiry (v2) | `Expiry.tla` | the v2 core design (not yet in code) | Claims 2, 5, 9 and 10, A6, and "How value leaves a ticket" on the page. Ticket expiry, leftovers and recovery, with one deadline, the end of the tokens' redemption period: leftovers move under the same key as any payment, so a fork is a double spend by a dishonest holder; a stranded token always has an exit, by the holder's own recovery wallet from its soft-expiry deadline whatever the ticket's schema, so an honest holder never forks; a recovery entry obeys the old ticket's maximum per entry by splitting a token above it into children each within it, so recovery reaches such a token too, which whole-token recovery doesn't, and an entry to the swap service obeys it per payout token, not as a whole, so a token above it leaves as a leftover too, which a whole-entry cap doesn't allow; a schema ticket with genuine hardware never has a token both paid out and moved by its holder under its transfer key; a schema's recovery rule governs only the tokens it tags and binds only the holder's other recovery wallets, so untagged tokens on a schema ticket, cash, recover like any token, and a token whose tag names a schema that forbids recovery leaves by recovery only from the holder's own recovery nym, whose wallet may move it whether or not it is stranded, for any holder, an honest member restored after a lost device included, so for such a token, as for cash, only payees that sync are protected; with an earlier-expiring ticket in the history, a token expiry that caps the soft-expiry deadline, and seen roots that lag, a payee who synced in time, or a later payee in an offline chain, is never displaced by recovery, under the soft-expiry rule applied by every payee to the capped deadline and refusing a deadline at or before its sync deadline, the expiry of the ticket it receives on; until the end of their redemption period, tokens left on an expired ticket stay movable to the swap service, by the holder, a recovery wallet (after a lost device, the holder's own recovery wallet moves every token, whatever its tags) or a late payee, so no token the holder or its recovery wallets can reach is lost before it, and every displaced payee is displaced by a dishonest holder's double spend or by a recovery of an entry whose payee didn't sync; epochs advance one at a time, at regular updates or rolled early, at most a roll budget between two regular updates, and no rule depends on which: a payee sees only its newest learned epoch, which may lag the network's, accepts an entry dated by a seen root up to an age limit older than that epoch, refuses a payment signed by a ticket that has expired by that epoch, and receives only in entries dated at least G epochs before its sync deadline: a payee that syncs by its sync deadline is never displaced by recovery, by the soft-expiry rule alone, whatever G (given that G covers the age limit and the lag, so no payee is paid past its deadline), and with G at least 2 * (RollBudget + 1) plus the age limit and the payee's lag, every payment leaves its payee at least one whole regular interval, two regular updates, before the epoch reaches that deadline, however the early rolls fall (HasInterval), which a margin one smaller, or a payee whose lag is one more than the margin leaves room for, loses |
| Core transfers (v2) | `CoreSpend.tla` | the v2 core design (not yet in code) | Claims 1 and 3 to 6 (EvidenceComplete, EarlierTransfersSafe, NoFraming, SupplyConserved), Claim 8 (RecordedSafe) and Claim 9 (RunSafe). Tokens with histories, each running from its minting; each entry signed by the key its point selects, with one-level or multi-level key trees, on tickets under the default schema or a schema whose hardware signs each key once: every fork is a key, or an upper key, signing twice; no framing; nothing transferred under a key that signed once, outside an exposed subtree, becomes forgeable; supply conservation, also along the recorded history; schema tickets never forked on genuine hardware; a recorded entry never loses, and a run of schema hops from its token's minting never loses (a swap payout is a fresh token, so it starts a run as a minted token does); an honest interactive recipient, which re-salts until its key is free, never holds a token stranded on a key it used, also when paid by a dishonest default-schema holder, assuming a payer can't pay an interactive ticket without the salt the recipient gives it (an unsolicited payment, which nothing in an entry rules out, may land on a used key) |
| Restricted tokens (v2) | `Restricted.tla` | the v2 core design (not yet in code) | Claim 6 and "Restricted tokens" on the page. Any entry proposed, the verifier's rules applied: value conserved, restricted value only enters through the issuer's issuing tickets (swap payouts, which aren't modelled, aside) and leaves through its enrolled payees (RestrictedAccounted), by an unencumbering split of fixed shape: a fee child paying the rate, rounded up, on the unencumbered child to the issuer's fee ticket, the unencumbered child, and at most one child left restricted, which pays nothing yet; unencumbering in stages, or splitting before unencumbering, never lowers the fee (FeeFloor, checked across two unencumberings that each free value in RestrictedStages); the other invariants restate the rules |
| Log shard (v2) | `Log.tla` | the v2 core design (not yet in code) | Claim 8 and A5, and "The tokenmap" on the page. One tokenmap shard that may lie, read by honest verifiers and auditors that compare its signed heads; wallets never see heads, and an online payee accepts on its verifier's report that its entry is recorded first from its point: the log as the auditors replayed it holds one entry per point, an honest shard (which records only the first entry from a point and never removes or reorders) is never proven against and never displaces a payee that accepted, a verifier, which keeps the newest head each shard showed it, that checks each head it is shown extends the one it holds never reports recorded an entry whose rival a head it was shown earlier has first, and every online payee a lying shard displaces, in a head another verifier or the auditors hold, has proof against the shard in its verifier's head and that one (PayeeHoldsProof, which holds of any two heads whatever the shard does: the proof is the two heads, held by two parties and found when they compare; the payee holds none of its own, and its protection rests on A5) |
| Joint transfer (v2) | `JointLock.tla` | the v2 core design (not yet in code) | "Joint transfers" and "How value leaves a ticket" on the page, and Claim 9's timeout. An offline exchange between two parties by locks, with no arbiter, each token in its own shard, which starts each epoch when the clerk's update reaches it, at most one behind the network: each party locks its token under the agreement's tag, and its lock key signs only a release, the claim of its token; a dishonest party may lock a token it already spent; a shard records locks until its cut-off, the epoch after the expiry starting there, by anyone holding the lock entry, which is all recording one needs, and an honest party records its own by the expiry; a lock not recorded by its shard's cut-off is recorded only together with its timeout, on that ground alone, whatever the counterparty's shard holds, and a lock recorded with its timeout grounds no claim; a claim, by the owner's release or by a completion grounded on the other token's recorded claim, is recorded only once the counterparty's lock is, and then at any time; if the counterparty's shard passes the cut-off with no lock recorded, the token goes to the swap service by an unsigned entry checked against those grounds, which the owner presents with the openings, and the owner is paid fresh tokens of equal value; nothing goes back; an honest party releases once it holds both locks, or, to protect its onward payees, once the other's lock is recorded; each lock is dated at least G epochs before the agreement's expiry, an honest party's by its own newest learned epoch, a dishonest party's up to an age limit older; an onward payee carries both locks and accepts a claimed token only in an entry dated at least G epochs before its sync deadline, the expiry of the ticket it receives on, and only if the agreement's expiry falls after that deadline, and records both locks by that deadline and its claim before the soft-expiry deadline; epochs advance one at a time, at regular updates or rolled early, at most a roll budget between two regular updates, and no rule depends on which; payees see only their newest learned epoch, which may lag, and accept seen roots up to an age limit older than it. With dishonest parties: an honest party never loses its token without the other's, even releasing before the other's lock is recorded; no agreement ends half claimed and half timed out, and no token ever has both a claim and a timeout enabled; an honest party's lock key never signs twice (LockKeyOnce, which has content only where a timeout is signed: JointLockSignedTimeout); an onward payee that syncs by its sync deadline is displaced by a timeout or a recovery only when the claimant's own lock is over a spent token, by the timing rule alone, whatever G (given that G covers the age limit and the lag; a late payee may lose its token), and, both locks sound, can always record its claim once both shards are past the cut-off, until the soft-expiry deadline, since it records the claimed token's own lock as well as the claimant's; with G at least 2 * (RollBudget + 1) plus the age limit and the payee's lag every onward payment leaves at least one whole regular interval before its deadline (HasIntervalOnward), and with 2 * (RollBudget + 1) plus the lag every honest party's lock does before the expiry (HasIntervalLock); the payee keeps its token when both locks its claim rests on are sound, as they are whenever a dishonest party's lock is relied on only by an honest party that saw it recorded, while a payee relying on a lock over a spent token holds a token that lost to the earlier entry, a double spend with evidence against the locker, as with any offline payment; an honest party whose claim is recorded can always complete; once both locks are recorded both tokens are terminal, neither going to the swap service (Terminal), and an honest party finishes alone, until the soft-expiry deadline; nobody is stuck: once both shards are past the cut-off an honest party's unsettled token can time out, or both locks are recorded, also for an honest party that doesn't record its own lock by the expiry, whose lock times out late; and a locked token whose owner's wallet is lost, which can't time out, since a timeout needs the owner's openings, has an exit: it is claimed, or from its soft-expiry deadline, with no claim of it recorded, its owner's recovery wallet recovers it, from the lock point, or from the point before a lock never recorded, needing no openings (LostOwnerHasExit), so an honest counterparty that records the claims it holds before that deadline gets the lost owner's token (Fair), as does an onward payee (OnwardSafe). A timeout grounded on its own shard's cut-off could meet a lock the other shard, an epoch behind, still records, from a party that records its own lock after the expiry; a claim recorded before the counterparty's lock breaks fairness; a timeout signed by the lock key makes an honest party that released sign twice; without the late timeout, an honest party that doesn't record its own lock by the cut-off can be stuck; without recovery, a lost owner's token is stuck against a counterparty that never releases; and a counterparty that leaves its claims unrecorded past the soft-expiry deadline loses the lost owner's token, while its own can go only to that owner |
| Hold (v2) | `Hold.tla` | the v2 core design (not yet in code) | "Holds" on the page. A hold as a joint transfer whose billing side, the merchant (any member), is a zero-value lock, as at a fuel pump, with no arbiter, each token in its own shard, with its own cut-off as in JointLock.tla: the payer locks the maximum under the merchant's terms, over one token or several, one lock each in its own token's shard; the merchant locks a zero-value split, delivers, and its lock key signs the bill, its release, and at most one on schema hardware (two are evidence against the merchant on a default ticket); the bill is the merchant's commitment, listing what it takes from each lock point, zero included, for every payer lock under the agreement, recorded once every one of those locks is recorded and until the merchant's shard's cut-off, only after a verifier checks it against the terms the payer's locks commit to, so a recorded bill is always one the terms allow; each payer lock has one successor besides a timeout, the claim entry fixed by the lock and the recorded bill, paying what the bill takes from it to the merchant and the rest to the remainder destination the lock names (a zero bill cancels), appended the same whether recorded with the payer's release or, if the payer drove off, by a completion grounded on the recorded bill, at any time once the bill is recorded, and the payer's shard completes from it without checking it again; with no bill recorded by the merchant's shard's cut-off, the payer's tokens go to the swap service, which pays the payer fresh tokens, and a lock not recorded by its own shard's cut-off is recorded only together with its timeout, on that ground alone; nothing goes back; the agreement's expiry falls at least G epochs after each lock's date, an honest party's own newest learned epoch, itself lagging the network's, or a dishonest party's, up to an age limit older, and is the parties' own deadline for recording, by which a merchant delivers and records the payer's locks and its bill; epochs advance at regular updates or rolled early, at most a roll budget between two regular updates. With a dishonest payer or merchant: no evidence against an honest merchant, the merchant never receives more than the maximum, a capture charges the bill's quantity at the terms' price, and if the verifier skipped its check, the capture is grounded on a recorded bill the terms don't allow, which auditors replaying the log with the openings find (PriceAudited), no hold ends with the payer's tokens at the swap service while a bill is recorded, and a claim and a timeout are never both enabled, an honest payer pays the bill it released unless it holds evidence against the merchant, a recorded claim is the entry the payer's lock key released unless the merchant's lock key signed two bills, so whatever was paid on from the release stays valid, an honest merchant is paid for what it delivered unless it let its shard pass the cut-off without its bill (recording it by the expiry, it is paid, whatever G), the payer's locks being over tokens not already spent (a lock over a spent token is JointLock.tla's case and isn't modelled here, nor is an onward payee of the release), with G at least 2 * (RollBudget + 1) plus a party's lag every honest lock leaves at least one whole regular interval before the expiry, counted from its own lock (HasInterval), which leaves the merchant that interval with the payer's lock in hand only if it locks after the payer, as at tap 1 (the model doesn't enforce the order), and otherwise the page's single G, which adds the age limit, covers it, and with a margin one smaller, or a merchant whose lag is one more than it leaves room for, that interval is lost, and nothing is stuck: once the merchant's shard is past the cut-off, each unsettled payer lock is captured or times out; with two payer locks the bill waits for both (a bill recorded once any one lock is lets the other time out, once its shard passes the cut-off with it unrecorded, under a recorded bill that lists it); an honest payer pays only for what was delivered only while the merchant is honest, since the quantity delivered stays the merchant's claim |
| Group clearing (v2) | `GroupClear.tla` | the v2 core design (not yet in code) | "Revocation and gossip" on the page. A revoked group's bit clears once every ticket issued into it has expired; a payee refuses a payment from a ticket whose group's bit is set in its epoch update, and one signed by a ticket that has expired by its newest learned epoch: no payee that has learned an epoch at or after the revocation accepts a payment the revoked ticket signs, whatever its lag and however the payment is dated (NoRevokedSigner); without the expired-signer check, once the bit is clear, a payee accepts a payment the revoked ticket signs, dated by its expiry. A token whose history passed through the group earlier is left to the payee's policy for offline hops, and isn't modelled |

## Running TLC

Check each module independently:

```bash
cd formal

# Check fork detection
java -jar tla2tools.jar -config ForkDetection.cfg ForkDetection.tla

# Check token lifecycle
java -jar tla2tools.jar -config TokenLifecycle.cfg TokenLifecycle.tla

# Check gossip convergence (line topology)
java -jar tla2tools.jar -config GossipConvergence.cfg GossipConvergence.tla

# Check the P2P transaction state machine
java -jar tla2tools.jar -config P2PTransaction.cfg P2PTransaction.tla

# The v2 models are bounded, so they stop when they run out of steps:
# run them with -deadlock.

# Some invariants restate a rule of the model rather than derive from it: in
# CoreSpend.tla, EntriesSignedBySelectedKey, KeysOnce, RecordedSafe, and
# NoStrandInteractive, which restates the interactive recipient's re-salting
# and assumes a payer can't pay an interactive ticket without its salt; in
# Expiry.tla, LeftoverForkIsDoubleSpend, NoFreeMoney, HonestNoFork,
# NoLossBeforeRedeemEnd, StrandedHasExit and SchemaRuleBindsOthers, which
# follow from the move guards and the epoch, and SyncedPayeeSafe,
# RecoveryNeverDisplacesSynced, PayeeDisplacedOnlyByFault and
# SchemaPayeeKeeps, which follow from the soft-expiry rule and recovery
# opening at the soft-expiry deadline, given that a payee that syncs records
# by its sync deadline (Overdue), and don't depend on the receiving margin;
# in Log.tla, AuditedSound, which restates the auditors' check,
# HonestNoProof, PayeeHoldsProof, which holds of any two heads whatever the
# shard does, and NotLostAtAccept, which follows from the verifier's check
# that each head it is shown extends the one it holds; in JointLock.tla,
# OneExit, which restates the claim's and the timeout's grounds
# (JointLockClaimEarly shows it has content), LockKeyOnce, which restates
# the timeout being unsigned (JointLockSignedTimeout shows it has content),
# LockHolderCanSettle, which follows from the guards on releasing and
# recording, Terminal, which follows from the timeout's grounds,
# LostOwnerHasExit, which restates the lost owner's recovery
# (JointLockLostNoRecovery shows it has content), and OnwardSafe,
# OnwardRecordable and OnwardKeeps, which follow from the payee's timing
# rule and the release's lock check, given that the payee records both locks
# by its sync deadline and its claim before the soft-expiry deadline
# (Overdue), and don't depend on the margin (NoClaimWithoutRelease and
# NotStuck are derived, NotStuck from the late timeout or given that an
# honest party records its own lock by the expiry: JointLockLateLock, with
# neither, shows it has content, and JointLockLateTimeout holds it with the
# late timeout alone; Fair, beside a lost party, given that an honest party
# records the claims it holds before the soft-expiry deadline:
# JointLockLostLate shows it has content); in Hold.tla, MerchantBounded, which follows from paying
# bills from the locked tokens, PriceHonored, which restates the verifier's
# check of the bill against the terms when it records it (HoldMerchUnchecked
# shows it has content), PriceAudited, which follows from a completion being
# grounded on the recorded bill, OneOutcome and OneExit, which follow from
# the claim's and the timeout's grounds, with two payer locks also from the
# bill waiting for every payer lock under the agreement (HoldClaimEarly
# shows OneExit has content, HoldTwoLocksAnyLock OneOutcome), NotStuck,
# which follows from them, and ClaimIsCompletion, which follows from the claim entry
# being fixed by the lock and the bill (HoldSeparate shows it has content),
# and MerchantPaid, whose MerchSyncs case follows from each shard's
# cut-off coming only after the expiry, given that the merchant
# records the payer's locks and its bill by the expiry (Overdue); in
# Restricted.tla all but RestrictedAccounted and FeeFloor; and in
# GroupClear.tla NoRevokedSigner, which follows from the bit and the
# expired-signer check (GroupClearNoCheck shows the check has content).
# The receiving margin's job is HasInterval, in Expiry.tla, JointLock.tla
# (where it is HasIntervalOnward and HasIntervalLock together) and Hold.tla,
# which derives from the margin, the age limit, the lag and the roll budget
# alone: every accepted payment, and every honest lock, leaves at least one
# whole regular interval (two regular updates, however the early rolls
# between them fall) before the epoch reaches its sync deadline, as the
# page's formula counts; a payee also records during the deadline epoch
# itself, so counted to that epoch's end a margin one smaller would do, and
# the bounds below are exact in the first sense. Each module's SmallMargin,
# RollBudget2Small and Lagging configs fail HasInterval (in JointLock.tla
# HasIntervalOnward, and JointLockLockMargin HasIntervalLock), and every
# other invariant its passing configs check holds with their constants.
# EarlierTransfersSafe has content only with multi-level trees
# (CoreSpendUpper) or in the HolderSelects variant.
# Some configs list invariants that hold there without content: RunSafe in
# CoreSpendDishonestLog and CoreSpendInteractive, whose mint ticket isn't
# under a schema, so no run from a minted point is a run of schema hops (it
# has content in CoreSpend, CoreSpendSchemaDishonest and
# CoreSpendRunMixed, which adds a default-schema ticket whose key can be
# exposed and forged under); SchemaNoFork in CoreSpendDishonest,
# DishonestLog, Interactive, Splits and SplitsLog, whose only
# schema ticket is honest (it has content in CoreSpendSchemaDishonest, and
# CoreSpendUnkeyed fails it). In ExpiryRollBudget2 every payee has the same
# sync deadline: G = 7 and a soft-expiry deadline of 8 leave only 7.

# Check v2 ticket expiry, leftovers and recovery, on default-schema and
# schema tickets, with a holder that keeps its record, one that may lose its
# device, and a dishonest one (whose default-schema ticket SyncedPayeeSafe
# exempts, so ExpiryDishonest checks RecoveryNeverDisplacesSynced instead);
# on schema tickets, with tokens tagged by a schema that doesn't allow
# recovery, which the holder's own recovery wallet may always move, stranded
# or not, so only payees that sync are protected (Schema, with a dishonest
# holder; SchemaLost, with an honest one that may lose its device and
# recovers them by its own recovery wallet; SchemaStranded, where a stranded
# token leaves by that wallet), with tokens tagged by a schema that allows
# recovery, which the holder's other recovery wallets may also move after a
# loss (SchemaRecovery), and with untagged tokens, cash, that recover like
# any token (SchemaCash); with an earlier-expiring ticket in the tokens'
# history; with a token expiry that caps the soft-expiry deadline
# (TokenExpiry); with tokens above the old ticket's maximum per entry, which
# a recovery entry moves by splitting them into children each within it,
# and a leftover entry to the swap service moves whole, the maximum capping
# each payout token, not the entry (Big, in Expiry and Lost); with seen roots up to an epoch older than the
# payee's newest learned epoch (Stale, and Dishonest, Earlier and
# TokenExpiry), with the soft-expiry rule on every payee, or without it on
# the first payee but a SoftExpiry longer than any receiving ticket's
# remaining lifetime plus that age (StaleLonger); and with a payee whose
# newest learned epoch lags the network's by one, and a margin one larger
# (LagMargin); and with two early rolls at most between two regular updates
# (RollBudget2). A payee's sync deadline is the expiry of the ticket it
# receives on, any within TicketLife epochs of its newest learned epoch, and
# it receives only in entries dated at least G epochs before it, and refuses
# a payment signed by a ticket that has expired by its newest learned epoch;
# a payee that syncs records by that deadline. Epochs advance at regular
# updates or rolled early, one early roll at most between two regular
# updates (RollBudget) unless stated. The passing configs take
# G = 2 * (RollBudget + 1) + Stale + PayeeLag, the smallest margin that
# leaves every payee one whole regular interval before its sync deadline
# (HasInterval), which TLC shows exactly: one less fails (SmallMargin,
# RollBudget2Small), as does one more epoch of lag (LaggingPayee). Each runs
# one epoch past the end of the tokens' redemption period, the one deadline.
# In Dishonest, Schema and SchemaCash the holder has no record, so
# HonestNoFork and StrandedHasExit, which speak only of a holder with its
# record, aren't checked there.
for c in "" Lost Dishonest Schema SchemaLost SchemaStranded SchemaRecovery SchemaCash Earlier TokenExpiry Stale StaleLonger LagMargin RollBudget2; do
  java -jar tla2tools.jar -deadlock -config Expiry$c.cfg Expiry.tla
done
# Expected to fail:
#   ExpirySchemaBroken: NoFreeMoney (broken schema hardware)
#   ExpiryShortLost: SyncedPayeeSafe (without the soft-expiry rule on the
#     first payee, a SoftExpiry no longer than a receiving ticket's
#     remaining lifetime lets recovery displace a payee that syncs)
#   ExpiryLostFork: NoForkEver (recovery forks a token whose payee didn't
#     sync, a late payee)
#   ExpiryLateChain: RecoveryNeverDisplacesSynced (without the soft-expiry rule
#     on later payees, recovery beats a later payee in an offline chain that
#     syncs)
#   ExpiryEarlierNoFirstRule: SyncedPayeeSafe (an earlier-expiring ticket in
#     the history brings the soft-expiry deadline forward, and a first payee
#     that doesn't apply the rule is displaced although it syncs)
#   ExpiryStaleNoFirstRule: SyncedPayeeSafe (a payment made in the expiry
#     epoch on a stale seen root, to a first payee that doesn't apply the
#     rule and receives on a ticket expiring at the soft-expiry deadline, is
#     displaced although it syncs)
#   ExpiryBoundary: RecoveryNeverDisplacesSynced (payees accepting a
#     soft-expiry deadline equal to their receiving ticket's expiry lose to
#     recovery, which opens at the deadline, before they record by it)
#   ExpirySchemaOwnNym: NoForkEver (a shard accepts a recovery of a token
#     whose tag names a schema that forbids recovery from the holder's own
#     recovery nym, and can't tell whether it is stranded, so an honest
#     member's own recovery wallet, after a lost device, displaces a payee
#     that didn't sync: for such a token
#     only payees that sync are protected)
#   ExpiryTokenExpiryUncapped: RecoveryNeverDisplacesSynced (payees that test
#     only the soft-expiry deadline without the token expiry's cap accept a
#     token shortly before its token expiry, and recovery, which opens there,
#     displaces a payee before its sync deadline, by which it syncs)
#   ExpiryEarlyEnd: NoLossBeforeRedeemEnd (if the tokenmap stops recording
#     entries from a ticket's points before the tokens' redemption period
#     ends, a token the holder never paid out is lost before it)
#   ExpiryWholeRecovery: NoLossBeforeRedeemEnd (ExpiryLost with a recovery
#     entry that moves a token whole: after the loss, a token above the old
#     ticket's maximum per entry can't be recovered)
#   ExpiryWholeLeftover: NoLossBeforeRedeemEnd (Expiry with the maximum per
#     entry capping an entry to the swap service as a whole: after expiry, a
#     token above it can't move as a leftover, and, not stranded, has no
#     recovery to wait for)
#   ExpirySmallMargin: HasInterval (ExpiryStale with G one below
#     2 * (RollBudget + 1) + Stale: a payee paid on a root an epoch old, on a
#     ticket expiring G epochs after it, sees an early roll before each
#     regular update carry the epoch to its sync deadline before the second
#     regular update; it still records by the deadline, and recovery never
#     displaces it)
#   ExpiryRollBudget2Small: HasInterval (the same with two early rolls at
#     most between two regular updates)
#   ExpiryLaggingPayee: HasInterval (ExpiryStale with a payee whose newest
#     learned epoch is one behind the network's: the payer's root, an epoch
#     older than that, takes the rest of the margin)
for c in SchemaBroken SchemaOwnNym TokenExpiryUncapped ShortLost LostFork LateChain EarlierNoFirstRule StaleNoFirstRule Boundary EarlyEnd WholeRecovery WholeLeftover SmallMargin RollBudget2Small LaggingPayee; do
  java -jar tla2tools.jar -deadlock -config Expiry$c.cfg Expiry.tla
done

# Check v2 core transfers: honest holders; a dishonest default-schema holder
# (with and without the log); a dishonest default-schema payer facing an
# honest interactive recipient under a schema (Interactive); a dishonest
# holder of a schema ticket; broken schema hardware (CoreSpendBroken, where no
# ticket enforces signing once, so it checks EvidenceComplete and not
# SchemaNoFork or RunSafe); a dishonest holder of a schema ticket beside a
# dishonest default-schema one (RunMixed); splits, without and with the log
# (Splits, SplitsLog); multi-level key trees (CoreSpendUpper and
# CoreSpendInteractive take under a minute each)
for c in "" Dishonest DishonestLog Interactive SchemaDishonest RunMixed Broken Splits SplitsLog Upper; do
  java -jar tla2tools.jar -workers auto -deadlock -config CoreSpend$c.cfg CoreSpend.tla
done
# Expected to fail:
#   CoreSpendSanity: NoFork (a dishonest default-schema holder can double spend)
#   CoreSpendLaunder: RunFromAnyPoint (a run must start at its token's minting)
#   CoreSpendHolderSelects: EarlierTransfersSafe (if the holder chose the key,
#     an exposed key would fork a token transferred under another key)
#   CoreSpendClaim4: ForgeOnlyForkedPoint (an exposed key also signs for the
#     holder's other points that select it)
#   CoreSpendUnkeyed: SchemaNoFork (a transfer tree not keyed by point
#     holds two entries from one point under one signature)
#   CoreSpendUpperLeaf: EarlierTransfersSafeLeafOnly (under an upper key that
#     signed twice, a forger forks a point whose own key signed once)
for c in Sanity Launder HolderSelects Claim4 Unkeyed UpperLeaf; do
  java -jar tla2tools.jar -workers auto -deadlock -config CoreSpend$c.cfg CoreSpend.tla
done

# Check a v2 tokenmap shard, with two verifiers and the auditors: honest,
# and lying (Lying, about half a minute).
for c in "" Lying; do
  java -jar tla2tools.jar -workers auto -deadlock -config Log$c.cfg Log.tla
done
# Expected to fail:
#   LogBlindAudit: AuditedSound (auditors that replay a head without
#     checking that it holds one entry from each point)
#   LogNoExtendsCheck: NotLostAtAccept (a verifier that takes any signed head
#     the shard shows it reports recorded an entry whose rival a head it was
#     shown earlier has first from its point)
for c in BlindAudit NoExtendsCheck; do
  java -jar tla2tools.jar -workers auto -deadlock -config Log$c.cfg Log.tla
done

# Check a v2 joint transfer by locks: honest parties; a dishonest party, who
# may lock a token it already spent; both dishonest; a dishonest party with a
# longer agreement and onward payees whose receiving tickets expire up to
# six epochs after they are paid (Long); honest parties that release once
# they hold both locks, before the other's lock is recorded, against a
# dishonest party (NoLockCheck); the same with seen roots up to an epoch
# older than the checker's newest learned epoch (Rolls), with newest
# learned epochs up to one behind the network's and a margin one larger
# (LagMargin), and with two early rolls at most between two regular updates
# (RollBudget2); an honest party that may lose its wallet, against a
# dishonest party (Lost) and an honest one (LostHonest); and honest parties
# that may leave their own lock unrecorded past the cut-off, against a
# dishonest party (LateTimeout). The others have honest parties release, and
# pay on, only once the other's lock is recorded (CheckLock), which keeps an
# onward payee's token from resting on a lock over a spent token
# (OnwardKeeps); a release before then costs the releaser nothing, since
# its claim is recorded only once the other's lock is, and otherwise its
# token times out to the swap service. Each lock is recorded until its
# shard's cut-off, the epoch after the expiry starting there, by anyone
# holding the lock entry; an honest party records its own lock by the
# expiry. The page has each party record both locks it holds, its own
# first; every invariant here holds with each recording only its own. A
# lock not recorded by its shard's cut-off is recorded only together with
# its timeout, on that ground alone, and grounds no claim. A claim, by
# release or by a completion grounded on the other token's recorded claim,
# is recorded only once the counterparty's lock is, and then at any time; a
# timeout, an unsigned entry to the swap service the owner presents with
# the openings, is recorded only once the counterparty's shard is past the
# cut-off with no lock recorded there, or the token's own shard is past it
# with its lock unrecorded. Once both locks are recorded, both tokens are
# terminal (Terminal). An honest party whose wallet is lost does nothing
# more, and its token can't time out; from its token's soft-expiry deadline,
# which falls after the agreement's expiry, its recovery wallet recovers the
# token if no claim of it is recorded by then, from the lock point, or from
# the point before a lock never recorded, needing no openings
# (LostOwnerHasExit); an honest party and an onward payee record the claims
# they hold before that deadline, so an honest counterparty still gets the
# lost owner's token (Fair). An onward payee's sync deadline is the expiry
# of the ticket it receives on, and it receives only in entries dated at
# least G epochs before it, only if the agreement's expiry falls after it;
# it records both locks by that deadline, and may record a lost claimant's
# lock. An honest party dates its lock by its own newest learned epoch; a
# dishonest one may backdate it up to Stale. Epochs advance at regular
# updates or rolled early, one early roll at most between two regular
# updates unless stated; the passing configs take
# G = 2 * (RollBudget + 1) + Stale + PayeeLag, the onward payee's exact
# bound for HasIntervalOnward (one less fails: SmallMargin,
# RollBudget2Small; so does one more epoch of lag: LaggingPayee). An honest
# party's own lock needs only 2 * (RollBudget + 1) + PayeeLag for
# HasIntervalLock (one less fails: LockMargin), so the lock-date rule has
# content here through HasIntervalLock. Each token's shard starts each
# epoch when the clerk's update reaches it, and the clerk rolls no epoch
# forward until both shards have started the current one, so a shard's
# cut-off may come an epoch after the other's. The soft-expiry deadline is
# two epochs after the agreement's expiry, so claims recorded after both
# cut-offs are reached before it.
for c in "" Dishonest BothDishonest Long NoLockCheck Rolls LagMargin RollBudget2 Lost LostHonest LateTimeout; do
  java -jar tla2tools.jar -deadlock -config JointLock$c.cfg JointLock.tla
done
# Expected to fail:
#   JointLockNoTimingRule: OnwardSafe (a payee that accepts a claimed token
#     on a ticket expiring after the agreement's expiry can't record
#     the claimant's lock before its shard passes the cut-off, and the token
#     it was paid times out to the swap service; a payee whose sync deadline
#     equals the agreement's expiry records by it, before the cut-off, and
#     every passing config's invariants hold with the rule relaxed to that
#     boundary, so the strict rule is a margin)
#   JointLockLate: OnwardSafe (an onward payee that lets its receiving ticket
#     expire without recording the claimant's lock, a late payee, loses the
#     token when it times out)
#   JointLockOwnGrounds: CanComplete (with a completion grounded by the
#     requester's own release, a party releases and completes the other's
#     token before any claim is recorded, and the other, which never
#     released, can't complete)
#   JointLockOneCutOff: OneOutcome (a timeout grounded on its own shard past
#     the cut-off, with no lock recorded in the other shard, while the other
#     shard, an epoch behind, still records locks: one token goes to the swap
#     service, and its counterparty, recording its lock after the expiry,
#     then records its claim of the other; Fair fails with it. The config
#     lets honest parties record after the expiry: with honest parties that
#     record their own locks by it, the rule protects no honest party, and
#     against a dishonest one only OneOutcome fails, for the dishonest party
#     that records its own lock and release after the other shard's cut-off)
#   JointLockClaimEarly: Fair (a claim recorded before the counterparty's
#     lock is: an honest party releases against a lock over a spent token,
#     its claim is recorded, and nothing comes back; OneExit fails too, once
#     a token's claim and its timeout are both enabled)
#   JointLockSignedTimeout: LockKeyOnce (a timeout signed by the owner's
#     lock key: an honest party that released, whose counterparty never
#     recorded its lock, signs its timeout, two entries from its lock point
#     under one key, evidence against it)
#   JointLockLateLock: NotStuck (without the late timeout, an honest party
#     that lets the cut-off pass without recording its own lock, while the
#     other's is recorded, can neither claim nor time out)
#   JointLockOnwardBadLock: OnwardKeeps (an honest party releases against a
#     lock that isn't recorded and pays the claimed token on, and its payee
#     holds a token that lost to the earlier entry, a double spend with
#     evidence against the locker; JointLockBothDishonest, where a dishonest
#     party claims and pays on the other's bad lock, and the configs without
#     CheckLock don't check OnwardKeeps for the same reason)
#   JointLockLostNoRecovery: LostOwnerHasExit (JointLockLost without the
#     lost owner's recovery: A loses its wallet before releasing, B never
#     releases, and A's token can neither be claimed nor time out)
#   JointLockLostLate: Fair (JointLockLostHonest with B free to leave the
#     claims it holds unrecorded past the soft-expiry deadline: both locks
#     are recorded, A loses its wallet before releasing, B waits, A's
#     recovery wallet recovers A's token from the lock point, and B's token
#     can go only to A)
#   JointLockSmallMargin: HasIntervalOnward (JointLockRolls with G one below
#     2 * (RollBudget + 1) + Stale: an onward payee paid on a root an epoch
#     old, on a ticket expiring G epochs after it, sees an early roll before
#     each regular update carry the epoch to its sync deadline before the
#     second regular update; it still records by the deadline, before the
#     agreement's expiry, and is never displaced)
#   JointLockRollBudget2Small: HasIntervalOnward (the same with two early
#     rolls at most between two regular updates)
#   JointLockLaggingPayee: HasIntervalOnward (JointLockRolls with a payee
#     whose newest learned epoch is one behind the network's: the payer's
#     root, an epoch older than that, takes the rest of the margin)
#   JointLockLockMargin: HasIntervalLock (JointLockRolls with G one below
#     2 * (RollBudget + 1) + PayeeLag: an honest party locks G epochs before
#     the expiry, and early rolls carry the epoch to the expiry before the
#     second regular update after its lock; HasIntervalOnward fails too)
for c in NoTimingRule Late OwnGrounds OneCutOff ClaimEarly SignedTimeout LateLock OnwardBadLock LostNoRecovery LostLate SmallMargin RollBudget2Small LaggingPayee LockMargin; do
  java -jar tla2tools.jar -deadlock -config JointLock$c.cfg JointLock.tla
done

# Check a v2 hold: both honest; a dishonest payer; a dishonest merchant on a
# default ticket, whose second bill is evidence; both dishonest; a dishonest
# merchant whose lock ticket is under a schema, so it signs one bill; a
# dishonest payer, with a merchant that delivers by the agreement's expiry
# and records the payer's locks and its bill by it, with a dishonest party's
# lock dated up to an epoch older than the checker's newest learned epoch
# (MerchSyncs); the same with newest learned epochs up to one behind the
# network's (LagMargin), with G one smaller (TightMargin), and with two
# early rolls at most between two regular updates (RollBudget2); and with
# the payer locking two tokens, one lock each in its own token's shard,
# settled by one bill: both honest (TwoLocks), with a dishonest payer and a
# merchant that syncs (TwoLocksMerchSyncs), and with a dishonest merchant
# (TwoLocksDishonestMerchant). The bill is the merchant's commitment: it
# lists every payer lock under the agreement with what it takes from that
# lock point, zero included (here from the locks in order, each up to what
# it holds), and is recorded once all of them are, until the merchant's
# shard's cut-off, after a verifier checks it against the terms; each payer
# lock's claim, by release or completion, is recorded only once the bill
# is, and then at any time; with no bill recorded by the cut-off, the
# payer's tokens go to the swap service, and a lock not recorded by its own
# shard's cut-off is recorded only together with its timeout, on that
# ground alone. Each lock is dated at
# least G epochs before the agreement's expiry, an honest party's by its
# own newest learned epoch; epochs advance at regular updates or rolled
# early, one early roll at most between two regular updates unless stated.
# Most configs take the page's single G = 2 * (RollBudget + 1) + Stale +
# PayeeLag. HasInterval counts from each honest party's own lock, which it
# dates by its own newest learned epoch, so it needs only
# G = 2 * (RollBudget + 1) + PayeeLag, the exact bound TLC shows
# (TightMargin and RollBudget2 pass at it; SmallMargin and
# RollBudget2Small, one less, fail, as does LaggingMerchant, with one more
# epoch of lag). A merchant delivers and bills only once it holds the
# payer's lock, which a dishonest payer may date up to Stale older, so that
# reduced bound leaves the merchant a whole interval with the payer's lock
# in hand only if the merchant locks after the payer, as at tap 1, an order
# the model doesn't enforce; the page's single G covers the rest. HoldBothDishonest has no
# honest party, so it doesn't check HasInterval. HoldAudited has a
# dishonest merchant whose bill is recorded without a verifier checking it
# against the terms: the payer's shard completes from it without checking
# it again, and auditors replaying the log, with the openings, find the
# bill (PriceAudited); nothing is stuck. Each shard has its own cut-off, as
# in JointLock.tla.
for c in "" DishonestPayer DishonestMerchant BothDishonest MerchSchema MerchSyncs LagMargin TightMargin RollBudget2 Audited TwoLocks TwoLocksMerchSyncs TwoLocksDishonestMerchant; do
  java -jar tla2tools.jar -deadlock -config Hold$c.cfg Hold.tla
done
# Expected to fail:
#   HoldMerchUnchecked: PriceHonored (if a bill is recorded without a
#     verifier checking it against the terms, the payer's shard, which
#     doesn't check it again, captures an overcharge: one unit billed at
#     twice the price)
#   HoldEarly: MerchantPaid (if the payer's tokens could go to the swap
#     service before the merchant's shard's cut-off, the payer pumps and
#     they go at once, before the merchant records its bill)
#   HoldSpendLocked: MerchantPaid (if payees accept a locked token, the payer
#     spends it elsewhere after pumping)
#   HoldUnbilled: MerchantPaid (if the payer's shard records a release that
#     carries no bill the merchant's lock key signed, the payer pumps and
#     releases nothing)
#   HoldClaimEarly: OneExit (if the payer's release of a signed bill were
#     recorded before the bill is, then once the merchant's shard is past
#     the cut-off with no bill recorded, the release and a timeout are both
#     enabled)
#   HoldSeparate: ClaimIsCompletion (if the payer's release and a completion
#     were separate successors of its lock, an honest merchant's capture of
#     the very bill the payer released would be another entry, displacing
#     whatever was paid on from the release)
#   HoldOvercharge: PaysForDelivered (a dishonest merchant bills more than it
#     delivered, within the maximum, and captures it: the quantity delivered
#     stays the merchant's claim)
#   HoldLateMerchant: MerchantPaidEvenLate (a merchant that doesn't record its
#     bill in time, after a payer that drove off without releasing, loses to
#     the timeout)
#   HoldSmallMargin: HasInterval (HoldMerchSyncs with G one below
#     2 * (RollBudget + 1) + PayeeLag: the merchant locks G epochs before the
#     expiry, and an early roll before each regular update carries the epoch
#     to the expiry before the second regular update after its lock; it
#     still records its bill by the expiry and is paid)
#   HoldRollBudget2Small: HasInterval (HoldRollBudget2 with G one smaller)
#   HoldLaggingMerchant: HasInterval (HoldMerchSyncs with a merchant whose
#     newest learned epoch is two behind the network's, one more than G
#     leaves room for in a hold)
#   HoldTwoLocksAnyLock: OneOutcome (HoldTwoLocks with a bill recorded once
#     any one of the payer's locks is: one lock's shard passes the cut-off
#     with that lock unrecorded and it times out, while the other lock and
#     then the bill, which lists both, are recorded)
for c in MerchUnchecked Early SpendLocked Unbilled ClaimEarly Separate Overcharge LateMerchant SmallMargin RollBudget2Small LaggingMerchant TwoLocksAnyLock; do
  java -jar tla2tools.jar -deadlock -config Hold$c.cfg Hold.tla
done

# Check v2 group clearing: a ticket revoked at epoch 2 and expiring at 3,
# its group's bit clear from epoch 4, with payees up to an epoch behind the
# network's, accepting seen roots up to an epoch old.
java -jar tla2tools.jar -deadlock -config GroupClear.cfg GroupClear.tla
# Expected to fail:
#   GroupClearNoCheck: NoRevokedSigner (without the expired-signer check,
#     once the bit is clear, a payee accepts a payment the revoked ticket
#     signs, dated by its expiry; the check has content because the bit
#     clears within the seen-root age limit of the expiry, which the page's
#     rule, clearing once every ticket issued into the group has expired,
#     allows: a bit that cleared later would make a payee that sees it clear
#     refuse the entry's date anyway)
java -jar tla2tools.jar -deadlock -config GroupClearNoCheck.cfg GroupClear.tla

# Check v2 restricted tokens, with a token of 3 at a rate of 1/2, so a fee on
# the unencumbered child differs from one on the whole split token (takes
# about two minutes), and with issuer A alone, a token of 4 and a rate of
# 1/3, where a token can be unencumbered in two stages that each free value,
# so FeeFloor is checked across stages (Stages, about thirty seconds; a
# token of 3 can't be: its first real unencumbering leaves at most 1).
# Expected to fail:
#   RestrictedNoFee: FeesPaid (unencumbering without the fee check)
#   RestrictedLooseShape: FeesPaid (a split whose third child may also be
#     unencumbered lets that child escape the fee)
#   RestrictedFeeOnParent: FeeOnlyOnUnencumbered (a fee on the whole split
#     token charges the fee child and a child left restricted)
#   RestrictedStagesReached: UnencumberedOnce (RestrictedStages reaches two
#     unencumberings by one issuer that each free value)
for c in "" Stages; do
  java -jar tla2tools.jar -workers auto -deadlock -config Restricted$c.cfg Restricted.tla
done
for c in NoFee LooseShape FeeOnParent StagesReached; do
  java -jar tla2tools.jar -workers auto -deadlock -config Restricted$c.cfg Restricted.tla
done
```

For faster checking with multiple cores:

```bash
java -jar tla2tools.jar -workers auto -config ForkDetection.cfg ForkDetection.tla
```

## What the v2 models abstract

The v2 models are bounded, and leave out some of the design on purpose:

- **Epochs.** One counter, `now`, stands for the network's epoch, which
  the clerk advances. Epoch overlap (an epoch stays current until the
  update after next) and partitions aren't represented. A regular update
  and an early roll each advance it by one; HasInterval counts regular
  updates since a payment or a lock. In JointLock.tla and Hold.tla each
  shard starts an epoch when the clerk's update reaches it, and the clerk
  rolls no epoch forward until every shard has started the current one;
  elsewhere the shards share `now`.
- **The tokenmap.** Wallets never see it: verifiers read it for them and
  report truthfully what is recorded (A5), so in CoreSpend.tla,
  Expiry.tla, JointLock.tla and Hold.tla a recorded entry is simply in the
  log, and grounds read from another shard are what that shard recorded.
  Only Log.tla models a lying shard and the signed heads verifiers and
  auditors compare. Histories run from their token's minting, with no
  checkpoints; a swap payout is a fresh token, so it starts a history as a
  minted token does. Maximum transfers (Claim 7) aren't modelled: each
  model bounds its histories by its own constants. Shards never lose what they
  recorded (the page requires redundant shards; a rollback would be an
  operator failure, not a protocol path), and the models assume it.
- **Payees that sync.** A payee that syncs records by its sync deadline:
  the epoch doesn't pass that deadline with its entry unrecorded (Overdue).
  When, before then, it records is left open. Safety invariants are stated
  for such payees; whether a payee has the time to do so is HasInterval's
  claim, about the margin.
- **Expiry.tla.** One later payee in an offline chain (Relay) stands for
  any number of hops, each applying the same rule to its own deadline. The
  soft-expiry deadline is fixed by the first holder's history; on the page
  each hop's ticket can bring it closer, so a later payee is tested against
  a looser deadline than it would apply. A later payee's entry may be dated
  up to the first payee's sync deadline without a check against the
  soft-expiry deadline, which only widens what is accepted. Only the first
  holder's recovery wallets act; recovery by a later payee's wallet is
  symmetric and isn't modelled. Of the ticket's policy, which a recovery
  entry obeys too, only the maximum per entry is modelled: a token is
  either within it or above it (Big); a token above it is recovered by one
  entry split into children each within it, and moves as a leftover by an
  entry to the swap service capped per payout token, whose payout tokens
  aren't modelled. Allowed destinations, a delegated ticket's return
  destination and what a policy requires of a destination aren't
  modelled.
- **JointLock.tla and Hold.tla.** A bill is checked against the terms by
  the verifier that records it (Hold.tla's BillChecked); the payer's shard
  doesn't check it again, and the log's commitment to the bill and the
  operator's copy of its opening aren't modelled apart. A claim or
  settlement carries the lock's seen root; the first-level claimant isn't
  modelled as a payee with a receiving ticket of its own, only onward
  payees are. A timeout is one step: the swap service's payout of fresh
  tokens under the lock's payout tag is taken to follow, as for any entry
  to the swap service, and isn't modelled. Of recovery, JointLock.tla has
  a lost owner's recovery wallet recovering its locked token, one step to
  the recovery wallet, from the token's soft-expiry deadline if no claim of
  it is recorded by then, from the lock point or from the point before a
  lock never recorded; the recovery wallet's exchange at the swap service,
  ordinary recovery of the counterparty's token after it completes to the
  lost owner's destination, and a dishonest party's recovery wallet acting
  as if its wallet were lost aren't modelled. A completion is anyone's
  request in the model; on the page it carries the agreement's openings,
  which the parties hold. Both tokens share one soft-expiry deadline, two
  epochs after the agreement's expiry. A party learns
  whether the other's lock is recorded by asking a verifier, which the
  model gives it directly. In Hold.tla the merchant's zero-value lock is
  recorded with its bill, the payer's locks are never over a token already
  spent (JointLock.tla's case), a bill takes from the payer's locks in a
  fixed order, each holding an equal share of the maximum, and no onward
  payee of the merchant's proceeds or the payer's change is modelled: that
  whatever was paid on from the release stays valid is checked as the
  claim being the very entry released (ClaimIsCompletion), not against a
  timeout. The configs lock one or two payer tokens.
- **Restricted.tla.** No recovery or swap payout entries, so that a
  recovery keeps the restriction tag isn't checked here.
- **GroupClear.tla.** One revoked ticket, and only payments it signs; the
  bit clears at a fixed epoch after its expiry, standing for the expiry of
  the group's last ticket. A token whose history passed through the group
  earlier, covered by the payee's policy for offline hops, isn't modelled,
  nor is evidence reaching the clerk, which the bit's first epoch stands
  for.

## Fork Detection Model

`ForkDetection.tla` follows the tokenmap's `update_impl` decision tree:

1. **Rejected**: a split tag exceeds the value carried before it. Splits may be
   zero, so the value can only shrink along a history.
2. **New**: the token has no stored views.
3. **Known**: the candidate history is a prefix of a stored view.
4. **Extension**: a stored view is a strict prefix of the candidate.
5. **ValidSplit**: at the deepest fork with the stored views, both entries
   carry split tags summing to the value carried just before the fork, and no
   stored view takes a third branch there.
6. **DoubleSpend**: any other fork. The candidate is stored and the token is
   revoked.

## Cryptographic Abstraction

Cryptographic operations are modeled as abstract logical predicates:

| Real Operation | TLA+ Abstraction |
|----------------|------------------|
| ECDAA sign with basename | Deterministic function: same (walletId, basename) → same pseudonym |
| ECDSA signature verification | Boolean oracle, TRUE for honest signers |
| Credential randomization | Unique abstract IDs per ticket |
| Token history signature chain | Sequence of abstract entries; a split tag is part of an entry's identity because it is part of the signed transfer |

The properties are stated at this abstraction level. Cryptographic
correctness of ECDAA/ECDSA is a separate concern not addressed by TLA+.

## Topology Configurations

The gossip convergence module can be checked against different topologies by
modifying the `Edges` constant in `GossipConvergence.cfg`:

```
\* Line: diameter 3
Edges = {{w1, w2}, {w2, w3}, {w3, w4}}

\* Ring: diameter 2
Edges = {{w1, w2}, {w2, w3}, {w3, w4}, {w4, w1}}

\* Star (add w5): diameter 2
Wallets = {w1, w2, w3, w4, w5}
Edges = {{w1, w2}, {w1, w3}, {w1, w4}, {w1, w5}}

\* Complete: diameter 1
Edges = {{w1, w2}, {w1, w3}, {w1, w4}, {w2, w3}, {w2, w4}, {w3, w4}}
```

## Tuning Model Parameters

The `.cfg` files use small parameters for tractable model checking. To explore
larger state spaces (at the cost of longer checking times):

- Increase `MaxHistory` to test deeper transfer chains
- Increase `MaxSubmissions` to test more TokenMap interactions
- Add more wallets to test richer topologies

If TLC runs out of memory, reduce parameters or use `-fpbits` and `-fp` flags
for disk-based state storage.

## Interpreting Results

- **Model checking completed. No error found.** — All invariants hold for all
  reachable states. The property is verified up to the model bounds.

- **Error: Invariant X is violated.** — TLC found a counterexample. This either
  reveals a real protocol issue or a modeling error. The error trace shows the
  exact sequence of actions leading to the violation.

- **Temporal properties were violated.** — A liveness property failed. The
  counterexample shows an infinite execution where the "eventually" condition
  never holds (usually indicates missing fairness or a real liveness bug).
