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
| Expiry (v2) | `Expiry.tla` | the v2 core design (not yet in code) | Ticket expiry, leftovers and recovery, with one deadline, the end of the tokens' redemption period: leftovers move under the same key as any payment, so a fork is a double spend by a dishonest holder; a stranded token always has an exit, by the holder's own recovery wallet from its soft-expiry deadline whatever the ticket's schema, so an honest holder never forks; a schema ticket with genuine hardware never has a token both paid out and moved by its holder under its transfer key; a schema's recovery rule governs only the recovery after a loss of the tokens it tags, so untagged tokens on a schema ticket, cash, recover like any token, and a token whose tag names a schema that forbids recovery leaves by recovery only from the holder's own recovery nym, whose wallet may move it whether or not it is stranded, so for such a token, as for cash, only payees that sync are protected (with a holder that isn't dishonest, no payee of such a token is displaced); with an earlier-expiring ticket in the history, a token expiry that caps the soft-expiry deadline, and seen roots that lag, a payee who synced in time, or a later payee in an offline chain, is never displaced by recovery, under the soft-expiry rule applied by every payee to the capped deadline and refusing a deadline at or before the sync deadline; until the end of their redemption period, tokens left on an expired ticket stay movable to the swap service, by the holder, a recovery wallet or a late payee, so nothing is lost before it, and every displaced payee is displaced by a dishonest holder's double spend or by a recovery of an entry not synced in time; with early epoch rolls within a roll budget, which a payee counts into its sync deadline from the newest epoch update it has seen, a payee who syncs as it committed is still never displaced by recovery, also when offline parties' newest update lags the epoch by rolls they missed |
| Core transfers (v2) | `CoreSpend.tla` | the v2 core design (not yet in code) | Tokens with histories; each entry signed by the key its point selects, with one-level or multi-level key trees, on tickets under the default schema or a schema whose hardware signs each key once: every fork is a key, or an upper key, signing twice; no framing; nothing transferred under a key that signed once, outside an exposed subtree, becomes forgeable; supply conservation, also along the recorded history; schema tickets never forked on genuine hardware; a recorded entry never loses, and a run of schema hops from a minted token or checkpoint never loses; an honest interactive recipient, which re-salts until its key is free, never holds a token stranded on a key it used, also when paid by a dishonest default-schema holder, assuming a payer can't pay an interactive ticket without the salt the recipient gives it (an unsolicited payment, which nothing in an entry rules out, may land on a used key) |
| Restricted tokens (v2) | `Restricted.tla` | the v2 core design (not yet in code) | Any entry proposed, the verifier's rules applied: value conserved, restricted value only enters through the issuer's issuing tickets and leaves through its enrolled payees (RestrictedAccounted), and splitting before unencumbering never lowers the fee (FeeFloor); the other invariants restate the rules |
| Log shard (v2) | `Log.tla` | the v2 core design (not yet in code) | One tokenmap shard that may lie, with signed heads and an honest epoch signer: the sealed log holds one entry per point, an honest shard is never proven against and never displaces a payee that accepted, a payee that checks the sealed head never accepts an entry already lost in it, and every online payee a lying shard displaces holds proof from its own signed head |
| Joint transfer (v2) | `JointLock.tla` | the v2 core design (not yet in code) | An offline exchange between two parties by locks, with no arbiter, each token in its own shard sealing its heads separately: each party locks its token under the agreement's tag, and its lock key signs only a release, the claim of its token; a dishonest party may lock a token it already spent; a shard takes claims until its first head sealed after the expiry; a token completes once the other token's claim is sealed; both unwind once both shards have closed with no claim sealed; an honest party releases only against a recorded lock; an onward payee accepts a claimed token only if it syncs by the expiry; with early epoch rolls within a roll budget, the onward payee's sync commitment is in scheduled epochs and it counts the budget into its sync deadline, from the newest epoch update it has seen, which may lag the epoch. With dishonest parties: an honest party never loses its token without the other's, no agreement ends half and half, onward payees keep their tokens, also under early rolls and with lagging views, an honest party whose claim is sealed can always complete, and only a party that never received the other's sound lock waits for the expiry: a token whose owner never released moves only by a completion, an honest party holding the other's lock can release and record its claim by the expiry, and once both shards have closed an honest party's token settles |
| Hold (v2) | `Hold.tla` | the v2 core design (not yet in code) | A hold as a joint transfer whose merchant side is a zero-value lock, as at a fuel pump, with no arbiter, each token in its own shard sealing its heads separately: the payer locks the maximum under the merchant's terms; the merchant locks a zero-value split, delivers, and its lock key signs the bill, its release, and at most one on schema hardware (two are evidence against the merchant on a default ticket); the payer's lock has one successor, the claim entry fixed by the lock and the merchant's bill, appended the same whether recorded with the payer's release, which needs a bill the merchant's lock key signed, or, if the payer drove off, by a completion once the merchant's bill is sealed in its own shard, which records a bill only opened and checks it against the terms the payer's lock commits to, so a sealed bill is always one the terms allow; once both shards have closed with no bill sealed on the merchant's lock, the payer unwinds; a merchant that commits to a sync deadline in scheduled epochs delivers only if that deadline, counting the roll budget, falls by the expiry. With a dishonest payer or merchant: no evidence against an honest merchant, the merchant never receives more than the maximum, a capture charges the bill's quantity at the terms' price, no hold ends unwound while a bill that grounds a capture is sealed, an honest payer pays the bill it released unless it holds evidence against the merchant, a recorded claim is the entry the payer's lock key released unless the merchant's lock key signed two bills, so whatever was paid on from the release stays valid, an honest merchant is paid for what it delivered unless, not committed to a sync deadline, its shard closed without its bill (with that commitment, also under early epoch rolls within the budget, it is paid), and nothing is stuck; an honest payer pays only for what was delivered only while the merchant is honest, since the quantity delivered stays the merchant's claim |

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

# Some invariants restate a rule of the model rather than derive from it:
# in CoreSpend.tla, EntriesSignedBySelectedKey, KeysOnce, RecordedSafe, and
# NoStrandInteractive, which restates the interactive recipient's
# re-salting and assumes a payer can't pay an interactive ticket without
# its salt; in Expiry.tla, LeftoverForkIsDoubleSpend, NoFreeMoney,
# SchemaPayeeKeeps, HonestNoFork, NoLossBeforeRedeemEnd and StrandedHasExit,
# which follow from the move guards and the clock (SyncedPayeeSafe,
# RecoveryNeverDisplacesSynced and PayeeDisplacedOnlyByFault are derived);
# in Log.tla, SealedSound, HonestNoProof and PayeeHoldsProof, and
# NotLostAtAccept, which follows from the payee's check of the sealed head;
# in JointLock.tla, LockHolderCanSettle, which follows from the guards on
# releasing and recording (NoClaimWithoutRelease and HonestNotStuck are
# derived); in Hold.tla, MerchantBounded, which follows from paying bills
# from the locked tokens, PriceHonored, which restates the shards' checks of
# the bill against the terms, OneOutcome, which follows from the unwind's
# grounds, NotStuck, which follows from them and the merchant's shard's check
# (HoldMerchUnchecked shows it has content), and ClaimIsCompletion, which
# follows from the claim entry being fixed by the lock and the bill
# (HoldSeparate shows it has content); and in Restricted.tla all but
# RestrictedAccounted and FeeFloor.
# EarlierTransfersSafe has content only with multi-level trees
# (CoreSpendUpper) or in the HolderSelects variant.

# Check v2 ticket expiry, leftovers and recovery, on default-schema and schema
# tickets, with a holder that keeps its record, one that may lose its device,
# and a dishonest one; on schema tickets, with tokens tagged by a schema that
# doesn't allow recovery (Schema, with a dishonest holder whose own recovery
# wallet may move any such token, so only payees that sync are protected;
# SchemaLost, SchemaStranded, where a stranded token still leaves by the
# holder's own recovery wallet) and with untagged tokens, cash, that recover
# like any token (SchemaCash); with an earlier-expiring ticket in the tokens'
# history; with a token expiry that caps the soft-expiry deadline
# (TokenExpiry); with seen roots that lag an epoch, with the soft-expiry rule
# on every payee, or without it on the first payee but a longer SoftExpiry;
# with early epoch rolls, and with them offline views, newest epoch updates
# that lag the epoch (RollsView). Each runs one epoch past the end of the
# tokens' redemption period, the one deadline.
for c in "" Lost Dishonest Schema SchemaLost SchemaStranded SchemaCash Earlier TokenExpiry Stale StaleLonger Rolls RollsView; do
  java -jar tla2tools.jar -deadlock -config Expiry$c.cfg Expiry.tla
done
# Expected to fail:
#   ExpirySchemaBroken: NoFreeMoney (broken schema hardware)
#   ExpiryShortLost: SyncedPayeeSafe (without the soft-expiry rule on the
#     first payee, a SoftExpiry no longer than the sync deadline lets
#     recovery displace a payee who synced in time)
#   ExpiryLostFork: NoForkEver (recovery forks a token whose payee never synced)
#   ExpiryLateChain: RecoveryNeverDisplacesSynced (without the soft-expiry rule
#     on later payees, recovery beats a later payee in an offline chain that
#     synced in time)
#   ExpiryEarlierNoFirstRule: SyncedPayeeSafe (an earlier-expiring ticket in
#     the history brings the soft-expiry deadline forward, and a first payee
#     that doesn't apply the rule is displaced although it synced in time)
#   ExpiryStaleNoFirstRule: SyncedPayeeSafe (a payment made after expiry on
#     a stale seen root, to a first payee that doesn't apply the rule, is
#     displaced although it synced in time)
#   ExpiryBoundary: RecoveryNeverDisplacesSynced (payees accepting a
#     soft-expiry deadline equal to their sync deadline lose to recovery,
#     which opens at the deadline)
#   ExpirySchemaRecovery: SchemaPayeeKeeps (a schema that allows recovery of
#     the tokens it tags gives detection, not prevention)
#   ExpirySchemaOwnNym: SchemaPayeeKeeps (a shard accepts a recovery of a
#     token whose tag names a schema that forbids recovery from the holder's
#     own recovery nym, and can't tell whether it is stranded, so a dishonest
#     holder's own recovery wallet displaces a payee that didn't sync)
#   ExpiryTokenExpiryUncapped: RecoveryNeverDisplacesSynced (payees that test
#     only the soft-expiry deadline without the token expiry's cap accept a
#     token shortly before its token expiry, and recovery, which opens there,
#     displaces a payee that syncs as it committed)
#   ExpiryEarlyEnd: NoLossBeforeRedeemEnd (if the tokenmap stops recording
#     entries from a ticket's points before the tokens' redemption period
#     ends, a token the holder never paid out is lost before it)
#   ExpiryRollsUncounted: RecoveryNeverDisplacesSynced (early epoch rolls,
#     within the roll budget, that a payee doesn't count into its sync
#     deadline bring recovery forward before the payee can sync)
#   ExpiryRollsViewFromAccept: RecoveryNeverDisplacesSynced (a later payee
#     whose newest epoch update predates two early rolls reckons the epoch
#     from it by its own clock but counts the roll budget only from
#     acceptance, so it accepts, syncs as it committed, and loses to recovery)
for c in RollsUncounted RollsViewFromAccept SchemaBroken SchemaOwnNym TokenExpiryUncapped ShortLost LostFork LateChain EarlierNoFirstRule StaleNoFirstRule Boundary SchemaRecovery EarlyEnd; do
  java -jar tla2tools.jar -deadlock -config Expiry$c.cfg Expiry.tla
done

# Check v2 core transfers: honest holders; a dishonest default-schema holder
# (with and without the log); a dishonest default-schema payer facing an
# honest interactive recipient under a schema (Interactive); a dishonest
# holder of a schema ticket; broken schema hardware; splits; multi-level key
# trees (CoreSpendUpper and CoreSpendInteractive take under a minute each)
for c in "" Dishonest DishonestLog Interactive SchemaDishonest Broken Splits Upper; do
  java -jar tla2tools.jar -workers auto -deadlock -config CoreSpend$c.cfg CoreSpend.tla
done
# Expected to fail:
#   CoreSpendSanity: NoFork (a dishonest default-schema holder can double spend)
#   CoreSpendLaunder: RunFromAnyPoint (a run must start at a minted token or checkpoint)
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

# Check a v2 tokenmap shard: honest, and lying. Expected to fail:
#   LogBlindSeal: SealedSound (an epoch signer that seals without checking)
#   LogNoSealedCheck: NotLostAtAccept (a payee that doesn't check the sealed
#     head accepts an entry whose rival the sealed log already holds first)
for c in "" Lying BlindSeal NoSealedCheck; do
  java -jar tla2tools.jar -workers auto -deadlock -config Log$c.cfg Log.tla
done

# Check a v2 joint transfer by locks: honest parties; a dishonest party, who
# may lock a token it already spent; both dishonest; with early epoch rolls,
# and with them offline views, newest epoch updates that lag the epoch,
# with an expiry long enough that the onward payee accepts on an update from
# an earlier scheduled epoch
for c in "" Dishonest BothDishonest Rolls RollsView; do
  java -jar tla2tools.jar -deadlock -config JointLock$c.cfg JointLock.tla
done
# Expected to fail:
#   JointLockNoTimingRule: OnwardSafe (a payee that accepts a claimed token
#     whatever its sync deadline can't record before its shard closes, and the
#     agreement unwinds)
#   JointLockOwnGrounds: Fair (with a completion grounded by the requester's
#     own release, a party locks a token it already spent, releases it and
#     completes the other's token)
#   JointLockNoLockCheck: Fair (an honest party that releases against a lock
#     that isn't recorded loses its token if that lock is over a spent token)
#   JointLockRollsUncounted: OnwardSafe (early epoch rolls, within the roll
#     budget, that an onward payee doesn't count into its sync deadline bring
#     its shard's cut-off forward before it records, and the agreement unwinds)
#   JointLockNoStartEpoch: OnwardSafe (an onward payee that counts the budget
#     for Sync scheduled epochs, not the Sync + 1 its span touches, misses
#     the rolls left in the epoch it was paid in)
#   JointLockRollsViewFromAccept: OnwardSafe (an onward payee whose newest
#     epoch update predates early rolls reckons the epoch from it by its own
#     clock but counts the roll budget only from acceptance, and the rolls it
#     missed close its shard before it records)
for c in NoTimingRule OwnGrounds NoLockCheck RollsUncounted NoStartEpoch RollsViewFromAccept; do
  java -jar tla2tools.jar -deadlock -config JointLock$c.cfg JointLock.tla
done

# Check a v2 hold: both honest; a dishonest payer; a dishonest merchant on a
# default ticket, whose second bill is evidence; both dishonest; a dishonest
# merchant whose lock ticket is under a schema, so it signs one bill; a
# dishonest payer, with a merchant committed to a sync deadline and early
# epoch rolls
for c in "" DishonestPayer DishonestMerchant BothDishonest MerchSchema Rolls; do
  java -jar tla2tools.jar -deadlock -config Hold$c.cfg Hold.tla
done
# Expected to fail:
#   HoldUnchecked: PriceHonored (shards that don't check the bill against
#     the terms record and capture an overcharge: one unit billed at twice
#     the price)
#   HoldMerchUnchecked: NotStuck (if the merchant's shard records a bill
#     without checking it against the terms, an overpriced bill sealed there
#     grounds no capture and blocks the unwind, so the payer's tokens are
#     stuck)
#   HoldEarly: MerchantPaid (a payer that may unwind before the shards close
#     pumps and then takes its tokens back before the merchant records its
#     bill)
#   HoldSpendLocked: MerchantPaid (if payees accept a locked token, the payer
#     spends it elsewhere after pumping)
#   HoldUnbilled: MerchantPaid (if the payer's shard records a release that
#     carries no bill the merchant's lock key signed, the payer pumps and
#     releases nothing)
#   HoldRollsUncounted: MerchantPaid (early epoch rolls, within the roll
#     budget, that the merchant doesn't count into its sync deadline bring its
#     shard's cut-off forward before it records its bill, and a payer that
#     drove off takes its tokens back)
#   HoldSeparate: ClaimIsCompletion (if the payer's release and a completion
#     were separate successors of its lock, an honest merchant's capture of
#     the very bill the payer released would be another entry, displacing
#     whatever was paid on from the release)
#   HoldOvercharge: PaysForDelivered (a dishonest merchant bills more than it
#     delivered, within the maximum, and captures it: the quantity delivered
#     stays the merchant's claim)
for c in Unchecked MerchUnchecked Early SpendLocked Unbilled RollsUncounted Separate Overcharge; do
  java -jar tla2tools.jar -deadlock -config Hold$c.cfg Hold.tla
done

# Check v2 restricted tokens; RestrictedNoFee is expected to violate FeesPaid
java -jar tla2tools.jar -workers auto -deadlock -config Restricted.cfg Restricted.tla
java -jar tla2tools.jar -workers auto -deadlock -config RestrictedNoFee.cfg Restricted.tla
```

For faster checking with multiple cores:

```bash
java -jar tla2tools.jar -workers auto -config ForkDetection.cfg ForkDetection.tla
```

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
