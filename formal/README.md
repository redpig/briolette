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
| Expiry (v2) | `Expiry.tla` | the v2 core design (not yet in code) | Ticket expiry, leftovers and recovery: leftovers move under the same key as any payment, so a fork is a double spend by a dishonest holder; backup keys, at any time until the ticket closes, never move a token that was paid out; an honest holder never forks; a schema ticket with genuine hardware never has a token both paid out and moved by its holder, nor any payee displaced unless its schema allows recovery; with an earlier-expiring ticket in the history and seen roots that lag, a payee who synced in time, or a later payee in an offline chain, is never displaced by recovery, under the soft-expiry rule applied by every payee and refusing a deadline at or before the sync deadline; after close, tokens still on the ticket stay redeemable as dormant tokens until the end of their redemption period, by the holder, a recovery wallet or a late payee, so nothing is lost before it, and every displaced payee is displaced by a dishonest holder's double spend or by a recovery of an entry not synced in time; with early epoch rolls within a roll budget, which a payee counts into its sync deadline, a payee who syncs as it committed is still never displaced by recovery |
| Core transfers (v2) | `CoreSpend.tla` | the v2 core design (not yet in code) | Tokens with histories; each entry signed by the key its point selects, with one-level or multi-level key trees, on tickets under the default schema or a schema whose hardware signs each key once, and backup keys that move stranded points to the swapper: every fork is a key, or an upper key, signing twice, or a fork with a backup entry; no framing; nothing transferred under a transfer key that signed once, outside an exposed subtree, becomes forgeable, also by a backup key that signed twice, since a backup entry counts only with its stranded proof; supply conservation, also along the recorded history; schema tickets never forked on genuine hardware; a recorded entry never loses, and a run of schema hops from a minted token or checkpoint never loses |
| Restricted tokens (v2) | `Restricted.tla` | the v2 core design (not yet in code) | Any entry proposed, the verifier's rules applied: value conserved, restricted value only enters through the issuer's issuing tickets and leaves through its enrolled payees (RestrictedAccounted), and splitting before unencumbering never lowers the fee (FeeFloor); the other invariants restate the rules |
| Log shard (v2) | `Log.tla` | the v2 core design (not yet in code) | One tokenmap shard that may lie, with signed heads and an honest epoch signer: the sealed log holds one entry per point, an honest shard is never proven against and never displaces a payee that accepted, a payee that checks the sealed head never accepts an entry already lost in it, and every online payee a lying shard displaces holds proof from its own signed head |
| Joint transfer (v2) | `JointLock.tla` | the v2 core design (not yet in code) | An offline exchange between two parties by locks: each locks its token by a self-transfer under the agreement's tag, and releases by signing the claim of its token; a claim needs only its owner's release; voids are mutual; the arbiter completes for a party holding both locks and its release, unwinds on request after the appeal window, and follows any claim or void already recorded; an onward payee accepts a claimed token only if it syncs before the window ends. With dishonest parties and schema hardware: no evidence against an honest party, an honest party never loses its token while the other's returns, never stuck after the window, an onward payee keeps its token or holds evidence against its owner (and always keeps it on schema hardware), and no agreement ends half completed and half unwound without a lock key signing twice |
| Joint transfer appeal (v2) | `JointLockAppeal.tla` | the v2 core design (not yet in code) | The arbiters of a joint transfer by locks: the named swapper, and its parent at the next level up, which takes over when the child's ticket closes or the child hasn't settled within the appeal window; each settlement is recorded token by token, and an arbiter may stop between them. With shards refusing the child after the takeover and the parent following any recorded settlement, an agreement never ends half completed and half unwound, and the parent can always finish; with dishonest arbiters, a settlement is one tree under one signature, so settling the two tokens differently is evidence, and schema hardware refuses it |
| Hold (v2) | `Hold.tla` | the v2 core design (not yet in code) | A hold as a joint transfer against goods, as at a fuel pump: the payer locks the maximum on its own ticket under the merchant's terms; the merchant delivers and signs a bill; the payer releases the bill, or, if it drove off, the arbiter settles the merchant's bill at the terms' price after the expiry, with an appeal window only the merchant can use before the payer unwinds. With a dishonest payer or merchant, and schema hardware: no evidence against an honest party, the merchant never receives more than the maximum, a settlement charges the terms' price, an honest payer pays the bill it released unless it holds evidence against the merchant, an honest merchant is paid for what it delivered unless it let its window pass, and nobody honest is stuck |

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
# EntriesSignedBySelectedKey, KeysOnce, RecordedSafe; in Expiry.tla,
# LeftoverForkIsDoubleSpend, BackupNeverForks, NoFreeMoney, SchemaPayeeKeeps,
# HonestNoFork and NoLossBeforeRedeemEnd, which follow from the move guards
# and the clock (SyncedPayeeSafe, RecoveryNeverDisplacesSynced and
# PayeeDisplacedOnlyByFault are derived); in Log.tla,
# SealedSound, HonestNoProof and PayeeHoldsProof, and NotLostAtAccept, which
# follows from the payee's check of the sealed head; in JointLock.tla,
# HWOnce, which restates the hardware rule; in Hold.tla, MerchantBounded,
# which follows from paying bills from the locked tokens, and PriceHonored,
# which restates the arbiter's check; and in Restricted.tla all but
# RestrictedAccounted and FeeFloor. EarlierTransfersSafe has content only with multi-level trees
# (CoreSpendUpper), with backup keys (CoreSpendBackup) or in the
# HolderSelects variant.

# Check v2 ticket expiry, leftovers and recovery, on default-schema and schema
# tickets, with a holder that keeps its record, one that may lose its device,
# and a dishonest one; with an earlier-expiring ticket in the tokens'
# history; with seen roots that lag an epoch, with the soft-expiry rule on
# every payee, or without it on the first payee but a longer SoftExpiry.
# Each runs one epoch past close, in the redemption period of dormant tokens.
for c in "" Lost Dishonest Schema SchemaLost Earlier Stale StaleLonger Rolls; do
  java -jar tla2tools.jar -deadlock -config Expiry$c.cfg Expiry.tla
done
# Expected to fail:
#   ExpiryBackupUnchecked: NoFreeMoney (a schema ticket's backup keys moving
#     without a stranded proof move a token that was paid out)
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
#   ExpirySchemaRecovery: SchemaPayeeKeeps (a schema that allows recovery
#     gives detection, not prevention)
#   ExpiryNoDormant: NoLossBeforeRedeemEnd (without dormant redemption,
#     nothing moves after close, so a token the holder never paid out is
#     lost before the end of its redemption period)
#   ExpiryRollsUncounted: RecoveryNeverDisplacesSynced (early epoch rolls,
#     within the roll budget, that a payee doesn't count into its sync
#     deadline bring recovery forward before the payee can sync)
for c in RollsUncounted BackupUnchecked SchemaBroken ShortLost LostFork LateChain EarlierNoFirstRule StaleNoFirstRule Boundary SchemaRecovery NoDormant; do
  java -jar tla2tools.jar -deadlock -config Expiry$c.cfg Expiry.tla
done

# Check v2 core transfers: honest holders; a dishonest default-schema holder
# (with and without the log); a dishonest holder of a schema ticket; broken
# schema hardware; splits; multi-level key trees; backup keys with the
# stranded-proof rule
for c in "" Dishonest DishonestLog SchemaDishonest Broken Splits Upper Backup BackupSchema; do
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
#   CoreSpendBackupUnproven: EarlierTransfersSafe (without the stranded-proof
#     rule, a backup key that signed twice forks a point the holder paid out
#     under a transfer key that signed once)
#   CoreSpendBackupPicked: SchemaNoFork (if the holder picks the backup key,
#     schema hardware, which tracks keys only, lets it move one stranded
#     point twice under two backup keys)
for c in Sanity Launder HolderSelects Claim4 Unkeyed UpperLeaf BackupUnproven BackupPicked; do
  java -jar tla2tools.jar -workers auto -deadlock -config CoreSpend$c.cfg CoreSpend.tla
done

# Check a v2 tokenmap shard: honest, and lying (LogLying takes a few
# minutes). Expected to fail:
#   LogBlindSeal: SealedSound (an epoch signer that seals without checking)
#   LogNoSealedCheck: NotLostAtAccept (a payee that doesn't check the sealed
#     head accepts an entry whose rival the sealed log already holds first)
for c in "" Lying BlindSeal NoSealedCheck; do
  java -jar tla2tools.jar -workers auto -deadlock -config Log$c.cfg Log.tla
done

# Check a v2 joint transfer by locks: honest parties; a dishonest party; both
# dishonest; both dishonest on schema hardware
for c in "" Dishonest BothDishonest Schema; do
  java -jar tla2tools.jar -deadlock -config JointLock$c.cfg JointLock.tla
done
# Expected to fail:
#   JointLockNoTimingRule: OnwardSafe (a payee that accepts a claimed token
#     whatever its sync deadline is paid late, and the claimant unwinds the
#     agreement before the payee records)
#   JointLockNoFollow: Fair (an arbiter that ignores a recorded void completes
#     for a party that signed both a release and a void)
#   JointLockUnilateralVoid: Fair (one void signature returns a token, so a
#     party claims the other's token and voids its own alone)
for c in NoTimingRule NoFollow UnilateralVoid; do
  java -jar tla2tools.jar -deadlock -config JointLock$c.cfg JointLock.tla
done

# Check appeal up a level for a joint transfer by locks. Expected to fail:
#   JointLockAppealChildLate: OneDecision (shards that still accept the
#     child's settlements after the takeover record one token each way)
#   JointLockAppealNoFollow: OneDecision (a parent that ignores the child's
#     recorded settlement on one token unwinds the other)
#   JointLockAppealSplitTrees: OneDecision (an arbiter that signs each
#     token's settlement separately settles them differently, with no key
#     signing twice)
for c in "" Dishonest Schema ChildLate NoFollow SplitTrees; do
  java -jar tla2tools.jar -deadlock -config JointLockAppeal$c.cfg JointLockAppeal.tla
done

# Check a v2 hold: both honest; a dishonest payer; a dishonest merchant; both
# dishonest; a dishonest payer on schema hardware with a dishonest merchant
for c in "" DishonestPayer DishonestMerchant BothDishonest Schema; do
  java -jar tla2tools.jar -deadlock -config Hold$c.cfg Hold.tla
done
# Expected to fail:
#   HoldUnchecked: PriceHonored (an arbiter that doesn't check the bill's
#     unit price against the terms pays an overcharge)
#   HoldNoWindow: MerchantPaid (without the merchant's appeal window, a payer
#     that pumped unwinds right after the expiry and pays nothing)
#   HoldSpendLocked: MerchantPaid (if payees accept a locked token, the payer
#     spends it elsewhere after pumping, with no evidence)
for c in Unchecked NoWindow SpendLocked; do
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
