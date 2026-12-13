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
| Sweep (v2) | `Sweep.tla` | the v2 core design (not yet in code) | Ticket expiry, the post-spend sweep and recovery: a payee who syncs in time is never displaced; a sweep by a wallet with its record never forks, even against payees who never sync, and leaves all its entries in the log; every fork is a double spend or a recovery; a locked token on genuine hardware is forked only by recovery after Delta_lost |
| Core transfers (v2) | `CoreSpend.tla` | the v2 core design (not yet in code) | Tokens with histories; each entry signed by the key its point selects: every fork is one key signing twice, no framing, nothing transferred under a key that signed once becomes forgeable, supply conservation, locked tokens never forked on genuine hardware, a run of locked hops from a minted token or checkpoint never loses, and an honest holder can release every locked token it holds (with stateful keys recording points) |
| Restricted tokens (v2) | `Restricted.tla` | the v2 core design (not yet in code) | Any entry proposed, the verifier's rules applied: value conserved, restricted value only enters through the issuer's issuing tickets and leaves through its enrolled payees, each unencumbering pays the rate, rounded up, to that issuer's fee ticket, restricted tokens always go to tickets that can lock them |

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

# Check v2 ticket expiry, the post-spend sweep and recovery, with a holder
# that keeps its record, one that may lose its device, a dishonest one, and
# broken lock hardware. Expected to fail:
#   SweepShort: SyncedPayeeSafe (Delta equal to staleness plus sync)
#   SweepLostFork: NoForkEver (recovery forks a token whose payee never synced)
#   SweepLostWindow: NoLockedRecovery (a probe: recovery has a real window)
#   SweepNoSubmit: SpendsInLog (sweeping without first submitting its entries)
for c in "" Lost Dishonest Broken Short LostFork LostWindow NoSubmit; do
  java -jar tla2tools.jar -deadlock -config Sweep$c.cfg Sweep.tla
done

# Check v2 core transfers: honest holders; a holder who signs anything (with
# and without the log); broken lock hardware; splits
java -jar tla2tools.jar -workers auto -deadlock -config CoreSpend.cfg CoreSpend.tla
java -jar tla2tools.jar -workers auto -deadlock -config CoreSpendDishonest.cfg CoreSpend.tla
java -jar tla2tools.jar -workers auto -deadlock -config CoreSpendDishonestLog.cfg CoreSpend.tla
java -jar tla2tools.jar -workers auto -deadlock -config CoreSpendBroken.cfg CoreSpend.tla
java -jar tla2tools.jar -workers auto -deadlock -config CoreSpendSplits.cfg CoreSpend.tla
# Expected to fail:
#   CoreSpendSanity: NoFork (a dishonest holder can double spend)
#   CoreSpendLaunder: RunFromAnyLock (a run must start at a minted token or checkpoint)
#   CoreSpendHolderSelects: EarlierTransfersSafe (if the holder chose the key,
#     an exposed key would fork a token transferred under another key)
#   CoreSpendClaim4: ForgeOnlyForkedPoint (an exposed key also signs for the
#     holder's other points that select it)
#   CoreSpendIdentity: LockedReleasable (a stateful key that records token
#     identities can't release a token that comes back to its ticket)
#   CoreSpendUnkeyed: LockedNoFork (a transfer tree not keyed by token
#     identity holds two entries from one locked point under one endorsement)
for c in Sanity Launder HolderSelects Claim4 Identity Unkeyed; do
  java -jar tla2tools.jar -workers auto -deadlock -config CoreSpend$c.cfg CoreSpend.tla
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
