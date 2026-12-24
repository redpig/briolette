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
| Expiry (v2) | `Expiry.tla` | the v2 core design (not yet in code) | Claims 2, 5, 9 and 10, A6, and "How value leaves a ticket" on the page. Ticket expiry, leftovers and recovery, with one deadline, the end of the tokens' redemption period: leftovers move under the same key as any payment, so a fork is a double spend by a dishonest holder; a stranded token always has an exit, by the holder's own recovery wallet from its soft-expiry deadline whatever the ticket's schema, so an honest holder never forks; a ticket with a maximum per entry names a return destination; the signer of an exit, the holder for a leftover's entry to the swap service and a recovery wallet for a recovery entry, names where it is paid out, and the shard refuses an exit of such a ticket paid out anywhere but its return destination and holds it to no maximum, so every exit pays the return destination, whole, whoever signs and whatever it names, a token within the maximum included (ExitsToReturn), no payout is capped or split, a token above the maximum always has an exit (CappedHasExit), and no exit carries one anywhere but the return destination (MaxBounds), while a shard that didn't refuse lets a dishonest holder or a recovery wallet pay an exit out under a tag of its own, and a capped ticket that named no return destination would lose one or the other; a schema ticket with genuine hardware never has a token both paid out and moved by its holder under its transfer key; a schema's recovery rule governs only the tokens it tags and binds only the holder's other recovery wallets, so untagged tokens on a schema ticket, cash, recover like any token, and a token whose tag names a schema that forbids recovery leaves by recovery only from the holder's own recovery nym, whose wallet may move it whether or not it is stranded, for any holder, an honest member restored after a lost device included, so for such a token, as for cash, only payees that sync are protected; with an earlier-expiring ticket in the history, a token expiry that caps the soft-expiry deadline, and seen roots that lag, a payee who synced in time, or a later payee in an offline chain, is never displaced by recovery, under the soft-expiry rule applied by every payee to the capped deadline and refusing a deadline at or before its sync deadline, the expiry of the ticket it receives on; until the end of their redemption period, tokens left on an expired ticket stay movable to the swap service, by the holder, a recovery wallet (after a lost device, the holder's own recovery wallet moves every token, whatever its tags) or a late payee, so no token the holder or its recovery wallets can reach is lost before it, and every displaced payee is displaced by a dishonest holder's double spend or by a recovery of an entry whose payee didn't sync; epochs advance one at a time, at regular updates or rolled early, at most a roll budget between two regular updates, and no rule depends on which: a payee sees only its newest learned epoch, which may lag the network's, accepts an entry dated by a seen root up to an age limit older than that epoch, refuses a payment signed by a ticket that has expired by that epoch, and receives only in entries dated at least G epochs before its sync deadline: a payee that syncs by its sync deadline is never displaced by recovery, by the soft-expiry rule alone, whatever G (given that G covers the age limit and the lag, so no payee is paid past its deadline), and with G at least 2 * (RollBudget + 1) plus the age limit and the payee's lag, every payment leaves its payee at least one whole regular interval, two regular updates, before the epoch reaches that deadline, however the early rolls fall (HasInterval), which a margin one smaller, or a payee whose lag is one more than the margin leaves room for, loses |
| Core transfers (v2) | `CoreSpend.tla` | the v2 core design (not yet in code) | Claims 1 and 3 to 6 (EvidenceComplete, EarlierTransfersSafe, NoFraming, SupplyConserved), Claim 8 (RecordedSafe) and Claim 9 (RunSafe). Tokens with histories, each running from its minting; each entry signed by the key its point selects, with one-level or multi-level key trees, on tickets under the default schema or a schema whose hardware signs each key once: every fork is a key, or an upper key, signing twice; no framing; nothing transferred under a key that signed once, outside an exposed subtree, becomes forgeable; supply conservation, also along the recorded history; schema tickets never forked on genuine hardware; a recorded entry never loses, and a run of schema hops from its token's minting never loses (a swap payout is a fresh token, so it starts a run as a minted token does); an honest interactive recipient, which re-salts until its key is free, never holds a token stranded on a key it used, also when paid by a dishonest default-schema holder, assuming a payer can't pay an interactive ticket without the salt the recipient gives it (an unsolicited payment, which nothing in an entry rules out, may land on a used key) |
| Restricted tokens (v2) | `Restricted.tla` | the v2 core design (not yet in code) | Claim 6 and "Restricted tokens" on the page. Any entry proposed, the verifier's rules applied: value conserved, restricted value only enters through the issuer's issuing tickets (swap payouts, which aren't modelled, aside) and leaves through its enrolled payees (RestrictedAccounted), by an unencumbering split of fixed shape: a fee child paying the rate, rounded up, on the unencumbered child to the issuer's fee ticket, the unencumbered child, and at most one child left restricted, which pays nothing yet; unencumbering in stages, or splitting before unencumbering, never lowers the fee (FeeFloor, checked across two unencumberings that each free value in RestrictedStages); the other invariants restate the rules |
| Log shard (v2) | `Log.tla` | the v2 core design (not yet in code) | Claim 8 and A5, and "The tokenmap" on the page. One tokenmap shard that may lie, read by honest verifiers and auditors that compare its signed heads; wallets never see heads, and an online payee accepts on its verifier's report that its entry is recorded first from its point: the log as the auditors replayed it holds one entry per point, an honest shard (which records only the first entry from a point and never removes or reorders) is never proven against and never displaces a payee that accepted, a verifier, which keeps the newest head each shard showed it, that checks each head it is shown extends the one it holds never reports recorded an entry whose rival a head it was shown earlier has first, and every online payee a lying shard displaces, in a head another verifier or the auditors hold, has proof against the shard in its verifier's head and that one (PayeeHoldsProof, which holds of any two heads whatever the shard does: the proof is the two heads, held by two parties and found when they compare; the payee holds none of its own, and its protection rests on A5) |
| Joint transfer (v2) | `JointLock.tla` | the v2 core design (not yet in code) | "Joint transfers" and "How value leaves a ticket" on the page, and Claim 9's timeout. An offline exchange between two parties by locks, with no arbiter, each token in its own shard, which starts each epoch when the clerk's update reaches it, at most one behind the network: each party locks its token under the agreement's tag, which carries the commitment H(agreement ‖ side), the agreement having one salt, and its lock key signs only a release, the claim of its token; a lock is its party's commitment only if its tag and amount match the agreement, which a verifier shown the agreement checks, computing the commitment the counterparty's lock must carry, so a timeout's owner supplies nothing that picks that lock; a dishonest party may lock a token it already spent, or spend it elsewhere from the point its lock extends at any time that lock is unrecorded, or lock under a tag whose fields don't match the agreement, which the shard, recording a lock without the agreement, records, but which is no commitment and whose claim pays where its own tag says; a shard records locks until its cut-off, the epoch after the expiry starting there, by anyone holding the lock entry, which is all recording one needs, and an honest party records both locks it holds by the expiry; after the cut-off a lock is recorded only late, with its own timeout or with a completion to a releaser, never both, and a late lock is no commitment; a claim, the owner's release, is recorded once its own lock is recorded by its cut-off, and then until its claim close, a fixed number of epochs after the expiry, the same for both tokens, each shard counting by its own epochs, with no check of the counterparty's lock, unless a timeout's bar stands at its lock point, so in a mutual release each side records the release it received; a releaser whose counterparty didn't release shows the agreement, its released token, its claim recorded first from its own lock point, and the counterparty's lock, and the verifier, given a release that isn't recorded yet, first checks the releaser's own lock point, asking for a mark only for a releaser whose own lock is recorded by its cut-off, is its commitment and is not barred, and at whose shard the claim close hasn't passed; it then reads the counterparty token's shard and, unless that lock isn't the agreed one, is neither recorded nor still recordable, a spend being recorded from its point, or its token's claim close has passed there, makes three writes that nothing coordinates, any number of epoch updates arriving between the first two and each shard starting epochs on its own: a completion mark at the counterparty's lock point, a backend record keyed by that named point and the agreement's commitment and naming the releaser's lock point, which that shard writes only while nothing but the lock is recorded from the point and the token's claim close hasn't passed there, and which reserves the point, so that while it stands the shard refuses a spend signed from there; then the release in the releaser's token's shard, under the ordinary claim rule; then that lock, late if need be, and its completion to the releaser in the counterparty token's shard, until that token's claim close or, a mark written at its lock point, whenever it arrives until that token's redemption period ends, from which that token is worth nothing, an honest releaser having it made within one whole regular interval of its release being recorded, by whoever records it; a recovery that meets a mark is settled by the releaser's lock point, refused once the release is recorded there, proceeding once anything else is recorded there or the claim close has passed at the releaser's token's shard with no release recorded, and waiting until one or the other, at most the epoch that shard is behind, never for the releaser's token's own soft-expiry deadline; a dishonest party asks for marks too, at either lock point, with no release to follow, on the same conditions, so the party a mark is written for is held by its own recorded lock; a token times out only through its owner, online, showing the agreement, while no claim is recorded on the counterparty's lock, on no commitment recorded by the counterparty's shard's cut-off, a malformed lock counting as none, or its own lock missing its own cut-off, by an unsigned entry checked against those grounds, and the owner is paid fresh tokens of equal value; the timeout bars the counterparty's claim, in two writes: the verifier first writes a bar at the counterparty's lock point, keyed by that named point and the agreement's commitment and written whether or not a lock is recorded there yet, so it binds a lock recorded there later under that commitment, which that shard records only if no claim is recorded on that lock, the first write there winning, and the owner's shard then records the timeout with the bar as grounds, and a claim meeting a bar is refused unless a claim is recorded at the owner's lock point instead, which voids the bar; nothing goes back; an honest party releases once it holds both locks and has checked the counterparty's against the agreement, or, to guard itself and its onward payees against a lock over a spent token, once a verifier finds the counterparty's commitment recorded: offline, at the exchange, only while its own newest learned epoch is at least the tolerated lag before the expiry, and online also after the expiry, once a verifier finds both commitments recorded by the cut-off, until the claim close, while it has passed at neither token's shard, a release signed that way going to the verifier only, never to the counterparty; having released by the expiry it is with a verifier, whose first write is made within one whole regular interval of its release, and nothing holds the epoch after that first write until the release is recorded, nor for a party that releases online after the expiry; from a token's soft-expiry deadline until its redemption period ends, with no claim of it recorded, its owner's recovery wallet recovers it, from the lock point or the point before a lock never recorded, honest or not, lost or not, unless the recovery meets a mark; each lock is dated at least G epochs before the agreement's expiry, an honest party's by its own newest learned epoch, a dishonest party's up to an age limit older, the claim close falls after the expiry, each token's own soft-expiry deadline at or after the claim close, and its redemption period ends after that, nothing tying one token's deadline or redemption period to the other's, but the agreement is valid only if each redemption period ends at least a redemption margin after the claim close; an onward payee carries only its own token's lock, not its payer's, and accepts a claimed token only in an entry dated at least G epochs before its sync deadline, the expiry of the ticket it receives on, and only if the agreement's expiry falls after that deadline, and records that lock, and the claim with it, by that deadline; epochs advance one at a time, at regular updates or rolled early, at most a roll budget between two regular updates, and no rule depends on which; payees see only their newest learned epoch, which may lag, and accept seen roots up to an age limit older than it. With dishonest parties: an honest party never loses its token without the other's (Fair), whether or not it records the counterparty's lock by the expiry or the counterparty's lock is malformed, and loses only the exchange when it doesn't finish, its unclaimed token going back to its recovery wallet, except to a double spend when it hands its release to a counterparty whose lock, over a spent token, it hasn't seen recorded (NoDoubleSpendLoss holds when it waits), and never to one when its release is recorded through its own verifier, which asks for the mark only while no spend is recorded from the counterparty's named point, the mark reserving that point from then on (Fair); its release against a sound lock completes the exchange when it records both locks it holds by the expiry, and otherwise the counterparty may record its own lock late with its timeout, which bars the release and leaves the releaser its own token's timeout (ReleaseCompletes); no agreement ends half claimed and half timed out, and once either token is claimed neither can time out, and once either has timed out neither can be claimed (OneExit); an honest party's lock key never signs twice (LockKeyOnce, which has content only where a timeout is signed: JointLockSignedTimeout); an onward payee that syncs by its sync deadline is never displaced by a timeout or a recovery, by the timing rule alone, whatever G (given that G covers the age limit and the lag; a late payee may lose its token), and, the lock its claim rests on sound, has its claim recorded once both shards are past the cut-off; with G at least 2 * (RollBudget + 1) plus the age limit and the payee's lag every onward payment leaves at least one whole regular interval before its deadline (HasIntervalOnward), with 2 * (RollBudget + 1) plus the lag every honest party's lock does before the expiry (HasIntervalLock), with the claim close at least 2 * (RollBudget + 1) + 1 epochs after the expiry every honest release by the expiry does before the last epoch in which a claim surely records and a one-sided finish can surely begin, the one before the claim close (HasIntervalFinish, which leaves out a release made online after the expiry, whose party is with a verifier), and Fair needs that margin as much: one epoch less loses an honest releaser's token when the counterparty records the release it was handed, which no mark covers, and the claim close passes at its own token's shard before the releaser, at the end of its interval, completes it, that token going back by its owner's recovery; and with the claim close at least 2 * (RollBudget + 1) + 2 epochs after the expiry the cut-off does too, measured to the same epoch, so a party that learns only at the last cut-off that both commitments are recorded still has one whole regular interval to finish alone (HasIntervalCutOff): neither bound moves with the age limit or the lag, so a claim close G + 2 epochs after the expiry, the page's number, with the page's G, which adds the age limit and the lag to 2 * (RollBudget + 1), always gives both, and is exact where the age limit and the lag are none (JointLockPageClose takes it where they aren't); an honest party whose token went to the counterparty never ends with the counterparty's token unsettled past the end of its redemption period, worth nothing, which Fair doesn't tell from a token still to come (FairRedeemed), given that an honest party whose release is recorded has the completion under a mark made within one whole regular interval of that, whenever each redemption period ends at least 2 * (RollBudget + 1) + 1 epochs after the claim close, a bound the age limit and the lag don't move either, so the page's G + 1 always suffices and is exact where they are none (JointLockPageClose takes it where they aren't), and without that interval no margin suffices; the payee keeps its token when the lock its claim rests on is sound, as it is whenever a dishonest party's lock is relied on only by an honest party that saw it recorded, while a payee relying on a lock over a spent token holds a token that lost to the earlier entry, a double spend with evidence against the locker, as with any offline payment; an honest party whose claim is recorded, against a sound lock, can always complete; once both commitments are recorded by the cut-off both tokens are terminal, neither going to the swap service (Terminal), and an honest party finishes alone, releasing online whatever the expiry, until the claim close; nobody is stuck: once both shards are past the cut-off an honest party's unsettled token can time out, or it has the other token, or its verifier writes the mark or records its release, and completes, or, both commitments recorded, it releases online, or its recovery wallet recovers the token, at its soft-expiry deadline, or it waits for that recovery, in one of two cases: both commitments recorded, it hasn't finished by the claim close, so that its release doesn't record or no one-sided finish begins, and its token waits for its own soft-expiry deadline, as the counterparty's does for its own, each going back to its owner by its recovery, so that nobody loses a token by not finishing (ClosedBothRecover; JointLockReachBothRecovered reaches it); or its recovery meets a mark with nothing recorded at the releaser's lock point, and waits only until the claim close has passed at the releaser's shard (NotStuck, stated as exits the party can take while its token's redemption period lasts: both commitments recorded is no exit by itself; MarkDelayBounded), which is the epoch that shard is behind and no more, whatever the two soft-expiry deadlines and redemption periods are (MarkWaitIsLag), so no recovery still waits on a mark when its token's redemption period ends, however soon after its own deadline that is (MarkWithinRedemption, RecoveryOpenAtEnd), and once its own deadline has started and the claim close has passed at the other token's shard a marked token is recovered or completes to the releaser (MarkedHasExit); while a mark stands the party it was written for has its own commitment recorded and its token at that lock or released, and moves it only by its release or, the counterparty's lock not recorded by its cut-off, by a timeout, which voids the mark (MarkerHeld, MarkerMoves), also for an honest party that doesn't record its own lock by the expiry, whose lock times out late; and a locked token whose owner's wallet is lost, which can't time out, since a timeout needs its owner online, has an exit: it is claimed, or from its soft-expiry deadline, with no claim of it recorded, its owner's recovery wallet recovers it, from the lock point, or from the point before a lock never recorded, needing no agreement (LostOwnerHasExit; any owner's recovery wallet may recover its unclaimed token the same way; a recovery that meets a mark waits no later than the claim close passing at the releaser's shard, or, the release recorded, gives way to the completion), so an honest counterparty that finishes in time gets the lost owner's token (Fair), as does an onward payee (OnwardSafe), and a lost releaser whose backup holds the agreement, the locks and its release goes to a verifier before the claim close, which writes the mark, records its claim and completes the counterparty's token, whether or not it saw the counterparty's lock recorded (LostReleaserCompletes). A timeout grounded on its own shard's cut-off could meet a lock the other shard, an epoch behind, still records, so both locks are recorded by the cut-off and one token has timed out; a timeout that doesn't bar the counterparty's claim lets a party time out its own token and then take the other's, and so does a bar written only after the owner's shard records the timeout; a timeout signed by the lock key makes an honest party that released sign twice; without the late timeout, an honest party that doesn't record its own lock by the cut-off can be stuck; without recovery, a lost owner's token is stuck against a counterparty that never releases; a releaser that leaves its exchange unfinished past the claim close loses its token, the counterparty's going back to that counterparty's recovery wallet, and so does one that finishes within an interval of its release when the claim close falls one epoch after the expiry; a lost releaser whose backup doesn't hold its release depends on the counterparty recording that release, which it can delay until after recovering its own token; a verifier that counts any lock recorded under the agreement's commitment as a commitment, without checking its fields, lets a malformed lock's owner take the honest party's token while keeping its own; a verifier that takes the counterparty's commitment from the timeout's owner lets that owner misstate the ground, finding no lock where one is recorded, time its token out and still take the other's release; without the online release after the expiry, a counterparty that records its own lock in the last epoch before its shard's cut-off, never having handed it over, leaves an honest party that hasn't released with no exit until its token's soft-expiry deadline, both tokens terminal; an honest party that releases offline by the expiry in its own newest learned epoch, with no allowance for its lag, may release after the expiry and lose the exchange to the counterparty's late lock and timeout; and a one-sided finish with no completion mark, with the mark written after the release, with a recovery that ignores marks, or meets one only from a recorded lock, or with a mark that is void whenever no release is recorded yet, loses the releaser its token, its claim recorded and the counterparty's token recovered at its soft-expiry deadline before the completion, since that recovery may come between the verifier's writes; and a recovery that took any claim recorded at the releaser's lock point for the release would be refused for good by a malformed lock's claim there, where a mark is written for a releaser whose recorded lock is malformed; a mark that doesn't reserve its point loses a releaser that went to its own verifier its token, the counterparty spending its own from the named point between the verifier's release and its completion; a mark written for any releaser holds a lost owner's recovery for a party that never locked, or that spends its own token meanwhile, and one written for a releaser whose recorded lock is malformed for a party that claims its own token to itself; and with a mark void only from the releaser's token's own soft-expiry deadline, not from the claim close, a recovery waits for that deadline although no release records from the claim close on, and where the deadline falls in the epoch the marked token's redemption period ends, never opens; a completion under a mark that an honest releaser may leave unmade for any number of epoch updates after its release is recorded may miss the end of the counterparty token's redemption period, whatever the redemption margin, and so may one made within an interval of the release where a redemption period ends less than 2 * (RollBudget + 1) + 1 epochs after the claim close, the releaser's token gone for one worth nothing (JointLockSlowComplete; JointLockRedeemMargin, JointLockRedeemMarginLag and JointLockRedeemMarginRollBudget2, one epoch less; JointLockReachFinishShut, with no margin rule). JointLockSoftAFirst, JointLockSoftBFirst and their Lost variants give the two tokens soft-expiry deadlines two epochs apart, either one the earlier and at the claim close, the Gap configs one, three, six and seven epochs apart, with each token's redemption period ending 2 * (RollBudget + 1) + 1 epochs after the claim close or in the epoch after its own deadline, whichever is later, and JointLockSoftLater, JointLockLostSoftLater and the two ExposedSoftLater configs put both deadlines after the claim close, by two epochs, or by one and three |
| Hold (v2) | `Hold.tla` | the v2 core design (not yet in code) | "Holds" on the page. A hold as a joint transfer whose billing side, the merchant (any member), is a zero-value lock, as at a fuel pump, with no arbiter, each token in its own shard, with its own cut-off as in JointLock.tla: the payer locks the maximum under the merchant's terms, over one token or several, one lock each in its own token's shard, and a dishonest payer may lock a token it already spent elsewhere, whose lock never records; the merchant locks a zero-value split, delivers, offline only while its own newest learned epoch is at least the tolerated lag before the agreement's expiry, and its lock key signs the bill, its release, and at most one on schema hardware (two are evidence against the merchant on a default ticket); the bill is the merchant's commitment, listing what it takes from each lock point, zero included, for every payer lock under the agreement, recorded as the claim of the merchant's lock until the merchant's shard's cut-off, waiting for no payer lock, only after a verifier checks it against the terms the payer's locks commit to, so a recorded bill is always one the terms allow; a hold settles per lock: each payer lock has one successor besides a timeout, the claim entry fixed by the lock and the recorded bill, paying what the bill takes from it to the merchant and the rest to the remainder destination the lock names (a zero bill cancels), appended the same whether recorded with the payer's release or by a completion grounded on the recorded bill, and the payer's shard completes from it without checking it again; a claim records only under a recorded bill, on a lock recorded by its own shard's cut-off, and until its claim close, a fixed number of epochs after the expiry, each shard counting by its own epochs; from its token's soft-expiry deadline, which never falls before the claim close, with no claim recorded, the payer's recovery wallet recovers the token from the lock point, or the point before a lock never recorded; the verifier that records the bill records the completion of each payer lock already recorded, as writes of its own after the bill's, with nothing holding the epoch between them, so the payer's release and a completion are steps of their own in the passing configs (HoldOneStep takes the completions as one step with the bill), and a lock recorded after the bill is completed by a later request; a payer lock that missed its own cut-off has no completion, where a plain joint transfer's completion to a releaser records a lock late; a payer lock times out, to the swap service, which pays the payer fresh tokens, on either of two grounds: no bill recorded and the merchant's shard past its cut-off, or the lock not recorded by its own shard's cut-off, whether or not a bill is recorded, in which case it is recorded only together with its timeout; a timeout writes no bar, since a lock's claim and its timeout are decided in the lock's own shard, by whether it was recorded by its cut-off, and by whether a bill was recorded by the merchant's shard's cut-off, which never changes afterwards; nothing goes back; the agreement's expiry falls at least G epochs after each lock's date, an honest party's own newest learned epoch, itself lagging the network's, or a dishonest party's, up to an age limit older, and is the parties' own deadline for recording, by which a merchant records the payer's locks and its bill, and it has each recorded lock completed within one whole regular interval of the cut-off; the claim close falls the page's G + 2 epochs after the expiry, and the payer's tokens' soft-expiry deadline at or after it; a hold writes no completion mark, so a completion records only until its lock's claim close; epochs advance at regular updates or rolled early, at most a roll budget between two regular updates. With a dishonest payer or merchant: no evidence against an honest merchant, the merchant never receives more than the maximum, a capture charges the bill's quantity at the terms' price, and if the verifier skipped its check, the capture is grounded on a recorded bill the terms don't allow, which auditors replaying the log with the openings find (PriceAudited), no payer lock recorded by its cut-off goes to the swap service while a bill is recorded, and once any lock is claimed the only locks gone to the swap service are those that missed their own cut-off (OneOutcome), and a claim and a timeout of one lock are never both enabled (OneExit, checked against claims that can be recorded as steps of their own: HoldReachCapture, HoldReachRelease), an honest payer pays the bill it released unless it holds evidence against the merchant, a recorded claim is the entry the payer's lock key released unless the merchant's lock key signed two bills, so whatever was paid on from the release stays valid, an honest merchant that records by the expiry, and has each recorded lock completed within one whole regular interval of the cut-off, is paid, whatever G, the share its bill takes from every payer lock not over a spent token, and loses only the share of a lock over one (MerchantPaid, LosesOnlySpent; HoldReachSpentLock reaches that loss), given a claim close at least 2 * (RollBudget + 1) + 2 epochs after the expiry, which leaves that interval between the cut-off and the last epoch in which a completion surely records, the one before the claim close (HasIntervalCutOff; the bound is exact: HoldCutOffExact passes at it, and one epoch less fails it and loses the merchant a recorded lock's share to the payer's recovery, HoldCutOffMargin and HoldCutOffMarginUnpaid; it is the page's G + 2 where the age limit and the lag are none), where a bill that waited for every payer lock would lose it the whole bill to one such lock (HoldAllLocksGate), and one that doesn't record by the expiry loses a lock's share only by letting the merchant's shard's cut-off pass without its bill, the lock's own cut-off without the lock, or the lock's claim close without its completion (an onward payee of the release, and a fork of the merchant's zero-value token, aren't modelled), with G at least 2 * (RollBudget + 1) plus a party's lag every honest lock leaves at least one whole regular interval before the expiry, counted from its own lock (HasInterval), which leaves the merchant that interval with the payer's lock in hand only if it locks after the payer, as at tap 1 (the model doesn't enforce the order), and otherwise the page's single G, which adds the age limit, covers it, and with a margin one smaller, or a merchant whose lag is one more than it leaves room for, that interval is lost, and nothing is stuck: once the merchant's shard is past its cut-off, or a payer lock missed its own, each unsettled payer lock not over a spent token is captured, times out, or from its soft-expiry deadline is recovered, or, recorded under a recorded bill and not completed by its claim close, waits for that deadline and goes back to the payer (HoldSoftLaterUnsynced, with the deadline two epochs after the claim close; HoldReachClosedRecovered reaches that recovery; HoldReachLateLock reaches a late lock timing out under a recorded bill, and HoldTwoLocksDishonestPayer checks it against a dishonest payer and a merchant that may miss a cut-off; a late lock that timed out only while no bill is recorded would be left, under a recorded bill, with neither a claim nor a timeout: HoldLateLockStuck); a merchant that delivers by the expiry in its own newest learned epoch, with no allowance for its lag, delivers after its shard's cut-off and is left unpaid (HoldOwnView); and a verifier that records the bill and no completion leaves a merchant that captures later unpaid once it waits past the lock's claim close, the payer's recovery wallet recovering the token from its soft-expiry deadline (HoldBillAlone); an honest payer pays only for what was delivered only while the merchant is honest, since the quantity delivered stays the merchant's claim |
| Static pickup (v2) | `StaticPickup.tla` | the v2 core design (not yet in code) | "Static addresses: a one-sided hold" on the page, the tokenmap's static-payment checks, and Claim 2's static payment. A payment to a static address as a hold with one side, one token in its own shard, with its own cut-off as in Hold.tla: the payer locks the token to the address, under the paying wallet's rule (the latest expiry the margins allow: no later than the paying ticket's expiry or the token's expiry, G + 2 epochs before the soft-expiry deadline, the redemption period G + 1 epochs past the claim close), and posts it by its cut-off, the shard refusing at the lock a lock above the paying ticket's maximum per entry; the owner, or whoever holds the address key, picks it up by a signature over the lock point and a destination ticket, recorded only once the lock is and before the cut-off, the first pickup winning and its claim recorded in the same step, refused if the claim fails the checks of an entry to that ticket (the token's tags, the paying ticket's allowed destinations, a revoked ticket's date, and the maximum, which the lock already passed); with no pickup by the cut-off, or a lock that missed its own, the payer times out to the swap service, no timeout recording from a listed ticket or under a payout its policy refuses, and from the soft-expiry deadline the token goes back to the payer's side by recovery. Against a dishonest payer (an oversized lock, a shorter lock, a lock over a spent token, a second entry from the lock point, no post, an early timeout), a dishonest owner (two pickups, an accomplice's ticket, a pickup after its exclusion), a thief of the address key and onward payees online and offline: the payer gets the token back only with no pickup recorded, and never after one (PickupFinal); a pickup never meets a recordable timeout or recovery (OneExit); nobody strands the payer (NotStuck); the first pickup wins (FirstPickupWins); every recorded claim passes the checks (ClaimValid); an onward payee that checks online holds the recorded claim (OnwardOnlineSafe); the recorded lock is within the paying ticket's maximum per entry (LockWithinMax) and the margins (LockBounded), an honest payer's at the wallet rule's expiry (HonestLockMax); an owner that delivers only against a posted lock it can still pick up, checking only what depends on its destination, and picks up by its expiry, or only once its own pickup is recorded, is paid (OwnerPaid). Reached, as the page states: a thief holding the address key picks up a pending payment onto its own ticket, the owner's loss, an owner that delivers only once its own pickup is recorded never being short; an offline onward payee loses to a second pickup, with no evidence against any ticket, accepting a completion offline being the payee's own risk. Also reached: a payer's shorter lock times out before the wallet rule's lock would have; an excluded owner picks up onto another ticket |
| Phrase recovery (v2) | `PhraseRecovery.tla` | the v2 core design (not yet in code) | Claims 2, 5, 9 and 10, "Recovery after a lost device" and its seed-phrase and legal-identity bullets, "Tickets named by evidence", the Schemas recovery bullet and the tokenmap's recovery-entry checks on the page. A holder's tickets, each committing to recovery nyms (its own recovery wallet's, a seed phrase's, a named wallet's, a legal-identity nym from the opening of a private commitment), a token's tag naming a schema that forbids recovery, a capped ticket naming a return destination, a ticket on the clerk's list, and a ticket the holder takes after a legal-identity claim: from each token's soft-expiry deadline, a shard records one recovery entry from its point, from a listed ticket only from a recovery ticket the value clerk marked for a legal-identity claim, which it marks only on a request from the authority's legal-identity recovery wallet, a restricted token only by the holder's own recovery wallet, the phrase key or, from a listed ticket, a marked recovery, to a ticket its tag allows, a capped ticket's token only to its return destination, but for a marked recovery from a listed ticket, and the holder's own recovery wallet's and its phrase's recoveries paying the swap service under a payout tag naming a ticket of the holder's other wallet, so the value arrives there as a fresh token with a fresh soft-expiry deadline. The holder keeps its legal-identity opening offline with its seed phrase, the authority's recovery wallet holds tickets a restricted token's tags allow, and after a claim the holder re-commits for its later tickets. Against a phrase thief, which also holds the opening kept with the phrase, a dishonest named wallet, an authority without the holder's opening, a dishonest holder and payees that don't sync: no recovery displaces a payee that syncs (RecoveryNeverDisplacesSynced, as in Expiry.tla); one recovery entry from each point (OnePerPoint), and a token recovers once (RecoversOnce); a phrase thief gets one sweep and nothing the holder recovered (PhraseOneSweep); from a listed ticket only the authority's recovery moves tokens, whether a dishonest holder or a phrase thief brings the opening to the value clerk itself (ListedOnlyAuthority); the authority recovers nothing before the holder opens its commitment (AuthNeedsOpening), and nothing from a ticket the holder took after its claim (AuthOnlyClaimed); the schema rule and the return destination bind every recovery (SchemaRule, CappedToReturn); every token of a holder that lost its device has an exit until its redemption period ends, a restricted one through the phrase when the holder's TTC secret can't be restored (LostHasExit, Claim 9). Each of the page's rules is needed: landing the holder's recovery on its other wallet's ticket lets a phrase thief recover it again from there; a mark on any request lets a holder or a phrase thief recover its listed ticket's tokens itself; an opening kept only on the device, or an authority holding no ticket a restricted token's tag allows, leaves a listed ticket's token with no exit; and without re-commitment the authority recovers from tickets the holder takes after its claim |
| Group clearing (v2) | `GroupClear.tla` | the v2 core design (not yet in code) | "Group numbers on tickets", "The bitfield gossips as before", "The cascade" and "Bystanders by number" on the page. Group numbers have two levels: a vendor class's block (the coarse, public level a payee and the value clerk see) holds overlapping attribute sub-blocks the device registrar pins to device families (the fine, private level), with the operator's own ticket carrying a number outside every block. A wallet draws its tickets' numbers within its family's sub-block, falling back to the rest of its vendor block when its numbers are revoked. A plain fork revokes the offender's own numbers; a hardware failure revokes the offender's family's whole sub-block. Each revoked number's bit clears once the tickets carrying it have all expired, as v1's revocation record carries an expiration for each number; a payee refuses a payment from a ticket whose number's bit is set in its epoch update, and one signed by a ticket that has expired by its newest learned epoch: no payee that has learned an epoch at or after the revocation accepts a payment an offender's ticket signs, whatever its lag and however the payment is dated (NoRevokedSigner); a revocation reaches only the offender's family's sub-block (RevokedInSubBlock), never the operator's number outside every block (OperatorNeverRevoked); a payee refuses a bystander's payment for its number's bit only while one of the offender's tickets carrying that number is unexpired (NoBlockAfterOffender); the swap service records an entry from a ticket whose number is revoked only from a bystander whose clearance the clerk recorded, never from the offender's (SwapGate), and a bystander moves its token there while its number is revoked (reached). After any revocation, a plain fork or a hardware failure, every honest non-offender device still has an unrevoked number its credential authorizes to redraw from, with no challenge (AlwaysCanRedraw); confined to its sub-block, a non-offender of the broken family would have none. Without the expired-signer check, once a number's bit is clear, a payee accepts a payment an offender's ticket signs, dated by its expiry; with a bit set until every ticket carrying its number has expired, a bystander's ticket that expires after the offender's is refused for the rest of its life. A token whose history passed through a revoked number earlier is left to the payee's policy for offline hops, and isn't modelled |
| Rejoin (v2) | `Rejoin.tla` | the v2 core design (not yet in code) | "Group numbers on tickets", "The cascade", "Who can connect what", "Exclusion follows the device", "Every wallet has a registrar" and "Only a quarantined group's ticket requests carry a challenge" on the page, the answer to the clerk's challenge and the challenge at reissuance among the zero-knowledge statements, A8, A9, Flows, and the gap under What these sketches don't cover. Devices, each with one NAC secret and one class, in two lines of NAC groups, each a device registrar's groups in one class and its own device family (a hardware generation, its schema version), one registrar able to cease, a line's groups filling and living a fixed number of epochs; every challenge, and every closing of a ceased registrar's groups, published by an epoch update and dated by the epoch it starts; evidence of a fork by the offender or the accomplice, at any time, after an earlier rejoin included, one challenge for each evidenced batch, naming the evidenced ticket's TTC, the NAC group its access ticket names and the NAC secret behind it, which quarantines that group for the epoch its update starts if the group works and isn't quarantined, and otherwise nothing more, the group revoked at that epoch's end, or at once with no soft epoch (the operator's policy); a fork the clerk may judge a hardware failure of the forking ticket's device family, after which the clerk challenges that family's requests in that epoch, and a second double spend from the same family, by an offender other than the first, while its hardware is marked unendorsed, which revokes every group of the family at once, a NAC security class spanning several families and a failure in one leaving the others untouched, its devices coming back on the repairing update (which exists for one family only), the family's holders otherwise recovering their value through a recovery wallet or seed phrase; the clerk challenging every request on an access ticket naming a group in its quarantine epoch, the answer being the requesting TTC's own `nym_T`, which a member gives only to a proven challenge; access tickets requested ahead under a sealed leaf before its group's quarantine, and issued for a fresh leaf right after it is sealed; a device registrar challenging every reissuance, which a device takes only when its group is quarantined, revoked or closed or its lifetime has ended, at its own registrar while it exists, keyed on its record of the device's latest NAC, with every challenge dated no earlier than the epoch that NAC's leaf was sealed in, on any group, and, once that registrar has ceased and its groups are closed, at another registrar of its class, over the same secret, showing its latest leaf and asked the same; a fresh NAC working from the next epoch, when its leaf is sealed, always in a group of the device's class, and an earlier one while its group works; an adversary that forks, withholds or delays any step, asks for its next NAC early showing any leaf it holds, asks for a second TTC, uses access tickets issued ahead and relays answers, and a dishonest clerk that names an honest member's ticket in an unproven challenge. Under the draft's rules (Rejoin, RejoinLines, RejoinFill, RejoinLifetime, RejoinCease, RejoinNoSoftEpoch with no soft epoch, and RejoinFamilyScope with both lines in one class as two device families, and RejoinAuditOnly with the member-check off but the pseudonym opening audited against its fork) nothing fails: once its fork is evidenced, every NAC group the offender holds a NAC in that still works, outside the gap, is one whose requests the clerk challenges with it in the current epoch (OffenderExcluded), it gets no tickets after the challenge outside the gap (OffenderNoTickets), and it takes no NAC at any registrar, its own or, after its own has ceased, another, so the gap the page states, a NAC it held in any other group than the challenged one (after a hardware failure, outside its device family in the failure's epoch), ends at its next reissuance, when that group is quarantined, revoked or closed or its lifetime ends (GapBounded); an honest member that must take its next NAC can, at its own registrar or, once that has ceased, at another of its class, unless its device family's groups were all revoked with no update or no registrar is left for its class (HonestCanRejoin), the clerk never refuses it (HonestNeverRefused), it gets tickets in its group's quarantine epoch on the access tickets it holds for it (HonestServedInQuarantine, with a soft epoch), it holds an access ticket in the epoch its fresh leaf is sealed at (HonestServedAfterRejoin), and no device registrar asks it a challenge twice, at a reissuance or a registration (AskedOnce); one TTC per NAC secret (OneTTCPerSecret); no device holds two working NACs (OneWorkingNAC), and every NAC is in a group of its device's class (NACInClass); the clerk asks a challenge only in the epoch of its publication (ClerkAsksInQuarantineEpoch); after a hardware failure and a second double spend by another offender of the same device family, no device of that family holds a working NAC sealed before the second one (FamilyFixed), a device family's groups are all revoked only then (FamilyRevokedOnTwoOffenders), and a failure in one family never revokes another family of the same class (FailureStaysInFamily). No device is identified as an offender without a logged, fork-backed challenge: Decision 117 records the NAC clerk's pseudonym hand-off in the log bound to its fork, so an auditor rejects any identification not backed by a logged fork, a second gate independent of the member's proof-check (IdentifiedByLoggedFork, which RejoinAuditOnly holds with the member-check off but the opening audited, and RejoinUnproven fails with neither gate). A clerk that asks nothing, or after a hardware failure only the quarantined group's requests and not the device family's, a second double spend that revokes only its own group, a hardware failure and its escalation reaching the whole NAC security class rather than the device family, the escalation firing on the first offender's own refork, a device registrar that asks only the challenges on the device's current group, or counts them from the epoch before the device's leaf was sealed, or only after it, a next NAC at any time, another registrar taking a device while its own exists, a registrar keying its rules on the leaf a device shows, a ceased registrar's groups left open, a registration at another registrar that asks only the challenges dated within one NAC lifetime, an unproven answer, a second TTC for one secret, an access ticket issued ahead taken once its group is revoked or closed, a fresh NAC working at once, no access ticket for the epoch a fresh leaf is sealed at, and a member answering an unproven challenge each lose one of these; a revocation at once, with no soft epoch, leaves an honest member of the quarantined group with no tickets for the rest of the epoch (RejoinAtOnce). Reached: an offender that moved on to a later group of its line getting tickets in the gap, and the gap's NAC group reaching the end of its lifetime; an honest member whose device family's groups were all revoked with no update, which recovers its value through a recovery wallet or seed phrase, and one whose registrar ceased with no other registrar for its class |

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
# follow from the move guards and the epoch, CappedHasExit, which follows
# from an exit paid out to the return destination being held to no maximum
# (ExpiryNoReturn shows it has content), MaxBounds and ExitsToReturn, which
# follow from the shard refusing an exit of a ticket that names a return
# destination paid out anywhere else, whatever destination its signer
# names (ExpiryReturnUnenforced, without the refusal, fails both, and
# ExpiryNoReturnUncapped fails MaxBounds), and SyncedPayeeSafe,
# RecoveryNeverDisplacesSynced, PayeeDisplacedOnlyByFault and
# SchemaPayeeKeeps, which follow from the soft-expiry rule and recovery
# opening at the soft-expiry deadline, given that a payee that syncs records
# by its sync deadline (Overdue), and don't depend on the receiving margin;
# in Log.tla, AuditedSound, which restates the auditors' check,
# HonestNoProof, PayeeHoldsProof, which holds of any two heads whatever the
# shard does, and NotLostAtAccept, which follows from the verifier's check
# that each head it is shown extends the one it holds; in JointLock.tla,
# OneExit and OneOutcome, which follow from the timeout needing no claim
# recorded on the counterparty's lock and barring the counterparty's claim
# by a bar written first, only while no claim is recorded on that lock, at
# the counterparty's named point for the agreement's commitment whether or
# not a lock is recorded there yet (JointLockNoBar, with no bar, and JointLockBarAfter, with the bar written
# after the timeout, show OneExit and Fair have content), NoDoubleSpendLoss,
# which follows from the release's lock check (JointLockClaimEarly shows it
# has content), LockKeyOnce, which restates the timeout being unsigned
# (JointLockSignedTimeout shows it has content), LockHolderCanSettle and
# CanComplete, which follow from the guards on releasing and recording and
# the completion recording a late lock (JointLockReachLateRelease reaches an
# honest party releasing online after the expiry, JointLockReachSlowRelease
# a verifier recording a release once the counterparty token's claim close
# has passed at its shard, the mark written before it, and
# JointLockReachSlowFinish a completion recorded under its mark at least
# two epoch updates after the claim close), Terminal, which follows from the
# timeout's grounds (JointLockOneCutOff shows it has content, and
# JointLockOwnerSalt, which lists only Fair, fails it too when it is
# listed),
# LostOwnerHasExit, which restates the owner's recovery
# (JointLockLostNoRecovery shows it has content), LostReleaserCompletes,
# which restates the backup's completion, the backup holding the
# counterparty's lock entry (JointLockLostNoCheck reaches a lost releaser
# completing a lock it never saw recorded), HasIntervalFinish, which
# derives from the claim close's margin after the expiry
# and the release's timing rule (JointLockSoftMargin shows it has content),
# HasIntervalCutOff, which derives from that margin alone
# (JointLockCutOffMargin shows it has content), MarkDelayBounded,
# MarkedHasExit and ClosedBothRecover, which follow from the mark's void
# rule, read against the releaser's lock point and the claim close at its
# shard (JointLockMarkAnyClaim shows it has content, JointLockReachMarkWait
# reaches a recovery waiting on a mark, and JointLockReachBothRecovered
# both tokens recovered by their owners with both commitments recorded),
# MarkSettles, an action property, which follows from a release recording
# only until the claim close at its own token's shard and a completion only
# on a recorded release (JointLockMarkUnsettled fails it),
# MarkWaitIsLag, MarkWithinRedemption and RecoveryOpenAtEnd, which follow
# from the void rule reading the claim close, which never falls after a
# soft-expiry deadline, the shards being at most an epoch apart, whatever
# the two tokens' deadlines and redemption periods
# (JointLockMarkSoftVoid, with a mark void only from the releaser's
# token's own deadline, shows they have content, on the constants
# JointLockRedeemEarly passes with, and JointLockReachRedeemEdge reaches a
# recovery still waiting in the last epoch before its token's redemption
# period ends), NeverRedeemedCompletion, an action property, which
# restates the completion's rule, MarkerHeld and MarkerMoves, the second an action
# property, which restate the verifier's check of the releaser's own lock
# point before it asks for a mark (JointLockMarkAnyAsker,
# JointLockMarkAnyAskerSpends and JointLockMarkAskerRecorded show they
# have content, and JointLockReachMarkerTimeout reaches the timeout
# MarkerMoves allows),
# OnwardSafe, OnwardRecordable and
# OnwardKeeps, which follow from the payee's timing rule and the release's
# lock check, given that the payee records its token's lock and the claim
# by its sync deadline (Overdue), with no lock of its payer's token, and don't depend on the margin, and
# ReleaseCompletes, given that an honest party records both locks it holds
# by the expiry (JointLockExposed shows it has content) and releases
# offline only while its newest learned epoch is at least its lag before
# the expiry (JointLockOwnView shows that has content) (NoClaimWithoutRelease
# and NotStuck are derived, NotStuck from the late timeout or given that an
# honest party records its own lock by the expiry: JointLockLateLock, with
# neither, shows it has content, and JointLockLateTimeout holds it with the
# late timeout alone; and from an honest party releasing online after the
# expiry once both commitments are recorded: NotStuck counts only exits
# the party can take, and JointLockNoLateRelease, without that release,
# fails it; Fair, given that an honest party that released by the expiry
# has its verifier's first write made within one whole regular interval
# of its release, the clock held at the second regular update after the
# release until that verifier has made the first write of a one-sided
# finish or, its release recorded by the counterparty, the completion,
# and not at the claim close, so Fair rests on the claim close's
# margin after the expiry (JointLockSoftEarly, with the claim close one epoch after the
# expiry, fails it, and so does one below HasIntervalFinish's bound, the
# constants of JointLockSoftMargin), and on the completion mark, written
# before the release is recorded and binding the counterparty token's
# recovery to the releaser's lock point: nothing holds the clock between a
# verifier's first write and the release, nor for a party that released
# online after the expiry until its release is recorded, and Fair doesn't
# rest on the clock being held between the release and the completion
# (JointLockNoMark, with no mark, JointLockMarkAfter, with the mark
# written after the release, JointLockMarkIgnored, with a recovery that
# ignores marks, JointLockMarkLockPoint, with a recovery that meets a mark
# only from a recorded lock, and JointLockMarkUnsettled, with a mark void
# whenever no release is recorded yet, each fail it), and on the mark
# reserving its point against a spend signed from there
# (JointLockMarkUnreserved fails it, and JointLockReachSpentRefused
# reaches a spend recorded before the mark is asked for, after which the
# verifier refuses and records no release), given
# that a lost releaser's verifier, given its backup, makes that first
# write before the claim close, the clock held at the
# epoch before it,
# and that its backup
# holds its release (JointLockLostLate and JointLockLostNoBackup show these
# have content), and on a verifier finding the counterparty's lock by the
# commitment it computes from the agreement and checking that lock's
# fields (JointLockOwnerSalt and JointLockMalformedCommits show these have
# content); and FairRedeemed, given that an honest party whose release is
# recorded, by whoever records it, has the completion under a mark at the
# counterparty's lock point made within one whole regular interval of
# that, the clock held at the second regular update after the release is
# recorded until the completion is made (JointLockSlowComplete, without
# that, fails it with each redemption period ending G + 4 epochs after the
# claim close, three more than the page's margin: with nothing holding the
# clock between the release and the completion, no margin suffices), and
# on each token's redemption period ending at least 2 * (RollBudget + 1) + 1
# epochs after the claim close, the exact bound, which the age limit and
# the lag don't move (JointLockRedeemMargin, JointLockRedeemMarginLag and
# JointLockRedeemMarginRollBudget2, one epoch less, fail it, and so does
# JointLockReachFinishShut, with no margin rule), and, as Fair does, on the
# claim close's margin after the expiry (it fails with Fair on the
# constants of JointLockSoftMargin, the counterparty leaving its own token
# unrecovered)); in Hold.tla, MerchantBounded, which follows from paying
# bills from the locked tokens, PriceHonored, which restates the verifier's
# check of the bill against the terms when it records it (HoldMerchUnchecked
# shows it has content), PriceAudited, which follows from a completion being
# grounded on the recorded bill, OneOutcome and OneExit, which follow from
# the claim's and the timeout's grounds: a claim needs the bill recorded
# and its lock recorded by the lock's own cut-off, and a timeout needs
# either no bill recorded by the merchant's shard's cut-off or the lock
# missing its own, so a hold's timeout writes no bar (HoldClaimEarly shows
# OneExit has content, and HoldReachCapture and HoldReachRelease that a
# completion is enabled, and the payer's release recorded, as a step of
# its own, so it isn't checked against claims that never arise),
# NotStuck, which follows from them, a lock that missed its own cut-off
# timing out whether or not a bill is recorded (HoldLateLockStuck shows
# that has content), ClaimIsCompletion, which follows from the claim entry
# being fixed by the lock and the bill (HoldSeparate shows it has content),
# CanCapture, which restates the guards on recording and completing, and
# MerchantPaid and LosesOnlySpent, whose MerchSyncs case follows from each
# shard's cut-off coming only after the expiry, from the bill waiting for
# no payer lock (HoldAllLocksGate shows that has content), and from each
# recorded lock's completion from the bill, given that the
# merchant delivers only while its newest learned epoch is at least its
# lag before the expiry (HoldOwnView shows the allowance has content),
# records the payer's locks and its bill by the expiry, the clock held
# there, and has each recorded lock completed within one whole regular
# interval of the cut-off, the clock held at the second regular update
# after the epoch after the expiry started and not at the claim close,
# which is all the two assume of the completions, so they rest on the
# claim close's margin after the expiry (HoldCutOffMarginUnpaid, one epoch
# below 2 * (RollBudget + 1) + 2, fails MerchantPaid): between the bill
# and a completion nothing else holds the epoch, and a recorded lock can't
# time out, nor be recovered before its token's soft-expiry deadline,
# which never falls before the claim close (Overdue; HoldBillAlone,
# with a verifier that completes nothing and a merchant that captures at
# any time, shows the completions have content), and HasIntervalCutOff,
# which derives from that margin alone (HoldCutOffMargin shows it has
# content); in
# Restricted.tla all but RestrictedAccounted and FeeFloor; in
# GroupClear.tla, NoRevokedSigner, which follows from the bit and the
# expired-signer check (GroupClearNoCheck shows the check has content),
# OperatorNeverRevoked and RevokedInSubBlock, which restate the sub-block a
# revocation reaches within the vendor block and the operator's numbers
# outside it, NoBlockAfterOffender, which restates the clearing rule
# (GroupClearOldRule fails it), SwapGate, which restates the swap service's
# check and the offender making no ticket request, and AlwaysCanRedraw, which
# restates the vendor-block fallback a redrawing device has (GroupClearConfined,
# confined to its sub-block, fails it after a hardware failure); and
# in Rejoin.tla, OneTTCPerSecret, which restates the TTC registrar's rule
# (RejoinTwoTTCs shows it has content, failing OffenderNoTickets),
# NACInClass, which restates a registrar issuing only into the device's
# class, HonestNeverRefused, which follows from an answer being the
# requesting TTC's own nym_T, an honest member never forking and answering
# only proven challenges (RejoinUnproven shows the check has content),
# AskedOnce, which follows from challenges being published only by epoch
# updates and every registrar, at a reissuance or a registration, counting
# from the epoch the device's latest leaf was sealed in (RejoinSinceIssued,
# counting from the epoch before, fails it), ClerkAsksInQuarantineEpoch,
# which follows from the clerk asking only in a challenge's epoch,
# HonestServedInQuarantine, which with a soft epoch follows from a
# quarantined group working for the rest of its epoch (RejoinAtOnce, with
# none, fails it), HonestServedAfterRejoin, which restates the access
# tickets issued right after a leaf is sealed (RejoinAccessLate fails it
# without them), FamilyRevokedOnTwoOffenders, which restates that the
# escalation needs a second double spend by an offender other than the
# first failure's (RejoinRefork, the first offender's own refork, and
# RejoinOtherFamily, a fork from another device family of the class, each
# fail it), FailureStaysInFamily, which restates a hardware failure
# reaching only the device family (RejoinClassScope, reaching the whole
# class, fails it), and HonestCanRejoin, which follows from the guards
# (RejoinUnrepaired and RejoinOrphaned reach its exceptions).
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
# HasIntervalOnward, JointLockLockMargin HasIntervalLock,
# JointLockSoftMargin HasIntervalFinish and JointLockCutOffMargin
# HasIntervalCutOff), and every other invariant its
# passing configs check holds with their constants, except in
# JointLockSoftMargin, where Fair fails too: an honest party's
# verifier makes its first write within an interval of its release, so the finishing
# margin is Fair's as well as HasIntervalFinish's; a releaser whose
# interval ends after the claim close has passed at the counterparty
# token's shard is refused by its verifier and waits for its recovery,
# which NotStuck counts as waiting.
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
# (TokenExpiry); with a token above the ticket's maximum per entry beside
# one within it, on a ticket that names a return destination: the signer of
# a leftover entry to the swap service or of a recovery entry names where
# it is paid out, a holder with its record naming the return destination
# and a dishonest holder or a recovery wallet after a loss anything, and
# the shard refuses any place but the return destination and holds the
# exit to no maximum, so each token moves whole, paid out there, whoever
# signs (Big, ReturnDest and ReturnEnforced, in Expiry, where the stranded
# token is the one above the maximum, and in Lost and Dishonest, where the
# other is; the other configs have a ticket with no maximum and no return
# destination, whose exits pay under their own payout tags); with seen roots up to an epoch older than the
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
#   ExpiryNoReturn: CappedHasExit (Expiry with a ticket that has a maximum
#     per entry and names no return destination, so its exits pay where
#     their signer chose and the maximum caps them: after expiry, a token
#     above it can't move as a leftover, and a stranded one can't be
#     recovered; NoLossBeforeRedeemEnd fails with it)
#   ExpiryNoReturnUncapped: MaxBounds (the same ticket with exits the
#     maximum doesn't cap: a leftover entry carries a token above the
#     maximum to the swap service, paid out under a payout tag its signer
#     chose, so an exit gets around the maximum)
#   ExpiryReturnUnenforced: ExitsToReturn (ExpiryDishonest with a shard
#     that records an exit of a ticket that names a return destination
#     wherever its signer had it paid out: after expiry the holder moves a
#     leftover to the swap service paid out under a payout tag of its own
#     choosing, and a recovery wallet does the same from the soft-expiry
#     deadline; MaxBounds fails with it, the token above the maximum
#     leaving the same way, and with a maximum on exits paid out anywhere
#     else only the token within it does)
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
for c in SchemaBroken SchemaOwnNym TokenExpiryUncapped ShortLost LostFork LateChain EarlierNoFirstRule StaleNoFirstRule Boundary EarlyEnd NoReturn NoReturnUncapped ReturnUnenforced SmallMargin RollBudget2Small LaggingPayee; do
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
# may lock a token it already spent, or spend it elsewhere from the point
# its lock extends at any time that lock is unrecorded; both dishonest; a dishonest party with a
# longer agreement and onward payees whose receiving tickets expire up to
# six epochs after they are paid (Long); honest parties that release once
# they hold both locks, before the other's lock is recorded, against a
# dishonest party (NoLockCheck); the same with seen roots up to an epoch
# older than the checker's newest learned epoch (Rolls), with newest
# learned epochs up to one behind the network's and a margin one larger
# (LagMargin), and with two early rolls at most between two regular updates
# (RollBudget2); an honest party that may lose its wallet, against a
# dishonest party (Lost), the same with honest parties that release once
# they hold both locks (LostNoCheck), and against an honest one
# (LostHonest); honest parties that may leave their own lock unrecorded
# past the cut-off, against a dishonest party (LateTimeout); honest parties
# that release once they hold both locks and may leave the counterparty's
# lock unrecorded past the cut-off, against a dishonest party, checking
# Fair and the rest but not ReleaseCompletes (ExposedFair), and the same
# with their own lock too (ExposedLate: a releaser that can't sync in time
# records neither lock, and the bar, written at the counterparty's named
# point whether or not a lock is recorded there yet, binds the releaser's
# lock recorded there later); and a dishonest party that may lock under a
# tag whose fields don't match the agreement, against honest parties that
# release once they hold both locks (Malformed). The others have honest
# parties release,
# and pay on, only once the other's lock is recorded (CheckLock), which
# keeps them from losing their token to a lock over a spent token
# (NoDoubleSpendLoss) and an onward payee's token from resting on one
# (OnwardKeeps); a release before then costs the releaser its token only
# when the other's lock is over a spent token, a double spend with evidence
# against the locker, since its claim records on its own lock alone. The
# agreement has one salt, and each lock's tag carries the commitment
# H(agreement ‖ side): a verifier shown the agreement computes the
# commitment the counterparty's lock must carry and checks its fields, so
# a lock is a commitment only if it matches the agreement, and a malformed
# lock, which its shard records, as it records any lock without the
# agreement, counts as none, while its claim pays where its own tag says;
# an honest party releases against a lock it holds only once it has
# checked it against the agreement. Lock identity is otherwise given by
# construction (each token has one lock point, and lockRec says whether
# its lock is recorded), which is faithful once commitments are
# H(agreement ‖ side), since then the agreement alone determines which
# lock at the named point is the counterparty's and the timeout's owner
# supplies nothing that could pick another; JointLockOwnerSalt shows what
# letting the owner name it costs. Each
# lock is recorded until its shard's cut-off, the epoch after the expiry
# starting there, by anyone holding the lock entry; an honest party records
# both locks it holds by the expiry. It releases offline, at the exchange,
# only while its own newest learned epoch is at least its lag, PayeeLag,
# before the expiry, the test a wallet can make without the network's
# epoch; and online, once a verifier finds both commitments recorded by
# the cut-off, whatever the expiry, until the claim close, while it has
# passed at neither token's shard; a release signed that way goes to
# the verifier only, never to the counterparty. After the cut-off a lock is
# recorded only late, with its own timeout or with a completion to a
# releaser, and a late lock is no commitment. A claim, the owner's release,
# is recorded once its own lock is recorded by its cut-off, and then until
# its claim close (ClaimClose, one epoch number for both tokens, each
# shard counting by its own epochs), unless a timeout's bar
# stands at its lock point; a completion, the same entry, is recorded
# until that claim close, or with a completion mark at its lock point
# whenever it arrives until the token's redemption period ends, when the
# releaser shows the agreement, its own claim
# recorded first, from its own lock point, and the counterparty's lock,
# which the verifier records with it, late if need be; a timeout, an
# unsigned entry to the swap service the owner presents, online, with the
# agreement, has as grounds no claim recorded on the counterparty's lock
# and either the counterparty's shard past the cut-off with no lock
# recorded there, or the token's own shard past it with its lock
# unrecorded. It takes two writes: on those grounds the verifier first
# writes a bar at the counterparty's lock point, which that shard records
# only if no claim is recorded on that lock, the first write there winning,
# and then, with the bar as grounds, the owner's shard records the timeout,
# if nothing is recorded from the owner's lock point yet. The bar is keyed
# by the counterparty's named point and the agreement's commitment, and is
# written whether or not a lock is recorded there yet, so it also binds a
# lock recorded there later under that commitment: a timeout on the
# owner's own late lock, while the counterparty's shard is still before its
# cut-off, can't leave a lock recorded there afterwards unbarred. A claim meeting a
# bar is refused while no claim is recorded at the owner's lock point, and
# the bar is void once one is, the timeout having lost its race; the
# configs reach a pending bar with the owner's claim still recordable, and
# (BothDishonest, LateTimeout) a bar voided that way. An honest party that released records its own
# release only to finish the exchange, through a verifier. Given a release
# for a one-sided finish, the verifier first checks the releaser's own
# lock point: it asks for a mark only for a releaser whose own lock is
# recorded by its cut-off, is its commitment under the agreement and is
# not barred, and at whose shard the claim close hasn't passed
# (a mark asked for after it would be void at once), recording that lock
# first if it is still recordable. It then reads the counterparty token's
# shard and refuses unless the counterparty's lock is the agreed one,
# recorded or still recordable as the first entry from its point, no
# spend being recorded there, and that
# token's claim close hasn't passed there; it then makes three
# writes, steps of their own that nothing coordinates, with any number of
# epoch updates between them and each shard starting each epoch on its
# own: the completion mark at the counterparty's lock point, which that
# shard writes only while nothing but the lock is recorded from the point
# and the token's claim close hasn't passed there; the release
# in the releaser's token's shard, under the ordinary claim rule, so until
# the claim close there; and the
# completion in the counterparty token's shard. The mark is a backend
# record keyed by the counterparty's named point and the agreement's
# commitment, written whether or not a lock is recorded there yet, and it
# names the releaser's lock point. A mark reserves its point: while it
# stands, written and not void, the shard records from the point only the
# agreed lock and what may follow it, and refuses a spend signed from
# there. The adversary spends at any time its lock is unrecorded and
# nothing else is recorded from the point (Spend), so the reservation is
# what keeps a releaser that went to its own verifier from losing its
# token between the verifier's release and its completion (Fair;
# MarkUnreserved, without it, fails Fair), and a spend recorded before
# the mark is asked for makes the shard refuse the mark, the verifier
# refuse the finish and no release record (ReachSpentRefused). A recovery that meets a mark is settled
# by the releaser's lock point: refused if the release is recorded there, the completion
# then recording whenever it arrives, the claim close past or not, until
# the token's redemption period ends; proceeding
# if anything else is recorded there, a timeout, a recovery or a claim
# that is no release under the agreement, or if the claim close has passed
# at the releaser's token's shard with no release recorded;
# and waiting until one of the two is so (MarkDelayBounded: no later than
# the claim close passing there; MarkWaitIsLag: so only while the network
# is no later than the claim close's epoch, the one epoch that shard may
# be behind, whatever the tokens' soft-expiry deadlines; MarkedHasExit:
# nothing is left to wait for once the token's own deadline has started
# and the claim close has passed at the other shard; MarkSettles: neither
# answer changes afterwards while the token is unsettled). A mark is taken
# as written before or after the release is recorded alike: a completion
# under any mark at the point records after the claim close. A dishonest party asks for marks too, on
# the conditions an honest releaser's verifier asks on:
# with the agreement and a lock, its entry in hand or the lock recorded,
# it has a verifier write a mark at
# that lock's point, its own or the counterparty's, each at the other's
# if it likes, with no release to follow, before it times its own token
# out or leaves it to its recovery, or racing the other side's recovery,
# bar, timeout or late lock. The party a mark is written for, the owner of
# the other token, is itself held while the mark stands: its own
# commitment is recorded, so its token can't be spent elsewhere, and
# leaves its lock point only by its release or, when the counterparty's
# lock wasn't recorded by its cut-off, by a timeout, which voids the mark
# (MarkerHeld, MarkerMoves; ReachMarkerTimeout reaches that timeout). So a
# party that never locked, or never recorded its lock, holds no one's
# recovery (MarkAnyAsker, MarkAnyAskerSpends), and the releaser's lock
# has to be its commitment, not only a lock recorded at its point: a
# malformed lock's owner claims its own token to itself under the mark
# (MarkAskerRecorded). A releaser the verifier refuses times out, if
# its timeout's grounds stand, and otherwise times out only when it can't
# finish. Its verifier's first write is made within one whole regular
# interval, two regular updates, of a release made by the expiry; once a
# verifier has
# made its first write nothing holds the epoch until the release is
# recorded, and nothing does for a
# release made online after the expiry, so the mark alone keeps the
# counterparty's token from its owner's recovery once the release is
# recorded: without it (NoMark), with the mark written after the release
# (MarkAfter), with a recovery that ignores marks (MarkIgnored) or meets
# one only from a recorded lock, not from the point before a lock never
# recorded (MarkLockPoint), or with a mark void whenever no release is
# recorded yet (MarkUnsettled), the counterparty's recovery wallet takes
# its token after the releaser's claim is recorded. The mark keeps that
# token from its owner's recovery, not from the end of its redemption
# period, from which the completion doesn't record and the token is worth
# nothing, so an honest party whose release is recorded, by its verifier,
# by the counterparty or by an onward payee, has the completion under a
# mark made within one whole regular interval of that, the clock held at
# the second regular update after the release is recorded until it is
# made (CompleteWithin), and an agreement is valid only if each token's
# redemption period ends at least a redemption margin after the claim
# close (RedeemMargin): the release is recorded in the claim close's epoch
# at the latest, its own shard one epoch behind, so with the margin at
# least 2 * (RollBudget + 1) + 1 the completion always records
# (FairRedeemed; one less fails: RedeemMargin, RedeemMarginLag,
# RedeemMarginRollBudget2;
# with no margin rule, ReachFinishShut). Without the interval nothing
# bounds the epoch updates between the release and the completion, and no
# margin suffices (SlowComplete, with the margin G + 4). Once both commitments are recorded by
# the cut-off, both tokens are terminal (Terminal), and an honest party
# that hasn't released by the expiry still releases, online, until the
# claim close, and finishes
# alone, so a counterparty that records its lock at the last moment
# doesn't hold the other token until its soft-expiry deadline. With both
# commitments recorded and nothing recorded from either lock point by the
# claim close, each token waits for its own soft-expiry deadline and goes
# back to its owner by its recovery wallet (ClosedBothRecover;
# ReachBothRecovered reaches it): the exchange is lost, not value. An honest party whose
# wallet is lost does nothing more but, from its backup, which holds the
# agreement, its lock, the counterparty's lock entry once it received it,
# and its release, record its own release and complete the counterparty's
# token, whether or not it saw that lock recorded (LostReleaserCompletes),
# its verifier's first write made before the claim close,
# and its token can't time out. From a
# token's soft-expiry deadline its owner's recovery wallet recovers it if
# no claim of it is recorded by then, from the lock point, or from the
# point before a lock never recorded, needing no agreement, whether its
# owner is honest or not and its wallet lost or not, a recovery that meets
# a mark waiting as above (LostOwnerHasExit), so
# a party that didn't finish loses the exchange, not value, unless its own
# token was claimed. An onward payee records by its sync deadline, before
# the expiry, so an honest counterparty and an onward payee still get the
# lost owner's token (Fair, OnwardSafe). An onward payee's sync deadline is the expiry of
# the ticket it receives on, and it receives only in entries dated at least
# G epochs before it, only if the agreement's expiry falls after it; it
# carries only its own token's lock, not the lock of its payer's token,
# and records that lock, and the claim with it, by that deadline. An
# honest party dates its lock by its own newest learned epoch; a dishonest
# one may backdate it up to Stale. Epochs
# advance at regular updates or rolled early, one early roll at most
# between two regular updates unless stated; the passing configs take
# G = 2 * (RollBudget + 1) + Stale + PayeeLag, the onward payee's exact
# bound for HasIntervalOnward (one less fails: SmallMargin,
# RollBudget2Small; so does one more epoch of lag: LaggingPayee). An honest
# party's own lock needs only 2 * (RollBudget + 1) + PayeeLag for
# HasIntervalLock (one less fails: LockMargin), so the lock-date rule has
# content here through HasIntervalLock. Each token's shard starts each
# epoch when the clerk's update reaches it, and the clerk rolls no epoch
# forward until both shards have started the current one, so a shard's
# cut-off may come an epoch after the other's. The claim close is one
# epoch number for both tokens (ClaimClose): at a token's shard a claim
# records in the epochs before it, and the claim close has passed there
# once the shard has started that epoch. The passing configs take it
# 2 * (RollBudget + 1) + 2 epochs after the agreement's expiry. Each token
# has its own soft-expiry deadline (SoftDeadline for a, SoftB for b), at or
# after the claim close: most configs take both at the claim close;
# SoftAFirst, SoftBFirst, LostSoftAFirst and LostSoftBFirst take one of
# them two epochs later, either one, Gap1A and Gap1B one epoch later,
# Gap3A, Gap3B, ExposedGap3A and ExposedGap3B three, LostGap6A and LostGap6B
# six, and Gap7A and Gap7B seven (A: a's deadline is the earlier, at the
# claim close; B: b's); SoftLater and LostSoftLater take both two epochs
# after the claim close, and ExposedSoftLaterA and ExposedSoftLaterB one
# of them one epoch after it and the other three. Each token has its own
# redemption period, ending after its
# soft-expiry deadline (RedeemA, RedeemB): from its end at the token's
# shard neither a recovery, a timeout nor a completion of the token
# records. No rule ties one token's deadline or redemption period to the
# other's, but an agreement is valid only if each period ends at least
# RedeemMargin epochs after the claim close. The passing configs end each
# token's period 2 * (RollBudget + 1) + 1 epochs after the claim close,
# or, where its own deadline falls that late, in the epoch after that
# deadline (b's in Gap7A and LostGap6A, a's in Gap7B and LostGap6B);
# RedeemEarly and MarkSoftVoid put b's deadline in that epoch and end a's
# period in it, and PageClose ends both G + 1 epochs after the claim
# close, the page's margin. A recovery that waits on a mark waits only for the
# releaser's shard to start the claim close's epoch: it is found waiting
# only while the network's epoch is no later than the claim close
# (MarkWaitIsLag), so only where its token's own deadline is the claim
# close, for the epoch its shard is ahead (ReachMarkWait), and it opens
# before its token's redemption period ends even where that is the next
# epoch, which a valid agreement never has where that deadline is the
# claim close (MarkWithinRedemption, RecoveryOpenAtEnd; ReachRedeemEdge,
# with no margin rule and a's period ending in the epoch after its
# deadline, reaches it still waiting in that last epoch). With a mark void only from the
# releaser's token's own soft-expiry deadline, the recovery waits for that
# deadline, past the claim close, and on RedeemEarly's constants never
# opens (MarkSoftVoid fails MarkDelayBounded, MarkedHasExit,
# ClosedBothRecover, NotStuck, MarkWaitIsLag, MarkWithinRedemption and
# RecoveryOpenAtEnd). The claim close's
# margin after the expiry is the
# larger of two exact bounds, each measured to the last epoch in which a
# claim surely records and a one-sided finish can surely begin, the one
# before the claim close, when neither shard has started it. An honest
# release by the expiry, made
# offline while the party's newest learned epoch is at least its lag
# before the expiry, so by the expiry whatever the lag, leaves one whole
# regular interval before that epoch once the claim close is
# 2 * (RollBudget + 1) + 1 epochs after the expiry
# (HasIntervalFinish, and Fair with it; one less fails: SoftMargin). The
# cut-off, the epoch after the expiry, from which a party that hasn't
# released finishes alone only by an online release, does once the
# claim close is 2 * (RollBudget + 1) + 2 epochs after the expiry
# (HasIntervalCutOff; one less fails: CutOffMargin, where HasIntervalFinish
# and Fair hold). A release made online after the expiry is outside
# HasIntervalFinish: its party is with a verifier. Neither bound moves
# with the age limit or the lag: the same two hold in Rolls, LagMargin and
# RollBudget2, and one less fails HasIntervalCutOff in each. In the page's
# terms, with G = 2 * (RollBudget + 1) + Stale + PayeeLag, the cut-off's
# bound is a claim close G + 2 epochs after the expiry where the age limit
# and the lag are both none, G + 1 where they add up to one (Rolls,
# RollBudget2), and G where they add up to two (LagMargin); so the page's
# claim close, G + 2 epochs after the expiry, always gives both
# intervals, with one or two epochs to spare where the age limit or the
# lag isn't none (PageClose takes LagMargin with the page's number). Each
# runs at least two epochs past the later soft-expiry deadline, and one
# past the end of the later redemption period, so that completions and
# recoveries after the deadlines, and that end, are reached. A completion
# under a mark records only until its token's redemption period ends
# (NeverRedeemedCompletion), and the mark keeps the token from its owner's
# recovery, not from that end, so the redemption margin is FairRedeemed's:
# the release records in the claim close's epoch at the latest, the
# releaser's shard an epoch behind, and the completion is made by the
# second regular update after it (CompleteWithin), so it records once each
# token's redemption period ends at least 2 * (RollBudget + 1) + 1 epochs
# after the claim close (one less fails: RedeemMargin, RedeemMarginLag,
# RedeemMarginRollBudget2; with no margin rule, a period ending in the
# epoch after the claim close: ReachFinishShut). That bound doesn't move
# with the age limit or the lag, which bear on no verifier's write: it is
# the page's G + 1 where both are none, and the page's G + 1 gives
# Stale + PayeeLag epochs to spare where they aren't (PageClose takes LagMargin with
# the page's margin as well as its claim close). Without CompleteWithin
# nothing holds the epoch between the release and the completion, and no
# margin suffices (SlowComplete fails FairRedeemed with a margin of G + 4).
for c in "" Dishonest BothDishonest Long NoLockCheck Rolls LagMargin RollBudget2 Lost LostNoCheck LostHonest LateTimeout ExposedFair ExposedLate Malformed SoftAFirst SoftBFirst LostSoftAFirst LostSoftBFirst Gap1A Gap1B Gap3A Gap3B Gap7A Gap7B LostGap6A LostGap6B ExposedGap3A ExposedGap3B RedeemEarly SoftLater ExposedSoftLaterA ExposedSoftLaterB LostSoftLater PageClose; do
  java -jar tla2tools.jar -deadlock -config JointLock$c.cfg JointLock.tla
done
# Expected to fail:
#   JointLockNoTimingRule: OnwardSafe (a payee that accepts a claimed token
#     on a ticket expiring after the agreement's expiry needn't record the
#     claim before the cut-off: B locks a token it already spent, A releases
#     before B's lock is recorded, B pays A's token on, and A's token times
#     out to the swap service, B's lock never recorded; a payee whose sync
#     deadline equals the agreement's expiry records by it, before the
#     cut-off, and every passing config's invariants hold with the rule
#     relaxed to that boundary, so the strict rule is a margin)
#   JointLockLate: OnwardSafe (an onward payee that lets its receiving ticket
#     expire without recording its token's lock and the claim, a late
#     payee, loses the token when it times out, against a lock over a spent
#     token)
#   JointLockOwnGrounds: CanComplete (with a completion grounded by the
#     requester's own release, a party releases and completes the other's
#     token before any claim is recorded, and the other, which never
#     released, can't complete)
#   JointLockOneCutOff: Terminal (a timeout grounded on its own shard past
#     the cut-off, with no lock recorded in the other shard, while the other
#     shard, an epoch behind, still records locks: one token goes to the swap
#     service, and its counterparty, recording its lock after the expiry,
#     records it by its own shard's cut-off, so both locks are recorded and
#     one token has timed out; the timeout bars the counterparty's claim, so
#     OneOutcome and Fair hold. The config lets honest parties record after
#     the expiry: with honest parties that record both locks by it, every
#     invariant JointLock checks holds, and against a dishonest one only
#     Terminal fails, for the dishonest party that records its own lock
#     after the other shard's cut-off)
#   JointLockClaimEarly: NoDoubleSpendLoss (a claim records on its own lock
#     alone: an honest party releases against a lock over a spent token,
#     before it is recorded, and hands over its release, the counterparty
#     records it, and that lock never is; the honest party's own verifier
#     would refuse to record that release for a one-sided finish, the
#     counterparty's lock being neither recorded nor recordable; Fair, which
#     leaves that case to NoDoubleSpendLoss, holds)
#   JointLockNoBar: Fair (a timeout that doesn't bar the counterparty's
#     claim: A releases once it holds both locks and doesn't record B's
#     lock, B records its own lock late with its timeout, and then records
#     A's release; OneOutcome fails with it, and OneExit before it, once B's
#     token has timed out with A's claim still recordable)
#   JointLockBarAfter: Fair (JointLockNoBar with the bar written, but only
#     after the owner's shard records the timeout: B records its own lock
#     late with its timeout, and records A's release before the bar reaches
#     A's lock point; OneOutcome fails with it, and OneExit before it, once
#     B's token has timed out with A's claim still recordable)
#   JointLockExposed: ReleaseCompletes (an honest party that releases once
#     it holds both locks and doesn't record the counterparty's lock by the
#     expiry: the counterparty records its own lock late with its timeout,
#     which bars the release, and the releaser keeps only its own token's
#     timeout; it loses the exchange, not value: Fair holds, ExposedFair)
#   JointLockSignedTimeout: LockKeyOnce (a timeout signed by the owner's
#     lock key: an honest party that released against a lock over a spent
#     token, which never records, signs its timeout, two entries from its
#     lock point under one key, evidence against it)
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
#   JointLockLostLate: Fair (JointLockLostHonest with honest parties free
#     to leave an exchange they can finish unfinished: both release, A
#     hands B its release, which B records, and A never completes B's
#     token; from its claim close no completion of it records, no mark
#     being written there, and from its soft-expiry deadline B's recovery
#     wallet recovers it from the lock point, so A's token went to B and
#     B's back to B)
#   JointLockLostNoBackup: Fair (JointLockLost with a backup that holds the
#     agreement and the lock, not the release: A releases and loses its
#     wallet, B records A's release only once the epoch has reached the
#     claim close, while A's shard hasn't started it; b's shard has, so no
#     completion of b records, no mark being written there, and B's
#     recovery wallet recovers B's token from its lock point before A, from
#     its backup, can complete it)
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
#   JointLockSoftMargin: HasIntervalFinish (JointLockDishonest with the
#     claim close 2 * (RollBudget + 1) epochs after the
#     expiry, one below an honest release's bound, the soft-expiry
#     deadlines where they are there: an honest party releases
#     in the expiry epoch, and early rolls carry the epoch to the last one
#     in which a claim surely records and a one-sided finish can surely
#     begin, the one before the claim close, before the second regular
#     update after its
#     release; Fair fails too: A hands B its release, B records it, and
#     b's shard starts the claim close's epoch with the second regular
#     update after the release, so that A, at the end of its interval,
#     can't complete b, no mark being written there, and B's recovery
#     wallet recovers b from its soft-expiry deadline; FairRedeemed fails
#     with Fair, the same loss with B leaving b unrecovered until its
#     redemption period ends; HasIntervalCutOff,
#     whose bound is two epochs more, fails with them, and every other
#     invariant JointLockDishonest checks holds, NotStuck included: a
#     releaser refused by its verifier at the end of its interval, the
#     claim close passed at b's shard, waits for its own token's
#     soft-expiry deadline and its recovery, which NotStuck counts as
#     waiting)
#   JointLockCutOffMargin: HasIntervalCutOff (JointLockDishonest with the
#     claim close 2 * (RollBudget + 1) + 1 epochs after
#     the expiry, an honest release's bound, one below the cut-off's, which
#     is the page's G + 2 with no age limit and no lag, so G + 1 here: early
#     rolls carry the epoch from the epoch after the expiry to the last one
#     in which a claim surely records and a one-sided finish can surely
#     begin, the one before the claim close, before the second regular
#     update since;
#     HasIntervalFinish, Fair and every other invariant JointLockDishonest
#     checks hold)
#   JointLockSoftEarly: Fair (JointLockDishonest with the claim close
#     one epoch after the expiry, the cut-off's own epoch:
#     A releases against B's recorded lock and hands B its release, which
#     B records in the expiry epoch; the claim close passes at b's shard
#     before A, at the end of its interval, completes b, and from b's
#     soft-expiry deadline B's recovery wallet recovers it; no mark covers
#     a release the counterparty records)
#   JointLockMalformedCommits: Fair (JointLockMalformed with a verifier that
#     counts any lock recorded from the named point under the agreement's
#     commitment as the counterparty's commitment, without checking its
#     fields: B locks under a tag naming its own destination and records it,
#     A, told B's commitment is recorded, releases and records its own
#     claim, and the completion of B's lock pays where its tag says, so A's
#     token went to B and B's back to B; Terminal and OneExit hold, and
#     NotStuck fails too: B records the claim of its own lock, A, told after
#     the expiry that both commitments are recorded, releases online, and
#     with B's token gone where its tag says A has no claim its verifier
#     records and no timeout, until its token's soft-expiry deadline)
#   JointLockOwnerSalt: Fair (a dishonest owner's timeout names the
#     counterparty's lock by a commitment it supplies: both locks are
#     recorded, A releases and records its own claim, and once a's shard is
#     past the cut-off B times b out naming a false commitment, so the
#     verifier finds no lock under the agreement at a's point and its bar
#     bars nothing; Terminal, which the config doesn't list, fails too, b
#     timed out with both commitments recorded)
#   JointLockNoLateRelease: NotStuck (JointLockDishonest with honest
#     parties that release only by the expiry: A records its own lock, and
#     B, which never hands A its lock entry, records its own in the last
#     epoch before b's shard's cut-off, a's shard already past its own; both
#     commitments are recorded and the expiry has passed, so A can't time
#     out, both tokens being terminal, can't release, and has no release to
#     record: a waits for its soft-expiry deadline, and so does b)
#   JointLockOwnView: ReleaseCompletes (JointLockLagMargin with honest
#     parties that release offline by the expiry in their own newest
#     learned epoch, with no allowance for their lag: B hands A its lock
#     only in the epoch after the expiry; A, one epoch behind, believes it
#     is the expiry epoch and releases; b's shard is past its cut-off, so B
#     times b out on its own late lock, which bars A's release; A loses the
#     exchange, not value)
#   JointLockNoMark: Fair (JointLockDishonest with a one-sided finish that
#     writes no completion mark: A's verifier reads b's shard and records
#     A's release in a's shard; epoch updates arrive before its second
#     write, b's shard starts the epoch of the claim close and of b's
#     soft-expiry deadline, the completion of b
#     is refused, and B's recovery wallet recovers b from its lock point:
#     with nothing bounding the updates between the writes, no room before
#     the claim close keeps the completion ahead of it)
#   JointLockMarkAfter: Fair (JointLockDishonest with the mark written
#     after the release is recorded: A's verifier records A's release,
#     the claim close passes at b's shard before the verifier
#     reaches it, so that it writes no mark and records no completion, and
#     B's recovery wallet recovers b)
#   JointLockMarkIgnored: Fair (JointLockDishonest with a recovery that
#     ignores marks: the mark is written at b's lock point and A's release
#     recorded, b's shard starts b's soft-expiry deadline before the
#     completion, and B's recovery wallet recovers b all the same)
#   JointLockMarkLockPoint: Fair (JointLockExposedFair with a recovery
#     that meets a mark only from a recorded lock: A releases once it holds
#     both locks and lets the cut-off pass without recording B's lock; A's
#     verifier writes the mark at b's named point, B's lock still
#     recordable as the first entry there, and records A's release; B
#     never records its lock, and from b's soft-expiry deadline B's
#     recovery wallet recovers b from the point before the lock, where the
#     recovery meets no mark, so the completion, which would record B's
#     lock late, finds the point taken. The page's "a recovery from a lock
#     point that carries a completion mark" has to cover the named point
#     of a lock never recorded, as the mark's key does)
#   JointLockMarkUnsettled: Fair (JointLockDishonest with a mark that is
#     void whenever no release is recorded at the releaser's lock point
#     yet: A's verifier writes the mark at b's lock point, b's shard starts
#     the epoch of the claim close and of b's soft-expiry deadline while
#     a's shard hasn't, B's recovery wallet
#     recovers b, no release being recorded yet, and the verifier then
#     records A's release in a's shard; NotStuck fails before it, in the
#     state between, b recovered and A, its release refused, waiting for
#     its own token's deadline; and MarkSettles fails, a void mark not
#     staying void)
#   JointLockMarkAnyClaim: MarkDelayBounded (JointLockMalformed, where A
#     may also lose its wallet, with a recovery that takes any claim
#     recorded at the releaser's lock point for the release, and a mark
#     written for a releaser whose own lock is recorded, whatever its
#     fields: B locks under a tag naming its own destination and records
#     it, A locks and records its own lock; B has a verifier write a mark
#     at a's point,
#     naming b's lock point as the releaser's, and records the claim of
#     its own malformed lock, which pays B; from a's soft-expiry deadline
#     A's recovery is refused for good, and no completion of a is grounded
#     on a claim that is no release under the agreement; MarkedHasExit
#     fails with it, and LostOwnerHasExit when A has lost its wallet. So
#     the mark has to name the release
#     itself, the claim the agreement fixes for the releaser's lock, not
#     only the releaser's lock point. With the verifier checking the
#     releaser's lock against the agreement first, B gets no mark at a's
#     point, and every invariant the config lists holds: either rule alone
#     closes this path)
#   JointLockMarkUnreserved: Fair (JointLockExposedFair with a mark that
#     doesn't reserve its point: B locks b and hands A the lock entry,
#     never recording it; A locks, releases, holding both locks, and keeps
#     its release; A's verifier reads b's shard, nothing recorded from b's
#     named point, has the mark written there and records A's release, so
#     a is B's; B signs another entry from b's named point and has it
#     recorded, and the completion, which would record B's lock, finds the
#     point taken)
#   JointLockMarkAnyAsker: MarkerHeld (JointLockLost with a mark written
#     for any releaser, whatever is recorded at its own lock point: A
#     locks a, hands B its lock entry and loses its wallet; B, which never
#     locks, has a mark written at a's point, and nothing holds b while
#     A's recovery of a waits for the claim close to pass at b's shard)
#   JointLockMarkAnyAskerSpends: MarkerMoves, an action property (the same
#     rule: B locks b and never records the lock, has a mark written at
#     a's point, and spends b elsewhere while the mark stands)
#   JointLockMarkAskerRecorded: MarkerMoves, an action property
#     (JointLockMalformed with a mark written for a releaser whose own
#     lock is recorded by its cut-off, whatever its fields: B locks under
#     a tag naming its own destination and records it, has a mark written
#     at a's point, and records the claim of its own lock, which pays B;
#     MarkerHeld fails with it, as soon as the mark is written. So "a
#     releaser whose own lock is recorded" has to mean recorded as its
#     commitment under the agreement)
#   JointLockMarkSoftVoid: MarkDelayBounded (JointLockRedeemEarly, where
#     a's soft-expiry deadline is the claim close, b's is
#     2 * (RollBudget + 1) + 1 epochs later, the redemption margin,
#     and a's redemption period ends in the epoch b's deadline names, with
#     a mark void, no release recorded, only once the releaser's token's
#     own soft-expiry deadline has started at its shard: both locks are
#     recorded, B has a mark written at a's point and never releases; the
#     claim close passes at both shards, a's soft-expiry deadline starts,
#     and A's recovery waits for b's deadline although no release
#     records at b's lock point from the claim close on. MarkedHasExit, ClosedBothRecover
#     and NotStuck fail in the same state, MarkWaitIsLag an epoch later,
#     and MarkWithinRedemption and RecoveryOpenAtEnd after it: a's shard
#     starts the epoch a's redemption period ends in while b's shard, an
#     epoch behind, hasn't started b's deadline, so the recovery never
#     opened and a is worth nothing. Fair, Terminal, OneExit and the other
#     invariants JointLockRedeemEarly checks hold: the void rule decides
#     how long a recovery waits, not who gets which token. With the void
#     rule reading the claim close, the same constants pass:
#     JointLockRedeemEarly)
#   JointLockRedeemMargin: FairRedeemed (JointLockDishonest with each
#     token's redemption period ending 2 * (RollBudget + 1) epochs after
#     the claim close, one below the exact redemption margin: both locks
#     are recorded, A releases online after the expiry, and its verifier
#     writes the mark at b's lock point and records A's release in the
#     claim close's epoch, both shards an epoch behind; an early roll, a
#     regular update, an early roll and a second regular update bring b's
#     shard to the end of b's redemption period before the completion,
#     which A's verifier has to make only by that second update, so a went
#     to B and b is worth nothing; every other invariant and property
#     JointLockDishonest checks holds)
#   JointLockRedeemMarginLag: FairRedeemed (the same on JointLockLagMargin's
#     constants, with the age limit and the lag, which don't move the
#     bound)
#   JointLockRedeemMarginRollBudget2: FairRedeemed (the same on
#     JointLockRollBudget2's constants, two early rolls at most between two
#     regular updates and the margin 2 * (RollBudget + 1), one below the
#     exact 2 * (RollBudget + 1) + 1: two early rolls, a regular update,
#     two early rolls and a second regular update after the release)
#   JointLockSlowComplete: FairRedeemed (JointLockDishonest with an honest
#     party that may leave the completion under a mark unmade for any
#     number of epoch updates after its release is recorded, and each
#     token's redemption period ending G + 4 epochs after the claim close,
#     three more than the page's margin: both locks are recorded, A
#     releases offline, and its verifier, within A's interval, writes the
#     mark at b's lock point and records A's release in the expiry epoch;
#     epoch updates arrive, B's recovery of b refused from b's soft-expiry
#     deadline on, until b's shard starts the epoch b's redemption period
#     ends in with the completion unmade. With nothing holding the epoch
#     between the release and the completion no margin suffices; Fair,
#     which doesn't tell a token worth nothing from one still to come, and
#     every other invariant and property JointLockDishonest checks hold
#     without CompleteWithin)
#   JointLockReachFinishShut: FairRedeemed (JointLockDishonest with no
#     redemption margin rule, each token's redemption period ending in the
#     epoch after its soft-expiry deadline, which is the claim close: as in
#     JointLockRedeemMargin, A's verifier records A's release in the claim
#     close's epoch, and a regular update brings b's shard to the end of
#     b's redemption period before the completion)
# Reachability, each expected to fail, showing a path is exercised:
#   JointLockReachLateRelease: NeverLateRelease (both commitments recorded
#     by the cut-off and the expiry past, an honest party that hasn't
#     released releases online)
#   JointLockReachSlowRelease: NeverSlowRelease, an action property (a
#     verifier writes the mark at b's lock point; b's shard starts the
#     claim close's epoch before the verifier's next write, a's shard an
#     epoch behind; and the verifier records A's release, the mark
#     standing)
#   JointLockReachSlowFinish: NeverSlowCompletion, an action property
#     (JointLockSoftLater: a
#     verifier writes the mark at b's lock point and records A's release;
#     at least two epoch updates arrive after the claim close, b's shard
#     starts b's soft-expiry deadline, B's recovery is refused, and the
#     completion of b to A then records, under the mark, while b's
#     redemption period lasts)
#   JointLockReachMarkWait: NeverRecoveryWaits (JointLockSoftAFirst: B has
#     a verifier write a mark at a's lock point and never releases; a's
#     soft-expiry deadline, which is the claim close, starts at its shard,
#     and A's recovery waits, nothing recorded at b's lock point, until
#     b's shard, an epoch behind, starts the claim close's epoch, not for
#     b's own later deadline)
#   JointLockReachSpentRefused: NeverSpendBeforeMark, an action property
#     (JointLockExposedFair: A releases, holding both locks, B's never
#     recorded, and keeps its release; B's spend from b's named point is
#     recorded while A's verifier would still have had the mark written
#     there; after it the shard writes no mark, and the verifier refuses
#     the one-sided finish and records no release)
#   JointLockReachMarkerTimeout: NeverMarkerTimeout, an action property
#     (JointLockLost: A locks, hands B its lock entry and loses its wallet
#     before its lock is recorded; B records its own lock and has a mark
#     written at a's named point; a's shard passes its cut-off with no
#     lock recorded, and B times b out on that ground, the bar written at
#     a's point first; the mark is void from then, and A's recovery of a
#     opens at a's soft-expiry deadline)
#   JointLockReachRedeemEdge: NeverWaitsToLastEpoch (JointLockSoftAFirst
#     with no redemption margin rule, a's redemption period ending in the
#     epoch after a's soft-expiry deadline, which is the claim close, an
#     agreement the margin makes invalid: B has a mark written at a's lock
#     point and never releases; A's recovery waits for b's shard to start
#     the claim close's epoch, which the network reaches in the last epoch
#     before a's redemption period ends, b's shard not having started it
#     yet; the recovery opens within that epoch: RecoveryOpenAtEnd)
#   JointLockReachBothRecovered: NeverBothRecovered (JointLockSoftLater:
#     both locks are recorded by the cut-off, neither party releases or
#     finishes by the claim close, and from each token's soft-expiry
#     deadline, two epochs later, its owner's recovery wallet recovers it
#     from its lock point)
for c in NoTimingRule Late OwnGrounds OneCutOff ClaimEarly NoBar BarAfter Exposed SignedTimeout LateLock OnwardBadLock LostNoRecovery LostLate LostNoBackup SmallMargin RollBudget2Small LaggingPayee LockMargin SoftMargin CutOffMargin SoftEarly MalformedCommits OwnerSalt NoLateRelease OwnView NoMark MarkAfter MarkIgnored MarkLockPoint MarkUnsettled MarkAnyClaim MarkUnreserved MarkAnyAsker MarkAnyAskerSpends MarkAskerRecorded MarkSoftVoid RedeemMargin RedeemMarginLag RedeemMarginRollBudget2 SlowComplete ReachFinishShut ReachLateRelease ReachSlowRelease ReachSlowFinish ReachMarkWait ReachSpentRefused ReachMarkerTimeout ReachRedeemEdge ReachBothRecovered; do
  java -jar tla2tools.jar -deadlock -config JointLock$c.cfg JointLock.tla
done

# Check a v2 hold: both honest; a dishonest payer, which may lock a token
# it already spent elsewhere; a dishonest merchant on a default ticket,
# whose second bill is evidence; both dishonest; a dishonest merchant whose
# lock ticket is under a schema, so it signs one bill; a dishonest payer,
# with a merchant that records the payer's locks and its bill by the
# agreement's expiry and has each recorded lock completed within one whole
# regular interval of the cut-off, with a dishonest party's
# lock dated up to an epoch older than the checker's newest learned epoch
# (MerchSyncs); the same with newest learned epochs up to one behind the
# network's (LagMargin), with G one smaller (TightMargin), with two early
# rolls at most between two regular updates (RollBudget2), with the
# bill and its completions taken as one step (OneStep), with the
# claim close at its exact bound after the expiry (CutOffExact), and with
# the soft-expiry deadline two epochs after the claim close (SoftLater,
# and SoftLaterUnsynced, both honest, with a merchant that may let a
# cut-off or a claim close pass);
# and with the payer
# locking two tokens, one lock each in its own token's shard, settled lock
# by lock from one bill: both honest (TwoLocks), with a dishonest payer and
# a merchant that syncs (TwoLocksMerchSyncs), with a dishonest payer and a
# merchant that may let a cut-off or a claim close pass
# (TwoLocksDishonestPayer, where a late lock times out under a recorded
# bill beside a lock the bill claims, which a merchant that syncs never
# lets happen), and with a dishonest merchant
# (TwoLocksDishonestMerchant). The bill is the merchant's commitment: it
# lists every payer lock under the agreement with what it takes from that
# lock point, zero included (here from the locks in order, each up to what
# it holds), and is recorded as the claim of the merchant's zero-value
# lock, with that lock, until the merchant's shard's cut-off, after a
# verifier checks it against the terms. It waits for no payer lock: a hold
# settles per lock. Each payer lock's claim, by release or completion, is
# recorded only once the bill is, on a lock recorded by its own shard's
# cut-off (or recorded with the claim before it), and until the lock's
# claim close (ClaimClose, each shard counting by its own epochs: a claim
# records in the epochs before it). From its token's soft-expiry deadline,
# at or after the claim close, the payer's recovery wallet recovers a
# token with no claim recorded; between the two a lock recorded by its
# cut-off under a recorded bill only waits. Every config takes the claim
# close the page's G + 2 epochs after the expiry, with the page's
# G = 2 * (RollBudget + 1) + Stale + PayeeLag whatever G the config locks
# by, except the three CutOff configs, and the soft-expiry deadline at the
# claim close, except the two SoftLater configs, ReachClosedRecovered,
# CutOffMargin and CutOffMarginUnpaid, where it is two epochs later. The verifier
# that records the bill records the completion of each payer lock already
# recorded and unsettled, as writes of its own, in each lock's shard,
# after the bill's. Nothing holds the epoch between the bill and a
# completion: epochs roll, each shard starts them on its own, and the
# payer's release of that bill may be recorded
# instead, the same entry. A lock recorded after the bill is completed by
# a later request, anyone's. A merchant that syncs has each recorded lock
# completed within one whole regular interval of the cut-off, the epoch
# held at the second regular update after the epoch after the expiry
# started, which is all MerchantPaid and LosesOnlySpent assume of the
# completions; the claim close doesn't hold the epoch, so the two rest on
# the claim close's margin after the expiry: with the claim close at least
# 2 * (RollBudget + 1) + 2 epochs after the expiry the cut-off leaves that
# interval before the last epoch in which a completion surely records, the
# one before the claim close (HasIntervalCutOff, which every passing config
# checks), and until the token's soft-expiry deadline, never before the
# claim close, a recorded lock under a recorded bill
# can neither time out nor be recovered. The bound is exact and doesn't
# move with the age limit or the lag: CutOffExact passes at it, one below
# the page's G + 2 there, and one epoch less fails HasIntervalCutOff
# (CutOffMargin) and MerchantPaid (CutOffMarginUnpaid). A hold writes no
# completion mark, and no property here needs one under that assumption:
# a payer lock's completion is grounded on the bill, recorded by the
# merchant's shard's cut-off, and nothing binds the payer's recovery to
# it, so a merchant that leaves a completion past the claim close loses that
# lock's share, as a payee that didn't sync (BillAlone): the lock waits
# for its token's soft-expiry deadline and goes back to the payer by its
# recovery wallet (NotStuck's waiting case; ReachClosedRecovered reaches
# the recovery). A payer's spend
# from a lock's named point after it locked is the lock over a spent
# token the model fixes when the payer locks: the lock never records
# either way, and the merchant sees neither before it delivers. A payer lock times out on either of two grounds: no bill
# recorded and the merchant's shard past its cut-off, or the lock not
# recorded by its own shard's cut-off, whether or not a bill is recorded,
# in which case the lock is recorded only together with its timeout. A
# hold's timeout writes no bar: a lock recorded by its cut-off is claimed
# only under a recorded bill and times out only with none recorded by the
# merchant's shard's cut-off, after which none records, and a lock that
# missed its cut-off grounds no claim, by release or by completion. That
# is the hold's own rule on the page; the page's general rule for joint
# transfers, a lock recorded late together with a completion to a
# releaser, is read as not covering a hold's payer lock: with it, a late
# lock under a recorded bill would have its completion and its timeout
# both recordable, against OneExit. A lock's claim and its timeout are
# never both recordable, though over time a lock may have had each open:
# under a recorded bill, its completion until its shard's cut-off and its
# timeout after it. A lock over a token already spent
# elsewhere never records and has no claim, timeout or recovery, so it
# costs an honest merchant that delivered against it the share its bill
# takes from that lock, and nothing of the other locks' shares
# (LosesOnlySpent, in the MerchSyncs configs). An honest merchant delivers,
# offline, only while its own newest learned epoch is at least its lag,
# PayeeLag, before the expiry, the test a wallet can make without the
# network's epoch. Each run goes two epochs past the soft-expiry deadline,
# so that recoveries after it are reached.
# Each lock is dated at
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
# in JointLock.tla. HoldTwoLocksDishonestMerchant, HoldTwoLocksDishonestPayer
# and HoldTwoLocksMerchSyncs take up to two minutes each.
for c in "" DishonestPayer DishonestMerchant BothDishonest MerchSchema MerchSyncs LagMargin TightMargin RollBudget2 OneStep CutOffExact SoftLater SoftLaterUnsynced Audited TwoLocks TwoLocksMerchSyncs TwoLocksDishonestPayer TwoLocksDishonestMerchant; do
  java -jar tla2tools.jar -deadlock -config Hold$c.cfg Hold.tla
done
# Expected to fail:
#   HoldMerchUnchecked: PriceHonored (if a bill is recorded without a
#     verifier checking it against the terms, the payer's shard, which
#     doesn't check it again, captures an overcharge: one unit billed at
#     twice the price)
#   HoldEarly: MerchantPaid (if the payer's tokens could go to the swap
#     service before the merchant's shard's cut-off, the payer pumps and
#     they go at once, before the merchant records its bill; OneOutcome
#     fails too, the bill recorded after the timeout)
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
#     were separate successors of its lock, a completion from the recorded
#     bill, of the very bill the payer released, would be another entry,
#     displacing whatever was paid on from the release)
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
#   HoldAllLocksGate: MerchantPaid (HoldTwoLocksMerchSyncs with a bill
#     recorded only once every payer lock under the agreement is: the payer
#     locks two tokens of 1, one already spent elsewhere, the merchant
#     delivers and records the other lock by the expiry, and its bill waits
#     for the lock that never records, so no bill is recorded by the
#     merchant's shard's cut-off and the recorded lock times out to the swap
#     service: one unrecordable lock of 1 voids the bill for the whole
#     amount, where settling per lock loses that lock's share alone)
#   HoldLateLockStuck: NotStuck (HoldTwoLocks with a lock that missed its
#     own shard's cut-off timing out only while no bill is recorded: the
#     bill, which waits for no payer lock, is recorded, a lock's shard
#     passes its cut-off with that lock unrecorded, and the lock can be
#     neither claimed, being late, nor timed out, the bill recorded, until
#     its soft-expiry deadline)
#   HoldOwnView: MerchantPaid (HoldLagMargin with a merchant that delivers
#     by the expiry in its own newest learned epoch, with no allowance for
#     its lag: in the epoch after the expiry, its shard already past the
#     cut-off, the merchant, one epoch behind, delivers, and the payer's
#     token times out at once, no bill recorded)
#   HoldBillAlone: MerchantPaid (HoldMerchSyncs with a verifier that records
#     the bill and no payer lock's completion, each lock's claim a later
#     request: the merchant records the payer's lock and its bill by the
#     expiry and waits, the lock's claim close passes with no claim
#     recorded, and from the token's soft-expiry deadline the payer's
#     recovery wallet recovers it)
#   HoldCutOffMargin: HasIntervalCutOff (HoldMerchSyncs with the
#     claim close 2 * (RollBudget + 1) + 1 epochs after the
#     expiry, one below the bound: an early roll before each of the two
#     regular updates after the cut-off carries the epoch to the one
#     before the claim close before the second of them)
#   HoldCutOffMarginUnpaid: MerchantPaid (the same constants: the payer's
#     lock and the bill are recorded in the expiry epoch, the epoch
#     reaches the claim close as the second regular update after
#     the cut-off lands, the lock's shard starts it before the merchant,
#     at the end of its interval, has the completion recorded, and from
#     the token's soft-expiry deadline the payer's recovery wallet
#     recovers it)
# Reachability, each expected to fail, showing a path is exercised:
#   HoldReachRelease: NeverReleaseRecorded (the payer's release of the
#     recorded bill is recorded as its lock's claim, tap 2's path)
#   HoldReachCapture: NeverCaptureEnabled (with the bill recorded and a
#     payer lock unsettled, the lock's completion from the bill is enabled
#     as a step of its own, so OneExit is checked against real claims)
#   HoldReachLateLock: NeverLateSwapUnderBill (a lock that missed its own
#     cut-off times out on that ground alone, the bill recorded)
#   HoldReachSpentLock: NeverShort (a merchant that records by the expiry
#     ends short of what it delivered, by the share of a lock over a token
#     the payer already spent)
#   HoldReachClosedRecovered: NeverClosedRecovered (HoldSoftLaterUnsynced:
#     the payer's lock and the bill are recorded by the cut-off, nobody
#     records the lock's claim by its claim close, and from the token's
#     soft-expiry deadline, two epochs later, the payer's recovery wallet
#     recovers it from the lock point)
for c in MerchUnchecked Early SpendLocked Unbilled ClaimEarly Separate Overcharge LateMerchant SmallMargin RollBudget2Small LaggingMerchant AllLocksGate LateLockStuck OwnView BillAlone CutOffMargin CutOffMarginUnpaid ReachRelease ReachCapture ReachLateLock ReachSpentLock ReachClosedRecovered; do
  java -jar tla2tools.jar -deadlock -config Hold$c.cfg Hold.tla
done

# Check a v2 payment to a static address: both honest (the payer locks to
# the latest expiry the margins allow, here G + 2 epochs before the token's
# soft-expiry deadline, and posts it by its expiry; the owner delivers
# against the posted lock while its newest learned epoch is before the
# lock's expiry, and has its pickup recorded by the expiry); a dishonest
# payer, which locks any amount, above its ticket's maximum per entry or
# within it, to any expiry the shard records, a shorter one included,
# dated up to an epoch older than its newest learned epoch, signs a second
# entry from the lock point (another lock, or a spend elsewhere), may
# withhold the post, commits a payout tag its policy refuses and presents
# a timeout whenever it likes, with newest learned epochs up to one behind
# the network's and the paying ticket's expiry bounding the lock
# (DishonestPayer); a dishonest owner, which signs pickups to its own
# ticket and an accomplice's and pays the token on from each, online and
# offline (DishonestOwner); a dishonest payer, a dishonest owner and a
# thief of the address key, the paying ticket's allowed destinations
# refusing the accomplice's ticket (BothDishonest); a thief of the address
# key, with an owner that delivers only once its own pickup is recorded
# (ThiefWaits), or with the paying ticket's allowed destinations naming
# only the owner's tickets, as a merchant identity would (ThiefPolicy); an
# honest payer that may lose its wallet and whose ticket goes on the
# clerk's list before the cut-off, so no timeout records and the token
# goes back to the payer's side by recovery from its soft-expiry deadline
# (Lost); and an owner excluded at epoch 1, which picks up onto its
# revoked ticket only a lock dated before and otherwise onto another ticket
# it names (Excluded). The shard refuses a lock above the paying ticket's
# maximum per entry at the lock, since the maximum doesn't depend on the
# destination, and checks a pickup's claim against the token's tags and the
# paying ticket's allowed destinations, so an owner checks only what
# depends on its destination before it delivers. The claim records in the
# pickup's own step, before the cut-off, so the claim close plays no part;
# a static payment writes no bars and no marks. Each run goes one epoch
# past the soft-expiry deadline, so that recoveries from the lock point are
# reached. PickupFinal, FirstPickupWins, ClaimValid, LockWithinMax,
# LockBounded and HonestLockMax restate a shard's or the paying wallet's
# rule (StaticPickupSecondPickup, StaticPickupNoPolicyCheck,
# StaticPickupOverMaxRecorded and StaticPickupLongLockBounded show the
# first four have content); OneExit follows from the pickup recording only
# before the cut-off, the timeout only after it, and the lock's expiry
# falling G + 2 epochs before the soft-expiry deadline
# (StaticPickupEarlyTimeout shows it has content); OwnerPaid rests on the
# owner's own policy, on that margin and on the maximum checked at the lock
# (StaticPickupLongLock, StaticPickupOverMax, StaticPickupThiefPosted).
# Regular and early updates aren't told apart: no property here counts
# regular intervals (Hold.tla checks them).
for c in "" DishonestPayer DishonestOwner BothDishonest ThiefWaits ThiefPolicy Lost Excluded; do
  java -jar tla2tools.jar -deadlock -config StaticPickup$c.cfg StaticPickup.tla
done
# Expected to fail, each switching off one rule:
#   StaticPickupEarlyTimeout: OneExit (with a shard that records a timeout
#     before the lock's cut-off, once the payer posts its lock the owner's
#     pickup and the payer's timeout are both recordable)
#   StaticPickupSecondPickup: FirstPickupWins (with a shard that records a
#     second pickup of a lock, the owner's pickups to two tickets are both
#     recorded, two claims from one lock point)
#   StaticPickupSecondPickupOnward: OnwardOnlineSafe (the same constants:
#     an onward payee accepts online once the claim to its payer's ticket is
#     recorded, and the second pickup's claim to the other ticket is
#     recorded after it)
#   StaticPickupNoPolicyCheck: ClaimValid (with a shard that doesn't check a
#     pickup's claim, the owner picks up onto an accomplice's ticket the
#     paying ticket's allowed destinations don't name)
#   StaticPickupLongLock: OwnerPaid (with a shard that records a lock
#     whatever its expiry, the payer locks to an expiry past the token's
#     soft-expiry deadline, the owner delivers against the posted lock, and
#     before the owner's pickup, still within the lock's expiry, the
#     payer's recovery wallet recovers the token from the lock point)
#   StaticPickupLongLockBounded: LockBounded (the same constants: the shard
#     records a lock whose expiry falls less than G + 2 epochs before the
#     soft-expiry deadline)
#   StaticPickupOverMax: OwnerPaid (with a shard that checks the paying
#     ticket's maximum per entry only at pickup, the payer locks an amount
#     above it and posts the lock, the owner delivers against the posted
#     lock, every pickup is refused for the maximum, and after the cut-off
#     the lock times out to the payer)
#   StaticPickupOverMaxRecorded: LockWithinMax (the same constants: the
#     shard records a lock above the paying ticket's maximum per entry)
# Expected to fail, as the page states (a stolen address key is the
# owner's loss, like any stolen key; a static payee protects itself by
# delivering only once its own pickup is recorded, StaticPickupThiefWaits):
#   StaticPickupThiefPosted: OwnerPaid (a thief holds the address key and
#     the owner delivers against the posted lock: the thief's pickup to its
#     own ticket is recorded first, and the owner's is refused as the
#     second)
# Reachability, each expected to fail, showing a path is exercised:
#   StaticPickupReachPickup: NeverPickedUp (the owner's pickup is recorded,
#     with the lock's claim)
#   StaticPickupReachTimeout: NeverTimedOut (no pickup is recorded by the
#     cut-off and the payer's timeout is)
#   StaticPickupReachThief: NeverThiefPicksUp (a thief holding the address
#     key picks up the posted lock onto its own ticket; the page states it:
#     a stolen address key is the owner's loss, the thief can pick up any
#     pending payment at that address, and payers keep paying the address)
#   StaticPickupReachOffline: NeverOfflineLoses (the owner signs pickups to
#     two tickets and pays the token on offline from the one that isn't
#     recorded; the payee holds a token whose recorded claim went to the
#     other ticket, with no evidence against any ticket: the address key
#     signs many times, and an address carries no group number; the page
#     states it: the shard refuses a second pickup, a pickup's claim is a
#     completion a later payee can check only online, and accepting one
#     offline is the payee's own risk)
#   StaticPickupReachShortLock: NeverRenegesEarly (the payer locks to an
#     expiry shorter than the wallet rule's, the owner delivers against the
#     posted lock and doesn't pick up by its expiry, and the payer's timeout
#     records in an epoch in which a lock by the wallet rule would still
#     take the owner's pickup: the rule is the paying wallet's, and the
#     owner reads the expiry in the posted lock before it delivers)
#   StaticPickupReachExcluded: NeverPickupAfterExclusion (an owner excluded
#     from the start picks up onto another ticket it names)
for c in EarlyTimeout SecondPickup SecondPickupOnward NoPolicyCheck LongLock LongLockBounded OverMax OverMaxRecorded ThiefPosted ReachPickup ReachTimeout ReachThief ReachOffline ReachShortLock ReachExcluded; do
  java -jar tla2tools.jar -deadlock -config StaticPickup$c.cfg StaticPickup.tla
done

# Check v2 recovery after a lost device, by the holder's own recovery
# wallet, a seed phrase, a named wallet and legal-identity recovery: an
# honest holder that may lose its device and can't restore its TTC secret,
# with four tickets each committing to the phrase, a named wallet and the
# legal-identity nym, o1's token restricted by a schema that forbids
# recovery, o2's ticket capped, o3 restricted, capped and on the clerk's
# list from epoch 3, and o4 a ticket the holder takes after its
# legal-identity claim ("" config); the same with a TTC secret the holder
# restores (OwnRestored); with a dishonest named wallet, which recovers
# from the soft-expiry deadline whether or not the holder lost anything
# (NamedDishonest); with a dishonest holder and no ticket listed, which
# pays whenever it likes and claims recovery as if its device were lost,
# through any of its recoveries (Dishonest); with a phrase thief, which
# also holds the opening kept with the phrase, the holder's other wallet's
# tickets committing to the same phrase (Thief); and with a dishonest
# holder whose ticket is listed, which holds its own opening (SelfClaim).
# Under the page's rules: the holder's own recovery wallet's and its
# phrase's recoveries pay the swap service under a payout tag naming a
# ticket of the holder's other wallet, so the value arrives as a fresh
# token with a fresh soft-expiry deadline; the value clerk marks a recovery
# ticket for a legal-identity claim only on a request from the authority's
# legal-identity recovery wallet, authenticated by a key the trust bundle
# lists for it; the holder keeps its legal-identity opening offline with
# its seed phrase; the authority's recovery wallet holds tickets a
# restricted token's tags allow; and after a claim the holder re-commits,
# its later tickets committing to a fresh salted commitment. Every token
# has the same soft-expiry deadline and redemption period, and the list
# starts no later than the deadline, so every recovery of a listed
# ticket's token meets it. OnePerPoint, ListedOnlyAuthority,
# AuthNeedsOpening, SchemaRule and CappedToReturn restate the shard's and
# the value clerk's checks (PhraseRecoveryTwoEntries and
# PhraseRecoveryUnmarked show the first two have content);
# RecoveryNeverDisplacesSynced follows from the soft-expiry rule and
# recovery opening at the deadline, as in Expiry.tla, given that a payee
# that syncs records by its sync deadline (Overdue). Leftovers, stranded
# tokens and recovery from a lock point are in Expiry.tla, JointLock.tla,
# Hold.tla and StaticPickup.tla; the fresh token's later life on the
# holder's other wallet, which the holder moves as any token it holds, and
# a claim on the fresh commitment aren't modelled; regular and early
# updates aren't told apart.
for c in "" OwnRestored NamedDishonest Dishonest Thief SelfClaim; do
  java -jar tla2tools.jar -deadlock -config PhraseRecovery$c.cfg PhraseRecovery.tla
done
# Expected to fail, each switching off one of the page's rules:
#   PhraseRecoveryThiefLanding: PhraseOneSweep (with the holder's own and
#     phrase recoveries landing the token on a ticket of its other wallet,
#     which commits to the same phrase, instead of paying the swap service:
#     the lost holder's phrase recovery moves o1 onto that ticket, where the
#     token is still past its soft-expiry deadline, and the thief,
#     recovering from that ticket's phrase nym, records a recovery entry
#     from the new point before the holder exchanges it)
#   PhraseRecoveryThiefLandingTwice: RecoversOnce (the same constants: the
#     token's history holds two recovery entries, each the first from its
#     own point)
#   PhraseRecoverySelfMarked: ListedOnlyAuthority (with a value clerk that
#     marks the recovery ticket a legal-identity proof binds, whoever asks,
#     a dishonest holder, which holds its own opening, proves it binding a
#     recovery ticket of its own keys, and the shard, which checks the mark,
#     records the recovery from the listed ticket to the holder's own
#     destination)
#   PhraseRecoveryThiefMarked: ListedOnlyAuthority (the same marking, with
#     an honest holder: the phrase thief, which holds the opening kept with
#     the phrase, recovers the listed ticket's token to its own destination)
#   PhraseRecoveryOpeningLost: LostHasExit (with the opening kept only on
#     the device, the holder loses its device before opening its
#     commitment, and the listed ticket's token, which leaves only by the
#     authority's marked recovery, has no exit)
#   PhraseRecoveryAuthNoTag: LostHasExit (with an authority whose recovery
#     wallet holds no ticket under a schema the restricted token's tag
#     allows, the holder opens its commitment, and the listed ticket's
#     restricted token, which leaves only by the authority's recovery and
#     only to a ticket its tag allows, has no exit)
#   PhraseRecoveryNoRecommit: AuthOnlyClaimed (with a holder that doesn't
#     re-commit after its claim, the ticket it takes after the claim
#     commits to the opened commitment, and from the soft-expiry deadline
#     the authority finds it and recovers its token)
#   PhraseRecoveryUnmarked: ListedOnlyAuthority (with a shard that records
#     a recovery entry from a listed ticket from any recovery ticket, the
#     lost holder's phrase recovery moves the listed ticket's token, to its
#     return destination)
#   PhraseRecoveryPhraseNotOwn: LostHasExit (with the phrase not counting as
#     the holder's own recovery for a token whose schema forbids recovery,
#     the holder can't restore its TTC secret, and the restricted token on a
#     ticket that isn't listed has no exit: Claim 9)
#   PhraseRecoveryTwoEntries: OnePerPoint (with a shard that records a
#     second recovery entry from a point, the holder's phrase recovery and
#     its named wallet both record one from the capped ticket's point)
# Reachability, each expected to fail, showing a path is exercised:
#   PhraseRecoveryReachUnsynced: NeverDisplaced (the holder pays a token to
#     a payee that doesn't sync, and from the soft-expiry deadline a
#     recovery moves the token, here the authority's, the holder having
#     opened its commitment, displacing that payee, which is no one's
#     double spend)
#   PhraseRecoveryReachThief: NeverThiefRecovers (the thief's phrase
#     recovery moves a token from the holder's ticket to its own, the one
#     sweep the page accepts)
#   PhraseRecoveryReachAuthority: NeverAuthRecovers (the holder opens its
#     commitment, and the authority's marked recovery moves the listed
#     ticket's restricted, capped token)
#   PhraseRecoveryReachAuthUnlisted: NeverAuthUnlisted (once the holder
#     opens its commitment, the authority's recovery wallet recovers from a
#     ticket that isn't on the list, one the holder took before its claim,
#     which commits to the opened commitment, as any recovery wallet for
#     that ticket's nym, here the capped ticket's token to its return
#     destination: what re-commitment keeps from the tickets the holder
#     takes after its claim)
#   PhraseRecoveryReachLater: NeverLaterRecovered (the holder opens its
#     commitment, takes the later ticket, committing to a fresh commitment,
#     loses its device, and its phrase recovers that ticket's token)
for c in ThiefLanding ThiefLandingTwice SelfMarked ThiefMarked OpeningLost AuthNoTag NoRecommit Unmarked PhraseNotOwn TwoEntries ReachUnsynced ReachThief ReachAuthority ReachAuthUnlisted ReachLater; do
  java -jar tla2tools.jar -deadlock -config PhraseRecovery$c.cfg PhraseRecovery.tla
done

# Check v2 group clearing: a plain fork, the offender's tickets expiring at
# 3 and 4, each carrying a number it draws from its family's sub-block
# {1, 2}, revoked from epoch 2; a bystander of the other family, sub-block
# {2, 3}, holds a ticket carrying one of its numbers that expires at 6; both
# sub-blocks lie in the vendor block {1, 2, 3}, the operator's number 0
# outside it; payees up to an epoch behind the network's, accepting seen
# roots up to an epoch old. Swapped puts the offender and bystander in each
# other's family; HWFailure revokes the offender's family's whole sub-block,
# and every honest non-offender device still has a number to redraw.
for c in "" Swapped HWFailure; do
  java -jar tla2tools.jar -deadlock -config GroupClear$c.cfg GroupClear.tla
done
# Expected to fail:
#   GroupClearNoCheck: NoRevokedSigner (without the expired-signer check:
#     ticket o1, expiring at 3, carries a number o2 doesn't, so its bit is
#     clear from 4, and a payee whose newest learned epoch is 4 accepts a
#     payment o1 signs dated 3; the check has content because the bit
#     clears within the seen-root age limit of the expiry, which the page's
#     rule allows)
#   GroupClearConfined: AlwaysCanRedraw (a hardware failure revokes the
#     offender's family's sub-block {1, 2} whole, and a non-offender of that
#     family confined to the sub-block, with no vendor-block fallback, has no
#     number left to draw)
# Reachability, each expected to fail, showing a path is exercised:
#   GroupClearOldRule: NoBlockAfterOffender (with a bit set until every
#     ticket carrying its number has expired: o1, expiring at 3, carries the
#     bystander's overlap number 2, and a payee in epoch 4 refuses the
#     bystander's payment for that bit, which stays set to 6, the bystander's
#     own expiry, so its ticket is refused for the rest of its life)
#   GroupClearBystanderSwap: NeverBystanderSwapped (in epoch 2, its number
#     revoked, the clerk records the bystander's clearance and the swap
#     service records its entry)
for c in NoCheck Confined OldRule BystanderSwap; do
  java -jar tla2tools.jar -deadlock -config GroupClear$c.cfg GroupClear.tla
done

# Check the v2 rejoin under the draft's rules: the honest member, the
# offender and the accomplice start in line L2 (registrar r2, which may
# cease, class c2, whose break no update repairs), beside line L1
# (registrar r1, class c1, whose break an update repairs), either class's
# fork may be judged a hardware failure, and a dishonest clerk may issue one
# unproven challenge, with three challenges in six epochs (Rejoin, about ten
# seconds); the accomplice starting in L1 and both lines in class c1, so
# r2's devices register with r1 once r2 has ceased (Lines); L2's groups
# filling, four to the line, and living two epochs, so members move on
# through later groups of the line, with two challenges in five epochs
# (Fill, under a minute and a half); L1's, with the accomplice starting
# there (Lifetime); Rejoin with no soft epoch, the operator's policy
# (NoSoftEpoch, which leaves out HonestServedInQuarantine); both lines
# in class c1 with L2's groups filling and living two epochs, so a device
# of r2 registers with r1 showing its latest leaf (Cease, about two
# minutes); and both lines in class c1, so the class spans two device
# families, with the offender and the accomplice in family L1 and the
# honest member in family L2, a hardware failure of family L1 and a second
# fork from it by the accomplice revoking every L1 NAC group while family
# L2's groups are left untouched (FamilyScope, FailureStaysInFamily holding).
for c in "" Lines Fill Lifetime NoSoftEpoch Cease FamilyScope; do
  java -jar tla2tools.jar -deadlock -config Rejoin$c.cfg Rejoin.tla
done
# Expected to fail, each switching off one rule of the draft:
#   RejoinNoClerk: OffenderNoTickets (the clerk asking nothing: the
#     offender's fork, published by the update that starts epoch 3,
#     quarantines L2's group 0, and it gets tickets on its access ticket
#     naming that group in epoch 3)
#   RejoinNoFamilyChallenge: OffenderNoTickets (the clerk asking, after a
#     hardware failure it judged, only the quarantined group's requests, not
#     the device family's: the offender's fork quarantines L2's group 0 in
#     epoch 2; the accomplice answers the clerk's challenge, gets tickets
#     there and takes its next NAC in group 1; its own fork, judged a
#     hardware failure of family L2, is published in epoch 3, quarantines
#     nothing, group 0 being revoked, and the accomplice gets fresh tickets
#     on group 1 in that epoch, unchallenged)
#   RejoinNoFamilyRevoke: FamilyFixed (a second double spend from an
#     unendorsed device family revoking only its own group: the offender's
#     fork, judged a hardware failure of family L2, quarantines L2's group 0
#     in epoch 2, and the honest member takes its next NAC in group 1; the
#     accomplice's fork, from another batch of the same family, is published
#     in epoch 3, and the honest member's group 1 NAC works on with no fix)
#   RejoinRefork: FamilyRevokedOnTwoOffenders (the escalation firing on any
#     further double spend from the family, the first failure's own offender
#     included (SecondOffender FALSE), with evidence against a named batch
#     raising a further challenge (Repeats): the offender's fork, judged a
#     hardware failure of family L2, is published in epoch 2, and its own
#     second challenge on that batch, in epoch 3, counts as a second double
#     spend and revokes every L2 group on one offender's evidence)
#   RejoinClassScope: FailureStaysInFamily (a hardware failure and its
#     escalation reaching the whole NAC security class, not the device
#     family (HWScope "class"): both lines in class c1, the offender and the
#     accomplice in family L1 and the honest member in family L2; the
#     offender's fork, judged a hardware failure of family L1, and the
#     accomplice's second fork from the same family revoke every group of
#     the class, family L2's included, though family L2 had no failure)
#   RejoinOtherFamily: FamilyRevokedOnTwoOffenders (a hardware failure and
#     its escalation reaching the whole NAC security class (HWScope
#     "class"): both lines in class c1, the offender in family L1 and the
#     accomplice in family L2; the offender's fork, judged a hardware
#     failure of family L1, marks the class unendorsed, and the accomplice's
#     fork from family L2 counts as a second double spend, revoking family
#     L2's NAC groups though family L2 had no hardware failure)
#   RejoinCurrentOnly: GapBounded (the device registrar asking only the
#     challenges on the device's current group: L2's group 0 fills and the
#     accomplice gets tickets there; at the end of group 0's lifetime it
#     takes its next NAC in group 1, and its fork on group 0, published in
#     epoch 5, quarantines nothing; when group 1's lifetime ends it is asked
#     only group 1's challenges, none, and takes a NAC in group 2)
#   RejoinSinceIssued: AskedOnce (a device registrar counting the challenges
#     from the epoch before the device's current leaf was sealed, the epoch
#     it was issued in: the offender's fork quarantines L2's group 0 in epoch
#     2, and the honest member takes its next NAC in group 1 then, answering
#     that challenge; the accomplice's fork on group 1 quarantines it in
#     epoch 4, and at its next reissuance the honest member is asked the
#     epoch-2 challenge again)
#   RejoinSinceAfter: GapBounded (a device registrar asking only the
#     challenges dated after the epoch the device's current leaf was sealed
#     in: the offender gets tickets on L2's group 0 in epoch 2 and, at the
#     end of group 0's lifetime, takes its next NAC in group 1, sealed at
#     epoch 4; its fork is published by that update, dated 4, quarantining
#     nothing, and when group 1's lifetime ends it is not asked it and
#     takes a NAC in group 2)
#   RejoinTwoNACs: OneWorkingNAC (a device registrar issuing a dishonest
#     device its next NAC at any time: the offender takes a second leaf in
#     L2's group 0 in epoch 1, and from epoch 2 both work)
#   RejoinForeign: OneWorkingNAC (both lines in class c1, and another
#     registrar of its class taking a dishonest device while its own exists,
#     keyed on the leaf it shows: the offender's fork quarantines L2's group
#     0 in epoch 2; the accomplice takes a NAC in L1 at r1, and shows its
#     group 0 leaf to r2 for a NAC in group 1, both working from epoch 3)
#   RejoinShownLeaf: OneWorkingNAC (a registrar keying its rules on the leaf
#     the device shows: the accomplice takes its next NAC in L2's group 1 in
#     its group's quarantine epoch, the group fills, and it shows its
#     quarantined group 0 leaf for a NAC in group 2, both working from the
#     next epoch)
#   RejoinUnclosed: OneWorkingNAC (both lines in class c1, and the operator
#     not closing a ceased registrar's groups: r2 ceases, and the honest
#     member registers with r1, its L2 NAC still working beside its L1 NAC)
#   RejoinCeaseWindow: GapBounded (a registration at another registrar
#     asking only the challenges dated within one NAC lifetime before it:
#     the offender's fork quarantines L2's group 0 in epoch 2 and it never
#     rejoins; r2 ceases and its groups are closed by the update that
#     starts epoch 5, and the offender registers with r1 over its old
#     secret, asked only the challenges dated 3 or later, and takes a NAC)
#   RejoinRelayed: OffenderNoTickets (the clerk taking the nym_T a request
#     shows, unproven: in its group's quarantine epoch the offender answers
#     with the accomplice's nym_T)
#   RejoinTwoTTCs: OffenderNoTickets (the TTC registrar issuing a second TTC
#     for one NAC secret: in its group's quarantine epoch the offender takes
#     a second TTC and requests under it, its nym_T not the evidenced
#     ticket's)
#   RejoinAheadUnchecked: OffenderNoTickets (services taking an access
#     ticket issued ahead that names a revoked or closed group: r2 ceases
#     and its groups are closed, the offender gets tickets on its closed
#     group, and after its fork is published it gets tickets there again,
#     unchallenged)
#   RejoinLeafAtOnce: OneWorkingNAC (a fresh NAC working in the epoch it is
#     issued: the offender's fork quarantines L2's group 0 in epoch 3, and
#     the honest member takes its next NAC in group 1 at once, holding two
#     working NACs for the rest of the epoch)
#   RejoinAccessLate: HonestServedAfterRejoin (access tickets for an epoch
#     issued only to NACs whose leaves were sealed before it starts: the
#     offender's fork quarantines L2's group 0 in epoch 2, and the honest
#     member takes its next NAC in group 1, whose leaf is sealed at epoch 3
#     with no access ticket for it)
#   RejoinUnproven: HonestNeverRefused, IdentifiedByLoggedFork (a dishonest
#     clerk naming the honest member's ticket in a challenge with no fork
#     behind it, the member answering it unchecked (ChecksProof = FALSE), and
#     the opening not audited against a logged fork (AuditLog = FALSE): with
#     neither gate, the clerk refuses its request on its answer -- a device
#     identified with no logged fork behind it)
# Reachability, each expected to fail, showing a path is exercised:
#   RejoinAtOnce: HonestServedInQuarantine (no soft epoch: the offender's
#     fork quarantines L2's group 0 in epoch 3 and revokes it at once, and
#     the honest member there, holding an access ticket for that epoch,
#     gets no tickets in it)
#   RejoinGap: NeverGapTickets (Fill's constants: L2's group 0 fills and the
#     offender gets tickets there in epoch 2; at the end of group 0's
#     lifetime it takes its next NAC in group 1, and its fork on group 0,
#     published in epoch 4, quarantines nothing; it gets tickets on group 1:
#     the gap the page states, asked at its next reissuance)
#   RejoinGapEnds: NeverGapEnds (Fill's constants: that group 1 reaches the
#     end of its lifetime in epoch 5, and the offender holds no NAC that
#     works, GapBounded giving it no other)
#   RejoinUnrepaired: NeverStranded (the offender's fork, judged a hardware
#     failure of class c2, a break no update repairs, quarantines L2's group
#     0; the accomplice's fork from another batch revokes every c2 group,
#     and the honest member can't take its next NAC: its tokens leave only
#     by recovery)
#   RejoinOrphaned: NeverOrphaned (r2 ceases and its groups are closed, and
#     no other registrar serves class c2: the honest member can't take its
#     next NAC, and its tokens leave only by recovery)
for c in NoClerk NoFamilyChallenge NoFamilyRevoke Refork ClassScope OtherFamily CurrentOnly SinceIssued SinceAfter TwoNACs Foreign ShownLeaf Unclosed CeaseWindow Relayed TwoTTCs AheadUnchecked LeafAtOnce AccessLate Unproven AtOnce Gap GapEnds Unrepaired Orphaned; do
  java -jar tla2tools.jar -deadlock -config Rejoin$c.cfg Rejoin.tla
done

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
  entry obeys too, only the maximum per entry and the return destination
  are modelled: a token is either within the maximum or above it (Big),
  and a ticket either names a return destination or doesn't (ReturnDest).
  An exit, a leftover's entry to the swap service or a recovery entry,
  moves its token whole, and the model records only where it is paid out:
  the return destination, or a payout tag of its signer's choosing. The
  signer names it: a holder with its record, or its own recovery wallet
  acting on that record, the return destination, and a dishonest holder,
  or any recovery wallet after a loss, either; the shard refuses an exit
  of a ticket that names a return destination paid out anywhere else
  (ReturnEnforced). That a recovery from such a ticket goes through the
  swap service is the only path the model has. The key the payout
  lands on at the return destination, the payout tokens, and a payment
  from a token above the maximum, which splits it, aren't modelled.
  Allowed destinations and what a policy requires of a destination aren't
  modelled.
- **JointLock.tla and Hold.tla.** A bill is checked against the terms by
  the verifier that records it (Hold.tla's BillChecked); the payer's shard
  doesn't check it again, and the log's commitment to the bill and the
  operator's copy of its opening aren't modelled apart. A claim or
  settlement carries the lock's seen root; the first-level claimant isn't
  modelled as a payee with a receiving ticket of its own, only onward
  payees are. In JointLock.tla a timeout is two writes, the bar at the
  counterparty's lock point and then the timeout in the owner's shard; the
  verifier's checks of its grounds and the bar's conditional write are one
  step: the counterparty's grounds and the bar are read and written in the
  counterparty's shard, and the other ground, the owner's own lock missing
  its own cut-off, read from the owner's shard, is folded into the same
  step, which is harmless, since a lock that missed its cut-off stays
  missing. The bar is keyed by the counterparty's named point and the
  agreement's commitment and is written whether or not a lock is recorded
  there yet, so it binds a lock recorded there later. A lock's identity is
  given by construction: each token has one lock point, and the model
  doesn't represent salts or a lock at the named point under another
  commitment. That is faithful once the agreement has one salt and each
  lock's commitment is H(agreement ‖ side): a verifier shown the agreement
  computes the commitment the counterparty's lock must carry, so the
  timeout's owner supplies nothing that picks the lock
  (JointLockOwnerSalt shows a timeout whose owner names it). A lock whose
  tag or amount doesn't match the agreement (Malformed) stands for every
  such mismatch, destination, amount, expiry or the claim's transaction
  hash, and is modelled as a recorded lock that is no commitment and whose
  claim pays where its own tag says; a claim that can never be recorded,
  or one whose transaction hash wasn't agreed, isn't modelled apart. In
  Hold.tla the timeout is one step and writes no bar, which is faithful
  there: of a timeout's two grounds, the merchant's shard past its cut-off
  with no bill means no bill, and so no claim, can be recorded afterwards,
  and the lock missing its own cut-off means the lock grounds no claim,
  whatever bill is recorded. The first reads the merchant's shard and the
  second only the lock's own. The timeout's check of the
  payout against the old ticket's policy isn't modelled: every payout
  passes it, so a timeout refused for its payout, after which the token
  waits for recovery from the lock point, isn't represented. The swap
  service's payout of fresh tokens under the lock's payout tag is taken to
  follow, as for any entry to the swap service, and isn't modelled. Of
  recovery, JointLock.tla and Hold.tla have an owner's recovery wallet,
  whether the owner is honest or not and its wallet lost or not,
  recovering its locked token, one step to the recovery wallet, from the
  token's soft-expiry deadline if no claim of it is recorded by then, from
  the lock point or from the point before a lock never recorded; no claim
  of the token records from its claim close, a fixed epoch at or before
  that deadline, taken as the epoch from which none records, so a claim
  records in the epochs before it and the claim close has passed at a
  shard once it has started that epoch; in JointLock.tla
  a completion under a mark still does, until the token's redemption
  period ends, and a recovery that meets the
  mark gives way to it; tags
  aren't modelled, so that the recovery carries every tag but the joint tag
  isn't checked, and a recovery entry isn't held to the revoked-group
  clearance (GroupClear.tla models payments and entries to the swap
  service, not recovery entries). The recovery wallet's
  exchange at the swap service, and ordinary recovery of the
  counterparty's token after it completes to the lost owner's destination,
  aren't modelled. A completion is anyone's request in the model; on the
  page it carries the agreement's openings, which the parties hold. In
  JointLock.tla the claim close is a constant of its own, in the passing
  configs 2 * (RollBudget + 1) + 2 epochs after the agreement's expiry,
  the exact bound, which is the page's G + 2 where the age limit and the
  lag are none and one or two epochs less where they aren't
  (JointLockPageClose takes the page's number there); that the expiry
  falls at least that many epochs before each soft-expiry deadline is
  assumed of the constants, not checked of a lock. Each token has its own
  soft-expiry deadline: most configs take both at the claim close, four
  of them (SoftAFirst, SoftBFirst, LostSoftAFirst, LostSoftBFirst) take
  one two epochs later, either token's, the Gap configs one, three, six
  or seven epochs later, and the SoftLater configs both, by two epochs
  or by one and three. Each
  token's redemption period ends at a fixed epoch after its soft-expiry
  deadline, with no rule tying it to the other token's deadline, and at
  least the redemption margin after the claim close, the agreement's
  validity taken as an assumption of the constants, not checked by a
  party or a shard: in the passing configs
  2 * (RollBudget + 1) + 1 epochs after the claim close, or the epoch
  after its own deadline where that is later, but for a's in
  JointLockRedeemEarly, which ends in the epoch b's deadline names, and
  both in JointLockPageClose, G + 1 epochs after the claim close; from it
  neither a recovery, a timeout nor a
  completion of the token records, and nothing else changes: a token
  past its redemption period is worth nothing, which only FairRedeemed
  tells from a token still to come. A completion under a mark records after the
  claim close whether the mark was written before the release was
  recorded or after it: the model keeps no order between the two, where
  the page's check list speaks of a mark written before that claim was
  recorded. That a mark is written only once the token's history up to
  its point is recorded isn't modelled: histories upstream of a lock
  point aren't. The payer's tokens share one soft-expiry deadline in
  Hold.tla, and their locks one claim close, the
  page's G + 2 epochs after the expiry (the CutOff configs take it at and
  one below its exact bound), and a merchant that syncs has each recorded
  lock completed within one whole regular interval of the cut-off (the
  clock held at the second regular update after the epoch after the
  expiry started). Hold.tla has no redemption period and no completion
  mark. An honest party that
  released by the expiry has its verifier's first write made within one
  whole regular interval of its release (the clock held at the second regular update
  after it, until its verifier has made the first write of a one-sided
  finish or, its release recorded by the counterparty, the completion),
  and a lost releaser restoring from its backup before the claim close
  (the clock held at the epoch before it). So what
  the model assumes of an honest releaser is not only that it goes to a
  verifier in that time but that the verifier's first write lands in it;
  when the releaser's own lock isn't recorded yet, the verifier records
  it first, a lost releaser's from its backup, and the clock is held
  until the mark is written. A
  verifier's one-sided finish is three steps: the completion mark written
  in the counterparty token's shard, with the verifier's reading of that
  shard; the release recorded in the releaser's token's shard; and the
  completion in the counterparty token's shard. Between them the epoch
  moves and each shard starts epochs on its own: between the first write
  and the release with no bound, the model holding the clock for
  nothing, and for a party that releases online after the expiry
  nowhere until its release is recorded; once the release is recorded,
  by anyone, the clock is held at the second regular update after it
  until the completion under a mark is made (CompleteWithin), its
  wallet lost or not. The page states the redemption margin as giving a
  completion under a mark a whole regular interval; that an honest
  releaser takes no more than that interval is what the model assumes
  of it, and without the assumption no margin suffices
  (JointLockSlowComplete). A
  verifier that stops after the mark, or whose release is refused, leaves
  the mark standing. A dishonest party's request for a mark is one step,
  at any time the verifier and the shard would write it, at any lock
  point whose lock entry it holds or whose lock is recorded, its own or
  the counterparty's; the model takes a mark request to carry the lock,
  checked against the agreement, so a token whose owner never signed a
  lock carries no mark, and such a token's ordinary recovery isn't
  modelled; a mark at a malformed lock's point is refused to everyone,
  its owner included, which on the page could show a second, well-formed
  lock entry. The verifier's check of the releaser's own lock point, the
  point the mark names, is read in the same step as the mark is written:
  that the releaser's lock is recorded as its commitment never changes
  afterwards, and a bar or a deadline arriving between the check and the
  write only leaves a mark whose release can't follow, as a mark asked
  for with no release to follow does. The model reads "a releaser whose own
  lock is recorded by its cut-off" as recorded as its commitment under
  the agreement (JointLockMarkAskerRecorded takes the other reading), and
  also lets a dishonest party have a mark written once its own release
  is recorded, where the page's verifier, with the completion to record
  at once, writes none. A mark stands while it is written and not void,
  and reserves its point for that long: a spend signed from the point
  records before the mark is written, when the shard then writes none,
  or once the mark is void, when no release can record at the
  releaser's point any more, and not in between. A reserved point takes
  only the agreed lock; since a mark is written only against a lock
  checked against the agreement, and a party signs one lock in the
  model, a malformed lock at a marked point doesn't arise. The mark is keyed by the
  named point and the agreement's commitment and is written whether or
  not the lock is recorded, and a recovery from the point before a lock
  never recorded meets it as a recovery from the lock point does
  (JointLockMarkLockPoint takes the other reading). The lookup a recovery
  that meets a mark makes at the releaser's lock point, an answer from
  the other shard, is read in the step that records the recovery, which
  is harmless: what lets the recovery proceed and what refuses it never
  change afterwards while the token is unsettled (MarkSettles). The
  release the lookup finds is the claim the agreement fixes for the
  releaser's lock; the claim of a malformed lock there is something else
  recorded, and voids the mark (JointLockMarkAnyClaim takes the other
  reading). A lock over a token already spent, when it was signed or by a
  spend recorded later, stands for the other entry recorded from its
  named point: the lock never records, the shard writes no mark there,
  and a mark naming that point as the releaser's is void. An entry signed
  before the lock and not recorded yet when a mark is written, which the
  reserved point would then refuse, isn't modelled apart from one
  recorded before the mark. With the verifier's check, a mark names only
  the point of a recorded commitment, from which no spend records. An honest party's offline guard on releasing is written
  over the newest learned epochs it may hold, at most PayeeLag behind the
  network's, not over the network's epoch; online, the verifier reads
  each shard, and a soft-expiry deadline has started, or the claim close
  passed, when that token's shard has started its epoch. A party learns
  whether the other's lock is recorded by asking a verifier, which the
  model gives it directly. In Hold.tla the merchant's zero-value lock is
  recorded with its bill, and its own cut-off, timeout and a fork of its
  token aren't modelled apart; a payer lock over a token already spent is
  fixed when the payer locks, and a merchant has no way to see it before
  it delivers; a bill takes from the payer's locks in a
  fixed order, each holding an equal share of the maximum, and no onward
  payee of the merchant's proceeds or the payer's change is modelled: that
  whatever was paid on from the release stays valid is checked as the
  claim being the very entry released (ClaimIsCompletion), not against a
  timeout. The bill's recording and each completion its verifier makes are
  separate steps, in the merchant's shard and each payer lock's, with
  nothing holding the epoch between them (HoldOneStep takes them
  as one step); a merchant that syncs has them recorded within one whole
  regular interval of the cut-off. An
  honest merchant's guard on delivering is written over
  the newest learned epochs it may hold, at most PayeeLag behind the
  network's, not over the network's epoch; a payer's release, which
  only signs the claim the recorded bill fixes, has no such guard. The
  remainder ticket's leaf, checked at tap 1, isn't modelled. The configs
  lock one or two payer tokens.
- **Rules of joint transfers and holds without a model.** Bars sit under
  each shard's signed heads and reach auditors, but Log.tla's heads hold
  entries only, so a lying shard that drops or ignores a bar isn't in its
  proofs. A listed ticket's timeout, which needs its release, isn't
  modelled, nor, as above, a timeout refused for its payout. A hold's
  onward payee isn't modelled.
- **Restricted.tla.** No recovery or swap payout entries, so that a
  recovery keeps the restriction tag isn't checked here.
- **GroupClear.tla.** Two offender tickets, one bystander ticket and the
  operator's swap-service ticket carry group numbers in one vendor block of
  overlapping attribute sub-blocks, the operator's number outside it; the
  offender's family's sub-block and a bystander's family's are two of them,
  and three honest devices -- the offender, a non-offender of its family and
  a bystander of the other family -- stand for the wallets that redraw. The
  first epoch whose update revokes the numbers stands for evidence reaching
  the clerk; a plain fork revokes the offender's own numbers and a hardware
  failure (HWFailure) the offender's family's whole sub-block. A device
  redraws from its vendor block, or, under Confined, its sub-block alone.
  Only payments the offender's tickets sign, and the bystander's refused
  payments, are modelled; a token whose history passed through a revoked
  number earlier, covered by the payee's policy for offline hops, isn't, nor
  are redemption periods or recovery entries. Each ticket's tokens leave by
  one entry to the swap service. The offender makes no ticket request, its
  NAC group quarantined (Rejoin.tla), so it records no clearance; the
  NAC-group challenge that catches the offender is Rejoin.tla's, the offender
  here only a source of revoked numbers.
- **Rejoin.tla.** Members are their NAC secrets, each in one class;
  pseudonyms are values and proofs are guards, so an answer to the clerk's
  challenge matches the offender's `nym_T` exactly when it is the evidenced
  ticket's TTC's own, and a device's NAC pseudonym under the basename of
  the offender's access-ticket request is the offender's exactly when the
  device holds the offender's secret. Two lines of NAC groups stand for
  device registrars' groups in a class; a line's open group filling and a
  group's lifetime, counted in epochs from the epoch its first leaves are
  sealed in, stand for the trust bundle's group size and lifetime, and the
  bound on groups per line also bounds the evidence the model proves. Every
  challenge and every closing of a ceased registrar's groups comes with an
  epoch update, at most one challenge to an update, so the roll budget and
  the difference between a regular update and an early roll aren't
  modelled; the overlap of consecutive epochs and the epochs of single
  tickets aren't either. A member's access tickets are derived from its
  NACs: requested ahead during an epoch its leaf was sealed in, before its
  group's quarantine, or issued right after its leaf is sealed. A TTC's
  tickets on one NAC group are one batch. A device family is a hardware
  generation identified by its schema version, which the model names by its
  line, so a NAC security class spans both families when L2Class is c1. A
  hardware failure is the clerk's nondeterministic judgment on any fork in a
  class in HWClasses, marking the forking ticket's family unendorsed; the
  mark is never lifted within a run, and the escalation is a second double
  spend from the same family (HWScope "family") by an offender other than
  the first failure's (SecondOffender), the offender's own group revoked
  with the family rather than quarantined; HWScope "class" is the withdrawn
  rule that reached the whole NAC security class. The repairing update
  exists for every device family in Repairable, and the family's revoked
  group numbers are GroupClear.tla's, with the device drawing its
  replacements from the vendor-block fallback its credential authorizes
  (GroupClear's AlwaysCanRedraw), as are the bitfield and a bystander's
  clearance. A registrar's
  record of a device is its own last issuance; a device registering with
  another registrar shows a leaf it holds, its latest unless it is
  dishonest, an earlier one only adding challenges. Only the dishonest
  members' tickets are recorded, and honest members' requests only when the
  clerk challenges them. The gap the page states is OffenderExcluded's and
  OffenderNoTickets's exception: a NAC group other than the challenged one,
  and, for a hardware failure, outside its device family in the failure's epoch;
  GapBounded ends it at the offender's next reissuance. OneWorkingNAC
  counts NAC records, a group and the epoch its leaf works from, which
  under the draft's rules never repeat for one device. The TTC form of the
  challenge, the device's attestation beyond the repairing update, the
  device registrar's out-of-band path, a registration with a fresh secret,
  which gets a fresh TTC and is the registrar's responsibility, a device
  changing class, and recovery beyond an honest member left with no next
  NAC aren't modelled.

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
