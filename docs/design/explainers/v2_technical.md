---
marp: true
theme: default
paginate: true
---

<!-- _class: lead -->
<!-- _paginate: false -->

# Briolette v2

### Offline-capable, post-quantum digital cash

A technical explainer, built from the ground up

---

## What this deck covers

1. What it is, and why
2. Foundations
3. Tokens and transfers
4. Double spends are self-incriminating
5. Tickets and schemas
6. Identity, revocation, recovery
7. The tokenmap and online services
8. Restricted tokens and credit networks
9. It's checked
10. Compared with v1

Each idea is built in order. The reader needs no prior page.

---

## 1 · What it is

- Digital cash you can hand to another party **directly**, online or offline
- A **token** is bearer value: whoever holds it can spend it
- A transfer is complete when it happens, and the value can be spent again at once
- No account, no online authorization in the payment path
- Works over anything that moves bytes: NFC, Bluetooth, QR, a link

---

## 1 · The goals

- **Works offline.** No service is in the payment path; keys don't run out, so a partition is not a special case
- **Privacy like physical cash.** A payment reveals a pseudonymous ticket, never a person
- **Post-quantum.** Security rests on hashes and one-time signatures, not on discrete logs
- **Detection → response → recovery.** The system is built to *catch* a double spend, *respond* to it, and *make holders whole* — not to assume prevention always holds

---

## 1 · Why detection, not prevention only

- Briolette assumes **any secure hardware can be compromised if enough money is at stake**
- So detection must **not** depend on hardware
- The core guarantees: outsiders can't spend, no one can be framed, and **every double spend by a ticket's keys leaves evidence**
- Prevention is a layer on top, plugged in per ticket, that a payee chooses to rely on
- If prevention breaks, the fork is still evidence

---

## 1 · The parties, at a glance

- **Mint** — creates tokens and their value
- **Value clerk + treasury** — issue tickets; hold the critical keys
- **NAC clerk** — issues access tickets per service and epoch
- **Device registrar** — a wallet's vendor; issues its NAC, knows its devices
- **TTC registrar** — the operator's; issues one TTC per member
- **Tokenmap** — the sharded backend log where double spends meet
- **Verifiers / swap service** — online services wallets reach
- **Wallets** — phones, cards, points of sale, software agents
- **Schema publishers** — define how hardware makes a key sign once

---

## 2 · Authorities sign roots, never objects

- Each authority seals what it issued in a period into a Merkle tree and signs the **root** with a hash-based signature
- **No object carries an authority's signature**
- **Every object is a leaf with a path** up to a root the trust bundle holds
- A verifier checks a leaf and a path — it never checks a per-object signature from an authority

---

## 2 · Hashes do the work

- One hash everywhere: **SHA-256**, 32 bytes, in every tree, leaf and entry
- Wallets choose most of what goes into leaves, so every tree needs collision resistance
- Pseudonyms are **HMAC-SHA-256** under a member secret
- Membership is proven with **hash-based zero-knowledge proofs** (Longfellow)
- Nothing here rests on elliptic-curve hardness

---

## 2 · LM-OTS: one-time signatures

- **LM-OTS** is a hash-based one-time signature (SP 800-208 parameter sets)
- An honest key **signs once**
- A ticket commits to a **key tree** of `2^h` LM-OTS keys, derived from a seed the wallet holds
- Authorities use HSS/LMS or SLH-DSA; static-address and seed-phrase keys use a stateless scheme (SLH-DSA)
- Post-quantum throughout

---

## 2 · Epochs are sequence numbers

- There is **no wall clock**
- An **epoch** is just the sequence number of an operator update
- Lifetimes, soft expiry and deadlines are all **counted in epochs**
- Epochs **overlap by one**: an epoch stays current until the update after next
- A higher number is always the newer update
- Comparing two deadlines needs no view of "now" — both are fixed epoch numbers

---

## 2 · The trust bundle

The shared configuration every wallet carries. It holds:

- The published **roots** and each authority's signing key
- The **schemas** in force, and which are marked unendorsed
- The approved **device registrars** and the operator's TTC registrar
- Each **NAC security class** and its group-number blocks
- The **revocation bitfield** and the current epoch number

An epoch update signs the new bundle digest, bitfield, and roots.

---

## 3 · A mint creates a token

- A **mint** issues a token as a leaf in its minted-token root
- A token's **identity** is fixed when it is minted and kept **for life**
- Its **descriptor** names its schema (the built-in `value` schema for money), amount type, token expiry, soft expiry, and maximum transfers
- Its value is what its latest entry gives it

---

## 3 · The token carries its history

- A token's **history** is the entries since its minting
- Each transfer **appends one signed entry**, binding the token to the next holder's **ticket**
- The latest entry binds the token to its **current holder**
- History grows by one entry per transfer, up to the token's **maximum transfers**
- A **swap** pays out a fresh token, which starts a new history

---

## 3 · A ticket is a tree of keys

- A **ticket** is where a token is received; it commits to a **key tree** of `2^h` LM-OTS keys
- Its leaf carries: the key-tree root and height, its pseudonym `nym_T`, its schema, a revocation group number, an expiry, policy, and recovery nyms
- A ticket **never moves** — it has no history; the treasury issues it as a leaf
- Tree size is chosen per lifetime class:

| Class | h | Keys |
|---|---|---|
| Change | 8 | 256 |
| Ordinary | 16 | 65,536 |

---

## 3 · The point, and the next key

- A token's **point** is the hash of its latest entry — its position in its history
- Each entry **fixes the next key**: index `H(point ‖ transaction hash) mod N` of the destination ticket
- Anyone can recompute that index from the entry alone
- So the key that signs a token's *next* entry is determined the moment the current one is signed

---

## 3 · The recipient fixes the key before the holder acts

- The recipient of a token **names the next key** inside the entry it receives
- It does this by salting the transaction; it re-salts until the next key lands on one it hasn't used
- The **holder can't choose another key** — someone else already signed it in
- So a second entry from the same point is **the same key signing twice**

---

## 3 · Every entry carries its transaction

- Each entry carries a **transaction hash**: a salted hash of the items (possibly none) and any extended data
- The itemized receipt is bound into the signed handoff — verifiable later for returns and refunds
- It is opaque to anyone the transaction isn't shown to
- That same hash is what fixes the next key

---

## 3 · Splits make change; batching

- A **split** entry divides a token among children, each with its own amount, destination and salt
- Children sum to the parent, same mint and schema; the token keeps **one identity** through every split
- **Batching:** several tokens move in one transfer tree, each entry at the position its point gives
- A transfer tree holds **at most one entry per point**, so two entries from one point always sit under two roots

---

## 3 · What a token looks like

- A **hop** is about **2.2 KB** (2.3 KB as a split child): the entry, the LM-OTS signature (652 bytes), the key's path, and the ticket leaf and path
- The size **doesn't grow** with how many times a ticket has signed
- A history is at most its maximum transfers long
- One token, freshly minted, in a payment: about **3.3 KB**; two hops later, about 7.9 KB

---

## 4 · A fork is evidence

- A **fork** is two entries continuing the **same point** of a token's history
- Each sits under a different transfer root, each signed by the key that point fixed
- That is **one key signing twice** — publicly checkable, offline, post-quantum
- It needs no hardware and no tokenmap to recognize
- This is the hash-based successor to v1's self-incriminating second signature

---

## 4 · It's the holder's own key

- Only the holder could produce the first two signatures from a point (nobody else has the ticket's seed)
- So the pair is **evidence against that ticket**, wherever the two entries meet
- An **honest key signs once**
- Evidence names a ticket; liability goes to **whoever double spent**

---

## 4 · One exposed key, bounded blast radius

- Two signatures by one key let anyone forge more **by that key** (about `2^27` hashes at W = 8)
- But only for tokens whose entries put them **on that key**: the double-spent token, and anything someone pays the ticket aimed at it
- **Nothing** transferred under a key that signed once becomes forgeable
- **No other ticket** is affected
- All such forgeries are evidence against the same ticket, and stop when its revocation reaches payees

---

## 4 · No one can be framed

- Evidence needs **two signatures by the ticket's own keys** from one point — which needs its seed
- An honest wallet signs each key once
- A **recovery entry** is signed by a fresh recovery ticket; it is never half of a fork
- Where **malware** held the seed, evidence names the compromised ticket, not a guilty member
- Telling a compromise from a deliberate double spend happens outside the protocol

---

## 4 · Detection, then prevention

- **Detection** is the floor: every fork by a ticket's keys is evidence, always
- **Prevention** is a ceiling a payee can buy: hardware that won't let a key sign twice
- Detection never depends on prevention; if hardware breaks, the fork is still evidence
- This split is why the design survives the assumption that hardware can be compromised

---

## 4 · The boundary of software keys

- Malware holding a wallet's seed can make any of its keys sign twice — including a key that already signed to an honest recipient
- That recipient is exposed **until its entry is recorded** in the log
- No key-selection rule closes this: the attacker holds the keys
- What protects recipients is a **schema** (hardware the malware can't drive twice) or **recording**
- The member isn't held accountable for the compromise

---

## 5 · Schemas: prevention plugs in here

- Every token's descriptor names its **schema**; every ticket is a **ticket schema**
- A ticket schema says **how the ticket's keys are held so each signs once**, how that is certified, and how to verify a signature under it
- Schemas are **entries in the trust bundle**
- A payee **lists the schemas it accepts**; the protocol only dispatches to them

---

## 5 · The default schema: software, detection only

- The built-in `ticket` schema keeps the keys **in software**
- A key signs once only as far as the wallet's **own record** keeps it
- Hops under it are **detection only**, as in v1
- Whether to accept a payment signed by such a ticket is the **payee's own decision** — with caps, or by having a verifier check first

---

## 5 · Hardware schemas: two shapes

- **Held:** the hardware holds the seed, signs LM-OTS itself, and keeps the record of used key indices — refusing to sign any index twice. Card-only wallets work this way
- **Co-signed:** the seed stays in software, but every signature also needs a **co-signature** from the hardware over the same message. The hardware keeps the record and refuses to co-sign an index twice
- A chip card can co-sign today (ECDSA in 24–59 ms)

---

## 5 · A concrete card co-signed schema

- A **card maker** publishes it as a trust-bundle entry, versioned per hardware generation
- Co-signed message: `H(ticket id ‖ key index ‖ transfer root)`
- Single-use rule: a genuine card co-signs each `(ticket, key index)` **at most once**
- Two algorithm variants:
  - **PQ one-time co-signature** — the default; survives a quantum adversary
  - **Classical EC co-signature** — for cards that can't do post-quantum; prevention only

---

## 5 · Certification is a separate trust anchor

- The member credential binds the member's own hardware key, `pk_hw`
- The card's **co-sign key is certified on its own axis**, to the card maker's root
- At issuance the wallet proves **in zero knowledge** that its co-sign key is endorsed by a genuine card — revealing **no specific card**, once per ticket
- The card is an **unbound single-use enforcer**: any genuine card works, and a stolen card enforces single use only on a thief's own keys

---

## 5 · Single use, pinned to the transfer

- The co-signed message carries the **transfer root** — the transfer itself
- So a co-signature authorizes **exactly that transfer**, at that key index, and can't be lifted to another spend
- Detection and prevention stay separate:
  - the LM-OTS key signing an index twice is the **evidence**
  - the card refusing a used index is the **prevention**
- A card that co-signs twice is **broken hardware**, caught on the hardware-failure path

---

## 5 · Prevention across hops

- A payee that accepts a set of schemas checks that **every hop since the token's minting** was signed under one of them
- While the hardware holds, **no key in that run signed twice** — so none of those hops was forked
- A single hop under the default schema anywhere in the run means the payee relies on **detection** for the run, and its policy caps what it accepts that way
- A swap payout is a fresh token, so a run can start there

---

## 6 · NAC and TTC

- One member-credential class, **two uses**:
  - **NAC** — network access credential: reach operator services, through access tickets
  - **TTC** — token transfer credential: makes tickets accountable
- The TTC is bound to the NAC's secret; **one TTC per NAC secret**
- The NAC is kept through rejoins; only **ticket keys are ephemeral**
- Both are proven **in zero knowledge, only to clerks and registrars** — never to peers

---

## 6 · Two-level group numbers

- Every ticket carries a **revocation group number** the wallet picks — random and shared, so the operator can't sort wallets into groups
- **Coarse, public level:** each vendor security class owns a **vendor-class block**; a payee and the value clerk see the block, so a rare device hides among the vendor's common ones
- **Fine, private level:** within the block, the device registrar pins the device to an **attribute sub-block**; the registrar alone knows the mapping
- Sub-blocks overlap, so a single number never pins the model

---

## 6 · The bitfield gossips

- An epoch update carries a **bitfield of revoked group numbers** (R = 32,768 → about 4 KB)
- Wallets **exchange epoch updates before every transfer**, so revocation reaches payees
- A wallet won't pay to, or accept from, a ticket whose number is revoked
- A revoked number **clears** once every ticket carrying it has expired, then returns to circulation
- Gossip is the **stop-gap**; the real exclusion is a cascade at the service layer

---

## 6 · Evidence names a ticket — the cascade begins

On valid evidence, and only then, each link is followed:

1. The **value clerk** goes from the ticket to its request and **access ticket**
2. The **NAC clerk** goes from the access ticket to its **NAC pseudonym** and **NAC group**
3. A member **checks the proof** before answering, so no one can name an arbitrary ticket to deanonymize a holder

One challenge per evidenced batch.

---

## 6 · The cascade: the clerk, for the rest of the epoch

- The offender's **NAC group is quarantined** — a soft revocation for the rest of the epoch
- Quarantined members get **no new access tickets**, but still reach the clerk
- The clerk challenges every ticket request from that group: show your `nym_T` for the evidenced ticket's key-tree root
- Honest members match **nothing** and get their tickets; the **offender can't answer**
- Each member answers only in that one epoch, so nothing links across epochs

---

## 6 · The cascade: NAC group revoked at epoch end

- At the end of the quarantine epoch the group is **revoked**
- **Every service** — verifiers, the swap service, recovery — refuses an access ticket that names it
- Its holders are sent to **rejoin**
- One fork so costs each member of the offender's group a rejoin; the group's size bounds that cost, and is the anonymity set every service sees

---

## 6 · The rejoin, at the device registrar

- A member goes to its **device registrar** for its next **NAC leaf** — a fresh leaf over the **same NAC secret**
- The registrar **challenges every reissuance**: prove in zero knowledge that your NAC pseudonym under the offender's basename **isn't the offender's**
- Honest members prove it and get a NAC in an open group; the offender can't, and gets none
- The TTC, bound to the same secret, works again — the member requests tickets as before

---

## 6 · Device family and the hardware escalation

- A **device family** is a hardware generation that shares a vulnerability — its **schema version**
- A fork under a hardware schema may be a **hardware failure** (the clerk's judgment): the schema version is marked **unendorsed**, and the family's attribute sub-block is revoked
- A **second double spend** from the same family → **all** of that family's NAC groups revoked; its registrar must publish a fix, shown by attestation at rejoin
- Where no fix exists, holders **recover** their value — detection, response, recovery

---

## 6 · Exclusion follows the device

- Secrets are **kept for good**: every reissue commits a new leaf to the same secret
- A device registrar **registers a hardware identity once**, ever
- A device that can't prove at rejoin that it isn't the offender **is** the offender — no NAC
- The operator keeps the authoritative record of **banned identities**, so a ban survives a registrar that ceases
- Only the device registrar can connect a device, on valid evidence, while it exists

---

## 6 · Recovery wallets

- At setup a member names its **recovery wallets** (its second device, a family member's device)
- Each gives the member a recovery key; every ticket carries an unlinkable **recovery nym** per wallet
- Recovery opens at a token's **soft-expiry deadline**: the recovery wallet gets a fresh recovery ticket and moves the leftovers, one entry per token
- A recovery entry displaces only an entry **held past soft expiry without syncing** — no one's double spend

---

## 6 · Seed phrase and legal-identity recovery

- A **seed phrase**, stored offline, holds a key of its own (a stateless hash-based key) and recovers the holder's tokens — the one-time sweep when a device is lost
- Counts as the holder's **own** recovery, so it works even for tokens whose schema forbids other recovery
- **Legal-identity recovery:** where an authority stands over the currency, the holder keeps a sealed commitment to its legal identity; tokens on **tickets named by evidence** leave **only** this way, once the holder opens the commitment and the authority settles outside the protocol

---

## 7 · The tokenmap: a sharded backend log

- The **tokenmap** is the operator's backend log of entries, as in v1 — the place double spends meet
- Split into **shards** so recording never waits on a central point; a token's whole history lives in one shard
- **Wallets never reach it directly**: they sync through **verifiers**, swap through swappers, and get tickets and epoch updates from **clerks**
- The critical keys stay with the clerks

---

## 7 · Signed heads for auditors

- Each shard signs its **heads** with a hash-based key — no entries, no values
- **One writer per shard**; a replica cut off from the signer serves reads but records nothing
- A shard that signed **two inconsistent heads** is caught by its own signatures
- **Accredited auditors and watchdogs** read the whole log and replay it — a requirement of the design, not the operator's discretion

---

## 7 · Verifiers: online vs offline

- A **verifier** checks a token's history back to its minting and reports what the tokenmap holds
- **Online** payee: accepts once the verifier reports its entry **recorded as the first from its point** — a recorded entry never loses
- **Offline** payee: relies on schema runs and its own policy caps
- A later competing entry from the same point is a fork — and the two signatures are the evidence

---

## 7 · Claim close and the receiving margin G

- The **receiving margin G** is a trust-bundle parameter: a ticket receives only in entries dated **at least G epochs before its expiry**
- A payee's **sync deadline** is the expiry of the ticket it receives on — it must sync to renew anyway
- G is set so every payee has **at least one whole regular interval** to sync after accepting, even with early rolls
- A lock's **claim close** is its agreement's expiry plus G + 2 epochs — the last epoch a claim records in

---

## 7 · Joint transfers, by locks

- Some exchanges must happen in **lockstep**: a swap, delivery against payment, an escrow
- Each party commits its token by a **lock** (a self-transfer under a **joint tag**); **release is the claim**
- Fair exchange without a third party is impossible, so it runs **offline, best effort**, and settles afterwards through any verifier from the tokenmap's record
- **No arbiter, nothing goes back:** an exchange either **completes**, or **times out** to the swap service

---

## 7 · Finishing alone: bars and completion marks

- If one side withholds, the other **finishes alone** through a verifier, showing the agreement
- A **completion mark** reserves the counterparty's lock point before recording a one-sided release, so a release and a recovery never both take effect
- A **bar** blocks the counterparty's claim when a party times its own token out
- A recorded claim bars the counterparty's timeout, and a timeout bars the counterparty's claim — each exchange either completes or swaps both sides out

---

## 7 · Holds: paying at the pump

- A **hold** is a joint transfer in which one side is goods
- **Tap 1:** the merchant's terms and maximum; the payer **locks** that amount on its own ticket, naming where the remainder goes
- **Tap 2:** the merchant's lock key signs the **bill** (its release); the payer's lock key signs the claim, fixed by the lock and the bill
- If the payer drives off, the merchant records its bill by the expiry; the payer's lock **completes from it**
- Two bills for one session is the merchant's key signing twice — evidence

---

## 7 · Static addresses: a one-sided hold

- A payee that gives out a **code or link and doesn't reply** is paid at a **static address**
- The address commits to a **key of the owner's own** (a stateless hash-based key), one per address
- The payer **locks** its tokens to the address and posts the lock; the owner's **pickup**, signed by the address's key, is the release the claim completes from
- The first recorded pickup wins; a second is refused
- A stolen address key is the owner's loss, like any stolen key

---

## 7 · Swaps, leftovers, recovery

- **Forced exits** — leftovers, bystanders' tokens, timeouts, recoveries — go to the **swap service** of the token's mint
- The swap service pays the same value from a **pool of fresh tokens**, starting a fresh history; an entry to it is **terminal** (the redemption)
- It holds **no minting key** and faces the network
- **Swaps for privacy** are joint transfers with **independent swappers** — untrusted, never mint; chaining them breaks a token's trail

---

## 8 · Restricted tokens (conditional money)

- Money that can be spent only in certain ways: benefit programmes, credit lines
- A **restriction is a tag on entries**, carried forward on every hop of a restricted branch; the descriptor never changes
- Only an **issuer-marked ticket** can restrict; only an **enrolled payee** can turn it into ordinary money
- Unencumbering is a **split** paying the issuer's rate (rounded up) to a marked fee ticket — **disclosed**, so the rate is auditable

---

## 8 · Credit networks

- A card network's two sides both map onto restricted tokens:
  - **Payer side:** the network extends credit by transferring **real tokens** from its own stock, restricted to the network
  - **Payee side:** enrolled merchants, whose losses the network covers as its own product
- The merchant **unencumbers and can respend at once** instead of waiting days
- The network's rate is visible in every unencumbering split; card companies work on **shared money** instead of minting their own

---

## 9 · Formal verification (TLA+)

Core properties are modelled and checked with TLC:

- **CoreSpend** — evidence is complete, earlier transfers stay safe, no framing, supply conserved, recorded entries never lose, schema runs stay safe (Claims 1, 3–6, 8, 9)
- **Expiry** — leftovers, soft expiry and recovery; a synced payee is never displaced (Claims 2, 5, 9, 10)
- **JointLock / Hold / StaticPickup** — atomic exchange, holds and static pickup: an honest party never loses its token without the other's
- **GroupClear / Rejoin** — revocation reaches only the offender's sub-block; the offender is excluded, honest members rejoin
- **Log / Restricted / PhraseRecovery** — the log, conservation under restriction, and recovery

---

## 9 · Sizes

- A **hop**: about **2.2 KB**, flat — it doesn't grow with how often a ticket signed
- LM-OTS signature (W = 8): **652 bytes**
- **Epoch update**: about **4 KB** of bitfield (R = 32,768), plus the clerk's signature
- One freshly minted token in a payment: **3.3 KB**; four tokens, two hops each: about 29 KB
- A co-signed hop adds about 0.1 KB (classical EC variant)

---

## 9 · Card fit and the merchant case

- A chip card **co-signs today**: ECDSA P-256 in **24–59 ms**, keeping an 8 KB record for h = 16
- A **card-only** wallet needs a **native hash-chain routine** in the card OS (an applet takes 8.5 s at W = 8); such a class uses W = 2 and small trees
- A credit-card sale costs a small merchant about **€1.32 per €100** today
- On the core at today's rate (0.74%): about **€0.89**, with **immediate** respend; at 0.5%, €0.65
- Fits a large central bank's retail CBDC — offline, post-quantum, with detection that doesn't rely on the chip

---

## 10 · What v1 was

- The **original reviewed protocol**: offline cash, private and accountable
- Built on **randomizable anonymous credentials (ECDAA)** — a NAC and a TTC
- Randomized TTCs made the pseudonymous addresses (tickets)
- A token state could be signed once: the **previous signature was the basename**, so a second signature was self-incriminating
- Same **token-and-history model**, soft expiry, maximum transfers, group numbers, the tokenmap, services

---

## 10 · What v2 changes, and why

| v1 | v2 |
|---|---|
| ECDAA credentials, linkable later by anyone who can compute discrete logs | **Hash-based** parts throughout: LM-OTS, SHA-256, Longfellow — **post-quantum** |
| A randomized credential committed in the ticket | The ticket's **key-tree root** and pseudonym `nym_T` |
| Basename = the previous signature | The one-time key the **latest entry fixes**; a fork is that key signing twice |
| Single-use keys as the enforcer | **Pluggable schemas**: hardware prevention a payee chooses, detection never depends on it |

---

## 10 · What v2 changes, and why

| v1 | v2 |
|---|---|
| Group numbers on tickets, one level | **Two levels**: a public vendor-class block, a private registrar-pinned attribute sub-block |
| Revocation challenge and re-issuance | A **hierarchical rejoin**: clerk challenge in the quarantine epoch, device-registrar challenge at reissuance |
| Validation, swaps, recovery as services | The **same**, plus recording online payments — online features stay services, never protocol modes |

What stays: bearer tokens with verifiable provenance, offline near-finality, the epoch and its bitfield, the tokenmap as the place double spends meet.

---

## 10 · In one line

- **v1** proved the shape: offline, private, accountable cash
- **v2** rebuilds every piece from **hashes and one-time keys**, so it is **post-quantum**
- Prevention becomes a **layer** that plugs in through schemas — the core only needs **detection, response, and recovery**
- Evolution, not reinvention

---

<!-- _class: lead -->
<!-- _paginate: false -->

# Thank you

Briolette v2 — offline-capable, post-quantum digital cash

Detection → response → recovery
