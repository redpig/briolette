---
title: Briolette: Technical Overview
description: A technical overview of briolette
author: Will Drewry
keywords: briolette,ecash,cbdc,se,smartcard
url: https://github.com/Briolette/briolette/tree/main/docs/design/explainers/technical_overview.md
transition: pull
---

# Briolette: A Technical Overview
May 2023

---

## Agenda

- What is it?
- Concepts
- Transactions
- Wallet Credentials
- Tickets
- Token minting
- Transaction prerequisites
- Services 
- Trust configuration
- Double spending
- Cryptographic Primitives
- Revocation

---

## What is it?

briolette is a weakly anonymous e-cash scheme, which
- Provides a physical cash-like user experience
  - but with recovery and change-making
- Provides abuse resistance, detection, and response for operators
- Built around three core cryptographic interfaces:
  - Anonymous credentials, proven once with selectively linkable pseudonyms
  - Tickets: certified sets of single-use keys
  - Hardware-enforced single-use signatures
- Designed to be post-quantum: ML-DSA, SHA-256 and hash-based zero-knowledge proofs
  - except the hardware key and attestation chains, which stay classical
- And it's open source!

---
## Concepts

- Tokens are certificates of value, certified by a central authority
  - They carry with them a secure chain of provenance back to issuance
- Tokens are directly transferred between participant wallets, offline or on
- Wallets are authorized software and hardware with certified pseudonymous addresses (tickets) and single-use keys
- There is no required linkage between the pseudonymous addresses and a human
- Token provenance is shared with the central authority at intervals
  - Enabling double spending detection and response

---
## Transactions

- For every transaction, 
  - there will be one sender and one receiver.
  - The sender will only need to know the pseudonymous address of the receiver
  - The receiver will only wish to receive legitimate tokens they can re-use
    - The sender must prove they are authorized to transact within the system
    - The sender must prove that they hold the key the token was most recently transferred to

---
## Wallet Credentials

Wallets carry two member credentials, each bound to a hardware key:

1. A network access credential (NAC)
  - Enables access to operator services, through access tickets
  - With selective linkability per (service, epoch), enables request throttling
2. A token transfer credential (TTC)
  - Makes ticket holders accountable
  - Gives each ticket a pseudonym that links to nothing
    - until its holder fails a challenge for a proven double spend

---
## Tickets

- Tickets are leaves in a ticket treasury's issuance root, with policy attributes
  - E.g., revocation group numbers, lifetime, transaction value limits, etc
- A value ticket names a hash tree over N single-use keys, and a TTC pseudonym
- Tokens can only be transferred to a valid ticket
  - the payer's signature fixes which of its keys may move the token next
- The next transfer must be signed by one of those keys, once
- Wallets must request tickets from the operator to transact
- Operators can link a wallet's ticket requests within an epoch
  - and, through hardware attestation, while a device's attestation key lasts

---
## Token minting

- May be handled by the operator
  - or delegated to regulated entities or even intermediaries
  - delegates may also operate swap and a validator services for tokens they sign
- Tokens start as leaves in a mint's issuance root, signed by a known public "mint" key
  - with the ability to assert a value that a wallet trusts
- Wallets may also trust mints that are unknown to the operator
- This enables public and private tokens to intermingle
- Minted tokens may be fiat bearer instruments or cheques


---
## Transactions are now possible

A normal flow may look as follows

  - Initiation handshake (version and system "epoch")
  - Gossip if epochs mismatch
  - Request payment: may include itemized requests and lists of acceptable token types/mints
  - Propose payment: sends the token or tokens proposed to settle
  - Accept proposal: this is used if change making is needed or to reject invalid tokens
    - the payee names its ticket, and the first key to use for each payment
  - Send payment: one signature over a tree of the transfers, and transmit
  - Confirm payment: acknowledges receipt

Though single-shot payments are possible too.

---
## Services 

A number of additional services must be exposed to fully operate the system

- by the wallet vendors, and
- by the operator (or its delegates)

These services are necessary to sustained operation of the system, but their
up time or performance is not related to transaction settlement or throughput.

---
## Wallet Vendor Services

- _Network Access Credential Registrar_
  - issues the NAC when a wallet registers to use the system
  - likely uses remote attestation to confirm eligibility
  - checks the attestation of the wallet's hardware key
  - publishes each sealed batch of members as a group root

---
## Operator Services 

- _Transfer Token Credential Registrar_ 
  - enables wallets to generate addresses and transact
- _State server_ 
  - provides updates to the system epoch, configuration, and revocations
- _NAC clerk_ 
  - issues access tickets, per service and epoch, after a NAC proof
- _Value clerk_ 
  - certifies wallet addresses, as "tickets", enabling them to receive tokens
  - its ticket treasury checks a TTC proof and the keys' single-use attestation
- _Validator server_ 
  - allows wallets to check, and update, a token's global consistency info
- _Swap server_ 
  - allows a wallet to exchange a token for a fresher token

The operator will also likely operate sharded backends to enable longer term state storage and fine-grained metrics.

---
## Optional services

Token recovery:

- Protecting against lost wallets
  - through proactive trusted wallet linkage
    - Another device or even a bank or PIP
- Protecting against expired tokens or tickets
  - allowing the same wallet to prove it holds the ticket (via its TTC pseudonym)

Ticket KYC service

- e.g., for high value transactions

Online transaction services

- e.g., escrow or merchant ticket certification

---
## Trust configuration

Trust is largely configured by the operator:

- determining which wallet vendors are acceptable
  - By listing their registrars' member group roots in the trust bundle
- providing wallet vendors with an initial state signing key

The operator's state updates provided to the wallets will
- provide all necessary public keys, and
- their purpose 

---
## Multi-system and multi-mint use

Wallets have some control over who they trust, however:

- to participate in multiple different briolette systems
- to accept tokens from non-operator mints (loyalty points, etc)

---
## Visualized: Trust hierarchy

![diagram representing keys the flow of trust](../architecture/credentials/trust_hierarchy_class.svg)

---
## Double spending prevention

- When a token is transferred, the payer's signature fixes the recipient keys that may transfer it next, in order
  - a later key must prove the token is absent from the earlier keys' trees
- Secure hardware ensures each of those keys signs only once
  - and attests it, so the operator checks it before issuing a ticket
- Each signature covers a tree in which a token appears once, with leaves adding up to its value
  - every recipient checks this along its own path
- So a token state can't be transferred twice on genuine hardware

---
## Secure hardware assurances

Secure hardware should provide

- non-exportable keys
- support wallet vendor NAC registrar validation
- single-use signing keys, with the usage limit attested
  - e.g., Android KeyMint keys with a usage limit of one, where the device supports it
- a hardware key, behind the user's unlock, that binds the member credentials to the device
- the interfaces and hardware should be built to a laboratory validated standard

---
## Cryptographic primitives

Briolette v2 relies on

- ML-DSA for authorities' roots, epochs and transfers (ECDSA single-use keys until hardware supports ML-DSA)
- SHA-256 hash trees for issuance roots, ticket keys, transactions and member groups
- HMAC-SHA256 pseudonyms under the member secret
- Hash-based zero-knowledge proofs (e.g., Longfellow) of membership
  - proven once per ticket request, never to peers
- Hardware single-use keys, and a P-256 hardware key that is never public

The v1 proof of concept uses EC direct anonymous attestation (ECDAA) instead.

---
## Double spending detection

When an operator service is sent a token, it

- checks if the token is valid, then
- checks if the token provenance is a valid known provenance or extension

If the provenance forks with two signatures by one key, a double spend has been detected.
- The two signatures are the evidence: anyone can check them, offline
- Forks are allowed in one case

---
## Exception case: Splits and change

- Tokens may have forked history
  - if they add a split tag
- Splits allow change to be made from larger value tokens
- A split is one signature over several leaves of a transaction tree
  - each leaf carrying its value in a split tag
  - with the change sent to one of the holder's own tickets
  - and the leaves adding up to the original value
- The operator can choose to enable splits
  - and may do so for < 1.00 values or for any value
- Splits enable efficient transactions 

---
## Double spending response

When a double spend is detected,
- the evidence names the double spender's ticket and its TTC pseudonym
- the revocation group numbers are pulled from the ticket
  - and from the tickets requested with the same access ticket that epoch
- the revocation groups are pushed into a new state epoch for wallets
- a challenge is pushed to relevant servers to test new requests
  - Registrars, value clerk, etc.
  - every wallet proves its TTC pseudonym for that ticket isn't the ticket's, without revealing it
  - only the double spender can't
- the double spender's NAC group is closed, and its honest members rejoin

---
## Wallet state and revocation

- Wallets fetch state at regular intervals
  - If they can't they will receive updates from peers
  - Wallets are required to share state updates before every transaction
- The revocation data in the state is a simple bitfield of revoked groups
- If a payee receives a payer's ticket with a revoked group, it will not transact
- If a payer receives a payee's token with the revoked group in its provenance
  - the revoked ticket must be from within a revocation epoch window

---
## Token global consistency

- Global consistency is how double spending is detected
- It is incentivized by
  - validation of high value or concerning transactions
  - recovery functionality
- It is enforced by
  - token expiration (incl w/ticket modification)
  - maximum token provenance length

---
## Thank you!

This concludes a technical overview of the system

(Keep going for configuration exploration)

---
## Default: treasury model

- All tokens are minted by the operator
  - and initially transferred to a treasury
- Tiered expiration allows the treasury to hold or distribute the tokens
- The tokens are "fiat" currency if the operator is a central bank

---
### Bank note "treasury" model

- Same as treasury, except
  - Each bank operates a mint
  - All bank note tokens are convertible

---
### Bank note account model

- As above except that
  - tokens are minted per account (with a per-account, per-token (encrypted) identifier)
- On withdrawal, the balance is moved to escrow
  - when the token is deposited with another bank, the balances are settled
- The bank may need to operate a swap and validate server depending on the arrangement
  - with the operator

---
### Central bank account model

- As with the bank note account model
  - except there is still only one issuer
  - and the central bank can decide whether to annotate the token
    - or just store a mapping of token base signature to account

---
### Loyalty point model

Within a functioning model from above

  - a merchant setups up a mint
  - distributes its mint key via its loyalty app and merchant partners
  - the point of sales units can then choose to accept loyalty points
    - with some mapping to fiat value
  - the wallet can propose to settle with loyalty points instead of other tokens
