# Briolette - experimental framework for offline-enabled digital currency

Briolette is an experimental framework for researching offline digital currency
designs.  This project is a proof-of-concept only and does not reflect a
completed system nor a finalized design.  Its purpose is solely for
research and experimentation.


## Overview

At a high level, the current proof of concept is striving to enable cash-like properties:
  - Direct value exchanges between parties without an online intermediary
  - Transactions settle with near-finality
  - Settled funds may be instantly re-spent
  - Traceability is based on the exchanged coins, not the holder’s identity or account
  - Small value transactions are not prohibitively expensive to process

while realizing the benefits of being digital:
  - Direct exchange can be performed online as easily as offline
  - Multiple types of funds may exist in parallel (such as sovereign tokens and conditional tokens)
  - Business logic may be attached to transacted funds where limited respendability and online intermediation is acceptable 

There are a number of features that make up briolette's core design:
  - The cryptographic protocol can evolve – it must provide a set of core functionality to the surrounding system and be realizable on existing hardware, if possible.
  - Detecting and revoking double spenders is scalable – revocation can occur at different points in the system which enable hierarchical revocation capabilities.
  - Offline and online are one system – by creating one system with direct exchange, system operation controls and incentives create one large scale system to reason about, not two.

Every "wallet" holds anonymous member credentials and, in its secure
hardware, sets of single-use signing keys.  A wallet proves a member
credential once, to an operator clerk, to receive tickets: each ticket names a
hash tree over a set of its single-use keys.  A token is transferred to a
ticket, and the payer's one signature fixes which of the ticket's keys may
transfer it onward: only one of them can, with one signature.  Authorities sign
roots rather than individual tokens and tickets, so each token, ticket and
member is a leaf with a path to a root the wallet trusts.  This creates
a verifiable chain of history between ticket keys that are not directly linked
to the participants or to each other.  Each ticket also carries a pseudonym,
derived from the wallet's credential, that identifies its holder only when the
holder fails a challenge for a proven double spend.  Hardware that enforces
single-use keys, with recipients checking the transaction tree each signature
covers, prevents double spending; where it is bypassed, the conflicting
signatures are the evidence.

This describes Briolette v2.  Its tokens, tickets and membership proofs are
designed around post-quantum primitives: ML-DSA signatures, SHA-256 hash trees,
and hash-based zero-knowledge proofs of membership.  Parts remain classical:
the hardware key bound into each credential, the hardware attestation chains,
and single-use ECDSA keys until hardware supports ML-DSA.  None of the v2
design has been implemented, proven or reviewed.  The current prototype implements v1, built around ECDAA,
implemented in Rust (`src/crypto`) on the BN254 (alt_bn128) curve, following
the [xaptum/ecdaa](https://github.com/xaptum/ecdaa) design.

See the [theory of operation](docs/design/theory_of_operation.md) for a more
detailed description of how the system services operates as well as a
[discussion of trust](docs/design/architecture/credentials/credentials.md) and
how it is established.

See the [design concepts](docs/design/concepts.md) for a more detailed discussion
of the underlying design objectives and how the proof of concept attempts to meet
them.

We are also beginning to work on [design explainers](docs/design/explainers) as a
means of helping make the design more approachable!

## Building

### System dependencies

Your system will need to have the [Rust](https://www.rust-lang.org/) programming language installed -- version 1.68.0 or newer.

Diagram generation depends on [PlantUML](https://plantuml.com/).


### Building

The easiest way to build is to use cargo from the root directory (where this file is):

  cargo build


## Running

Simply run:

    source src/utils.sh
    start_servers


This will start all the servers in an order that ensures all data creation
occurs in the right order. Additionally, it will perform one 2 token
transaction.

## Simulation

src/simulation/ carries a simple simulation system. To build:

    cd src/simulation/briolettesim
    cargo build

To run:
    ./target/debug/briolette-sim

All scenario configuration is currently hard-coded.

## Contributions, etc

Please see [docs](docs/) for details.
