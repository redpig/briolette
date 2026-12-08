# Credentials in Briolette

There are a number of credentials present throughout briolette, each with its
own capabilities.

Only the member credentials are anonymous.  Everything else is a plain
signature key: ML-DSA for the operator's keys and the keys under tickets, and
a hardware P-256 key that binds member credentials to a device.  The trust
bundle names each trusted key by its key ID (a hash of the key) and its
scheme, with the date until which it is trusted.


## Service certificates

All operator services are expected to operate on top of a normal TLS deployment
where the client can rely on server authenticity based on the certificates and keys
held by the server.

None of briolette's trust depends on TLS functioning, it does provide heightened
assurance against denial of service or service disruption attacks.

## State signing key

The state signing key is the most critical cryptographic key in the system.
After a system-defined period of time has elapsed, a 'epoch', briolette
system-wide state is updated.  This update includes the current epoch number (a
monotonically increasing 64-bit integer, usually based on wall-clock time), any
ticket group numbers that have been temporarily blocked from the system
(revoked), and a digest of the trust bundle: the keys and member group roots
for the remainder of the system that a client, or wallet, device must know.

The level of trust given to the state signing key enables a compromise between
in-the-field key rotation with minimal gossip overhead. A secondary signature
over the extended state (epoch) data may be appropriate to introduce if the
risk introduced is too high.

### Installation

The initial state signing key is installed on the wallet device by the wallet
vendor or through an out-of-band installation process.  Knowledge of the state
server (clerk) and the state signing key is all that is required for a
certified wallet to participate in different briolette systems.

See discussion of the 'Network Access Credential' for more.

### Usage

The state signing key does not need to be online and may be air gapped. The
data it signs is fixed and well-formed, so the process for using the signing
key, or keys, may be accompanied by additional software validation both on and
off the signing infrastructure.  The signer operates over the next epoch, a
bitfield of revoked groups, and the extended epoch data cryptographic hash.
The extended epoch data, the trust bundle, contains the all other signing keys
and member group roots, as well as the alternative state signing keys.

Epoch updates are not expected in real-time and as such, the generation of
the new epoch data and signing process may be subject to high levels of
assurance.

## Member credentials

A member credential is a member secret `s`, committed to in a leaf:

    leaf = H("member" ‖ s ‖ r ‖ pk_hw)

A registrar collects leaves into batches.  When a batch seals, the registrar
publishes the SHA-256 Merkle root over its leaves.  The root is the group: the
trust bundle lists it, with the date until which it is trusted.  The registrar
checks the attestation of `pk_hw`, the wallet's hardware key, before adding a
leaf, and can revoke one member by reissuing its batch without that leaf.

A member credential is never shown.  The wallet proves, in zero knowledge, that
its leaf is under a listed root, that its pseudonym is `HMAC(s, basename)`, and
that `pk_hw` signed the request.  The basename sets what the pseudonym links.

Each wallet holds two member credentials, with separate secrets and groups, for
two uses: network access and token transfer.  Other uses, such as binding a
user's identity, would take a member credential with their own policy.

## Hardware key

The wallet's hardware key, `pk_hw`, is a non-exportable P-256 key in the
wallet's secure hardware, which can require the user's PIN or biometric.  It
appears only inside member leaves and as a hidden part of each membership
proof.  A leaked member secret is useless without it.

## Network Access Credential (NAC) Registrar

Wallet vendors operate at least one NAC registrar.  It grants network access
credentials to wallets, by adding their leaves to its batches.  The briolette
system operator must accept the registrar's group roots for the credentials to
be used.

The registrar may require the wallet to have a proprietary key or perform some
other service to be accepted for credential issuance.

## Network Access Credential (NAC)

The NAC is a member credential used to connect to briolette operator services,
and is required for acquiring a token transfer credential.

Its pseudonyms use the basename `service ‖ epoch`.  This allows each service to
limit requests from any given wallet during an epoch without being able to
uniquely identify that wallet in the future, or link its use of one service to
another.

The NAC is proven directly only to the NAC clerk and the token transfer
registrar.  Other services are accessed with access tickets.  A proven double
spend closes the double spender's NAC group, and its members are issued new
NACs when they rejoin.

## Token Transfer Credential (TTC) Registrar

This registrar is usually operated by the system operator and grants token
transfer credentials to wallets.  Wallets will need to request a TTC upon
setup for a given operator and its request must be authenticated by the
wallet's NAC, under a fixed basename, so a wallet has one active TTC at a time.

## Token Transfer Credential (TTC)

The TTC is a member credential that makes ticket holders accountable for their
transfers.  It is proven once per value ticket request, never to peers.

For each value ticket, the TTC computes the ticket's pseudonym,
`nym_T = HMAC(s, H(root_T))`.  No other ticket uses that basename, so the
pseudonym links to nothing.  It identifies the ticket's holder only when the
holder answers a challenge, which it does only for valid double-spend evidence
against that ticket.

The TTC is kept through rejoins, so a challenge reaches a double spender in any
later epoch.  It is reissued only when its group is retired.

## Access ticket keys

For each service and epoch, the wallet generates a key and gets an access
ticket for it from the NAC clerk.  Calls to that service are signed with the
key.  The key is the wallet's pseudonym at that service for that epoch.

## Value ticket keys

For each value ticket, the wallet's hardware generates N single-use ML-DSA keys,
whose usage limit the hardware attests.  The ticket names the root of a hash
tree over them.  A token transferred to `(ticket, i)` can only be transferred
onward by `pk_i`, with one signature.

## Token Signing Key

The token signing key is the minting key.  It fixates the token descriptor data
with its signature and assigns the first recipient of a token.

## Ticket mint keys

Each ticket lifetime class has a ticket mint key, which mints that class's
tickets to a ticket treasury.

## Ticket treasury keys

A ticket treasury issues tickets by transfer, after checking a member
credential proof: a NAC proof for access tickets, and a TTC proof and the
keys' attestations for value tickets.  Its issuing signature covers the
ticket's key, or its root and `nym_T`.
