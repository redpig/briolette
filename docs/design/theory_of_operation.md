# Theory of operation

This document describes the theory of operation for Briolette v2.  The entire
system is not implemented and there are many places for expanded investigation.
The `v1` tag marks the original protocol, in which ECDAA credentials sign every
transfer; the prototype in `src/` still implements it.

## Building blocks and rules

Briolette v2 is built from four things:

  1. **Published roots.** An authority (a registrar, a ticket treasury, the
     mint, the tokenmap) seals what it issued in a period into a SHA-256 Merkle
     tree and signs the root.  Roots are chained across periods, for example in
     a Merkle mountain range, so old roots stay checkable from a few peaks.
  2. **Single-use client keys.** Generated and attested in wallet hardware, each
     signs at most once.
  3. **Member credentials.** A member secret committed in a leaf of a
     registrar's sealed batch, proven in zero knowledge with an HMAC pseudonym.
  4. **Hash trees.** A ticket's key tree, ordered and summed transaction trees,
     and issuance trees.

and follows six rules:

  1. Authorities sign roots, never individual objects.
  2. Every object is a leaf with a path to a root the trust bundle holds.
  3. Every value action is one single-use signature over a tree.  Access keys
     are the exception: reused, but linkable only within one service and epoch.
  4. The payer's single-use signature fixes which keys may spend a token next.
  5. Anonymous credentials are proven only to clerks; objects carry pseudonyms,
     never credentials or proofs.
  6. Evidence of a double spend is a fork in some history.

## Token view

### Definition and creation

A token is a piece of metadata which is issued by a "mint". This process
confers value on the token, such a "5".  In addition, the mint also assigns
the first recipient of the token, such as a treasury or the caller performing a
withdrawal.

The mint doesn't sign each token.  It seals the tokens it mints into its
issuance root, and a token starts as a leaf of that root with its path.  Wallets
verify a token's start by hashing the leaf up its path to the mint's root in
their trust bundle.

### Transference

A token is bound to a ticket.  A ticket names `root_T`, the root of a hash tree
over N single-use signing keys held in its holder's wallet hardware, and the
ticket is itself a leaf, with a path to the root its treasury published.  Its
identity, `ticket_id`, is a hash of `root_T` and all of its fields, so a ticket
can't be presented with different parameters to different peers.

The payer binds the token to the recipient's `ticket_id` inside its own
single-use signature, so the binding is fixed exactly once.  The binding is
`(ticket_id, seed, j_1)`: the seed is `H(pk_payer)`, and `j_1` is the first
candidate the recipient names in an interactive payment, an index it hasn't
used, or nothing in a static payment.  The binding fixes the sequence of
candidate keys in the recipient's ticket: `j_1` if named, then distinct indices
derived from the seed and `ticket_id`, excluding `j_1`, up to `p` in all.  All
the tokens in one payment share the sequence.

To transfer a token onward, its holder signs once, with the first candidate
whose key it hasn't used.  The signature covers the root of a transaction tree
that holds one leaf per token, ordered by key, and under each token's leaf a
summed subtree of its transfers: each to a recipient's ticket, or back to one
of the holder's own tickets, with its amount.  Every node binds the ranges and
sums of both its children into its hash:

    k′           = H(tree_salt ‖ "token" ‖ σ)
    token leaf   = H(tag_token ‖ k′ ‖ V ‖ S.sum ‖ S.h)          range [k′, k′]
    inner node   = H(tag_inner ‖ L.lo ‖ L.hi ‖ L.h ‖ R.lo ‖ R.hi ‖ R.h)
                                                       range [L.lo, R.hi]
    transfer     = H(tag_transfer ‖ salt ‖ transfer)            sum = amount
    sum node     = H(tag_sum ‖ L.sum ‖ L.h ‖ R.sum ‖ R.h)       sum = L.sum + R.sum
    signed root  = H(tag_root ‖ tree_salt ‖ root.lo ‖ root.hi ‖ root.h)

Here `σ` is the canonical encoding of the token's state, `V` its value, `S` the
root of its summed subtree, and `L` and `R` a node's children.  The key signs
`H(tag ‖ ticket_id ‖ index ‖ signed root)`, so its one signature can't be read
as signing anything else, and the salt is under it.

A verifier recomputes the path from the values its siblings supply, and takes
every range and sum it checks from a value bound into a hash it recomputed: a
leaf's range from its own key, and a node's range and sum from its children's.
At each inner node it checks `L.hi < R.lo`.  It checks that amounts are
non-negative and don't overflow, and that the token's subtree sums to `V`, its
value from its own history.  An absence proof is one path to a node whose
children satisfy `L.hi < k′ < R.lo`, or a signed root whose range excludes
`k′`.  Because every value a verifier relies on is bound into the hashes it
recomputes, any two paths in one tree see the same ranges and sums: a token
appears at most once, it can't be both in a tree and provably absent from it,
and its leaves can't exceed its value.  A binding weaker than this lets a
path claim any range or sum for a sibling it never opens, and two recipients
could each accept the same token from one tree.

Transfer leaves are salted, and the tree is padded to a fixed cap, counted in
leaves, with empty token leaves under random keys.  A recipient sees only its
own path, and payments, change, and self-transfers look the same.  Each hop the
token carries:

  - the spend entry that moved it: the key, its path to `root_T`, the root and
    the signature;
  - for each candidate the holder skipped, that key's spend entry and a proof
    that the token is absent from its tree;
  - the token's path in the transaction tree, with the ranges and sums along it;
  - its own transfer and salt;
  - the recipient's ticket leaf and path.

A recipient checks all of it before it accepts a payment.

Tokens may be transferred infinitely in theory, but in practice, there are two
constraints:

  1. Each verifiable proof of transfer is appended to the token causing it to grow in size.
  2. Each briolette system operator may put a maximum transfer limit on a token.

There are other softer constraints which may be applied as well, such as token
expiration. Additionally, tokens may only be transferred between systems which
prove they are allowed to send or receive those tokens.  A ticket is issued
only after its wallet proves that it holds a token transfer credential (TTC),
and only after the operator has checked that the ticket's keys are single-use
keys held in certified hardware.  This process is called ticketing.  For a
token to be valid, every ticket in its history must be valid, as well as every
transfer.

On wallet hardware that enforces single use, such as an Android KeyMint key
with a usage limit of one, a token state can't be transferred twice.  Take two
transfers of one state, by its candidates `t ≤ t′`.  If they use the same key,
there is one signature and one tree, which holds the token once.  Otherwise the
later transfer carries a proof that the token is absent from the earlier key's
only tree, which contains it: a contradiction.  This needs only per-key single
use, whoever chose the first candidate and whenever keys were used.  A token
can still be stranded, if all of its candidates are used before it is spent
(see "Recovery").

Where hardware is compromised or doesn't enforce single use, double spends are
detected instead.  Evidence is a fork:

  - two spend entries for one key;
  - two transfers of one token state;
  - one signed tree with a path that fails the ordering or sum checks, which
    only its signer can produce, since every value on the path is bound into
    the signed root.

Anyone can check the evidence offline, and it names the offending ticket.  A
recipient can verify offline that no wallet with genuine hardware could have
spent the tokens it receives twice, if every ticket in their history is
attested.  It can't verify that the hardware was genuine; that is what online
validation, evidence and challenges are for.

The ticket also carries a pseudonym, `nym_T`, which the holder's TTC computed
for that ticket alone.  It doesn't link the ticket to the holder's other
tickets.  The operator uses it to challenge the holder.  More details can be
found in the "wallet view" sections about ticketing and revocation.

#### Tagging: splitting and proof of possession (PoP)

Token transfers may carry other "tags" or labels along with them.  In most
cases, only the first transfer from the mint, the token base, carries critical
information, such as the expiration.  However, one tag may be used by any
wallet, and that's the "split" tag.  As wallets are expected to enforce the
security of the business logic and may be caught, as above, if they do not, we
can rely on the participants to "split" a token.

A split divides one token state among several leaves of its subtree in a
single transaction tree: for example, part of its value to a recipient and the
rest back to one of the holder's own tickets as change.  Each leaf carries its
amount in a split tag.  As a key signs once, a split is always one signature
over all of its leaves, never two signatures.  Each recipient checks, from the
sums on its path, that the leaves for the token add up to its value.

A split reveals less than a fork of separate transfers would.  Each recipient
sees its own leaf, and only salted hashes and subtotals for the others.  The
change goes to one of the holder's own tickets, so it looks like any other
payment, and a recipient can't tell which leaf, if any, is change.  It can
work out the total of the other leaves, as it could from the token's value
anyway.

Splits give the briolette operator choices.  Splits can be allowed or
disallowed.  If disallowed, all must be of different denominations and include
"change" or fractional amounts. If allowed, splits may be enabled for any
token, e.g., a 20 may become 17.90 and 2.10. Alternatively, splits may be
allowed explicitly for enabling change such that tokens are always either a
whole value or less than 1.00.  The approaches can be mixed too, such that any
token worth more than 1 can be split down to 1.  Then only tokens that are 1
can be split to be less than one.  These decisions will dictate what the "mint"
has to create as well as what logic the participant wallets will need to
transact efficiently.

A second interesting property of splits is the possibility of a 0 value
split. A split that yields the same value token and a 0 value token enables
any given wallet to prove that it possesses the token. The full value is
transferred back to the holder's own ticket and the empty value split is
sent to the recipient.  This can be useful to prove that funds are held, even
without a guarantee that they will be transferred.  (To limit abuse of 0 value
splits, a maximum transfer limit is strongly recommended.  Otherwise, an
infinite amount of token history can be generated without any real cost to the
attacker.)

### Online validation and checkpoints

Tokens may always be cryptographically verified locally by any participating
device.  Tokens themselves are not secret and can be shared without the risk of
theft or abuse. However, if a wallet is abused, there is a risk that a
cryptographically valid token may be double spent. Participants may be online
or offline at any point, but if they wish to confirm that the tokens they hold
are not double spent (or counterfeit), they can submit them to a validation
server.  The tokens are not transferred to the server, but merely a full copy
of the metadata and provenance is sent.  This allows the validation server to
maintain a viewpoint on the state of tokens across the system and then inform the
caller if their token has been double spent.

The tokenmap records every spend entry it sees, including those of skipped
candidates, so a broken key's two trees meet there.  It also seals the latest
state of each token it has validated into a checkpoint root.  A checkpoint leaf
carries the token's identity, state and value, and its whole binding,
`(ticket_id, seed, j_1)`.  Once the wallet fetches the leaf's path, it can drop
the token's history before the checkpoint.  The binding is the same either
way, so a checkpoint can't give a token a second way to be spent.  A token's
size is then bounded by the hops since it was last validated.

If a token is detected as double spent, the validation server cannot "take" the
token from the caller, but it can issue a challenge for the double spender to
the necessary services as well as issue ticket group revocation across all
participants.  This combination will lead to the tokens being removed from
circulation.  The validation server will offer a destination ticket and address
for the caller to transfer the token to as it is not a legitimate token.
However, without requiring a proof of possession, there is no way for the
briolette operator to enforce transfer on the caller.

The validation server does not require a proof of possession to allow it to be
called with tokens before they are received.  When a retail transaction occurs,
the spender may propose the tokens to settle with.  If the recipient is online,
they can perform a best-effort validation prior to accepting the funds.  This
would not be possible with a required PoP.

### Swapping

When a token's expiration is near, or its history is long and it can't be
validated, the participant will want to refresh the token for continued use.

The participant sends a copy of their token to the swap service. The service
returns a copy of a similar token.  If the participant is satisfied, it sends
the signed transfer to the swap server's ticket and the swap server replies
with the signed transfer of the proposed token.  If a network disruption
occurs, the participant will need to retry the request with the pre-signed
token which will be useless to them until they are able to reach the swap
server again. Additionally, the swap server will need access to systems with
tokens available for swapping.  While the risk is lower than providing the
ability to mint tokens, there will still be operational risk to manage.  In
many cases, it would make sense for entities with tokens on hand and the
ability to manage them to provide these services on behalf of the briolette
operator.

### Recovery

Because of calls to validation and swap, the briolette operator will have
knowledge of the last known address for a token.  This means that the loss of a
wallet which contains tokens may be recovered from when the tokens have expired and
all tickets issued to the wallet have expired.  If the participant can prove they
were the owner of the lost wallet, e.g., via a pre-established cryptographic binding,
then the briolette operator can treat those lost tokens as "swapped" and issue
new tokens to the new wallet.

A token can also be stranded: every one of its candidate keys has signed a tree
without it.  No key can move it, so its holder claims it at the swap service.
The holder proves it holds the ticket: it reveals its TTC pseudonym for the
ticket's root, with a proof that its TTC computed it, and the pseudonym must
equal the ticket's `nym_T`.  It also shows the candidates' spend entries, with
the token absent from each.  The swap service records the claim as a spend of
that token state, but issues a replacement only after the ticket has expired
and a sync window has passed, so a spend made offline has had time to reach
the tokenmap.  If the token state was spent, the claim and the spend together
are evidence against the holder, whom the claim's proof identifies.


## Wallet view

Following the token provided a holistic view of the system, but it only hinted
at some of the wallet requirements. This section will focus on the places which were not
covered above.

### Requirements

Wallets are expected to be a combination of software and hardware which
provides assurance around cryptographic operations, storage, and specific
briolette business logic -- no double spending or out of range splits.  The
assurances are meant to limit the risk the briolette operator is taking on
while also protect participants, or wallet users, from loss due to software
compromise.

From its secure hardware, a wallet needs:

  - non-exportable keys;
  - single-use signing keys, whose usage limit the hardware attests;
  - a P-256 key that can require the user's PIN or biometric, which binds the
    wallet's member credentials to the device.

Android's KeyMint can limit a key to a single use, on devices that support the
feature, and the limit appears in the key's attestation.  Whether larger usage
limits are enforced in secure hardware, rather than by the operating system,
is unconfirmed.  Post-quantum single-use keys need ML-DSA in the secure
hardware; it is available in some TEEs, but not yet in StrongBox.  Until then,
single-use ECDSA keys give the same enforcement and unlinkability, but an
attacker able to forge ECDSA could forge transfers, and with them evidence
that frames honest members.

A wallet keeps every transaction tree it signed for as long as the ticket is
valid: without the tree, a key can prove neither that a token is in it nor
that it is absent, and the tokens that depend on it can't be moved or claimed.
That loss falls on the wallet.

Membership proofs are computed on the host, with a hash-based zero-knowledge
proof system (see "Cryptographic building blocks" below).

### Registration

The wallet must be provisioned with some key matter in its factory such that it
can prove to a registrar that it is a compliant wallet. This process, often
called remote attestation, should take place with a briolette network
registrar.  The network registrar takes in required information in order to
allow a given wallet to connect to other briolette network services.  The
registrar issues a credential to the wallet which allows it to prove to the
other services that it is allowed to interact with them.  The credential must
also carry a binding to the wallet vendor and/or wallet device class.

Briolette has one kind of anonymous credential, the member credential.  A
wallet holds two of them, for two uses: the network access credential (NAC) and
the token transfer credential (TTC).  Each is a member secret `s` and a
commitment to it:

    leaf = H("member" ‖ s ‖ r ‖ pk_hw)

where `r` is random and `pk_hw` is the wallet's hardware P-256 key.  The
registrar checks `pk_hw`'s attestation and adds the leaf to its next batch of
members.  When a batch seals, at the start of an epoch, the registrar
publishes the SHA-256 Merkle root over the batch's leaves.  The root is the
group: the operator lists it in the trust bundle with the date until which it
is trusted.  A member proves membership with a zero-knowledge proof that its
leaf is under a listed root, without revealing which leaf.  Every proof also
verifies, inside the proof, a signature by `pk_hw` over the request, so a
leaked member secret can't be used to impersonate the member or frame it
without the unlocked device.  It does expose the member's privacy: anyone
holding a TTC secret can test it against every ticket's `nym_T` and link the
member's tickets, and a NAC secret links its access pseudonyms the same way.

A member credential is proven, never shown.  Each proof yields a pseudonym,
`HMAC(s, basename)`, and the basename sets what the pseudonym links:

  - **NAC:** `service ‖ epoch`, so a service can link one member's requests
    within an epoch and limit them.
  - **TTC:** `H(root_T)` for each value ticket, which no other ticket uses.  It
    links to nothing, and it identifies the holder only by the holder failing
    a challenge.

The NAC is issued by the wallet vendor's registrar.  To be able to send or
receive tokens, the wallet must also get a TTC from the token transfer
registrar, which is operated by the briolette operator.  The transfer registrar
checks a NAC proof under a fixed basename, so all of one NAC's TTC requests are
linked: a wallet has one active TTC at a time, unless its network registrar
enables the creation of multiple NACs.  The same proof shows that the NAC and
TTC leaves commit to the same `pk_hw`.  This linkability, however, does not
reveal the identity of the device or the participant, but simply enforces
per-NAC limits.

A wallet keeps its member secrets for good.  Whenever a credential is
reissued, on a rejoin, when a group is retired, or after a theft, the new leaf
commits to the same `s` with a new `r`, group, and possibly `pk_hw`, and the
wallet proves in zero knowledge that it knows the `s` of an earlier leaf.  So
the fixed-basename pseudonym the transfer registrar sees stays the same across
rejoins, and a challenge reaches the same TTC however late it arrives.  The
secrets are backed up so that a lost device can be recovered: with the user
(for example, encrypted to a passkey), with the member's recovery identity,
escrowed with the registrar, or split between them.

At enrollment, a member may name another wallet as its recovery identity.  To
re-bind the member's credentials to a new device, the recovery identity
authorizes it.

The two credentials stay separate because their lifecycles differ.  A proven
double spend closes the member's NAC group, and the member is issued a new NAC,
in a new group, when it rejoins.  The TTC is kept through rejoins, so a
challenge reaches a double spender in any later epoch.  It is reissued only
when its group is retired.

An autonomous agent can be a member as a person is: it proves hardware security
(attested single-use keys and `pk_hw`, from a phone or a hardware security
module whose attestation roots the trust bundle lists) and passes the
registrar's agent KYC.  Otherwise an agent pays from a ticket delegated to it
by a member.

### Shared system state and gossip

Every wallet has a baseline set of required shared state.  A wallet must know
what keys and proofs to trust and it must be able to fetch updates.  The
initial trust bundle is supplied during network registration.  The registrar
will provide the state service public keys and the URI to the state services
(and any other required services).

The state service will provide a signed update with an epoch, or time quantum.
Epochs overlap: each lasts L, and a new one starts every L/2, so two are live
at any time.  Every issuance root is sealed when an epoch starts, and an object
belongs to the epoch that starts right after its root is sealed, valid for that
epoch's whole window.  So a new member, or a wallet that ran low, never waits
more than L/2 for a new object, and a wallet's current objects stay valid while
the next epoch's are issued.  The epoch update comes every L/2.

The state will include a bare minimum of information and a secure digest to
extended information.  The base minimum is the information which will be
required to be shared between participant wallets on every transaction. It will
include the currrent epoch and a bitfield of group revocations.  Groups are
numbers stored in the tickets, discussed below. If a bit for a group is 1, then
peers will not accept token transfers with that ticket.  Additionally, the peers
may also reject tokens where there are tickets with that group in the same epoch
in the tokens history (which avoids differently compromised wallets from
colluding to "wash" double-spent tokens).

The extended information in an epoch is the trust bundle: the current roots of
the registrars, ticket treasuries, NAC clerk, mint and tokenmap; the peaks of
their chains; the keys that sign those roots and the epoch updates, each by key
ID and scheme with the date until which it is trusted; and the hardware
attestation roots.  It is sent only when its digest differs from the one a
wallet holds.  A verifier whose bundle is older than a ticket's root, as in a
partition, takes the signed root update attached by the payer.

Each root is signed by the authority that sealed it, so issuance stays
accountable to its issuer.  An authority, or a ticket class, may also publish
its leaves, which makes issuance, and the money supply, auditable by anyone, at
the cost of revealing volumes and every ticket's `nym_T`.


### Ticketing

Every ticket is a leaf in an issuance root.  Verifying a ticket hashes it up
its path to that root, and checks its class and dates.

The same pattern runs at two layers:

  1. A member proves its credential to a clerk, once, with a pseudonym whose
     basename fits that clerk's purpose.
  2. After checking the proof, the clerk's ticket treasury issues tickets into
     its next root.
  3. The member uses the tickets with plain signatures.

**Access tickets.**  For each service and epoch, the wallet generates a key and
asks the NAC clerk for an access ticket for it.  The request carries a NAC proof
with the pseudonym `HMAC(s_NAC, service ‖ epoch)`, bound to the key.  The NAC
clerk is the one service accessed with the NAC directly.  It caps tickets per
pseudonym, at half the per-epoch rate since two epochs are live, and seals the
access ticket into its root at that epoch's start.  The wallet reuses the key
for every call to that service during the epoch, so the service can link those
calls and limit them, and nothing else: keys for different services or epochs
are independent.  A call to the service carries the access ticket's leaf and
path and a signature by its key.  The service checks both, and never sees a
credential.  Access tickets for different services come from separate
requests, so the NAC clerk can't link a member's use of one service to
another.

**Value tickets.**  The wallet asks the value clerk for value tickets, using its
access ticket for the value clerk.  For each value ticket, the wallet's
hardware generates N single-use keys.  The ticket names `root_T`, the root of a
fixed-depth hash tree with leaves `H("key" ‖ index ‖ pk_i)`, and
`nym_T = HMAC(s_TTC, H(root_T))`.  The request carries one TTC proof covering
its tickets.  The value ticket treasury checks the TTC proof and each key's
attestation, with the usage limit in the attestation's hardware-enforced list,
then seals the ticket into its next issuance root.  It never issues a `root_T`
twice.  Attestations stay with the treasury; they go into a token only for
tickets extended during a partition (see "Extended network partitions").  A
ticket whose keys are attested single-use says so, and recipients may require
it.

This ticket represents a destination for tokens.  When a wallet wishes
to receive tokens, it must present a valid ticket for the tokens to be bound to.
A ticket's keys are independent of the wallet's other tickets, so there is
limited linkability of the wallet though there is still traceability.  A given
wallet could transfer the tokens to themselves and a prior holder or a future
recipient would not be able to prove the wallet was the same.  The value clerk,
however, can link one member's value ticket requests within an epoch through
its access ticket.  The value ticket treasury sees the keys' attestations, and
could link one device's requests, across epochs, while its attestation key
lasts.  Google states that Android's remotely provisioned attestation keys are
scoped to an app and rotated every 14 days, which would bound that linkage; a
wallet that requests value tickets at most once per rotation would not be
linked.  There are many ways to configure these requests and the ticket
contents which have ramifications on the system privacy.  This is an area which
can be improved upon considerably still.

Tickets do not only contain the keys' root.  They also contain an expiration
and may contain other policy constraints.  For instance, each ticket may have a
maximum transaction size.  It would not mean the ticket cannot be used
repeatedly to exceed the limit, but this abuse would become visible to the
briolette operator, which may then challenge the ticket's holder.  However,
even without a penalty, these policies can ensure common practices are upheld
in the majority of transactions.

Tickets will also contain randomly assigned groups (though this assignment
process is an interesting area to make changes).  The value clerk will keep a
mapping from the group numbers it assigned to the access ticket that
authenticated each request.  As indicated above, this allows for revocation of
a double spender's other groups from the same epoch, but only as long as the
tickets associated with the groups are valid.

Tokens can be linked to each other, and each service's schema and policy say
which tokens it requires.  A service may require an access ticket alone, or an
access ticket together with another kind of token, such as a payment for a
metered service.

There are some open questions around token transfer from expired tickets.  In
general, it is likely that any tokens held for an extended period should be
transferred between tickets.  However, a swap service would also support
swapping tokens from expired tickets to new tickets by honoring expired ticket
transfers.

### Fixed addresses delegation

Reuse of tickets will make all the transactions linkable to each other via the
ticket. However, this may be acceptable in some usecases.  For instance, a
participant may want to exchange payment addresses with a peer.  They could
send them a QR code of one of their tickets.  Then, in the future, the peer
could send funds without first directly negotiation with the other participants
wallet.  This would require that the wallet requests one or more longer lived
tickets.

Peer addressing is not the only usecase. Longer lived tickets have utility in
the retail space.  A ticket may contain the tax identifier or other
information the briolette operator may have validated for a business.  With
this information in a ticket, a retail customer may be sure they are
transferring tokens to the merchant they are at.  Additionally, since there are
no secrets laden in tokens, these longer lived tickets could be stored in
point-of-sales devices or webservers where tokens may be transferred (and
validated!) even though the host itself does not have a valid wallet.

A payment to a static ticket needs nothing from the recipient: the payer binds
it to the ticket, and its candidates follow.  A point-of-sales device holds only
tickets, runs the transaction protocol, and verifies the payment completely,
but can't spend it; the wallet holding the keys spends it later.  At a booth, a
QR code next to the merchant's terminal only bootstraps the exchange, and the
terminal may name the first candidate as in any interactive payment.  A QR code
with no terminal, such as on a billboard, works the same way: the payment
reaches the merchant through the tokenmap, once the payer's wallet syncs, or as
a receipt a camera at the code can read.

Static payments don't name a first candidate, so some of their candidates may
already be used, and each skipped candidate adds a spend entry to the hop.  At
used fraction `u`, a static payment skips `u/(1−u)` candidates on average, so a
wallet retires a static ticket at about half used.

A forwarding ticket is a ticket whose key leaves each also commit a
destination ticket.  Its keys may only forward a received token to their
destination, under the same candidate rule, so a compromised host holding it
can't divert value or forward one token twice.  Its keys must be attested.

### Delegated wallets

A member can delegate funds to a software wallet, such as a web browser, a
server, or an agent without its own credential.  Its wallet requests a ticket
for the software wallet's key with its own TTC, under a tightly constrained
policy: a value cap, a short expiration, and a few allowed destinations.  The
ticket's class says its key is unattested.

A delegated ticket gives detection, not prevention.  A double spend by its key
is a fork in its spend entries, and the evidence names the ticket.  Evidence
against a delegated ticket revokes that ticket's group and identifies the
delegating member, through `nym_T`, as liable for the loss.  It doesn't close
the delegator's NAC group, since a compromised browser says nothing about the
delegator's hardware.  Recipients choose by class: accept, validate online
first, or refuse.  A recipient can check a transfer against the ticket's
policy, but not how much else the key has spent, so the loss is bounded by
what is sent to the ticket and by its expiration.

### Revocation

Both the shared state and ticketing sections have covered how revocation
happens.  These sections, however, are incomplete.  Quick revocation in the
field via gossiped state is necessary, but what happens next?  When a
revocation occurs, the gossiping system is meant to quickly reduce the abuse
possible in the field.  It is meant to fill the gap before the tickets expire
-- especially for long lived tickets.  Revocation in the field is expensive,
however, and undesirable to carry over time.  Instead, the more effective
revocation is enforced at the network service layer.

Double-spend evidence names a ticket, and with it `(H(root_T), nym_T)`.  From
there:

  - **Within the epoch.** The value clerk finds the access ticket that
    authenticated the ticket's request, and the member's other requests that
    epoch under the same access ticket.  It revokes their groups.
  - **In any later epoch.** The operator issues a challenge with the evidence.
    When a wallet next requests value tickets, or rejoins at its registrar, it
    answers by proving, under its TTC, that `HMAC(s_TTC, H(root_T))` is not
    equal to `nym_T`, without revealing it.  Only the double spender ever
    computed a pseudonym under that basename, so only it can't give the
    proof, and an honest wallet's answer reveals nothing.  The TTC lasts
    across epochs, so this works however late the evidence arrives.  Wallets
    answer only challenges that come with valid evidence.
  - **Closing the group.** The registrar closes the double spender's NAC
    group, so it gets no new access tickets.  Honest members of the group are
    issued new NACs when they rejoin.  The rejoin proof covers both
    credentials: the wallet's TTC, shown to share the NAC's `pk_hw`, answers
    every open challenge, and a wallet whose fixed-basename pseudonym the
    transfer registrar has seen can't rejoin without it.  This also allows
    the briolette operator to request the wallet be provided for analysis to
    help root cause the double spending.
  - **One member.** A registrar can revoke a single member by reissuing its
    batch without that member's leaf and retiring the old root.  The other
    members fetch their new paths before the old root's trust date passes.

If a wallet's device is stolen or lost, its credentials are re-bound to a new
device.  The member's recovery identity authorizes the re-binding, or the
registrar confirms the owner out of band, for instance through the wallet
vendor's account; and the new device is attested.  The wallet restores its
member secrets from backup, proves it knows them, and answers every open
challenge.  The registrar then excludes the old leaves and enrolls new ones
with the same secrets and the new device's `pk_hw`.  As the TTC secret is
unchanged, evidence that arrives later still reaches it.

### Extended network partitions

A partition takes away the clerks, the ticket treasuries, the registrars, the
tokenmap and new roots.  Double-spend prevention keeps working for tickets
with attested single-use keys, since the hardware enforces single use offline,
and tokens, tickets and evidence verify against the last trust bundle each
wallet holds.  Two things run out:

  - **Ticket lifetime.** Every ticket in a token's history must be current, so
    tokens stop verifying once their tickets expire.
  - **Keys.** Every payment received binds to candidate keys, and every spend
    uses one.

The partition a wallet can ride out is limited by its tickets' lifetime, or by
its unused keys, whichever runs out first.

A wallet may extend a ticket it already holds, if the ticket's keys are
attested single-use: one of the ticket's unused keys signs, under the extension
tag, a child root over fresh single-use keys.  The child is a separate ticket,
for new payments only; tokens bound to the parent are still spent only by the
parent's keys, and a key that signed an extension counts as an absence proof
for every token.  The child inherits the parent's `nym_T`, class, expiry, groups
and policy, so it needs no new TTC proof, revocation of the parent's groups
reaches it, and evidence against a child key leads back to the parent ticket.
With no treasury to check the child keys' attestations, each token spent by a
child key carries that key's attestation, and recipients check it against the
attestation roots in the trust bundle.  Those attestations let later holders
link one device's extended tickets while its attestation key lasts.  An
extension adds keys, not lifetime.  Policy limits how deep and how often
tickets are extended.  When the partition ends, every extended ticket traces
back to one the treasury issued.

## Cryptographic building blocks

  - **Signatures:** authorities sign roots and epoch updates with ML-DSA.
    Wallets' ticket keys are ML-DSA once the hardware supports it, and ECDSA
    P-256 until then.  Trusted keys are named by key ID and scheme.
  - **Hashes:** SHA-256, for issuance roots and their chains, ticket key trees,
    transaction trees (with key ranges and sums in their nodes), member
    commitments and group roots.
  - **Pseudonyms:** HMAC-SHA256 under the member secret.
  - **Membership proofs:** a hash-based zero-knowledge proof, such as
    Longfellow (sumcheck and Ligero, with SHA-256 Merkle commitments), of a
    leaf under a listed root, its pseudonym, and a signature by `pk_hw` over
    the request.  The membership statement and its pseudonyms rest only on
    SHA-256.  The proof system is designed to be post-quantum, but that is its
    authors' position, not a published proof; its circuits for Briolette are
    not yet written, measured or audited; and its witness generation makes no
    constant-time guarantee.
  - **Hardware:** single-use keys whose usage limit is attested, and a P-256
    key that binds member credentials to the device.  `pk_hw` is never public:
    the registrars see it at enrollment, and otherwise it appears only inside
    the leaf hash and as a hidden part of each proof.

What remains classical: the `pk_hw` signature verified inside each proof, the
hardware attestation chains (ECDSA and RSA) the value ticket treasury checks,
and single-use ECDSA keys until ML-DSA is available in the hardware.  An
attacker able to forge attestations could get tickets for keys that only claim
to be single-use, so double-spend prevention and ticket issuance are sound
only classically.

### Sizes

These are estimates, with N = 64 keys per ticket, a cap of 8 leaves per
transaction tree, and 2^24 leaves per issuance root.  A ticket leaf with its
path is about 0.9 KB.  A hop adds about 5.2 KB with ML-DSA-44, of which 3.7 KB
is the spending key and its signature; about 3.0 KB with FN-DSA, once FIPS 206
is final; and about 1.5 KB with interim ECDSA keys.  A token at a checkpoint is
about 1.7 KB, so with ML-DSA-44 a token two hops past its last checkpoint is
about 12 KB.  Each skipped candidate adds about 4.2 KB with ML-DSA-44.
Membership and TTC proofs go only between a wallet and a clerk: one per service
per epoch, and one per value ticket request.

## Open questions

  - A written security proof of the composition: issuance roots, value tickets
    over single-use keys, candidates and absence proofs, the ordered and summed
    transaction tree (or a sparse Merkle tree instead), checkpoints, the
    challenge, and the evidence rules.
  - Anonymous attestation, so the value ticket treasury learns only that a
    genuine device made a ticket's keys.
  - ML-DSA or FN-DSA single-use keys in StrongBox.
  - The cost of membership proofs on phones, and the size of a sealed batch
    that gives a useful anonymity set.
  - The epoch length L, which sets the latency of new objects, the linkage
    window of an access key, and how often wallets sync.
  - The format of payment receipts for QR codes with no terminal.
  - Escaping a challenge by registering a new device, with new member secrets:
    the cost is a new attested device, but nothing links it to the old one.
  - The sync window before a stranded token is replaced.
  - Choosing N, p, the cap, and when to retire static tickets.
  - Whether a transfer limit is still wanted for tokens that are never
    validated.

## Pulling it together: an example flow

![This image shows the sequence flow from wallet registration to transference to validation.. It was generated from text which can be found in src/docs/design/interactions.uml.](interactions.png "example briolette interactions")
