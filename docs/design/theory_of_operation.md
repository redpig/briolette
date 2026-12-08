# Theory of operation

This document describes the theory of operation for Briolette v2.  The entire
system is not implemented and there are many places for expanded investigation.
The prototype in `src/` implements v1, in which ECDAA credentials sign every
transfer.

## Token view

### Definition and creation

A token is a piece of metadata which is signed by a "mint". This process
confers value on the token, such a "5".  In addition, the mint also assigns
the first recipient of the token, such as a treasury or the caller performing a
withdrawal.

The initial signature, the token's "base", is an ML-DSA signature by a mint
key.  Wallets find the key among their trusted keys by its key ID, a hash of
the key, which the base carries.

### Transference

The token is then bound to the next recipient: a ticket, and a leaf index in
that ticket.  A ticket names the root of a hash tree over single-use signing
keys, `pk_1 … pk_N`, held in the recipient's wallet hardware.  Binding the
token to `(ticket, i)` commits to exactly one of those keys, `pk_i`, and only
`pk_i` can transfer the token onward.  The recipient assigns the indices, one
per incoming payment, and never reuses one.

To transfer, the holder signs once with `pk_i`.  The signature covers the root
of a hash tree of transfers.  The tree has a leaf for every token the holder
received at index `i`: each leaf transfers one token to a recipient's
`(ticket, index)` or back to one of the holder's own tickets.  Leaves are
salted, `H("transfer" ‖ salt ‖ transfer)`, and the tree is padded to a fixed
cap.  A recipient sees only its own leaves, and payments, change, and
self-transfers look the same.  Each token's new history entry carries:

  - the signature;
  - `pk_i` and its path to the ticket's root;
  - the token's own transfer and salt;
  - its path to the transaction root.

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

Each key signs once.  On wallet hardware that enforces single use, such as an
Android KeyMint or StrongBox key with a usage limit of one, a token state can't
be transferred twice.  Where hardware is compromised or doesn't enforce single
use, two different signatures by the same key over trees that both contain the
same token state are evidence of a double spend.  Anyone can check the evidence
offline, and it names the offending ticket.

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

A split divides one token state among several leaves of a single transaction
tree: for example, part of its value to a recipient and the rest back to one of
the holder's own tickets as change.  Each leaf carries its amount in a split
tag.  As a key signs once, a split is always one signature over all of its
leaves, never two signatures.  The tokenmap checks that the leaves for one
token state under one transaction root add up to the value before them.

A split reveals less than a fork of separate transfers would.  Each recipient
sees only its own leaf; the other leaves are salted hashes in a tree padded to
the cap.  The change goes to one of the holder's own tickets, so it looks like
any other payment, and a recipient can't tell which leaf, if any, is change.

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

### Online validation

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

### Trimming and Swapping

When a token's maximum history or its expiration is near, the participant will
want to refresh the the token for continued use.

There are two potential avenues with different tradeoffs.  One path is to trim
the token.  The participant will send a copy of the token to the trimming
server.  The server will "re-mint" the token with a new expiration and the
first recipient being the participant (or the intermediary trimming server).
This approach would ensure the participant would not lose access to the funds
in the event of network partitioning, but it leaves the participant with a
token that is potentially still valid for a few more transfers or prior to its
expiration. The secure wallet may be relied on to properly enforce the trim, but
it does create larger risks and potentially exposes "minting" keys to an online
service.

The other path is to provide a token swap.  The participant sends a copy of
their token to the swap service. The service returns a copy of a similar token.
If the participant is satisfied, it sends the signed transfer to the swap
server address/ticket and the swap server replies with the signed transfer of
the proposed token.  If a network disruption occurs, the participant will need
to retry the request with the pre-signed token which will be useless to them
until they are able to reach the swap server again. Additionally, the swap
server will need access to systems with tokens available for swapping.  While
the risk is lower than providing the ability to mint tokens, there will still
be operational risk to manage.  In many cases, it would make sense for entities
with tokens on hand and the ability to manage them to provide these services on
behalf of the briolette operator.

### Recovery

Because of calls to validation and trim/swap, the briolette operator will have
knowledge of the last known address for a token.  This means that the loss of a
wallet which contains tokens may be recovered from when the tokens have expired and
all tickets issued to the wallet have expired.  If the participant can prove they
were the owner of the lost wallet, e.g., via a pre-established cryptographic binding,
then the briolette operator can treat those lost tokens as "swapped" and issue
new tokens to the new wallet.

A token can also be stranded: transferred to an index whose single-use key has
already signed.  No key can move it, so its holder recovers it online from the
swap service.  The holder proves it holds the ticket the same way it answers a
challenge: it reveals its TTC pseudonym for the ticket's root, with a proof
that its TTC computed it, and the pseudonym must equal the ticket's `nym_T`.
The swap service checks with the tokenmap that the token state was never
spent, records it as recovered, and transfers a replacement to one of the
holder's current tickets.  If the used key later signs the stranded token on
compromised hardware, its two signatures are double-spend evidence like any
other.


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

Android KeyMint and StrongBox provide single-use and limited-use keys, with the
usage limit carried in the key's attestation.  Post-quantum single-use keys
need ML-DSA in the secure hardware.  Until it is available, single-use ECDSA
keys give the same enforcement and unlinkability; only forgery stays classical.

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
members.  When a batch seals, for example once per epoch, the registrar
publishes the SHA-256 Merkle root over the batch's leaves.  The root is the
group: the operator lists it in the trust bundle with the date until which it
is trusted.  A member proves membership with a zero-knowledge proof that its
leaf is under a listed root, without revealing which leaf.  Every proof also
verifies, inside the proof, a signature by `pk_hw` over the request, so a
leaked member secret is useless without the unlocked device.

A member credential is proven, never shown.  Each proof yields a pseudonym,
`HMAC(s, basename)`, and the basename sets what the pseudonym links:

  - **NAC:** `service ‖ epoch`, so a service can link one member's requests
    within an epoch and limit them.
  - **TTC:** `H(root_T)` for each value ticket, which no other ticket uses.  It
    links to nothing, and it identifies the holder only when the holder answers
    a challenge.

The NAC is issued by the wallet vendor's registrar.  To be able to send or
receive tokens, the wallet must also get a TTC from the token transfer
registrar, which is operated by the briolette operator.  The transfer registrar
checks a NAC proof under a fixed basename, so all of one NAC's TTC requests are
linked: a wallet has one active TTC at a time, unless its network registrar
enables the creation of multiple NACs.  This linkability, however, does not
reveal the identity of the device or the participant, but simply enforces
per-NAC limits.

The two credentials stay separate because their lifecycles differ.  A proven
double spend closes the member's NAC group, and the member is issued a new NAC
when it rejoins.  The TTC is kept through rejoins, so a challenge reaches a
double spender in any later epoch.  It is reissued only when its group is
retired.

### Shared system state and gossip

Every wallet has a baseline set of required shared state.  A wallet must know
what keys and proofs to trust and it must be able to fetch updates.  The
initial trust bundle is supplied during network registration.  The registrar
will provide the state service public keys and the URI to the state services
(and any other required services).

The state service will provide a signed update with an epoch, or time quantum.
This is the time quantum will be used to determine the window of time in which
expirations may occur or ticket issuance may be restricted.  It is also
the expected timeframe for state updates to be released.

The state will include a bare minimum of information and a secure digest to
extended information.  The base minimum is the information which will be
required to be shared between participant wallets on every transaction. It will
include the currrent epoch and a bitfield of group revocations.  Groups are
numbers stored in the tickets, discussed below. If a bit for a group is 1, then
peers will not accept token transfers with that ticket.  Additionally, the peers
may also reject tokens where there are tickets with that group in the same epoch
in the tokens history (which avoids differently compromised wallets from
colluding to "wash" double-spent tokens).

The extended information in an epoch is the trust bundle: the mint keys, the
ticket mint keys for each ticket lifetime class, the ticket treasury keys, and
the member group roots.  Each entry names its scheme and the date until which
it is trusted, which allows for server key rotation and group retirement in the
field.  It is sent only when its digest differs from the one a wallet holds.


### Ticketing

Every ticket is itself a token.  A ticket mint for each lifetime class mints
tickets to a ticket treasury, and the treasury issues each one by an ordinary
transfer to its holder.  Like any sender, the treasury checks its recipient
first.  Verifying a ticket checks the ticket mint's key and class, the
treasury's issuing signature, and the dates.

The same pattern runs at two layers:

  1. A member proves its credential to a clerk, once, with a pseudonym whose
     basename fits that clerk's purpose.
  2. After checking the proof, the clerk's ticket treasury issues tickets.
  3. The member uses the tickets with plain signatures.

**Access tickets.**  For each service and epoch, the wallet generates a key and
asks the NAC clerk for an access ticket for it.  The request carries a NAC proof
with the pseudonym `HMAC(s_NAC, service ‖ epoch)`, bound to the key.  The NAC
clerk is the one service accessed with the NAC directly.  It caps tickets per
pseudonym and issues an access ticket for that service, which expires with the
epoch.  A call to the service carries the access ticket and a signature under
its key.  The service checks both, and never sees a credential.  Access tickets
for different services come from separate requests, so the NAC clerk can't
link a member's use of one service to another.

**Value tickets.**  The wallet asks the value clerk for value tickets, using its
access ticket for the value clerk.  For each value ticket, the wallet's
hardware generates N single-use keys.  The ticket names `root_T`, the root of a
hash tree with leaves `H("key" ‖ pk_i)`, and `nym_T = HMAC(s_TTC, H(root_T))`.
The request carries one TTC proof covering its tickets.  The value ticket
treasury checks the TTC proof and each key's attestation before it issues the
ticket to `(root_T, nym_T)`.  Attestations stay with the treasury; they never
go into a ticket or a token.  A ticket whose keys are attested single-use says
so, and recipients may require it.

This ticket represents a destination for tokens.  When a wallet wishes
to receive tokens, it must present a valid ticket for the tokens to be bound to.
A ticket's keys are independent of the wallet's other tickets, so there is
limited linkability of the wallet though there is still traceability.  A given
wallet could transfer the tokens to themselves and a prior holder or a future
recipient would not be able to prove the wallet was the same.  The value clerk,
however, can link one member's value ticket requests within an epoch through
its access ticket.  The value ticket treasury sees the keys' attestations, and
could link one device's requests while its attestation key lasts.  On Android,
attestation keys are rotated every 14 days, so a wallet that requests value
tickets once per 14 days is not linked.  There are many ways to configure these
requests and the ticket contents which have ramifications on the system
privacy.  This is an area which can be improved upon considerably still.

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

Each payment needs an index the recipient has not used, and the key for it is
in the wallet holding the ticket's keys.  A point-of-sales device or webserver
can assign indices from a range it is given, without holding any keys.  A
merchant at a booth can show a static code for its ticket and display the
current index for the payer to enter or scan.

A sender paying a static address without contacting the recipient has no way
to learn an unused index.  Online, such addresses use an online-only ticket
class: its key is not single-use, any number of payments may arrive at it, and
tokens received there may only be transferred to the operator's swap service,
which checks the tokenmap before it accepts them.  The recipient sweeps the
ticket through the swap service into its other tickets.  A token sent to a
used index of an ordinary ticket is recovered as described under "Recovery".

Offline, with no device to assign an index, a static address uses a
derived-index ticket class.  The payment names only the ticket, and the index
comes from the key that signs the transfer:

    i = H("index" ‖ pk_source ‖ root_T) mod N

Any verifier recomputes `i` from the history entry, with no clock and no
contact with the recipient.  All of a payment's tokens share one source key,
so they land on one index and one signature can spend them all.  A payer can't
choose `i` without choosing its own single-use key, which it gets only by
requesting a ticket.  A payment that lands on an index whose key has already
signed is stranded and recovered online.  The more of its indices a recipient
spends before its ticket expires, the more payments strand: spending each
index as soon as it receives, M payments strand about M²/2N of them.  A
recipient that holds received tokens until it needs them, and a large N, keep
that low.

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
    answers by revealing `HMAC(s_TTC, H(root_T))` and proving it was computed
    under its TTC.  Only the double spender ever computed a pseudonym under
    that basename: an honest wallet's answer links to nothing, and the double
    spender's equals `nym_T`.  The TTC lasts across epochs, so this works
    however late the evidence arrives.  Wallets answer only challenges that
    come with valid evidence.
  - **Closing the group.** The registrar closes the double spender's NAC
    group, so it gets no new access tickets.  Honest members of the group are
    issued new NACs when they rejoin, after answering the challenge.  This also
    allows the briolette operator to request the wallet be provided for
    analysis to help root cause the double spending.
  - **One member.** A registrar can revoke a single member by reissuing its
    batch without that member's leaf and retiring the old root.

If a wallet's member secret is reported stolen, the registrar has the device
re-attested, the member answers every open challenge with its old TTC, and the
registrar excludes the old leaves and issues a new NAC and TTC bound to a new
hardware key.

### Extended network partitions

A partition takes away the clerks, the ticket treasuries, the registrars, the
tokenmap and new epochs.  Double-spend prevention keeps working, since the
hardware enforces single use offline, and tokens, tickets and evidence verify
against the last trust bundle each wallet holds.  Two things run out:

  - **Ticket lifetime.** Every ticket in a token's history must be current, so
    tokens stop verifying once their tickets expire.
  - **Indices.** Every payment received uses one of the recipient's unused
    indices, and every spend with change uses one of the payer's.

The partition a wallet can ride out is limited by its tickets' lifetime, or by
its unused indices, whichever runs out first.

A wallet may extend a ticket it already holds: one of the ticket's unused keys
signs an amendment adding a child root over fresh single-use keys, each with
its attestation.  The child inherits the parent's `nym_T`, class and expiry, so
it needs no new TTC proof, and evidence against a child key leads back to the
parent ticket.  Policy limits how deep and how often tickets are extended.
When the partition ends, every extended ticket traces back to one the treasury
issued.

## Cryptographic building blocks

  - **Signatures:** ML-DSA for the mints, ticket mints, ticket treasuries,
    epoch updates, and wallets' ticket keys.  Trusted keys are named by key ID
    and scheme.
  - **Hashes:** SHA-256, for ticket key trees, transaction trees, member
    commitments and group roots.
  - **Pseudonyms:** HMAC-SHA256 under the member secret.
  - **Membership proofs:** a hash-based zero-knowledge proof, such as
    Longfellow (sumcheck and Ligero, with SHA-256 Merkle commitments), of a
    leaf under a listed root, its pseudonym, and a signature by `pk_hw` over
    the request.  Membership and anonymity rest only on SHA-256.
  - **Hardware:** single-use keys whose usage limit is attested, and a P-256
    key that binds member credentials to the device.  `pk_hw` is never shown:
    it appears only inside the leaf hash and as a hidden part of each proof.

The ECDSA left in this design is the hidden `pk_hw` and the hardware
attestation chains the value ticket treasury checks.

### Sizes

With ML-DSA-44, N = 64 keys per ticket, and a cap of 8 tokens per transaction,
a transfer adds about 9 KB per token, including the new ticket the token
carries; about 3.3 KB with FN-DSA.  Membership and TTC proofs go only between a
wallet and a clerk: one per service per epoch, and one per value ticket
request.

## Open questions

  - A security proof for the composition: access tickets, value tickets over
    single-use keys, index addressing and the transaction tree, the challenge,
    and the evidence rule.
  - Anonymous attestation, so the value ticket treasury learns only that a
    genuine device made a ticket's keys.
  - ML-DSA single-use keys in StrongBox.
  - The cost of membership proofs on phones, and the size of a sealed batch
    that gives a useful anonymity set.
  - Sizing derived-index tickets: N, and when a recipient should spend from
    them, against the payments expected to strand.
  - Choosing N and the cap per index, which trade size against how often
    wallets request tickets.

## Pulling it together: an example flow

![This image shows the sequence flow from wallet registration to transference to validation.. It was generated from text which can be found in src/docs/design/interactions.uml.](interactions.png "example briolette interactions")
