--------------------------- MODULE ForkDetection ---------------------------
(*
 * Formal model of briolette's TokenMap fork-detection decision tree
 * (src/tokenmap/src/server.rs: update_impl, token_is_known,
 * token_is_extension, token_get_fork, token_is_second_split, and
 * Token::effective_amount_at in src/proto/src/briolette/token.rs).
 *
 * Every submission is classified into exactly one category:
 *   0. Rejected    — the token's split tags are invalid on their own
 *   1. New         — first time the token is seen
 *   2. Known       — candidate history is a prefix of a stored view
 *   3. Extension   — a stored view is a strict prefix of the candidate
 *   4. ValidSplit  — at the deepest fork with the stored views, both sides
 *                    carry a split tag, the two sum to the value carried
 *                    just before the fork, and no third branch exists there
 *   5. DoubleSpend — any other fork; the candidate is stored and the token
 *                    is revoked
 *
 * Split rules: a split tag sets the value carried from that transfer on.
 * It may be zero, but never more than the value carried before it, so the
 * value can only shrink along a history.
 *
 * Cryptographic signatures are abstracted: history entries are compared by
 * their abstract identity (signature and split tag together, since the
 * split tag is part of the signed transfer), not by byte content.
 *)
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS
    TokenIds,         \* Set of token identifiers
    Sigs,             \* Set of abstract signature values
    MaxHistory,       \* Maximum history length
    MaxValue,         \* Maximum token denomination
    MaxSubmissions    \* Maximum submissions to process

ASSUME MaxHistory \in Nat /\ MaxHistory >= 1
ASSUME MaxValue \in Nat /\ MaxValue >= 2
ASSUME MaxSubmissions \in Nat /\ MaxSubmissions >= 1

\* A history entry has a signature and an optional split tag.
NoSplit == -1
HistoryEntry == [sig: Sigs, splitValue: {NoSplit} \union 0..MaxValue]

HasSplit(e) == e.splitValue # NoSplit

\* Bounded sequences: all sequences of HistoryEntry with length 1..n
BSeq(S, n) == UNION {[1..i -> S] : i \in 1..n}

VARIABLES
    tokenMap,       \* TokenId -> set of [history, value] records
    revocations,    \* Set of detected double-spend token IDs
    submitted,      \* Number of submissions processed
    classifications \* Sequence of classification results for audit

vars == <<tokenMap, revocations, submitted, classifications>>

\* -----------------------------------------------------------------------
\* Effective value
\* -----------------------------------------------------------------------

\* Value carried after the first n entries of hist (n = 0 is the denomination).
RECURSIVE EffectiveAt(_, _, _)
EffectiveAt(hist, value, n) ==
    IF n = 0 THEN value
    ELSE IF HasSplit(hist[n]) THEN hist[n].splitValue
    ELSE EffectiveAt(hist, value, n - 1)

\* Every split is at most the value carried before it.
ValidAmounts(hist, value) ==
    \A n \in 1..Len(hist):
        HasSplit(hist[n]) => hist[n].splitValue <= EffectiveAt(hist, value, n - 1)

\* -----------------------------------------------------------------------
\* Helper operators
\* -----------------------------------------------------------------------

\* Is sequence a a prefix of sequence b?
IsPrefix(a, b) ==
    /\ Len(a) <= Len(b)
    /\ \A i \in 1..Len(a): a[i] = b[i]

\* Is sequence a a strict prefix of sequence b?
IsStrictPrefix(a, b) ==
    /\ Len(a) < Len(b)
    /\ IsPrefix(a, b)

\* First position where two histories differ; 0 if one is a prefix of the other.
ForkIndex(a, b) ==
    LET minLen == IF Len(a) <= Len(b) THEN Len(a) ELSE Len(b)
        forkPositions == {i \in 1..minLen : a[i] # b[i]}
    IN IF forkPositions = {} THEN 0
       ELSE CHOOSE i \in forkPositions : \A j \in forkPositions : i <= j

SharesPrefix(a, b, n) == \A i \in 1..n: a[i] = b[i]

IsKnown(candHist, views) ==
    \E v \in views: IsPrefix(candHist, v.history)

ExtendedViews(candHist, views) ==
    {v \in views: IsStrictPrefix(v.history, candHist)}

\* Two entries at fork point fi form a valid split of the value carried
\* just before it.
ValidSplitAt(a, b, value, fi) ==
    /\ HasSplit(a[fi])
    /\ HasSplit(b[fi])
    /\ a[fi].splitValue + b[fi].splitValue = EffectiveAt(a, value, fi - 1)

\* The stored view the candidate forks from most deeply (token_get_fork).
DeepestFork(candHist, views) ==
    LET forked == {v \in views : ForkIndex(candHist, v.history) > 0}
    IN CHOOSE v \in forked :
         \A w \in forked : ForkIndex(candHist, w.history) <= ForkIndex(candHist, v.history)

\* token_is_second_split
IsSecondSplit(candHist, value, views) ==
    /\ \E v \in views : ForkIndex(candHist, v.history) > 0
    /\ LET known == DeepestFork(candHist, views)
           fi == ForkIndex(candHist, known.history)
       IN /\ ~\E w \in views :
                /\ Len(w.history) >= fi
                /\ SharesPrefix(w.history, candHist, fi - 1)
                /\ w.history[fi] # known.history[fi]
          /\ ValidSplitAt(candHist, known.history, value, fi)

\* -----------------------------------------------------------------------
\* Classification operator — the core decision tree
\* -----------------------------------------------------------------------
Classify(candHist, value, views) ==
    IF ~ValidAmounts(candHist, value)             THEN "Rejected"
    ELSE IF views = {}                            THEN "New"
    ELSE IF IsKnown(candHist, views)              THEN "Known"
    ELSE IF ExtendedViews(candHist, views) # {}   THEN "Extension"
    ELSE IF IsSecondSplit(candHist, value, views) THEN "ValidSplit"
    ELSE                                               "DoubleSpend"

\* -----------------------------------------------------------------------
\* Actions
\* -----------------------------------------------------------------------

\* Submit a token with no entry in tokenMap yet
SubmitNewToken(tid, hist, value) ==
    /\ tid \in TokenIds
    /\ tid \notin DOMAIN tokenMap
    /\ submitted < MaxSubmissions
    /\ LET class == Classify(hist, value, {})
       IN /\ classifications' = Append(classifications, class)
          /\ submitted' = submitted + 1
          /\ IF class = "New"
             THEN tokenMap' = [x \in DOMAIN tokenMap \union {tid} |->
                     IF x = tid THEN {[history |-> hist, value |-> value]}
                     ELSE tokenMap[x]]
             ELSE UNCHANGED tokenMap
          /\ UNCHANGED revocations

\* Submit a token that already has an entry in the tokenMap.
\* The denomination is fixed at minting, so all views share it.
SubmitExistingToken(tid, hist, value) ==
    /\ tid \in TokenIds
    /\ tid \in DOMAIN tokenMap
    /\ submitted < MaxSubmissions
    /\ \E v \in tokenMap[tid]: value = v.value
    /\ LET views == tokenMap[tid]
           class == Classify(hist, value, views)
       IN /\ classifications' = Append(classifications, class)
          /\ submitted' = submitted + 1
          /\ CASE class \in {"Rejected", "Known"} ->
                  /\ UNCHANGED tokenMap
                  /\ UNCHANGED revocations
               [] class = "Extension" ->
                  LET extended == CHOOSE v \in ExtendedViews(hist, views) : TRUE
                  IN /\ tokenMap' = [tokenMap EXCEPT
                         ![tid] = (views \ {extended}) \union
                                  {[history |-> hist, value |-> value]}]
                     /\ UNCHANGED revocations
               [] class = "ValidSplit" ->
                  /\ tokenMap' = [tokenMap EXCEPT
                       ![tid] = views \union {[history |-> hist, value |-> value]}]
                  /\ UNCHANGED revocations
               [] class = "DoubleSpend" ->
                  /\ tokenMap' = [tokenMap EXCEPT
                       ![tid] = views \union {[history |-> hist, value |-> value]}]
                  /\ revocations' = revocations \union {tid}

\* -----------------------------------------------------------------------
\* Specification
\* -----------------------------------------------------------------------

Init ==
    /\ tokenMap = [t \in {} |-> {}]
    /\ revocations = {}
    /\ submitted = 0
    /\ classifications = <<>>

\* Allow termination when all submissions have been processed
Terminated ==
    /\ submitted = MaxSubmissions
    /\ UNCHANGED vars

Next ==
    \/ Terminated
    \/ \E tid \in TokenIds, hist \in BSeq(HistoryEntry, MaxHistory), value \in 1..MaxValue:
        \/ SubmitNewToken(tid, hist, value)
        \/ SubmitExistingToken(tid, hist, value)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Safety Invariants
\* -----------------------------------------------------------------------

ValidClassification ==
    \A i \in 1..Len(classifications):
        classifications[i] \in {"Rejected", "New", "Known", "Extension", "ValidSplit", "DoubleSpend"}

\* All views of a token share its denomination.
ConsistentValue ==
    \A tid \in DOMAIN tokenMap:
        \A v1, v2 \in tokenMap[tid]:
            v1.value = v2.value

\* No stored view carries more value than its splits allow.
StoredAmountsValid ==
    \A tid \in DOMAIN tokenMap:
        \A v \in tokenMap[tid]: ValidAmounts(v.history, v.value)

\* In a token that is not revoked, any two views that fork do so with split
\* tags that sum to the value carried just before the fork.
SplitConservation ==
    \A tid \in DOMAIN tokenMap:
        tid \notin revocations =>
            \A v1, v2 \in tokenMap[tid]:
                LET fi == ForkIndex(v1.history, v2.history)
                IN fi > 0 => ValidSplitAt(v1.history, v2.history, v1.value, fi)

\* In a token that is not revoked, no fork point has more than two branches.
AtMostTwoBranches ==
    \A tid \in DOMAIN tokenMap:
        tid \notin revocations =>
            \A v1, v2, v3 \in tokenMap[tid]:
                LET fi == ForkIndex(v1.history, v2.history)
                IN (fi > 0 /\ Len(v3.history) >= fi
                    /\ SharesPrefix(v3.history, v1.history, fi - 1))
                   => v3.history[fi] \in {v1.history[fi], v2.history[fi]}

\* A fork without a valid split always leads to revocation.
DoubleSpendAlwaysDetected ==
    \A tid \in DOMAIN tokenMap:
        \A v1, v2 \in tokenMap[tid]:
            LET fi == ForkIndex(v1.history, v2.history)
            IN (fi > 0 /\ ~ValidSplitAt(v1.history, v2.history, v1.value, fi))
               => tid \in revocations

\* A token is revoked only with evidence: a fork without a valid split, or a
\* fork point with three branches.
NoFalseRevocation ==
    \A tid \in revocations:
        \E v1, v2 \in tokenMap[tid]:
            LET fi == ForkIndex(v1.history, v2.history)
            IN /\ fi > 0
               /\ \/ ~ValidSplitAt(v1.history, v2.history, v1.value, fi)
                  \/ \E v3 \in tokenMap[tid]:
                       /\ Len(v3.history) >= fi
                       /\ SharesPrefix(v3.history, v1.history, fi - 1)
                       /\ v3.history[fi] \notin {v1.history[fi], v2.history[fi]}

TokenMapBounded ==
    \A tid \in DOMAIN tokenMap:
        Cardinality(tokenMap[tid]) <= MaxSubmissions

TypeInvariant ==
    /\ submitted \in 0..MaxSubmissions

Invariant ==
    /\ TypeInvariant
    /\ ValidClassification
    /\ ConsistentValue
    /\ StoredAmountsValid
    /\ SplitConservation
    /\ AtMostTwoBranches
    /\ DoubleSpendAlwaysDetected
    /\ NoFalseRevocation
    /\ TokenMapBounded

=============================================================================
