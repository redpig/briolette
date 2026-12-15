-------------------------- MODULE JointLockAppeal --------------------------
(*
 * Appeal up a level for a joint transfer by locks, in the Briolette v2 core
 * design (JointLock.tla models the parties; this module models the
 * arbiters).
 *
 * Both tokens, a and b, are locked under one agreement, and the parties may
 * ask for completion (both tokens to their counterparties) at any time, or
 * for an unwind (both back to their owners) after the expiry. The agreement
 * names an arbiter, the child; its swapper ticket names its parent, the
 * swapper at the next level up. The parent takes over (Takeover) once the
 * child's ticket closes or is revoked (ChildGone), or once the child hasn't
 * settled within the appeal window after the expiry.
 *
 * An arbiter settles by signing one settlement tree, holding an entry for
 * both tokens, with the key the agreement selects on its ticket (Decide).
 * Each token's shard records that token's entry separately (Record), so an
 * arbiter may stop between the two, as a child that goes away does. An
 * arbiter in DishonestArbs may sign two different trees, which is its key
 * signing twice: evidence against it, and refused by schema hardware
 * (ArbHW). The rules:
 *   ShardsRefuseChild  after the takeover, shards refuse the child's
 *                      settlements;
 *   ParentFollows      the parent follows any settlement already recorded on
 *                      either token;
 *   OneTree            a settlement is one tree for both tokens, under one
 *                      signature, so settling them differently is evidence.
 * Each has a sanity variant that switches it off.
 *)
EXTENDS Naturals

CONSTANTS
    Expiry,             \* The agreement's expiry
    Window,             \* The appeal window after the expiry
    MaxTime,            \* Bound on time
    ShardsRefuseChild,  \* Shards refuse the child's settlements after the takeover
    ParentFollows,      \* The parent follows any recorded settlement
    DishonestArbs,      \* Arbiters that sign anything their hardware lets them
    ArbHW,              \* Arbiters on schema hardware: the selected key signs once
    OneTree             \* A settlement is one tree for both tokens, one signature

Toks == {"a", "b"}
Arbs == {"child", "parent"}

VARIABLES
    now,       \* Current epoch
    gone,      \* Whether the child's ticket closed or was revoked
    takeover,  \* Whether the parent has taken over
    dec,       \* dec[x]: the settlement trees arbiter x signed, each "complete" or "unwind"
    log        \* log[t]: "none", "other" (completed) or "back" (unwound)

vars == <<now, gone, takeover, dec, log>>

Init ==
    /\ now = 0 /\ gone = FALSE /\ takeover = FALSE
    /\ dec = [x \in Arbs |-> {}]
    /\ log = [t \in Toks |-> "none"]

Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<gone, takeover, dec, log>>

ChildGone ==
    /\ ~gone
    /\ gone' = TRUE
    /\ UNCHANGED <<now, takeover, dec, log>>

Settled == \A t \in Toks : log[t] # "none"

Takeover ==
    /\ ~takeover /\ ~Settled
    /\ gone \/ now > Expiry + Window
    /\ takeover' = TRUE
    /\ UNCHANGED <<now, gone, dec, log>>

Outcome(d) == IF d = "complete" THEN "other" ELSE "back"

\* What the recorded settlements already decide, if anything.
Recorded == {d \in {"complete", "unwind"} : \E t \in Toks : log[t] = Outcome(d)}

Decide(x, d) ==
    /\ d \notin dec[x]
    /\ (x \notin DishonestArbs \/ x \in ArbHW) => dec[x] = {}
    /\ x = "child" => ~gone
    /\ x = "parent" => takeover
    /\ d = "unwind" => now > Expiry
    /\ (x = "parent" /\ ParentFollows /\ Recorded # {}) => d \in Recorded
    /\ dec' = [dec EXCEPT ![x] = @ \cup {d}]
    /\ UNCHANGED <<now, gone, takeover, log>>

\* Without OneTree, an arbiter signs each token's settlement separately, so
\* it may record one token each way with no key signing twice.
Record(x, t, d) ==
    /\ log[t] = "none"
    /\ IF OneTree THEN d \in dec[x]
       ELSE (d \in {"complete", "unwind"} /\ (x \notin DishonestArbs => d \in dec[x]))
    /\ x = "child" => (~gone /\ (ShardsRefuseChild => ~takeover))
    /\ x = "parent" => takeover
    /\ log' = [log EXCEPT ![t] = Outcome(d)]
    /\ UNCHANGED <<now, gone, takeover, dec>>

Next ==
    \/ Tick \/ ChildGone \/ Takeover
    \/ \E x \in Arbs, d \in {"complete", "unwind"} : Decide(x, d)
    \/ \E x \in Arbs, t \in Toks, d \in {"complete", "unwind"} : Record(x, t, d)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* Evidence against arbiter x: its selected key signed two settlement trees.
ArbEvidence(x) == OneTree /\ dec[x] = {"complete", "unwind"}

\* An agreement never ends half completed and half unwound, unless some
\* arbiter's key signed two settlements.
OneDecision ==
    (\E t, u \in Toks : log[t] = "other" /\ log[u] = "back") => \E x \in Arbs : ArbEvidence(x)

\* On schema hardware, no agreement ends half and half.
HWOneDecision ==
    ArbHW = Arbs => ~(\E t, u \in Toks : log[t] = "other" /\ log[u] = "back")

\* Once the parent has taken over, it can always finish the settlement.
ParentCanFinish ==
    (takeover /\ ~Settled) =>
        \/ \E d \in {"complete", "unwind"} : ENABLED Decide("parent", d)
        \/ \E t \in Toks, d \in {"complete", "unwind"} : ENABLED Record("parent", t, d)

=============================================================================
