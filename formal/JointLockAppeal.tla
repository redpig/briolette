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
 * An arbiter decides once (Decide) and then records its settlement on each
 * token separately (Record), since each token lives in its own shard; it may
 * stop between the two, as a child that goes away does. The rules:
 *   ShardsRefuseChild  after the takeover, shards refuse the child's
 *                      settlements;
 *   ParentFollows      the parent follows any settlement already recorded on
 *                      either token.
 * Each has a sanity variant that switches it off.
 *)
EXTENDS Naturals

CONSTANTS
    Expiry,             \* The agreement's expiry
    Window,             \* The appeal window after the expiry
    MaxTime,            \* Bound on time
    ShardsRefuseChild,  \* Shards refuse the child's settlements after the takeover
    ParentFollows       \* The parent follows any recorded settlement

Toks == {"a", "b"}
Arbs == {"child", "parent"}

VARIABLES
    now,       \* Current epoch
    gone,      \* Whether the child's ticket closed or was revoked
    takeover,  \* Whether the parent has taken over
    dec,       \* dec[x]: arbiter x's decision: "none", "complete" or "unwind"
    log        \* log[t]: "none", "other" (completed) or "back" (unwound)

vars == <<now, gone, takeover, dec, log>>

Init ==
    /\ now = 0 /\ gone = FALSE /\ takeover = FALSE
    /\ dec = [x \in Arbs |-> "none"]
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
    /\ dec[x] = "none"
    /\ x = "child" => ~gone
    /\ x = "parent" => takeover
    /\ d = "unwind" => now > Expiry
    /\ (x = "parent" /\ ParentFollows /\ Recorded # {}) => d \in Recorded
    /\ dec' = [dec EXCEPT ![x] = d]
    /\ UNCHANGED <<now, gone, takeover, log>>

Record(x, t) ==
    /\ dec[x] # "none" /\ log[t] = "none"
    /\ x = "child" => (~gone /\ (ShardsRefuseChild => ~takeover))
    /\ x = "parent" => takeover
    /\ log' = [log EXCEPT ![t] = Outcome(dec[x])]
    /\ UNCHANGED <<now, gone, takeover, dec>>

Next ==
    \/ Tick \/ ChildGone \/ Takeover
    \/ \E x \in Arbs, d \in {"complete", "unwind"} : Decide(x, d)
    \/ \E x \in Arbs, t \in Toks : Record(x, t)

Spec == Init /\ [][Next]_vars

\* -----------------------------------------------------------------------
\* Properties
\* -----------------------------------------------------------------------

\* An agreement never ends half completed and half unwound.
OneDecision == ~(\E t, u \in Toks : log[t] = "other" /\ log[u] = "back")

\* Once the parent has taken over, it can always finish the settlement.
ParentCanFinish ==
    (takeover /\ ~Settled) =>
        \/ \E d \in {"complete", "unwind"} : ENABLED Decide("parent", d)
        \/ \E t \in Toks : ENABLED Record("parent", t)

=============================================================================
