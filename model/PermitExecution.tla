-------------------------- MODULE PermitExecution --------------------------
EXTENDS Integers

CONSTANT Defect
VARIABLE permit

Executors == {"executor-a", "executor-b"}
Unseen == "unseen"
Issued == "issued"
Revoked == "revoked"
Redeemed == "redeemed"
None == "none"
Key == "permit-id:action-digest"
Receipt == "receipt-for-permit-id:action-digest"
PresentedKeys == {Key, "different-action-digest"}
Deadline == 2

Init ==
    permit = [
        phase |-> Unseen, now |-> 0, snapshot |-> 0, boundSnapshot |-> -1,
        wasRevoked |-> FALSE, winner |-> None, intents |-> 0,
        redeemedAt |-> -1, freshAtRedeem |-> FALSE,
        attempt |-> None, startedAt |-> -1, freshAtStart |-> FALSE,
        crashed |-> FALSE, effectKey |-> None, receipt |-> None
    ]

Unexpired == permit.now < Deadline
Fresh == permit.boundSnapshot = permit.snapshot

Issue ==
    /\ permit.phase = Unseen
       \/ (Defect = "pre-revocation" /\ permit.phase = Revoked)
    /\ Unexpired
    /\ permit' = [permit EXCEPT !.phase = Issued, !.boundSnapshot = permit.snapshot]

Revoke ==
    /\ permit.phase \in {Unseen, Issued}
    /\ permit' = [permit EXCEPT !.phase = Revoked, !.wasRevoked = TRUE]

Redeem(executor, presentedKey) ==
    /\ permit.phase = Issued
    /\ presentedKey = Key
    /\ (Unexpired \/ Defect = "caller-clock")
    /\ Fresh
    /\ permit' = [permit EXCEPT
        !.phase = Redeemed,
        !.winner = executor,
        !.intents = @ + 1,
        !.redeemedAt = permit.now,
        !.freshAtRedeem = Fresh,
        !.attempt = "open"]

Start(executor, presentedKey) ==
    /\ permit.phase = Redeemed
    /\ permit.attempt = "open"
    /\ executor = permit.winner
    /\ presentedKey = Key
    /\ Unexpired
    /\ Fresh
    /\ permit' = [permit EXCEPT
        !.attempt = "sent", !.startedAt = permit.now, !.freshAtStart = Fresh]

CommitEffect ==
    /\ permit.attempt = "sent"
    /\ permit.effectKey = None
    /\ permit' = [permit EXCEPT !.effectKey = Key]

Crash(executor) ==
    /\ permit.phase = Redeemed
    /\ executor = permit.winner
    /\ ~permit.crashed
    /\ permit.receipt = None
    /\ permit' = [permit EXCEPT
        !.crashed = TRUE,
        !.attempt = IF @ = "open" THEN "abandoned" ELSE @]

LookupAllowed(presentedKey) ==
    /\ permit.phase = Redeemed
    /\ presentedKey = Key
    /\ (Defect # "freshness-on-recovery" \/ (Unexpired /\ Fresh))

Recover(executor, presentedKey) ==
    /\ (executor # permit.winner \/ ~permit.crashed)
    /\ LookupAllowed(presentedKey)
    /\ permit.effectKey = presentedKey
    /\ permit.receipt = None
    /\ permit' = [permit EXCEPT !.receipt = Receipt]

RecoverBound == \E executor \in Executors : Recover(executor, Key)

Tick ==
    /\ Unexpired
    /\ permit' = [permit EXCEPT !.now = @ + 1]

ChangeSnapshot ==
    /\ permit.snapshot = 0
    /\ permit' = [permit EXCEPT !.snapshot = 1]

Next ==
    \/ Issue \/ Revoke \/ CommitEffect \/ Tick \/ ChangeSnapshot
    \/ \E executor \in Executors :
        \/ Crash(executor)
        \/ \E presentedKey \in PresentedKeys :
            \/ Redeem(executor, presentedKey)
            \/ Start(executor, presentedKey)
            \/ Recover(executor, presentedKey)

Spec == Init /\ [][Next]_permit /\ WF_permit(RecoverBound)

TypeOK ==
    /\ permit.phase \in {Unseen, Issued, Revoked, Redeemed}
    /\ permit.now \in 0..Deadline
    /\ permit.snapshot \in 0..1
    /\ permit.boundSnapshot \in -1..1
    /\ permit.wasRevoked \in BOOLEAN
    /\ permit.winner \in Executors \cup {None}
    /\ permit.intents \in Nat
    /\ permit.redeemedAt \in -1..Deadline
    /\ permit.freshAtRedeem \in BOOLEAN
    /\ permit.attempt \in {None, "open", "sent", "abandoned"}
    /\ permit.startedAt \in -1..Deadline
    /\ permit.freshAtStart \in BOOLEAN
    /\ permit.crashed \in BOOLEAN
    /\ permit.effectKey \in {None, Key}
    /\ permit.receipt \in {None, Receipt}

I1ValidRedemption ==
    /\ permit.intents > 0 =>
        /\ permit.phase = Redeemed
        /\ permit.redeemedAt \in 0..(Deadline - 1)
        /\ permit.freshAtRedeem
        /\ ~permit.wasRevoked
    /\ permit.startedAt # -1 => permit.intents = 1

I2SingleIntent == permit.intents <= 1

I3FreshStart ==
    permit.startedAt # -1 =>
        /\ permit.startedAt \in 0..(Deadline - 1)
        /\ permit.freshAtStart
        /\ ~permit.wasRevoked

ReceiptBound == permit.receipt = Receipt => permit.effectKey = Key

I4CommittedEffectYieldsReceipt == (permit.effectKey = Key) ~> (permit.receipt = Receipt)

I5RecoveryIgnoresFreshness ==
    /\ permit.phase = Redeemed => LookupAllowed(Key)
    /\ ~LookupAllowed("different-action-digest")

=============================================================================
