------------------------------ MODULE SCF5Stream ------------------------------
(* Model of the SCF5 chunk state machine with an IDEALIZED AEAD:
   an adversary can deliver only chunks that an honest encryptor produced (forgery is excluded by the
   computational theorem in docs/PROOFS.md); the decryptor applies the checks of the spec.
   Part 1 (decryptor): whatever sequence of honest chunks the adversary delivers (dropped, reordered, duplicated,
   truncated, appended, or taken from another file), the decryptor accepts only the exact original plaintext.
   Part 2 (encryptor): (nonce) values never repeat under one key and the counter bound is never exceeded.
   CheckFin / CheckIdx = FALSE are NEGATIVE CONTROLS: they remove a rule and TLC must then find an attack. *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS N, MaxCounter, CheckFin, CheckIdx
Keys == {"A", "B"}                    \* A = file being decrypted, B = another honest file (cross-file mixing)

VARIABLES L, seq, pos, st, out,       \* decryptor
          M, encI, encSt, encLog      \* encryptor
vars == <<L, seq, pos, st, out, M, encI, encSt, encLog>>

Chunk(k, j, f) == [key |-> k, idx |-> j, fin |-> f, pt |-> <<k, j>>]
Honest(len) == UNION { { Chunk(k, j, j = len[k] - 1) : j \in 0 .. (len[k] - 1) } : k \in Keys }
AllSeqs(S) == UNION { [1 .. m -> S] : m \in 0 .. (N + 1) }

Init ==
  /\ L \in [Keys -> 1 .. N]
  /\ seq \in AllSeqs(Honest(L))
  /\ pos = 0 /\ st = "run" /\ out = <<>>
  /\ M \in 1 .. (MaxCounter + 3)
  /\ encI = 0 /\ encSt = "run" /\ encLog = <<>>

DecStep ==
  /\ st = "run"
  /\ IF pos = Len(seq)
       THEN /\ st' = IF Len(seq) = 0 THEN "rejected" ELSE "accepted"
            /\ UNCHANGED <<pos, out>>
       ELSE LET c == seq[pos + 1] IN
            IF /\ c.key = "A"
               /\ (~CheckIdx \/ c.idx = pos)
               /\ (~CheckFin \/ c.fin = (pos + 1 = Len(seq)))
              THEN /\ out' = Append(out, c.pt) /\ pos' = pos + 1 /\ st' = "run"
              ELSE /\ st' = "rejected" /\ UNCHANGED <<pos, out>>
  /\ UNCHANGED <<L, seq, M, encI, encSt, encLog>>

EncStep ==
  /\ encSt = "run"
  /\ IF encI > MaxCounter
       THEN /\ encSt' = "refused" /\ UNCHANGED <<encI, encLog>>
       ELSE /\ encLog' = Append(encLog, <<encI, encI + 1 = M>>)
            /\ IF encI + 1 = M THEN /\ encSt' = "done" /\ UNCHANGED encI
                               ELSE /\ encI' = encI + 1 /\ UNCHANGED encSt
  /\ UNCHANGED <<L, seq, pos, st, out, M>>

Next == DecStep \/ EncStep \/ (st # "run" /\ encSt # "run" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(DecStep) /\ WF_vars(EncStep)

PlainA == [j \in 1 .. L["A"] |-> <<"A", j - 1>>]

\* Part 1: accepted output is exactly the original file (no loss, reorder, duplication, splice, truncation)
DecryptorSafe == st = "accepted" => out = PlainA
\* Part 2
NonceUnique == \A i, j \in 1 .. Len(encLog) : i # j => encLog[i] # encLog[j]
CounterBounded == \A i \in 1 .. Len(encLog) : encLog[i][1] <= MaxCounter
FinalOnlyLast == \A i \in 1 .. Len(encLog) : encLog[i][2] = (i = M)
EncoderComplete == encSt = "done" => (Len(encLog) = M /\ M <= MaxCounter + 1)
RefusalSound == encSt = "refused" => (M > MaxCounter + 1 /\ Len(encLog) = MaxCounter + 1)
=============================================================================
