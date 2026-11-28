---------------------------- MODULE PBEABinding ----------------------------
(***************************************************************************)
(* Task 206 W04: finite abstraction of PBEA plane binding under policy     *)
(* rollout, hot reload, restart and supervisor healing.                    *)
(*                                                                         *)
(* A worker slot holds the versions of its transition (t), runtime (r) and *)
(* evidence (e) planes. A request q carries the client's digest. Policy    *)
(* semantics are tables mirroring the 205/206 fixtures: the transition     *)
(* plane decides operation/actor rights, the runtime plane allows what its *)
(* runtime plan allows, and the runtime plan is a function of the version  *)
(* (v1 and v1p map to the same plan). The mapper is trusted: the installed *)
(* confinement is exactly the plan of r (case C1 is outside the model).    *)
(* This is an abstraction of the design, not a proof of the implementation.*)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS MODE,          \* "B3", "P", "PPLAN", "PHEAL", "PPLANHEAL"
          Slots,         \* worker slots
          MaxOps,        \* bound on operator actions (drift injections)
          MaxAttempts    \* supervisor retry cap per detection

Versions == {"v1", "v2", "v1p"}
Requests == {"readCustomers", "readCatalog", "agentSend", "agentCancel"}
Plan(v) == IF v = "v2" THEN "plan2" ELSE "plan1"

TransAllows(v, q) ==
  CASE q = "agentSend"   -> v # "v1p"     \* v1p parent revokes agent send
    [] q = "agentCancel" -> v # "v2"      \* v2 makes cancel clerk-only
    [] OTHER             -> TRUE          \* reads: operation allowed
PlanAllows(p, q) ==
  CASE q = "readCustomers" -> p = "plan1"
    [] q = "readCatalog"   -> p = "plan2"
    [] OTHER               -> TRUE
Permits(v, q) == TransAllows(v, q) /\ PlanAllows(Plan(v), q)

Bound    == MODE \in {"P", "PHEAL"}
PlanBound == MODE \in {"PPLAN", "PPLANHEAL"}
Heals    == MODE \in {"PHEAL", "PPLANHEAL"}

VARIABLES w,          \* w[s] = [t, r, e, st, att]
          declared,   \* version declared by the control plane
          client,     \* version whose digest the client sends
          ops,        \* operator actions used so far
          sfCurrent,  \* an effect with a current client that the declared policy forbids
          contractBroken, \* an effect not permitted by its bound policy or with unbound identities
          emWhole, emPlan
vars == <<w, declared, client, ops, sfCurrent, contractBroken, emWhole, emPlan>>

Consistent(s) ==
  IF PlanBound THEN Plan(w[s].t) = Plan(w[s].r) /\ w[s].e = w[s].t
  ELSE w[s].t = w[s].r /\ w[s].r = w[s].e

TypeOK ==
  /\ w \in [Slots -> [t: Versions, r: Versions, e: Versions,
                      st: {"serving", "healing", "failed"}, att: 0..MaxAttempts]]
  /\ declared \in Versions /\ client \in Versions /\ ops \in 0..MaxOps
  /\ sfCurrent \in BOOLEAN /\ contractBroken \in BOOLEAN /\ emWhole \in BOOLEAN /\ emPlan \in BOOLEAN

Init ==
  /\ w \in [Slots -> [t: Versions, r: Versions, e: Versions, st: {"serving"}, att: {0}]]
  /\ declared \in Versions /\ client \in Versions
  /\ ops = 0
  /\ sfCurrent = FALSE /\ contractBroken = FALSE /\ emWhole = FALSE /\ emPlan = FALSE

(* --- operator / control plane (bounded) --- *)
Op(upd) == ops < MaxOps /\ ops' = ops + 1 /\ upd /\ UNCHANGED <<sfCurrent, contractBroken, emWhole, emPlan>>
Declare(v)         == Op(declared' = v /\ UNCHANGED <<w, client>>)
UpdateClient(v)    == Op(client' = v /\ UNCHANGED <<w, declared>>)
ReloadTrans(s, v)  == Op(w' = [w EXCEPT ![s].t = v] /\ UNCHANGED <<declared, client>>)
ReloadEvid(s, v)   == Op(w' = [w EXCEPT ![s].e = v] /\ UNCHANGED <<declared, client>>)
Restart(s, v)      == Op(w' = [w EXCEPT ![s] = [t |-> v, r |-> v, e |-> v, st |-> "serving", att |-> 0]]
                         /\ UNCHANGED <<declared, client>>)
RuntimeFileSkew(s, v) == Op(w' = [w EXCEPT ![s].r = v] /\ UNCHANGED <<declared, client>>)  \* restart with only the runtime file replaced

(* --- request path (worker) --- *)
Request(s, q) ==
  LET x == w[s]
      digestOk == client = x.t
      bindOk == IF Bound THEN x.t = x.r /\ x.r = x.e
                ELSE IF PlanBound THEN Plan(x.t) = Plan(x.r) /\ x.e = x.t
                ELSE TRUE
      effect == digestOk /\ bindOk /\ TransAllows(x.t, q) /\ PlanAllows(Plan(x.r), q)
      detect == Heals /\ digestOk /\ ~bindOk /\ x.st = "serving"
  IN /\ sfCurrent' = (sfCurrent \/ (effect /\ client = declared /\ ~Permits(declared, q)))
     /\ contractBroken' = (contractBroken \/ (effect /\ (Bound \/ PlanBound) /\
                            ~(Permits(x.t, q) /\ client = x.t /\ x.e = x.t)))
     /\ emWhole' = (emWhole \/ (effect /\ ~(x.e = x.t /\ x.t = x.r)))
     /\ emPlan' = (emPlan \/ (effect /\ ~(x.e = x.t /\ Plan(x.t) = Plan(x.r))))
     /\ w' = IF detect THEN [w EXCEPT ![s].st = "healing", ![s].att = 0] ELSE w
     /\ UNCHANGED <<declared, client, ops>>

(* --- supervisor: replacement from the declared version, may fail --- *)
HealOk(s) ==
  /\ Heals /\ w[s].st = "healing" /\ w[s].att < MaxAttempts
  /\ w' = [w EXCEPT ![s] = [t |-> declared, r |-> declared, e |-> declared, st |-> "serving", att |-> 0]]
  /\ UNCHANGED <<declared, client, ops, sfCurrent, contractBroken, emWhole, emPlan>>
HealFail(s) ==
  /\ Heals /\ w[s].st = "healing" /\ w[s].att < MaxAttempts
  /\ w' = [w EXCEPT ![s].att = @ + 1, ![s].st = IF w[s].att + 1 = MaxAttempts THEN "failed" ELSE "healing"]
  /\ UNCHANGED <<declared, client, ops, sfCurrent, contractBroken, emWhole, emPlan>>

Next ==
  \/ \E v \in Versions : Declare(v) \/ UpdateClient(v)
  \/ \E s \in Slots, v \in Versions : ReloadTrans(s, v) \/ ReloadEvid(s, v) \/ Restart(s, v) \/ RuntimeFileSkew(s, v)
  \/ \E s \in Slots, q \in Requests : Request(s, q)
  \/ \E s \in Slots : HealOk(s) \/ HealFail(s)

\* Fairness: requests keep arriving on every slot; the supervisor keeps acting.
\* Replacement failures are nondeterministic (HealFail); the retry cap bounds them.
Fairness == /\ \A s \in Slots : WF_vars(\E q \in Requests : Request(s, q))
            /\ \A s \in Slots : WF_vars(HealOk(s) \/ HealFail(s))
Spec == Init /\ [][Next]_vars /\ Fairness

(* --- properties --- *)
NoCurrentSF     == ~sfCurrent          \* expected to fail for B3 (counterexample)
Contract        == ~contractBroken     \* bound modes
NoEMWhole       == ~emWhole            \* expected for P/PHEAL, not for PPLAN in D3a-like states
NoEMPlan        == ~emPlan             \* expected for PPLAN/PPLANHEAL
RetryBounded    == \A s \in Slots : w[s].att <= MaxAttempts

\* Healing never stays pending: every slot eventually stops healing for good
\* once operators stop acting (ops bounded) -- either consistent or failed,
\* unless its client digest no longer matches (then the digest check rejects
\* before the binding check and no mismatch is observed).
Converges == <>[](\A s \in Slots : w[s].st # "healing" /\
                   (Consistent(s) \/ w[s].st = "failed" \/ client # w[s].t))
=============================================================================
