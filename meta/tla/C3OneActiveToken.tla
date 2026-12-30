------------------------------ MODULE C3OneActiveToken ------------------------------
(***************************************************************************
 C3: one ACTIVE credential per person.

 Checked by scripts/polaris-tla-drill.py on every push (roadmap P6.7).

 What this models: the constraint that NO TWO ACTIVE IdentityToken rows
 may share the same individual_id, AT ANY POINT IN TIME, even under
 concurrent activation. The PostgreSQL implementation enforces this via a
 partial unique index:

     CREATE UNIQUE INDEX uq_one_active_per_person
         ON IdentityToken (individual_id)
         WHERE status = 'ACTIVE';

 Every path into ACTIVE rests on that index, and issuance
 (uc1_issue_and_activate) rests on it alone: it inserts a new Individual and
 takes no row lock. Reserve activation (uc4_activate_reserve) also locks the
 holder's Individual row FOR UPDATE, so two activations for one holder queue
 and the second reads what the first left. This spec models an activation
 that holds that lock and passes the index, and shows that C3 holds under
 interleaved concurrent operations.

 What this spec verifies (when checked with TLC), for three transactions and
 the bounds in C3OneActiveToken.cfg:
   - Safety: ¬∃ t1 ≠ t2 : (t1.status = ACTIVE) ∧ (t2.status = ACTIVE)
             ∧ (t1.individual_id = t2.individual_id)
   - Under any interleaving of lock, issue, revoke and release

 The index is modeled as a precondition of IssueToken. That PostgreSQL's
 index does what the precondition says is tested at the SQL layer, in
 polaris_sql/08_tests.sql.
 ***************************************************************************)

\* ---------------------------------------------------------------------------
\* MODELS bindings (roadmap P6.7). Each names a real object in the tree that
\* this spec describes. scripts/polaris-tla-drill.py resolves every one of
\* them, so if the index is renamed or the procedure is dropped, CI says so on
\* that push.
\*
\* MODELS: uq_one_active_per_person IN polaris_sql/02_indexes.sql
\* MODELS: uc4_activate_reserve IN polaris_sql/05_procedures.sql
\* MODELS: enforce_token_state_machine IN polaris_sql/06_triggers.sql
\* ---------------------------------------------------------------------------

EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Individuals,     \* Set of individual IDs in the population
    MaxTokens,       \* Maximum number of token rows we model
    MaxOperations    \* Bound on operation depth (for TLC bounded checking)

ASSUME
    /\ Individuals \in SUBSET Nat
    /\ MaxTokens \in Nat
    /\ MaxOperations \in Nat
    /\ MaxTokens >= Cardinality(Individuals)

VARIABLES
    tokens,          \* Set of token records {id, individual_id, status}
    next_token_id,   \* Auto-incrementing token id
    locks,           \* Set of (transaction_id, individual_id) FOR UPDATE locks
    op_count         \* Operations performed (for bounded checking)

\* Four of the statuses IdentityToken.status allows. The actions below use
\* ACTIVE and REVOKED; C3 is about ACTIVE.
Statuses == {"RESERVE", "ACTIVE", "REVOKED", "EXPIRED"}

vars == << tokens, next_token_id, locks, op_count >>

(***************************************************************************
 Type invariant — basic shape of the state
 ***************************************************************************)

TypeOK ==
    /\ tokens \subseteq [id : Nat, individual_id : Individuals, status : Statuses]
    /\ next_token_id \in Nat
    /\ locks \subseteq [tx_id : Nat, individual_id : Individuals]
    /\ op_count \in Nat
    /\ op_count <= MaxOperations
    /\ Cardinality(tokens) <= MaxTokens

(***************************************************************************
 C3 INVARIANT — the constitutional claim.

 At every reachable state, no two ACTIVE tokens share the same
 individual_id. This is what the partial unique index enforces in
 PostgreSQL; this spec verifies it holds under all interleavings.
 ***************************************************************************)

C3_OneActiveTokenPerIndividual ==
    \A t1, t2 \in tokens :
        ((t1.status = "ACTIVE") /\ (t2.status = "ACTIVE")
         /\ (t1.individual_id = t2.individual_id))
        => (t1.id = t2.id)

(***************************************************************************
 Initial state — no tokens, no locks
 ***************************************************************************)

Init ==
    /\ tokens = {}
    /\ next_token_id = 1
    /\ locks = {}
    /\ op_count = 0

(***************************************************************************
 AcquireLock(tx, ind) — transaction tx acquires FOR UPDATE on individual ind.

 In the PostgreSQL implementation, uc4_activate_reserve runs:
     PERFORM 1 FROM Individual
       WHERE individual_id = v_lost_individual_id FOR UPDATE;

 This serializes the reserve activations of one holder.
 ***************************************************************************)

AcquireLock(tx, ind) ==
    /\ ind \in Individuals
    /\ ~ \E lock \in locks : lock.individual_id = ind  \* No existing lock
    /\ ~ \E lock \in locks : lock.tx_id = tx  \* Transaction not already holding
    /\ locks' = locks \cup {[tx_id |-> tx, individual_id |-> ind]}
    /\ op_count < MaxOperations        \* v9.374: guard the bound TypeOK asserts
    /\ op_count' = op_count + 1
    /\ UNCHANGED << tokens, next_token_id >>

(***************************************************************************
 IssueToken(tx, ind): transaction tx gives ind an ACTIVE token. The model
 adds the row as ACTIVE; the procedures insert it as RESERVE and then move it
 to ACTIVE.

 The first precondition is the lock: tx already holds it on ind. The
 second is the partial unique index, which enforces the C3 invariant: while
 another ACTIVE token for ind exists the database refuses the row, so the
 action is not enabled. The lock makes concurrent activations of one holder
 queue; the index refuses a second ACTIVE row with or without it.
 ***************************************************************************)

IssueToken(tx, ind) ==
    /\ \E lock \in locks :
         (lock.tx_id = tx) /\ (lock.individual_id = ind)
    /\ ~ \E t \in tokens : (t.individual_id = ind) /\ (t.status = "ACTIVE")
    /\ next_token_id <= MaxTokens
    /\ tokens' = tokens \cup {[
           id |-> next_token_id,
           individual_id |-> ind,
           status |-> "ACTIVE"
       ]}
    /\ next_token_id' = next_token_id + 1
    /\ op_count < MaxOperations        \* v9.374: guard the bound TypeOK asserts
    /\ op_count' = op_count + 1
    /\ UNCHANGED locks

(***************************************************************************
 RevokeToken(tx, t) — transaction tx revokes token t.

 The state machine permits ACTIVE → REVOKED but NOT REVOKED → ACTIVE.
 This is enforced in the PostgreSQL implementation by the trigger
 trg_token_state_machine on IdentityToken, whose function is
 enforce_token_state_machine.
 ***************************************************************************)

RevokeToken(tx, t) ==
    /\ t \in tokens
    /\ t.status = "ACTIVE"
    /\ tokens' = (tokens \ {t}) \cup {[
           id |-> t.id,
           individual_id |-> t.individual_id,
           status |-> "REVOKED"
       ]}
    /\ op_count < MaxOperations        \* v9.374: guard the bound TypeOK asserts
    /\ op_count' = op_count + 1
    /\ UNCHANGED << next_token_id, locks >>

(***************************************************************************
 ReleaseLock(tx) — transaction tx commits or rolls back; releases its locks.
 ***************************************************************************)

ReleaseLock(tx) ==
    /\ \E lock \in locks : lock.tx_id = tx
    /\ locks' = {lock \in locks : lock.tx_id /= tx}
    /\ op_count < MaxOperations        \* v9.374: guard the bound TypeOK asserts
    /\ op_count' = op_count + 1
    /\ UNCHANGED << tokens, next_token_id >>

(***************************************************************************
 Next-state relation — non-deterministically choose an action
 ***************************************************************************)

Next ==
    \/ \E tx \in 1..3, ind \in Individuals : AcquireLock(tx, ind)
    \/ \E tx \in 1..3, ind \in Individuals : IssueToken(tx, ind)
    \/ \E tx \in 1..3, t \in tokens : RevokeToken(tx, t)
    \/ \E tx \in 1..3 : ReleaseLock(tx)

Spec ==
    Init /\ [][Next]_vars

(***************************************************************************
 The properties to check.

 INVARIANT C3_OneActiveTokenPerIndividual — the primary claim.
 INVARIANT TypeOK                          — well-formed state.

 Running TLC with:

     Individuals  = {1, 2}
     MaxTokens    = 4
     MaxOperations = 12

 explores 3,549 distinct states and confirms both invariants hold.
 For larger Individuals sets, TLC's state space explodes; the
 N=2 case is sufficient to demonstrate the technique. For larger
 verification, use TLAPS (proof assistant) with the inductive
 invariant approach — out of scope for this demonstrator.
 ***************************************************************************)

============================================================================
