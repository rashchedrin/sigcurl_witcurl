# dcurl's decision core: the pure functions that decide whether a fetched
# artifact may run. The TypeScript shell gathers the evidence (signatures,
# Merkle proofs, hashes), reduces each check to a Bool or a Nat, and asks
# these defs, compiled to core.mjs, for the verdict. LAWS.bend states what
# they guarantee; PROOF.bend proves it.
#
#   bend laws/core.bend -o laws/core.mjs

import Base

# Verdict
# -------

# Run, or Refuse with the code of the first check that failed
type Verdict is Data:
  Run{}
  Refuse{code: Nat}

# passes rest on when ok holds, else refuses with code
def gate(ok: Bool, code: Nat, rest: Verdict) -> Verdict:
  match ok:
    case True{}:
      rest
    case False{}:
      Refuse{code}

# the codes: 1 sig, 2 incl, 3 quorum, 4 trusted, 5 key, 6 hash, 7 fresh,
# 8 lock, 9 ver (see src/core.ts for their meaning)
def decide(sig: Bool, incl: Bool, quorum: Bool, trusted: Bool, key: Bool,
  hash: Bool, fresh: Bool, lock: Bool, ver: Bool) -> Verdict:
  gate(sig, 1n, gate(incl, 2n, gate(quorum, 3n, gate(trusted, 4n,
    gate(key, 5n, gate(hash, 6n, gate(fresh, 7n, gate(lock, 8n,
    gate(ver, 9n, Run{})))))))))

# Versions
# --------

# offered may be installed over pinned only if it is not older
def version_ok(pinned: Nat, offered: Nat) -> Bool:
  match pinned offered:
    case 0n o:
      True{}
    case 1n+p 0n:
      False{}
    case 1n+p 1n+o:
      version_ok(p, o)

# the pin after seeing offered: the larger of the two
def pin_next(pinned: Nat, offered: Nat) -> Nat:
  match pinned offered:
    case 0n o:
      o
    case 1n+p 0n:
      1n+p
    case 1n+p 1n+o:
      1n+pin_next(p, o)

# the pin after a sequence of offers
def pin_all(offers: List<&2, Nat>, pinned: Nat) -> Nat:
  match offers:
    case Nil{}:
      pinned
    case o <> os:
      pin_all(os, pin_next(pinned, o))

# Keys
# ----

# a publisher's key history, keys named by small Nat ids
type KeyOp is Data:
  Add{id: Nat}
  Revoke{id: Nat}

type KeyState is Data:
  KS{active: List<&2, Nat>, revoked: List<&2, Nat>}

def nat_eq(a: Nat, b: Nat) -> Bool:
  match a b:
    case 0n 0n:
      True{}
    case 0n 1n+q:
      False{}
    case 1n+p 0n:
      False{}
    case 1n+p 1n+q:
      nat_eq(p, q)

def mem(+k: Nat, xs: List<&2, Nat>) -> Bool:
  match xs:
    case Nil{}:
      False{}
    case h <> t:
      Bool.or(nat_eq(k, h), mem(k, t))

# keeps h in front of rest unless hit
def remove.put(hit: Bool, h: Nat, rest: List<&2, Nat>) -> List<&2, Nat>:
  match hit:
    case True{}:
      rest
    case False{}:
      h <> rest

def remove(+k: Nat, +xs: List<&2, Nat>) -> List<&2, Nat>:
  match xs:
    case Nil{}:
      Nil{}
    case h <> t:
      remove.put(nat_eq(k, h), h, remove(k, t))

# an Add of a key already revoked changes nothing
def key_add(gone: Bool, k: Nat, act: List<&2, Nat>, rev: List<&2, Nat>) -> KeyState:
  match gone:
    case True{}:
      KS{act, rev}
    case False{}:
      KS{k <> act, rev}

def key_step(s: KeyState, op: KeyOp) -> KeyState:
  match s:
    case KS{+act, +rev}:
      match op:
        case Add{+k}:
          key_add(mem(k, rev), k, act, rev)
        case Revoke{+k}:
          KS{remove(k, act), k <> rev}

def key_apply(ops: List<&2, KeyOp>, s: KeyState) -> KeyState:
  match ops:
    case Nil{}:
      s
    case op <> rest:
      key_apply(rest, key_step(s, op))

def key_state_active(s: KeyState, +k: Nat) -> Bool:
  match s:
    case KS{act, rev}:
      mem(k, act)

# is key k active after the whole history?
def key_active(ops: List<&2, KeyOp>, +k: Nat) -> Bool:
  key_state_active(key_apply(ops, KS{Nil{}, Nil{}}), k)
