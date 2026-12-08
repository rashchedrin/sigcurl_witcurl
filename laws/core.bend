# sigcurl's decision core: the pure functions that decide whether a fetched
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
# 8 lock, 9 ver, 10 live, 11 clean (see src/core.ts for their meaning)
def decide(sig: Bool, incl: Bool, quorum: Bool, trusted: Bool, key: Bool,
  hash: Bool, fresh: Bool, lock: Bool, ver: Bool, live: Bool, clean: Bool) -> Verdict:
  gate(sig, 1n, gate(incl, 2n, gate(quorum, 3n, gate(trusted, 4n,
    gate(key, 5n, gate(hash, 6n, gate(fresh, 7n, gate(lock, 8n,
    gate(ver, 9n, gate(live, 10n, gate(clean, 11n, Run{})))))))))))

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

# witcurl
# -----
# witcurl fetches a URL that only offers curl | sh, and runs it only after
# several log nodes fetched it too, signed what they saw, and logged it.
# The shell names each distinct content hash by a small Nat (its own copy
# is own), so equal ids mean equal hashes.

type LVerdict is Data:
  LRun{}
  LRefuse{code: Nat}

# every witness saw the same bytes as we did
def agree(+own: Nat, ws: List<&2, Nat>) -> Bool:
  match ws:
    case Nil{}:
      True{}
    case h <> t:
      Bool.and(nat_eq(h, own), agree(own, t))

# the codes: 1 a witness saw other bytes, 2 too few witnesses, 3 not
# provably logged, 4 flagged by a trusted moderator, 5 not yet settled
def witcurl_go(agreed: Bool, enough: Bool, logged: Bool, flagged: Bool, settled: Bool) -> LVerdict:
  match agreed:
    case False{}:
      LRefuse{1n}
    case True{}:
      match enough:
        case False{}:
          LRefuse{2n}
        case True{}:
          match logged:
            case False{}:
              LRefuse{3n}
            case True{}:
              match flagged:
                case True{}:
                  LRefuse{4n}
                case False{}:
                  match settled:
                    case False{}:
                      LRefuse{5n}
                    case True{}:
                      LRun{}

# q witnesses at least: version_ok(q, n) is q <= n
def witcurl_decide(+own: Nat, +ws: List<&2, Nat>, q: Nat, logged: Bool, flagged: Bool, settled: Bool) -> LVerdict:
  witcurl_go(agree(own, ws), version_ok(q, List.length(&2, Nat, ws)), logged, flagged, settled)

# a moderator's mark on the content: malicious or not
type Mark is Data:
  Mark{moderator: Nat, malicious: Bool}

def mark_hits(m: Mark, +trusted: List<&2, Nat>) -> Bool:
  match m:
    case Mark{mo, mal}:
      Bool.and(mal, mem(mo, trusted))

# some trusted moderator marked it malicious
def flagged(marks: List<&2, Mark>, +trusted: List<&2, Nat>) -> Bool:
  match marks:
    case Nil{}:
      False{}
    case m <> rest:
      Bool.or(mark_hits(m, trusted), flagged(rest, trusted))

# Withdrawals
# -----------
# A publisher may withdraw one release by a signed, logged event. The
# shell names release events by small Nat ids; withdrawn lists the ids of
# every withdrawn release it found in the logs.

def release_live(+withdrawn: List<&2, Nat>, +ev: Nat) -> Bool:
  Bool.not(mem(ev, withdrawn))

# Rate limits
# -----------
# Every limit a node enforces (per client, per host, globally) is a window
# with a budget. The shell counts what a window already admitted (used)
# and asks admit; it bumps used exactly when admit says True.

# one more request fits: used < budget
def admit(used: Nat, budget: Nat) -> Bool:
  match used budget:
    case 0n 0n:
      False{}
    case 0n 1n+b:
      True{}
    case 1n+u 0n:
      False{}
    case 1n+u 1n+b:
      admit(u, b)

def next_used(ok: Bool, used: Nat) -> Nat:
  match ok:
    case True{}:
      1n+used
    case False{}:
      used

# what a window has admitted after k more requests
def window(k: Nat, +budget: Nat, +used: Nat) -> Nat:
  match k:
    case 0n:
      used
    case 1n+r:
      window(r, budget, next_used(admit(used, budget), used))

# Settling
# --------
# Telling an update from a swap. Every witness of a URL, from every node,
# is an observation: a content hash (as a small Nat id) and a time. A
# version h is settled at cutoff (now minus T) when some observation of h
# at or before cutoff has been followed only by observations of h. An
# honest update, even one a CDN rolls out unevenly so nodes see old and
# new mixed, settles T after the old version is last seen. A swap that
# flashes for a minute and is gone never settles, and the version that
# comes back after it must settle again.

type Obs is Data:
  Obs{hash: Nat, time: Nat}

# o is before since, or shows h
def obs_ok(o: Obs, +h: Nat, +since: Nat) -> Bool:
  match o:
    case Obs{hs, t}:
      Bool.or(Bool.not(version_ok(since, t)), nat_eq(hs, h))

# nothing but h was observed at or after since
def quiet(obs: List<&2, Obs>, +h: Nat, +since: Nat) -> Bool:
  match obs:
    case Nil{}:
      True{}
    case o <> rest:
      Bool.and(obs_ok(o, h, since), quiet(rest, h, since))

# o is an observation of h at or before cutoff, with nothing else since
def anchor_ok(o: Obs, +all: List<&2, Obs>, +h: Nat, +cutoff: Nat) -> Bool:
  match o:
    case Obs{hs, +t}:
      Bool.and(nat_eq(hs, h), Bool.and(version_ok(t, cutoff), quiet(all, h, t)))

def anchored(cands: List<&2, Obs>, +all: List<&2, Obs>, +h: Nat, +cutoff: Nat) -> Bool:
  match cands:
    case Nil{}:
      False{}
    case o <> rest:
      Bool.or(anchor_ok(o, all, h, cutoff), anchored(rest, all, h, cutoff))

def settled(+obs: List<&2, Obs>, +h: Nat, +cutoff: Nat) -> Bool:
  anchored(obs, obs, h, cutoff)
