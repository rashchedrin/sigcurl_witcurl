# Definitions the laws are stated in. Like LAWS.bend, this file is the
# human's: proofs and code may not change it.

import Base
import ./core.bend as Core

# Order
# -----

# LE(a, b): the proofs of a <= b, Unit when it holds and Empty when not
def LE(a: Nat, b: Nat) -> Data:
  match a b:
    case 0n b0:
      Unit
    case 1n+a1 0n:
      Empty
    case 1n+a1 1n+b1:
      LE(a1, b1)

# Verdicts
# --------

def is_run(v: Core.Verdict) -> Bool:
  match v:
    case Core.Run{}:
      True{}
    case Core.Refuse{c}:
      False{}

# Logs
# ----

# a log, as the sequence of its entries' hashes
def append(log: List<&2, Nat>, +e: Nat) -> List<&2, Nat>:
  List.append(&2, Nat, log, [e])

# Prefix(a, b): b begins with a, entry for entry
def Prefix(a: List<&2, Nat>, b: List<&2, Nat>) -> Type:
  match a b:
    case Nil{} b0:
      Unit
    case h <> t Nil{}:
      Empty
    case h <> t g <> u:
      ({h == g : Nat} & Prefix(t, u))

# Merkle trees, symbolically
# --------------------------
# A hash is a term built from its inputs: two hashes are equal only if
# their inputs are, which is collision resistance taken as an axiom, the
# usual symbolic (Dolev-Yao) model. Leaves and nodes are distinct
# constructors, as RFC 9162's 0x00 and 0x01 prefixes make them.

type H is Data:
  HLeaf{x: Nat}
  HNode{l: H, r: H}

# one step of an audit path: the sibling, and on which side it sits
type Step is Data:
  SibR{sib: H}
  SibL{sib: H}

# the root an audit path recomputes from a starting hash
def climb(path: List<&2, Step>, h: H) -> H:
  match path:
    case Nil{}:
      h
    case SibR{s} <> rest:
      climb(rest, HNode{h, s})
    case SibL{s} <> rest:
      climb(rest, HNode{s, h})

# Occurs(h, t): h is t or one of its subtrees
def Occurs(+h: H, t: H) -> Type:
  match t:
    case HLeaf{x}:
      {h == HLeaf{x} : H}
    case HNode{+l, +r}:
      Or({h == HNode{l, r} : H}, Or(Occurs(h, l), Occurs(h, r)))

# witcurl
# -----

def is_lrun(v: Core.LVerdict) -> Bool:
  match v:
    case Core.LRun{}:
      True{}
    case Core.LRefuse{c}:
      False{}

# AllEq(ws, x): every element of ws is x
def AllEq(ws: List<&2, Nat>, +x: Nat) -> Type:
  match ws:
    case Nil{}:
      Unit
    case h <> t:
      ({h == x : Nat} & AllEq(t, x))
