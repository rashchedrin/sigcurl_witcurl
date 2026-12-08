# The proofs of LAWS.bend. Lemmas first, then one def per law.
#
#   bend laws/PROOF.bend --verdict

import Base
import ./core.bend as Core
import ./SPEC.bend as Spec
import ./LAWS.bend as Laws

# Toolkit
# -------

def bdisc(b: Bool) -> Type:
  match b:
    case False{}:
      Unit
    case True{}:
      Empty

def tdisc(b: Bool) -> Type:
  match b:
    case False{}:
      Empty
    case True{}:
      Unit

# False is not True
def ft(e: {False{} == True{} : Bool}) -> Empty:
  %e : bdisc(_)
  Unit{}

# True is not False
def tf(e: {True{} == False{} : Bool}) -> Empty:
  %e : tdisc(_)
  Unit{}

def or_true(b: Bool) -> {Bool.or(b, True{}) == True{} : Bool}:
  match b:
    case False{}:
      {==}
    case True{}:
      {==}

def or_false_l(a: Bool, -b: Bool, e: {Bool.or(a, b) == False{} : Bool}) -> {a == False{} : Bool}:
  match a:
    case False{}:
      {==}
    case True{}:
      Empty.absurd({True{} == False{} : Bool}, tf(e))

def or_false_r(a: Bool, -b: Bool, e: {Bool.or(a, b) == False{} : Bool}) -> {b == False{} : Bool}:
  match a:
    case False{}:
      e
    case True{}:
      Empty.absurd({b == False{} : Bool}, tf(e))

# Order
# -----

def le_refl(a: Nat) -> Spec.LE(a, a):
  match a:
    case 0n:
      Unit{}
    case 1n+x:
      le_refl(x)

def le_trans(a: Nat, b: Nat, c: Nat, ab: Spec.LE(a, b), bc: Spec.LE(b, c)) -> Spec.LE(a, c):
  match a:
    case 0n:
      Unit{}
    case 1n+x:
      match b:
        case 0n:
          Empty.absurd(Spec.LE(1n+x, c), ab)
        case 1n+y:
          match c:
            case 0n:
              Empty.absurd(Spec.LE(1n+x, 0n), bc)
            case 1n+z:
              le_trans(x, y, z, ab, bc)

def le_pin_next(p: Nat, o: Nat) -> Spec.LE(p, Core.pin_next(p, o)):
  match p o:
    case 0n o0:
      Unit{}
    case 1n+x 0n:
      le_refl(x)
    case 1n+x 1n+y:
      le_pin_next(x, y)

# Nat equality
# ------------

def eq_refl(k: Nat) -> {Core.nat_eq(k, k) == True{} : Bool}:
  match k:
    case 0n:
      {==}
    case 1n+x:
      eq_refl(x)

def eq_sound(a: Nat, b: Nat, e: {Core.nat_eq(a, b) == True{} : Bool}) -> {a == b : Nat}:
  match a b:
    case 0n 0n:
      {==}
    case 0n 1n+q:
      Empty.absurd({0n == 1n+q : Nat}, ft(e))
    case 1n+p 0n:
      Empty.absurd({1n+p == 0n : Nat}, ft(e))
    case 1n+p 1n+q:
      Equal.cong(Nat, Nat, n => 1n+n, p, q, eq_sound(p, q, e))

# Removal
# -------

# k is gone from remove(k, xs)
def gone.fin(-k: Nat, -h: Nat, -t: List<&2, Nat>, b: Bool, eb: {Core.nat_eq(k, h) == b : Bool},
  rec: {Core.mem(k, Core.remove(k, t)) == False{} : Bool})
  -> {Core.mem(k, Core.remove.put(b, h, Core.remove(k, t))) == False{} : Bool}:
  match b:
    case True{}:
      rec
    case False{}:
      %Equal.sym(Bool, Core.nat_eq(k, h), False{}, eb) : {Bool.or(_, Core.mem(k, Core.remove(k, t))) == False{} : Bool}
      rec

def gone(+k: Nat, +xs: List<&2, Nat>) -> {Core.mem(k, Core.remove(k, xs)) == False{} : Bool}:
  match xs:
    case Nil{}:
      {==}
    case h <> t:
      gone.fin(k, h, t, Core.nat_eq(k, h), {==}, gone(k, t))

# removing j keeps an absent k absent
def still_out.fin(-k: Nat, -j: Nat, -h: Nat, -t: List<&2, Nat>, b: Bool,
  kh: {Core.nat_eq(k, h) == False{} : Bool},
  rec: {Core.mem(k, Core.remove(j, t)) == False{} : Bool})
  -> {Core.mem(k, Core.remove.put(b, h, Core.remove(j, t))) == False{} : Bool}:
  match b:
    case True{}:
      rec
    case False{}:
      %Equal.sym(Bool, Core.nat_eq(k, h), False{}, kh) : {Bool.or(_, Core.mem(k, Core.remove(j, t))) == False{} : Bool}
      rec

def still_out(+k: Nat, +j: Nat, +xs: List<&2, Nat>, +out: {Core.mem(k, xs) == False{} : Bool})
  -> {Core.mem(k, Core.remove(j, xs)) == False{} : Bool}:
  match xs:
    case Nil{}:
      {==}
    case h <> t:
      still_out.fin(k, j, h, t, Core.nat_eq(j, h),
        or_false_l(Core.nat_eq(k, h), Core.mem(k, t), out),
        still_out(k, j, t, or_false_r(Core.nat_eq(k, h), Core.mem(k, t), out)))

# Key states
# ----------

# k is revoked, and not active
def Out(s: Core.KeyState, +k: Nat) -> Type:
  match s:
    case Core.KS{act, rev}:
      ({Core.mem(k, rev) == True{} : Bool} & {Core.mem(k, act) == False{} : Bool})

# adding k after it was revoked would need k == j, but j is not revoked
def add.clash(+k: Nat, +j: Nat, -act: List<&2, Nat>, -rev: List<&2, Nat>, c: Bool,
  ec: {Core.nat_eq(k, j) == c : Bool},
  ri: {Core.mem(k, rev) == True{} : Bool},
  gj: {Core.mem(j, rev) == False{} : Bool},
  ao: {Core.mem(k, act) == False{} : Bool})
  -> {Core.mem(k, j <> act) == False{} : Bool}:
  match c:
    case False{}:
      %Equal.sym(Bool, Core.nat_eq(k, j), False{}, ec) : {Bool.or(_, Core.mem(k, act)) == False{} : Bool}
      ao
    case True{}:
      kj = eq_sound(k, j, ec)
      rj = Equal.cong(Nat, Bool, n => Core.mem(n, rev), k, j, kj)
      tj = Equal.trans(Bool, True{}, Core.mem(k, rev), Core.mem(j, rev), Equal.sym(Bool, Core.mem(k, rev), True{}, ri), rj)
      Empty.absurd({Core.mem(k, j <> act) == False{} : Bool}, tf(Equal.trans(Bool, True{}, Core.mem(j, rev), False{}, tj, gj)))

def add.fin(+k: Nat, +j: Nat, -act: List<&2, Nat>, -rev: List<&2, Nat>, g: Bool,
  eg: {Core.mem(j, rev) == g : Bool},
  +ri: {Core.mem(k, rev) == True{} : Bool},
  ao: {Core.mem(k, act) == False{} : Bool})
  -> Out(Core.key_add(g, j, act, rev), k):
  match g:
    case True{}:
      (ri, ao)
    case False{}:
      (ri, add.clash(k, j, act, rev, Core.nat_eq(k, j), {==}, ri, eg, ao))

def revoke.in(+k: Nat, +j: Nat, -rev: List<&2, Nat>, ri: {Core.mem(k, rev) == True{} : Bool})
  -> {Core.mem(k, j <> rev) == True{} : Bool}:
  %Equal.sym(Bool, Core.mem(k, rev), True{}, ri) : {Bool.or(Core.nat_eq(k, j), _) == True{} : Bool}
  or_true(Core.nat_eq(k, j))

# any step keeps a revoked key revoked and inactive
def step_keeps(+s: Core.KeyState, +op: Core.KeyOp, +k: Nat, inv: Out(s, k)) -> Out(Core.key_step(s, op), k):
  match s:
    case Core.KS{act, rev}:
      match op:
        case Core.Add{j}:
          (ri, ao) = inv
          add.fin(k, j, act, rev, Core.mem(j, rev), {==}, ri, ao)
        case Core.Revoke{j}:
          (ri, ao) = inv
          (revoke.in(k, j, rev, ri), still_out(k, j, act, ao))

def apply_keeps(+ops: List<&2, Core.KeyOp>, +s: Core.KeyState, +k: Nat, inv: Out(s, k))
  -> Out(Core.key_apply(ops, s), k):
  match ops:
    case Nil{}:
      inv
    case op <> rest:
      apply_keeps(rest, Core.key_step(s, op), k, step_keeps(s, op, k, inv))

def apply_append(+before: List<&2, Core.KeyOp>, -after: List<&2, Core.KeyOp>, -s: Core.KeyState)
  -> {Core.key_apply(List.append(&2, Core.KeyOp, before, after), s)
      == Core.key_apply(after, Core.key_apply(before, s)) : Core.KeyState}:
  match before:
    case Nil{}:
      {==}
    case op <> rest:
      apply_append(rest, after, Core.key_step(s, op))

def revoke.self(+k: Nat, -rev: List<&2, Nat>) -> {Core.mem(k, k <> rev) == True{} : Bool}:
  %Equal.sym(Bool, Core.nat_eq(k, k), True{}, eq_refl(k)) : {Bool.or(_, Core.mem(k, rev)) == True{} : Bool}
  {==}

# revoking k makes it revoked and inactive, from any state
def revoke_out(+s: Core.KeyState, +k: Nat) -> Out(Core.key_step(s, Core.Revoke{k}), k):
  match s:
    case Core.KS{act, rev}:
      (revoke.self(k, rev), gone(k, act))

def out_inactive(+s: Core.KeyState, +k: Nat, o: Out(s, k)) -> {Core.key_state_active(s, k) == False{} : Bool}:
  match s:
    case Core.KS{act, rev}:
      (ri, ao) = o
      ao

# Merkle model
# ------------

def hdisc(t: Spec.H) -> Type:
  match t:
    case Spec.HLeaf{x}:
      Empty
    case Spec.HNode{l, r}:
      Unit

def ldisc(t: Spec.H) -> Type:
  match t:
    case Spec.HLeaf{x}:
      Unit
    case Spec.HNode{l, r}:
      Empty

def node_not_leaf(-a: Spec.H, -b: Spec.H, -x: Nat, e: {Spec.HNode{a, b} == Spec.HLeaf{x} : Spec.H}) -> Empty:
  %e : hdisc(_)
  Unit{}

def leaf_not_node(-x: Nat, -l: Spec.H, -r: Spec.H, e: {Spec.HLeaf{x} == Spec.HNode{l, r} : Spec.H}) -> Empty:
  %e : ldisc(_)
  Unit{}

def left(t: Spec.H) -> Spec.H:
  match t:
    case Spec.HLeaf{x}:
      Spec.HLeaf{x}
    case Spec.HNode{l, r}:
      l

def right(t: Spec.H) -> Spec.H:
  match t:
    case Spec.HLeaf{x}:
      Spec.HLeaf{x}
    case Spec.HNode{l, r}:
      r

def occ_refl(+t: Spec.H) -> Spec.Occurs(t, t):
  match t:
    case Spec.HLeaf{x}:
      {==}
    case Spec.HNode{l, r}:
      Inl{{==}}

# from l == a, a occurs in l
def occ_eq(-a: Spec.H, +l: Spec.H, e: {l == a : Spec.H}) -> Spec.Occurs(a, l):
  %e : Spec.Occurs(_, l)
  occ_refl(l)

# a node's left child occurs wherever the node does
def occ_sub_l(+a: Spec.H, +b: Spec.H, +t: Spec.H, o: Spec.Occurs(Spec.HNode{a, b}, t)) -> Spec.Occurs(a, t):
  match t:
    case Spec.HLeaf{x}:
      Empty.absurd(Spec.Occurs(a, Spec.HLeaf{x}), node_not_leaf(a, b, x, o))
    case Spec.HNode{l, r}:
      match o:
        case Inl{e}:
          al = Equal.cong(Spec.H, Spec.H, n => left(n), Spec.HNode{a, b}, Spec.HNode{l, r}, e)
          Inr{Inl{occ_eq(a, l, Equal.sym(Spec.H, a, l, al))}}
        case Inr{Inl{ol}}:
          Inr{Inl{occ_sub_l(a, b, l, ol)}}
        case Inr{Inr{or}}:
          Inr{Inr{occ_sub_l(a, b, r, or)}}

# and so does its right child
def occ_sub_r(+a: Spec.H, +b: Spec.H, +t: Spec.H, o: Spec.Occurs(Spec.HNode{a, b}, t)) -> Spec.Occurs(b, t):
  match t:
    case Spec.HLeaf{x}:
      Empty.absurd(Spec.Occurs(b, Spec.HLeaf{x}), node_not_leaf(a, b, x, o))
    case Spec.HNode{l, r}:
      match o:
        case Inl{e}:
          br = Equal.cong(Spec.H, Spec.H, n => right(n), Spec.HNode{a, b}, Spec.HNode{l, r}, e)
          Inr{Inr{occ_eq(b, r, Equal.sym(Spec.H, b, r, br))}}
        case Inr{Inl{ol}}:
          Inr{Inl{occ_sub_r(a, b, l, ol)}}
        case Inr{Inr{or}}:
          Inr{Inr{occ_sub_r(a, b, r, or)}}

# Laws
# ----

def Laws.verify_before_exec(sig, incl, quorum, trusted, key, hash, fresh, lock, ver, live, clean):
  match sig:
    case False{}:
      {==}
    case True{}:
      match incl:
        case False{}:
          {==}
        case True{}:
          match quorum:
            case False{}:
              {==}
            case True{}:
              match trusted:
                case False{}:
                  {==}
                case True{}:
                  match key:
                    case False{}:
                      {==}
                    case True{}:
                      match hash:
                        case False{}:
                          {==}
                        case True{}:
                          match fresh:
                            case False{}:
                              {==}
                            case True{}:
                              match lock:
                                case False{}:
                                  {==}
                                case True{}:
                                  match ver:
                                    case False{}:
                                      {==}
                                    case True{}:
                                      match live:
                                        case False{}:
                                          {==}
                                        case True{}:
                                          match clean:
                                            case False{}:
                                              {==}
                                            case True{}:
                                              {==}

# ev is a member of any list that has it somewhere in the middle
def mem_mid(+before: List<&2, Nat>, +ev: Nat, -after: List<&2, Nat>)
  -> {Core.mem(ev, List.append(&2, Nat, before, ev <> after)) == True{} : Bool}:
  match before:
    case Nil{}:
      %Equal.sym(Bool, Core.nat_eq(ev, ev), True{}, eq_refl(ev)) : {Bool.or(_, Core.mem(ev, after)) == True{} : Bool}
      {==}
    case h <> t:
      %Equal.sym(Bool, Core.mem(ev, List.append(&2, Nat, t, ev <> after)), True{}, mem_mid(t, ev, after)) : {Bool.or(Core.nat_eq(ev, h), _) == True{} : Bool}
      or_true(Core.nat_eq(ev, h))

def Laws.withdrawn_forever(before, ev, after):
  %Equal.sym(Bool, Core.mem(ev, List.append(&2, Nat, before, ev <> after)), True{}, mem_mid(before, ev, after)) : {Bool.not(_) == False{} : Bool}
  {==}

def Laws.no_rollback(p, o, ok):
  match p o:
    case 0n o0:
      Unit{}
    case 1n+x 0n:
      ft(ok)
    case 1n+x 1n+y:
      Laws.no_rollback(x, y, ok)

def Laws.pin_monotone(offers, p):
  match offers:
    case Nil{}:
      le_refl(p)
    case o <> os:
      le_trans(p, Core.pin_next(p, o), Core.pin_all(os, Core.pin_next(p, o)),
        le_pin_next(p, o), Laws.pin_monotone(os, Core.pin_next(p, o)))

def Laws.revoked_forever(before, k, after):
  +s0 = {Core.KS{Nil{}, Nil{}} : Core.KeyState}
  e = apply_append(before, Core.Revoke{k} <> after, s0)
  %Equal.sym(Core.KeyState, Core.key_apply(List.append(&2, Core.KeyOp, before, Core.Revoke{k} <> after), s0), Core.key_apply(Core.Revoke{k} <> after, Core.key_apply(before, s0)), e) : {Core.key_state_active(_, k) == False{} : Bool}
  +s1 = {Core.key_apply(before, s0) : Core.KeyState}
  out_inactive(Core.key_apply(after, Core.key_step(s1, Core.Revoke{k})), k,
    apply_keeps(after, Core.key_step(s1, Core.Revoke{k}), k, revoke_out(s1, k)))

def Laws.append_only(log, e):
  match log:
    case Nil{}:
      Unit{}
    case h <> t:
      ({==}, Laws.append_only(t, e))

def Laws.prefix_trans(a, b, c, ab, bc):
  match a:
    case Nil{}:
      Unit{}
    case h <> t:
      match b:
        case Nil{}:
          Empty.absurd(Spec.Prefix(h <> t, c), ab)
        case g <> u:
          match c:
            case Nil{}:
              Empty.absurd(Spec.Prefix(h <> t, Nil{}), bc)
            case f <> v:
              (hg, tu) = ab
              (gf, uv) = bc
              (Equal.trans(Nat, h, g, f, hg, gf), Laws.prefix_trans(t, u, v, tu, uv))

def Laws.inclusion_sound(path, h, root, e):
  match path:
    case Nil{}:
      %e : Spec.Occurs(h, _)
      occ_refl(h)
    case Spec.SibR{s} <> rest:
      occ_sub_l(h, s, root, Laws.inclusion_sound(rest, Spec.HNode{h, s}, root, e))
    case Spec.SibL{s} <> rest:
      occ_sub_r(s, h, root, Laws.inclusion_sound(rest, Spec.HNode{s, h}, root, e))

def Laws.leaf_not_node(x, l, r):
  e => leaf_not_node(x, l, r, e)

# witcurl
# -----

def and_l(a: Bool, -b: Bool, e: {Bool.and(a, b) == True{} : Bool}) -> {a == True{} : Bool}:
  match a:
    case False{}:
      Empty.absurd({False{} == True{} : Bool}, ft(e))
    case True{}:
      {==}

def and_r(a: Bool, -b: Bool, e: {Bool.and(a, b) == True{} : Bool}) -> {b == True{} : Bool}:
  match a:
    case False{}:
      Empty.absurd({b == True{} : Bool}, ft(e))
    case True{}:
      e

def lgo_law(agreed: Bool, enough: Bool, logged: Bool, flagged: Bool, settled: Bool)
  -> {Spec.is_lrun(Core.witcurl_go(agreed, enough, logged, flagged, settled))
      == Bool.and(agreed, Bool.and(enough, Bool.and(logged, Bool.and(Bool.not(flagged), settled)))) : Bool}:
  match agreed:
    case False{}:
      {==}
    case True{}:
      match enough:
        case False{}:
          {==}
        case True{}:
          match logged:
            case False{}:
              {==}
            case True{}:
              match flagged:
                case True{}:
                  {==}
                case False{}:
                  match settled:
                    case False{}:
                      {==}
                    case True{}:
                      {==}

def lgo_flag(agreed: Bool, enough: Bool, logged: Bool, -settled: Bool)
  -> {Spec.is_lrun(Core.witcurl_go(agreed, enough, logged, True{}, settled)) == False{} : Bool}:
  match agreed:
    case False{}:
      {==}
    case True{}:
      match enough:
        case False{}:
          {==}
        case True{}:
          match logged:
            case False{}:
              {==}
            case True{}:
              {==}

def Laws.witcurl_exec_witnessed(own, ws, q, logged, flagged, settled):
  lgo_law(Core.agree(own, ws), Core.version_ok(q, List.length(&2, Nat, ws)), logged, flagged, settled)

def Laws.agree_means_same(own, ws, ok):
  match ws:
    case Nil{}:
      Unit{}
    case h <> t:
      (eq_sound(h, own, and_l(Core.nat_eq(h, own), Core.agree(own, t), ok)),
       Laws.agree_means_same(own, t, and_r(Core.nat_eq(h, own), Core.agree(own, t), ok)))

def Laws.flag_blocks(own, ws, q, logged, settled):
  lgo_flag(Core.agree(own, ws), Core.version_ok(q, List.length(&2, Nat, ws)), logged, settled)

def Laws.trusted_flag_blocks(before, m, after, trusted, inm):
  match before:
    case Nil{}:
      %Equal.sym(Bool, Core.mem(m, trusted), True{}, inm) : {Bool.or(_, Core.flagged(after, trusted)) == True{} : Bool}
      {==}
    case h <> t:
      %Equal.sym(Bool, Core.flagged(List.append(&2, Core.Mark, t, Core.Mark{m, True{}} <> after), trusted), True{},
        Laws.trusted_flag_blocks(t, m, after, trusted, inm)) : {Bool.or(Core.mark_hits(h, trusted), _) == True{} : Bool}
      or_true(Core.mark_hits(h, trusted))

# Rate limits
# -----------

# admit(u, b) means u < b, i.e. 1 + u <= b
def admit_lt(u: Nat, b: Nat, e: {Core.admit(u, b) == True{} : Bool}) -> Spec.LE(1n+u, b):
  match u b:
    case 0n 0n:
      ft(e)
    case 0n 1n+c:
      Unit{}
    case 1n+v 0n:
      ft(e)
    case 1n+v 1n+c:
      admit_lt(v, c, e)

def step_bound.fin(+used: Nat, +budget: Nat, ok: Bool, eo: {Core.admit(used, budget) == ok : Bool},
  le: Spec.LE(used, budget)) -> Spec.LE(Core.next_used(ok, used), budget):
  match ok:
    case True{}:
      admit_lt(used, budget, eo)
    case False{}:
      le

def window_le(+k: Nat, +budget: Nat, +used: Nat, le: Spec.LE(used, budget)) -> Spec.LE(Core.window(k, budget, used), budget):
  match k:
    case 0n:
      le
    case 1n+r:
      window_le(r, budget, Core.next_used(Core.admit(used, budget), used),
        step_bound.fin(used, budget, Core.admit(used, budget), {==}, le))

def Laws.window_bound(k, budget):
  window_le(k, budget, 0n, Unit{})

# Settling
# --------

def not_true(b: Bool, e: {Bool.not(b) == True{} : Bool}) -> {b == False{} : Bool}:
  match b:
    case False{}:
      {==}
    case True{}:
      Empty.absurd({True{} == False{} : Bool}, ft(e))

def or_false_true(a: Bool, e: {Bool.or(a, False{}) == True{} : Bool}) -> {a == True{} : Bool}:
  match a:
    case True{}:
      {==}
    case False{}:
      Empty.absurd({False{} == True{} : Bool}, ft(e))

# t <= c and c <= x give t <= x
def vo_trans(t: Nat, c: Nat, x: Nat, tc: {Core.version_ok(t, c) == True{} : Bool}, cx: {Core.version_ok(c, x) == True{} : Bool})
  -> {Core.version_ok(t, x) == True{} : Bool}:
  match t:
    case 0n:
      {==}
    case 1n+t1:
      match c:
        case 0n:
          Empty.absurd({Core.version_ok(1n+t1, x) == True{} : Bool}, ft(tc))
        case 1n+c1:
          match x:
            case 0n:
              Empty.absurd({Core.version_ok(1n+t1, 0n) == True{} : Bool}, ft(cx))
            case 1n+x1:
              vo_trans(t1, c1, x1, tc, cx)

# x < t and t <= c give x < c, as version_ok answers
def vo_below.fin(+t: Nat, +c: Nat, +x: Nat, b: Bool, eb: {Core.version_ok(c, x) == b : Bool},
  tc: {Core.version_ok(t, c) == True{} : Bool}, f: {Core.version_ok(t, x) == False{} : Bool})
  -> {Core.version_ok(c, x) == False{} : Bool}:
  match b:
    case False{}:
      eb
    case True{}:
      Empty.absurd({Core.version_ok(c, x) == False{} : Bool},
        tf(Equal.trans(Bool, True{}, Core.version_ok(t, x), False{}, Equal.sym(Bool, Core.version_ok(t, x), True{}, vo_trans(t, c, x, tc, eb)), f)))

def obs_mono.fin(+x: Nat, +t: Nat, +c: Nat, hit: Bool,
  tc: {Core.version_ok(t, c) == True{} : Bool},
  e: {Bool.or(Bool.not(Core.version_ok(t, x)), hit) == True{} : Bool},
  below: {Core.version_ok(t, x) == False{} : Bool} -> {Core.version_ok(c, x) == False{} : Bool})
  -> {Bool.or(Bool.not(Core.version_ok(c, x)), hit) == True{} : Bool}:
  match hit:
    case True{}:
      or_true(Bool.not(Core.version_ok(c, x)))
    case False{}:
      %Equal.sym(Bool, Core.version_ok(c, x), False{}, below(not_true(Core.version_ok(t, x), or_false_true(Bool.not(Core.version_ok(t, x)), e)))) : {Bool.or(Bool.not(_), False{}) == True{} : Bool}
      {==}

# an observation fine from t on is fine from any later c on
def obs_mono(o: Core.Obs, +h: Nat, +t: Nat, +c: Nat, +tc: {Core.version_ok(t, c) == True{} : Bool},
  e: {Core.obs_ok(o, h, t) == True{} : Bool}) -> {Core.obs_ok(o, h, c) == True{} : Bool}:
  match o:
    case Core.Obs{hs, +x}:
      obs_mono.fin(x, t, c, Core.nat_eq(hs, h), tc, e, f => vo_below.fin(t, c, x, Core.version_ok(c, x), {==}, tc, f))

def and_true(-a: Bool, -b: Bool, ea: {a == True{} : Bool}, eb: {b == True{} : Bool}) -> {Bool.and(a, b) == True{} : Bool}:
  %Equal.sym(Bool, a, True{}, ea) : {Bool.and(_, b) == True{} : Bool}
  eb

# quiet from t on is quiet from any later c on
def quiet_mono(+obs: List<&2, Core.Obs>, +h: Nat, +t: Nat, +c: Nat, +tc: {Core.version_ok(t, c) == True{} : Bool},
  +q: {Core.quiet(obs, h, t) == True{} : Bool}) -> {Core.quiet(obs, h, c) == True{} : Bool}:
  match obs:
    case Nil{}:
      {==}
    case o <> rest:
      and_true(Core.obs_ok(o, h, c), Core.quiet(rest, h, c),
        obs_mono(o, h, t, c, tc, and_l(Core.obs_ok(o, h, t), Core.quiet(rest, h, t), q)),
        quiet_mono(rest, h, t, c, tc, and_r(Core.obs_ok(o, h, t), Core.quiet(rest, h, t), q)))

def anchor_quiet.go(+t: Nat, +all: List<&2, Core.Obs>, +h: Nat, +cutoff: Nat,
  +r: {Bool.and(Core.version_ok(t, cutoff), Core.quiet(all, h, t)) == True{} : Bool}) -> {Core.quiet(all, h, cutoff) == True{} : Bool}:
  quiet_mono(all, h, t, cutoff, and_l(Core.version_ok(t, cutoff), Core.quiet(all, h, t), r), and_r(Core.version_ok(t, cutoff), Core.quiet(all, h, t), r))

# an anchor at t <= cutoff makes the whole list quiet from cutoff on
def anchor_quiet(o: Core.Obs, +all: List<&2, Core.Obs>, +h: Nat, +cutoff: Nat,
  e: {Core.anchor_ok(o, all, h, cutoff) == True{} : Bool}) -> {Core.quiet(all, h, cutoff) == True{} : Bool}:
  match o:
    case Core.Obs{hs, +t}:
      anchor_quiet.go(t, all, h, cutoff, and_r(Core.nat_eq(hs, h), Bool.and(Core.version_ok(t, cutoff), Core.quiet(all, h, t)), e))

def anchored_quiet.fin(-o: Core.Obs, -rest: List<&2, Core.Obs>, -all: List<&2, Core.Obs>, -h: Nat, -cutoff: Nat, b: Bool,
  eb: {Core.anchor_ok(o, all, h, cutoff) == b : Bool},
  e: {Bool.or(b, Core.anchored(rest, all, h, cutoff)) == True{} : Bool},
  here: {Core.anchor_ok(o, all, h, cutoff) == True{} : Bool} -> {Core.quiet(all, h, cutoff) == True{} : Bool},
  later: {Core.anchored(rest, all, h, cutoff) == True{} : Bool} -> {Core.quiet(all, h, cutoff) == True{} : Bool})
  -> {Core.quiet(all, h, cutoff) == True{} : Bool}:
  match b:
    case True{}:
      here(eb)
    case False{}:
      later(e)

def anchored_quiet(cands: List<&2, Core.Obs>, +all: List<&2, Core.Obs>, +h: Nat, +cutoff: Nat,
  e: {Core.anchored(cands, all, h, cutoff) == True{} : Bool}) -> {Core.quiet(all, h, cutoff) == True{} : Bool}:
  match cands:
    case Nil{}:
      Empty.absurd({Core.quiet(all, h, cutoff) == True{} : Bool}, ft(e))
    case +o <> rest:
      anchored_quiet.fin(o, rest, all, h, cutoff, Core.anchor_ok(o, all, h, cutoff), {==}, e,
        x => anchor_quiet(o, all, h, cutoff, x), y => anchored_quiet(rest, all, h, cutoff, y))

def Laws.settled_quiet(obs, h, cutoff, e):
  anchored_quiet(obs, obs, h, cutoff, e)
