# sigcurl's laws. The human states them; PROOF.bend must prove them, and
# `bend laws/PROOF.bend --verdict` must print ALL PROOFS CHECK.
#
# The first four are about defs that run: src/core.ts calls them, compiled
# from core.bend, for every decision to run an artifact. The last three are
# about models (lists, symbolic hashes) of what the TypeScript shell does
# with real bytes; they justify the shell's design, and tests check the
# shell against them.

import Base
import ./core.bend as Core
import ./SPEC.bend as Spec

# Verify before exec (runs)
# -------------------------

# LAW: the core answers Run exactly when every check passed: signature,
# log inclusion, quorum of logs, trusted publisher, active key, content
# hash, fresh and consistent log views, lockfile, no rollback, the
# release not withdrawn by its publisher, and not flagged by a moderator
# the user trusts
law verify_before_exec:
  for sig: Bool
  for incl: Bool
  for quorum: Bool
  for trusted: Bool
  for key: Bool
  for hash: Bool
  for fresh: Bool
  for lock: Bool
  for ver: Bool
  for live: Bool
  for clean: Bool
  {Spec.is_run(Core.decide(sig, incl, quorum, trusted, key, hash, fresh, lock, ver, live, clean))
    == Bool.and(sig, Bool.and(incl, Bool.and(quorum, Bool.and(trusted,
       Bool.and(key, Bool.and(hash, Bool.and(fresh, Bool.and(lock, Bool.and(ver, Bool.and(live, clean))))))))))
    : Bool}

# Withdrawal is forever (runs)
# ----------------------------

# LAW: a release withdrawn anywhere in the history is never live, however
# many other withdrawals come before or after
law withdrawn_forever:
  for +before: List<&2, Nat>
  for +ev: Nat
  for +after: List<&2, Nat>
  {Core.release_live(List.append(&2, Nat, before, ev <> after), ev) == False{} : Bool}

# No rollback (runs)
# ------------------

# LAW: a version passes only if it is at least the pinned one
law no_rollback:
  for +p: Nat
  for +o: Nat
  for ok: {Core.version_ok(p, o) == True{} : Bool}
  Spec.LE(p, o)

# LAW: the pin never goes down, whatever sequence of versions is offered
law pin_monotone:
  for +offers: List<&2, Nat>
  for +p: Nat
  Spec.LE(p, Core.pin_all(offers, p))

# Revocation is forever (runs)
# ----------------------------

# LAW: once a key is revoked, no later history makes it active again
law revoked_forever:
  for +before: List<&2, Core.KeyOp>
  for +k: Nat
  for +after: List<&2, Core.KeyOp>
  {Core.key_active(List.append(&2, Core.KeyOp, before, Core.Revoke{k} <> after), k) == False{} : Bool}

# Append-only logs (model)
# ------------------------

# LAW: appending keeps the old log as a prefix of the new one
law append_only:
  for +log: List<&2, Nat>
  for +e: Nat
  Spec.Prefix(log, Spec.append(log, e))

# LAW: prefixes chain, so a client that checked v1 -> v2 and v2 -> v3
# needs to keep only v3
law prefix_trans:
  for +a: List<&2, Nat>
  for +b: List<&2, Nat>
  for +c: List<&2, Nat>
  for ab: Spec.Prefix(a, b)
  for bc: Spec.Prefix(b, c)
  Spec.Prefix(a, c)

# Merkle inclusion (model)
# ------------------------

# LAW: if an audit path climbs from h to the root, h is in the tree
law inclusion_sound:
  for +path: List<&2, Spec.Step>
  for +h: Spec.H
  for +root: Spec.H
  for e: {Spec.climb(path, h) == root : Spec.H}
  Spec.Occurs(h, root)

# LAW: a leaf is never an inner node, so a proof cannot stop early and
# pass an inner hash off as an entry
law leaf_not_node:
  for +x: Nat
  for +l: Spec.H
  for +r: Spec.H
  {Spec.HLeaf{x} != Spec.HNode{l, r} : Spec.H}

# witcurl: witnessed fetch (runs)
# -----------------------------

# LAW: witcurl runs exactly when every witness saw our bytes, there are at
# least q of them, their records are provably logged, no trusted
# moderator flagged the bytes, and the version has settled
law witcurl_exec_witnessed:
  for +own: Nat
  for +ws: List<&2, Nat>
  for +q: Nat
  for logged: Bool
  for flagged: Bool
  for settled: Bool
  {Spec.is_lrun(Core.witcurl_decide(own, ws, q, logged, flagged, settled))
    == Bool.and(Core.agree(own, ws), Bool.and(Core.version_ok(q, List.length(&2, Nat, ws)),
       Bool.and(logged, Bool.and(Bool.not(flagged), settled)))) : Bool}

# LAW: agreement means every witness's hash is ours, not merely "most"
law agree_means_same:
  for +own: Nat
  for +ws: List<&2, Nat>
  for +ok: {Core.agree(own, ws) == True{} : Bool}
  Spec.AllEq(ws, own)

# LAW: a flag always blocks, whatever else holds
law flag_blocks:
  for +own: Nat
  for +ws: List<&2, Nat>
  for +q: Nat
  for logged: Bool
  for settled: Bool
  {Spec.is_lrun(Core.witcurl_decide(own, ws, q, logged, True{}, settled)) == False{} : Bool}

# LAW: a trusted moderator's current malicious verdict is never drowned out
# by any number of other moderators' marks, before or after it
law trusted_flag_blocks:
  for +before: List<&2, Core.Mark>
  for +m: Nat
  for +after: List<&2, Core.Mark>
  for +trusted: List<&2, Nat>
  for inm: {Core.mem(m, trusted) == True{} : Bool}
  {Core.flagged(List.append(&2, Core.Mark, before, Core.Mark{m, True{}} <> after), trusted) == True{} : Bool}

# Rate limits (runs)
# ------------------

# LAW: however many requests arrive, a window never admits more than its
# budget: one flood cannot buy more than its share
law window_bound:
  for +k: Nat
  for +budget: Nat
  Spec.LE(Core.window(k, budget, 0n), budget)

# Updates and swaps (runs)
# ------------------------

# LAW: a settled version is the only thing any witness saw at the URL from
# cutoff on: a swap shown for less than T never settles, and neither does
# the version that comes back right after it
law settled_quiet:
  for +obs: List<&2, Core.Obs>
  for +h: Nat
  for +cutoff: Nat
  for e: {Core.settled(obs, h, cutoff) == True{} : Bool}
  {Core.quiet(obs, h, cutoff) == True{} : Bool}
