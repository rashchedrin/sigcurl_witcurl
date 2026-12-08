import { test } from "node:test";
import assert from "node:assert/strict";

import * as M from "../src/merkle.ts";

const leaves = (n: number) => Array.from({ length: n }, (_, i) => M.leafHash(`entry ${i}`));

test("inclusion proofs verify for every index of every size up to 40", () => {
  for (let n = 1; n <= 40; n++) {
    const ls = leaves(n);
    const root = M.rootOf(ls);
    for (let m = 0; m < n; m++) {
      const p = M.inclusionProof(m, ls);
      assert.ok(M.verifyInclusion(m, n, ls[m], p, root), `n=${n} m=${m}`);
    }
  }
});

test("inclusion proofs reject a wrong leaf, index, size, root or path", () => {
  for (let n = 2; n <= 20; n++) {
    const ls = leaves(n);
    const root = M.rootOf(ls);
    for (let m = 0; m < n; m++) {
      const p = M.inclusionProof(m, ls);
      assert.ok(!M.verifyInclusion(m, n, M.leafHash("other"), p, root));
      assert.ok(!M.verifyInclusion((m + 1) % n, n, ls[m], p, root));
      assert.ok(!M.verifyInclusion(m, n + 1, ls[m], p, M.rootOf(leaves(n + 1))));
      assert.ok(!M.verifyInclusion(m, n, ls[m], p, M.leafHash("root")));
      assert.ok(!M.verifyInclusion(m, n, ls[m], p.slice(1), root) || p.length === 0);
      assert.ok(!M.verifyInclusion(m, n, ls[m], [...p, root], root));
    }
  }
});

test("a leaf cannot pose as an inner node (domain separation)", () => {
  const ls = leaves(4);
  const root = M.rootOf(ls);
  const inner = M.nodeHash(ls[0], ls[1]);
  // the inner node, as a leaf of a 2-leaf tree with sibling node(2,3)
  const sib = M.nodeHash(ls[2], ls[3]);
  assert.ok(M.nodeHash(inner, sib).equals(root));
  assert.ok(!M.verifyInclusion(0, 2, M.leafHash(Buffer.concat([ls[0], ls[1]])), [sib], root));
});

test("consistency proofs verify for every pair of sizes up to 40", () => {
  for (let n = 1; n <= 40; n++) {
    const ls = leaves(n);
    const root = M.rootOf(ls);
    for (let m = 1; m <= n; m++) {
      const p = M.consistencyProof(m, ls);
      const old = M.rootOf(ls.slice(0, m));
      assert.ok(M.verifyConsistency(m, n, old, root, p), `m=${m} n=${n}`);
    }
  }
});

test("consistency proofs reject a rewritten history", () => {
  for (let n = 2; n <= 24; n++) {
    const ls = leaves(n);
    for (let m = 1; m < n; m++) {
      const forked = [...ls];
      forked[m - 1] = M.leafHash("rewritten");
      const p = M.consistencyProof(m, forked);
      // the forked tree's proof does not link the honest old root to it
      assert.ok(!M.verifyConsistency(m, n, M.rootOf(ls.slice(0, m)), M.rootOf(forked), p), `m=${m} n=${n}`);
      // and the honest proof does not link to a forked new root
      const q = M.consistencyProof(m, ls);
      assert.ok(!M.verifyConsistency(m, n, M.rootOf(ls.slice(0, m)), M.rootOf(forked), q));
      // a shrinking tree is never consistent
      assert.ok(!M.verifyConsistency(n, m, M.rootOf(ls), M.rootOf(ls.slice(0, m)), q));
    }
  }
});

test("the cached Tree gives the same roots and proofs as the plain functions", () => {
  const t = new M.Tree();
  const ls: Buffer[] = [];
  for (let n = 1; n <= 70; n++) {
    const l = M.leafHash(`e${n}`);
    ls.push(l);
    t.push(l);
    assert.ok(t.root().equals(M.rootOf(ls)));
    for (let m = 0; m < n; m += 3) assert.deepEqual(t.inclusion(m, n), M.inclusionProof(m, ls));
    for (let m = 1; m <= n; m += 4) assert.deepEqual(t.consistency(m, n), M.consistencyProof(m, ls));
    assert.ok(t.root(Math.ceil(n / 2)).equals(M.rootOf(ls.slice(0, Math.ceil(n / 2)))));
  }
});
