// Merkle trees as in RFC 9162 (Certificate Transparency v2), section 2.1:
// leaves and nodes hash under distinct prefixes (0x00, 0x01), so a leaf can
// never pass for an inner node. The verifiers follow the RFC's algorithms
// step by step. laws/LAWS.bend states the symbolic version of inclusion
// soundness that these rely on; tests check these against brute force.

import { sha256 } from "./crypto.ts";

export function leafHash(data: Uint8Array | string): Buffer {
  return sha256(Buffer.concat([Buffer.from([0]), Buffer.from(data)]));
}

export function nodeHash(l: Buffer, r: Buffer): Buffer {
  return sha256(Buffer.concat([Buffer.from([1]), l, r]));
}

// largest power of two strictly below n (n >= 2)
function split(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

// MTH over leaf hashes
export function rootOf(leaves: Buffer[]): Buffer {
  const n = leaves.length;
  if (n === 0) return sha256(Buffer.alloc(0));
  if (n === 1) return leaves[0];
  const k = split(n);
  return nodeHash(rootOf(leaves.slice(0, k)), rootOf(leaves.slice(k)));
}

// PATH(m, D[n])
export function inclusionProof(m: number, leaves: Buffer[]): Buffer[] {
  const n = leaves.length;
  if (m < 0 || m >= n) throw new Error("inclusionProof: index out of range");
  if (n === 1) return [];
  const k = split(n);
  if (m < k) return [...inclusionProof(m, leaves.slice(0, k)), rootOf(leaves.slice(k))];
  return [...inclusionProof(m - k, leaves.slice(k)), rootOf(leaves.slice(0, k))];
}

// PROOF(m, D[n]) = SUBPROOF(m, D[n], true), for 0 < m < n
export function consistencyProof(m: number, leaves: Buffer[]): Buffer[] {
  const n = leaves.length;
  if (m <= 0 || m > n) throw new Error("consistencyProof: bad sizes");
  if (m === n) return [];
  return subproof(m, leaves, true);
}

function subproof(m: number, leaves: Buffer[], b: boolean): Buffer[] {
  const n = leaves.length;
  if (m === n) return b ? [] : [rootOf(leaves)];
  const k = split(n);
  if (m <= k) return [...subproof(m, leaves.slice(0, k), b), rootOf(leaves.slice(k))];
  return [...subproof(m - k, leaves.slice(k), false), rootOf(leaves.slice(0, k))];
}

// RFC 9162 2.1.3.2
export function verifyInclusion(index: number, size: number, leaf: Buffer, path: Buffer[], root: Buffer): boolean {
  if (!Number.isSafeInteger(index) || !Number.isSafeInteger(size) || index < 0 || index >= size) return false;
  let fn = BigInt(index);
  let sn = BigInt(size - 1);
  let r = leaf;
  for (const p of path) {
    if (sn === 0n) return false;
    if ((fn & 1n) === 1n || fn === sn) {
      r = nodeHash(p, r);
      if ((fn & 1n) === 0n) {
        while (!((fn & 1n) === 1n || fn === 0n)) {
          fn >>= 1n;
          sn >>= 1n;
        }
      }
    } else {
      r = nodeHash(r, p);
    }
    fn >>= 1n;
    sn >>= 1n;
  }
  return sn === 0n && r.equals(root);
}

// RFC 9162 2.1.4.2
export function verifyConsistency(first: number, second: number, firstRoot: Buffer, secondRoot: Buffer, path: Buffer[]): boolean {
  if (!Number.isSafeInteger(first) || !Number.isSafeInteger(second) || first < 0 || first > second) return false;
  if (first === 0) return path.length === 0;
  if (first === second) return path.length === 0 && firstRoot.equals(secondRoot);
  if (path.length === 0) return false;
  let c = path;
  if ((first & (first - 1)) === 0) c = [firstRoot, ...path];
  let fn = BigInt(first - 1);
  let sn = BigInt(second - 1);
  while ((fn & 1n) === 1n) {
    fn >>= 1n;
    sn >>= 1n;
  }
  let fr = c[0];
  let sr = c[0];
  for (const x of c.slice(1)) {
    if (sn === 0n) return false;
    if ((fn & 1n) === 1n || fn === sn) {
      fr = nodeHash(x, fr);
      sr = nodeHash(x, sr);
      if ((fn & 1n) === 0n) {
        while (!((fn & 1n) === 1n || fn === 0n)) {
          fn >>= 1n;
          sn >>= 1n;
        }
      }
    } else {
      sr = nodeHash(sr, x);
    }
    fn >>= 1n;
    sn >>= 1n;
  }
  return sn === 0n && fr.equals(firstRoot) && sr.equals(secondRoot);
}

// A growing tree that answers heads and proofs in O(log^2 n) hashes: the
// hash of every complete power-of-two subtree never changes once its
// leaves exist, so it is computed once and kept. A log node uses this, so
// proof requests cannot make it rehash the whole log each time.
export class Tree {
  leaves: Buffer[] = [];
  private cache = new Map<number, Map<number, Buffer>>(); // size -> start -> hash

  push(leaf: Buffer): void {
    this.leaves.push(leaf);
  }

  get size(): number {
    return this.leaves.length;
  }

  // MTH(D[start : start+count])
  private range(start: number, count: number): Buffer {
    if (count === 0) return sha256(Buffer.alloc(0));
    if (count === 1) return this.leaves[start];
    const perfect = (count & (count - 1)) === 0;
    if (perfect) {
      const hit = this.cache.get(count)?.get(start);
      if (hit) return hit;
    }
    const k = split(count);
    const h = nodeHash(this.range(start, k), this.range(start + k, count - k));
    if (perfect) {
      if (!this.cache.has(count)) this.cache.set(count, new Map());
      this.cache.get(count)!.set(start, h);
    }
    return h;
  }

  root(n = this.size): Buffer {
    if (n > this.size) throw new Error("beyond the tree");
    return this.range(0, n);
  }

  inclusion(m: number, n: number): Buffer[] {
    if (n > this.size || m < 0 || m >= n) throw new Error("inclusion: out of range");
    const go = (m: number, start: number, count: number): Buffer[] => {
      if (count === 1) return [];
      const k = split(count);
      if (m < k) return [...go(m, start, k), this.range(start + k, count - k)];
      return [...go(m - k, start + k, count - k), this.range(start, k)];
    };
    return go(m, 0, n);
  }

  consistency(m: number, n: number): Buffer[] {
    if (n > this.size || m <= 0 || m > n) throw new Error("consistency: bad sizes");
    const sub = (m: number, start: number, count: number, b: boolean): Buffer[] => {
      if (m === count) return b ? [] : [this.range(start, count)];
      const k = split(count);
      if (m <= k) return [...sub(m, start, k, b), this.range(start + k, count - k)];
      return [...sub(m - k, start + k, count - k, false), this.range(start, k)];
    };
    return sub(m, 0, n, true);
  }
}
