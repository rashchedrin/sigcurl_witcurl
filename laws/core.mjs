function word_to_u32(w) {
  let x = 0;
  for (let i = 0; w.$ === "WCon"; i++) {
    x |= Number(w.head) << i;
    w = w.tail;
  }
  return x >>> 0;
}

function u32_to_word(x) {
  let w = {$: "WNil"};
  for (let i = 31; i >= 0; i--) {
    w = {$: "WCon", head: ((x >>> i) & 1) === 1, tail: w};
  }
  return w;
}

function cmp_new(a, b) {
  return {$: a < b ? "LT" : a === b ? "EQ" : "GT"};
}

function tup_new(a, b) {
  return {$: "Tuple", fst: a, snd: b};
}

function nat_divmod(a, b) {
  return tup_new(b && Math.trunc(a / b), b ? a % b : a);
}

function nat_chk(n) {
  if (n > 281474976710655) {
    throw "bend: a Nat past the largest immediate 2^48-1";
  }
  return n;
}

function nat_in(n) {
  if (!Number.isInteger(n) || n < 0 || n > 2 ** 53) {
    throw "bend: expected a Nat host number: an integer from 0 to 2^53";
  }
  return n;
}

function f32_show(x) {
  let s = "nan";
  for (let p = 1; x === x && p <= 9 && f32_round(s) !== x; p += 1) {
    s = String(Number(x.toExponential(p - 1)));
  }
  return (Object.is(x, -0) ? "-0" : s).replace("Infinity", "inf");
}

function f32_bits(x) {
  return new Uint32Array(new Float32Array([x]).buffer)[0];
}

function f32_from_bits(u) {
  return new Float32Array(new Uint32Array([u]).buffer)[0];
}

function f32_read(s) {
  const re = /^[\t\n\v\f\r ]*[+-]?((\d+(?:\.\d*)?|\.\d+)(e[+-]?\d+)?|inf(inity)?|nan)$/i;
  return re.test(s) ? {$: "Some", value: f32_round(
    s.replace(/inf\w*/i, "Infinity"))} : {$: "None"};
}

const f32_round = function f32_round(s) {
  const d = Number(s), a = Math.abs(d), f = Math.fround(a), g = 2 * a - Math.min(f, 340282366920938500000000000000000000000);
  if (g === f || Math.fround(g) !== g || g === 1 / 0)
    return Math.sign(d) * f;
  let k = 0;
  while (a * 2 ** k % 1 !== 0)
    k += 1;
  const [, i, r, e] = /(\d*)\.?(\d*)(?:e([+-]?\d+))?$/i.exec(s), n = Number(e ?? 0) - r.length, x = BigInt(i + r) * 2n ** BigInt(k) * 10n ** BigInt(Math.max(n, 0)), y = BigInt(a * 2 ** k) * 10n ** BigInt(Math.max(-n, 0));
  return Math.sign(d) * (x === y || x > y !== g > f ? f : g);
};

const char_new = function char_new(c) {
  return c < 55296 ? String.fromCharCode(c) : c >= 57344 && c <= 1114111 ? String.fromCodePoint(c) : String.fromCharCode(56320, c >>> 22, c >>> 11 & 2047, c & 2047);
};

function char_len(s, at = 0) {
  const c = s.codePointAt(at);
  return c === 0xDC00 ? 4 : c > 0xFFFF ? 2 : 1;
}

function char_code(s) {
  return s.length < 4 ? s.codePointAt(0)
    : (s.charCodeAt(1) << 22 | s.charCodeAt(2) << 11 | s.charCodeAt(3)) >>> 0;
}

function string_contains(s, p) {
  // A match starts at a Char, not inside a packed U32 code.
  for (let at = 0; at <= s.length; at += char_len(s, at)) {
    if (s.startsWith(p, at)) {
      return true;
    }
  }
  return false;
}

function str_out(s) {
  return s.replace(/\uDC00[^]{3}/gu, "\uFFFD");
}

function str_in(s) {
  return s.replace(/\p{Cs}/gu, "\uFFFD");
}

// Array
// =====

function array_new(d, v, lgs) {
  if (d > 31 - lgs) {
    throw "bend: an array past the deepest block class 31 (depth + log2 words per cell)";
  }
  return Array(2 ** d).fill(v);
}

function array_node(a, b) {
  if (a.length !== b.length) {
    throw "bend: runtime fail-stop";
  }
  return a.concat(b);
}

function array_swap(a, i, v) {
  const old = a[i &= a.length - 1];
  a[i] = v;
  return tup_new(a, old);
}

// Run
// ===

function run_tail(f, x) {
  return {$: "$JMP", f: f.j?.f === f ? f.j : f, x};
}

function run_clo(j) {
  const f = (x) => run_loop(j(x));
  f.j = j;
  j.f = f;
  return f;
}

function run_loop(r) {
  while (r !== null && typeof r === "object" && r.$ === "$JMP") {
    r = r.f(r.x);
  }
  return r;
}

function run_lib(f, n) {
  return (...a) => a.length < n ? run_lib((...b) => f(...a, ...b), n - a.length)
    : run_loop(f(...a));
}

// Effect
// ======

const $0eff = Object.create(null);
const io_file_append = new Set();

function io_eff(k, run) {
  if (arguments.length > 2) {
    throw new Error("bend: " + k + " takes no need: an effect that waits parks itself");
  }
  if (k in $0eff) {
    throw new Error("bend: two effects register " + k);
  }
  $0eff[k] = run;
}
// Program
// =======

function $gate(_ok_0, _code_0, _rest_0) {
  if (_ok_0) {
    return _rest_0;
  } else {
    return {$: "Refuse", "code": _code_0};
  }
}

function $decide(_sig_0, _incl_0, _quorum_0, _trusted_0, _key_0, _hash_0, _fresh_0, _lock_0, _ver_0, _live_0, _clean_0) {
  return $gate(_sig_0, 1, $$gate(_incl_0, 2, $$gate(_quorum_0, 3, $$gate(_trusted_0, 4, $$gate(_key_0, 5, $$gate(_hash_0, 6, $$gate(_fresh_0, 7, $$gate(_lock_0, 8, $$gate(_ver_0, 9, $$gate(_live_0, 10, $$gate(_clean_0, 11, {$: "Run"})))))))))));
}

function $version_ok($0, $1) {
  for (;;) {
    {
      const _pinned_0 = $0;
      const _offered_0 = $1;
      if (_pinned_0 == 0) {
        return true;
      } else {
        const _p_0 = (_pinned_0 - 1);
        if (_offered_0 == 0) {
          return false;
        } else {
          const _o_0 = (_offered_0 - 1);
          $0 = _p_0;
          $1 = _o_0;
          continue;
        }
      }
    }
  }
}

function $pin_next(_pinned_0, _offered_0) {
  if (_pinned_0 == 0) {
    return _offered_0;
  } else {
    const _p_0 = (_pinned_0 - 1);
    if (_offered_0 == 0) {
      return _pinned_0;
    } else {
      const _o_0 = (_offered_0 - 1);
      return nat_chk($$pin_next(_p_0, _o_0) + 1);
    }
  }
}

function $pin_all($0, $1) {
  for (;;) {
    {
      const _offers_0 = $0;
      const _pinned_0 = $1;
      if (_offers_0.$ === "Nil") {
        return _pinned_0;
      } else {
        const _o_0 = _offers_0["head"];
        const _os_0 = _offers_0["tail"];
        $0 = _os_0;
        $1 = $$pin_next(_pinned_0, _o_0);
        continue;
      }
    }
  }
}

function $nat_eq($0, $1) {
  for (;;) {
    {
      const _a_0 = $0;
      const _b_0 = $1;
      if (_a_0 == 0) {
        if (_b_0 == 0) {
          return true;
        } else {
          return false;
        }
      } else {
        const _p_0 = (_a_0 - 1);
        if (_b_0 == 0) {
          return false;
        } else {
          const _q_0 = (_b_0 - 1);
          $0 = _p_0;
          $1 = _q_0;
          continue;
        }
      }
    }
  }
}

function $mem(_k_0, _xs_0) {
  if (_xs_0.$ === "Nil") {
    return false;
  } else {
    const _h_0 = _xs_0["head"];
    const _t_0 = _xs_0["tail"];
    const _x_0 = $$nat_eq(_k_0, _h_0);
    const _x_1 = $$mem(_k_0, _t_0);
    return (_x_0 || _x_1);
  }
}

function $remove_put(_hit_0, _h_0, _rest_0) {
  if (_hit_0) {
    return _rest_0;
  } else {
    return {$: "Con", "head": _h_0, "tail": _rest_0};
  }
}

function $remove(_k_0, _xs_0) {
  if (_xs_0.$ === "Nil") {
    return {$: "Nil"};
  } else {
    const _h_0 = _xs_0["head"];
    const _t_0 = _xs_0["tail"];
    return $remove_put($$nat_eq(_k_0, _h_0), _h_0, $$remove(_k_0, _t_0));
  }
}

function $key_add(_gone_0, _k_0, _act_0, _rev_0) {
  if (_gone_0) {
    return {$: "KS", "active": _act_0, "revoked": _rev_0};
  } else {
    return {$: "KS", "active": {$: "Con", "head": _k_0, "tail": _act_0}, "revoked": _rev_0};
  }
}

function $key_step(_s_0, _op_0) {
  const _act_0 = _s_0["active"];
  const _rev_0 = _s_0["revoked"];
  if (_op_0.$ === "Add") {
    const _k_0 = _op_0["id"];
    return $key_add($$mem(_k_0, _rev_0), _k_0, _act_0, _rev_0);
  } else {
    const _k_1 = _op_0["id"];
    return {$: "KS", "active": $$remove(_k_1, _act_0), "revoked": {$: "Con", "head": _k_1, "tail": _rev_0}};
  }
}

function $key_apply($0, $1) {
  for (;;) {
    {
      const _ops_0 = $0;
      const _s_0 = $1;
      if (_ops_0.$ === "Nil") {
        return _s_0;
      } else {
        const _op_0 = _ops_0["head"];
        const _rest_0 = _ops_0["tail"];
        $0 = _rest_0;
        $1 = $$key_step(_s_0, _op_0);
        continue;
      }
    }
  }
}

function $key_state_active(_s_0, _k_0) {
  const _act_0 = _s_0["active"];
  return $mem(_k_0, _act_0);
}

function $key_active(_ops_0, _k_0) {
  return $key_state_active($$key_apply(_ops_0, {$: "KS", "active": {$: "Nil"}, "revoked": {$: "Nil"}}), _k_0);
}

function $agree(_own_0, _ws_0) {
  if (_ws_0.$ === "Nil") {
    return true;
  } else {
    const _h_0 = _ws_0["head"];
    const _t_0 = _ws_0["tail"];
    return $Bool_and($$nat_eq(_h_0, _own_0), $$agree(_own_0, _t_0));
  }
}

function $witcurl_go(_agreed_0, _enough_0, _logged_0, _flagged_0, _settled_0) {
  if (!_agreed_0) {
    return {$: "LRefuse", "code": 1};
  } else {
    if (!_enough_0) {
      return {$: "LRefuse", "code": 2};
    } else {
      if (!_logged_0) {
        return {$: "LRefuse", "code": 3};
      } else {
        if (_flagged_0) {
          return {$: "LRefuse", "code": 4};
        } else {
          if (!_settled_0) {
            return {$: "LRefuse", "code": 5};
          } else {
            return {$: "LRun"};
          }
        }
      }
    }
  }
}

function $witcurl_decide(_own_0, _ws_0, _q_0, _logged_0, _flagged_0, _settled_0) {
  return $witcurl_go($$agree(_own_0, _ws_0), $$version_ok(_q_0, $$List_length(_ws_0)), _logged_0, _flagged_0, _settled_0);
}

function $mark_hits(_m_0, _trusted_0) {
  const _mo_0 = _m_0["moderator"];
  const _mal_0 = _m_0["malicious"];
  return $Bool_and(_mal_0, $$mem(_mo_0, _trusted_0));
}

function $flagged(_marks_0, _trusted_0) {
  if (_marks_0.$ === "Nil") {
    return false;
  } else {
    const _m_0 = _marks_0["head"];
    const _rest_0 = _marks_0["tail"];
    const _x_0 = $$mark_hits(_m_0, _trusted_0);
    const _x_1 = $$flagged(_rest_0, _trusted_0);
    return (_x_0 || _x_1);
  }
}

function $release_live(_withdrawn_0, _ev_0) {
  return $Bool_not($$mem(_ev_0, _withdrawn_0));
}

function $admit($0, $1) {
  for (;;) {
    {
      const _used_0 = $0;
      const _budget_0 = $1;
      if (_used_0 == 0) {
        if (_budget_0 == 0) {
          return false;
        } else {
          return true;
        }
      } else {
        const _u_0 = (_used_0 - 1);
        if (_budget_0 == 0) {
          return false;
        } else {
          const _b_0 = (_budget_0 - 1);
          $0 = _u_0;
          $1 = _b_0;
          continue;
        }
      }
    }
  }
}

function $next_used(_ok_0, _used_0) {
  if (_ok_0) {
    return nat_chk(_used_0 + 1);
  } else {
    return _used_0;
  }
}

function $window($0, $1, $2) {
  for (;;) {
    {
      const _k_0 = $0;
      const _budget_0 = $1;
      const _used_0 = $2;
      if (_k_0 == 0) {
        return _used_0;
      } else {
        const _r_0 = (_k_0 - 1);
        $0 = _r_0;
        $1 = _budget_0;
        $2 = $$next_used($$admit(_used_0, _budget_0), _used_0);
        continue;
      }
    }
  }
}

function $obs_ok(_o_0, _h_0, _since_0) {
  const _hs_0 = _o_0["hash"];
  const _t_0 = _o_0["time"];
  const _x_0 = $$Bool_not($$version_ok(_since_0, _t_0));
  const _x_1 = $$nat_eq(_hs_0, _h_0);
  return (_x_0 || _x_1);
}

function $quiet(_obs_0, _h_0, _since_0) {
  if (_obs_0.$ === "Nil") {
    return true;
  } else {
    const _o_0 = _obs_0["head"];
    const _rest_0 = _obs_0["tail"];
    return $Bool_and($$obs_ok(_o_0, _h_0, _since_0), $$quiet(_rest_0, _h_0, _since_0));
  }
}

function $anchor_ok(_o_0, _all_0, _h_0, _cutoff_0) {
  const _hs_0 = _o_0["hash"];
  const _t_0 = _o_0["time"];
  return $Bool_and($$nat_eq(_hs_0, _h_0), $$Bool_and($$version_ok(_t_0, _cutoff_0), $$quiet(_all_0, _h_0, _t_0)));
}

function $anchored(_cands_0, _all_0, _h_0, _cutoff_0) {
  if (_cands_0.$ === "Nil") {
    return false;
  } else {
    const _o_0 = _cands_0["head"];
    const _rest_0 = _cands_0["tail"];
    const _x_0 = $$anchor_ok(_o_0, _all_0, _h_0, _cutoff_0);
    const _x_1 = $$anchored(_rest_0, _all_0, _h_0, _cutoff_0);
    return (_x_0 || _x_1);
  }
}

function $settled(_obs_0, _h_0, _cutoff_0) {
  return $anchored(_obs_0, _obs_0, _h_0, _cutoff_0);
}

function $Bool_and(_a_0, _b_0) {
  if (!_a_0) {
    return false;
  } else {
    return _b_0;
  }
}

function $List_length(_xs_0) {
  if (_xs_0.$ === "Nil") {
    return 0;
  } else {
    const _t_0 = _xs_0["tail"];
    return nat_chk($$List_length(_t_0) + 1);
  }
}

function $Bool_not(_b_0) {
  if (!_b_0) {
    return true;
  } else {
    return false;
  }
}

const $$gate = $gate;
const $$pin_next = $pin_next;
const $$nat_eq = $nat_eq;
const $$mem = $mem;
const $$remove = $remove;
const $$key_step = $key_step;
const $$key_apply = $key_apply;
const $$agree = $agree;
const $$List_length = $List_length;
const $$version_ok = $version_ok;
const $$mark_hits = $mark_hits;
const $$flagged = $flagged;
const $$admit = $admit;
const $$next_used = $next_used;
const $$Bool_not = $Bool_not;
const $$obs_ok = $obs_ok;
const $$quiet = $quiet;
const $$Bool_and = $Bool_and;
const $$anchor_ok = $anchor_ok;
const $$anchored = $anchored;export default {
  "gate": run_lib((a0,a1,a2) => run_loop($gate(a0,nat_in(a1),a2)), 3),
  "decide": run_lib((a0,a1,a2,a3,a4,a5,a6,a7,a8,a9,a10) => run_loop($decide(a0,a1,a2,a3,a4,a5,a6,a7,a8,a9,a10)), 11),
  "version_ok": run_lib((a0,a1) => run_loop($version_ok(nat_in(a0),nat_in(a1))), 2),
  "pin_next": run_lib((a0,a1) => run_loop($pin_next(nat_in(a0),nat_in(a1))), 2),
  "pin_all": run_lib((a0,a1) => run_loop($pin_all(a0,nat_in(a1))), 2),
  "nat_eq": run_lib((a0,a1) => run_loop($nat_eq(nat_in(a0),nat_in(a1))), 2),
  "mem": run_lib((a0,a1) => run_loop($mem(nat_in(a0),a1)), 2),
  "remove.put": run_lib((a0,a1,a2) => run_loop($remove_put(a0,nat_in(a1),a2)), 3),
  "remove": run_lib((a0,a1) => run_loop($remove(nat_in(a0),a1)), 2),
  "key_add": run_lib((a0,a1,a2,a3) => run_loop($key_add(a0,nat_in(a1),a2,a3)), 4),
  "key_step": run_lib((a0,a1) => run_loop($key_step(a0,a1)), 2),
  "key_apply": run_lib((a0,a1) => run_loop($key_apply(a0,a1)), 2),
  "key_state_active": run_lib((a0,a1) => run_loop($key_state_active(a0,nat_in(a1))), 2),
  "key_active": run_lib((a0,a1) => run_loop($key_active(a0,nat_in(a1))), 2),
  "agree": run_lib((a0,a1) => run_loop($agree(nat_in(a0),a1)), 2),
  "witcurl_go": run_lib((a0,a1,a2,a3,a4) => run_loop($witcurl_go(a0,a1,a2,a3,a4)), 5),
  "witcurl_decide": run_lib((a0,a1,a2,a3,a4,a5) => run_loop($witcurl_decide(nat_in(a0),a1,nat_in(a2),a3,a4,a5)), 6),
  "mark_hits": run_lib((a0,a1) => run_loop($mark_hits(a0,a1)), 2),
  "flagged": run_lib((a0,a1) => run_loop($flagged(a0,a1)), 2),
  "release_live": run_lib((a0,a1) => run_loop($release_live(a0,nat_in(a1))), 2),
  "admit": run_lib((a0,a1) => run_loop($admit(nat_in(a0),nat_in(a1))), 2),
  "next_used": run_lib((a0,a1) => run_loop($next_used(a0,nat_in(a1))), 2),
  "window": run_lib((a0,a1,a2) => run_loop($window(nat_in(a0),nat_in(a1),nat_in(a2))), 3),
  "obs_ok": run_lib((a0,a1,a2) => run_loop($obs_ok(a0,nat_in(a1),nat_in(a2))), 3),
  "quiet": run_lib((a0,a1,a2) => run_loop($quiet(a0,nat_in(a1),nat_in(a2))), 3),
  "anchor_ok": run_lib((a0,a1,a2,a3) => run_loop($anchor_ok(a0,a1,nat_in(a2),nat_in(a3))), 4),
  "anchored": run_lib((a0,a1,a2,a3) => run_loop($anchored(a0,a1,nat_in(a2),nat_in(a3))), 4),
  "settled": run_lib((a0,a1,a2) => run_loop($settled(a0,nat_in(a1),nat_in(a2))), 3),
};
