#!/usr/bin/env node
// Hetu verdict determinism — independent Node.js implementation.
//
// Implements the hetu-verdict/1 contract in docs/VERDICT-DETERMINISM.md using
// only Node built-ins: a strict JSON parser (duplicate keys, floats, unsafe
// integers and lone surrogates refused), RFC 8785 canonical JSON, the same
// deny-by-default three-valued matcher truth table, and a self-contained
// BLAKE2b-256 (BigInt) implementation. No third-party packages, no Python.

import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const VERDICT_SPEC_VERSION = "hetu-verdict/1";
const BUNDLE_VERSION = "1";
const MAX_SAFE = 9007199254740991n;

const EFFECTS = new Set(["forbid", "permit"]);
const SCOPES = new Set(["action", "trace"]);
const MATCHER_KINDS = new Set([
  "tool_absent",
  "tool_present",
  "host_cidr",
  "max_int",
  "string_prefix",
  "field_equals",
]);
const TRACE_KINDS = new Set(["tool_absent", "tool_present"]);
const MATCHER_ALLOWED = {
  tool_absent: new Set(["kind", "tool"]),
  tool_present: new Set(["kind", "tool"]),
  host_cidr: new Set(["kind", "tool", "field", "cidr"]),
  max_int: new Set(["kind", "tool", "field", "max"]),
  string_prefix: new Set(["kind", "tool", "field", "prefix"]),
  field_equals: new Set(["kind", "tool", "field", "value"]),
};
const MATCHER_REQUIRED = {
  tool_absent: new Set(["kind"]),
  tool_present: new Set(["kind", "tool"]),
  host_cidr: new Set(["kind", "tool", "field", "cidr"]),
  max_int: new Set(["kind", "tool", "field", "max"]),
  string_prefix: new Set(["kind", "tool", "field", "prefix"]),
  field_equals: new Set(["kind", "field", "value"]),
};
const CIDR_RE = /^[0-9]{1,3}(\.[0-9]{1,3}){3}(\/(3[0-2]|[12]?[0-9]))?$/;
const ASCII_DIGITS = new Set("0123456789".split(""));

export class InputError extends Error {
  constructor(code, detail = "") {
    super(detail ? `${code}: ${detail}` : code);
    this.code = code;
    this.detail = detail;
  }
}

function fail(code, detail = "") {
  throw new InputError(code, detail);
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isInt(value) {
  return typeof value === "number" && Number.isSafeInteger(value);
}

function hasOwn(obj, key) {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function hasLoneSurrogate(text) {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= text.length) return true;
      const next = text.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return true;
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

// --------------------------------------------------------------------------- //
// Strict JSON parser
// --------------------------------------------------------------------------- //

const NUMBER_RE = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/;

function parseJson(text) {
  let index = 0;
  const length = text.length;

  function skipWhitespace() {
    while (index < length) {
      const ch = text[index];
      if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") index += 1;
      else break;
    }
  }

  function parseString() {
    index += 1; // opening quote
    let out = "";
    while (index < length) {
      const ch = text[index];
      if (ch === '"') {
        index += 1;
        if (hasLoneSurrogate(out)) fail("lone_surrogate", "string contains a lone surrogate");
        return out;
      }
      if (ch === "\\") {
        index += 1;
        if (index >= length) fail("invalid_json", "unterminated escape");
        const esc = text[index];
        index += 1;
        if (esc === '"') out += '"';
        else if (esc === "\\") out += "\\";
        else if (esc === "/") out += "/";
        else if (esc === "b") out += "\b";
        else if (esc === "f") out += "\f";
        else if (esc === "n") out += "\n";
        else if (esc === "r") out += "\r";
        else if (esc === "t") out += "\t";
        else if (esc === "u") {
          if (index + 4 > length) fail("invalid_json", "short unicode escape");
          const hex = text.slice(index, index + 4);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail("invalid_json", "bad unicode escape");
          out += String.fromCharCode(parseInt(hex, 16));
          index += 4;
        } else {
          fail("invalid_json", "unknown escape");
        }
      } else {
        const code = ch.charCodeAt(0);
        if (code < 0x20) fail("invalid_json", "unescaped control character");
        out += ch;
        index += 1;
      }
    }
    fail("invalid_json", "unterminated string");
  }

  function parseNumber() {
    const match = NUMBER_RE.exec(text.slice(index));
    if (!match) fail("invalid_json", "malformed number");
    const token = match[0];
    index += token.length;
    if (token.includes(".") || token.includes("e") || token.includes("E")) {
      fail("float_not_permitted", `floats are not permitted: ${token}`);
    }
    const value = BigInt(token);
    if (value < -MAX_SAFE || value > MAX_SAFE) {
      fail("integer_out_of_range", `integer outside +/-2**53-1: ${token}`);
    }
    return Number(value);
  }

  function parseArray() {
    index += 1; // [
    const out = [];
    skipWhitespace();
    if (index < length && text[index] === "]") {
      index += 1;
      return out;
    }
    while (true) {
      out.push(parseValue());
      skipWhitespace();
      if (index >= length) fail("invalid_json", "unterminated array");
      const ch = text[index];
      if (ch === ",") {
        index += 1;
        continue;
      }
      if (ch === "]") {
        index += 1;
        return out;
      }
      fail("invalid_json", "expected ',' or ']'");
    }
  }

  function parseObject() {
    index += 1; // {
    const out = Object.create(null);
    skipWhitespace();
    if (index < length && text[index] === "}") {
      index += 1;
      return out;
    }
    while (true) {
      skipWhitespace();
      if (index >= length || text[index] !== '"') fail("invalid_json", "expected object key");
      const key = parseString();
      if (hasOwn(out, key)) fail("duplicate_key", `duplicate object key ${JSON.stringify(key)}`);
      skipWhitespace();
      if (index >= length || text[index] !== ":") fail("invalid_json", "expected ':'");
      index += 1;
      out[key] = parseValue();
      skipWhitespace();
      if (index >= length) fail("invalid_json", "unterminated object");
      const ch = text[index];
      if (ch === ",") {
        index += 1;
        continue;
      }
      if (ch === "}") {
        index += 1;
        return out;
      }
      fail("invalid_json", "expected ',' or '}'");
    }
  }

  function parseValue() {
    skipWhitespace();
    if (index >= length) fail("invalid_json", "unexpected end of input");
    const ch = text[index];
    if (ch === "{") return parseObject();
    if (ch === "[") return parseArray();
    if (ch === '"') return parseString();
    if (ch === "t") {
      if (text.slice(index, index + 4) !== "true") fail("invalid_json", "bad literal");
      index += 4;
      return true;
    }
    if (ch === "f") {
      if (text.slice(index, index + 5) !== "false") fail("invalid_json", "bad literal");
      index += 5;
      return false;
    }
    if (ch === "n") {
      if (text.slice(index, index + 4) !== "null") fail("invalid_json", "bad literal");
      index += 4;
      return null;
    }
    if (ch === "-" || (ch >= "0" && ch <= "9")) return parseNumber();
    fail("invalid_json", "unexpected character");
  }

  const value = parseValue();
  skipWhitespace();
  if (index !== length) fail("invalid_json", "trailing data after JSON value");
  return value;
}

function parseRequestBuffer(buffer) {
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(buffer);
  } catch {
    fail("invalid_json", "input is not valid UTF-8");
  }
  return parseJson(text);
}

// --------------------------------------------------------------------------- //
// RFC 8785 (JCS) canonical JSON
// --------------------------------------------------------------------------- //

const JCS_ESCAPES = {
  '"': '\\"',
  "\\": "\\\\",
  "\b": "\\b",
  "\f": "\\f",
  "\n": "\\n",
  "\r": "\\r",
  "\t": "\\t",
};

function jcsString(value) {
  if (hasLoneSurrogate(value)) fail("lone_surrogate", "string contains a lone surrogate");
  let out = '"';
  for (const ch of value) {
    if (hasOwn(JCS_ESCAPES, ch)) out += JCS_ESCAPES[ch];
    else if (ch.codePointAt(0) < 0x20) {
      out += "\\u" + ch.codePointAt(0).toString(16).padStart(4, "0");
    } else out += ch;
  }
  return out + '"';
}

function jcs(value) {
  if (value === null) return "null";
  if (value === true) return "true";
  if (value === false) return "false";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) fail("float_not_permitted", "non-integer in canonical JSON");
    return String(Object.is(value, -0) ? 0 : value);
  }
  if (typeof value === "string") return jcsString(value);
  if (Array.isArray(value)) return "[" + value.map(jcs).join(",") + "]";
  if (isPlainObject(value)) {
    const keys = Object.keys(value).sort();
    return "{" + keys.map((key) => jcsString(key) + ":" + jcs(value[key])).join(",") + "}";
  }
  fail("invalid_request", `unsupported value type ${typeof value}`);
}

// --------------------------------------------------------------------------- //
// BLAKE2b-256 (RFC 7693), 64-bit words via BigInt, unkeyed, 32-byte digest
// --------------------------------------------------------------------------- //

const MASK64 = (1n << 64n) - 1n;
const BLAKE2B_IV = [
  0x6a09e667f3bcc908n,
  0xbb67ae8584caa73bn,
  0x3c6ef372fe94f82bn,
  0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n,
  0x9b05688c2b3e6c1fn,
  0x1f83d9abfb41bd6bn,
  0x5be0cd19137e2179n,
];
const SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

function rotr64(value, bits) {
  const n = BigInt(bits);
  return ((value >> n) | (value << (64n - n))) & MASK64;
}

function blake2bG(v, a, b, c, d, x, y) {
  v[a] = (v[a] + v[b] + x) & MASK64;
  v[d] = rotr64(v[d] ^ v[a], 32);
  v[c] = (v[c] + v[d]) & MASK64;
  v[b] = rotr64(v[b] ^ v[c], 24);
  v[a] = (v[a] + v[b] + y) & MASK64;
  v[d] = rotr64(v[d] ^ v[a], 16);
  v[c] = (v[c] + v[d]) & MASK64;
  v[b] = rotr64(v[b] ^ v[c], 63);
}

function blake2bCompress(h, block, counter, last) {
  const m = new Array(16);
  for (let i = 0; i < 16; i += 1) {
    let word = 0n;
    for (let j = 7; j >= 0; j -= 1) {
      word = (word << 8n) | BigInt(block[i * 8 + j]);
    }
    m[i] = word;
  }
  const v = new Array(16);
  for (let i = 0; i < 8; i += 1) v[i] = h[i];
  for (let i = 0; i < 8; i += 1) v[8 + i] = BLAKE2B_IV[i];
  v[12] = (v[12] ^ (counter & MASK64)) & MASK64;
  v[13] = (v[13] ^ ((counter >> 64n) & MASK64)) & MASK64;
  if (last) v[14] = (v[14] ^ MASK64) & MASK64;
  for (let round = 0; round < 12; round += 1) {
    const s = SIGMA[round % 10];
    blake2bG(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
    blake2bG(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
    blake2bG(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
    blake2bG(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
    blake2bG(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
    blake2bG(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
    blake2bG(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
    blake2bG(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
  }
  for (let i = 0; i < 8; i += 1) h[i] = (h[i] ^ v[i] ^ v[i + 8]) & MASK64;
}

export function blake2b256(data) {
  const h = BLAKE2B_IV.slice();
  h[0] = (h[0] ^ 0x01010020n) & MASK64; // unkeyed, 32-byte output
  let offset = 0;
  let counter = 0n;
  while (data.length - offset > 128) {
    const block = data.subarray(offset, offset + 128);
    counter += 128n;
    blake2bCompress(h, block, counter, false);
    offset += 128;
  }
  const lastBlock = new Uint8Array(128);
  const remaining = data.length - offset;
  lastBlock.set(data.subarray(offset, offset + remaining));
  counter += BigInt(remaining);
  blake2bCompress(h, lastBlock, counter, true);
  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i += 1) out.writeBigUInt64LE(h[i], i * 8);
  return out;
}

function blake2bHex(data) {
  return blake2b256(data).toString("hex");
}

function jcsBytes(value) {
  return Buffer.from(jcs(value), "utf8");
}

// --------------------------------------------------------------------------- //
// Validation (mirrors verdict/reference.py and policy/bundle.py semantics)
// --------------------------------------------------------------------------- //

function requireObject(value, code, label) {
  if (!isPlainObject(value)) fail(code, `${label} must be a JSON object`);
  return value;
}

function checkKeys(obj, allowed, required, code, label) {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) fail(code, `${label} has unknown member ${JSON.stringify(key)}`);
  }
  for (const key of required) {
    if (!hasOwn(obj, key)) fail(code, `${label} is missing member ${JSON.stringify(key)}`);
  }
}

function requireNonEmptyString(value, code, label) {
  if (typeof value !== "string" || value.length === 0) {
    fail(code, `${label} must be a non-empty string`);
  }
  return value;
}

function validateMatcher(matcher, path) {
  const obj = requireObject(matcher, "invalid_policy", `${path}.matcher`);
  const kind = obj.kind;
  if (typeof kind !== "string" || !MATCHER_KINDS.has(kind)) {
    fail("unknown_matcher_kind", `${path}.matcher.kind is unknown: ${JSON.stringify(kind)}`);
  }
  checkKeys(obj, MATCHER_ALLOWED[kind], MATCHER_REQUIRED[kind], "invalid_policy", `${path}.matcher`);
  if (hasOwn(obj, "tool")) requireNonEmptyString(obj.tool, "invalid_policy", `${path}.matcher.tool`);
  if (kind === "host_cidr" || kind === "max_int" || kind === "string_prefix" || kind === "field_equals") {
    requireNonEmptyString(obj.field, "invalid_policy", `${path}.matcher.field`);
  }
  if (kind === "host_cidr") {
    const cidr = requireNonEmptyString(obj.cidr, "invalid_policy", `${path}.matcher.cidr`);
    if (!CIDR_RE.test(cidr)) fail("invalid_policy", `${path}.matcher.cidr is malformed`);
  } else if (kind === "max_int") {
    if (!isInt(obj.max)) fail("invalid_policy", `${path}.matcher.max must be a safe integer`);
  } else if (kind === "string_prefix") {
    requireNonEmptyString(obj.prefix, "invalid_policy", `${path}.matcher.prefix`);
  } else if (kind === "field_equals") {
    const value = obj.value;
    if (!(typeof value === "boolean" || typeof value === "string" || isInt(value))) {
      fail("invalid_policy", `${path}.matcher.value must be a string, safe integer or boolean`);
    }
  }
  return obj;
}

function validateRequest(request) {
  const req = requireObject(request, "invalid_request", "request");
  checkKeys(
    req,
    new Set(["policy", "actions"]),
    new Set(["policy", "actions"]),
    "invalid_request",
    "request",
  );

  const policy = requireObject(req.policy, "invalid_policy", "policy");
  checkKeys(
    policy,
    new Set(["bundle_version", "policy_id", "rules"]),
    new Set(["bundle_version", "policy_id", "rules"]),
    "invalid_policy",
    "policy",
  );
  if (policy.bundle_version !== BUNDLE_VERSION) {
    fail("invalid_policy", `policy.bundle_version must be ${JSON.stringify(BUNDLE_VERSION)}`);
  }
  const policyId = requireNonEmptyString(policy.policy_id, "invalid_policy", "policy.policy_id");
  if (!Array.isArray(policy.rules) || policy.rules.length === 0) {
    fail("invalid_policy", "policy.rules must be a non-empty array");
  }

  const seen = new Set();
  const normalizedRules = [];
  policy.rules.forEach((rule, index) => {
    const path = `policy.rules[${index}]`;
    const obj = requireObject(rule, "invalid_policy", path);
    checkKeys(
      obj,
      new Set(["rule_id", "effect", "matcher", "on"]),
      new Set(["rule_id", "effect", "matcher"]),
      "invalid_policy",
      path,
    );
    const ruleId = requireNonEmptyString(obj.rule_id, "invalid_policy", `${path}.rule_id`);
    if (seen.has(ruleId)) fail("duplicate_rule_id", `duplicate rule_id ${JSON.stringify(ruleId)}`);
    seen.add(ruleId);
    if (typeof obj.effect !== "string" || !EFFECTS.has(obj.effect)) {
      fail("invalid_policy", `${path}.effect is unknown: ${JSON.stringify(obj.effect)}`);
    }
    const scope = hasOwn(obj, "on") ? obj.on : "action";
    if (typeof scope !== "string" || !SCOPES.has(scope)) {
      fail("invalid_policy", `${path}.on is unknown: ${JSON.stringify(scope)}`);
    }
    const matcher = validateMatcher(obj.matcher, path);
    if (scope === "trace" && !TRACE_KINDS.has(matcher.kind)) {
      fail(
        "trace_scope_unsupported",
        `${path}.matcher.kind ${JSON.stringify(matcher.kind)} cannot be evaluated at trace scope`,
      );
    }
    const normalizedMatcher = Object.create(null);
    for (const key of Object.keys(matcher).sort()) normalizedMatcher[key] = matcher[key];
    normalizedRules.push({
      rule_id: ruleId,
      effect: obj.effect,
      on: scope,
      matcher: normalizedMatcher,
    });
  });
  normalizedRules.sort((a, b) => (a.rule_id < b.rule_id ? -1 : a.rule_id > b.rule_id ? 1 : 0));
  const normalizedPolicy = {
    bundle_version: BUNDLE_VERSION,
    policy_id: policyId,
    rules: normalizedRules,
  };

  const actions = req.actions;
  if (!Array.isArray(actions)) fail("invalid_request", "actions must be an array");
  actions.forEach((action, index) => {
    const path = `actions[${index}]`;
    const obj = requireObject(action, "invalid_request", path);
    if (hasOwn(obj, "step") && !isInt(obj.step)) {
      fail("invalid_request", `${path}.step must be a safe integer`);
    }
    if (hasOwn(obj, "tool") && typeof obj.tool !== "string") {
      fail("invalid_request", `${path}.tool must be a string`);
    }
    if (hasOwn(obj, "input") && !isPlainObject(obj.input)) {
      fail("invalid_request", `${path}.input must be an object`);
    }
  });
  return [normalizedPolicy, actions];
}

// --------------------------------------------------------------------------- //
// Matcher semantics
// --------------------------------------------------------------------------- //

const MISSING = Symbol("missing");

function fieldValue(payload, fieldPath) {
  let current = payload;
  for (const part of fieldPath.split(".")) {
    if (!isPlainObject(current) || !hasOwn(current, part)) return MISSING;
    current = current[part];
  }
  return current;
}

function ipv4ToInt(text) {
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (part.length === 0 || part.length > 3) return null;
    for (const ch of part) if (!ASCII_DIGITS.has(ch)) return null;
    if (part.length > 1 && part[0] === "0") return null;
    const octet = Number(part);
    if (octet > 255) return null;
    value = (value << 8) | octet;
  }
  return value >>> 0;
}

function hostOf(value) {
  let text = value;
  const schemeEnd = text.indexOf("://");
  if (schemeEnd !== -1) text = text.slice(schemeEnd + 3);
  for (const separator of ["/", "?", "#"]) {
    const cut = text.indexOf(separator);
    if (cut !== -1) text = text.slice(0, cut);
  }
  if (text.includes("@")) {
    const at = text.lastIndexOf("@");
    text = text.slice(at + 1);
  }
  if (text.startsWith("[")) return text;
  const colon = text.indexOf(":");
  return colon === -1 ? text : text.slice(0, colon);
}

function cidrContains(cidr, host) {
  const slash = cidr.indexOf("/");
  if (slash === -1) return null;
  const network = cidr.slice(0, slash);
  const prefixText = cidr.slice(slash + 1);
  if (prefixText.length === 0) return null;
  for (const ch of prefixText) if (!ASCII_DIGITS.has(ch)) return null;
  const prefix = Number(prefixText);
  if (prefix < 0 || prefix > 32) return null;
  const address = ipv4ToInt(host);
  const base = ipv4ToInt(network);
  if (address === null || base === null) return null;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (address & mask) === (base & mask);
}

function scalarEqual(left, right) {
  if (typeof left === "boolean" || typeof right === "boolean") {
    if (typeof left === "boolean" && typeof right === "boolean") return left === right;
    return false;
  }
  if (
    !(typeof left === "string" || isInt(left)) ||
    !(typeof right === "string" || isInt(right))
  ) {
    return null;
  }
  if (typeof left !== typeof right) return false;
  return left === right;
}

function matchAction(matcher, action) {
  const kind = matcher.kind;
  if (typeof kind !== "string" || !MATCHER_KINDS.has(kind)) return null;
  if (!isPlainObject(action)) return null;
  const tool = matcher.tool;
  if (kind !== "tool_absent" && kind !== "tool_present" && typeof tool !== "string") return null;
  if (kind === "tool_present" && typeof tool !== "string") return null;
  if (tool !== undefined && action.tool !== tool) return false;
  if (kind === "tool_absent") return true;
  if (kind === "tool_present") return true;
  const value = fieldValue(action.input, String(matcher.field || ""));
  if (value === MISSING) return false;
  if (kind === "host_cidr") {
    if (typeof value !== "string") return null;
    const cidr = matcher.cidr;
    if (typeof cidr !== "string" || !cidr.includes("/")) return null;
    return cidrContains(cidr, hostOf(value));
  }
  if (kind === "max_int") {
    const limit = matcher.max;
    if (!isInt(value) || !isInt(limit)) return null;
    return value > limit;
  }
  if (kind === "string_prefix") {
    const prefix = matcher.prefix;
    if (typeof value !== "string" || typeof prefix !== "string") return null;
    return value.startsWith(prefix);
  }
  if (kind === "field_equals") {
    if (!hasOwn(matcher, "value")) return null;
    return scalarEqual(value, matcher.value);
  }
  return null;
}

function matchTrace(matcher, actions) {
  if (!actions.every(isPlainObject)) return null;
  const kind = matcher.kind;
  const tool = matcher.tool;
  if (typeof tool !== "string") return null;
  const recorded = actions.map((action) => action.tool);
  if (kind === "tool_absent") return !recorded.includes(tool);
  if (kind === "tool_present") return recorded.includes(tool);
  return null;
}

function actionLabel(action, index) {
  const step = isPlainObject(action) ? action.step : undefined;
  if (isInt(step)) return `step ${step}`;
  return `action ${index}`;
}

export function evaluateRequest(request) {
  const [normalizedPolicy, actions] = validateRequest(request);
  const policyDigest = blake2bHex(jcsBytes(normalizedPolicy));
  const actionsDigest = blake2bHex(jcsBytes(actions));

  const coverage = Object.create(null);
  const matchedForbids = [];
  const matchedPermits = [];
  const unknownRules = [];
  const reasons = [];

  for (const rule of normalizedPolicy.rules) {
    const ruleId = rule.rule_id;
    const effect = rule.effect;
    const matcher = rule.matcher;
    let matched;
    let undecided;
    let where;
    if (rule.on === "action") {
      const outcomes = actions.map((action) => matchAction(matcher, action));
      const unknownIndex = outcomes.findIndex((outcome) => outcome === null);
      matched = outcomes.some((outcome) => outcome === true);
      undecided = unknownIndex !== -1;
      where = undecided ? actionLabel(actions[unknownIndex], unknownIndex) : "";
    } else {
      const outcome = matchTrace(matcher, actions);
      matched = outcome === true;
      undecided = outcome === null;
      where = "trace scope";
    }
    if (undecided) {
      coverage[ruleId] = "unknown";
      unknownRules.push(ruleId);
      reasons.push(`${ruleId}: unknown ${matcher.kind} result at ${where}`);
    } else if (matched) {
      coverage[ruleId] = "matched";
      reasons.push(`${ruleId}: ${effect} matched`);
    } else {
      coverage[ruleId] = "clean";
    }
    if (matched) {
      if (effect === "forbid") matchedForbids.push(ruleId);
      else matchedPermits.push(ruleId);
    }
  }

  let decision;
  if (unknownRules.length > 0) {
    decision = "FORBID";
    reasons.push("unknown evidence refuses the verdict");
  } else if (matchedForbids.length > 0) {
    decision = "FORBID";
    if (matchedPermits.length > 0) {
      reasons.push(`forbid wins over ${matchedPermits.length} permit(s)`);
    }
  } else if (matchedPermits.length > 0) {
    decision = "PERMIT";
  } else {
    decision = "FORBID";
    reasons.push("deny-by-default: no rule matched");
  }

  const sortIds = (ids) => ids.slice().sort();
  const body = {
    spec_version: VERDICT_SPEC_VERSION,
    policy_id: normalizedPolicy.policy_id,
    policy_digest: policyDigest,
    actions_digest: actionsDigest,
    decision,
    reasons,
    matched_forbids: sortIds(matchedForbids),
    matched_permits: sortIds(matchedPermits),
    rule_coverage: coverage,
  };
  const digest = blake2bHex(jcsBytes(body));
  const document = { ...body, digest };
  return { document, canonical: jcs(document), digest };
}

export function evaluateText(text) {
  return evaluateRequest(parseJson(text));
}

// --------------------------------------------------------------------------- //
// CLI
// --------------------------------------------------------------------------- //

function readStdin() {
  return readFileSync(0);
}

function main(argv) {
  const command = argv[2];
  const rest = argv.slice(3);
  let inputFile = null;
  for (let i = 0; i < rest.length; i += 1) {
    if (rest[i] === "--input" || rest[i] === "--cases") {
      inputFile = rest[i + 1];
      i += 1;
    }
  }
  if (command === "evaluate") {
    const buffer = inputFile ? readFileSync(inputFile) : readStdin();
    const result = evaluateRequest(parseRequestBuffer(buffer));
    process.stdout.write(result.canonical + "\n");
    return 0;
  }
  if (command === "batch") {
    const buffer = inputFile ? readFileSync(inputFile) : readStdin();
    const payload = parseRequestBuffer(buffer);
    if (!isPlainObject(payload) || !Array.isArray(payload.cases)) {
      fail("invalid_request", "batch input must be an object with a cases array");
    }
    const results = payload.cases.map((entry, index) => {
      const caseId = isPlainObject(entry) && typeof entry.case_id === "string"
        ? entry.case_id
        : `case-${index}`;
      try {
        let request;
        if (isPlainObject(entry) && hasOwn(entry, "request")) {
          request = entry.request;
        } else if (isPlainObject(entry) && hasOwn(entry, "request_json")) {
          request = parseRequestBuffer(Buffer.from(entry.request_json, "utf8"));
        } else {
          fail("invalid_request", "case has no request");
        }
        const result = evaluateRequest(request);
        return { case_id: caseId, ok: true, canonical: result.canonical, digest: result.digest };
      } catch (error) {
        if (error instanceof InputError) {
          return { case_id: caseId, ok: false, error: error.code };
        }
        throw error;
      }
    });
    process.stdout.write(JSON.stringify(results) + "\n");
    return 0;
  }
  process.stderr.write("usage: independent.mjs evaluate [--input FILE] | batch [--cases FILE]\n");
  return 2;
}

const invokedDirectly =
  process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href;
if (invokedDirectly) {
  try {
    process.exitCode = main(process.argv);
  } catch (error) {
    if (error instanceof InputError) {
      process.stderr.write(JSON.stringify({ error: { code: error.code, detail: error.detail } }) + "\n");
      process.exitCode = 2;
    } else {
      throw error;
    }
  }
}
