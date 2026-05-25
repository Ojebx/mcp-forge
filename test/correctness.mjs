#!/usr/bin/env node
// Inline correctness tests for the bug fixes in v0.6.0.
// Tests the helpers in isolation by re-implementing the same logic and
// running it against known-answer vectors. Run: `node test/correctness.mjs`
import { createHmac, createHash } from "node:crypto";

let pass = 0, fail = 0;
function eq(name, actual, expected) {
  if (actual === expected) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; console.log(`  ✗ ${name}\n      expected: ${JSON.stringify(expected)}\n      actual:   ${JSON.stringify(actual)}`); }
}

// =============================================================
// 1. Cookie Set-Cookie splitter (date-with-comma bug)
// =============================================================
console.log("\n[cookie splitter]");
function splitSetCookie(header) {
  const out = [];
  let start = 0;
  for (let i = 0; i < header.length; i++) {
    if (header[i] !== ",") continue;
    let j = i + 1;
    while (j < header.length && header[j] === " ") j++;
    const tokenStart = j;
    while (j < header.length && /[a-zA-Z0-9!#$%&'*+\-.^_`|~]/.test(header[j])) j++;
    if (j > tokenStart && header[j] === "=") {
      out.push(header.slice(start, i).trim());
      start = i + 1;
    }
  }
  out.push(header.slice(start).trim());
  return out.filter(Boolean);
}

const cookieCases = [
  {
    h: "sid=abc; expires=Mon, 26 Apr 2027 10:00:00 GMT; path=/, csrftoken=xyz; expires=Tue, 27 Apr 2027 10:00:00 GMT",
    n: 2,
    first: "sid=abc; expires=Mon, 26 Apr 2027 10:00:00 GMT; path=/",
  },
  { h: "single=value", n: 1, first: "single=value" },
  { h: "a=1, b=2", n: 2, first: "a=1" },
  { h: "x=y; expires=Fri, 01 Jan 2030 00:00:00 GMT", n: 1, first: "x=y; expires=Fri, 01 Jan 2030 00:00:00 GMT" },
];
for (const c of cookieCases) {
  const r = splitSetCookie(c.h);
  eq(`split count for ${JSON.stringify(c.h.slice(0, 40))}…`, r.length, c.n);
  eq(`first cookie`, r[0], c.first);
}

// =============================================================
// 2. Deep form-urlencoded (Stripe bracket notation)
// =============================================================
console.log("\n[deep form encoding]");
function encodeFormDeep(out, key, value) {
  if (value === undefined || value === null) return;
  if (Array.isArray(value)) { for (const item of value) encodeFormDeep(out, key + "[]", item); return; }
  if (typeof value === "object") { for (const [k, v] of Object.entries(value)) encodeFormDeep(out, key + "[" + k + "]", v); return; }
  out.push(encodeURIComponent(key) + "=" + encodeURIComponent(String(value)));
}
function encodeForm(body) {
  const pairs = [];
  for (const [k, v] of Object.entries(body)) encodeFormDeep(pairs, k, v);
  return pairs.join("&");
}
eq("flat",       encodeForm({ name: "alice", age: 30 }), "name=alice&age=30");
eq("nested obj", encodeForm({ metadata: { user_id: "u_1", plan: "pro" } }),
   "metadata%5Buser_id%5D=u_1&metadata%5Bplan%5D=pro");
eq("array of obj", encodeForm({ items: [{ price: "p1", qty: 2 }, { price: "p2", qty: 1 }] }),
   "items%5B%5D%5Bprice%5D=p1&items%5B%5D%5Bqty%5D=2&items%5B%5D%5Bprice%5D=p2&items%5B%5D%5Bqty%5D=1");
eq("null skipped", encodeForm({ a: 1, b: null, c: "x" }), "a=1&c=x");

// =============================================================
// 3. AWS SigV4 — test against AWS reference vector
// Source: https://docs.aws.amazon.com/general/latest/gr/sigv4-signed-request-examples.html
// Example: GET https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08
// =============================================================
console.log("\n[AWS SigV4 reference vector]");
function awsSigV4Test() {
  const accessKey = "AKIDEXAMPLE";
  const secretKey = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
  const region = "us-east-1";
  const service = "iam";
  const amzDate = "20150830T123600Z";
  const dateStamp = "20150830";
  const method = "GET";
  const canonicalUri = "/";
  const canonicalQuery = "Action=ListUsers&Version=2010-05-08";
  const canonicalHeaders = "content-type:application/x-www-form-urlencoded; charset=utf-8\nhost:iam.amazonaws.com\nx-amz-date:20150830T123600Z\n";
  const signedHeaders = "content-type;host;x-amz-date";
  const payloadHash = createHash("sha256").update("").digest("hex");
  const canonicalReq = [method, canonicalUri, canonicalQuery, canonicalHeaders, signedHeaders, payloadHash].join("\n");

  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, credentialScope, createHash("sha256").update(canonicalReq).digest("hex")].join("\n");
  const kDate = createHmac("sha256", "AWS4" + secretKey).update(dateStamp).digest();
  const kRegion = createHmac("sha256", kDate).update(region).digest();
  const kService = createHmac("sha256", kRegion).update(service).digest();
  const kSigning = createHmac("sha256", kService).update("aws4_request").digest();
  const signature = createHmac("sha256", kSigning).update(stringToSign).digest("hex");

  // AWS-published expected signature for this vector:
  const expected = "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7";
  eq("AWS SigV4 ListUsers signature", signature, expected);
}
awsSigV4Test();

// =============================================================
// 4. XML parser — handles entities, CDATA, comments, namespaces
// =============================================================
console.log("\n[XML parser]");
function parseXmlToJson(xml) {
  let i = 0;
  function decodeEntities(s) {
    return s.replace(/&(#x?[0-9a-fA-F]+|amp|lt|gt|quot|apos);/g, (_m, ent) => {
      if (ent === "amp") return "&"; if (ent === "lt") return "<"; if (ent === "gt") return ">";
      if (ent === "quot") return '"'; if (ent === "apos") return "'";
      if (ent.startsWith("#x")) return String.fromCodePoint(parseInt(ent.slice(2), 16));
      if (ent.startsWith("#")) return String.fromCodePoint(parseInt(ent.slice(1), 10));
      return _m;
    });
  }
  function skipWS() { while (i < xml.length && /\s/.test(xml[i])) i++; }
  function readUntil(ch) { const s = i; while (i < xml.length && xml[i] !== ch) i++; return xml.slice(s, i); }
  function readUntilStr(t) { const idx = xml.indexOf(t, i); if (idx < 0) { const r = xml.slice(i); i = xml.length; return r; } const r = xml.slice(i, idx); i = idx + t.length; return r; }
  function parseElement() {
    skipWS();
    while (i < xml.length) {
      if (xml.startsWith("<!--", i)) { i += 4; readUntilStr("-->"); skipWS(); continue; }
      if (xml.startsWith("<!", i)) { i += 2; readUntilStr(">"); skipWS(); continue; }
      if (xml.startsWith("<?", i)) { i += 2; readUntilStr("?>"); skipWS(); continue; }
      break;
    }
    if (xml[i] !== "<") return null;
    i++;
    const tagStart = i;
    while (i < xml.length && !/[\s/>]/.test(xml[i])) i++;
    const tag = xml.slice(tagStart, i);
    const attrs = {};
    while (i < xml.length && xml[i] !== ">" && xml[i] !== "/") {
      skipWS();
      if (xml[i] === ">" || xml[i] === "/") break;
      const aStart = i;
      while (i < xml.length && xml[i] !== "=" && !/\s/.test(xml[i]) && xml[i] !== ">" && xml[i] !== "/") i++;
      const aName = xml.slice(aStart, i);
      let aVal = "";
      if (xml[i] === "=") {
        i++; skipWS();
        const q = xml[i];
        if (q === '"' || q === "'") { i++; aVal = decodeEntities(readUntil(q)); i++; }
        else { const vs = i; while (i < xml.length && !/[\s/>]/.test(xml[i])) i++; aVal = decodeEntities(xml.slice(vs, i)); }
      }
      if (aName === "xmlns" || aName.startsWith("xmlns:")) continue;
      attrs[aName] = aVal;
    }
    if (xml[i] === "/") { i += 2; return { tag, attrs, children: [], text: "" }; }
    i++;
    const children = [];
    let text = "";
    while (i < xml.length) {
      if (xml.startsWith("</", i)) { i += 2; readUntilStr(">"); break; }
      if (xml.startsWith("<!--", i)) { i += 4; readUntilStr("-->"); continue; }
      if (xml.startsWith("<![CDATA[", i)) { i += 9; text += readUntilStr("]]>"); continue; }
      if (xml[i] === "<") { const c = parseElement(); if (c) children.push(c); }
      else { text += decodeEntities(readUntil("<")); }
    }
    return { tag, attrs, children, text: text.trim() };
  }
  function toJson(n) {
    if (!n) return null;
    if (n.children.length === 0 && Object.keys(n.attrs).length === 0) return n.text;
    const out = {};
    if (Object.keys(n.attrs).length > 0) out["@attrs"] = n.attrs;
    if (n.text) out["#text"] = n.text;
    for (const c of n.children) {
      const v = toJson(c);
      if (out[c.tag] === undefined) out[c.tag] = v;
      else if (Array.isArray(out[c.tag])) out[c.tag].push(v);
      else out[c.tag] = [out[c.tag], v];
    }
    return out;
  }
  const root = parseElement();
  if (!root) return null;
  return { [root.tag]: toJson(root) };
}

const xml1 = parseXmlToJson('<?xml version="1.0"?><user id="42"><name>alice</name><email>a&amp;b@x.com</email></user>');
eq("XML: attrs", xml1.user["@attrs"].id, "42");
eq("XML: child text",  xml1.user.name, "alice");
eq("XML: entity decode", xml1.user.email, "a&b@x.com");

const xml2 = parseXmlToJson('<root><!-- comment --><val><![CDATA[<not a tag>]]></val></root>');
eq("XML: CDATA preserves raw", xml2.root.val, "<not a tag>");

const xml3 = parseXmlToJson('<root xmlns:ns="http://x"><ns:item>v</ns:item></root>');
eq("XML: namespace strip on attr, keep prefix on tag", JSON.stringify(xml3.root["ns:item"]), '"v"');

// =============================================================
// 5. Schema-cap preserves enum/type at truncation depth
// =============================================================
console.log("\n[schema cap]");
const MAX_SCHEMA_DEPTH = 8;
function capSchema(node, depth = 0) {
  if (depth >= MAX_SCHEMA_DEPTH) {
    if (node && typeof node === "object" && !Array.isArray(node)) {
      const out = {};
      if (node.type !== undefined) out.type = node.type;
      if (node.enum !== undefined) out.enum = node.enum;
      if (node.required !== undefined) out.required = node.required;
      if (node.description !== undefined) out.description = node.description;
      if (node.format !== undefined) out.format = node.format;
      return Object.keys(out).length > 0 ? out : { type: "object" };
    }
    return { type: "object" };
  }
  if (!node || typeof node !== "object") return node;
  if (Array.isArray(node)) return node.map((n) => capSchema(n, depth + 1));
  const out = {};
  for (const [k, v] of Object.entries(node)) {
    if (k === "example" || k === "examples") continue;
    out[k] = capSchema(v, depth + 1);
  }
  return out;
}
const deeplyEnum = capSchema({ type: "string", enum: ["a", "b"], description: "letters" }, 10);
eq("deep node preserves enum", JSON.stringify(deeplyEnum.enum), '["a","b"]');
eq("deep node preserves type", deeplyEnum.type, "string");

// =============================================================
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail > 0 ? 1 : 0);
