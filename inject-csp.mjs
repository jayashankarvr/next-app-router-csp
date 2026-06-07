#!/usr/bin/env node
// next-app-router-csp - strict CSP for statically-generated Next.js App Router
// pages, without 'unsafe-inline' and without forcing dynamic rendering.
//
// The App Router streams Server Component data as inline
// `<script>self.__next_f.push(...)</script>` tags. They have no `src` to allow
// via 'self', they vary per page, and SRI only covers external files - so the
// stock options are "allow 'unsafe-inline'" or "go nonce + dynamic" (which kills
// static generation and CDN caching).
//
// A static page's inline scripts are fixed at build time, so their hashes are
// too. A single static CSP header can't carry per-page hashes; a per-page <meta>
// can. We hash every inline script and write the page a script-src-only meta.
//
// The meta is additive: CSP policies stack (a script must satisfy every active
// policy), so it tightens scripts to 'self' plus the page's own hashes while the
// app's existing header CSP keeps owning img/connect/style/frame-ancestors. It
// pairs with, never replaces, your header CSP, and dynamic routes (no meta) fall
// back to the header unchanged.

import { createHash } from "node:crypto";
import { readFile, writeFile, readdir, lstat } from "node:fs/promises";
import { join } from "node:path";
import { Parser } from "htmlparser2";

const ALGORITHMS = new Set(["sha256", "sha384", "sha512"]);
// A marker so we only ever touch the meta WE wrote, never a hand-authored CSP
// meta a page might already ship (which could be stricter).
const MARKER = "data-narcsp";
const OWN_META = new RegExp(
  `<meta\\s+http-equiv=["']Content-Security-Policy["']\\s+${MARKER}[^>]*>`,
  "i"
);

// Hashing the inline-script bytes the way the browser does is the whole ballgame,
// so we use a real HTML tokenizer instead of a regex: script bodies and tag
// attributes can contain '>', closing tags can carry whitespace, and getting any
// of that wrong either breaks the page (bad hash) or silently leaves a script
// unhashed (still needs 'unsafe-inline'). htmlparser2 treats <script> as a
// raw-text element, so the text it yields is exactly what the browser hashes.
function scan(html) {
  const inlineScripts = [];
  let headOpenEnd = -1; // index just past the '>' of <head ...>, for meta insertion
  let current = null;

  const parser = new Parser({
    onopentag(name, attribs) {
      if (name === "head" && headOpenEnd === -1) {
        headOpenEnd = parser.endIndex + 1;
      }
      if (name === "script") {
        current = { hasSrc: "src" in attribs, text: "" };
      }
    },
    ontext(text) {
      if (current) current.text += text;
    },
    onclosetag(name) {
      if (name === "script" && current) {
        if (!current.hasSrc) inlineScripts.push(current.text);
        current = null;
      }
    },
  });
  parser.write(html);
  parser.end();
  return { inlineScripts, headOpenEnd };
}

function hashes(scripts, algorithm) {
  const set = new Set();
  for (const text of scripts) {
    set.add(`'${algorithm}-${createHash(algorithm).update(text, "utf8").digest("base64")}'`);
  }
  return [...set];
}

function metaTag(scriptHashes) {
  const csp = `script-src 'self' ${scriptHashes.join(" ")}`;
  return `<meta http-equiv="Content-Security-Policy" ${MARKER} content="${csp}">`;
}

async function* htmlFiles(dir) {
  for (const entry of await readdir(dir)) {
    const path = join(dir, entry);
    const st = await lstat(path);
    if (st.isSymbolicLink()) continue; // don't follow links out of the build tree
    if (st.isDirectory()) yield* htmlFiles(path);
    else if (entry.endsWith(".html")) yield path;
  }
}

export async function injectCsp(appDir, { algorithm = "sha384" } = {}) {
  if (!ALGORITHMS.has(algorithm)) {
    throw new Error(
      `algorithm must be one of ${[...ALGORITHMS].join(", ")}, got "${algorithm}"`
    );
  }
  let injected = 0;
  let scripts = 0;
  for await (const file of htmlFiles(appDir)) {
    let html = (await readFile(file, "utf8")).replace(OWN_META, ""); // idempotent
    const { inlineScripts, headOpenEnd } = scan(html);
    if (inlineScripts.length === 0) continue; // nothing to protect here
    if (headOpenEnd === -1) {
      // Fail loud rather than ship a page whose inline scripts get no meta and
      // silently fall back to whatever the header allows.
      throw new Error(
        `${file}: ${inlineScripts.length} inline script(s) but no <head> to attach the CSP meta`
      );
    }
    const tag = metaTag(hashes(inlineScripts, algorithm));
    html = html.slice(0, headOpenEnd) + tag + html.slice(headOpenEnd);
    await writeFile(file, html);
    injected += 1;
    scripts += inlineScripts.length;
  }
  return { injected, scripts };
}

// node inject-csp.mjs <build app dir> [--algorithm sha256|sha384|sha512]
if (import.meta.url === `file://${process.argv[1]}`) {
  const appDir = process.argv[2];
  if (!appDir) {
    console.error("usage: inject-csp <.next/server/app dir> [--algorithm sha384]");
    process.exit(1);
  }
  const i = process.argv.indexOf("--algorithm");
  const algorithm = i > -1 ? process.argv[i + 1] : "sha384";
  try {
    const { injected, scripts } = await injectCsp(appDir, { algorithm });
    console.log(`next-app-router-csp: ${algorithm} CSP into ${injected} pages (${scripts} inline scripts)`);
  } catch (err) {
    console.error(`next-app-router-csp: ${err.message}`);
    process.exit(1);
  }
}
