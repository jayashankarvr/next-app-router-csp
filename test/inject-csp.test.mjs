import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, writeFile, readFile, mkdir, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { injectCsp } from "../inject-csp.mjs";

async function scratch() {
  return mkdtemp(join(tmpdir(), "narcsp-"));
}
function sha384(body) {
  return `'sha384-${createHash("sha384").update(body, "utf8").digest("base64")}'`;
}
async function run(html) {
  const dir = await scratch();
  await writeFile(join(dir, "p.html"), html);
  const result = await injectCsp(dir);
  return { result, out: await readFile(join(dir, "p.html"), "utf8") };
}

test("hashes the exact inline-script body the browser would hash", async () => {
  const body = "self.__next_f.push([1,\"hello\"])";
  const { out } = await run(`<head></head><body><script>${body}</script></body>`);
  assert.match(out, /http-equiv="Content-Security-Policy"/);
  assert.ok(out.includes(sha384(body)), "meta must carry the exact sha384 of the body");
});

test("C1: attribute containing > does not corrupt the hashed body", async () => {
  const body = "self.__next_f.push([1,\"x\"])";
  // a regex stopping at the first > would mis-slice this; the tokenizer must not
  const { out } = await run(`<head></head><script type="speculationrules" data-x="a>b">${body}</script>`);
  assert.ok(out.includes(sha384(body)), "must hash the real body, not the attribute spill");
});

test("C2: whitespace and case in the closing tag are handled", async () => {
  const body = "self.x=1";
  const { out } = await run(`<head></head><SCRIPT>${body}</SCRIPT >`);
  assert.ok(out.includes(sha384(body)));
});

test("external src scripts are skipped (covered by 'self')", async () => {
  const { out } = await run(`<head></head><script src="/a.js"></script><script>self.x=1</script>`);
  const hashes = [...out.matchAll(/'sha384-[^']+'/g)];
  assert.equal(hashes.length, 1, "only the inline script should be hashed");
});

test("C3: inline script but no <head> throws (fail loud, never silent)", async () => {
  const dir = await scratch();
  await writeFile(join(dir, "p.html"), "<html><body><script>self.x=1</script></body></html>");
  await assert.rejects(() => injectCsp(dir), /no <head>/);
});

test("page with no inline scripts is left untouched", async () => {
  const html = `<head></head><body><script src="/a.js"></script><p>hi</p></body>`;
  const { result, out } = await run(html);
  assert.equal(result.injected, 0);
  assert.ok(!out.includes("Content-Security-Policy"));
});

test("idempotent: running twice yields exactly one meta", async () => {
  const dir = await scratch();
  await writeFile(join(dir, "p.html"), "<head></head><body><script>self.x=1</script></body>");
  await injectCsp(dir);
  await injectCsp(dir);
  const out = await readFile(join(dir, "p.html"), "utf8");
  assert.equal((out.match(/http-equiv="Content-Security-Policy"/g) || []).length, 1);
});

test("I2: a hand-authored CSP meta (no marker) is never touched", async () => {
  const foreign = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'">`;
  const { out } = await run(`<head>${foreign}</head><body><script>self.x=1</script></body>`);
  assert.ok(out.includes(foreign), "must preserve the author's stricter meta");
  assert.ok(out.includes("data-narcsp"), "and add our own alongside it");
});

test("I4: an invalid algorithm is rejected up front", async () => {
  await assert.rejects(() => injectCsp(tmpdir(), { algorithm: "md5" }), /algorithm must be one of/);
});

test("I3: symlinked html is not followed/overwritten", async () => {
  const dir = await scratch();
  const outside = join(dir, "secret.html");
  await writeFile(outside, "<head></head><script>self.evil=1</script>");
  const app = join(dir, "app");
  await mkdir(app);
  await symlink(outside, join(app, "link.html"));
  await injectCsp(app);
  const after = await readFile(outside, "utf8");
  assert.ok(!after.includes("Content-Security-Policy"), "symlink target must be left alone");
});
