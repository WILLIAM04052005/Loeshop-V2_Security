// Tests de sécurité de LeoShop v2 : node --test securite3.test.js
// (LeoShop v2 doit tourner sur http://localhost:3000)
const test = require("node:test");
const assert = require("node:assert");
const BASE = process.env.BASE || "http://localhost:3000";

async function login(email, password) {
  const r = await fetch(BASE + "/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, password }) });
  const setCookie = r.headers.get("set-cookie") || "";
  const body = await r.json();
  return { token: body.token, role: body.role, setCookie };
}
async function get(pathname, token) {
  const r = await fetch(BASE + pathname, { headers: token ? { Cookie: "token=" + token } : {} });
  return { status: r.status, body: await r.json().catch(() => ({})) };
}
function b64(o) { return Buffer.from(JSON.stringify(o)).toString("base64url"); }
function forgeNone(role) { return b64({ alg: "none", typ: "JWT" }) + "." + b64({ sub: "lea@leoshop.fr", role }) + "."; }

test("login normal fonctionne", async () => {
  const { role } = await login("lea@leoshop.fr", "soleil2024");
  assert.equal(role, "client");
});
test("cookie de session en HttpOnly", async () => {
  const { setCookie } = await login("lea@leoshop.fr", "soleil2024");
  assert.match(setCookie, /HttpOnly/i);
});
test("IDOR : un client ne lit pas la commande d'un autre", async () => {
  const { token } = await login("lea@leoshop.fr", "soleil2024"); // commande 3 = admin
  const r = await get("/commande/3", token);
  assert.notEqual(r.status, 200);
});
test("un client ne lit que ses propres commandes", async () => {
  const { token } = await login("lea@leoshop.fr", "soleil2024"); // commande 1 = lea
  const r = await get("/commande/1", token);
  assert.equal(r.status, 200);
});
test("élévation : token forgé alg:none refusé sur /admin", async () => {
  const r = await get("/admin", forgeNone("admin"));
  assert.equal(r.status, 403);
});
test("un client ne force pas l'accès admin", async () => {
  const { token } = await login("lea@leoshop.fr", "soleil2024");
  const r = await get("/admin", token);
  assert.equal(r.status, 403);
});
test("l'admin accède à /admin", async () => {
  const { token } = await login("admin@leoshop.fr", "Sup3rS3cret!");
  const r = await get("/admin", token);
  assert.equal(r.status, 200);
});
test("/admin ne renvoie plus les mots de passe", async () => {
  const { token } = await login("admin@leoshop.fr", "Sup3rS3cret!");
  const r = await get("/admin", token);
  assert.ok(!JSON.stringify(r.body).includes("Sup3rS3cret"));
});
test("upload : extension dangereuse refusée", async () => {
  const { token } = await login("lea@leoshop.fr", "soleil2024");
  const r = await fetch(BASE + "/avatar", { method: "POST", headers: { "Content-Type": "application/json", Cookie: "token=" + token }, body: JSON.stringify({ filename: "shell.php", data: Buffer.from("x").toString("base64") }) });
  assert.equal(r.status, 400);
});
