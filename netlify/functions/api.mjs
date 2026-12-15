// La Fresca – benefit requests API (Netlify Functions v2 + Netlify Blobs).
// Public:  POST /api/submit                    – store one request (multipart form)
// Admin:   POST /api/admin/login               – password -> session cookie
//          POST /api/admin/logout
//          GET  /api/admin/zadosti             – all requests
//          POST /api/admin/stav                – {id, stav} set status
//          POST /api/admin/upravit              – multipart: id + changed fields and/or hr_soubor files
//          GET  /api/admin/soubor?k=<key>      – download an attachment
// Requests are never deleted: every submission gets its own unique key.
import { getStore } from "@netlify/blobs";
import { createHash, createHmac, randomUUID, timingSafeEqual } from "node:crypto";

export const config = { path: "/api/*" };

const MAX_FILES_BYTES = 5 * 1024 * 1024;
const FILE_TYPES = /^(application\/pdf|image\/(jpeg|png|webp|heic|heif|gif))$/;
const SESSION_HOURS = 12;
const STAVY = ["Nová", "Rozpracováno", "Zpracováno"];
const FILE_FIELDS = ["pp_soubor", "dip_soubor"];
// admins may also attach Word and Excel files
const OFFICE_TYPES = {
  doc: "application/msword",
  docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  xls: "application/vnd.ms-excel",
  xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
};
const EXT_TYPES = { pdf: "application/pdf", jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png", webp: "image/webp", heic: "image/heic", heif: "image/heif", gif: "image/gif", ...OFFICE_TYPES };
// what an admin may change; the person's own confirmations and the time of sending stay as they were
const EDIT_FIELDS = ["jmeno", "prijmeni", "email", "telefon", "narozeni", "stredisko", "pozice", "nastup", "typ", "termin", "aktualni", "benefit",
  "pp_spolecnost", "pp_typ", "pp_smlouva", "pp_ucet", "pp_banka", "pp_vs", "pp_ss",
  "dip_poskytovatel", "dip_smlouva", "dip_ucet", "dip_banka", "dip_vs", "dip_ss", "dip_poznamka"];

const zadosti = () => getStore({ name: "zadosti", consistency: "strong" });
const prilohy = () => getStore({ name: "prilohy", consistency: "strong" });
const meta = () => getStore({ name: "meta", consistency: "strong" });

const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...headers },
  });

const env = (k) => (globalThis.Netlify?.env?.get(k) ?? process.env[k] ?? "").trim();

/* ---------- session ---------- */
function secret() {
  const pw = env("ADMIN_PASSWORD");
  if (!pw) return null;
  // SESSION_SECRET is optional; changing the password logs everyone out
  return env("SESSION_SECRET") || createHash("sha256").update("lf-benefity|" + pw).digest("hex");
}
const b64 = (s) => Buffer.from(s).toString("base64url");
function sign(payload) {
  const body = b64(JSON.stringify(payload));
  return body + "." + createHmac("sha256", secret()).update(body).digest("base64url");
}
function verify(token) {
  const key = secret();
  if (!key || !token || !token.includes(".")) return false;
  const [body, sig] = token.split(".");
  const good = createHmac("sha256", key).update(body).digest("base64url");
  if (sig.length !== good.length || !timingSafeEqual(Buffer.from(sig), Buffer.from(good))) return false;
  try { return JSON.parse(Buffer.from(body, "base64url").toString()).exp > Date.now(); } catch { return false; }
}
const cookieOf = (req) => (req.headers.get("cookie") || "").split(/;\s*/).find((c) => c.startsWith("lf_admin="))?.slice(9);
const cookie = (val, maxAge) => `lf_admin=${val}; Path=/api/admin; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;

function samePw(a, b) {
  const x = createHash("sha256").update(a).digest(), y = createHash("sha256").update(b).digest();
  return timingSafeEqual(x, y);
}

/* ---------- login throttling: 8 wrong passwords in 15 min locks login for 15 min ---------- */
async function loginBlocked() {
  const s = (await meta().get("login", { type: "json" })) || { fails: [] };
  const recent = s.fails.filter((t) => t > Date.now() - 15 * 60e3);
  return recent.length >= 8;
}
async function noteFail() {
  const m = meta();
  const s = (await m.get("login", { type: "json" })) || { fails: [] };
  s.fails = [...s.fails.filter((t) => t > Date.now() - 15 * 60e3), Date.now()];
  await m.setJSON("login", s);
}

/* ---------- handlers ---------- */
const clean = (v, max = 500) => String(v ?? "").replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, max);

async function submit(req) {
  let fd;
  try { fd = await req.formData(); } catch { return json({ ok: false, error: "Formulář se nepodařilo přečíst." }, 400); }
  if (clean(fd.get("web"))) return json({ ok: true }); // honeypot: bots fill it, people don't see it

  const z = {};
  for (const [k, v] of fd.entries()) {
    // known fields only, so a visitor cannot write into internal ones (historie, hr_soubor…)
    if (typeof v !== "string" || ![...EDIT_FIELDS, "ms_souhlas", "gdpr", "podminky"].includes(k)) continue;
    if (k === "podminky") (z.podminky ||= []).push(clean(v, 400));
    else z[k] = clean(v, k === "dip_poznamka" ? 1000 : 300);
  }
  for (const k of ["jmeno", "prijmeni", "email", "telefon", "stredisko", "typ", "termin", "gdpr"]) {
    if (!z[k]) return json({ ok: false, error: "Chybí povinné údaje. Zkontroluj prosím formulář." }, 400);
  }
  // one benefit only, and every confirmation ticked (5 start-only + 1 general for new/changed, 1 for ending)
  const konec = z.typ === "Ukončení čerpání benefitu";
  if (!konec && fd.getAll("benefit").length !== 1) return json({ ok: false, error: "Vyber prosím právě jeden benefit." }, 400);
  if ((z.podminky || []).length !== (konec ? 1 : 6)) return json({ ok: false, error: "Zaškrtni prosím všechna potvrzení." }, 400);
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(z.email)) return json({ ok: false, error: "E-mail nevypadá správně." }, 400);

  const id = randomUUID();
  const now = new Date();
  // the key starts with the time so the list is ordered, and the uuid makes it unique
  const key = now.toISOString().replace(/[:.]/g, "-") + "_" + id;

  let total = 0;
  const files = [];
  for (const field of FILE_FIELDS) {
    for (const f of fd.getAll(field)) {
      if (typeof f === "string" || !f.size) continue;
      total += f.size;
      if (total > MAX_FILES_BYTES) return json({ ok: false, error: "Přílohy jsou dohromady moc velké (max. 4 MB)." }, 413);
      if (!FILE_TYPES.test(f.type)) return json({ ok: false, error: `Soubor ${clean(f.name, 80)} má nepodporovaný formát. Použij PDF nebo fotku.` }, 415);
      files.push({ field, f });
    }
  }
  const st = prilohy();
  for (const [i, { field, f }] of files.entries()) {
    const name = clean(f.name, 120) || "priloha";
    const fkey = `${key}/${i}-${name.replace(/[^\w.\-]+/g, "_")}`;
    await st.set(fkey, await f.arrayBuffer(), { metadata: { name, type: f.type } });
    (z[field] ||= []).push({ key: fkey, name });
  }

  Object.assign(z, { id, key, vytvoreno: now.toISOString(), stav: "Nová" });
  const store = zadosti();
  await store.setJSON(key, z);
  // read it back so the person is told "saved" only when it really is
  const back = await store.get(key, { type: "json" });
  if (!back || back.id !== id) return json({ ok: false, error: "Žádost se nepodařilo uložit. Zkus to prosím znovu." }, 500);
  return json({ ok: true, id });
}

async function upravit(req) {
  let fd;
  try { fd = await req.formData(); } catch { return json({ error: "Úpravu se nepodařilo přečíst." }, 400); }
  const id = String(fd.get("id") || "");
  const z = (await listAll()).find((x) => x.id === id);
  if (!z) return json({ error: "Žádost nenalezena." }, 404);

  const zmeny = [];
  for (const k of EDIT_FIELDS) {
    if (!fd.has(k) || typeof fd.get(k) !== "string") continue;
    const po = clean(fd.get(k), k === "dip_poznamka" ? 1000 : 300), pred = z[k] ?? "";
    if (po !== pred) zmeny.push({ pole: k, pred, po });
  }
  for (const c of zmeny) {
    if (["jmeno", "prijmeni", "email", "stredisko", "typ", "termin"].includes(c.pole) && !c.po) return json({ error: "Jméno, příjmení, e-mail, provoz, typ a termín nesmí zůstat prázdné." }, 400);
    if (c.pole === "email" && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(c.po)) return json({ error: "E-mail nevypadá správně." }, 400);
  }

  const files = [];
  let total = 0;
  for (const f of fd.getAll("hr_soubor")) {
    if (typeof f === "string" || !f.size) continue;
    total += f.size;
    if (total > MAX_FILES_BYTES) return json({ error: "Soubor je moc velký (max. 4 MB)." }, 413);
    const type = EXT_TYPES[(f.name.split(".").pop() || "").toLowerCase()];
    if (!type) return json({ error: `Soubor ${clean(f.name, 80)} má nepodporovaný formát. Použij PDF, fotku, Word nebo Excel.` }, 415);
    files.push({ f, type });
  }
  if (!zmeny.length && !files.length) return json({ ok: true, zadost: z });

  const kdy = new Date().toISOString();
  const st = prilohy(), nove = [];
  for (const { f, type } of files) {
    const name = clean(f.name, 120) || "soubor";
    const key = `${z.key}/hr-${randomUUID()}-${name.replace(/[^\w.\-]+/g, "_")}`;
    await st.set(key, await f.arrayBuffer(), { metadata: { name, type } });
    nove.push({ key, name, kdy });
  }
  for (const c of zmeny) z[c.pole] = c.po;
  if (nove.length) z.hr_soubor = [...(z.hr_soubor || []), ...nove];
  // the previous values stay in the record, so what the person sent is never lost
  z.historie = [...(z.historie || []), { kdy, zmeny, soubory: nove.map((n) => n.name) }];
  z.zmeneno = kdy;
  const store = zadosti();
  await store.setJSON(z.key, z);
  const back = await store.get(z.key, { type: "json" });
  if (back?.historie?.at(-1)?.kdy !== kdy) return json({ error: "Úpravu se nepodařilo uložit. Zkus to prosím znovu." }, 500);
  return json({ ok: true, zadost: back });
}

async function listAll() {
  const store = zadosti();
  const out = [];
  // paginate so nothing is skipped however many requests there are
  for await (const page of store.list({ paginate: true })) {
    for (const b of page.blobs) {
      const z = await store.get(b.key, { type: "json" });
      if (z) out.push(z);
    }
  }
  return out;
}

export default async (req) => {
  const url = new URL(req.url);
  const path = url.pathname.replace(/\/+$/, "");
  const m = req.method;

  if (path === "/api/submit" && m === "POST") return submit(req);

  if (!path.startsWith("/api/admin/")) return json({ error: "Nenalezeno." }, 404);
  if (!secret()) return json({ error: "Administrace není nastavená: chybí proměnná ADMIN_PASSWORD." }, 503);

  if (path === "/api/admin/login" && m === "POST") {
    if (await loginBlocked()) return json({ error: "Příliš mnoho pokusů. Zkus to znovu za 15 minut." }, 429);
    let body = {};
    try { body = await req.json(); } catch {}
    if (!samePw(String(body.heslo || ""), env("ADMIN_PASSWORD"))) {
      await noteFail();
      await new Promise((r) => setTimeout(r, 700));
      return json({ error: "Nesprávné heslo." }, 401);
    }
    const token = sign({ exp: Date.now() + SESSION_HOURS * 3600e3 });
    return json({ ok: true }, 200, { "Set-Cookie": cookie(token, SESSION_HOURS * 3600) });
  }
  if (path === "/api/admin/logout" && m === "POST") return json({ ok: true }, 200, { "Set-Cookie": cookie("", 0) });

  if (!verify(cookieOf(req))) return json({ error: "Nejsi přihlášená." }, 401);

  if (path === "/api/admin/zadosti" && m === "GET") return json({ zadosti: await listAll() });

  if (path === "/api/admin/stav" && m === "POST") {
    let body = {};
    try { body = await req.json(); } catch {}
    if (!STAVY.includes(body.stav)) return json({ error: "Neznámý stav." }, 400);
    const store = zadosti();
    const all = await listAll();
    const z = all.find((x) => x.id === body.id);
    if (!z) return json({ error: "Žádost nenalezena." }, 404);
    z.stav = body.stav;
    z.zmeneno = new Date().toISOString();
    await store.setJSON(z.key, z);
    return json({ ok: true, stav: z.stav });
  }

  if (path === "/api/admin/upravit" && m === "POST") return upravit(req);

  if (path === "/api/admin/soubor" && m === "GET") {
    const k = url.searchParams.get("k") || "";
    const r = await prilohy().getWithMetadata(k, { type: "arrayBuffer" });
    if (!r) return json({ error: "Soubor nenalezen." }, 404);
    const name = r.metadata?.name || "priloha";
    return new Response(r.data, {
      headers: {
        "Content-Type": r.metadata?.type || "application/octet-stream",
        "Content-Disposition": `inline; filename*=UTF-8''${encodeURIComponent(name)}`,
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      },
    });
  }

  return json({ error: "Nenalezeno." }, 404);
};
