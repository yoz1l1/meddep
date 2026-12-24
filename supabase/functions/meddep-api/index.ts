import { createClient } from "npm:@supabase/supabase-js@2";

const url = Deno.env.get("SUPABASE_URL") || "";
const secretMap = JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS") || "{}");
const serviceKey = secretMap.default || Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
if (!url || !serviceKey) throw new Error("Missing server credentials");
const db = createClient(url, serviceKey, { auth: { persistSession: false } });

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-token",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store"
};
const reply = (status, data) => new Response(JSON.stringify(data), { status, headers: cors });
const fail = (status, error) => reply(status, { error });
const norm = v => String(v ?? "").trim().toLowerCase().replace(/\s+/g, " ");
const enc = new TextEncoder();
const hex = b => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
const b64 = b => btoa(String.fromCharCode(...b));
const from64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const rand = n => crypto.getRandomValues(new Uint8Array(n));
const salt = () => b64(rand(16));
async function digest(v) { return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(v)))); }
async function derive(v, s, rounds) {
  const k = await crypto.subtle.importKey("raw", enc.encode(v), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: from64(s), iterations: rounds, hash: "SHA-256" }, k, 256);
  return hex(new Uint8Array(bits));
}
function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let x = 0; for (let i = 0; i < a.length; i++) x |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return x === 0;
}
async function checkHash(value, row, field) {
  return !!row && !!value && safeEqual(await derive(value, row.salt, row.iterations), row[field]);
}
const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*?+=-";
const newKey = () => Array.from(rand(40), b => alphabet[b % alphabet.length]).join("");
const newCode = () => Array.from(rand(16), b => "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"[b % 32]).join("").match(/.{4}/g).join("-");
let configData = null;
const roles = {};
async function loadConfig() {
  if (configData) return;
  const { data, error } = await db.from("med_config").select("config").eq("id", true).single();
  if (error || !data) throw new Error("Config unavailable");
  configData = data.config;
  for (const d of configData.departments) {
    roles[d.id + "_worker"] = { id: d.id + "_worker", name: d.worker, dept: d.id, kind: "worker" };
    if (d.head) roles[d.id + "_head"] = { id: d.id + "_head", name: d.head, dept: d.id, kind: "head" };
  }
  for (const a of configData.admins) roles[a.id] = { id: a.id, name: a.name, dept: null, kind: "admin" };
}
const kind = u => roles[u.role]?.kind;
const isAdmin = u => kind(u) === "admin";
const canDept = (u, id) => isAdmin(u) || u.dept === id;
const getDept = id => configData.departments.find(d => d.id === id);
function meOf(u) {
  const d = u.dept ? getDept(u.dept) : null;
  return { nick: u.nick, role: u.role, roleName: roles[u.role].name, kind: kind(u), dept: u.dept,
    deptName: d?.name || null, isChief: u.role === "chief",
    depts: (isAdmin(u) ? configData.departments : [d]).filter(Boolean).map(x => ({ id: x.id, name: x.name })) };
}
async function setKey(role, value) {
  const s = salt(), hash = await derive(value, s, 200000);
  const { error } = await db.from("med_access_keys").upsert({ role, salt: s, key_hash: hash, iterations: 200000 });
  if (error) throw error;
}
async function keyOk(role, nick, value) {
  const { data: k } = await db.from("med_access_keys").select("*").eq("role", role).maybeSingle();
  if (await checkHash(value, k, "key_hash")) return true;
  const { data: p } = await db.from("med_personal_codes").select("*").eq("role", role).eq("nick_norm", norm(nick)).maybeSingle();
  return await checkHash(value, p, "code_hash");
}
async function newSession(userId) {
  const token = b64(rand(32)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  const expires = new Date(Date.now() + 12 * 3600000).toISOString();
  const { error } = await db.from("med_sessions").insert({ token_hash: await digest(token), user_id: userId, expires_at: expires });
  if (error) throw error;
  return { token, e: Date.parse(expires) };
}
async function currentUser(req) {
  const token = req.headers.get("x-token") || "";
  if (!token) return null;
  const { data: s } = await db.from("med_sessions").select("user_id").eq("token_hash", await digest(token)).gt("expires_at", new Date().toISOString()).maybeSingle();
  if (!s) return null;
  const { data: u } = await db.from("med_users").select("*").eq("id", s.user_id).maybeSingle();
  return u && !u.blocked ? u : null;
}
const throttle = new Map();
function limited(req, group, max) {
  const ip = req.headers.get("cf-connecting-ip") || req.headers.get("x-forwarded-for")?.split(",")[0] || "unknown";
  const key = group + ":" + ip, now = Date.now();
  let v = throttle.get(key);
  if (!v || v.until < now) v = { n: 0, until: now + 300000 };
  v.n++; throttle.set(key, v);
  if (throttle.size > 2000) for (const [k, x] of throttle) if (x.until < now) throttle.delete(k);
  return v.n > max;
}
function makeEmbeds(a) {
  const fields = [];
  for (const v of a.values || []) {
    const chunks = String(v.value || "—").match(/[\s\S]{1,1000}/g) || ["—"];
    chunks.forEach((part, i) => fields.push({ name: String(v.label + (i ? " (прод.)" : "")).slice(0, 250), value: part, inline: false }));
  }
  const embeds = []; let cur = null, size = 0;
  const make = () => ({ title: embeds.length ? undefined : String(a.title + " № " + a.id).slice(0, 250), color: 0xe0393e, fields: [] });
  for (const f of fields) {
    const n = f.name.length + f.value.length;
    if (!cur || cur.fields.length >= 24 || size + n > 5200) { cur = make(); embeds.push(cur); size = 0; }
    cur.fields.push(f); size += n;
  }
  if (!cur) { cur = make(); embeds.push(cur); }
  embeds[0].description = "**Отдел:** " + a.dept_name + "\n**Автор:** " + a.author + " (" + a.role_name + ")";
  embeds[embeds.length - 1].footer = { text: "MED Departaments · № " + a.id };
  embeds[embeds.length - 1].timestamp = a.created_at || new Date().toISOString();
  return embeds.slice(0, 10);
}
async function sendWebhook(a) {
  const { data: w } = await db.from("med_webhooks").select("url").eq("dept", a.dept).maybeSingle();
  if (!w?.url) throw new Error("Вебхук отдела не настроен");
  const res = await fetch(w.url + (w.url.includes("?") ? "&" : "?") + "wait=true", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: "MED Departaments", embeds: makeEmbeds(a) }),
    signal: AbortSignal.timeout(12000)
  });
  if (!res.ok) throw new Error("Discord HTTP " + res.status);
}
async function deliver(a) {
  let status = "sent", error = "";
  try { await sendWebhook(a); }
  catch (e) { status = "failed"; error = String(e instanceof Error ? e.message : e).slice(0, 180); }
  const { error: updateError } = await db.from("med_archives").update({
    status, error, sent_at: status === "sent" ? new Date().toISOString() : null
  }).eq("id", a.id);
  if (updateError) throw updateError;
  const { data, error: readError } = await db.from("med_archives").select("*").eq("id", a.id).single();
  if (readError) throw readError;
  return data;
}
const brief = a => ({ id: a.id, dept: a.dept, deptName: a.dept_name, title: a.title, author: a.author,
  roleName: a.role_name, created: a.created_at, status: a.status, error: a.error });
function validWebhook(value) {
  try {
    const u = new URL(value);
    return u.protocol === "https:" && ["discord.com", "discordapp.com"].includes(u.hostname) &&
      /^\/api\/webhooks\/\d+\/[A-Za-z0-9._-]+$/.test(u.pathname) && value.length < 300;
  } catch { return false; }
}

async function handler(req) {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (!["GET", "POST"].includes(req.method)) return fail(405, "Метод не поддерживается");
  await loadConfig();
  const u = new URL(req.url);
  const marker = "/functions/v1/meddep-api";
  const i = u.pathname.indexOf(marker);
  const path = (i >= 0 ? u.pathname.slice(i + marker.length) : u.pathname).replace(/^\/+|\/+$/g, "");
  const get = req.method === "GET";

  if (get && path === "config") return reply(200, {
    title: configData.title,
    departments: configData.departments.map(d => ({ id: d.id, name: d.name, worker: d.worker, head: d.head })),
    admins: configData.admins
  });

  if (!get && path === "bootstrap") {
    if (limited(req, "bootstrap", 5)) return fail(429, "Слишком много попыток");
    const b = await req.json().catch(() => ({}));
    const { data: s } = await db.from("med_setup").select("*").eq("id", true).is("consumed_at", null).maybeSingle();
    if (!s || !await checkHash(String(b.setupToken || ""), { ...s, key_hash: s.token_hash }, "key_hash"))
      return fail(403, "Код неверный или уже использован");
    const { data: claim, error } = await db.from("med_setup").update({ consumed_at: new Date().toISOString() })
      .eq("id", true).eq("token_hash", s.token_hash).is("consumed_at", null).select("id");
    if (error || !claim?.length) return fail(403, "Код уже использован");
    const key = newKey(); await setKey("chief", key);
    return reply(200, { key, message: "Первичная настройка завершена. Сохраните ключ Главного врача." });
  }

  if (!get && (path === "register" || path === "login")) {
    if (limited(req, "auth", 12)) return fail(429, "Слишком много попыток. Попробуйте позже.");
    const b = await req.json().catch(() => ({}));
    const nick = String(b.nick || "").trim().slice(0, 32), value = String(b.key || ""), nickNorm = norm(nick);
    if (nick.length < 2 || !value) return fail(400, "Введите никнейм и ключ доступа.");
    if (path === "register") {
      const role = String(b.role || "");
      if (!roles[role]) return fail(400, "Выберите должность.");
      if (role === "chief") {
        const { data: existing } = await db.from("med_users").select("id").eq("role", "chief").maybeSingle();
        if (existing) return fail(409, "Главный врач уже зарегистрирован.");
      }
      const { data: duplicate } = await db.from("med_users").select("id").eq("nick_norm", nickNorm).maybeSingle();
      if (duplicate) return fail(400, "Этот никнейм уже зарегистрирован. Используйте вход.");
      if (!await keyOk(role, nick, value)) return fail(401, "Неверный никнейм или ключ доступа.");
      const { data: user, error } = await db.from("med_users").insert({
        nick, nick_norm: nickNorm, role, dept: roles[role].dept, blocked: false
      }).select("*").single();
      if (error || !user) return fail(500, "Не удалось создать аккаунт");
      return reply(200, { ...await newSession(user.id), me: meOf(user) });
    }
    const { data: user } = await db.from("med_users").select("*").eq("nick_norm", nickNorm).maybeSingle();
    if (!user || user.blocked || !await keyOk(user.role, user.nick, value)) return fail(401, "Неверный никнейм или ключ доступа.");
    return reply(200, { ...await newSession(user.id), me: meOf(user) });
  }

  if (get && path === "me") {
    const user = await currentUser(req);
    return user ? reply(200, meOf(user)) : fail(401, "Нужно войти");
  }
  if (!get && path === "logout") {
    const token = req.headers.get("x-token") || "";
    if (token) await db.from("med_sessions").delete().eq("token_hash", await digest(token));
    return reply(200, { ok: true });
  }
  const me = await currentUser(req);
  if (!me) return fail(401, "Нужно войти");

  if (get && path === "form") {
    const id = u.searchParams.get("dept") || "", d = getDept(id);
    return d && canDept(me, id) ? reply(200, { dept: id, deptName: d.name, form: d.form }) : fail(403, "Нет доступа к отделу");
  }
  if (get && path === "archives") {
    const id = u.searchParams.get("dept") || "";
    if (!getDept(id) || !canDept(me, id)) return fail(403, "Нет доступа к отделу");
    let q = db.from("med_archives").select("*").eq("dept", id).order("id", { ascending: false }).limit(500);
    if (!isAdmin(me) && kind(me) !== "head") q = q.eq("author_id", me.id);
    const { data, error } = await q;
    if (error) throw error;
    return reply(200, { items: (data || []).map(a => ({ ...brief(a), values: a.values })) });
  }
  if (get && path === "staff") {
    const id = u.searchParams.get("dept") || "";
    if (!getDept(id) || !canDept(me, id) || (!isAdmin(me) && kind(me) !== "head")) return fail(403, "Нет доступа");
    const { data } = await db.from("med_users").select("nick,role,created_at,blocked").eq("dept", id).order("created_at", { ascending: false }).limit(500);
    return reply(200, { items: (data || []).map(a => ({ nick: a.nick, roleName: roles[a.role]?.name || a.role, created: a.created_at, blocked: a.blocked })) });
  }
  if (get && path.startsWith("admin/")) {
    if (!isAdmin(me)) return fail(403, "Только для администрации");
    const action = path.slice(6);
    if (action === "accounts") {
      const { data } = await db.from("med_users").select("*").order("created_at", { ascending: false }).limit(1000);
      return reply(200, { items: (data || []).map(a => ({
        id: a.id, nick: a.nick, roleName: roles[a.role]?.name || a.role,
        deptName: a.dept ? getDept(a.dept)?.name : "Администрация", created: a.created_at, blocked: a.blocked
      })) });
    }
    if (action === "keys" || action === "webhooks") {
      if (me.role !== "chief") return fail(403, "Только для Главного врача");
      if (action === "keys") {
        const { data } = await db.from("med_access_keys").select("role");
        const active = new Set((data || []).map(x => x.role));
        return reply(200, { items: Object.values(roles).map(r => ({
          id: r.id, name: r.name, deptName: r.dept ? getDept(r.dept)?.name : "Администрация", active: active.has(r.id)
        })) });
      }
      const { data } = await db.from("med_webhooks").select("dept,url");
      const map = new Map((data || []).map(x => [x.dept, x.url]));
      return reply(200, { items: configData.departments.map(d => {
        const v = String(map.get(d.id) || ""); return { id: d.id, name: d.name, set: !!v, tail: v ? v.slice(-6) : "" };
      }) });
    }
    return fail(404, "Не найдено");
  }
  if (get) return fail(404, "Не найдено");
  const b = await req.json().catch(() => ({}));

  if (path === "archive") {
    const id = String(b.dept || ""), d = getDept(id);
    if (!d || !canDept(me, id)) return fail(403, "Нет доступа к отделу");
    const values = [];
    for (const f of d.form.fields) {
      const v = String((b.values || {})[f.id] || "").trim().slice(0, 4000);
      if (f.required && !v) return fail(400, "Заполните поле: " + f.label);
      if (f.type === "select" && v && !f.options.includes(v)) return fail(400, "Неверное значение: " + f.label);
      values.push({ label: f.label, value: v });
    }
    const { data: a, error } = await db.from("med_archives").insert({
      dept: d.id, dept_name: d.name, title: d.form.title, author: me.nick,
      author_id: me.id, role_name: roles[me.role].name, values, status: "pending", error: ""
    }).select("*").single();
    if (error || !a) return fail(500, "Не удалось сохранить архив");
    return reply(200, brief(await deliver(a)));
  }
  if (path === "archive-retry") {
    const { data: a } = await db.from("med_archives").select("*").eq("id", b.id).maybeSingle();
    if (!a || !canDept(me, a.dept) || (!isAdmin(me) && kind(me) !== "head" && a.author_id !== me.id)) return fail(403, "Нет доступа");
    return reply(200, brief(await deliver(a)));
  }
  if (path.startsWith("admin/")) {
    if (!isAdmin(me)) return fail(403, "Только для администрации");
    const action = path.slice(6);
    if (action === "personal-code") {
      const role = String(b.role || ""), nick = String(b.nick || "").trim().slice(0, 32);
      if (!roles[role] || nick.length < 2) return fail(400, "Укажите никнейм и должность.");
      const code = newCode(), s = salt(), codeHash = await derive(code, s, 200000);
      const { error } = await db.from("med_personal_codes").upsert({ role, nick_norm: norm(nick), salt: s, code_hash: codeHash, iterations: 200000 });
      if (error) throw error;
      return reply(200, { code });
    }
    if (action === "account") {
      const { data: a } = await db.from("med_users").select("*").eq("id", b.id).maybeSingle();
      if (!a) return fail(404, "Нет такого аккаунта");
      if (a.id === me.id || a.role === "chief") return fail(400, "Нельзя менять аккаунт Главного врача");
      if (b.action === "delete") {
        const { count } = await db.from("med_archives").select("id", { count: "exact", head: true }).eq("author_id", a.id);
        if ((count || 0) > 0) return fail(409, "У сотрудника есть архивы. Можно заблокировать аккаунт.");
        await db.from("med_users").delete().eq("id", a.id);
      } else {
        await db.from("med_users").update({ blocked: b.action === "block" }).eq("id", a.id);
      }
      return reply(200, { ok: 1 });
    }
    if (me.role !== "chief") return fail(403, "Только для Главного врача");
    if (action === "webhook") {
      const id = String(b.dept || ""), value = String(b.url || "").trim();
      if (!getDept(id)) return fail(400, "Нет такого отдела");
      if (value && !validWebhook(value)) return fail(400, "Неверная ссылка Discord Webhook");
      if (value) await db.from("med_webhooks").upsert({ dept: id, url: value, updated_at: new Date().toISOString() });
      else await db.from("med_webhooks").delete().eq("dept", id);
      return reply(200, { ok: 1 });
    }
    if (action === "webhook-test") {
      const d = getDept(String(b.dept || ""));
      if (!d) return fail(400, "Нет такого отдела");
      try {
        await sendWebhook({ id: "TEST", dept: d.id, dept_name: d.name, title: "Проверка связи", author: me.nick,
          role_name: roles[me.role].name, created_at: new Date().toISOString(),
          values: [{ label: "Сообщение", value: "Тестовое сообщение портала MED Departaments" }] });
        return reply(200, { ok: 1 });
      } catch { return reply(200, { ok: 0, error: "Не удалось отправить тестовое сообщение" }); }
    }
    if (action === "key-regen") {
      const role = String(b.role || "");
      if (!roles[role]) return fail(400, "Нет такой должности");
      const key = newKey(); await setKey(role, key);
      return reply(200, { key });
    }
  }
  return fail(404, "Не найдено");
}

Deno.serve(async req => {
  try { return await handler(req); }
  catch (e) {
    console.error("MEDDEP API error", e instanceof Error ? e.message : "unknown");
    return fail(500, "Внутренняя ошибка сервера");
  }
});
