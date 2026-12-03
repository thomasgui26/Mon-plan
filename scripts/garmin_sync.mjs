// Synchro Garmin -> fichier chiffré lu par l'app « Mon plan ».
// Lancé par .github/workflows/garmin-sync.yml. Aucune donnée personnelle n'est écrite dans les journaux.
// Secrets attendus : GARMIN_API_KEY (clé API personnelle Garmin Connect) et SYNC_PASSWORD (mot de passe de chiffrement).
import { webcrypto as C } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const BASE = (process.env.GARMIN_BASE || 'https://personal.connectapi.garmin.com').replace(/\/$/, '');
const KEY = (process.env.GARMIN_API_KEY || '').trim();
const PASS = process.env.SYNC_PASSWORD || '';
const PREV = process.env.PREV_FILE || 'prev/garmin.enc';
const OUT = process.env.OUT_FILE || 'out/garmin.enc';
const SINCE = (process.env.SYNC_SINCE || '').trim();
const ITER = 310000;

const fail = (msg) => { console.error('::error::' + msg); process.exit(1); };
const warn = [];
if (!KEY || !PASS) {
  console.log('::notice::Synchro Garmin en attente : ajoutez les secrets GARMIN_API_KEY et SYNC_PASSWORD dans Settings > Secrets and variables > Actions.');
  process.exit(0);
}

const pad = (n) => String(n).padStart(2, '0');
const ymd = (d) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
const addDays = (s, n) => { const [y, m, d] = s.split('-').map(Number); return ymd(new Date(y, m - 1, d + n)); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const TODAY = ymd(new Date());

// ---------- chiffrement (PBKDF2-SHA256 + AES-256-GCM, compatible WebCrypto du navigateur) ----------
const b64 = (u8) => Buffer.from(u8).toString('base64');
const ub64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));
async function deriveKey(pass, salt, iter) {
  const base = await C.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveKey']);
  return C.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function decryptFile(file, pass) {
  const k = await deriveKey(pass, ub64(file.salt), file.iter || ITER);
  const pt = await C.subtle.decrypt({ name: 'AES-GCM', iv: ub64(file.iv) }, k, ub64(file.ct));
  return JSON.parse(new TextDecoder().decode(pt));
}
async function encryptObj(obj, pass, salt) {
  const k = await deriveKey(pass, salt, ITER);
  const iv = C.getRandomValues(new Uint8Array(12));
  const ct = await C.subtle.encrypt({ name: 'AES-GCM', iv }, k, new TextEncoder().encode(JSON.stringify(obj)));
  return { v: 1, kdf: 'PBKDF2-SHA256', iter: ITER, salt: b64(salt), iv: b64(iv), ct: b64(new Uint8Array(ct)) };
}

// ---------- API Garmin ----------
let TOKEN = '';
async function getToken() {
  const r = await fetch(`${BASE}/personalapitoken-service/personal-api/personal-api-key/token`, {
    method: 'POST', headers: { Authorization: `ApiKey ${KEY}` },
  });
  const txt = await r.text();
  if (r.status === 401 || r.status === 403) fail(`Garmin refuse la clé (HTTP ${r.status}). Vérifiez le secret GARMIN_API_KEY : clé copiée en entier, non supprimée, non expirée.`);
  if (!r.ok) fail(`Demande de jeton refusée (HTTP ${r.status}, ${r.headers.get('content-type') || 'sans type'}) : ${txt.slice(0, 160).replace(/\s+/g, ' ')}`);
  let j = null;
  try { j = JSON.parse(txt); } catch { /* jeton en texte brut */ }
  const t = j ? (j.access_token || j.accessToken || j.token || (j.data && (j.data.access_token || j.data.accessToken))) : txt.trim();
  if (!t || typeof t !== 'string' || /\s/.test(t)) fail(`Réponse de jeton inattendue (champs reçus : ${j ? Object.keys(j).join(', ') : 'texte'}).`);
  console.log(`::add-mask::${t}`);
  return t;
}
async function api(p, params = {}) {
  const u = new URL(BASE + p);
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== '') u.searchParams.set(k, String(v));
  for (let a = 0; a < 4; a++) {
    const r = await fetch(u, { headers: { Authorization: `Bearer ${TOKEN}` } });
    if (r.status === 429 || r.status >= 500) { await sleep(3000 * (a + 1)); continue; }
    if (r.status === 204) return null;
    if (!r.ok) throw new Error(`${p} : HTTP ${r.status} ${(await r.text()).slice(0, 120).replace(/\s+/g, ' ')}`);
    const t = await r.text();
    return t ? JSON.parse(t) : null;
  }
  throw new Error(`${p} : Garmin ne répond pas (trop de requêtes ?)`);
}

const num = (v, d = 1) => (typeof v === 'number' && isFinite(v) ? Math.round(v * 10 ** d) / 10 ** d : undefined);
function pick(a) {
  const o = {
    id: a.activityId, n: a.activityName || '', t: (a.activityType && a.activityType.typeKey) || '',
    s: String(a.startTimeLocal || a.startTimeGMT || '').replace('T', ' ').slice(0, 19),
    dist: num(a.distance, 0), dur: num(a.duration, 0), mov: num(a.movingDuration, 0),
    up: num(a.elevationGain, 0), down: num(a.elevationLoss, 0), hr: num(a.averageHR, 0), hrMax: num(a.maxHR, 0),
    cal: num(a.calories, 0), te: num(a.aerobicTrainingEffect), teA: num(a.anaerobicTrainingEffect), teL: a.trainingEffectLabel || undefined,
    load: num(a.activityTrainingLoad, 0), cad: num(a.averageRunningCadenceInStepsPerMinute, 0), pw: num(a.avgPower, 0),
    gap: num(a.avgGradeAdjustedSpeed, 3), sets: num(a.activeSets != null ? a.activeSets : a.totalSets, 0), reps: num(a.totalReps, 0),
    desc: a.description || undefined, manual: a.isManualActivity || undefined,
  };
  for (const k of Object.keys(o)) if (o[k] === undefined || o[k] === '') delete o[k];
  return o;
}

async function main() {
  // données précédentes (pour ne récupérer que les nouveautés et garder le même sel)
  let prev = null, salt = null;
  if (fs.existsSync(PREV)) {
    try {
      const f = JSON.parse(fs.readFileSync(PREV, 'utf8'));
      prev = await decryptFile(f, PASS);
      salt = ub64(f.salt);
    } catch {
      console.log('Ancien fichier illisible avec ce mot de passe : reprise complète.');
    }
  }
  if (!salt) salt = C.getRandomValues(new Uint8Array(16));
  const acts = new Map((prev && prev.acts || []).map((a) => [String(a.id), a]));
  const days = (prev && prev.days) || {};
  const lastAct = [...acts.values()].map((a) => a.s.slice(0, 10)).sort().pop();
  const since = SINCE || (lastAct ? addDays(lastAct < TODAY ? lastAct : TODAY, -7) : addDays(TODAY, -150));

  TOKEN = await getToken();

  // activités
  let start = 0, got = 0;
  for (;;) {
    const page = await api('/activitylist-service/activities/search/activities', { start, limit: 99, sortOrder: 'asc', startDate: since, endDate: TODAY });
    const arr = Array.isArray(page) ? page : (page && (page.activityList || page.activities || page.items)) || [];
    for (const a of arr) if (a && a.activityId != null) acts.set(String(a.activityId), pick(a));
    got += arr.length;
    if (arr.length < 99 || start > 3000) break;
    start += 99;
  }

  // forme du matin : FC de repos et sommeil (facultatif : une erreur ici n'arrête pas la synchro)
  const nDays = prev ? 4 : 21;
  try {
    for (let i = nDays - 1; i >= 0; i--) {
      const d = addDays(TODAY, -i);
      const s = await api('/usersummary-service/usersummary/daily', { calendarDate: d });
      if (s && (s.restingHeartRate || s.sleepingSeconds)) {
        days[d] = Object.assign(days[d] || {}, { rhr: num(s.restingHeartRate, 0), rhr7: num(s.lastSevenDaysAvgRestingHeartRate, 0), sleepS: num(s.sleepingSeconds, 0) });
      }
    }
  } catch (e) { warn.push('FC de repos : ' + e.message); }
  try {
    const sl = await api('/sleep-service/sleep/dailySleepSummariesByDate', { startDate: addDays(TODAY, -(nDays - 1)), endDate: TODAY });
    for (const x of Array.isArray(sl) ? sl : []) {
      if (!x || !x.calendarDate || !x.sleepTimeSeconds) continue;
      const sc = x.sleepScores && x.sleepScores.overall && x.sleepScores.overall.value;
      days[x.calendarDate] = Object.assign(days[x.calendarDate] || {}, { sleepS: num(x.sleepTimeSeconds, 0), sleepScore: num(sc, 0) });
    }
  } catch (e) { warn.push('Sommeil : ' + e.message); }
  try {
    const h = await api(`/hrv-service/hrv/daily/${addDays(TODAY, -(nDays - 1))}/${TODAY}`);
    const list = Array.isArray(h) ? h : (h && (h.hrvSummaries || h.hrvSummaryList)) || [];
    for (const x of list) if (x && x.calendarDate && x.lastNightAvg) days[x.calendarDate] = Object.assign(days[x.calendarDate] || {}, { hrv: num(x.lastNightAvg, 0), hrvWeek: num(x.weeklyAvg, 0) });
  } catch (e) { warn.push('VFC : ' + e.message); }
  for (const d of Object.keys(days)) for (const k of Object.keys(days[d])) if (days[d][k] === undefined) delete days[d][k];

  const list = [...acts.values()].sort((a, b) => (a.s < b.s ? -1 : 1));
  const payload = { v: 1, updated: new Date().toISOString(), since, acts: list, days, warn };
  fs.mkdirSync(path.dirname(OUT), { recursive: true });
  fs.writeFileSync(OUT, JSON.stringify(await encryptObj(payload, PASS, salt)));
  console.log(`Synchro terminée : ${got} activité(s) lue(s) depuis le ${since}, ${list.length} au total, ${Object.keys(days).length} jour(s) de forme.`);
  for (const w of warn) console.log('::warning::' + w);
}

main().catch((e) => fail(e.message || String(e)));
