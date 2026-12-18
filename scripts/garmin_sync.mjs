// Synchro Garmin -> fichier chiffré lu par l'app « Mon plan ».
// Lancé par .github/workflows/garmin-sync.yml. Aucune donnée personnelle n'est écrite dans les journaux.
// Secrets attendus : GARMIN_API_KEY (clé API personnelle Garmin Connect) et SYNC_PASSWORD (mot de passe de chiffrement).
// Deuxième compte : GARMIN_API_KEY2 et SYNC_PASSWORD2, lancé avec SECRET_SUFFIX=2 (fichier garmin2.enc).
import { webcrypto as C } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const BASE = (process.env.GARMIN_BASE || 'https://personal.connectapi.garmin.com').replace(/\/$/, '');
const KEY = (process.env.GARMIN_API_KEY || '').trim();
const PASS = (process.env.SYNC_PASSWORD || '').trim(); // espaces ou retour à la ligne collés avec le secret ignorés
const PREV = process.env.PREV_FILE || 'prev/garmin.enc';
const OUT = process.env.OUT_FILE || 'out/garmin.enc';
const SINCE = (process.env.SYNC_SINCE || '').trim();
const ITER = 310000;
const SFX = (process.env.SECRET_SUFFIX || '').trim(); // '' : compte 1, '2' : compte 2
const KN = 'GARMIN_API_KEY' + SFX, PN = 'SYNC_PASSWORD' + SFX, WHO = SFX ? `Compte ${SFX} : ` : '';

const fail = (msg) => { console.error('::error::' + WHO + msg); process.exit(1); };
const warn = [];
if (!KEY || !PASS) {
  if (SFX && !KEY && !PASS) { console.log(`${WHO}non configuré (secrets ${KN} et ${PN} absents).`); process.exit(0); }
  console.log(`::notice::${WHO}Synchro Garmin en attente : ajoutez ${!KEY && !PASS ? `les secrets ${KN} et ${PN}` : `le secret ${!KEY ? KN : PN}`} dans Settings > Secrets and variables > Actions.`);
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
  if (r.status === 401 || r.status === 403) fail(`Garmin refuse la clé (HTTP ${r.status}). Vérifiez le secret ${KN} : clé copiée en entier, non supprimée, non expirée.`);
  if (!r.ok) fail(`Demande de jeton refusée (HTTP ${r.status}, ${r.headers.get('content-type') || 'sans type'}) : ${txt.slice(0, 160).replace(/\s+/g, ' ')}`);
  let j = null;
  try { j = JSON.parse(txt); } catch { /* jeton en texte brut */ }
  const t = j ? (j.access_token || j.accessToken || j.token || (j.data && (j.data.access_token || j.data.accessToken))) : txt.trim();
  if (!t || typeof t !== 'string' || /\s/.test(t)) fail(`Réponse de jeton inattendue (champs reçus : ${j ? Object.keys(j).join(', ') : 'texte'}).`);
  console.log(`::add-mask::${t}`);
  return t;
}
async function apiText(p, params = {}) {
  const u = new URL(BASE + p);
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== '') u.searchParams.set(k, String(v));
  for (let a = 0; a < 4; a++) {
    const r = await fetch(u, { headers: { Authorization: `Bearer ${TOKEN}` } });
    if (r.status === 429 || r.status >= 500) { await sleep(3000 * (a + 1)); continue; }
    if (r.status === 204) return '';
    if (!r.ok) { const e = new Error(`${p} : HTTP ${r.status} ${(await r.text()).slice(0, 120).replace(/\s+/g, ' ')}`); e.status = r.status; throw e; }
    return r.text();
  }
  throw new Error(`${p} : Garmin ne répond pas (trop de requêtes ?)`);
}
async function api(p, params = {}) { const t = await apiText(p, params); return t ? JSON.parse(t) : null; }

// temps passé dans chaque zone de FC (secondes), utilisé par le calcul de forme
function zones(a) {
  const z = [1, 2, 3, 4, 5].map((i) => a['hrTimeInZone_' + i]);
  if (z.every((v) => v == null)) return a.averageHR ? [] : undefined;
  return z.map((v) => (typeof v === 'number' && isFinite(v) ? Math.round(v) : 0));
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
    desc: a.description || undefined, manual: a.isManualActivity || undefined, hz: zones(a),
  };
  for (const k of Object.keys(o)) if (o[k] === undefined || o[k] === '') delete o[k];
  return o;
}
// tracé des sorties trail, vélo et eau libre (latitude, longitude, altitude, distance, temps, FC), réduit à 300 points, pour l'onglet Trail de l'app
const TRAIL_UP = 150;
const isTrail = (o) => /trail|hik|mountaineer|ultra/.test(o.t || '') || (/run|walk|jog/.test(o.t || '') && (o.up || 0) >= TRAIL_UP);
// vélo en extérieur (10 km et plus) et natation en eau libre : tracé pour l'onglet Triathlon
const isRoute = (o) => isTrail(o) || (/cycl|bik|ride|gravel/.test(o.t || '') && !/indoor|virtual|trainer|spin/.test(o.t || '') && (o.dist || 0) >= 10000) || /open_water/.test(o.t || '');
const hav = (a, b) => { const R = 6371e3, r = Math.PI / 180, dLa = (b.la - a.la) * r, dLo = (b.lo - a.lo) * r; const h = Math.sin(dLa / 2) ** 2 + Math.cos(a.la * r) * Math.cos(b.la * r) * Math.sin(dLo / 2) ** 2; return 2 * R * Math.asin(Math.sqrt(h)); };
const tag = (x, n) => { const m = x.match(new RegExp(`<(?:\\w+:)?${n}[^>]*>([^<]*)<`)); return m ? m[1].trim() : null; };
const nmb = (v) => (v == null || v === '' || !isFinite(+v) ? null : +v);
// points GPX ou TCX -> lignes {d, e, la, lo, t, hr}
function xmlRows(xml) {
  const rows = [];
  if (/<(\w+:)?Trackpoint\b/.test(xml)) {
    for (const m of xml.matchAll(/<(?:\w+:)?Trackpoint\b[^>]*>([\s\S]*?)<\/(?:\w+:)?Trackpoint>/g)) {
      const x = m[1];
      rows.push({ d: nmb(tag(x, 'DistanceMeters')), e: nmb(tag(x, 'AltitudeMeters')), la: nmb(tag(x, 'LatitudeDegrees')), lo: nmb(tag(x, 'LongitudeDegrees')), ts: Date.parse(tag(x, 'Time') || '') || null, hr: nmb((x.match(/<(?:\w+:)?HeartRateBpm[^>]*>[\s\S]*?<(?:\w+:)?Value>([^<]*)</) || [])[1]) });
    }
  } else {
    for (const m of xml.matchAll(/<(?:\w+:)?trkpt\b([^>]*?)(?:\/>|>([\s\S]*?)<\/(?:\w+:)?trkpt>)/g)) {
      const at = m[1], x = m[2] || '';
      rows.push({ d: null, e: nmb(tag(x, 'ele')), la: nmb((at.match(/lat="([^"]+)"/) || [])[1]), lo: nmb((at.match(/lon="([^"]+)"/) || [])[1]), ts: Date.parse(tag(x, 'time') || '') || null, hr: nmb(tag(x, 'hr')) });
    }
  }
  // distance cumulée calculée quand le fichier ne la donne pas
  let acc = 0, last = null;
  for (const r of rows) {
    if (r.la != null && r.lo != null) { if (last) acc += hav(last, r); last = r; }
    if (r.d == null) r.d = acc;
  }
  const t0 = (rows.find((r) => r.ts) || {}).ts;
  rows.forEach((r) => { r.t = r.ts && t0 ? (r.ts - t0) / 1000 : null; });
  return rows;
}
// adresses essayées dans l'ordre ; la première qui répond est gardée pour les passages suivants
const TR_EP = [
  { p: (id) => `/activity-service/activity/${id}/details`, q: { maxChartSize: 2000, maxPolylineSize: 0 }, json: true },
  { p: (id) => `/download-service/export/gpx/activity/${id}` },
  { p: (id) => `/download-service/export/tcx/activity/${id}` },
];
async function trackFrom(ep, id) {
  const E = TR_EP[ep];
  let rows;
  if (E.json) {
    const j = await api(E.p(id), E.q);
    const ix = {};
    ((j && j.metricDescriptors) || []).forEach((m) => { if (m && m.key != null) ix[m.key] = m.metricsIndex; });
    const get = (r, k) => (ix[k] != null && Array.isArray(r.metrics) ? r.metrics[ix[k]] : null);
    rows = ((j && j.activityDetailMetrics) || []).map((r) => ({
      d: get(r, 'sumDistance'), e: get(r, 'directElevation'), la: get(r, 'directLatitude'), lo: get(r, 'directLongitude'),
      t: get(r, 'sumDuration') ?? get(r, 'sumElapsedDuration'), ts: get(r, 'directTimestamp'), hr: get(r, 'directHeartRate'),
    }));
    const ts0 = rows.find((r) => typeof r.ts === 'number');
    rows.forEach((r) => { if (typeof r.t !== 'number' && typeof r.ts === 'number' && ts0) r.t = (r.ts - ts0.ts) / 1000; });
  } else rows = xmlRows(await apiText(E.p(id), E.q || {}));
  return reduceTrack(rows.filter((r) => typeof r.d === 'number' && isFinite(r.d)));
}
function reduceTrack(rows) {
  if (rows.length < 10) return null;
  const tot = rows[rows.length - 1].d, keep = [0];
  let k = 0;
  for (let i = 1; i < 299; i++) { const goal = (tot * i) / 299; while (k < rows.length - 1 && rows[k].d < goal) k++; if (k !== keep[keep.length - 1]) keep.push(k); }
  if (keep[keep.length - 1] !== rows.length - 1) keep.push(rows.length - 1);
  const P = keep.map((i) => rows[i]), r = (v, n) => (typeof v === 'number' && isFinite(v) ? Math.round(v * 10 ** n) / 10 ** n : null);
  const o = { d: P.map((x) => Math.round(x.d)), e: P.map((x) => r(x.e, 1)), la: P.map((x) => r(x.la, 5)), lo: P.map((x) => r(x.lo, 5)), t: P.map((x) => r(x.t, 0)), hr: P.map((x) => r(x.hr, 0)) };
  ['e', 'la', 'lo', 't', 'hr'].forEach((key) => { if (!o[key].some((v) => v != null)) delete o[key]; });
  return o;
}
const pos = (v) => (typeof v === 'number' && isFinite(v) && v > 0 ? Math.round(v) : undefined); // Garmin renvoie -1 / -2 quand la mesure manque
const DAYS_WIN = 60;

async function main() {
  // données précédentes (pour ne récupérer que les nouveautés et garder le même sel)
  let prev = null, salt = null;
  if (fs.existsSync(PREV)) {
    try {
      const f = JSON.parse(fs.readFileSync(PREV, 'utf8'));
      prev = await decryptFile(f, PASS);
      salt = ub64(f.salt);
    } catch {
      console.log(WHO + 'Reprise complète.');
    }
  }
  if (!salt) salt = C.getRandomValues(new Uint8Array(16));
  const acts = new Map((prev && prev.acts || []).map((a) => [String(a.id), a]));
  const days = (prev && prev.days) || {};
  const lastAct = [...acts.values()].map((a) => a.s.slice(0, 10)).sort().pop();
  let since = SINCE || (lastAct ? addDays(lastAct < TODAY ? lastAct : TODAY, -7) : addDays(TODAY, -150));
  // rattrapage unique : relire les activités récentes pour obtenir le temps par zone de FC
  const W60 = addDays(TODAY, -DAYS_WIN);
  if (!SINCE && [...acts.values()].some((a) => a.s.slice(0, 10) >= W60 && a.hr && !a.hz) && since > W60) since = W60;

  TOKEN = await getToken();

  // activités
  let start = 0, got = 0;
  for (;;) {
    const page = await api('/activitylist-service/activities/search/activities', { start, limit: 99, sortOrder: 'asc', startDate: since, endDate: TODAY });
    const arr = Array.isArray(page) ? page : (page && (page.activityList || page.activities || page.items)) || [];
    for (const a of arr) {
      if (!a || a.activityId == null) continue;
      const id = String(a.activityId), old = acts.get(id), o = pick(a);
      if (old && old.tr) o.tr = old.tr;
      if (old && old.noTr) o.noTr = old.noTr;
      acts.set(id, o);
    }
    got += arr.length;
    if (arr.length < 99 || start > 3000) break;
    start += 99;
  }

  // tracés des sorties trail, vélo et eau libre : 25 au plus par passage, sur 180 jours ; les plus vieux d'un an sont retirés
  // l'adresse qui marche est retenue (trApi.ep) ; si aucune ne répond, nouvel essai une semaine plus tard, sans alerte
  const T180 = addDays(TODAY, -180), T365 = addDays(TODAY, -365);
  let trApi = (prev && prev.trApi) || {};
  const gone = (e) => [400, 401, 403, 404, 405, 410, 501].includes(e.status);
  let nTr = 0, probes = 0, anyHard = false;
  const off = trApi.ep === -1 && trApi.at && trApi.at > addDays(TODAY, -7);
  for (const a of [...acts.values()].reverse()) {
    if (a.tr && a.s.slice(0, 10) < T365) delete a.tr;
    if (off || nTr >= 25 || a.tr || a.noTr || a.s.slice(0, 10) < T180 || !isRoute(a)) continue;
    nTr++;
    if (Number.isInteger(trApi.ep) && trApi.ep >= 0) {
      try { const tr = await trackFrom(trApi.ep, a.id); if (tr) a.tr = tr; else a.noTr = 1; }
      catch (e) { if (gone(e)) a.noTr = 1; else { nTr = 25; } } // panne passagère : on reprendra au prochain passage
      continue;
    }
    // recherche de l'adresse qui marche (3 sorties au plus)
    let found = -1, hard = false;
    for (let ep = 0; ep < TR_EP.length; ep++) {
      try { const tr = await trackFrom(ep, a.id); found = ep; if (tr) a.tr = tr; else a.noTr = 1; break; }
      catch (e) { if (!gone(e)) { hard = true; break; } }
    }
    if (found >= 0) { trApi = { ep: found, at: TODAY }; continue; }
    if (hard) { anyHard = true; nTr = 25; continue; }
    if (++probes >= 3) break;
  }
  if (probes && !anyHard && !(trApi.ep >= 0)) { trApi = { ep: -1, at: TODAY }; console.log(WHO + 'Tracés GPS non fournis par l\u2019API Garmin : nouvel essai dans une semaine.'); }

  // forme : FC de repos, sommeil, VFC sur 60 jours (les 4 derniers jours sont toujours relus ;
  // les jours plus anciens une seule fois). Une erreur ici n'arrête pas la synchro.
  const want = [];
  for (let i = DAYS_WIN - 1; i >= 0; i--) want.push(addDays(TODAY, -i));
  const recent = new Set(want.slice(-4));
  // _c = 2 : jour lu avec stress, Body Battery et pas (les jours lus avant sont relus une fois)
  const todo = want.filter((d) => recent.has(d) || !days[d] || (days[d]._c || 0) < 2);
  const put = (d, o) => { days[d] = Object.assign(days[d] || {}, o); };
  try {
    for (const d of todo) {
      const s = await api('/usersummary-service/usersummary/daily', { calendarDate: d });
      if (s && (s.restingHeartRate || s.sleepingSeconds)) put(d, { rhr: num(s.restingHeartRate, 0), rhr7: num(s.lastSevenDaysAvgRestingHeartRate, 0), sleepS: num(s.sleepingSeconds, 0) });
      if (s) put(d, { stress: pos(s.averageStressLevel), bbHi: pos(s.bodyBatteryHighestValue), bbLo: pos(s.bodyBatteryLowestValue), steps: pos(s.totalSteps) });
      put(d, { _c: 2 }); // jour lu : il ne sera plus redemandé (sauf les 4 derniers jours)
    }
  } catch (e) { warn.push('FC de repos : ' + e.message); }
  const from = todo.length ? todo[0] : TODAY;
  const chunks = [];
  for (let a = from; a <= TODAY; a = addDays(a, 28)) { const b = addDays(a, 27); chunks.push([a, b < TODAY ? b : TODAY]); }
  try {
    for (const [a, b] of chunks) {
      const sl = await api('/sleep-service/sleep/dailySleepSummariesByDate', { startDate: a, endDate: b });
      for (const x of Array.isArray(sl) ? sl : []) {
        if (!x || !x.calendarDate || !x.sleepTimeSeconds) continue;
        const sc = x.sleepScores && x.sleepScores.overall && x.sleepScores.overall.value;
        put(x.calendarDate, { sleepS: num(x.sleepTimeSeconds, 0), sleepScore: num(sc, 0), deep: pos(x.deepSleepSeconds), light: pos(x.lightSleepSeconds), rem: pos(x.remSleepSeconds), awake: pos(x.awakeSleepSeconds) });
      }
    }
  } catch (e) { warn.push('Sommeil : ' + e.message); }
  try {
    for (const [a, b] of chunks) {
      const h = await api(`/hrv-service/hrv/daily/${a}/${b}`);
      const list = Array.isArray(h) ? h : (h && (h.hrvSummaries || h.hrvSummaryList)) || [];
      for (const x of list) if (x && x.calendarDate && x.lastNightAvg) put(x.calendarDate, { hrv: num(x.lastNightAvg, 0), hrvWeek: num(x.weeklyAvg, 0) });
    }
  } catch (e) { warn.push('VFC : ' + e.message); }
  const oldest = addDays(TODAY, -90);
  for (const d of Object.keys(days)) {
    if (d < oldest) { delete days[d]; continue; }
    for (const k of Object.keys(days[d])) if (days[d][k] === undefined) delete days[d][k];
  }

  const list = [...acts.values()].sort((a, b) => (a.s < b.s ? -1 : 1));
  const payload = { v: 1, updated: new Date().toISOString(), since, acts: list, days, warn, trApi };
  fs.mkdirSync(path.dirname(OUT), { recursive: true });
  fs.writeFileSync(OUT, JSON.stringify(await encryptObj(payload, PASS, salt)));
  // journaux publics : aucun chiffre, aucune date, aucun contenu
  console.log(WHO + 'Synchro terminée.');
  if (warn.length) console.log('::warning::' + WHO + 'Une partie des données de forme n\u2019a pas pu être lue (détail visible dans l\u2019app).');
}

main().catch((e) => fail(e.message || String(e)));
