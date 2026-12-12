// Radar Cripto — verificação de alertas com o browser fechado.
// Corre no GitHub Actions a cada 10 minutos. Lê os dados cifrados do gist de sincronização,
// consulta o mercado, aplica as mesmas regras do site e envia e-mails pelo EmailJS.
// Se houver um browser com o radar aberto (sinal "alive" recente), não faz nada.
import { webcrypto as crypto } from 'node:crypto';

const TOKEN = process.env.SYNC_TOKEN;
const EJS_PRIVATE = (process.env.EMAILJS_PRIVATE_KEY || '').trim().replace(/^['"]|['"]$/g, '');
const MODE = process.env.MODE || 'normal';
const DRY = process.env.DRY_RUN === '1' || MODE === 'teste';
const FORCE = MODE === 'teste' || MODE === 'email' || MODE === 'diagnostico';
const log = (...a) => console.log('[radar]', ...a);
if (!TOKEN) { log('Falta o segredo SYNC_TOKEN no repositório. Nada a fazer.'); process.exit(0); }

const GH = 'https://api.github.com', GFILE = 'radar-cripto.json', GDESC = 'radar-cripto-sync';
const BAPI = ['https://data-api.binance.vision', 'https://api.binance.com', 'https://api.binance.us'];
const NOW = Date.now();

/* ---------- GitHub gist + crypto (igual ao site) ---------- */
async function gh(path, opt = {}) {
  const r = await fetch(GH + path, { ...opt, headers: { Accept: 'application/vnd.github+json', Authorization: 'Bearer ' + TOKEN, 'User-Agent': 'radar-cripto', 'Content-Type': 'application/json' } });
  if (!r.ok) throw new Error(`GitHub ${r.status} em ${path}`);
  return r.json();
}
const b64 = u8 => Buffer.from(u8).toString('base64'), ub64 = t => new Uint8Array(Buffer.from(t, 'base64'));
let CK;
async function ckey() {
  if (CK) return CK;
  const m = await crypto.subtle.importKey('raw', new TextEncoder().encode(TOKEN), 'PBKDF2', false, ['deriveKey']);
  CK = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt: new TextEncoder().encode('radar-cripto-sync-v1'), iterations: 150000, hash: 'SHA-256' }, m, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  return CK;
}
async function decData(txt) { const o = JSON.parse(txt); const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: ub64(o.iv) }, await ckey(), ub64(o.ct)); return JSON.parse(new TextDecoder().decode(pt)); }
async function encData(d) { const iv = crypto.getRandomValues(new Uint8Array(12)); const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await ckey(), new TextEncoder().encode(JSON.stringify(d)))); return JSON.stringify({ v: 1, u: d._u, iv: b64(iv), ct: b64(ct) }); }

/* ---------- mercado ---------- */
let SRC = '';
async function bget(path) {
  let last;
  for (const b of BAPI) {
    try { const r = await fetch(b + path); if (r.ok) { SRC = SRC || b.replace('https://', ''); return await r.json(); } last = new Error('HTTP ' + r.status + ' ' + b); }
    catch (e) { last = e; }
  }
  throw last || new Error('sem resposta');
}
const COINS = [['bitcoin','BTC','Bitcoin'],['ethereum','ETH','Ethereum'],['solana','SOL','Solana'],['binancecoin','BNB','BNB'],['ripple','XRP','XRP'],['cardano','ADA','Cardano'],['dogecoin','DOGE','Dogecoin'],['chainlink','LINK','Chainlink'],['avalanche-2','AVAX','Avalanche'],['polkadot','DOT','Polkadot'],['tron','TRX','TRON'],['sui','SUI','Sui'],['litecoin','LTC','Litecoin'],['near','NEAR','NEAR']];
const CN = Object.fromEntries(COINS.map(c => [c[0], { sym: c[1], name: c[2] }]));
const sym = id => CN[id]?.sym || (id.startsWith('x-') ? id.slice(2).toUpperCase() : id.toUpperCase());
const bsym = id => sym(id) + 'USDT';
const PROF = { cons: { risk: .005, per: .2, tot: .5, min: 35, m: 2.5 }, mod: { risk: .01, per: .3, tot: .75, min: 20, m: 2 }, agr: { risk: .02, per: .4, tot: .9, min: 10, m: 1.6 } };
const HZ = { 1: { iv: '15m', lim: 96 }, 7: { iv: '1h', lim: 168 }, 30: { iv: '4h', lim: 180 }, 90: { iv: '12h', lim: 180 } };
const PMAX = { 7: 3, 30: 10, 90: 30 };

/* ---------- indicadores (iguais ao site) ---------- */
const emaS = (a, n) => { const k = 2 / (n + 1), o = [a[0]]; for (let i = 1; i < a.length; i++) o.push(a[i] * k + o[i - 1] * (1 - k)); return o; };
const smaSd = (a, n) => { const m = [], s = []; for (let i = 0; i < a.length; i++) { if (i < n - 1) { m.push(null); s.push(null); continue; } const w = a.slice(i - n + 1, i + 1), mu = w.reduce((x, y) => x + y, 0) / n; m.push(mu); s.push(Math.sqrt(w.reduce((x, y) => x + (y - mu) ** 2, 0) / n)); } return [m, s]; };
const rsiS = (a, n = 14) => { const o = Array(a.length).fill(null); let g = 0, l = 0; for (let i = 1; i <= n && i < a.length; i++) { const d = a[i] - a[i - 1]; if (d > 0) g += d; else l -= d; } g /= n; l /= n; if (a.length > n) o[n] = l === 0 ? 100 : 100 - 100 / (1 + g / l); for (let i = n + 1; i < a.length; i++) { const d = a[i] - a[i - 1]; g = (g * (n - 1) + Math.max(d, 0)) / n; l = (l * (n - 1) + Math.max(-d, 0)) / n; o[i] = l === 0 ? 100 : 100 - 100 / (1 + g / l); } return o; };
const clamp = (x, a, b) => Math.max(a, Math.min(b, x));
const label = s => s >= 50 ? ['Compra forte', 'up'] : s >= 20 ? ['Compra', 'up'] : s > -20 ? ['Neutro', 'mid'] : s > -50 ? ['Fraco', 'dn'] : ['Venda', 'dn'];
let regime = { k: 'side', v: 0 };
function analyzeSr(id, sr) {
  if (!sr || sr.c.length < 60) return null;
  const p = sr.c, n = p.length - 1, cur = p[n];
  const e20 = emaS(p, 20), e50 = emaS(p, 50), e12 = emaS(p, 12), e26 = emaS(p, 26);
  const macd = e12.map((v, i) => v - e26[i]), sig = emaS(macd, 9), hist = macd.map((v, i) => v - sig[i]);
  const rs = rsiS(p), r = rs[n], [bm, bs] = smaSd(p, 20); const up = bm.map((m, i) => m == null ? null : m + 2 * bs[i]), lo = bm.map((m, i) => m == null ? null : m - 2 * bs[i]);
  let atr = 0; for (let i = n - 13; i <= n; i++) atr += Math.max(sr.h[i] - sr.l[i], Math.abs(sr.h[i] - p[i - 1]), Math.abs(sr.l[i] - p[i - 1])); atr /= 14;
  const pb = (cur - lo[n]) / ((up[n] - lo[n]) || 1), roc = cur / p[n - 10] - 1;
  const sup = Math.min(...sr.l.slice(n - 30));
  const trend = (cur > e50[n] ? .5 : -.5) + (e20[n] > e50[n] ? .5 : -.5);
  const hs = hist[n] - hist[n - 3]; const mom = hist[n] > 0 ? (hs > 0 ? 1 : .4) : (hs < 0 ? -1 : -.4);
  const rsc = trend > 0 ? (r < 40 ? 1 : r < 60 ? .5 : r < 70 ? .2 : r < 80 ? -.3 : -1) : (r < 30 ? .6 : r < 45 ? .2 : r < 60 ? 0 : r < 70 ? -.4 : -1);
  const bbs = trend > 0 ? clamp(1 - pb, -.5, .5) : clamp(1 - 2 * pb, -1, 1), rcs = clamp(roc / .1, -1, 1);
  const ctx = id === 'bitcoin' ? trend : regime.v;
  const score = clamp(Math.round(30 * trend + 20 * mom + 10 * rcs + 20 * rsc + 10 * bbs + 10 * ctx), -100, 100);
  return { id, p, cur, e20, e50, r, atr, sup, score, trend, hot: r > 65 || pb > .9 };
}

/* ---------- formatação ---------- */
let S, ST, POS, FX = 1.08;
const toCur = u => S.cur === 'EUR' ? u / FX : u;
const dg = v => { const a = Math.abs(v); return a >= 1000 ? 0 : a >= 10 ? 2 : a >= 1 ? 3 : a >= .01 ? 4 : Math.min(10, Math.ceil(-Math.log10(a || 1e-10)) + 3); };
const nf = d => new Intl.NumberFormat('pt-PT', { style: 'currency', currency: S.cur || 'EUR', minimumFractionDigits: d, maximumFractionDigits: d });
const money = u => nf(Math.abs(toCur(u)) >= 100 ? 0 : 2).format(toCur(u));
const price = u => nf(dg(toCur(u))).format(toCur(u));
const pct = (x, d = 2) => (x > 0 ? '+' : '') + x.toLocaleString('pt-PT', { minimumFractionDigits: d, maximumFractionDigits: d }) + ' %';
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const tz = () => S.tz || 'Europe/Lisbon';
const todayTZ = () => new Intl.DateTimeFormat('en-CA', { timeZone: tz(), year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date(NOW));
const hmTZ = () => new Intl.DateTimeFormat('en-GB', { timeZone: tz(), hour: '2-digit', minute: '2-digit', hour12: false }).format(new Date(NOW));
const regimeName = () => ({ up: 'mercado em alta', side: 'mercado lateral', down: 'mercado em queda' })[regime.k];

async function main() {
  /* 1. dados */
  const list = await gh('/gists?per_page=100');
  const g0 = list.find(x => x.description === GDESC && x.files && x.files[GFILE]);
  if (!g0) { log('Ainda não há dados sincronizados (liga a sincronização no site).'); return; }
  const g = await gh('/gists/' + g0.id);
  const f = g.files[GFILE];
  let txt = f.content;
  if (f.truncated) txt = await (await fetch(f.raw_url, { headers: { Authorization: 'Bearer ' + TOKEN } })).text();
  const data = await decData(txt);
  S = data.S || {}; ST = data.ST || {}; POS = data.POS || [];
  S.cur = S.cur || 'EUR'; S.coins = S.coins || ['bitcoin']; S.rules = S.rules || []; ST.sent = ST.sent || {}; ST.log = ST.log || []; ST.last = ST.last || {};
  (S.custom || []).forEach(sy => { const id = 'x-' + String(sy).toLowerCase(); if (!CN[id]) CN[id] = { sym: String(sy).toUpperCase(), name: String(sy).toUpperCase() }; });

  if (!FORCE && ST.alive && NOW - ST.alive < 12 * 60e3) { log('Há um browser com o radar aberto: os alertas são tratados por ele.'); return; }

  /* 2. mercado */
  const ids = [...new Set([...S.coins, ...POS.map(p => p.coin), ...S.rules.filter(r => !r.fired).map(r => r.coin), ...((ST.sim?.pos) || []).map(p => p.coin), 'bitcoin'])];
  const MK = {};
  const tick = await bget('/api/v3/ticker/24hr?symbols=' + encodeURIComponent(JSON.stringify(ids.map(bsym).filter((v, i, a) => a.indexOf(v) === i)))).catch(async () => {
    // alguns servidores não aceitam símbolos inexistentes: pede um a um
    const out = []; for (const id of ids) { try { out.push(await bget('/api/v3/ticker/24hr?symbol=' + bsym(id))); } catch (e) { } } return out;
  });
  const BS = Object.fromEntries(ids.map(id => [bsym(id), id]));
  tick.forEach(t => { const id = BS[t.symbol]; if (id) MK[id] = { c: +t.lastPrice, pct: +t.priceChangePercent }; });
  try { const e = await bget('/api/v3/ticker/price?symbol=EURUSDT'); const v = +e.price; if (v > .5 && v < 2) FX = v; } catch (e) { FX = S.fx || 1.08; }
  log(`Fonte de preços: ${SRC}. Moedas com preço: ${Object.keys(MK).length}/${ids.length}.`);
  if (!Object.keys(MK).length) { log('Sem preços disponíveis. Termina sem alterar nada.'); return; }

  const hz = String(S.horizon || '30'), H = HZ[hz] || HZ[30];
  const series = async id => { try { const a = await bget(`/api/v3/klines?symbol=${bsym(id)}&interval=${H.iv}&limit=${H.lim}`); const sr = { t: a.map(x => x[0]), o: a.map(x => +x[1]), h: a.map(x => +x[2]), l: a.map(x => +x[3]), c: a.map(x => +x[4]) }; const n = sr.c.length - 1; if (MK[id]) { sr.c[n] = MK[id].c; sr.h[n] = Math.max(sr.h[n], MK[id].c); sr.l[n] = Math.min(sr.l[n], MK[id].c); } return sr; } catch (e) { return null; } };
  const A = {};
  const ab = analyzeSr('bitcoin', await series('bitcoin'));
  if (ab) { const t = ab.trend; regime = { k: t > .4 ? 'up' : t < -.4 ? 'down' : 'side', v: t }; }
  for (const id of S.coins) { if (id === 'bitcoin') { if (ab) A[id] = analyzeSr(id, await series(id)); } else { const a = analyzeSr(id, await series(id)); if (a) A[id] = a; } }

  /* 3. plano (igual ao site) */
  const P = PROF[S.profile] || PROF.mod, cap = (S.cur === 'EUR' ? (S.capital || 0) * FX : (S.capital || 0)), thr = P.min + (regime.k === 'down' ? 15 : 0);
  const by = {}; let held = 0; POS.forEach(p => { const c = p.entry * p.qty; by[p.coin] = (by[p.coin] || 0) + c; held += c; });
  const avail = Math.max(0, cap - held);
  const rows = S.coins.map(id => A[id]).filter(Boolean).map(a => {
    const entryNow = !a.hot, entry = entryNow ? a.cur : Math.max(a.e20[a.e20.length - 1], a.cur - a.atr);
    let stop = Math.min(entry - P.m * a.atr, a.sup * .995); stop = clamp(stop, entry * .75, entry * .985);
    const R = entry - stop, t1 = entry + 1.5 * R, t2 = entry + 3 * R, ok = a.score >= thr, hd = by[a.id] || 0; let val = 0;
    if (ok) { const units = cap * P.risk * (a.score >= 50 ? 1 : .7) / R; val = Math.min(units * entry, Math.max(0, cap * P.per - hd)); }
    return { ...a, entry, entryNow, stop, t1, t2, ok, val, held: hd, lab: label(a.score) };
  }).sort((x, y) => y.score - x.score);
  const tot = rows.reduce((s, r) => s + r.val, 0), max = Math.max(0, Math.min(avail, cap * P.tot - held)); if (tot > max) { const f2 = tot ? max / tot : 0; rows.forEach(r => r.val *= f2); }
  rows.forEach(r => { r.buy = r.ok && r.val > .01; r.act = r.ok ? (r.buy ? (r.held ? 'Reforçar' : (r.entryNow ? 'Comprar agora' : 'Ordem com limite')) : (r.held ? 'Manter posição' : 'Sem capital disponível')) : r.score > -20 ? (r.held ? 'Manter posição' : 'Aguardar') : r.score > -50 ? 'Reduzir' : 'Evitar / vender'; });

  if (MODE === 'diagnostico') {
    const e = S.ejs || {}, ago = t => t ? Math.round((NOW - t) / 60e3) + ' min' : 'nunca';
    log('Definições: e-mail', S.email ? 'definido' : 'EM FALTA', '| EmailJS', e.service && e.template && e.key ? 'ligado' : 'EM FALTA', '| alertas automáticos por e-mail', S.alertsOn ? 'LIGADO' : 'DESLIGADO', '| mudança de sinal', S.aSig !== false ? 'ligado' : 'desligado', '| posições', S.aPos !== false ? 'ligado' : 'desligado', '| movimento 24h', S.aMove !== false ? `ligado (${S.move || 8} %)` : 'desligado', '| resumo diário', S.daily && S.daily.on ? `ligado às ${S.daily.time}` : 'desligado');
    log('Perfil', S.profile, '| horizonte', S.horizon, '| moedas', S.coins.map(sym).join(','), '| browser ativo há', ago(ST.alive), '| última verificação automática há', ago(ST.wlast));
    rows.forEach(r => log(`Sinal ${sym(r.id)}: agora ${r.lab[0]} (${r.score}) · último registado ${ST.last[r.id] || '—'}${ST.wpend && ST.wpend[r.id] ? ' · a confirmar ' + ST.wpend[r.id].l : ''}`));
    const sig = (ST.log || []).filter(l => /sinal passou/.test(l.m)), mails = (ST.log || []).filter(l => /E-mail de alerta enviado/.test(l.m)), fails = (ST.log || []).filter(l => /Falha ao enviar/.test(l.m));
    log(`Histórico: ${(ST.log || []).length} registos · mudanças de sinal ${sig.length} (última há ${ago(sig[0]?.t)}) · e-mails de alerta enviados ${mails.length} (último há ${ago(mails[0]?.t)}) · falhas de envio ${fails.length}`);
    return;
  }
  if (MODE === 'email') {
    const e = S.ejs || {};
    if (!S.email || !e.service || !e.template || !e.key) { log('E-mail não configurado no site.'); return; }
    const items = ['Teste da verificação automática do Radar Cripto (a correr no GitHub, sem browser).', `Fonte de preços: ${SRC}.`, ...rows.slice(0, 6).map(r => `${sym(r.id)}: ${price(r.cur)} · ${r.lab[0]} (${r.score > 0 ? '+' : ''}${r.score}) · ${r.act}`)];
    const body = { service_id: String(e.service).trim(), template_id: String(e.template).trim(), user_id: String(e.key).trim(), template_params: { to_email: S.email, email: S.email, user_email: S.email, to: S.email, recipient: S.email, reply_to: S.email, subject: 'Radar Cripto: teste da verificação automática', message: items.join('\n\n'), html: '<div style="font-family:Arial,sans-serif"><h2>Radar Cripto</h2><ul>' + items.map(i => '<li>' + esc(i) + '</li>').join('') + '</ul></div>' } };
    if (EJS_PRIVATE) body.accessToken = EJS_PRIVATE;
    const r = await fetch('https://api.emailjs.com/api/v1.0/email/send', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    log('EmailJS respondeu:', r.status, (await r.text()).slice(0, 200), EJS_PRIVATE ? `(chave privada com ${EJS_PRIVATE.length} caracteres, começa por ${EJS_PRIVATE.slice(0, 2)}…)` : '(sem chave privada)', `· chave pública com ${String(e.key).trim().length} caracteres`);
    return;
  }
  /* 4. alertas */
  const ev = []; let changed = false;
  const mark = k => { ST.sent[k] = NOW; changed = true; }, seen = k => ST.sent[k];
  ST.wpend = ST.wpend || {};
  rows.forEach(r => {
    const prev = ST.last[r.id];
    if (prev !== r.lab[0]) {
      if (!prev) { ST.last[r.id] = r.lab[0]; changed = true; }
      else {
        const pd = ST.wpend[r.id];
        if (pd && pd.l === r.lab[0] && NOW - pd.t >= 4 * 60e3) {
          delete ST.wpend[r.id]; ST.last[r.id] = r.lab[0]; changed = true;
          const act = ['Compra', 'Compra forte', 'Venda'].includes(r.lab[0]), ck = 'sig:' + r.id, cool = ST.sent[ck] && NOW - ST.sent[ck] < 2 * 36e5;
          const txt = `${sym(r.id)}: sinal passou de ${prev} para ${r.lab[0]} (${r.score > 0 ? '+' : ''}${r.score}) a ${price(r.cur)}.`;
          if (S.aSig !== false && act && !cool) { mark(ck); ev.push(`${txt} Ação: ${r.act}${r.buy ? `, entrada ${price(r.entry)}, stop ${price(r.stop)}, alvos ${price(r.t1)} / ${price(r.t2)}, investir ${money(r.val)}` : ''}.`); }
          else if (S.aSig !== false && r.lab[1] !== 'mid') ST.log.unshift({ t: NOW, m: txt + ' (verificação automática)' });
        } else if (!pd || pd.l !== r.lab[0]) { ST.wpend[r.id] = { l: r.lab[0], t: NOW }; changed = true; }
      }
    } else if (ST.wpend[r.id]) { delete ST.wpend[r.id]; changed = true; }
  });
  if (S.aMove !== false) ids.forEach(id => { const m = MK[id]; if (!m || !S.coins.includes(id)) return; if (Math.abs(m.pct) >= (S.move || 8)) { const k = `mv:${id}:${todayTZ()}:${m.pct > 0 ? 1 : 0}`; if (!seen(k)) { mark(k); ev.push(`${sym(id)} ${m.pct > 0 ? 'subiu' : 'caiu'} ${pct(m.pct)} nas últimas 24 h (preço ${price(m.c)}).`); } } });
  if (S.aPos !== false) POS.forEach(p => {
    const c = MK[p.coin]?.c; if (c == null) return; let k = null, act = '';
    if (c <= p.stop) { k = 'stop'; act = 'Stop atingido: vender'; }
    else if (c >= p.t2) { k = 't2'; act = 'Alvo 2: realizar lucro'; }
    else if (c >= p.t1 && !p.half) { k = 't1'; act = 'Alvo 1: vender 50 %, stop na entrada'; }
    if (k) { const key = `pos:${p.id}:${k}`; if (!seen(key)) { mark(key); ev.push(`Posição ${sym(p.coin)} (entrada ${price(p.entry)}): ${act}, preço atual ${price(c)}.`); } }
  });
  S.rules.forEach(r => { const c = MK[r.coin]?.c; if (r.fired || c == null) return; if (r.op === 'above' ? c >= r.price : c <= r.price) { r.fired = true; changed = true; ev.push(`${sym(r.coin)} ${r.op === 'above' ? 'subiu acima de' : 'desceu abaixo de'} ${price(r.price)} (agora ${price(c)}).`); } });
  Object.keys(ST.sent).forEach(k => { if (NOW - ST.sent[k] > 30 * 864e5) { delete ST.sent[k]; changed = true; } });

  /* 5. simulador (preço atual + velas de 15 min desde a última verificação) */
  if (ST.sim && ST.sim.pos && ST.sim.pos.length) {
    const FEE = .001, sm = ST.sim; const since = ST.wlast || NOW - 15 * 60e3; let simCh = false;
    const close = (ps, pr, reason, frac) => { const q = ps.qty * (frac || 1), v = q * pr * (1 - FEE); sm.bal += v; ps.got += v; ps.qty -= q; if (ps.qty <= 1e-12) { sm.pos = sm.pos.filter(x => x !== ps); sm.hist.unshift({ coin: ps.coin, t: ps.t, te: NOW, entry: ps.entry, exit: pr, pnl: ps.got - ps.cost, pct: (ps.got / ps.cost - 1) * 100, reason }); sm.hist = sm.hist.slice(0, 100); } simCh = true; };
    for (const ps of [...sm.pos]) {
      let bars = []; try { const a = await bget(`/api/v3/klines?symbol=${bsym(ps.coin)}&interval=15m&limit=96`); bars = a.filter(x => x[0] + 9e5 > Math.max(since, ps.t)).map(x => ({ h: +x[2], l: +x[3] })); } catch (e) { }
      if (MK[ps.coin]) bars.push({ h: MK[ps.coin].c, l: MK[ps.coin].c });
      for (const b of bars) {
        if (!sm.pos.includes(ps)) break;
        if (ps.pend) { if (b.l <= ps.entry) { ps.pend = false; ps.t = NOW; simCh = true; } else continue; }
        if (b.l <= ps.stop) { close(ps, ps.stop, ps.half ? 'Stop na entrada após alvo 1' : 'Stop-loss'); continue; }
        if (!ps.half && b.h >= ps.t1) { ps.half = true; close(ps, ps.t1, 'Alvo 1', .5); ps.stop = ps.entry; }
        if (sm.pos.includes(ps) && b.h >= ps.t2) close(ps, ps.t2, 'Alvo 2');
      }
    }
    if (simCh) { sm.u = NOW; changed = true; }
  }

  /* 6. e-mails */
  const mailHtml = items => `<div style="font-family:Arial,sans-serif;color:#111827;max-width:640px"><div style="background:#0a0d12;color:#e8ebf1;padding:14px 18px;border-radius:8px 8px 0 0;font-weight:bold;font-size:16px">Radar Cripto</div><div style="border:1px solid #e5e7eb;border-top:0;padding:16px 18px;border-radius:0 0 8px 8px"><p style="color:#6b7280;margin:0 0 12px">${esc(new Date(NOW).toLocaleString('pt-PT', { timeZone: tz() }))} · ${esc(regimeName())} · verificação automática (browser fechado)</p><ul style="padding-left:18px">${items.map(i => `<li style="margin:6px 0">${esc(i)}</li>`).join('')}</ul><table style="border-collapse:collapse;width:100%;font-size:14px">${rows.map(r => `<tr><td style="padding:6px 10px;border-bottom:1px solid #e5e7eb"><b>${esc(sym(r.id))}</b></td><td style="padding:6px 10px;border-bottom:1px solid #e5e7eb;text-align:right">${esc(price(r.cur))}</td><td style="padding:6px 10px;border-bottom:1px solid #e5e7eb">${esc(r.lab[0])} (${r.score})</td><td style="padding:6px 10px;border-bottom:1px solid #e5e7eb">${esc(r.act)}</td><td style="padding:6px 10px;border-bottom:1px solid #e5e7eb;text-align:right">${r.buy ? esc(money(r.val)) : '—'}</td></tr>`).join('')}</table><p style="color:#9ca3af;font-size:12px;margin-top:16px">Análise técnica automática, não é aconselhamento financeiro.</p></div></div>`;
  async function mail(subject, items) {
    const e = S.ejs || {}; if (!S.email || !e.service || !e.template || !e.key) { log('E-mail não configurado no site; alerta só registado no histórico.'); return false; }
    if (DRY) { log('DRY_RUN — e-mail não enviado:', subject, items); return true; }
    const body = { service_id: String(e.service).trim(), template_id: String(e.template).trim(), user_id: String(e.key).trim(), template_params: { to_email: S.email, email: S.email, user_email: S.email, to: S.email, recipient: S.email, reply_to: S.email, subject, message: items.join('\n\n'), html: mailHtml(items) } };
    if (EJS_PRIVATE) body.accessToken = EJS_PRIVATE;
    const r = await fetch('https://api.emailjs.com/api/v1.0/email/send', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    const t = await r.text(); if (!r.ok) { log('EmailJS recusou:', r.status, t); ST.log.unshift({ t: NOW, m: `Falha ao enviar e-mail automático: ${t.slice(0, 120)}` }); return false; }
    return true;
  }
  if (ev.length) {
    ev.forEach(m => ST.log.unshift({ t: NOW, m: m + ' (verificação automática)' })); changed = true;
    if (S.alertsOn) { const ok = await mail(`Radar Cripto: ${ev.length} alerta${ev.length > 1 ? 's' : ''}`, ev); if (ok) ST.log.unshift({ t: NOW, m: 'E-mail de alerta enviado (verificação automática).' }); }
  }
  const d = S.daily;
  if (d && d.on && hmTZ() >= (d.time || '08:00') && ST.dailyDate !== todayTZ()) {
    const it = [`Resumo de ${new Date(NOW).toLocaleDateString('pt-PT', { timeZone: tz() })}: ${regimeName()}.`, `Capital ${money(cap)}: ${money(held)} já investidos, ${money(avail)} disponíveis.`];
    const ok2 = rows.filter(r => r.buy); it.push(ok2.length ? `Entradas válidas: ${ok2.map(r => `${sym(r.id)} (${r.act.toLowerCase()}, entrada ${price(r.entry)}, stop ${price(r.stop)}, investir ${money(r.val)})`).join('; ')}.` : 'Sem entradas válidas: manter o capital em reserva.');
    POS.forEach(p => { const c = MK[p.coin]?.c; if (c != null) it.push(`Posição ${sym(p.coin)}: ${pct((c / p.entry - 1) * 100)}.`); });
    if ((ST.closed || []).length) { const r = ST.closed.reduce((s, h) => s + h.pnl, 0); it.push(`Ganho realizado com vendas: ${r >= 0 ? '+' : '−'}${money(Math.abs(r))}.`); }
    if (await mail(`Radar Cripto: resumo de ${new Date(NOW).toLocaleDateString('pt-PT', { timeZone: tz() })}`, it)) { ST.dailyDate = todayTZ(); changed = true; ST.log.unshift({ t: NOW, m: 'Resumo diário enviado (verificação automática).' }); }
  }
  ST.log = ST.log.slice(0, 40);

  /* 7. gravar */
  ST.wlast = NOW; ST.wsrc = SRC.replace('data-api.binance.vision', 'Binance').replace('api.binance.com', 'Binance').replace('api.binance.us', 'Binance.US');
  const lastSave = ST.wsave || 0;
  if (changed || NOW - lastSave > 60 * 60e3) {
    ST.wsave = NOW; data.S = S; data.ST = ST; data.POS = POS; data._u = NOW;
    if (DRY) { log('DRY_RUN — dados não gravados.'); return; }
    await gh('/gists/' + g0.id, { method: 'PATCH', body: JSON.stringify({ files: { [GFILE]: { content: await encData(data) } } }) });
    log(`Dados gravados. Alertas: ${ev.length}.`);
  } else log('Sem alterações.');
}
main().catch(e => { console.error('[radar] Erro:', e.message); process.exit(1); });
