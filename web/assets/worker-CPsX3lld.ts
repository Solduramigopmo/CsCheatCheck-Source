/* ============================================================================
   ПАУК: ПОТОК РИСОВАНИЯ (Worker). Главный поток отдаёт ему холсты
   (transferControlToOffscreen) и говорит, где что делать; рисует только он.

   Сцены: холст на паутину (веер, место паука у концов радиусов и в углу,
   поле для полёта добычи) или на спуск с приветствием. Паук рисуется в той
   сцене, где работает, поэтому нить и бородавки берутся из одной позы.
   Спрайт: холст 28 px, его двигает по окну WAAPI главного потока
   (композитор), здесь в нём рисуются курс и шаг лап.

   Кадры только пока что-то движется (requestAnimationFrame этого потока);
   в покое ни одного кадра: ожидание следующей привычки или добычи это
   таймер. Часы потока стоят на паузе (окно без внимания, скрытое окно,
   ввод) и идут с долей скорости темы. Для проверки часы можно вести
   вручную (debug: кадр по шагу часов).
   ========================================================================= */
import { type Pose, type SceneSpec, type ToWorker, type WalkSamples, buildFan, clamp, rng } from './model';
import type { MPose } from './motion';
import {
  type FreeMask, type Habit, type Plan, type WebSt, planEat, planHabit, planHome, planPrey, planRepair, planWeave, restPose, webState,
} from './acts';
import { feetOf, spider } from './draw';
import { paintScene, tap } from './paint';
import { Motion } from './motion';

type Scope = {
  postMessage(m: unknown): void;
  onmessage: ((e: MessageEvent<ToWorker>) => void) | null;
  requestAnimationFrame?: (cb: (t: number) => void) => number;
  setTimeout(cb: () => void, ms: number): number;
  clearTimeout(id: number): void;
};
const W = self as unknown as Scope;

interface Rest { token: number; habitAt: number; preyAt: number; repairAt: number; last: string; wake: boolean; kinds: string[] }

interface Scene {
  id: number;
  spec: SceneSpec;
  cv: OffscreenCanvas;
  ctx: OffscreenCanvasRenderingContext2D;
  web: WebSt | null;
  mask: FreeMask | null;
  plan: (Plan & { ended?: boolean }) | null;
  token: number;
  rest: Rest | null;
  dirty: boolean;
  marks: { t: number; what: string; sent: boolean }[];
}

let dpr = 1;
let scale = 1;
let sprite: { cv: OffscreenCanvas; ctx: OffscreenCanvasRenderingContext2D; size: number } | null = null;
const scenes = new Map<number, Scene>();
let rf = rng(((Date.now() >>> 4) & 0xffff) + 7);
const R = () => rf();

/* --- часы ------------------------------------------------------------------ */
let acc = 0;
let base = performance.now();
let paused = false;
let manual: number | null = null;
const now = () => (manual !== null ? manual : paused ? acc : acc + (performance.now() - base) * scale);
let lastInput = -1e9;

/* --- паук ------------------------------------------------------------------ */
/** Сцена, где паук нарисован (или null), и его поза там без плана. */
let inScene: number | null = null;
let still: Pose = { x: -100, y: -100, th: 0 };
/** Спрайт: нарисован ли паук, поза без хода, ход. */
let inSprite = false;
let spriteStill: Pose = { x: 0, y: 0, th: 0 };
let walk: { s: WalkSamples; t0: number; end: number; token: number; sent: boolean } | null = null;

const post = (m: unknown) => W.postMessage(m);

/* --- запись движения для проверки ------------------------------------------
   Только в предпросмотре с явным флагом (init.debug) и только после команды
   tap: в обычной работе recOn ложно, щуп paint.ts выключен, строк нет. */
let canRec = false;
let recOn = false;
type RecRow = { t: number; at: 'scene' | 'sprite'; id: number; info: string; x: number; y: number; th: number; px: number; py: number; pth: number; live: boolean; sx: number; sy: number; kind: string; prey: typeof tap.prey };
let recRows: RecRow[] = [];
function recScene(sc: Scene, t: number) {
  if (!tap.drawn && !tap.prey.length) return;
  recRows.push({ t, at: 'scene', id: sc.id, info: sc.plan ? sc.plan.info : 'still', x: tap.drawn ? tap.x : NaN, y: tap.drawn ? tap.y : NaN, th: tap.th, px: tap.px, py: tap.py, pth: tap.pth, live: tap.live, sx: tap.sx, sy: tap.sy, kind: tap.kind, prey: tap.prey });
}

/* --- кадры ----------------------------------------------------------------- */
let raf = 0;
let timer = 0;
const stats = { frames: 0, work: [] as number[] };

function kick() {
  if (raf || paused || manual !== null) return;
  if (timer) { W.clearTimeout(timer); timer = 0; }
  const rq = W.requestAnimationFrame ? W.requestAnimationFrame.bind(W) : (cb: (t: number) => void) => W.setTimeout(() => cb(performance.now()), 16);
  raf = rq(() => { raf = 0; frame(); });
}

const planLive = (sc: Scene, t: number) => !!sc.plan && t <= (sc.plan.tail ?? sc.plan.t1) + 20;

function busy(t: number): boolean {
  if (walk && t <= walk.end + 40) return true;
  for (const sc of scenes.values()) if (sc.dirty || planLive(sc, t)) return true;
  return false;
}

function drawScene(sc: Scene, t: number) {
  paintScene(sc.ctx, sc.cv.width, sc.cv.height, { box: sc.spec.box, dpr, web: sc.web, plan: sc.plan, spider: inScene === sc.id, still, t });
  sc.dirty = false;
  if (recOn) recScene(sc, t);
}

function drawSprite(t: number) {
  const sp = sprite!;
  const ctx = sp.ctx;
  ctx.setTransform(1, 0, 0, 1, 0, 0);
  ctx.clearRect(0, 0, sp.cv.width, sp.cv.height);
  if (!inSprite) return;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  const c = sp.size / 2;
  let p: MPose;
  if (walk) {
    const s = walk.s;
    const n = s.x.length;
    const f = clamp((t - walk.t0) / s.dt, 0, n - 1);
    const i = Math.floor(f), j = Math.min(n - 1, i + 1), u = f - i;
    const th = s.th[i] + (s.th[j] - s.th[i]) * u;
    const dx = s.x[j] - s.x[i], dy = s.y[j] - s.y[i];
    const v = (Math.hypot(dx, dy) / s.dt) * 1000;
    p = { x: c, y: c, th, ph: s.ph[i] + (s.ph[j] - s.ph[i]) * u, w: s.w[i] + (s.w[j] - s.w[i]) * u, v, va: v > 2 ? Math.atan2(dy, dx) : th };
    if (recOn) {
      const wx = s.x[i] + dx * u, wy = s.y[i] + dy * u;
      recRows.push({ t, at: 'sprite', id: -1, info: 'walk', x: wx, y: wy, th, px: wx, py: wy, pth: th, live: false, sx: 0, sy: 0, kind: '', prey: [] });
    }
  } else p = { x: c, y: c, th: spriteStill.th, ph: 0, w: 0, v: 0, va: spriteStill.th };
  spider(ctx, p, feetOf(p), {});
}

function frame() {
  const t0 = performance.now();
  const t = now();
  for (const sc of scenes.values()) if (sc.dirty || planLive(sc, t)) drawScene(sc, t);
  if (sprite && (inSprite || walk)) drawSprite(t);
  settle(t);
  stats.frames++;
  if (stats.work.length < 6000) stats.work.push(Math.round((performance.now() - t0) * 1000) / 1000);
  if (busy(now())) kick();
  else arm();
}

/** Конец планов, отметки спуска, следующее событие отдыха. */
function settle(t: number) {
  if (walk && !walk.sent && t >= walk.end) { walk.sent = true; post({ type: 'done', token: walk.token, pose: null }); }
  for (const sc of scenes.values()) {
    for (const mk of sc.marks) if (!mk.sent && t >= mk.t) { mk.sent = true; post({ type: 'mark', token: sc.token, what: mk.what }); }
    const p = sc.plan;
    if (!p || t < p.t1) continue;
    if (!p.ended) {
      p.ended = true;
      if (inScene === sc.id) still = { ...p.motion.pose(p.t1) };
      if (sc.rest) sc.rest.last = p.info.split(':')[0];
      else if (sc.token >= 0) { const tk = sc.token; sc.token = -1; post({ type: 'done', token: tk, pose: still, info: p.info }); }
    }
    if (t >= (p.tail ?? p.t1)) {
      sc.plan = null;
      sc.dirty = true;
      if (sc.rest) {
        if (sc.rest.wake) { const tk = sc.rest.token; sc.rest = null; post({ type: 'done', token: tk, pose: still }); }
        else planNext(sc, t);
      }
    }
  }
}

/** Ожидание без кадров: таймер до ближайшего события отдыха. */
function arm() {
  if (timer) { W.clearTimeout(timer); timer = 0; }
  if (paused || manual !== null) return;
  let due = Infinity;
  for (const sc of scenes.values()) if (sc.rest && !sc.plan) due = Math.min(due, sc.rest.habitAt, sc.rest.preyAt, sc.rest.repairAt);
  if (due === Infinity) return;
  const ms = Math.max(0, (due - now()) / scale);
  timer = W.setTimeout(() => {
    timer = 0;
    tick(now());
    if (busy(now())) kick(); else arm();
  }, Math.min(ms + 5, 2 ** 31 - 1));
}

function tick(t: number) {
  for (const sc of scenes.values()) if (sc.rest && !sc.plan && Math.min(sc.rest.habitAt, sc.rest.preyAt, sc.rest.repairAt) <= t + 1) startEpisode(sc, t);
}

/* --- отдых: привычки, добыча, починка --------------------------------------- */
const HABITS: [Habit | 'none', number][] = [['none', 25], ['groom', 18], ['pluck', 16], ['posture', 14], ['glint', 8], ['tighten', 7], ['drag', 6], ['breath', 6]];

/**
 * До следующей добычи, ms (12 октября: мух больше, в среднем гость раз в 25..45 s отдыха). Разброс
 * 13..57 s со сдвигом к коротким: ритма, который глаз мог бы выучить, нет.
 */
const preyGap = () => 13000 + 44000 * Math.pow(R(), 1.3);

function planNext(sc: Scene, t: number) {
  const r = sc.rest!;
  if (r.habitAt <= t) r.habitAt = t + 18000 + R() * 42000;
  if (r.preyAt <= t) r.preyAt = t + preyGap();
  if (sc.web && sc.web.tears.length && r.repairAt === Infinity) r.repairAt = t + 10000 + R() * 30000;
}

function startEpisode(sc: Scene, t: number) {
  const r = sc.rest!;
  const web = sc.web!;
  // Не раньше чем через 2.5 s после ввода: окно в работе, паук замер.
  if (t - lastInput < 2500) { r.habitAt = Math.max(r.habitAt, t + 3000); r.preyAt = Math.max(r.preyAt, t + 3000); r.repairAt = Math.max(r.repairAt, t + 3000); return; }
  const rest = restPose(web.fan);
  let plan: Plan | null = null;
  if (r.repairAt <= t && web.tears.length) { plan = planRepair(web, rest, t, R); r.repairAt = web.tears.length ? t + 8000 + R() * 20000 : Infinity; }
  else if (r.preyAt <= t && sc.mask && t >= web.fedUntil) { plan = choosePrey(sc, t, rest); r.preyAt = t + preyGap(); }
  else if (r.habitAt <= t) { plan = chooseHabit(sc, t, rest); r.habitAt = t + 18000 + R() * 42000; }
  if (r.preyAt <= t) r.preyAt = t + 20000;
  if (r.repairAt <= t && !web.tears.length) r.repairAt = Infinity;
  if (plan) { sc.plan = plan; sc.dirty = true; }
}

function choosePrey(sc: Scene, t: number, rest: Pose): Plan | null {
  const r = sc.rest!;
  const kinds: ['fly' | 'gnat' | 'moth', number][] = [['fly', 45], ['gnat', 30], ['moth', 25]];
  const last2 = r.kinds.slice(-2);
  const pool = kinds.filter(([k]) => !(last2.length === 2 && last2[0] === k && last2[1] === k));
  const total = pool.reduce((s, [, w]) => s + w, 0);
  let x = R() * total;
  let kind = pool[0][0];
  for (const [k, w] of pool) { if (x < w) { kind = k; break; } x -= w; }
  const plan = planPrey(sc.web!, kind, rest, t, R, sc.mask!);
  if (plan) r.kinds.push(kind);
  return plan;
}

function chooseHabit(sc: Scene, t: number, rest: Pose): Plan | null {
  const r = sc.rest!;
  const pool = HABITS.filter(([k]) => k !== r.last);
  const total = pool.reduce((s, [, w]) => s + w, 0);
  let x = R() * total;
  let kind: Habit | 'none' = 'none';
  for (const [k, w] of pool) { if (x < w) { kind = k; break; } x -= w; }
  r.last = kind;
  if (kind === 'none') return null;
  return planHabit(sc.web!, kind, rest, t, R, sc.spec.below);
}

/* --- спуск на нити с приветствием ------------------------------------------- */
function greetPlan(sc: Scene, top: { x: number; y: number }, hang: { x: number; y: number }, hold: number, T0: number): Plan {
  // Из-за верхнего края окна вниз, вися головой вниз на своей нити; потом подъём обратно.
  const th = Math.PI / 2;
  const y0 = top.y - 16;
  const m = new Motion(Motion.fromSpin({ x: top.x, y: y0 }, th), T0);
  const D = hang.y - y0;
  const fall = 650 + D * 6;
  // Спуск головой вниз: разгон и мягкое торможение на нити (скорость без скачка, конец ровно в точке виса).
  m.custom(fall, (t) => {
    const u = t / fall, a = 0.6;
    const s = u <= a ? (u * u) / a : 1 - ((1 - u) * (1 - u)) / (1 - a);
    return Motion.fromSpin({ x: top.x, y: y0 + D * s }, th);
  });
  const tHang = m.t;
  // Вис: качается так, чтобы в конце снова смотреть ровно вниз (целое число качаний).
  const swings = Math.max(1, Math.round((hold / 1000) * 0.45));
  m.custom(hold, (t) => Motion.fromSpin(hang, th + 0.06 * Math.sin((t / hold) * Math.PI * 2 * swings) * Math.min(1, t / 400)));
  const tUp = m.t;
  // Обратно головой вверх: переворот на нити на месте, подъём за край окна (12 октября: задом он не ходит).
  m.turn(-th, 1100, 'C', 90, 190);
  m.run([{ x: top.x, y: y0 - 10 }], { v: 90, ta: 130, tb: 60 });
  m.finish();
  sc.marks = [{ t: tHang, what: 'hang', sent: false }, { t: tUp, what: 'up', sent: false }];
  return { t0: T0, t1: m.t, motion: m, lives: [{ t0: T0, t1: m.t, from: top, style: 'drag' }], info: 'greet', tail: m.t };
}

/* --- сообщения -------------------------------------------------------------- */
function sceneOf(spec: SceneSpec, cv: OffscreenCanvas, finished: boolean): Scene {
  const ctx = cv.getContext('2d', { willReadFrequently: true } as CanvasRenderingContext2DSettings) as OffscreenCanvasRenderingContext2D;
  const fan = spec.fan ? buildFan(spec.fan) : null;
  const web = fan ? webState(fan, finished) : null;
  const mask: FreeMask | null = spec.free ? { ...spec.free, l: spec.box.l, t: spec.box.t } : null;
  return { id: spec.id, spec, cv, ctx, web, mask, plan: null, token: -1, rest: null, dirty: true, marks: [] };
}

W.onmessage = (e: MessageEvent<ToWorker>) => {
  const msg = e.data;
  switch (msg.type) {
    case 'init': {
      dpr = msg.dpr;
      scale = msg.scale;
      canRec = msg.debug;
      const ctx = msg.sprite.getContext('2d', { willReadFrequently: true } as CanvasRenderingContext2DSettings) as OffscreenCanvasRenderingContext2D;
      sprite = { cv: msg.sprite, ctx, size: msg.spriteSize };
      break;
    }
    case 'scene': {
      dpr = msg.spec.dpr;
      const sc = sceneOf(msg.spec, msg.canvas, msg.finished);
      scenes.set(sc.id, sc);
      drawScene(sc, now());
      break;
    }
    case 'free': {
      const sc = scenes.get(msg.id);
      if (sc && msg.free) sc.mask = { ...msg.free, l: sc.spec.box.l, t: sc.spec.box.t };
      break;
    }
    case 'drop': {
      const sc = scenes.get(msg.id);
      if (!sc) break;
      scenes.delete(msg.id);
      if (inScene === msg.id) inScene = null;
      if (sc.token >= 0) post({ type: 'done', token: sc.token, pose: null, info: 'dropped' });
      if (sc.rest) post({ type: 'done', token: sc.rest.token, pose: null, info: 'dropped' });
      break;
    }
    case 'hand': {
      // Паук теперь нарисован в сцене scene (или нигде) в позе pose; ответ, когда кадр уже нарисован.
      const was = inScene;
      inScene = msg.scene >= 0 && scenes.has(msg.scene) ? msg.scene : null;
      if (msg.pose) still = { ...msg.pose };
      const t = now();
      for (const id of [was, inScene]) { const s = id !== null ? scenes.get(id) : null; if (s) drawScene(s, t); }
      post({ type: 'ready', token: msg.token });
      break;
    }
    case 'sprite': {
      inSprite = !!msg.pose;
      if (msg.pose) spriteStill = { ...msg.pose };
      else walk = null;
      if (sprite) drawSprite(now());
      post({ type: 'ready', token: msg.token });
      break;
    }
    case 'walk': {
      inSprite = true;
      const t = now();
      const lead = (performance.timeOrigin + performance.now() - msg.start) * scale;
      const dur = (msg.walk.x.length - 1) * msg.walk.dt;
      walk = { s: msg.walk, t0: t - lead, end: t - lead + dur, token: msg.token, sent: false };
      kick();
      break;
    }
    case 'walkStart': {
      if (!walk) break;
      const lead = (performance.timeOrigin + performance.now() - msg.start) * scale;
      const dur = walk.end - walk.t0;
      walk.t0 = now() - lead;
      walk.end = walk.t0 + dur;
      kick();
      break;
    }
    case 'act': {
      const sc = scenes.get(msg.id);
      if (!sc) { post({ type: 'done', token: msg.token, pose: null, info: 'no-scene' }); break; }
      const t = now();
      const a = msg.act;
      if (a.kind === 'weave' && sc.web) { sc.plan = planWeave(sc.web, still, t, R); sc.token = msg.token; }
      else if (a.kind === 'eat' && sc.web) { sc.rest = null; sc.plan = planEat(sc.web, still, t, R); sc.token = msg.token; }
      else if (a.kind === 'rest' && sc.web) {
        still = { ...restPose(sc.web.fan) };
        sc.rest = {
          token: msg.token, wake: false, kinds: [], last: '',
          habitAt: t + (a.first ? 7000 + R() * 9000 : 14000 + R() * 30000),
          preyAt: t + (a.first ? 9000 + R() * 11000 : preyGap()),
          repairAt: sc.web.tears.length ? t + 10000 + R() * 20000 : Infinity,
        };
        sc.token = -1;
      } else if (a.kind === 'greet') { inScene = sc.id; sc.plan = greetPlan(sc, a.top, a.hang, a.hold, t); sc.token = msg.token; }
      else if (a.kind === 'go') {
        // Короткий ход внутри сцены (из угла к входу): шаги, разворот к дальнейшему пути.
        const m = new Motion(still, t);
        // Разворот на месте к выходу, плавный шаг, разворот к дальнейшему пути (каждый 150..300 ms).
        m.run([{ x: a.to.x, y: a.to.y }], { v: 200, ta: 120, tb: 130, rate: 600, round: 4, turnAt: 0.3, turnMs: [150, 300] });
        m.turn(a.to.th, 600, 'C', 150, 300);
        m.hold(40);
        m.finish();
        sc.rest = null;
        sc.plan = { t0: t, t1: m.t, motion: m, lives: [], info: 'go', tail: m.t };
        sc.token = msg.token;
      } else if (a.kind === 'home' && sc.web) {
        // От входа в угол: головой наружу, шаг назад, бородавки в вершину.
        sc.plan = planHome(sc.web, still, t);
        sc.token = msg.token;
      }
      else { post({ type: 'done', token: msg.token, pose: still, info: 'unknown' }); break; }
      sc.dirty = true;
      if (manual === null) { kick(); if (!busy(t)) arm(); }
      break;
    }
    case 'wake': {
      // Конец отдыха: после события, если оно идёт, иначе сразу.
      for (const sc of scenes.values()) {
        if (!sc.rest || sc.rest.token !== msg.token) continue;
        if (sc.plan) sc.rest.wake = true;
        else { const tk = sc.rest.token; sc.rest = null; post({ type: 'done', token: tk, pose: still }); }
      }
      if (manual === null) arm();
      break;
    }
    case 'pause': {
      if (msg.on && !paused) { acc = now(); paused = true; raf = 0; if (timer) { W.clearTimeout(timer); timer = 0; } }
      else if (!msg.on && paused) { base = performance.now(); paused = false; kick(); arm(); }
      break;
    }
    case 'input': lastInput = now(); break;
    case 'scale': { acc = now(); base = performance.now(); scale = msg.scale; break; }
    case 'dpr': {
      dpr = msg.dpr;
      if (sprite) { sprite.cv.width = Math.round(sprite.size * dpr); sprite.cv.height = Math.round(sprite.size * dpr); drawSprite(now()); }
      break;
    }
    case 'debug': debugCmd(msg.cmd, msg.arg, msg.token); break;
  }
};

/* --- проверка: кадры по шагу часов, события по запросу ------------------------ */
function debugCmd(cmd: string, arg: unknown, token: number) {
  const reply = (v: unknown) => post({ type: 'debug', token, value: v });
  if (cmd === 'manual') {
    if (arg) { manual = now(); if (timer) { W.clearTimeout(timer); timer = 0; } }
    else if (manual !== null) { acc = manual; base = performance.now(); manual = null; kick(); arm(); }
    reply(manual);
  } else if (cmd === 'step') {
    if (manual === null) manual = now();
    manual += Number(arg) || 0;
    const t = manual;
    tick(t);
    for (const sc of scenes.values()) drawScene(sc, t);
    if (sprite && (inSprite || walk)) drawSprite(t);
    settle(t);
    reply(t);
  } else if (cmd === 'episode') {
    const a = arg as { scene: number; what: string; force?: { outcome?: string; carry?: boolean; two?: boolean; below?: number } };
    const sc = scenes.get(a.scene);
    if (!sc || !sc.web || !sc.rest || sc.plan) { reply(null); return; }
    const t = now();
    const rest = restPose(sc.web.fan);
    lastInput = -1e9;
    let plan: Plan | null = null;
    if (a.what === 'fly' || a.what === 'gnat' || a.what === 'moth') plan = planPrey(sc.web, a.what, rest, t, R, sc.mask!, a.force);
    else if (a.what === 'repair') plan = planRepair(sc.web, rest, t, R);
    else plan = planHabit(sc.web, a.what as Habit, rest, t, R, a.force?.below ?? sc.spec.below);
    if (plan) { sc.plan = plan; sc.dirty = true; if (manual === null) kick(); }
    reply(plan ? { info: plan.info, t0: plan.t0, t1: plan.t1 } : null);
  } else if (cmd === 'sim') {
    // Отдых ускоренно (часы вручную, шаг 50 ms, без рисования): какие события начались за ms отдыха.
    const a = arg as { scene: number; ms: number };
    const sc = scenes.get(a.scene);
    if (!sc || !sc.rest || manual === null) { reply(null); return; }
    const out: { info: string; t0: number; t1: number; two: boolean }[] = [];
    const end = manual + a.ms;
    let cur: Plan | null = sc.plan;
    lastInput = -1e9;
    while (manual < end) {
      manual += 50;
      tick(manual);
      if (sc.plan && sc.plan !== cur) out.push({ info: sc.plan.info, t0: sc.plan.t0, t1: sc.plan.t1, two: !!sc.plan.prey2 });
      cur = sc.plan;
      settle(manual);
    }
    reply(out);
  } else if (cmd === 'tap') {
    // Запись движения: 'on' начинает с чистого листа, 'off' кончает, 'take' отдаёт строки и чистит лист.
    if (!canRec) { reply(null); return; }
    if (arg === 'take') { const rows = recRows; recRows = []; reply(rows); return; }
    recOn = arg === 'on';
    tap.on = recOn;
    if (recOn) recRows = [];
    reply(recOn);
  } else if (cmd === 'seed') {
    rf = rng(Number(arg) || 1);
    reply(arg);
  } else if (cmd === 'state') {
    const out: unknown[] = [];
    for (const sc of scenes.values()) out.push({ id: sc.id, plan: sc.plan ? { info: sc.plan.info, t0: sc.plan.t0, t1: sc.plan.t1, parts: sc.plan.parts } : null, rest: sc.rest ? { habitAt: sc.rest.habitAt, preyAt: sc.rest.preyAt, repairAt: sc.rest.repairAt } : null, tears: sc.web?.tears.length ?? 0 });
    reply({ t: now(), inScene, inSprite, still, scenes: out, paused, manual, raf: !!raf, timer: !!timer });
  } else if (cmd === 'stats') {
    const w = stats.work.slice().sort((x, y) => x - y);
    const q = (p: number) => (w.length ? w[Math.min(w.length - 1, Math.floor(p * w.length))] : 0);
    reply({ frames: stats.frames, p50: q(0.5), p95: q(0.95), max: w.length ? w[w.length - 1] : 0, n: w.length });
    if (arg === 'reset') { stats.frames = 0; stats.work = []; }
  } else reply(null);
}
