// The person's desktop viewer page script, run against a small fake page: what the person does reaches the desktop
// as the closed input vocabulary of the Core, in order, only while the person has control.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { desktopHtml, desktopScript, liveScript } from '../../mcp/native_login_view.mjs';

const tick = async () => { for (let i = 0; i < 30; i += 1) await new Promise((resolve) => setImmediate(resolve)); };

function reply(status, headers = {}, json = {}) {
  const lower = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v)]));
  return { status, ok: status >= 200 && status < 300, headers: { get: (name) => lower[name.toLowerCase()] ?? null }, arrayBuffer: async () => new ArrayBuffer(4), json: async () => json };
}

const FIRST = { 'x-frame-revision': 7, 'x-controller-owner': 'human', 'x-controller-epoch': 1 };
const MINE = { control: 'person', mine: true, working: false, idle_s: 0, keeps_s: 290, epoch: 1 };
const WATCHED = { control: 'ai', mine: false, working: false, idle_s: 0, keeps_s: 290, epoch: 2 };

async function page({ left = { status: "OK" }, answer = () => ({ status: "OK" }), nextFrame = () => new Promise(() => {}), first = reply(200, FIRST), giveBack = { status: 'OK' }, state = MINE, take = reply(200, {}, { status: 'OK' }) } = {}) {
  const listeners = {};
  const element = (id) => {
    const attributes = {};
    return {
      id, style: {}, dataset: {}, textContent: '', title: '', value: '', disabled: false, hidden: false, focused: 0, src: '',
      clientWidth: 320, clientHeight: 240, offsetWidth: 100, scrollWidth: 10, open: false,
      addEventListener(type, fn) { listeners[`${id}:${type}`] = fn; },
      setAttribute(name, value) { attributes[name] = String(value); }, getAttribute: (name) => attributes[name] ?? null, removeAttribute(name) { delete attributes[name]; },
      replaceChildren(...children) { this.firstElementChild = children[0]; this.textContent = children.map((child) => child.textContent).join(''); },
      classList: { toggle() {} }, focus() { this.focused += 1; }, blur() { listeners[`${id}:blur`]?.({}); }, setPointerCapture() {},
      showModal() { this.open = true; }, close() { this.open = false; },
      getBoundingClientRect: () => ({ left: 0, top: 0, width: 320, height: 240 }),
    };
  };
  const elements = {};
  // Only what the page has: a name the script asks for and the page lacks is a mistake of either.
  const get = (id) => (desktopHtml.includes(`id="${id}"`) ? elements[id] ??= element(id) : null);
  get('target').dataset.name = 'Lab';
  const posts = [];
  const session = { state };
  let frames = 0, closed = 0;
  const context = {
    crypto: { randomUUID: () => '11111111-1111-4111-8111-111111111111' },
    AbortSignal: { timeout: ms => AbortSignal.timeout(Math.min(ms, 10)) },
    location: { pathname: '/native-login/desktop-view/TOKEN', host: 'reach.example', reload() {} },
    document: {
      hidden: false,
      querySelector: (selector) => (selector === 'meta[name="viewer-proof"]' ? { content: 'PROOF' } : null),
      createElement: () => element('piece'),
      getElementById: get,
      addEventListener: (type, fn) => { listeners[`document:${type}`] = fn; },
    },
    fetch: async (url, init = {}) => {
      if (init.method === 'POST') {
        posts.push({ url, headers: init.headers, body: JSON.parse(init.body) });
        if (url.endsWith('/take')) { if (take.ok) session.state = { ...MINE, epoch: 3 }; return take; }
        if (url.endsWith('/return')) { if (giveBack.status === 'OK') session.state = WATCHED; return reply(200, {}, giveBack); }
        return reply(200, {}, url.endsWith('/leave') ? left : await answer(init.signal));
      }
      if (url.endsWith('/views')) return reply(200, {}, { views: [] });
      if (url.endsWith('/state')) return reply(200, {}, session.state);
      frames += 1;
      // The first request is answered; the next ones wait, as a desktop that has not changed does not answer.
      return frames === 1 ? first : nextFrame();
    },
    Image: class { naturalWidth = 1920; naturalHeight = 1080; async decode() {} },
    Blob: class {}, URL: { createObjectURL: () => 'blob:picture', revokeObjectURL() {} },
    // A page goes on for ever; the test does not.
    setTimeout: (fn, ms) => { const timer = setTimeout(fn, ms); timer.unref(); return timer; }, clearTimeout,
  };
  context.window = { addEventListener: (type, fn) => { listeners[`window:${type}`] = fn; }, close() { closed += 1; } };
  vm.runInNewContext(desktopScript, context);
  await tick();
  // The next look at the session says who has control from then on.
  await new Promise((resolve) => setTimeout(resolve, 5));
  await tick();
  const fire = (target, type, event = {}) => listeners[`${target}:${type}`]({ preventDefault() {}, ...event });
  const { screen: canvas, capture, text } = elements;
  const click = async (id) => { await fire(id, 'click'); await tick(); };
  return { look: () => vm.runInContext('look()',context), canvas, state: elements.status, who: elements.control, bar: elements.bar, back: elements.return, take: elements.take, leave: elements.leave, text, capture, others: elements, posts, session, frames: () => frames, closed: () => closed,
    key: (type, event) => fire('capture', type, event), write: (value, isComposing = false) => { capture.value = value; fire('capture', 'input', { isComposing }); },
    unload: () => fire('window', 'pagehide'),
    hide: (hidden) => { context.document.hidden = hidden; fire('document', 'visibilitychange'); },
    press: (id) => fire(id, 'click'), type: (value) => { text.value = value; fire('input', 'submit'); }, fire: (type, event) => fire('screen', type, event), document: (type, event) => fire('document', type, event), click: () => click('return'), choose: click };
}

const inputs = (view) => view.posts.filter((post) => post.url.endsWith('/input')).map((post) => post.body);

test('the picture sizes the screen and says who has control', async () => {
  const view = await page();
  assert.equal(view.canvas.src, 'blob:picture');
  assert.equal(view.canvas.style.width, '320px');
  // The link was asked for by the AI: control is the person's, and offered until they use the desktop.
  assert.equal(view.who.textContent, 'AI is paused');
  assert.equal(view.back.disabled, false);
  view.fire('pointerdown', { clientX: 1, clientY: 1, button: 0, pointerId: 1 });
  assert.equal(view.who.textContent, 'Your control');
});

test('the pointer is mapped onto the desktop, sent in order, and moves that pile up are replaced by the latest', async () => {
  const view = await page();
  // A pointer that passes over what is only offered takes nothing.
  view.fire('pointermove', { clientX: 10, clientY: 10 });
  await tick();
  assert.equal(view.posts.length, 0);
  view.press('take');
  view.fire('pointermove', { clientX: 10, clientY: 10 });
  view.fire('pointermove', { clientX: 20, clientY: 20 });
  view.fire('pointermove', { clientX: 160, clientY: 120 });
  view.fire('pointerdown', { clientX: 160, clientY: 120, button: 0, pointerId: 1 });
  view.fire('pointerup', { clientX: 160, clientY: 120, button: 2, pointerId: 1 });
  await tick();
  assert.deepEqual(inputs(view).map((post) => post.input), [
    { type: 'input_pointer', action: 'move', x: 960, y: 540 },
    { type: 'input_pointer', action: 'down', x: 960, y: 540, button: 'left' },
    { type: 'input_pointer', action: 'up', x: 960, y: 540, button: 'right' },
  ]);
  assert.ok(inputs(view).every((post) => post.epoch === 1));
  const first = view.posts[0];
  assert.equal(first.url, '/native-login/desktop-view/TOKEN/input');
  assert.equal(first.headers['x-viewer-proof'], 'PROOF');
  assert.equal(first.headers['content-type'], 'application/json');
  // A point outside the picture is held to its edge.
  view.fire('pointermove', { clientX: 9999, clientY: -5 });
  await tick();
  assert.deepEqual(inputs(view).at(-1).input, { type: 'input_pointer', action: 'move', x: 1919, y: 0 });
});

test('the wheel is sent as a nonzero delta within the Core range', async () => {
  const view = await page();
  view.fire('wheel', { clientX: 0, clientY: 0, deltaY: 100, deltaMode: 0 });
  view.fire('wheel', { clientX: 0, clientY: 0, deltaY: 0, deltaMode: 0 });
  view.fire('wheel', { clientX: 0, clientY: 0, deltaY: -5000, deltaMode: 0 });
  view.fire('wheel', { clientX: 0, clientY: 0, deltaY: 5000, deltaMode: 0 });
  await tick();
  assert.deepEqual(inputs(view).map((post) => post.input.delta), [-120, 255, -256]);
});

test('keys the desktop knows go as keys, other printable characters as text, and a paste chord is left to the paste', async () => {
  const view = await page();
  view.key('keydown', { code: 'KeyA', key: 'a' });
  view.key('keyup', { code: 'KeyA', key: 'a' });
  view.key('keydown', { code: 'Period', key: '.' });
  view.write('.');
  view.key('keydown', { code: 'Enter', key: 'Enter' });
  view.key('keydown', { code: 'F13', key: 'F13' });
  view.key('keydown', { code: 'KeyV', key: 'v', ctrlKey: true });
  view.key('keyup', { code: 'KeyV', key: 'v', ctrlKey: true });
  view.key('keydown', { code: 'KeyQ', key: 'q', ctrlKey: true });
  await tick();
  assert.deepEqual(inputs(view).map((post) => post.input), [
    { type: 'input_key', action: 'down', key: 'KeyA', modifiers: [] },
    { type: 'input_key', action: 'up', key: 'KeyA', modifiers: [] },
    { type: 'input_text', text: '.' },
    { type: 'input_key', action: 'down', key: 'Enter', modifiers: [] },
    { type: 'input_key', action: 'down', key: 'KeyQ', modifiers: [] },
  ]);
});

test('a paste is sent as text in pieces the Core accepts, lines as Enter, control characters dropped', async () => {
  const view = await page();
  view.document('paste', { clipboardData: { getData: () => `ab\r\ncd\u0007${'x'.repeat(600)}` } });
  await tick();
  const sent = inputs(view).map((post) => post.input);
  assert.deepEqual(sent.slice(0, 3), [
    { type: 'input_text', text: 'ab' },
    { type: 'input_key', action: 'press', key: 'Enter', modifiers: [] },
    { type: 'input_text', text: `cd${'x'.repeat(510)}` },
  ]);
  assert.deepEqual(sent[3], { type: 'input_text', text: 'x'.repeat(90) });
  assert.equal(sent.length, 4);
});

test('nothing is sent while the AI has control, or the desktop is not there', async () => {
  const ai = await page({ state: WATCHED });
  assert.equal(ai.who.textContent, 'AI control');
  assert.equal(ai.back.disabled, true);
  assert.equal(ai.capture.disabled, true);
  ai.fire('pointermove', { clientX: 5, clientY: 5 });
  ai.fire('wheel', { clientX: 0, clientY: 0, deltaY: 100, deltaMode: 0 });
  ai.fire('pointerdown', { ...finger(1, 160, 120) });
  ai.fire('pointerup', { ...finger(1, 160, 120) });
  ai.write('x');
  ai.type('x');
  ai.press('key-Enter');
  ai.fire('pointerdown', { clientX: 1, clientY: 1, button: 0, pointerId: 1 });
  ai.key('keydown', { code: 'KeyA', key: 'a' });
  ai.document('paste', { clipboardData: { getData: () => 'x' } });
  await tick();
  assert.equal(ai.posts.length, 0);
  const gone = await page({ first: reply(409, {}, { status: 'NOT_READY' }), state: { control: 'none', ended: 'work_ended' } });
  assert.equal(gone.others['notice-title'].textContent, 'Work ended');
  assert.equal(gone.bar.hidden, true);
  gone.key('keydown', { code: 'KeyA', key: 'a' });
  await tick();
  assert.equal(gone.posts.length, 0);
});

test('handing back waits for the input before it, the page goes on watching, and nothing is sent after it', async () => {
  const view = await page();
  view.key('keydown', { code: 'KeyA', key: 'a' });
  await view.click();
  // The key that was down is let go first; then control goes.
  assert.deepEqual(view.posts.map((post) => [post.url.split('/').at(-1), post.body.input?.action]), [['input', 'down'], ['input', 'up'], ['return', undefined]]);
  assert.equal(view.who.textContent, 'AI control');
  assert.match(view.state.textContent, /You are watching/);
  assert.equal(view.bar.hidden, false);
  view.key('keydown', { code: 'KeyB', key: 'b' });
  await tick();
  assert.equal(view.posts.length, 3);
  const refused = await page({ giveBack: { status: 'NOT_READY' } });
  await refused.click();
  assert.match(refused.state.textContent, /could not confirm that control was returned \(NOT_READY\)/);
  assert.equal(refused.back.disabled, false);
});

test('control is taken in the page that watches, input goes under the new epoch, and a refusal leaves it watching', async () => {
  const view = await page({ state: WATCHED });
  await view.choose('take');
  assert.equal(view.who.textContent, 'Your control');
  view.type('hello');
  await tick();
  assert.deepEqual(inputs(view), [{ epoch: 3, input: { type: 'input_text', text: 'hello' } }]);
  const refused = await page({ state: WATCHED, take: reply(409, {}, { refused: 'unavailable' }) });
  await refused.choose('take');
  assert.equal(refused.who.textContent, 'AI control');
  assert.match(refused.state.textContent, /could not be taken/);
  // What the AI does is said only when it is known.
  const working = await page({ state: { ...WATCHED, working: true } });
  assert.equal(working.who.textContent, 'AI working');
  const idle = await page({ state: { ...WATCHED, idle_s: 42 } });
  assert.equal(idle.who.textContent, 'AI idle');
  const away = await page({ state: { ...MINE, mine: false } });
  assert.equal(away.who.textContent, 'Your control, other window');
  away.type('x');
  await tick();
  assert.equal(away.posts.length, 0);
});

test('closing while watching sends nothing; closing with control asks what becomes of it', async () => {
  const watching = await page({ state: WATCHED });
  await watching.choose('close');
  assert.equal(watching.posts.length, 0);
  assert.equal(watching.others['notice-title'].textContent, 'Viewer closed');
  assert.equal(watching.others.again.hidden, false);
  assert.equal(watching.closed(), 1);
  const stay = await page();
  await stay.choose('close');
  assert.equal(stay.leave.open, true);
  assert.match(stay.others['leave-text'].textContent, /about 5 minutes/);
  await stay.choose('leave-stay');
  assert.deepEqual([stay.leave.open, stay.bar.hidden, stay.posts.length], [false, false, 0]);
  const paused = await page();
  await paused.choose('close');
  await paused.choose('leave-pause');
  assert.deepEqual(paused.posts.map((post) => post.url.split('/').at(-1)), ['leave']);
  assert.match(paused.others['notice-title'].textContent, /AI is paused/);
  const returned = await page();
  await returned.choose('close');
  await returned.choose('leave-return');
  assert.deepEqual(returned.posts.map((post) => post.url.split('/').at(-1)), ['return']);
  assert.match(returned.others['notice-title'].textContent, /Control returned/);
});

test('a hidden window that watches asks for no picture', async () => {
  let release;
  const view = await page({ state: WATCHED, nextFrame: () => new Promise((resolve) => { release = resolve; }) });
  while (!release) await new Promise((resolve) => setTimeout(resolve, 10));
  const { frames } = view;
  const before = frames();
  view.hide(true);
  release(reply(204));
  await new Promise((resolve) => setTimeout(resolve, 600));
  assert.equal(frames(), before);
  view.hide(false);
  await new Promise((resolve) => setTimeout(resolve, 400));
  assert.ok(frames() > before);
});

test('the browser and the desktop have one shell: the same script before their own part', () => {
  const values = (script) => script.replace(/^const (CONTINUE|GENERIC|LIVE|DESKTOP) = .*$/gm, '').split('\nconst ask = ')[0];
  const end = '// A window the browser brings back from its memory starts anew.';
  const shell = (script) => values(script).split(end)[0];
  assert.ok(liveScript.includes(end) && desktopScript.includes(end));
  assert.equal(shell(liveScript), shell(desktopScript));
  assert.ok(shell(desktopScript).length > 12_000);
});

test('the keys the viewer sends as keys are exactly the key vocabulary of the contract file', async () => {
  const contract = JSON.parse(readFileSync(new URL('./desktop_keys.json', import.meta.url), 'utf8'));
  const view = await page();
  for (const code of [...contract.accepted, ...contract.refused]) view.key('keydown', { code, key: code });
  await tick();
  assert.deepEqual(
    inputs(view).map((post) => post.input),
    contract.accepted.map((key) => ({ type: 'input_key', action: 'down', key, modifiers: [] })),
  );
});

const finger = (id, x, y, isPrimary = true) => ({ pointerType: 'touch', pointerId: id, isPrimary, clientX: x, clientY: y, button: 0 });

test('a tap is a click where the finger was, sent when it lifts', async () => {
  const view = await page();
  view.fire('pointerdown', finger(1, 160, 120));
  view.fire('pointermove', finger(1, 162, 121));
  await tick();
  assert.equal(inputs(view).length, 0);
  view.fire('pointerup', finger(1, 162, 121));
  await tick();
  assert.deepEqual(inputs(view).map((post) => post.input), [
    { type: 'input_pointer', action: 'down', x: 960, y: 540, button: 'left' },
    { type: 'input_pointer', action: 'up', x: 960, y: 540, button: 'left' },
  ]);
});

test('a finger that moves drags, from where it touched', async () => {
  const view = await page();
  view.fire('pointerdown', finger(1, 160, 120));
  view.fire('pointermove', finger(1, 200, 120));
  view.fire('pointerup', finger(1, 200, 120));
  await tick();
  assert.deepEqual(inputs(view).map((post) => post.input), [
    { type: 'input_pointer', action: 'down', x: 960, y: 540, button: 'left' },
    { type: 'input_pointer', action: 'move', x: 1200, y: 540 },
    { type: 'input_pointer', action: 'up', x: 1200, y: 540, button: 'left' },
  ]);
});

test('two fingers zoom the page and touch nothing on the desktop, and a drag they interrupt lets go of the button', async () => {
  const view = await page();
  view.fire('pointerdown', finger(1, 100, 100));
  view.fire('pointerdown', finger(2, 200, 200, false));
  view.fire('pointermove', finger(1, 60, 60));
  view.fire('pointercancel', finger(1, 60, 60));
  view.fire('pointerup', finger(2, 240, 230, false));
  await tick();
  assert.equal(inputs(view).length, 0);
  view.fire('pointerdown', finger(3, 160, 120));
  view.fire('pointermove', finger(3, 200, 120));
  view.fire('pointercancel', finger(3, 0, 0));
  await tick();
  assert.deepEqual(inputs(view).map((post) => post.input.action), ['down', 'move', 'up']);
  assert.deepEqual(inputs(view).at(-1).input, { type: 'input_pointer', action: 'up', x: 1200, y: 540, button: 'left' });
});

test('text written in the field is typed on the desktop, and a paste into the field stays in the field', async () => {
  const view = await page();
  view.type('한글 rick');
  view.type('');
  for (const key of ['Enter', 'Backspace', 'Tab', 'Escape']) view.press(`key-${key}`);
  view.document('paste', { target: view.text, clipboardData: { getData: () => 'x' } });
  await tick();
  assert.deepEqual(inputs(view).map((post) => post.input), [
    { type: 'input_text', text: '한글 rick' },
    ...['Enter', 'Backspace', 'Tab', 'Escape'].map((key) => ({ type: 'input_key', action: 'press', key, modifiers: [] })),
  ]);
  assert.equal(view.text.value, '');
  const ai = await page({ state: WATCHED });
  assert.equal(ai.text.disabled, true);
  ai.type('no');
  await tick();
  assert.equal(ai.posts.length, 0);
  // What was written is not lost to a moment without control.
  assert.equal(ai.text.value, 'no');
});

const said = (view) => {
  // What a desktop shows that got these inputs, one field and a caret at its end.
  let shown = '';
  for (const { input } of inputs(view)) {
    if (input.type === 'input_text') shown += input.text;
    else if (input.type === 'input_key' && input.key === 'Backspace' && input.action !== 'up') shown = Array.from(shown).slice(0, -1).join('');
    else if (input.type === 'input_key' && input.key === 'Enter' && input.action !== 'up') shown += '\n';
    else if (input.type === 'input_key' && input.key === 'Space' && input.action !== 'up') shown += ' ';
    else if (input.type === 'input_key' && /^Key[A-Z]$/.test(input.key) && input.action !== 'up') shown += input.key[3].toLowerCase();
  }
  return shown;
};

test('Korean is typed on the desktop as it is composed, with or without composition events, and nothing is sent twice', async () => {
  // A laptop's input method: keys it consumed, composition events, and the field changing under them.
  const laptop = await page();
  laptop.key('compositionstart');
  for (const value of ['ㅎ', '하', '한', '한ㄱ', '한그', '한글']) {
    laptop.key('keydown', { code: 'KeyG', key: 'Process', keyCode: 229, isComposing: true });
    laptop.write(value, true);
    await tick();
    assert.equal(said(laptop), value);
  }
  laptop.key('compositionend', { data: '한글' });
  laptop.write('한글');
  await tick();
  assert.equal(said(laptop), '한글');
  assert.ok(inputs(laptop).every(({ input }) => input.type !== 'input_key' || input.key === 'Backspace'));
  // An iPhone's keyboard: no composition, the syllable is replaced in the field, and keys without a code.
  const phone = await page();
  for (const value of ['ㅇ', '이', '이ㄱ', '이거', '이거 ', '이거 a', '이거 ab']) {
    phone.key('keydown', { code: '', key: value.at(-1) });
    phone.write(value);
  }
  phone.key('keydown', { code: '', key: 'Backspace' });
  phone.write('이거 a');
  phone.key('keydown', { code: '', key: 'Enter' });
  await tick();
  assert.equal(said(phone), '이거 a\n');
  assert.equal(phone.capture.value, '');
  // With nothing written since, Backspace is the desktop's own.
  phone.key('keydown', { code: '', key: 'Backspace' });
  await tick();
  assert.equal(said(phone), '이거 a');
});

test('a key pressed as a key ends what was being written, so a later Backspace takes one character of the desktop', async () => {
  const view = await page();
  view.write('한');
  view.key('keydown', { code: 'KeyA', key: 'a' });
  view.key('keyup', { code: 'KeyA', key: 'a' });
  assert.equal(view.capture.value, '');
  view.key('keydown', { code: 'Backspace', key: 'Backspace' });
  view.key('keyup', { code: 'Backspace', key: 'Backspace' });
  await tick();
  assert.equal(said(view), '한');
  // A letter the keys would not give (Caps Lock, another layout, a jamo) is left to the field.
  for (const event of [{ code: 'KeyA', key: 'A' }, { code: 'KeyQ', key: 'a' }, { code: 'KeyG', key: 'ㅎ' }, { code: 'Digit1', key: '!', shiftKey: true }, { code: 'KeyE', key: 'Dead' }]) {
    const before = view.posts.length;
    view.key('keydown', event);
    await tick();
    assert.equal(view.posts.length, before, JSON.stringify(event));
  }
});

test('a press on the picture brings the keyboard and starts a new place to write', async () => {
  const view = await page();
  view.write('한');
  view.fire('pointerdown', finger(1, 160, 120));
  view.fire('pointerup', finger(1, 160, 120));
  view.fire('click', {});
  assert.equal(view.capture.focused, 1);
  assert.equal(view.capture.value, '');
  view.write('글');
  await tick();
  assert.deepEqual(inputs(view).map(({ input }) => input.text ?? input.action), ['한', 'down', 'up', '글']);
  const mouse = await page();
  mouse.fire('pointerdown', { clientX: 1, clientY: 1, button: 0, pointerId: 1, pointerType: 'mouse' });
  assert.equal(mouse.capture.focused, 1);
});

test('keys still held when the page loses the keyboard, or a paste comes, are let go', async () => {
  const view = await page();
  view.key('keydown', { code: 'ControlLeft', key: 'Control', ctrlKey: true });
  view.key('keydown', { code: 'KeyV', key: 'v', ctrlKey: true });
  view.document('paste', { clipboardData: { getData: () => 'x' } });
  view.key('keyup', { code: 'KeyV', key: 'v', ctrlKey: true });
  view.key('keyup', { code: 'ControlLeft', key: 'Control' });
  view.key('keydown', { code: 'ShiftLeft', key: 'Shift', shiftKey: true });
  view.key('blur');
  await tick();
  assert.deepEqual(inputs(view).map(({ input }) => input.text ?? `${input.key} ${input.action}`), ['ControlLeft down', 'ControlLeft up', 'x', 'ShiftLeft down', 'ShiftLeft up']);
});

test('uncertain typing waits for a newer picture requested after the lost answer', async () => {
  let show, calls = 0;
  const view = await page({
    answer: () => ({ status: calls++ ? 'OK' : 'UNKNOWN' }),
    nextFrame: () => new Promise(resolve => { show = resolve; }),
  });
  const frame = async revision => {
    while (!show) await new Promise(resolve => setTimeout(resolve, 10));
    show(reply(200, { ...FIRST, 'x-frame-revision': revision }));
    show = null;
    await tick();
  };
  while (!show) await new Promise(resolve => setTimeout(resolve, 10));
  view.write('ㅎ');
  view.write('한');
  await tick();
  assert.match(view.state.textContent, /wait.*picture/i);
  view.type('blocked');
  await frame(8);
  view.write('still blocked');
  await frame(8);
  view.write('same picture');
  await tick();
  assert.equal(inputs(view).length, 1);
  await frame(9);
  view.write('글');
  await tick();
  assert.deepEqual(inputs(view).map(post => post.input.text), ['ㅎ', '글']);
});

test('uncertain desktop input keeps control until an explicit decision', async () => {
  const view = await page({ answer: () => ({ status: 'UNKNOWN' }) });
  view.write('one');
  await view.click();
  assert.equal(view.posts.some(post => post.url.endsWith('/return')), false);
  assert.equal(view.others.missing.open, true);
  assert.match(view.others['missing-text'].textContent, /could not confirm/);
});

test('closing during a takeover withdraws it before the window closes', async () => {
  const view = await page({ state: WATCHED, left: WATCHED, take: new Promise(() => {}) });
  view.press('take');
  await view.choose('close');
  assert.ok(view.posts.some(post => post.url.endsWith('/leave')));
  assert.equal(view.closed(), 1);
});

test('a completed takeover still asks, and closing the tab while waiting sends withdrawal', async () => {
  const state = WATCHED;
  const moved = await page({ state, left: { ...MINE, epoch: 3 }, take: new Promise(() => {}) });
  moved.press('take');
  await moved.choose('close');
  assert.equal(moved.closed(), 0);
  assert.equal(moved.leave.open, true);
  const pending = await page({ state, take: new Promise(() => {}) });
  pending.press('take');
  pending.unload();
  assert.ok(pending.posts[0].headers['x-viewer-attempt']);
  assert.equal(pending.posts[0].headers['x-viewer-attempt'], pending.posts.at(-1).headers['x-viewer-attempt']);
  assert.equal(pending.posts.at(-1).headers['x-viewer-withdraw'], '1');
  assert.ok(pending.posts.at(-1).url.endsWith('/leave'));
});

test('another window taking control has nothing for this page to withdraw', async () => {
  const view = await page({ state: { ...WATCHED, control: 'taking' } });
  view.unload();
  assert.equal(view.posts.length, 0);
});

test('an unanswered input expires, drops dependent input and allows an explicit return', async () => {
  const view = await page({ answer: signal => new Promise((_, reject) => signal?.addEventListener('abort', reject)) });
  view.type('first');
  view.type('second');
  view.press('return');
  await new Promise(resolve => setTimeout(resolve, 100));
  assert.equal(view.others.missing.open, true);
  await view.choose('missing-return');
  await new Promise(resolve => setTimeout(resolve, 100));
  assert.deepEqual(view.posts.map(p => p.url.split('/').at(-1)), ['input', 'return']);
});

test('a late state cannot replace a newer answer even at the same epoch', async () => {
  const view = await page();
  let release;
  view.session.state = new Promise(resolve => { release = resolve; });
  const old = view.look();
  await tick();
  view.session.state = MINE;
  await view.look();
  release({ ...MINE, mine: false });
  await old;
  assert.equal(view.bar.dataset.control, 'offered');
});

test('old epochs cannot replace control or supply a picture', async () => {
  const view = await page({ state: WATCHED });
  assert.equal(view.canvas.src, '');
  view.session.state = MINE;
  await view.look();
  assert.equal(view.bar.dataset.control, 'watching');
});
test('who has control before it was taken is no news once it was', async () => {
  const view = await page({ state: WATCHED });
  const later = () => { let now; const answer = new Promise((resolve) => { now = resolve; }); return { answer, now }; };
  const before = later(), after = later(), answers = [before.answer, after.answer], mine = { ...MINE, epoch: 3 };
  Object.defineProperty(view.session, 'state', { get: () => answers.shift() ?? mine, set() {} });
  const asked = view.look();
  await view.choose('take');
  before.now(WATCHED);
  await asked;
  await tick();
  after.now(mine);
  await tick();
  await view.look();
  assert.equal(view.bar.dataset.control, 'held');
});
test('what the person sends waits for the first picture under their control', async () => {
  const later = [];
  const view = await page({ state: WATCHED, first: reply(200, { ...FIRST, 'x-controller-epoch': 2 }), nextFrame: () => new Promise((resolve) => later.push(resolve)) });
  view.session.state = { ...MINE, epoch: 3 };
  await view.look();
  assert.deepEqual([view.bar.dataset.control, view.others.send.disabled], ['offered', true]);
  while (!later.length) await new Promise((resolve) => setTimeout(resolve, 20));
  later.shift()(reply(200, { ...FIRST, 'x-frame-revision': 9, 'x-controller-epoch': 3 }));
  await tick();
  assert.equal(view.others.send.disabled, false);
});
test('a key whose press got no answer is let go all the same, and nothing else of the time before is sent', async () => {
  let answered = 0;
  const view = await page({ answer: signal => (answered++ ? { status: 'OK' } : new Promise((_, reject) => signal?.addEventListener('abort', reject))) });
  view.key('keydown', { key: 'Shift', code: 'ShiftLeft' });
  view.key('keydown', { key: 'Enter', code: 'Enter' });
  view.key('keyup', { key: 'Enter', code: 'Enter' });
  view.key('keyup', { key: 'Shift', code: 'ShiftLeft' });
  await new Promise(resolve => setTimeout(resolve, 100));
  const sent = view.posts.map(({ body }) => `${body.input.action} ${body.input.key}`);
  assert.equal(sent[0], 'down ShiftLeft');
  assert.ok(sent.includes('up ShiftLeft'), sent.join());
  assert.ok(!sent.slice(1).some(line => line.startsWith('down')), sent.join());
});
