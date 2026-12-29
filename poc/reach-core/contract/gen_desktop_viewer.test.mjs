// The person's desktop viewer page script, run against a small fake page: what the person does reaches the desktop
// as the closed input vocabulary of the Core, in order, only while the person has control.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('../crates/reach-gateway/src/desktop_viewer.js', import.meta.url), 'utf8');
const tick = async () => { for (let i = 0; i < 20; i += 1) await new Promise((resolve) => setImmediate(resolve)); };

function reply(status, headers = {}, json = {}) {
  const lower = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v)]));
  return { status, ok: status >= 200 && status < 300, headers: { get: (name) => lower[name.toLowerCase()] ?? null }, blob: async () => 'blob', json: async () => json };
}

const FIRST = { 'x-frame-revision': 7, 'x-controller-owner': 'human', 'x-controller-epoch': 1 };

async function page({ answer = () => ({ status: "OK" }), nextFrame = () => new Promise(() => {}), first = reply(200, FIRST), giveBack = { status: 'OK' } } = {}) {
  const listeners = {};
  const element = (extra = {}) => ({
    style: {}, textContent: '', disabled: false, width: 640, height: 480,
    addEventListener(type, fn) { listeners[`${this.id}:${type}`] = fn; },
    focus() {}, setPointerCapture() {},
    getBoundingClientRect: () => ({ left: 0, top: 0, width: 320, height: 240 }),
    getContext: () => ({ drawImage() {} }),
    ...extra,
  });
  const canvas = element({ id: 'screen' });
  const state = element({ id: 'state' });
  const back = element({ id: 'return' });
  const text = element({ id: 'text', value: '' });
  const capture = element({ id: 'capture', value: '', focused: 0, focus() { this.focused += 1; }, blur() { listeners['capture:blur']?.({}); } });
  const others = Object.fromEntries(['type', 'send', 'key-Enter', 'key-Backspace', 'key-Tab', 'key-Escape'].map((id) => [id, element({ id })]));
  const posts = [];
  let frames = 0;
  const context = {
    location: { pathname: '/native-login/desktop-view/TOKEN' },
    document: {
      querySelector: (selector) => (selector === 'meta[name="viewer-proof"]' ? { content: 'PROOF' } : null),
      body: element({ id: 'body' }),
      getElementById: (id) => ({ screen: canvas, state, return: back, text, capture, stage: element({ id: 'stage' }), name: element({ id: 'name' }), ...others })[id],
      addEventListener: (type, fn) => { listeners[`document:${type}`] = fn; },
    },
    fetch: async (url, init = {}) => {
      if (init.method === 'POST') {
        posts.push({ url, headers: init.headers, body: JSON.parse(init.body) });
        return reply(200, {}, url.endsWith('/return') ? giveBack : answer());
      }
      frames += 1;
      // The first request is answered; the next ones wait, as a desktop that has not changed does not answer.
      return frames === 1 ? first : nextFrame();
    },
    createImageBitmap: async () => ({ width: 1920, height: 1080, close() {} }),
    setTimeout,
  };
  vm.runInNewContext(source, context);
  await tick();
  const fire = (target, type, event = {}) => listeners[`${target}:${type}`]({ preventDefault() {}, ...event });
  return { canvas, state, back, text, capture, others, key: (type, event) => fire('capture', type, event), write: (value, isComposing = false) => { capture.value = value; fire('capture', 'input', { isComposing }); }, body: context.document.body, posts, press: (id) => fire(id, 'click'), type: (value) => { text.value = value; fire('type', 'submit'); }, fire: (type, event) => fire('screen', type, event), document: (type, event) => fire('document', type, event), click: () => fire('return', 'click') };
}

const inputs = (view) => view.posts.filter((post) => post.url.endsWith('/input')).map((post) => post.body);

test('the picture sizes the screen and says who has control', async () => {
  const view = await page();
  assert.equal(view.canvas.width, 1920);
  assert.equal(view.canvas.height, 1080);
  assert.equal(view.state.textContent, 'You have control');
  assert.equal(view.back.disabled, false);
});

test('the pointer is mapped onto the desktop, sent in order, and moves that pile up are replaced by the latest', async () => {
  const view = await page();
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
  const ai = await page({ first: reply(200, { ...FIRST, 'x-controller-owner': 'ai' }) });
  assert.equal(ai.state.textContent, 'The AI has control');
  assert.equal(ai.back.disabled, true);
  ai.fire('pointerdown', { clientX: 1, clientY: 1, button: 0, pointerId: 1 });
  ai.key('keydown', { code: 'KeyA', key: 'a' });
  ai.document('paste', { clipboardData: { getData: () => 'x' } });
  await tick();
  assert.equal(ai.posts.length, 0);
  const gone = await page({ first: reply(409, {}, { status: 'NOT_READY' }) });
  assert.match(gone.state.textContent, /not available \(NOT_READY\)/);
  gone.key('keydown', { code: 'KeyA', key: 'a' });
  await tick();
  assert.equal(gone.posts.length, 0);
});

test('handing back waits for the input before it, ends the page, and nothing is sent after it', async () => {
  const view = await page();
  view.key('keydown', { code: 'KeyA', key: 'a' });
  await view.click();
  await tick();
  assert.deepEqual(view.posts.map((post) => post.url.split('/').at(-1)), ['input', 'return']);
  assert.match(view.state.textContent, /back with the AI/);
  view.key('keydown', { code: 'KeyB', key: 'b' });
  await tick();
  assert.equal(view.posts.length, 2);
  const refused = await page({ giveBack: { status: 'NOT_READY' } });
  await refused.click();
  await tick();
  assert.match(refused.state.textContent, /could not be handed back \(NOT_READY\)/);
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
  // Nothing on the page is selected by a finger that rests on it.
  assert.equal(view.body.style.webkitUserSelect, 'none');
  assert.equal(view.canvas.style.touchAction, 'pinch-zoom');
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
  const ai = await page({ first: reply(200, { ...FIRST, 'x-controller-owner': 'ai' }) });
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
