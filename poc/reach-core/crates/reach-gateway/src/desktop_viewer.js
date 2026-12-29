// The person's view of a desktop: shows the picture, sends the person's pointer, keyboard and paste, and hands control back.
// What the person does here is sent to the desktop; nothing typed here is kept, logged or shown again.
(() => {
  'use strict';
  const base = location.pathname.replace(/\/+$/, '');
  const proof = document.querySelector('meta[name="viewer-proof"]').content;
  const canvas = document.getElementById('screen');
  const state = document.getElementById('state');
  const back = document.getElementById('return');
  const text = document.getElementById('text');
  const capture = document.getElementById('capture');
  const stage = document.getElementById('stage');
  const KEYS = ['Enter', 'Backspace', 'Tab', 'Escape'];
  const controls = [text, document.getElementById('send'), ...KEYS.map((key) => document.getElementById('key-' + key))];
  const context = canvas.getContext('2d');
  canvas.style.maxWidth = '100%';
  canvas.style.outline = 'none';
  canvas.style.cursor = 'crosshair';
  canvas.style.border = '1px solid #888';
  canvas.style.boxSizing = 'border-box';
  canvas.style.display = 'block';
  // The field that takes the keyboard for the picture: there, but not seen. It is as tall as a line of 16 px, below which
  // a phone zooms into it.
  stage.style.position = 'relative';
  for (const [name, value] of Object.entries({ position: 'absolute', left: '0', top: '0', width: '1px', height: '1em', padding: '0', border: '0', opacity: '0', resize: 'none', overflow: 'hidden', fontSize: '16px' })) capture.style[name] = value;
  // A finger resting on the page must not select it, and two fingers zoom the page; one finger is the desktop's.
  for (const element of [document.body, canvas]) {
    element.style.userSelect = 'none';
    element.style.webkitUserSelect = 'none';
    element.style.webkitTouchCallout = 'none';
  }
  canvas.style.touchAction = 'pinch-zoom';
  document.body.style.fontFamily = 'system-ui, sans-serif';
  text.style.userSelect = 'text';
  text.style.webkitUserSelect = 'text';
  text.style.boxSizing = 'border-box';
  text.style.width = '100%';
  document.getElementById('name').style.fontSize = '18px';
  document.getElementById('name').style.margin = '4px 0';
  state.style.margin = '4px 0 8px';
  // Below 16 px a phone zooms into the field it types in; a finger needs a control of this height.
  for (const control of [...controls, back]) {
    control.style.fontSize = '16px';
    control.style.minHeight = '44px';
    control.style.margin = '4px 4px 4px 0';
  }

  let revision = 0;
  let owner = 'none';
  let epoch = 0;
  let ended = false;
  const headers = { 'x-viewer-proof': proof };

  // What went wrong with something the person did stays there until they do the next thing; the next picture does not wipe it.
  let trouble = '';
  const say = (text) => { state.textContent = trouble || text; };
  const complain = (text) => { trouble = text; say(text); };
  const mine = () => !ended && owner === 'human';

  const ENDED = new Set(['NOT_READY', 'DISCONNECTED_BY_SERVER', 'BAD_CONTROL', 'BAD_FRAME', 'CANCELLED']);

  async function post(path, body) {
    const response = await fetch(base + path, {
      method: 'POST',
      cache: 'no-store',
      credentials: 'same-origin',
      headers: { ...headers, 'content-type': 'application/json' },
      body: body === undefined ? '{}' : JSON.stringify(body),
    });
    if (!response.ok) return { status: 'VIEWER_UNAVAILABLE' };
    return response.json();
  }

  // One input at a time and in order, so that a click never overtakes the move before it. Moves that pile up while
  // one is in flight are replaced by the latest.
  let chain = Promise.resolve();
  let move = null;
  // What the person types on the picture is one line of changes, each made on the one before it. When it is not known that one
  // arrived, the ones after it would change something else: they are not sent, and nothing is sent twice.
  let line = 0;
  let waiting = false;
  const lost = () => {
    waiting = true;
    enable(false);
    line += 1;
    settle();
    complain('Some of what you typed may not have arrived. Wait for a new picture before typing again.');
  };
  const finishInput = (result, own) => {
    if (result.status === 'OK') return;
    if (own !== undefined && result.status !== 'NOT_CONTROLLER') { if (own === line) lost(); return; }
    if (result.status === 'UNKNOWN') { lost(); return; }
    if (result.status === 'NOT_CONTROLLER') {
      say(owner === 'human' ? 'Control moved; the next picture will say who has it.' : 'The AI has control');
    } else if (result.status === 'NOT_READY' || result.status === 'VIEWER_UNAVAILABLE') {
      complain('The desktop did not take that. Try again in a moment.');
    } else if (result.status === 'OUT_OF_BOUNDS') {
      say('That point is outside the desktop.');
    }
  };
  function send(input, own) {
    if (!mine()) return;
    const asked = epoch;
    chain = chain.then(() => (own !== undefined && own !== line ? { status: 'OK' } : post('/input', { epoch: asked, input })))
      // No answer: the desktop may have it.
      .catch(() => ({ status: 'UNKNOWN' })).then((result) => finishInput(result, own));
  }
  function sendMove(x, y) {
    if (!mine()) return;
    const queued = move !== null;
    move = { x, y };
    if (queued) return;
    const asked = epoch;
    chain = chain.then(() => {
      const point = move;
      move = null;
      return post('/input', { epoch: asked, input: { type: 'input_pointer', action: 'move', x: point.x, y: point.y } });
    }).then(finishInput, () => say('The connection was interrupted.'));
  }

  function point(event) {
    const box = canvas.getBoundingClientRect();
    const x = Math.floor(((event.clientX - box.left) * canvas.width) / box.width);
    const y = Math.floor(((event.clientY - box.top) * canvas.height) / box.height);
    return { x: Math.min(Math.max(x, 0), canvas.width - 1), y: Math.min(Math.max(y, 0), canvas.height - 1) };
  }
  const button = (event) => (event.button === 2 ? 'right' : event.button === 1 ? 'middle' : 'left');

  // A finger is not a mouse: when it touches it may be about to zoom with a second one. So nothing is pressed until it
  // lifts (a click where it touched) or moves (a drag from there), and a gesture the browser takes over presses nothing.
  const SLOP = 8;
  let finger = null;
  const press = (action, p) => send({ type: 'input_pointer', action, x: p.x, y: p.y, button: 'left' });
  function drop() {
    if (finger && finger.down) press('up', finger.last);
    finger = null;
  }
  canvas.addEventListener('pointermove', (event) => {
    const p = point(event);
    if (event.pointerType === 'touch') {
      if (!finger || finger.id !== event.pointerId) return;
      if (!finger.down) {
        if (Math.hypot(event.clientX - finger.x, event.clientY - finger.y) < SLOP) return;
        finger.down = true;
        press('down', finger.last);
      }
      finger.last = p;
    }
    sendMove(p.x, p.y);
  });
  canvas.addEventListener('pointercancel', (event) => { if (event.pointerType === 'touch') drop(); });
  // The keyboard stays with the hidden field: a press on the picture must not take it away, and a phone shows its keyboard
  // only for a field that is given the focus by the tap itself.
  canvas.addEventListener('mousedown', (event) => event.preventDefault());
  canvas.addEventListener('click', () => capture.focus({ preventScroll: true }));
  canvas.addEventListener('pointerdown', (event) => {
    trouble = '';
    settle();
    if (event.pointerType === 'touch') {
      drop();
      if (event.isPrimary) finger = { id: event.pointerId, x: event.clientX, y: event.clientY, last: point(event), down: false };
      return;
    }
    capture.focus({ preventScroll: true });
    canvas.setPointerCapture(event.pointerId);
    event.preventDefault();
    const p = point(event);
    send({ type: 'input_pointer', action: 'down', x: p.x, y: p.y, button: button(event) });
  });
  canvas.addEventListener('pointerup', (event) => {
    event.preventDefault();
    if (event.pointerType === 'touch') {
      if (!finger || finger.id !== event.pointerId) return;
      if (finger.down) finger.last = point(event);
      else press('down', finger.last);
      press('up', finger.last);
      finger = null;
      return;
    }
    const p = point(event);
    send({ type: 'input_pointer', action: 'up', x: p.x, y: p.y, button: button(event) });
  });
  canvas.addEventListener('contextmenu', (event) => event.preventDefault());
  canvas.addEventListener('wheel', (event) => {
    event.preventDefault();
    const scale = event.deltaMode === 1 ? 40 : event.deltaMode === 2 ? 400 : 1;
    const delta = Math.max(-256, Math.min(255, Math.round(-event.deltaY * scale * 1.2)));
    if (delta === 0) return;
    const p = point(event);
    send({ type: 'input_pointer', action: 'wheel', x: p.x, y: p.y, delta });
  }, { passive: false });

  // Keys the desktop's closed vocabulary has; anything else printable goes as text.
  const NAMED = new Set(['Enter', 'Tab', 'Escape', 'Backspace', 'Delete', 'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight',
    'Space', 'Home', 'End', 'PageUp', 'PageDown', 'Insert', 'AltLeft', 'AltRight', 'ControlLeft', 'ControlRight', 'MetaLeft', 'MetaRight', 'ShiftLeft', 'ShiftRight']);
  const known = (code) => NAMED.has(code) || /^Key[A-Z]$/.test(code) || /^Digit[0-9]$/.test(code) || /^F([1-9]|1[0-2])$/.test(code);

  // What the keyboard writes in the hidden field, as the desktop has it. An input method builds a syllable by changing what
  // is there (with composition events on a laptop, without them on an iPhone), so the desktop is given the difference: a
  // Backspace for each character that went and the text that came. The person sees the syllable grow there as it is typed.
  let written = [];
  let composing = false;
  const tap = (key, own) => send({ type: 'input_key', action: 'press', key, modifiers: [] }, own);
  capture.addEventListener('compositionstart', () => { composing = true; });
  capture.addEventListener('compositionend', () => { composing = false; });
  capture.addEventListener('input', () => {
    if (!mine() || waiting) { settle(); return; }
    trouble = '';
    const now = Array.from(capture.value);
    let same = 0;
    while (same < now.length && now[same] === written[same]) same += 1;
    for (let gone = written.length - same; gone > 0; gone -= 1) tap('Backspace', line);
    if (now.length > same) type(now.slice(same).join(''), line);
    written = now;
    // A line that was ended, or a long one between two words, is done with.
    if (!composing && (now.includes('\n') || (now.length > 200 && now.at(-1) === ' '))) settle();
  });
  // The caret of the desktop is about to be somewhere else: what was written stays there and is not changed any more.
  function settle() {
    // An input method that is still composing would go on with the old syllable at the new place.
    if (composing) { composing = false; capture.blur(); }
    written = [];
    capture.value = '';
  }

  // Keys that are down on the desktop. One whose release this page will not see is let go.
  const held = new Set();
  function release() {
    for (const key of held) send({ type: 'input_key', action: 'up', key, modifiers: [] });
    held.clear();
  }
  capture.addEventListener('blur', () => { release(); written = []; capture.value = ''; });

  // The name of the key to press on the desktop, or null when the character is the field's to take: a letter goes as its
  // key only where that key gives this very letter, so an input method, Caps Lock and other layouts keep their meaning.
  function keyOf(event) {
    const { code, key } = event;
    if (key === 'Dead' || key === 'Unidentified') return null;
    if (!known(code)) return NAMED.has(key) ? key : null;
    if (event.ctrlKey || event.metaKey || event.altKey || key.length > 1) return code;
    if (code === 'Space') return key === ' ' ? code : null;
    if (code.startsWith('Key')) return key === (event.shiftKey ? code[3] : code[3].toLowerCase()) ? code : null;
    return code.startsWith('Digit') && key === code[5] ? code : null;
  }
  capture.addEventListener('keydown', (event) => {
    if (!mine() || waiting) return;
    // Key code 229 is a key an input method took; what it makes of it comes as input.
    if (event.isComposing || composing || event.key === 'Process' || event.keyCode === 229) return;
    // A paste is sent as the text itself by the paste handler; the chord must not also reach the desktop.
    if ((event.ctrlKey || event.metaKey) && event.code === 'KeyV') return;
    const key = keyOf(event);
    if (key === null) return;
    // The field takes back what it has itself, a letter of a syllable at a time.
    if (key === 'Backspace' && capture.value && !event.ctrlKey && !event.metaKey && !event.altKey) return;
    event.preventDefault();
    trouble = '';
    if (!/^(Shift|Control|Alt|Meta)/.test(key)) settle();
    if (known(event.code)) {
      held.add(key);
      send({ type: 'input_key', action: 'down', key, modifiers: [] });
    } else tap(key);
  });
  capture.addEventListener('keyup', (event) => {
    if (!mine() || !held.has(event.code)) return;
    event.preventDefault();
    held.delete(event.code);
    send({ type: 'input_key', action: 'up', key: event.code, modifiers: [] });
    // A Mac does not tell of a letter that is let go while Command is down.
    if (/^Meta/.test(event.code)) release();
  });
  function type(value, own) {
    const lines = value.replace(/\r\n?/g, '\n').split('\n');
    lines.forEach((line, index) => {
      const clean = Array.from(line.replace(/[\u0000-\u001f\u007f-\u009f]/g, ''));
      for (let at = 0; at < clean.length; at += 512) send({ type: 'input_text', text: clean.slice(at, at + 512).join('') }, own);
      if (index < lines.length - 1) {
        tap('Enter', own);
      }
    });
  }
  document.addEventListener('paste', (event) => {
    if (!mine() || waiting || event.target === text) return;
    event.preventDefault();
    // The Ctrl of the paste is still down on the desktop, where it would make something else of the text.
    release();
    settle();
    trouble = '';
    line += 1;
    type((event.clipboardData && event.clipboardData.getData('text')) || '', line);
  });

  // For a keyboard that does not work with the picture: what is written here is typed on the desktop when it is sent.
  document.getElementById('type').addEventListener('submit', (event) => {
    event.preventDefault();
    if (!mine() || waiting) return;
    trouble = '';
    // One that was sent before and is still on its way stays valid: only what follows a lost one is not sent.
    type(text.value, line);
    text.value = '';
    text.focus();
  });
  for (const key of KEYS) {
    const control = document.getElementById('key-' + key);
    // Pressed while typing on the picture, it leaves the keyboard where it is.
    control.addEventListener('mousedown', (event) => event.preventDefault());
    control.addEventListener('click', () => {
      if (waiting) return;
      settle();
      send({ type: 'input_key', action: 'press', key, modifiers: [] });
    });
  }
  const enable = (on) => { for (const control of controls) control.disabled = !on; };
  enable(false);

  back.addEventListener('click', async () => {
    back.disabled = true;
    enable(false);
    // The answer is shown on the button the person just pressed: the state line sits above a large picture and is out
    // of sight once the page is scrolled or zoomed.
    back.textContent = 'Returning control';
    await chain.catch(() => {});
    let result;
    try { result = await post('/return'); } catch { result = { status: 'VIEWER_UNAVAILABLE' }; }
    ended = true;
    const answer = result.status === 'OK' ? 'Control is back with the AI. You can close this page.' : 'Control could not be handed back (' + result.status + '). You can close this page.';
    trouble = '';
    say(answer);
    back.textContent = answer;
  });

  async function pull() {
    while (!ended) {
      let wait = 150;
      try {
        const requestedLine = line;
        const response = await fetch(base + '/frame' + (revision ? '?since=' + revision : ''), {
          cache: 'no-store', credentials: 'same-origin', headers,
        });
        if (response.status === 200) {
          const bitmap = await createImageBitmap(await response.blob());
          if (canvas.width !== bitmap.width || canvas.height !== bitmap.height) {
            canvas.width = bitmap.width;
            canvas.height = bitmap.height;
          }
          context.drawImage(bitmap, 0, 0);
          if (bitmap.close) bitmap.close();
          const shown = Number(response.headers.get('x-frame-revision'));
          // A picture already on its way when the answer was lost may predate the input.
          if (waiting && requestedLine === line && shown > revision) {
            waiting = false;
            trouble = '';
          }
          revision = shown || revision;
          owner = response.headers.get('x-controller-owner') || 'none';
          epoch = Number(response.headers.get('x-controller-epoch')) || 0;
          say(owner === 'human' ? 'You have control' : owner === 'ai' ? 'The AI has control' : 'Waiting for the desktop.');
          back.disabled = owner !== 'human';
          enable(mine() && !waiting);
        } else if (response.status === 409) {
          const body = await response.json();
          if (ENDED.has(body.status)) {
            ended = true;
            say('The desktop is not available (' + body.status + ').');
          } else {
            say(body.status === 'WAITING' ? 'Waiting for the desktop.' : 'The desktop is busy (' + body.status + ').');
            wait = 500;
          }
        } else if (response.status !== 204) {
          ended = true;
          say('This page is no longer valid. Ask the AI for a new link.');
        }
      } catch {
        say('The connection was interrupted.');
        wait = 1000;
      }
      await new Promise((resolve) => setTimeout(resolve, wait));
    }
  }
  pull();
})();
