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
  const KEYS = ['Enter', 'Backspace', 'Tab', 'Escape'];
  const controls = [text, document.getElementById('send'), ...KEYS.map((key) => document.getElementById('key-' + key))];
  const context = canvas.getContext('2d');
  canvas.style.maxWidth = '100%';
  canvas.style.outline = 'none';
  canvas.style.cursor = 'crosshair';
  canvas.style.border = '1px solid #888';
  canvas.style.boxSizing = 'border-box';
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
  text.style.width = '100%';
  text.style.boxSizing = 'border-box';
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

  const say = (text) => { state.textContent = text; };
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
  const finishInput = (result) => {
    if (result.status === 'OK' || result.status === 'UNKNOWN') return;
    if (result.status === 'NOT_CONTROLLER') {
      say(owner === 'human' ? 'Control moved; the next picture will say who has it.' : 'The AI has control.');
    } else if (result.status === 'NOT_READY' || result.status === 'VIEWER_UNAVAILABLE') {
      say('The desktop is not available.');
    } else if (result.status === 'OUT_OF_BOUNDS') {
      say('That point is outside the desktop.');
    }
  };
  function send(input) {
    if (!mine()) return;
    const asked = epoch;
    chain = chain.then(() => post('/input', { epoch: asked, input })).then(finishInput, () => say('The desktop is not available.'));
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
    }).then(finishInput, () => say('The desktop is not available.'));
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
  canvas.addEventListener('pointerdown', (event) => {
    if (event.pointerType === 'touch') {
      event.preventDefault();
      drop();
      if (event.isPrimary) finger = { id: event.pointerId, x: event.clientX, y: event.clientY, last: point(event), down: false };
      return;
    }
    canvas.focus();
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

  canvas.addEventListener('keydown', (event) => {
    if (!mine()) return;
    // A paste is sent as the text itself by the paste handler; the chord must not also reach the desktop.
    if ((event.ctrlKey || event.metaKey) && event.code === 'KeyV') return;
    if (known(event.code)) {
      event.preventDefault();
      send({ type: 'input_key', action: 'down', key: event.code, modifiers: [] });
    } else if (event.key.length === 1 && !event.ctrlKey && !event.altKey && !event.metaKey) {
      event.preventDefault();
      send({ type: 'input_text', text: event.key });
    }
  });
  canvas.addEventListener('keyup', (event) => {
    if (!mine()) return;
    if ((event.ctrlKey || event.metaKey) && event.code === 'KeyV') return;
    if (known(event.code)) {
      event.preventDefault();
      send({ type: 'input_key', action: 'up', key: event.code, modifiers: [] });
    }
  });
  function type(value) {
    const lines = value.replace(/\r\n?/g, '\n').split('\n');
    lines.forEach((line, index) => {
      const clean = Array.from(line.replace(/[\u0000-\u001f\u007f-\u009f]/g, ''));
      for (let at = 0; at < clean.length; at += 512) send({ type: 'input_text', text: clean.slice(at, at + 512).join('') });
      if (index < lines.length - 1) {
        send({ type: 'input_key', action: 'press', key: 'Enter', modifiers: [] });
      }
    });
  }
  document.addEventListener('paste', (event) => {
    if (!mine() || event.target === text) return;
    event.preventDefault();
    type((event.clipboardData && event.clipboardData.getData('text')) || '');
  });

  // A phone shows its keyboard only for a field, and composes Korean and the like only in one: what is written there is
  // typed on the desktop when it is sent, and the field is emptied.
  document.getElementById('type').addEventListener('submit', (event) => {
    event.preventDefault();
    if (!mine()) return;
    type(text.value);
    text.value = '';
    text.focus();
  });
  for (const key of KEYS) {
    document.getElementById('key-' + key).addEventListener('click', () => send({ type: 'input_key', action: 'press', key, modifiers: [] }));
  }
  const enable = (on) => { for (const control of controls) control.disabled = !on; };
  enable(false);

  back.addEventListener('click', async () => {
    back.disabled = true;
    enable(false);
    // The answer is shown on the button the person just pressed: the state line sits above a large picture and is out
    // of sight once the page is scrolled or zoomed.
    back.textContent = 'Returning control…';
    await chain.catch(() => {});
    let result;
    try { result = await post('/return'); } catch { result = { status: 'VIEWER_UNAVAILABLE' }; }
    ended = true;
    const answer = result.status === 'OK' ? 'Control is back with the AI. You can close this page.' : 'Control could not be handed back (' + result.status + '). You can close this page.';
    say(answer);
    back.textContent = answer;
  });

  async function pull() {
    while (!ended) {
      let wait = 150;
      try {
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
          revision = Number(response.headers.get('x-frame-revision')) || revision;
          owner = response.headers.get('x-controller-owner') || 'none';
          epoch = Number(response.headers.get('x-controller-epoch')) || 0;
          say(owner === 'human' ? 'You have control.' : owner === 'ai' ? 'The AI has control.' : 'Waiting for the desktop.');
          back.disabled = owner !== 'human';
          enable(mine());
        } else if (response.status === 409) {
          const body = await response.json();
          if (ENDED.has(body.status)) {
            ended = true;
            say('The desktop is not available (' + body.status + ').');
          } else {
            say('The desktop is busy (' + body.status + ').');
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
