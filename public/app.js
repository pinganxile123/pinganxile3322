/* GhostLink Web · 前端逻辑
 * 加密全部在浏览器完成：X25519 协商 → XSalsa20-Poly1305。
 * 服务端只经手 { n, b } 两段 base64，无法解密。
 */
;(function () {
  'use strict'

  const $ = s => document.querySelector(s)
  const $$ = s => Array.prototype.slice.call(document.querySelectorAll(s))

  /* ------------------------------------------------------- 编解码 */

  function b64e(u8) {
    let s = ''
    for (let i = 0; i < u8.length; i += 0x8000) {
      s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000))
    }
    return btoa(s)
  }

  function b64d(s) {
    const bin = atob(s)
    const out = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
    return out
  }

  const enc = new TextEncoder()
  const dec = new TextDecoder()

  function hhmm(ts) {
    const d = new Date(ts)
    return ('0' + d.getHours()).slice(-2) + ':' + ('0' + d.getMinutes()).slice(-2)
  }

  function since(ts) {
    if (!ts) return '离线'
    const diff = Date.now() - ts
    if (diff < 60000) return '刚刚在线'
    if (diff < 3600000) return Math.floor(diff / 60000) + ' 分钟前在线'
    if (diff < 86400000) return Math.floor(diff / 3600000) + ' 小时前在线'
    return hhmm(ts) + ' 在线'
  }

  /* ------------------------------------------------------- 状态 */

  const LS_KEY = 'gl.v3'

  const state = {
    sk: null,
    me: null,
    token: null,
    room: null,
    msgs: [],
    shared: null,
    pin: '',
    busy: false,
    es: null,
    tickTimer: null,
    onlineTimer: null,
    heartTimer: null,
    pendingTimer: null,
    joinCode: (new URLSearchParams(location.search).get('c') || '').toUpperCase(),
    joined: false,
    pendingRead: {},
    imgCache: new Map(),
    viewingBid: ''
  }

  function readId() {
    try {
      return JSON.parse(localStorage.getItem(LS_KEY) || 'null')
    } catch (_) {
      return null
    }
  }

  function writeId(obj) {
    localStorage.setItem(LS_KEY, JSON.stringify(obj))
  }

  /* ------------------------------------------------------- API */

  async function api(name, body) {
    const headers = { 'content-type': 'application/json' }
    if (state.token) headers.authorization = 'Bearer ' + state.token
    const res = await fetch('/api/' + name, {
      method: 'POST',
      headers,
      body: JSON.stringify(body || {})
    })
    let j
    try {
      j = await res.json()
    } catch (_) {
      throw new Error('网络异常')
    }
    if (!j.ok) {
      const e = new Error(j.error || '请求失败')
      e.status = res.status
      throw e
    }
    return j.data
  }

  /* ------------------------------------------------------- 加解密 */

  async function deriveKey(pin, salt) {
    const km = await crypto.subtle.importKey('raw', enc.encode(pin), 'PBKDF2', false, ['deriveBits'])
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt, iterations: 120000, hash: 'SHA-256' },
      km,
      256
    )
    return new Uint8Array(bits)
  }

  async function createIdentity(pin, name) {
    const kp = nacl.box.keyPair()
    const salt = nacl.randomBytes(16)
    const key = await deriveKey(pin, salt)
    const nonce = nacl.randomBytes(24)
    const sealed = nacl.secretbox(kp.secretKey, nonce, key)

    const data = await api('register', { name, pubKey: b64e(kp.publicKey) })
    state.token = data.token
    state.sk = kp.secretKey

    writeId({
      id: data.id,
      token: data.token,
      name: data.name,
      pub: b64e(kp.publicKey),
      salt: b64e(salt),
      nonce: b64e(nonce),
      box: b64e(sealed),
      status: data.status,
      isAdmin: !!data.isAdmin
    })
    return data
  }

  async function unlockIdentity(pin) {
    const rec = readId()
    if (!rec) return false
    const key = await deriveKey(pin, b64d(rec.salt))
    const sk = nacl.secretbox.open(b64d(rec.box), b64d(rec.nonce), key)
    if (!sk) return false
    state.sk = sk
    state.token = rec.token
    return true
  }

  function peerShared(pubB64) {
    if (!pubB64 || !state.sk) return null
    try {
      return nacl.box.before(b64d(pubB64), state.sk)
    } catch (_) {
      return null
    }
  }

  function sealText(text) {
    const nonce = nacl.randomBytes(24)
    const box = nacl.box.after(enc.encode(text), nonce, state.shared)
    return { n: b64e(nonce), b: b64e(box) }
  }

  function sealBytes(u8) {
    const nonce = nacl.randomBytes(24)
    const box = nacl.box.after(u8, nonce, state.shared)
    return { n: b64e(nonce), b: b64e(box) }
  }

  function openBytes(n, b) {
    if (!state.shared) return null
    try {
      return nacl.box.open.after(b64d(b), b64d(n), state.shared)
    } catch (_) {
      return null
    }
  }

  function openText(n, b) {
    const raw = openBytes(n, b)
    return raw ? dec.decode(raw) : null
  }

  /* ------------------------------------------------------- 图片处理 */

  const IMG_MAX_SIDE = 1440
  const IMG_TARGET = 220 * 1024
  const IMG_HARD_MAX = 700 * 1024

  function loadImage(file) {
    return new Promise((resolve, reject) => {
      const url = URL.createObjectURL(file)
      const img = new Image()
      img.onload = () => {
        URL.revokeObjectURL(url)
        resolve(img)
      }
      img.onerror = () => {
        URL.revokeObjectURL(url)
        reject(new Error('这个格式打不开，换一张试试'))
      }
      img.src = url
    })
  }

  function drawTo(img, w, h) {
    const canvas = document.createElement('canvas')
    canvas.width = w
    canvas.height = h
    const ctx = canvas.getContext('2d')
    // 先铺深色底，避免 PNG 透明区编码后变黑块
    ctx.fillStyle = '#0b1020'
    ctx.fillRect(0, 0, w, h)
    ctx.drawImage(img, 0, 0, w, h)
    return canvas
  }

  // 本地压缩：优先保尺寸，压不下去就逐级降尺寸；仍然超标就拒发
  async function compressImage(file) {
    const img = await loadImage(file)
    const ow = img.naturalWidth || img.width
    const oh = img.naturalHeight || img.height
    if (!ow || !oh) throw new Error('图片读取失败')

    let best = null
    for (const maxSide of [IMG_MAX_SIDE, 1200, 1000, 840]) {
      const k = Math.min(1, maxSide / Math.max(ow, oh))
      const w = Math.max(1, Math.round(ow * k))
      const h = Math.max(1, Math.round(oh * k))
      const canvas = drawTo(img, w, h)

      for (const q of [0.82, 0.7, 0.58]) {
        const blob = await toBlob(canvas, q)
        if (!blob) continue
        if (!best || blob.size < best.size) best = blob
        if (blob.size <= IMG_TARGET) return { blob: blob, mime: blob.type || 'image/jpeg' }
      }
    }

    if (!best) throw new Error('图片处理失败')
    if (best.size > IMG_HARD_MAX) throw new Error('这张图压不下来，换一张试试')
    return { blob: best, mime: best.type || 'image/jpeg' }
  }

  function toBlob(canvas, q) {
    return new Promise(resolve => {
      if (!canvas.toBlob) return resolve(null)
      canvas.toBlob(b => {
        // 不支持 WebP 的浏览器会悄悄吐 PNG，那个体积太大，退回 JPEG
        if (b && b.type === 'image/png') {
          canvas.toBlob(b2 => resolve(b2), 'image/jpeg', q)
          return
        }
        resolve(b)
      }, 'image/webp', q)
    })
  }

  // 解密后的图片做对象 URL 缓存，重复渲染不会反复下载
  function ensureImg(bid) {
    const rec = state.imgCache.get(bid)
    if (rec && rec.url) return Promise.resolve(rec.url)
    if (rec && rec.p) return rec.p
    // 刚失败过就别反复打接口
    if (rec && rec.failAt && Date.now() - rec.failAt < 15000) return Promise.resolve(null)

    const p = (async () => {
      try {
        const res = await fetch(
          '/api/blob?bid=' + encodeURIComponent(bid) + '&token=' + encodeURIComponent(state.token),
          { cache: 'no-store' }
        )
        if (!res.ok) {
          state.imgCache.set(bid, { failAt: Date.now() })
          return null
        }
        const j = await res.json()
        if (!j.ok) {
          state.imgCache.set(bid, { failAt: Date.now() })
          return null
        }
        const raw = openBytes(j.data.n, j.data.b)
        if (!raw) {
          state.imgCache.set(bid, { failAt: Date.now() })
          return null
        }
        const url = URL.createObjectURL(new Blob([raw], { type: j.data.y || 'image/jpeg' }))
        state.imgCache.set(bid, { url: url })
        return url
      } catch (_) {
        state.imgCache.set(bid, { failAt: Date.now() })
        return null
      }
    })()

    state.imgCache.set(bid, { p: p })
    return p
  }

  function revokeImg(bid) {
    const rec = state.imgCache.get(bid)
    if (rec && rec.url) {
      try {
        URL.revokeObjectURL(rec.url)
      } catch (_) {}
    }
    state.imgCache.delete(bid)
    if (state.viewingBid === bid) closeViewer()
  }

  function revokeAllImg() {
    state.imgCache.forEach(rec => {
      if (rec && rec.url) {
        try {
          URL.revokeObjectURL(rec.url)
        } catch (_) {}
      }
    })
    state.imgCache.clear()
  }

  /* ------------------------------------------------------- 界面工具 */

  function show(id) {
    $$('.screen').forEach(el => el.classList.toggle('active', el.id === id))
    $('#modal').classList.remove('on')
  }

  function openSheet(id) {
    $('#' + id).classList.add('active')
  }

  function closeSheet(id) {
    $('#' + id).classList.remove('active')
  }

  let toastTimer = null
  function toast(msg) {
    const el = $('#toast')
    el.textContent = msg
    el.classList.add('on')
    clearTimeout(toastTimer)
    toastTimer = setTimeout(() => el.classList.remove('on'), 1900)
  }

  function closeModal() {
    $('#modal').classList.remove('on')
  }

  function modal(html) {
    $('#modalBox').innerHTML = html
    $('#modal').classList.add('on')
  }

  /* ------------------------------------------------------- 广告页 */

  let adLeft = 3
  let adTimer = null

  function startSplash() {
    adLeft = 3
    $('#adSkip').textContent = '跳过 3'
    clearInterval(adTimer)
    adTimer = setInterval(() => {
      adLeft--
      if (adLeft <= 0) {
        clearInterval(adTimer)
        $('#adSkip').textContent = '跳过'
        $('#adSkip').classList.add('ready')
        return
      }
      $('#adSkip').textContent = '跳过 ' + adLeft
    }, 1000)

    $('#adSkip').onclick = () => {
      clearInterval(adTimer)
      enterGame()
    }

    setTimeout(() => {
      if ($('#splash').classList.contains('active')) {
        clearInterval(adTimer)
        enterGame()
      }
    }, 4200)
  }

  function enterGame() {
    show('game')
    const rec = readId()
    if (!rec) {
      // 没有身份：给一次轻提示，指向底部广告条
      setTimeout(() => {
        $('#adbar').style.boxShadow = '0 0 0 1px rgba(79,240,200,.55), 0 0 24px rgba(79,240,200,.25)'
        toast('长按下方广告可领取新手礼包')
        setTimeout(() => ($('#adbar').style.boxShadow = ''), 5200)
      }, 900)
    }
  }

  /* ------------------------------------------------------- 游戏装饰 */

  let energy = 128
  let combo = 0
  let comboAt = 0
  let quest = 7
  let ringPct = 0.35

  const RING_LEN = 540

  function setRing(pct) {
    ringPct = Math.max(0, Math.min(1, pct))
    const el = $('#coreProg')
    if (el) el.style.strokeDashoffset = String(RING_LEN * (1 - ringPct))
  }

  function bindCore() {
    const core = $('#coreHit')
    core.addEventListener('pointerdown', () => {
      $('.core').classList.add('press')
      energy += 1 + Math.floor(Math.random() * 3)
      quest = Math.min(20, quest + 1)
      const now = Date.now()
      combo = now - comboAt < 1200 ? combo + 1 : 1
      comboAt = now
      $('#energy').textContent = energy
      $('#coin').textContent = (1280 + energy).toLocaleString('en-US')
      $('#qCount').textContent = quest + '/20'
      $('#qBar').style.width = (quest / 20) * 100 + '%'
      setRing(ringPct + 0.018)
      if (combo >= 3) {
        const c = $('#combo')
        c.textContent = 'COMBO ×' + combo
        c.classList.add('on')
        clearTimeout(c._t)
        c._t = setTimeout(() => c.classList.remove('on'), 1100)
      }
      if (quest >= 20) {
        quest = 0
        $('#lv').textContent = Number($('#lv').textContent) + 1
      }
    })
    core.addEventListener('pointerup', () => $('.core').classList.remove('press'))
    core.addEventListener('pointercancel', () => $('.core').classList.remove('press'))
  }

  /* ------------------------------------------------------- 隐藏入口 */

  let holdTimer = null
  let holding = false

  function bindSecretEntry() {
    const bar = $('#adbar')
    const fill = $('#adFill')

    const cancel = () => {
      if (!holding) return
      holding = false
      clearTimeout(holdTimer)
      bar.classList.remove('holding')
      fill.style.transition = 'none'
      fill.style.width = '0%'
      requestAnimationFrame(() => {
        fill.style.transition = ''
      })
    }

    bar.addEventListener('pointerdown', e => {
      e.preventDefault()
      holding = true
      bar.classList.add('holding')
      fill.style.width = '0%'
      holdTimer = setTimeout(() => {
        holding = false
        bar.classList.remove('holding')
        fill.style.width = '0%'
        requestGate()
      }, 2400)
    })

    bar.addEventListener('pointerup', cancel)
    bar.addEventListener('pointercancel', cancel)
    bar.addEventListener('pointerleave', cancel)
  }

  function requestGate() {
    const rec = readId()
    if (rec) {
      state.token = rec.token
      state.pin = ''
      renderDots('#unlockDots', 0)
      $('#unlockErr').textContent = ''
      openSheet('unlock')
    } else {
      state.pin = ''
      renderDots('#authDots', 0)
      $('#authErr').textContent = ''
      $('#authFoot').textContent = '6 位数字，用于每次进入时解锁'
      openSheet('auth')
    }
  }

  /* ------------------------------------------------------- 键盘 */

  function renderDots(sel, n) {
    const dots = $$(sel + ' i')
    dots.forEach((d, i) => d.classList.toggle('on', i < n))
  }

  function shake(sel) {
    const el = $(sel)
    el.classList.add('shake')
    setTimeout(() => el.classList.remove('shake'), 360)
  }

  function buildPad(sel, onKey) {
    const keys = ['1', '2', '3', '4', '5', '6', '7', '8', '9', '清空', '0', '⌫']
    const pad = $(sel)
    pad.innerHTML = ''
    keys.forEach(k => {
      const b = document.createElement('button')
      b.textContent = k
      if (k === '清空' || k === '⌫') b.className = 'fn'
      b.type = 'button'
      b.addEventListener('click', () => onKey(k))
      pad.appendChild(b)
    })
  }

  /* ------------------------------------------------------- 解锁 / 注册 */

  function bindUnlock() {
    buildPad('#unlockPad', k => {
      if (state.busy) return
      if (k === '⌫') state.pin = state.pin.slice(0, -1)
      else if (k === '清空') state.pin = ''
      else if (state.pin.length < 6) state.pin += k
      $('#unlockErr').textContent = ''
      renderDots('#unlockDots', state.pin.length)
      if (state.pin.length === 6) doUnlock()
    })
  }

  async function doUnlock() {
    state.busy = true
    const pin = state.pin
    const good = await unlockIdentity(pin).catch(() => false)
    if (!good) {
      state.busy = false
      state.pin = ''
      renderDots('#unlockDots', 0)
      shake('#unlockDots')
      $('#unlockErr').textContent = '口令不正确'
      return
    }
    let me
    try {
      me = await api('me')
    } catch (e) {
      state.busy = false
      state.pin = ''
      renderDots('#unlockDots', 0)
      $('#unlockErr').textContent = e.message
      return
    }
    state.me = me
    state.busy = false
    state.pin = ''
    closeSheet('unlock')
    const rec = readId()
    if (rec) writeId(Object.assign(rec, { status: me.status, isAdmin: me.isAdmin }))
    routeByStatus()
  }

  function bindAuth() {
    buildPad('#authPad', k => {
      if (state.busy) return
      if (k === '⌫') state.pin = state.pin.slice(0, -1)
      else if (k === '清空') state.pin = ''
      else if (state.pin.length < 6) state.pin += k
      $('#authErr').textContent = ''
      $('#authFoot').textContent = '6 位数字，用于每次进入时解锁'
      renderDots('#authDots', state.pin.length)
      if (state.pin.length === 6) doRegister()
    })
  }

  async function doRegister() {
    state.busy = true
    const pin = state.pin
    const name = ($('#nick').value || '').trim()
    $('#authFoot').textContent = '正在生成本机密钥…'
    let data
    try {
      data = await createIdentity(pin, name)
    } catch (e) {
      state.busy = false
      state.pin = ''
      renderDots('#authDots', 0)
      $('#authErr').textContent = e.message
      $('#authFoot').textContent = '6 位数字，用于每次进入时解锁'
      return
    }
    state.me = { id: data.id, name: data.name, status: data.status, isAdmin: data.isAdmin }
    state.busy = false
    state.pin = ''
    closeSheet('auth')
    toast('存档已创建')
    routeByStatus()
  }

  function routeByStatus() {
    if (!state.me) return goLock()
    if (state.me.status === 'approved') {
      show('list')
      startHeartbeat()
      startSSE()
      loadRooms().then(maybeJoinByLink)
    } else if (state.me.status === 'pending') {
      const rec = readId()
      const tag = rec ? rec.id.slice(-4).toUpperCase() : '----'
      $('#pendTag').textContent = tag
      show('pending')
      startPendingPoll()
    } else {
      goLock()
      toast('账号未启用')
    }
  }

  async function enterByLink() {
    if (!state.joinCode) return
    if (!state.me || state.me.status !== 'approved') return requestGate()
    if (state.joined) return
    state.joined = true
    try {
      const r = await api('joinRoom', { code: state.joinCode })
      $('#notice').hidden = true
      await loadRooms()
      await openRoom(r.roomId)
    } catch (e) {
      toast(e.message)
    }
  }

  const maybeJoinByLink = enterByLink

  function startPendingPoll() {
    clearInterval(state.pendingTimer)
    state.pendingTimer = setInterval(async () => {
      try {
        const me = await api('me')
        if (me.status === 'approved') {
          clearInterval(state.pendingTimer)
          state.me = me
          toast('已通过审核')
          routeByStatus()
        } else if (me.status === 'rejected') {
          clearInterval(state.pendingTimer)
          toast('申请已被拒绝')
          goLock()
        }
      } catch (_) {}
    }, 3000)
  }

  function goLock() {
    stopAll()
    state.sk = null
    state.me = null
    state.msgs = []
    state.room = null
    state.shared = null
    show('game')
  }

  /* ------------------------------------------------------- SSE */

  function startSSE() {
    if (!state.token || state.es) return
    const es = new EventSource('/api/events?token=' + encodeURIComponent(state.token))
    state.es = es
    es.onmessage = ev => {
      let d
      try {
        d = JSON.parse(ev.data)
      } catch (_) {
        return
      }
      onPush(d)
    }
    es.onerror = () => {
      // EventSource 会自动重连，这里只需要避免重复实例
    }
  }

  function stopSSE() {
    if (state.es) {
      state.es.close()
      state.es = null
    }
  }

  function onPush(d) {
    if (d.type === 'msg') {
      if (state.room && state.room.id === d.roomId) {
        const m = ingest(d.msg)
        if (m) {
          render()
          markRead()
        }
      } else {
        toast('收到一条消息')
        if ($('#list').classList.contains('active')) loadRooms()
      }
    } else if (d.type === 'read') {
      if (state.room && state.room.id === d.roomId) {
        let hit = false
        state.msgs.forEach(m => {
          if (d.ids.indexOf(m.id) >= 0 && !m.readAt) {
            m.readAt = d.at
            hit = true
          }
        })
        if (hit) {
          render()
        } else {
          // 自己刚发出的消息还在用临时 id，先把回执存着
          d.ids.forEach(id => (state.pendingRead[id] = d.at))
        }
      }
    } else if (d.type === 'burn') {
      if (state.room && state.room.id === d.roomId) {
        state.msgs.forEach(m => {
          if (d.ids.indexOf(m.id) >= 0 && m.bid) revokeImg(m.bid)
        })
        state.msgs = state.msgs.filter(m => d.ids.indexOf(m.id) < 0)
        render()
      }
    } else if (d.type === 'ttl') {
      if (state.room && state.room.id === d.roomId) {
        state.room.ttl = d.ttl
        render()
        updateSub()
      }
    } else if (d.type === 'notice') {
      if (state.room && state.room.id === d.roomId) {
        pushSys(d.text)
      }
    } else if (d.type === 'peer') {
      if (state.room && state.room.id === d.roomId) {
        refreshRoom()
      }
    } else if (d.type === 'leave') {
      if (state.room && state.room.id === d.roomId) {
        pushSys('对方已解除会话')
      }
    } else if (d.type === 'status') {
      if (d.status === 'approved') {
        toast('已通过审核')
        api('me').then(me => {
          state.me = me
          routeByStatus()
        })
      }
    }
  }

  /* ------------------------------------------------------- 列表 */

  let rooms = []

  async function loadRooms() {
    try {
      rooms = await api('rooms')
    } catch (e) {
      if (e.status === 401) return goLock()
      rooms = []
    }
    renderRooms()
    if (state.me && state.me.isAdmin) loadPending()
  }

  function renderRooms() {
    const body = $('#listBody')
    body.innerHTML = ''
    $('#listEmpty').classList.toggle('hide', rooms.length > 0)

    rooms.forEach(r => {
      const row = document.createElement('div')
      row.className = 'row'
      row.innerHTML =
        '<div class="av">' +
        (r.partner ? r.partner.slice(0, 1) : '?') +
        '<i class="on ' + (r.online ? 'show' : '') + '"></i>' +
        '</div>' +
        '<div class="row-main">' +
        '<div class="row-top"><span class="row-name"></span><span class="row-time">' +
        (r.lastAt ? hhmm(r.lastAt) : '') +
        '</span></div>' +
        '<div class="row-sub ' + (r.joined ? '' : 'wait') + '"></div>' +
        '</div>'
      row.querySelector('.row-name').textContent = r.partner || '新会话'
      row.querySelector('.row-sub').textContent = r.joined
        ? r.online
          ? '在线'
          : r.lastSeen
          ? since(r.lastSeen)
          : '等待对方'
        : '等待对方加入 · ' + r.code
      row.addEventListener('click', () => openRoom(r.id))
      body.appendChild(row)
    })
  }

  async function loadPending() {
    if (!state.me || !state.me.isAdmin) return
    try {
      const list = await api('pending')
      const badge = $('#badge')
      badge.hidden = list.length === 0
      badge.textContent = list.length
      return list
    } catch (_) {
      return []
    }
  }

  /* ------------------------------------------------------- 新建 / 加入 */

  function bindNew() {
    $('#btnNew').addEventListener('click', () => {
      const admin = state.me && state.me.isAdmin
      const n = Number($('#badge').textContent || 0)
      let html = '<div class="mb-title">新建会话</div>'
      html += '<div class="mb-row" data-act="create">生成配对码<span class="v">›</span></div>'
      html += '<div class="mb-row" data-act="join">输入配对码<span class="v">›</span></div>'
      if (admin) html += '<div class="mb-row" data-act="admin">注册审核' + (n ? '（' + n + '）' : '') + '<span class="v">›</span></div>'
      html += '<div class="mb-cancel" data-act="cancel">取消</div>'
      modal(html)

      const box = $('#modalBox')
      box.querySelectorAll('[data-act]').forEach(el => {
        el.addEventListener('click', () => {
          const act = el.dataset.act
          closeModal()
          if (act === 'create') doCreate()
          if (act === 'join') askCode()
          if (act === 'admin') openAdmin()
        })
      })
    })
  }

  async function doCreate() {
    let r
    try {
      r = await api('createRoom', { ttl: 10 })
    } catch (e) {
      return toast(e.message)
    }
    await loadRooms()
    modal(
      '<div class="mb-title">把配对码发给对方</div>' +
        '<div class="code-box"><div class="code-big">' + r.code + '</div>' +
        '<div class="code-tip">对方输入后自动建立加密会话</div></div>' +
        '<div class="mb-row" data-act="copy">复制配对码<span class="v">复制</span></div>' +
        '<div class="mb-row" data-act="enter">进入会话<span class="v">›</span></div>' +
        '<div class="mb-cancel" data-act="close">关闭</div>'
    )
    $('#modalBox').querySelector('[data-act="copy"]').onclick = () => {
      copy(r.code)
      closeModal()
    }
    $('#modalBox').querySelector('[data-act="enter"]').onclick = () => {
      closeModal()
      openRoom(r.roomId)
    }
    $('#modalBox').querySelector('[data-act="close"]').onclick = closeModal
  }

  function askCode() {
    modal(
      '<div class="mb-title">输入对方的配对码</div>' +
        '<input id="codeInput" class="nick" maxlength="6" placeholder="6 位配对码" style="text-transform:uppercase;letter-spacing:6px;text-align:center" autocomplete="off">' +
        '<div class="sheet-err" id="codeErr"></div>' +
        '<div class="mb-row" data-act="go">确认加入<span class="v">›</span></div>' +
        '<div class="mb-cancel" data-act="cancel">取消</div>'
    )
    const inp = $('#codeInput')
    inp.focus()
    const go = async () => {
      const code = inp.value.trim().toUpperCase()
      if (code.length !== 6) return ($('#codeErr').textContent = '配对码是 6 位')
      try {
        const r = await api('joinRoom', { code })
        closeModal()
        await loadRooms()
        openRoom(r.roomId)
      } catch (e) {
        $('#codeErr').textContent = e.message
      }
    }
    $('#modalBox').querySelector('[data-act="go"]').onclick = go
    $('#modalBox').querySelector('[data-act="cancel"]').onclick = closeModal
    inp.addEventListener('keydown', e => {
      if (e.key === 'Enter') go()
    })
  }

  function copy(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(
        () => toast('已复制'),
        () => toast('复制失败')
      )
    } else {
      const ta = document.createElement('textarea')
      ta.value = text
      document.body.appendChild(ta)
      ta.select()
      document.execCommand('copy')
      document.body.removeChild(ta)
      toast('已复制')
    }
  }

  /* ------------------------------------------------------- 聊天 */

  function ingest(raw) {
    if (!raw || state.msgs.some(m => m.id === raw.id)) return null
    const mine = raw.from === state.me.id
    const img = raw.t === 'i'
    const m = {
      id: raw.id,
      mine,
      img,
      bid: img ? raw.bid || '' : '',
      text: img ? '' : openText(raw.n, raw.b),
      at: raw.at,
      readAt: raw.readAt || 0
    }
    state.msgs.push(m)
    return m
  }

  async function openRoom(id) {
    stopRoomTimers()
    let room
    try {
      room = await api('room', { roomId: id })
    } catch (e) {
      return toast(e.message)
    }
    state.room = { id, code: room.code, ttl: room.ttl || 0, partner: room.partner, joined: !!room.partnerKey }
    state.shared = peerShared(room.partnerKey)
    state.msgs = []

    $('#chatName').textContent = room.partner || '新会话'
    $('#waitbar').hidden = !!room.partnerKey
    $('#waitCode').textContent = room.code
    $('.compose').style.display = room.partnerKey ? '' : 'none'
    $('#input').value = ''
    $('#feedInner').innerHTML = ''

    show('chat')
    updateSub()

    let list = []
    try {
      list = await api('history', { roomId: id })
    } catch (_) {}
    list.forEach(ingest)
    render()
    markRead()

    startTick()
    startOnlinePoll()

    if (!room.partnerKey) startWaiting()
  }

  async function refreshRoom() {
    if (!state.room) return
    try {
      const room = await api('room', { roomId: state.room.id })
      state.room.code = room.code
      state.room.ttl = room.ttl || 0
      state.room.partner = room.partner
      state.room.joined = !!room.partnerKey
      if (room.partnerKey && !state.shared) {
        state.shared = peerShared(room.partnerKey)
        $('.compose').style.display = ''
        $('#waitbar').hidden = true
        $('#chatName').textContent = room.partner || '新会话'
        toast('对方已加入')
        const list = await api('history', { roomId: state.room.id })
        state.msgs = []
        list.forEach(ingest)
        render()
        markRead()
      }
      updateSub()
    } catch (_) {}
  }

  function startWaiting() {
    state.waitTimer = setInterval(refreshRoom, 3000)
  }

  function startOnlinePoll() {
    const pull = async () => {
      if (!state.room) return
      try {
        const d = await api('online', { roomId: state.room.id })
        state.online = d.online
        state.lastSeen = d.lastSeen
        updateSub()
      } catch (_) {}
    }
    pull()
    state.onlineTimer = setInterval(pull, 8000)
  }

  function updateSub() {
    if (!state.room) return
    let s
    if (!state.room.joined) s = '等待连接'
    else s = state.online ? '在线' : since(state.lastSeen)
    if (state.room.ttl > 0) s += ' · 阅后即焚 ' + state.room.ttl + 's'
    $('#chatSub').textContent = s
  }

  function startTick() {
    clearInterval(state.tickTimer)
    state.tickTimer = setInterval(tickBurn, 1000)
    tickBurn()
  }

  function tickBurn() {
    if (!state.room || !state.room.ttl) return
    const now = Date.now()
    const ttl = state.room.ttl * 1000
    const dead = []
    state.msgs.forEach(m => {
      if (!m.readAt) return
      const left = Math.ceil((m.readAt + ttl - now) / 1000)
      if (left <= 0) {
        dead.push(m.id)
        return
      }
      const fuse = $('#feedInner .fuse[data-mid="' + m.id + '"]')
      if (fuse) fuse.textContent = '◈ ' + left + 's'
      const node = $('#feedInner .msg[data-mid="' + m.id + '"]')
      if (node) node.classList.toggle('dying', left <= 3)
      if (state.viewingBid && m.bid === state.viewingBid) updateViewerFuse(m)
    })
    if (dead.length) {
      const deadMsgs = state.msgs.filter(m => dead.indexOf(m.id) >= 0)
      state.msgs = state.msgs.filter(m => dead.indexOf(m.id) < 0)
      deadMsgs.forEach(m => m.bid && revokeImg(m.bid))
      dead.forEach(id => {
        const el = $('#feedInner .msg[data-mid="' + id + '"]')
        if (el) el.remove()
      })
      api('burn', { roomId: state.room.id, ids: dead }).catch(() => {})
    }
  }

  function markRead() {
    if (!state.room) return
    const ids = state.msgs.filter(m => !m.mine && !m.readAt).map(m => m.id)
    if (!ids.length) return
    api('read', { roomId: state.room.id, ids })
      .then(d => {
        ids.forEach(id => {
          const m = state.msgs.find(x => x.id === id)
          if (m) m.readAt = d.at
        })
        render()
      })
      .catch(() => {})
  }

  function render() {
    const inner = $('#feedInner')
    inner.innerHTML = ''
    state.msgs.forEach(m => inner.appendChild(msgNode(m)))
    scrollEnd()
  }

  function msgNode(m) {
    const wrap = document.createElement('div')
    wrap.className = 'msg ' + (m.mine ? 'mine' : 'their') + (m.img ? ' img-msg' : '')
    wrap.dataset.mid = m.id

    const bubble = document.createElement('div')
    bubble.className = 'bubble' + (m.img ? ' pic-b' : '')
    if (m.img) {
      bubble.appendChild(imgSlot(m))
    } else {
      bubble.textContent = m.text === null ? '无法解密' : m.text
      if (m.text === null) bubble.style.opacity = '0.5'
    }
    wrap.appendChild(bubble)

    const meta = document.createElement('div')
    meta.className = 'meta'

    if (state.room && state.room.ttl && m.readAt) {
      const left = Math.max(0, Math.ceil((m.readAt + state.room.ttl * 1000 - Date.now()) / 1000))
      if (left > 0) {
        const fuse = document.createElement('span')
        fuse.className = 'fuse'
        fuse.dataset.mid = m.id
        fuse.textContent = '◈ ' + left + 's'
        meta.appendChild(fuse)
      }
      if (left <= 3) wrap.classList.add('dying')
    }

    if (m.mine && !m.pending) {
      const rd = document.createElement('span')
      rd.className = 'rd' + (m.readAt ? ' done' : '')
      rd.textContent = m.readAt ? '已读' : '未读'
      meta.appendChild(rd)
    }

    const tm = document.createElement('span')
    tm.textContent = hhmm(m.at)
    meta.appendChild(tm)

    wrap.appendChild(meta)
    return wrap
  }

  // 图片位：已解密就直接给 <img>，没解就占位并异步拉密文
  function imgSlot(m) {
    const cached = m.bid ? state.imgCache.get(m.bid) : null
    if (cached && cached.url) return buildImg(cached.url, m)

    const ph = document.createElement('div')
    ph.className = 'imgph'
    if (m.pending || !m.bid) {
      ph.textContent = '加密中…'
      return ph
    }

    ensureImg(m.bid).then(url => {
      if (!url) {
        ph.classList.add('fail')
        ph.textContent = '图片已焚毁'
        return
      }
      if (ph.parentNode) ph.parentNode.replaceChild(buildImg(url, m), ph)
    })
    return ph
  }

  function buildImg(url, m) {
    const im = document.createElement('img')
    im.src = url
    im.alt = ''
    im.addEventListener('click', () => openViewer(m))
    return im
  }

  function openViewer(m) {
    if (!m.bid) return
    const rec = state.imgCache.get(m.bid)
    if (!rec || !rec.url) return
    state.viewingBid = m.bid
    $('#viewerImg').src = rec.url
    updateViewerFuse(m)
    $('#viewer').classList.add('on')
  }

  function updateViewerFuse(m) {
    if (!state.room || !state.room.ttl || !m.readAt) {
      $('#viewerFuse').textContent = ''
      return
    }
    const left = Math.max(0, Math.ceil((m.readAt + state.room.ttl * 1000 - Date.now()) / 1000))
    $('#viewerFuse').textContent = left > 0 ? '◈ ' + left + 's 后焚毁' : ''
  }

  function closeViewer() {
    state.viewingBid = ''
    $('#viewer').classList.remove('on')
    $('#viewerImg').removeAttribute('src')
  }

  function pushSys(text) {
    const el = document.createElement('div')
    el.className = 'sys'
    el.textContent = text
    $('#feedInner').appendChild(el)
    scrollEnd()
  }

  function scrollEnd() {
    const feed = $('#feed')
    requestAnimationFrame(() => {
      feed.scrollTop = feed.scrollHeight
    })
  }

  function bindSend() {
    const send = async () => {
      const inp = $('#input')
      const text = inp.value.trim()
      if (!text) return
      if (!state.shared) return toast('对方还没加入')
      inp.value = ''
      const sealed = sealText(text)
      const fake = {
        id: 'tmp_' + Date.now(),
        mine: true,
        text,
        at: Date.now(),
        readAt: 0
      }
      state.msgs.push(fake)
      render()
      try {
        const r = await api('send', { roomId: state.room.id, n: sealed.n, b: sealed.b })
        fake.id = r.id
        fake.at = r.at
        if (state.pendingRead[r.id]) {
          fake.readAt = state.pendingRead[r.id]
          delete state.pendingRead[r.id]
        }
        render()
      } catch (e) {
        state.msgs = state.msgs.filter(m => m !== fake)
        render()
        inp.value = text
        toast(e.message)
      }
    }
    $('#btnSend').addEventListener('click', send)
    $('#input').addEventListener('keydown', e => {
      if (e.key === 'Enter') send()
    })
  }

  /* ------------------------------------------------------- 发照片 */

  function bindPic() {
    const pick = $('#filePick')

    $('#btnPic').addEventListener('click', () => {
      if (!state.shared) return toast('对方还没加入')
      pick.value = ''
      pick.click()
    })

    pick.addEventListener('change', () => {
      const f = pick.files && pick.files[0]
      if (f) sendImage(f)
    })
  }

  async function sendImage(file) {
    if (!state.shared || !state.room) return toast('对方还没加入')
    if (!/^image\//.test(file.type || '')) return toast('只能发图片')

    const fake = {
      id: 'tmp_' + Date.now(),
      mine: true,
      img: true,
      bid: '',
      pending: true,
      text: '',
      at: Date.now(),
      readAt: 0
    }
    state.msgs.push(fake)
    render()
    scrollEnd()

    try {
      const { blob, mime } = await compressImage(file)
      const u8 = new Uint8Array(await blob.arrayBuffer())
      if (!u8.length) throw new Error('图片是空的')

      const sealed = sealBytes(u8)
      const up = await api('blob', { roomId: state.room.id, n: sealed.n, b: sealed.b, y: mime })

      // 自己的图先用本地对象 URL 显示，省掉一次下载解密
      state.imgCache.set(up.bid, { url: URL.createObjectURL(blob) })
      fake.bid = up.bid
      fake.pending = false
      render()

      const r = await api('send', { roomId: state.room.id, t: 'i', bid: up.bid })
      fake.id = r.id
      fake.at = r.at
      if (state.pendingRead[r.id]) {
        fake.readAt = state.pendingRead[r.id]
        delete state.pendingRead[r.id]
      }
      render()
    } catch (e) {
      state.msgs = state.msgs.filter(m => m !== fake)
      render()
      toast(e && e.message ? e.message : '照片发送失败')
    }
  }

  function bindChat() {
    $('#btnBack').addEventListener('click', () => {
      stopRoomTimers()
      state.room = null
      state.msgs = []
      show('list')
      loadRooms()
    })

    $('#btnCopy').addEventListener('click', () => copy($('#waitCode').textContent))

    $('#btnMore').addEventListener('click', () => {
      const ttl = state.room ? state.room.ttl : 0
      modal(
        '<div class="mb-title">会话设置</div>' +
          '<div class="mb-row" data-ttl="0">关闭阅后即焚<span class="v">' + (ttl === 0 ? '当前' : '') + '</span></div>' +
          '<div class="mb-row" data-ttl="5">5 秒<span class="v">' + (ttl === 5 ? '当前' : '') + '</span></div>' +
          '<div class="mb-row" data-ttl="10">10 秒<span class="v">' + (ttl === 10 ? '当前' : '') + '</span></div>' +
          '<div class="mb-row" data-ttl="30">30 秒<span class="v">' + (ttl === 30 ? '当前' : '') + '</span></div>' +
          '<div class="mb-row" data-ttl="60">1 分钟<span class="v">' + (ttl === 60 ? '当前' : '') + '</span></div>' +
          '<div class="mb-row" data-act="shot">发送截屏提醒<span class="v">›</span></div>' +
          '<div class="mb-row danger" data-act="leave">解除会话</div>' +
          '<div class="mb-cancel" data-act="cancel">取消</div>'
      )
      $('#modalBox').querySelectorAll('[data-ttl]').forEach(el => {
        el.addEventListener('click', async () => {
          const v = Number(el.dataset.ttl)
          closeModal()
          try {
            await api('setTtl', { roomId: state.room.id, ttl: v })
            state.room.ttl = v
            render()
            updateSub()
            toast(v ? '阅后即焚 ' + v + ' 秒' : '已关闭阅后即焚')
          } catch (e) {
            toast(e.message)
          }
        })
      })
      $('#modalBox').querySelector('[data-act="shot"]').onclick = () => {
        closeModal()
        api('notice', { roomId: state.room.id }).catch(() => {})
        toast('已通知对方')
      }
      $('#modalBox').querySelector('[data-act="leave"]').onclick = async () => {
        closeModal()
        try {
          await api('leave', { roomId: state.room.id })
        } catch (_) {}
        stopRoomTimers()
        state.room = null
        state.msgs = []
        show('list')
        loadRooms()
      }
      $('#modalBox').querySelector('[data-act="cancel"]').onclick = closeModal
    })
  }

  /* ------------------------------------------------------- 审核 */

  async function openAdmin() {
    show('admin')
    const body = $('#adminBody')
    body.innerHTML = ''
    let list = []
    try {
      list = await api('pending')
    } catch (e) {
      toast(e.message)
    }
    $('#adminEmpty').classList.toggle('hide', list.length > 0)
    list.forEach(u => {
      const row = document.createElement('div')
      row.className = 'pend-row'
      row.innerHTML =
        '<div class="av">' + (u.name || '?').slice(0, 1) + '</div>' +
        '<div class="row-main"><div class="row-name"></div>' +
        '<div class="row-sub">申请号 ' + u.tag + ' · ' + hhmm(u.at) + '</div></div>' +
        '<div class="pend-actions"><button class="pass">通过</button><button class="no">拒绝</button></div>'
      row.querySelector('.row-name').textContent = u.name
      row.querySelector('.pass').onclick = () => decide(u.id, true, row)
      row.querySelector('.no').onclick = () => decide(u.id, false, row)
      body.appendChild(row)
    })
  }

  async function decide(id, pass, row) {
    try {
      await api('approve', { id, pass })
      row.style.opacity = '0.35'
      setTimeout(() => row.remove(), 260)
      toast(pass ? '已通过' : '已拒绝')
      loadPending()
    } catch (e) {
      toast(e.message)
    }
  }

  /* ------------------------------------------------------- 生命周期 */

  function startHeartbeat() {
    clearInterval(state.heartTimer)
    const beat = () => {
      if (state.me) api('heartbeat').catch(() => {})
    }
    beat()
    state.heartTimer = setInterval(beat, 15000)
  }

  function stopRoomTimers() {
    state.pendingRead = {}
    revokeAllImg()
    closeViewer()
    clearInterval(state.tickTimer)
    clearInterval(state.onlineTimer)
    clearInterval(state.waitTimer)
  }

  function stopAll() {
    stopRoomTimers()
    clearInterval(state.heartTimer)
    clearInterval(state.pendingTimer)
    stopSSE()
  }

  function bindLifecycle() {
    let hiddenAt = 0
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) {
        hiddenAt = Date.now()
      } else if (hiddenAt && Date.now() - hiddenAt > 30000) {
        hiddenAt = 0
        if (state.me) {
          goLock()
          toast('已自动锁定')
        }
      } else {
        hiddenAt = 0
        if (state.me) startHeartbeat()
      }
    })
    window.addEventListener('beforeunload', stopAll)
  }

  /* ------------------------------------------------------- 启动 */

  function bindCommon() {
    $$('[data-close]').forEach(el => {
      el.addEventListener('click', () => closeSheet(el.dataset.close))
    })
    $('#modal').addEventListener('click', e => {
      if (e.target === $('#modal')) closeModal()
    })
    $('#btnBackAdmin').addEventListener('click', () => {
      show('list')
      loadRooms()
    })
    $('#viewerClose').addEventListener('click', closeViewer)
    $('#viewer').addEventListener('click', e => {
      if (e.target.id !== 'viewerImg') closeViewer()
    })
  }

  function boot() {
    const rec = readId()
    if (rec && rec.token) state.token = rec.token

    bindUnlock()
    bindAuth()
    bindCore()
    bindSecretEntry()
    bindNew()
    bindSend()
    bindPic()
    bindChat()
    bindCommon()
    bindLifecycle()

    setRing(ringPct)

    $('#notice').addEventListener('click', enterByLink)

    if (state.joinCode) {
      show('game')
      setTimeout(() => {
        $('#notice').hidden = false
      }, 500)
    } else {
      startSplash()
    }
  }

  document.addEventListener('DOMContentLoaded', boot)
})()
