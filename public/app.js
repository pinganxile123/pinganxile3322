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
    viewingBid: '',
    playingBid: '',
    rec: null,
    locked: false,
    lockResume: null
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
    if (state.playingBid === bid) stopVoice()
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
    stopVoice()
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
      // 没有身份：给一次轻提示，指向每日任务卡片（不再依赖广告条，避免被拦截插件隐藏）
      setTimeout(() => {
        $('#quest').classList.add('hint')
        toast('长按「每日任务」可领取新手礼包')
        setTimeout(() => $('#quest').classList.remove('hint'), 5200)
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
    const bar = $('#quest')
    const fill = $('#qHold')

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
      // 按住期间把指针捕获到卡片上：页面横幅出现/布局位移时不会误判为“移出”而中断长按
      try {
        bar.setPointerCapture(e.pointerId)
      } catch (_) {}
      holding = true
      bar.classList.add('holding')
      fill.style.width = '0%'
      requestAnimationFrame(() => {
        if (holding) fill.style.width = '100%'
      })
      holdTimer = setTimeout(() => {
        holding = false
        bar.classList.remove('holding')
        fill.style.width = '0%'
        requestGate()
      }, 2400)
    })

    bar.addEventListener('pointerup', cancel)
    bar.addEventListener('pointercancel', cancel)
    bar.addEventListener('lostpointercapture', cancel)
  }

  /* ------------------------------------------------------- 提示音 */

  const SND_KEY = 'gl.snd'
  let audioCtx = null
  let lastBeep = 0

  function soundOn() {
    try {
      return localStorage.getItem(SND_KEY) !== '0'
    } catch (_) {
      return true
    }
  }

  function setSound(on) {
    try {
      localStorage.setItem(SND_KEY, on ? '1' : '0')
    } catch (_) {}
  }

  function ensureAudio() {
    try {
      if (!audioCtx) {
        const AC = window.AudioContext || window.webkitAudioContext
        if (!AC) return null
        audioCtx = new AC()
      }
      if (audioCtx.state === 'suspended') audioCtx.resume()
      return audioCtx
    } catch (_) {
      return null
    }
  }

  // 新消息双音短提示（WebAudio 合成，不依赖音频文件）
  function beep() {
    if (!soundOn()) return
    const nowMs = Date.now()
    if (nowMs - lastBeep < 250) return
    const ctx = ensureAudio()
    if (!ctx || ctx.state === 'closed') return
    lastBeep = nowMs
    try {
      const t0 = ctx.currentTime + 0.01
      const tone = (freq, at, dur, vol) => {
        const o = ctx.createOscillator()
        const g = ctx.createGain()
        o.type = 'sine'
        o.frequency.value = freq
        g.gain.setValueAtTime(0.0001, at)
        g.gain.exponentialRampToValueAtTime(vol, at + 0.015)
        g.gain.exponentialRampToValueAtTime(0.0001, at + dur)
        o.connect(g)
        g.connect(ctx.destination)
        o.start(at)
        o.stop(at + dur + 0.03)
      }
      tone(880, t0, 0.12, 0.12)
      tone(1320, t0 + 0.15, 0.18, 0.10)
    } catch (_) {}
  }

  function toggleSound() {
    const on = !soundOn()
    setSound(on)
    if (on) {
      ensureAudio()
      beep()
    }
    toast(on ? '新消息提示音已开启' : '新消息提示音已关闭')
    return on
  }

  /* ------------------------------------------------------- 聊天锁 */

  const LOCK_KEY = 'gl.lock'
  const LOCK_CRED = 'gl.lock.cred'
  let lockBusy = false

  function lockOn() {
    try {
      return localStorage.getItem(LOCK_KEY) === '1'
    } catch (_) {
      return false
    }
  }

  function setLock(on) {
    try {
      localStorage.setItem(LOCK_KEY, on ? '1' : '0')
    } catch (_) {}
  }

  function credId() {
    try {
      return localStorage.getItem(LOCK_CRED) || ''
    } catch (_) {
      return ''
    }
  }

  function b64urlOf(u8) {
    let bin = ''
    for (let i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i])
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
  }

  function fromB64url(str) {
    const s = str.replace(/-/g, '+').replace(/_/g, '/')
    const bin = atob(s + '==='.slice((s.length + 3) % 4))
    const out = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
    return out
  }

  function webauthnOk() {
    return !!(window.isSecureContext && window.PublicKeyCredential && navigator.credentials &&
      typeof navigator.credentials.create === 'function' && typeof navigator.credentials.get === 'function')
  }

  async function platformAuthOk() {
    try {
      if (!webauthnOk()) return false
      if (typeof PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable !== 'function') return false
      return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()
    } catch (_) {
      return false
    }
  }

  function nativeLock() {
    try {
      const C = window.Capacitor
      const p = C && C.Plugins && C.Plugins.ChatLock
      if (p && typeof p.verify === 'function') return p
    } catch (_) {}
    return null
  }

  function isNativeApp() {
    try {
      const C = window.Capacitor
      if (!C) return false
      if (typeof C.isNativePlatform === 'function') return C.isNativePlatform()
      return !!C.isNative
    } catch (_) {
      return false
    }
  }

  // 浏览器端：用 WebAuthn 绑定本机系统面容 / 指纹（只保存凭证 ID，不存任何生物特征）
  async function enrollBio() {
    if (!webauthnOk()) return false
    try {
      const cred = await navigator.credentials.create({
        publicKey: {
          challenge: crypto.getRandomValues(new Uint8Array(32)),
          rp: { name: '星轨合成', id: location.hostname },
          user: {
            id: crypto.getRandomValues(new Uint8Array(16)),
            name: (state.me && state.me.uname) || 'ghostlink',
            displayName: (state.me && state.me.name) || 'GhostLink'
          },
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
          authenticatorSelection: {
            authenticatorAttachment: 'platform',
            userVerification: 'required',
            residentKey: 'preferred'
          },
          timeout: 60000,
          attestation: 'none'
        }
      })
      if (!cred || !cred.rawId) return false
      localStorage.setItem(LOCK_CRED, b64urlOf(new Uint8Array(cred.rawId)))
      return true
    } catch (_) {
      return false
    }
  }

  async function verifyBioWeb() {
    const cid = credId()
    if (!cid || !webauthnOk()) return false
    try {
      const assertion = await navigator.credentials.get({
        publicKey: {
          challenge: crypto.getRandomValues(new Uint8Array(32)),
          allowCredentials: [{ type: 'public-key', id: fromB64url(cid) }],
          userVerification: 'required',
          timeout: 60000
        }
      })
      return !!assertion
    } catch (_) {
      return false
    }
  }

  async function lockBioAvailable() {
    if (nativeLock()) return true
    if (!credId()) return false
    return platformAuthOk()
  }

  function bytesEq(a, b) {
    if (!a || !b || a.length !== b.length) return false
    let d = 0
    for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]
    return d === 0
  }

  // 离线校验登录密码：用密码重新解开本机缓存的加密私钥盒，与当前会话私钥比对
  async function verifyPass(pw) {
    const rec = readId()
    if (!rec) return false
    if (rec.keySalt && rec.keyBox && rec.keyBox.b && rec.keyBox.n) {
      try {
        const kek = await derive(pw, rec.keySalt)
        const skTry = nacl.secretbox.open(b64d(rec.keyBox.b), b64d(rec.keyBox.n), kek)
        if (!skTry) return false
        let skNow = state.sk
        if (!skNow) {
          try {
            const raw = sessionStorage.getItem(SK_KEY)
            if (raw) skNow = b64d(raw)
          } catch (_) {}
        }
        if (!skNow) return false
        return bytesEq(skTry, skNow)
      } catch (_) {
        return false
      }
    }
    // 旧会话本机没有缓存 keyBox：走一次服务器登录校验，并刷新本地 token
    try {
      const s = await api('salt', { uname: rec.uname })
      if (!s.exists) return false
      const authKey = b64e(await derive(pw, s.authSalt))
      const data = await api('login', { uname: rec.uname, authKey })
      const kek = await derive(pw, data.keySalt || s.keySalt)
      const sk = nacl.secretbox.open(b64d(data.keyBox.b), b64d(data.keyBox.n), kek)
      if (!sk) return false
      state.token = data.token
      state.sk = sk
      try { sessionStorage.setItem(SK_KEY, b64e(sk)) } catch (_) {}
      saveSession({
        id: data.id,
        token: data.token,
        uname: data.uname,
        name: data.name,
        pub: data.pubKey,
        status: data.status,
        isAdmin: data.isAdmin,
        keySalt: data.keySalt || s.keySalt,
        keyBox: data.keyBox
      })
      stopSSE()
      startSSE()
      return true
    } catch (_) {
      return false
    }
  }

  function lockErr(m) {
    const el = $('#lkErr')
    if (!el) return
    el.textContent = m || ''
    if (m) shake('#lkErr')
  }

  function lockRefreshUI() {
    const bio = $('#lkBio')
    if (!bio) return
    lockBioAvailable().then(ok => {
      bio.hidden = !ok
      $('#lkOr').hidden = !ok
    })
  }

  // resume：解锁后要执行的进房加载；不传则视为已有会话重新渲染
  function lockChat(resume) {
    if (state.locked) return
    state.locked = true
    state.lockResume = resume || null
    stopFaceGuard()
    stopVoice()
    cancelRecording()
    $('#chat').classList.add('locked')
    const box = $('#chatLock')
    if (box) box.hidden = false
    $('#lkPass').value = ''
    lockErr('')
    lockRefreshUI()
  }

  function unlockChat() {
    if (!state.locked) return
    const resume = state.lockResume
    state.lockResume = null
    state.locked = false
    $('#chat').classList.remove('locked')
    $('#chatLock').hidden = true
    $('#lkPass').value = ''
    lockErr('')
    if (resume) resume()
    else {
      render()
      markRead()
      updateSub()
      if (lockOn() && state.room) startFaceGuard()
    }
  }

  async function lockBioGo() {
    if (lockBusy) return
    lockBusy = true
    lockErr('')
    try {
      const p = nativeLock()
      if (p) {
        let r = null
        try { r = await p.verify() } catch (_) {}
        if (r && r.ok) return unlockChat()
        if (r && r.reason === 'unavailable') {
          $('#lkBio').hidden = true
          $('#lkOr').hidden = true
          return lockErr('本机未设置面容 / 指纹，请输入密码解锁')
        }
        return lockErr('验证未通过，可输入密码解锁')
      }
      const ok = await verifyBioWeb()
      if (ok) return unlockChat()
      lockErr('验证未通过，可输入密码解锁')
    } finally {
      lockBusy = false
    }
  }

  async function lockPassGo() {
    const pw = $('#lkPass').value || ''
    if (!pw) return lockErr('请输入登录密码')
    lockErr('')
    const btn = $('#lkGo')
    btn.disabled = true
    btn.textContent = '验证中…'
    try {
      const ok = await verifyPass(pw)
      if (ok) return unlockChat()
      lockErr('密码不对')
    } finally {
      btn.disabled = false
      btn.textContent = '密码解锁'
    }
  }

  async function toggleLock() {
    if (lockOn()) {
      setLock(false)
      stopFaceGuard()
      faceRefClear()
      faceGuard.denied = false
      faceGuard.warned = false
      toast('聊天锁已关闭')
      return
    }
    setLock(true)
    const cam = faceSupported() ? '，进聊天启用摄像头防窥' : ''
    if (nativeLock()) {
      toast('聊天锁已开启，进入聊天需面容 / 指纹或密码验证' + cam)
      return
    }
    if (webauthnOk()) {
      const ok = await enrollBio()
      toast((ok ? '聊天锁已开启，已绑定本机面容 / 指纹' : '聊天锁已开启，进入聊天可用密码解锁') + cam)
    } else {
      toast('聊天锁已开启，进入聊天需输入密码' + cam)
    }
  }

  function lockBackToList() {
    state.lockResume = null
    state.locked = false
    $('#chat').classList.remove('locked')
    $('#chatLock').hidden = true
    stopRoomTimers()
    state.room = null
    state.msgs = []
    show('list')
    loadRooms()
  }

  function bindLock() {
    $('#lkBio').addEventListener('click', lockBioGo)
    $('#lkPass').addEventListener('keydown', e => {
      if (e.key === 'Enter') $('#lkGo').click()
    })
    $('#lkGo').addEventListener('click', () => {
      if ($('#lkGo').disabled) return
      lockPassGo()
    })
    $('#lkBack').addEventListener('click', lockBackToList)
  }

  /* ------------------------------------------------------- 摄像头面部防窥 */

  const FACE_TICK = 1200
  const FACE_DIST = 0.55
  const FACE_MISS_LIMIT = 3
  const FACE_OTHER_LIMIT = 2
  const FACE_MODELS = '/models'

  const faceGuard = {
    running: false,
    starting: false,
    busy: false,
    gen: 0,
    stream: null,
    video: null,
    timer: null,
    miss: 0,
    other: 0,
    libPromise: null,
    detectPromise: null,
    modelPromise: null,
    recogStarted: false,
    recogFailed: false,
    denied: false,
    warned: false,
    canvas: null
  }

  function faceKey() {
    const uid = (state.me && (state.me.id || state.me.uname)) || 'local'
    return 'gl.face.' + uid
  }

  function faceRefGet() {
    try {
      const j = JSON.parse(localStorage.getItem(faceKey()) || 'null')
      if (j && Array.isArray(j.w) && j.w.length === 128) return new Float32Array(j.w)
    } catch (_) {}
    return null
  }

  function faceRefSet(desc) {
    try {
      localStorage.setItem(faceKey(), JSON.stringify({ v: 1, w: Array.from(desc), at: Date.now() }))
    } catch (_) {}
  }

  function faceRefClear() {
    try {
      localStorage.removeItem(faceKey())
    } catch (_) {}
  }

  function faceSupported() {
    return !!(navigator.mediaDevices && typeof navigator.mediaDevices.getUserMedia === 'function')
  }

  function loadScriptOnce(src) {
    return new Promise((resolve, reject) => {
      const s = document.createElement('script')
      s.src = src
      s.async = true
      s.onload = () => resolve()
      s.onerror = () => reject(new Error('script error'))
      document.head.appendChild(s)
    })
  }

  function ensureFaceLib() {
    if (window.faceapi) return Promise.resolve(window.faceapi)
    if (!faceGuard.libPromise) {
      faceGuard.libPromise = loadScriptOnce('/vendor/face-api.min.js?v=1')
        .then(() => {
          if (!window.faceapi) throw new Error('faceapi missing')
          return window.faceapi
        })
        .catch(e => {
          faceGuard.libPromise = null
          throw e
        })
    }
    return faceGuard.libPromise
  }

  function ensureDetectModels() {
    return ensureFaceLib().then(fa => {
      if (fa.nets.tinyFaceDetector.isLoaded && fa.nets.faceLandmark68TinyNet.isLoaded) return fa
      if (!faceGuard.detectPromise) {
        faceGuard.detectPromise = Promise.all([
          fa.nets.tinyFaceDetector.loadFromUri(FACE_MODELS),
          fa.nets.faceLandmark68TinyNet.loadFromUri(FACE_MODELS)
        ])
          .then(() => fa)
          .catch(e => {
            faceGuard.detectPromise = null
            throw e
          })
      }
      return faceGuard.detectPromise
    })
  }

  // 身份识别模型较大（约 6.4MB），放在后台加载，不阻塞摄像头遮挡守护启动
  function ensureRecogModel() {
    return ensureFaceLib().then(fa => {
      if (fa.nets.faceRecognitionNet.isLoaded) return fa
      if (!faceGuard.modelPromise) {
        faceGuard.modelPromise = fa.nets.faceRecognitionNet.loadFromUri(FACE_MODELS)
          .then(() => fa)
          .catch(e => {
            faceGuard.modelPromise = null
            throw e
          })
      }
      return faceGuard.modelPromise
    })
  }

  function stopFaceGuard() {
    faceGuard.gen++
    faceGuard.starting = false
    clearInterval(faceGuard.timer)
    faceGuard.timer = null
    faceGuard.running = false
    if (faceGuard.video) {
      try {
        faceGuard.video.pause()
      } catch (_) {}
      try {
        faceGuard.video.srcObject = null
      } catch (_) {}
      try {
        faceGuard.video.remove()
      } catch (_) {}
      faceGuard.video = null
    }
    if (faceGuard.stream) {
      faceGuard.stream.getTracks().forEach(t => {
        try {
          t.stop()
        } catch (_) {}
      })
      faceGuard.stream = null
    }
    faceGuard.miss = 0
    faceGuard.other = 0
  }

  async function startFaceGuard() {
    if (!lockOn() || !state.room || state.locked) return
    if (faceGuard.running || faceGuard.starting || faceGuard.denied) return
    if (!faceSupported() || document.hidden) return
    const gen = ++faceGuard.gen
    faceGuard.starting = true
    const alive = () => faceGuard.gen === gen && faceGuard.starting
    const stopStream = stream => {
      if (!stream) return
      stream.getTracks().forEach(t => {
        try {
          t.stop()
        } catch (_) {}
      })
    }
    try {
      await ensureDetectModels()
      if (!alive()) return
      if (!lockOn() || !state.room || state.locked) return
      const stream = await navigator.mediaDevices.getUserMedia({
        audio: false,
        video: {
          facingMode: 'user',
          width: { ideal: 320 },
          height: { ideal: 240 },
          frameRate: { ideal: 8, max: 12 }
        }
      })
      if (!alive() || !lockOn() || !state.room || state.locked) {
        stopStream(stream)
        return
      }
      const v = document.createElement('video')
      v.muted = true
      v.playsInline = true
      v.setAttribute('playsinline', '')
      v.setAttribute('aria-hidden', 'true')
      v.srcObject = stream
      v.style.cssText = 'position:fixed;left:-4px;top:-4px;width:4px;height:4px;opacity:0;pointer-events:none;z-index:-1'
      document.body.appendChild(v)
      try {
        await v.play()
      } catch (_) {}
      if (!alive() || !lockOn() || !state.room || state.locked) {
        try {
          v.pause()
        } catch (_) {}
        try {
          v.srcObject = null
        } catch (_) {}
        try {
          v.remove()
        } catch (_) {}
        stopStream(stream)
        return
      }
      faceGuard.starting = false
      faceGuard.running = true
      faceGuard.stream = stream
      faceGuard.video = v
      faceGuard.miss = 0
      faceGuard.other = 0
      clearInterval(faceGuard.timer)
      faceGuard.timer = setInterval(faceTick, FACE_TICK)
      faceTick()
      if (!faceGuard.recogStarted || faceGuard.recogFailed) {
        faceGuard.recogStarted = true
        faceGuard.recogFailed = false
        ensureRecogModel()
          .catch(() => {
            faceGuard.recogFailed = true
            if (!faceGuard.warned) {
              faceGuard.warned = true
              toast('身份识别模型加载失败，仅启用遮挡检测')
            }
          })
      }
    } catch (e) {
      faceGuard.starting = false
      if (faceGuard.gen === gen) {
        faceGuard.denied = true
        stopFaceGuard()
        if (!faceGuard.warned) {
          faceGuard.warned = true
          toast(e && e.name === 'NotAllowedError' ? '未授权摄像头，面部防窥未启用' : '摄像头防窥不可用，仅启用聊天锁')
        }
      }
    }
  }

  function faceMiss() {
    faceGuard.other = 0
    faceGuard.miss++
    if (faceGuard.miss >= FACE_MISS_LIMIT) faceOut('未检测到本机面部，已退出聊天')
  }

  async function faceTick() {
    if (!faceGuard.running || faceGuard.busy) return
    const v = faceGuard.video
    const fa = window.faceapi
    if (!v || !fa || v.readyState < 2 || !v.videoWidth) return
    faceGuard.busy = true
    const gen = faceGuard.gen
    try {
      if (!faceGuard.canvas) {
        faceGuard.canvas = document.createElement('canvas')
        faceGuard.canvas.width = 160
        faceGuard.canvas.height = 120
      }
      const cv = faceGuard.canvas
      const ctx = cv.getContext('2d')
      ctx.drawImage(v, 0, 0, cv.width, cv.height)
      const recogReady = !!(fa.nets.faceRecognitionNet && fa.nets.faceRecognitionNet.isLoaded)
      let task = fa.detectSingleFace(cv, new fa.TinyFaceDetectorOptions({ inputSize: 128, scoreThreshold: 0.4 }))
      if (recogReady) task = task.withFaceLandmarks(true).withFaceDescriptor()
      const res = await task
      if (faceGuard.gen !== gen || !faceGuard.running || state.locked || !state.room) return
      if (!res || !res.detection) {
        faceMiss()
        return
      }
      const box = res.detection.box
      if (box && (box.width < 26 || box.height < 26)) {
        faceMiss()
        return
      }
      faceGuard.miss = 0
      // 身份识别模型还没加载完：先只守着「遮挡 / 无人」，就绪后再比对是否本人
      if (!recogReady || !res.descriptor) return
      const desc = res.descriptor
      const ref = faceRefGet()
      if (!ref) {
        faceRefSet(desc)
        faceGuard.other = 0
        toast('已录入本机面部，面部防窥已开启')
        return
      }
      const dist = fa.euclideanDistance(desc, ref)
      if (dist > FACE_DIST) {
        faceGuard.other++
        if (faceGuard.other >= FACE_OTHER_LIMIT) faceOut('检测到非本机面部，已退出聊天')
      } else {
        faceGuard.other = 0
      }
    } catch (_) {
      // 单帧检测失败忽略，下一轮再试
    } finally {
      faceGuard.busy = false
    }
  }

  // 面部异常：直接退出聊天，回到初始游戏界面（保持登录状态，再进需重新解锁）
  function faceOut(msg) {
    stopFaceGuard()
    stopRoomTimers()
    state.room = null
    state.msgs = []
    state.shared = null
    $('#feedInner').innerHTML = ''
    $('#chatLock').hidden = true
    $('#chat').classList.remove('locked')
    state.locked = false
    state.lockResume = null
    show('game')
    toast(msg || '面部识别异常，已退出聊天')
  }

  function requestGate() {
    // 已登录且会话有效：直接回到会话列表（例如面部防窥退出聊天后）
    if (state.me && state.me.status === 'approved' && state.token && state.sk) {
      routeByStatus()
      return
    }
    const rec = readId()
    setMode('login')
    $('#uname').value = (rec && rec.uname) || ''
    $('#pass').value = ''
    openSheet('auth')
    setTimeout(() => {
      const el = rec && rec.uname ? $('#pass') : $('#uname')
      try {
        el.focus()
      } catch (_) {}
    }, 280)
  }

  /* ------------------------------------------------------- 小工具 */

  function shake(sel) {
    const el = $(sel)
    el.classList.add('shake')
    setTimeout(() => el.classList.remove('shake'), 360)
  }

  // 时长显示：60 秒内按秒，超过按 分:秒
  function fmtLeft(sec) {
    sec = Math.max(0, Math.ceil(sec))
    if (sec < 60) return sec + 's'
    const m = Math.floor(sec / 60)
    const r = sec % 60
    return m + ':' + String(r).padStart(2, '0')
  }

  function fmtTtl(sec) {
    if (!sec) return '已关闭'
    if (sec < 60) return sec + ' 秒'
    return Math.round(sec / 60) + ' 分钟'
  }

  /* ------------------------------------------------------- 登录 / 注册 */

  // 与服务端保持一致：任意语言的字母或数字，可带下划线、点、连字符；1-64 字符
  const UNAME_RE = /^[\p{L}\p{N}_.-]{1,64}$/u
  const KDF_ITER = 210000
  const SK_KEY = 'gl.v4.sk'

  let authMode = 'login'

  function hexToBytes(hex) {
    const out = new Uint8Array(hex.length / 2)
    for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16)
    return out
  }

  /**
   * 同一个密码派生两路：
   *   authKey —— 上送服务器做身份认证
   *   kek     —— 只在本机用来解开托管的私钥，永不上送
   * 两路用不同盐，所以服务器即使存了 authKey 也解不开私钥。
   */
  async function derive(password, saltHex) {
    const km = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits'])
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: hexToBytes(saltHex), iterations: KDF_ITER, hash: 'SHA-256' },
      km,
      256
    )
    return new Uint8Array(bits)
  }

  function authErr(msg) {
    $('#authErr').textContent = msg || ''
    if (msg) shake('#authErr')
    return null
  }

  function setMode(m) {
    authMode = m
    const reg = m === 'register'
    $('#authCap').textContent = reg ? '注册账号' : '登录'
    $('#authHint').textContent = reg
      ? '密码同时用来加密你的私钥，忘记就无法找回'
      : '密码在本机派生成密钥，服务器只存摘要'
    $('#authGo').textContent = reg ? '注册并进入' : '登录'
    $('#nickRow').classList.toggle('hide', !reg)
    $('#authSwap').innerHTML = reg ? '已有账号？<b>登录</b>' : '还没有账号？<b>注册</b>'
    $('#pass').setAttribute('autocomplete', reg ? 'new-password' : 'current-password')
    authErr('')
  }

  function saveSession(o) {
    const rec = {
      v: 4,
      id: o.id || '',
      token: o.token || '',
      uname: o.uname || '',
      name: o.name || '',
      pub: o.pub || '',
      status: o.status || '',
      isAdmin: !!o.isAdmin
    }
    // 加密后的私钥盒子只存本机，用于聊天锁的离线密码校验（与服务器上那份完全相同，无法脱离密码解开）
    if (o.keySalt) rec.keySalt = o.keySalt
    if (o.keyBox && o.keyBox.b && o.keyBox.n) rec.keyBox = { n: o.keyBox.n, b: o.keyBox.b }
    writeId(rec)
  }

  async function doRegister() {
    if (state.busy) return
    const uname = ($('#uname').value || '').trim().toLowerCase()
    const password = $('#pass').value || ''
    const name = ($('#nick').value || '').trim()

    if (!UNAME_RE.test(uname)) return authErr('用户名格式不对：1-64 位，可用中文、字母、数字、下划线')
    if (!password.trim()) return authErr('请输入密码')

    state.busy = true
    const btn = $('#authGo')
    const label = btn.textContent
    btn.disabled = true
    btn.textContent = '正在创建…'
    try {
      const s = await api('salt', { uname })
      if (s.exists) return authErr('这个用户名已被占用')

      const authKey = b64e(await derive(password, s.authSalt))
      const kek = await derive(password, s.keySalt)

      const kp = nacl.box.keyPair()
      const nonce = nacl.randomBytes(24)
      const sealed = nacl.secretbox(kp.secretKey, nonce, kek)

      const data = await api('register', {
        uname,
        name,
        pubKey: b64e(kp.publicKey),
        authSalt: s.authSalt,
        keySalt: s.keySalt,
        authKey,
        keyBox: { n: b64e(nonce), b: b64e(sealed) }
      })

      state.token = data.token
      state.sk = kp.secretKey
      sessionStorage.setItem(SK_KEY, b64e(kp.secretKey))
      saveSession({
        id: data.id,
        token: data.token,
        uname: data.uname,
        name: data.name,
        pub: b64e(kp.publicKey),
        status: data.status,
        isAdmin: data.isAdmin,
        keySalt: s.keySalt,
        keyBox: { n: b64e(nonce), b: b64e(sealed) }
      })
      state.me = { id: data.id, name: data.name, uname: data.uname, status: data.status, isAdmin: data.isAdmin }
      $('#pass').value = ''
      closeSheet('auth')
      toast('账号已创建')
      routeByStatus()
    } catch (e) {
      authErr(e.message)
    } finally {
      state.busy = false
      btn.disabled = false
      btn.textContent = label
    }
  }

  async function doLogin() {
    if (state.busy) return
    const uname = ($('#uname').value || '').trim().toLowerCase()
    const password = $('#pass').value || ''

    if (!uname) return authErr('请输入用户名')
    if (!password) return authErr('请输入密码')

    state.busy = true
    const btn = $('#authGo')
    const label = btn.textContent
    btn.disabled = true
    btn.textContent = '正在登录…'
    try {
      const s = await api('salt', { uname })
      if (!s.exists) return authErr('用户名不存在，先注册一个')

      const authKey = b64e(await derive(password, s.authSalt))
      const data = await api('login', { uname, authKey })

      // 用同一密码的另一路派生，把服务器托管的私钥解回来
      const kek = await derive(password, data.keySalt || s.keySalt)
      const sk = nacl.secretbox.open(b64d(data.keyBox.b), b64d(data.keyBox.n), kek)
      if (!sk) return authErr('私钥解密失败，密码可能不对')

      state.token = data.token
      state.sk = sk
      sessionStorage.setItem(SK_KEY, b64e(sk))
      saveSession({
        id: data.id,
        token: data.token,
        uname: data.uname,
        name: data.name,
        pub: data.pubKey,
        status: data.status,
        isAdmin: data.isAdmin,
        keySalt: data.keySalt || s.keySalt,
        keyBox: data.keyBox
      })
      state.me = { id: data.id, name: data.name, uname: data.uname, status: data.status, isAdmin: data.isAdmin }
      $('#pass').value = ''
      closeSheet('auth')
      toast('已登录')
      routeByStatus()
    } catch (e) {
      authErr(e.message)
    } finally {
      state.busy = false
      btn.disabled = false
      btn.textContent = label
    }
  }

  function bindAuth() {
    $('#authGo').addEventListener('click', () => {
      if (state.busy) return
      if (authMode === 'register') doRegister()
      else doLogin()
    })
    $('#authSwap').addEventListener('click', () => {
      if (state.busy) return
      setMode(authMode === 'login' ? 'register' : 'login')
    })
    $('#uname').addEventListener('keydown', e => {
      if (e.key === 'Enter') $('#pass').focus()
    })
    $('#pass').addEventListener('keydown', e => {
      if (e.key === 'Enter') $('#authGo').click()
    })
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
    state.token = ''
    state.me = null
    state.msgs = []
    state.room = null
    state.shared = null
    try {
      sessionStorage.removeItem(SK_KEY)
    } catch (_) {}
    show('game')
  }

  // 只清凭证，留着用户名好让下次登录不用重敲
  function clearSession() {
    try {
      sessionStorage.removeItem(SK_KEY)
    } catch (_) {}
    const rec = readId() || {}
    writeId({ v: 4, uname: rec.uname || '', name: rec.name || '' })
  }

  function openPassModal() {
    modal(
      '<div class="mb-title">修改密码</div>' +
      '<label class="auth-field"><span>原密码</span><input id="pwOld" type="password" autocomplete="current-password"></label>' +
      '<label class="auth-field"><span>新密码</span><input id="pwNew" type="password" autocomplete="new-password"></label>' +
      '<label class="auth-field"><span>确认新密码</span><input id="pwNew2" type="password" autocomplete="new-password"></label>' +
      '<div class="sheet-err" id="pwErr"></div>' +
      '<button class="auth-btn" id="pwGo" type="button">确认修改</button>' +
      '<div class="mb-cancel" id="pwCancel">取消</div>'
    )
    const err = m => {
      const el = $('#pwErr')
      el.textContent = m || ''
      if (m) shake('#pwErr')
    }
    $('#pwCancel').onclick = closeModal
    $('#pwOld').focus()
    let busy = false
    $('#pwGo').onclick = async () => {
      if (busy) return
      const oldP = $('#pwOld').value || ''
      const newP = $('#pwNew').value || ''
      const newP2 = $('#pwNew2').value || ''
      if (!oldP) return err('请输入原密码')
      if (!newP.trim()) return err('请输入新密码')
      if (newP !== newP2) return err('两次输入的新密码不一致')
      const sk = state.sk || (() => {
        try {
          const raw = sessionStorage.getItem(SK_KEY)
          return raw ? b64d(raw) : null
        } catch (_) { return null }
      })()
      if (!sk) return err('会话私钥缺失，请重新登录后再改')
      busy = true
      const btn = $('#pwGo')
      btn.disabled = true
      btn.textContent = '正在修改…'
      try {
        const salt = await api('salt', { uname: state.me.uname })
        const oldAuthKey = b64e(await derive(oldP, salt.authSalt))
        const randHex = () => {
          const b = nacl.randomBytes(16)
          return Array.from(b).map(x => x.toString(16).padStart(2, '0')).join('')
        }
        const authSalt = randHex()
        const keySalt = randHex()
        const newAuthKey = b64e(await derive(newP, authSalt))
        const kek = await derive(newP, keySalt)
        const nonce = nacl.randomBytes(24)
        const sealed = nacl.secretbox(sk, nonce, kek)
        const newBox = { n: b64e(nonce), b: b64e(sealed) }
        await api('changePass', {
          oldAuthKey,
          authSalt,
          keySalt,
          newAuthKey,
          keyBox: newBox
        })
        const cur = readId() || {}
        cur.keySalt = keySalt
        cur.keyBox = newBox
        writeId(cur)
        closeModal()
        toast('密码已修改')
      } catch (e) {
        err(e.message)
        btn.disabled = false
        btn.textContent = '确认修改'
      } finally {
        busy = false
      }
    }
  }

  async function doLogout() {
    if (state.token) {
      try {
        await api('logout')
      } catch (_) {}
    }
    clearSession()
    goLock()
    toast('已退出登录')
  }

  function handle401() {
    clearSession()
    goLock()
    requestGate()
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
      beep()
      if (state.room && state.room.id === d.roomId) {
        const m = ingest(d.msg)
        if (m && !state.locked) {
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
      } else if (d.status === 'banned' || d.status === 'deleted') {
        clearSession()
        goLock()
        toast(d.status === 'banned' ? '账号已被禁用' : '账号已被删除')
      }
    }
  }

  /* ------------------------------------------------------- 列表 */

  let rooms = []

  async function loadRooms() {
    try {
      rooms = await api('rooms')
    } catch (e) {
      if (e.status === 401) return handle401()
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
      if (admin) html += '<div class="mb-row" data-act="admin">账号管理' + (n ? '（' + n + '）' : '') + '<span class="v">›</span></div>'
      html += '<div class="mb-row" data-act="sound">新消息提示音<span class="v">' + (soundOn() ? '开' : '关') + '</span></div>'
      html += '<div class="mb-row" data-act="lock">聊天锁<span class="v">' + (lockOn() ? '开' : '关') + '</span></div>'
      if (state.me && state.me.uname) {
        html += '<div class="mb-row" data-act="pass">修改密码<span class="v">›</span></div>'
      }
      if (state.me) {
        const who = state.me.uname ? '@' + state.me.uname : state.me.name
        html += '<div class="mb-row" data-act="logout">退出登录<span class="v">' + who + '</span></div>'
      }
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
          if (act === 'sound') toggleSound()
          if (act === 'lock') toggleLock()
          if (act === 'pass') openPassModal()
          if (act === 'logout') doLogout()
        })
      })
    })
  }

  async function doCreate() {
    let r
    try {
      r = await api('createRoom', { ttl: 30 })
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
    const audio = raw.t === 'a'
    const m = {
      id: raw.id,
      mine,
      img,
      audio,
      bid: img || audio ? raw.bid || '' : '',
      dur: audio ? Number(raw.dur) || 0 : 0,
      text: img || audio ? '' : openText(raw.n, raw.b),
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
    updateSub()

    if (lockOn()) {
      show('chat')
      lockChat(() => enterRoom(room))
      return
    }
    enterRoom(room)
  }

  // 聊天锁通过后的真正进房加载（历史消息、计时器等）
  async function enterRoom(room) {
    if (!state.room) return
    const id = state.room.id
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
    if (lockOn()) startFaceGuard()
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
    if (state.room.ttl > 0) s += ' · 阅后即焚 ' + fmtTtl(state.room.ttl)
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
      if (fuse) fuse.textContent = '◈ ' + fmtLeft(left)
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
    wrap.className = 'msg ' + (m.mine ? 'mine' : 'their') +
      (m.img ? ' img-msg' : '') + (m.audio ? ' voice-msg' : '') +
      (m.audio && state.playingBid === m.bid ? ' playing' : '')
    wrap.dataset.mid = m.id

    const bubble = document.createElement('div')
    bubble.className = 'bubble' + (m.img ? ' pic-b' : '') + (m.audio ? ' voice-b' : '')
    if (m.img) {
      bubble.appendChild(imgSlot(m))
    } else if (m.audio) {
      bubble.appendChild(voiceSlot(m))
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
        fuse.textContent = '◈ ' + fmtLeft(left)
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

  /* ------------------------------------------------------- 语音消息 */

  function fmtDur(sec) {
    sec = Math.max(0, Math.round(sec))
    return Math.floor(sec / 60) + ':' + String(sec % 60).padStart(2, '0')
  }

  function voiceSlot(m) {
    const btn = document.createElement('button')
    btn.type = 'button'
    btn.className = 'voice'
    const icon = document.createElement('span')
    icon.className = 'vplay'
    icon.textContent = state.playingBid === m.bid ? '■' : '▶'
    const waves = document.createElement('span')
    waves.className = 'vwaves'
    for (let i = 0; i < 5; i++) waves.appendChild(document.createElement('i'))
    const dur = document.createElement('span')
    dur.className = 'vdur'
    dur.textContent = fmtDur(m.dur || 0)
    btn.appendChild(icon)
    btn.appendChild(waves)
    btn.appendChild(dur)
    if (m.pending || !m.bid) {
      btn.classList.add('pending')
      dur.textContent = '加密中…'
    } else {
      btn.addEventListener('click', () => playVoice(m))
    }
    return btn
  }

  function stopVoice() {
    const au = voiceAudio
    voiceAudio = null
    state.playingBid = ''
    if (au) {
      try { au.pause() } catch (_) {}
    }
    document.querySelectorAll('#feedInner .msg.playing').forEach(el => {
      el.classList.remove('playing')
      const ic = el.querySelector('.vplay')
      if (ic) ic.textContent = '▶'
    })
  }

  let voiceAudio = null

  async function playVoice(m) {
    if (!m.bid) return
    if (state.playingBid === m.bid) return stopVoice()
    stopVoice()
    const bid = m.bid
    const url = await ensureImg(bid)
    if (!url) return toast('语音已焚毁')
    if (state.playingBid === bid) return
    const au = new Audio(url)
    voiceAudio = au
    state.playingBid = bid
    const node = $('#feedInner .msg[data-mid="' + m.id + '"]')
    if (node) {
      node.classList.add('playing')
      const ic = node.querySelector('.vplay')
      if (ic) ic.textContent = '■'
    }
    au.onended = () => { if (state.playingBid === bid) stopVoice() }
    au.onerror = () => {
      if (state.playingBid === bid) {
        stopVoice()
        toast('语音播放失败')
      }
    }
    try {
      await au.play()
    } catch (_) {
      if (state.playingBid === bid) {
        stopVoice()
        toast('无法播放语音')
      }
    }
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
    $('#viewerFuse').textContent = left > 0 ? '◈ ' + fmtLeft(left) + ' 后焚毁' : ''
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

  /* ------------------------------------------------------- 发语音 */

  function bindVoice() {
    $('#btnMic').addEventListener('click', () => {
      if (state.rec) finishRecording(false)
      else startRecording()
    })
    $('#btnRecCancel').addEventListener('click', () => finishRecording(true))
  }

  function updateRecUI() {
    const on = !!state.rec
    $('#btnMic').classList.toggle('rec-on', on)
    $('#recBar').hidden = !on
    if (on) $('#recTime').textContent = '0:00'
  }

  async function startRecording() {
    if (!state.shared || !state.room) return toast('对方还没加入')
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia || typeof MediaRecorder === 'undefined') {
      return toast('当前环境不支持录音')
    }
    let stream
    try {
      stream = await navigator.mediaDevices.getUserMedia({
        audio: { echoCancellation: true, noiseSuppression: true }
      })
    } catch (e) {
      const n = e && e.name
      if (n === 'NotAllowedError' || n === 'SecurityError') return toast('没有麦克风权限，请在浏览器或系统设置里允许')
      if (n === 'NotFoundError') return toast('没有检测到麦克风')
      return toast('无法启动录音')
    }
    let rec
    const mimes = ['audio/webm;codecs=opus', 'audio/webm', 'audio/mp4', 'audio/ogg;codecs=opus']
    const mime = mimes.find(t => {
      try { return MediaRecorder.isTypeSupported(t) } catch (_) { return false }
    }) || ''
    try {
      rec = new MediaRecorder(stream, mime ? { mimeType: mime, audioBitsPerSecond: 32000 } : { audioBitsPerSecond: 32000 })
    } catch (_) {
      try {
        rec = new MediaRecorder(stream)
      } catch (e2) {
        stream.getTracks().forEach(t => { try { t.stop() } catch (_) {} })
        return toast('无法启动录音')
      }
    }
    const chunks = []
    const startedAt = Date.now()
    const rs = {
      rec,
      stream,
      chunks,
      startedAt,
      timer: null,
      cancel: false,
      mime: rec.mimeType || mime || 'audio/webm'
    }
    state.rec = rs
    rec.ondataavailable = e => {
      if (e.data && e.data.size) chunks.push(e.data)
    }
    rec.onstop = async () => {
      clearInterval(rs.timer)
      stream.getTracks().forEach(t => { try { t.stop() } catch (_) {} })
      if (state.rec === rs) state.rec = null
      updateRecUI()
      const dur = Math.round((Date.now() - startedAt) / 1000)
      if (rs.cancel) return
      if (!chunks.length || dur < 1) return toast('说话时间太短')
      await sendVoice(new Blob(chunks, { type: rs.mime }), Math.min(60, Math.max(1, dur)))
    }
    try {
      rec.start(250)
    } catch (_) {
      stream.getTracks().forEach(t => { try { t.stop() } catch (_) {} })
      state.rec = null
      updateRecUI()
      return toast('无法启动录音')
    }
    rs.timer = setInterval(() => {
      if (!state.rec) return
      const s = Math.floor((Date.now() - startedAt) / 1000)
      $('#recTime').textContent = fmtDur(s)
      if (s >= 60) finishRecording(false)
    }, 200)
    updateRecUI()
  }

  function finishRecording(cancel) {
    const r = state.rec
    if (!r) return
    r.cancel = !!cancel
    try {
      if (r.rec.state !== 'inactive') r.rec.stop()
    } catch (_) {}
  }

  function cancelRecording() {
    if (state.rec) finishRecording(true)
  }

  async function sendVoice(blob, dur) {
    if (!state.shared || !state.room) return toast('对方还没加入')
    const fake = {
      id: 'tmp_' + Date.now(),
      mine: true,
      img: false,
      audio: true,
      bid: '',
      dur,
      pending: true,
      text: '',
      at: Date.now(),
      readAt: 0
    }
    state.msgs.push(fake)
    render()
    scrollEnd()
    try {
      const u8 = new Uint8Array(await blob.arrayBuffer())
      if (!u8.length) throw new Error('录音是空的')
      if (u8.length > 2.2 * 1024 * 1024) throw new Error('录音太长，请缩短一点')
      const sealed = sealBytes(u8)
      const up = await api('blob', {
        roomId: state.room.id,
        n: sealed.n,
        b: sealed.b,
        y: blob.type || 'audio/webm'
      })
      state.imgCache.set(up.bid, { url: URL.createObjectURL(blob) })
      fake.bid = up.bid
      fake.pending = false
      render()
      const r = await api('send', { roomId: state.room.id, t: 'a', bid: up.bid, dur })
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
      toast(e && e.message ? e.message : '语音发送失败')
    }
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
          '<div class="mb-row" data-ttl="30">30 秒<span class="v">' + (ttl === 30 ? '当前' : '') + '</span></div>' +
          '<div class="mb-row" data-ttl="600">10 分钟<span class="v">' + (ttl === 600 ? '当前' : '') + '</span></div>' +
          '<div class="mb-row" data-ttl="1800">30 分钟<span class="v">' + (ttl === 1800 ? '当前' : '') + '</span></div>' +
          '<div class="mb-row" data-ttl="3600">60 分钟<span class="v">' + (ttl === 3600 ? '当前' : '') + '</span></div>' +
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
            toast(v ? '阅后即焚 ' + fmtTtl(v) : '已关闭阅后即焚')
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

  /* ------------------------------------------------------- 账号管理 */

  function escHtml(v) {
    return String(v == null ? '' : v).replace(/[&<>"']/g, c => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[c]))
  }

  function fmtDate(ts) {
    if (!ts) return '—'
    const d = new Date(ts)
    const p = n => String(n).padStart(2, '0')
    return (d.getMonth() + 1) + '/' + d.getDate() + ' ' + p(d.getHours()) + ':' + p(d.getMinutes())
  }

  const STATUS_TEXT = { approved: '正常', pending: '待审核', banned: '已禁用', rejected: '已拒绝' }

  function adminRowHtml(u) {
    const row = document.createElement('div')
    row.className = 'pend-row'
    const av = document.createElement('div')
    av.className = 'av'
    av.textContent = (u.name || u.uname || '?').slice(0, 1)
    const main = document.createElement('div')
    main.className = 'row-main'
    const name = document.createElement('div')
    name.className = 'row-name'
    name.textContent = (u.name || u.uname) + (u.isAdmin ? ' · 管理员' : '') + (u.self ? '（我）' : '')
    const sub = document.createElement('div')
    sub.className = 'row-sub'
    const bits = ['@' + u.uname, STATUS_TEXT[u.status] || u.status, fmtDate(u.createdAt)]
    if (u.online) bits.push('在线')
    if (u.rooms) bits.push(u.rooms + ' 个会话')
    sub.textContent = bits.join(' · ')
    main.appendChild(name)
    main.appendChild(sub)
    row.appendChild(av)
    row.appendChild(main)

    if (u.status === 'pending') {
      const acts = document.createElement('div')
      acts.className = 'pend-actions'
      const pass = document.createElement('button')
      pass.className = 'pass'
      pass.textContent = '通过'
      const no = document.createElement('button')
      no.className = 'no'
      no.textContent = '拒绝'
      pass.onclick = ev => { ev.stopPropagation(); adminDecide(u, true, row) }
      no.onclick = ev => { ev.stopPropagation(); adminDecide(u, false, row) }
      acts.appendChild(pass)
      acts.appendChild(no)
      row.appendChild(acts)
    } else {
      const go = document.createElement('span')
      go.className = 'adm-go'
      go.textContent = '管理 ›'
      row.appendChild(go)
    }
    row.onclick = () => openManage(u)
    return row
  }

  async function openAdmin() {
    show('admin')
    await refreshAdmin()
  }

  async function refreshAdmin() {
    const body = $('#adminBody')
    let list = []
    try {
      list = await api('users')
    } catch (e) {
      toast(e.message)
    }
    body.innerHTML = ''
    $('#adminEmpty').classList.toggle('hide', list.length > 0)
    list.forEach(u => body.appendChild(adminRowHtml(u)))
    loadPending()
  }

  function openManage(u) {
    if (u.self) return toast('这是当前登录账号')
    const rows = []
    if (u.status === 'pending' || u.status === 'rejected') {
      rows.push('<div class="mb-row" data-m="approve">通过审核<span class="v">›</span></div>')
    }
    if (u.status === 'pending') {
      rows.push('<div class="mb-row" data-m="reject">拒绝申请<span class="v">›</span></div>')
    }
    if (u.status === 'approved') {
      rows.push('<div class="mb-row" data-m="ban">禁用账号<span class="v">›</span></div>')
    }
    if (u.status === 'banned') {
      rows.push('<div class="mb-row" data-m="unban">恢复使用<span class="v">›</span></div>')
    }
    rows.push('<div class="mb-row" data-m="admin">' + (u.isAdmin ? '取消管理员' : '设为管理员') + '<span class="v">›</span></div>')
    rows.push('<div class="mb-row danger" data-m="del">删除账号</div>')
    modal(
      '<div class="mb-title">' + escHtml(u.name || u.uname) + '　@' + escHtml(u.uname) + '</div>' +
      rows.join('') +
      '<div class="mb-cancel" data-m="cancel">取消</div>'
    )
    const box = $('#modalBox')
    box.querySelectorAll('[data-m]').forEach(el => {
      el.onclick = () => {
        const act = el.dataset.m
        closeModal()
        if (act === 'approve') adminDecide(u, true)
        if (act === 'reject') adminDecide(u, false)
        if (act === 'ban') adminConfirm('禁用账号', '禁用后该账号会立即下线，且无法再登录；账号及其会话数据保留，可随时恢复。', '确认禁用', () => adminCall('setBan', { id: u.id, ban: true }, '已禁用'))
        if (act === 'unban') adminCall('setBan', { id: u.id, ban: false }, '已恢复使用')
        if (act === 'admin') adminCall('setAdmin', { id: u.id, admin: !u.isAdmin }, u.isAdmin ? '已取消管理员' : '已设为管理员')
        if (act === 'del') adminConfirm('删除账号', '删除后该账号的登录凭证、参与的所有会话、消息与图片密文都会被永久删除，无法恢复。确认删除「' + (u.name || u.uname) + '」？', '确认删除', () => adminCall('removeUser', { id: u.id }, '已删除账号'))
      }
    })
  }

  function adminConfirm(title, desc, btn, fn) {
    modal(
      '<div class="mb-title">' + escHtml(title) + '</div>' +
      '<div class="adm-tip">' + escHtml(desc) + '</div>' +
      '<div class="mb-row danger" data-c="ok">' + escHtml(btn) + '</div>' +
      '<div class="mb-cancel" data-c="no">取消</div>'
    )
    const box = $('#modalBox')
    box.querySelector('[data-c="ok"]').onclick = () => { closeModal(); fn() }
    box.querySelector('[data-c="no"]').onclick = closeModal
  }

  async function adminCall(name, body, msg) {
    try {
      await api(name, body)
      toast(msg || '已操作')
      await refreshAdmin()
    } catch (e) {
      toast(e.message)
    }
  }

  async function adminDecide(u, pass, row) {
    try {
      await api('approve', { id: u.id, pass })
      toast(pass ? '已通过' : '已拒绝')
      if (row) {
        row.style.opacity = '0.35'
        setTimeout(() => row.remove(), 260)
      }
      loadPending()
      if (!row) refreshAdmin()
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
    stopFaceGuard()
    cancelRecording()
    revokeAllImg()
    closeViewer()
    if (state.locked) {
      state.locked = false
      state.lockResume = null
      $('#chat').classList.remove('locked')
      $('#chatLock').hidden = true
    }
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
    // 改成密码登录后不再做「切后台 30 秒就锁屏」——那个机制原本配 6 位 PIN 才顺手，
    // 每次回来都敲一遍密码太折腾。需要离开时请用菜单里的「退出登录」。
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) {
        stopFaceGuard()
        // 切后台时把聊天锁上，回来需要重新验证
        if (lockOn() && state.room && !state.locked) lockChat()
      } else if (state.me) {
        startHeartbeat()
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
    // 私钥只放在 sessionStorage：刷新页面不用重登，关掉浏览器就必须重新输密码
    try {
      const skB = sessionStorage.getItem(SK_KEY)
      if (skB) state.sk = b64d(skB)
    } catch (_) {}

    bindAuth()
    bindCore()
    bindSecretEntry()
    bindNew()
    bindSend()
    bindPic()
    bindVoice()
    bindChat()
    bindCommon()
    bindLock()
    bindLifecycle()

    setRing(ringPct)

    $('#notice').addEventListener('click', enterByLink)

    if (state.joinCode) {
      show('game')
      setTimeout(() => {
        $('#notice').hidden = false
      }, 500)
      setTimeout(resumeSession, 700)
    } else {
      startSplash()
      // 广告页本来就要播几秒，恢复会话压到它快结束时再切，观感上像是「跳过广告进了主界面」
      setTimeout(resumeSession, 3600)
    }
  }

  async function resumeSession() {
    // 用户可能在这几秒里已经手动登录/注册完了，或者正停在登录面板上，别去打断
    if (state.me) return
    if ($('#auth').classList.contains('active')) return
    if (!state.token || !state.sk) return
    try {
      const me = await api('me')
      state.me = me
      if (me.status === 'approved') routeByStatus()
      else if (me.status === 'pending') routeByStatus()
      else handle401()
    } catch (e) {
      if (e.status === 401) clearSession()
      state.token = ''
    }
  }

  // 移动端要求先有用户手势才能出声：第一次点按任意位置时把音频上下文解锁
  document.addEventListener('pointerdown', () => {
    if (soundOn()) ensureAudio()
  }, { once: true, capture: true })

  document.addEventListener('DOMContentLoaded', boot)
})()
