'use strict'

/**
 * GhostLink Web · 单文件服务端
 * 依赖：Node 内置模块（http / fs / crypto），不需要 npm install。
 *
 * 环境变量：
 *   PORT                       监听端口，默认 3000
 *   DATA_DIR                   数据目录，默认 ./data
 *   AUTO_APPROVE               设为 1 时新注册直接通过（默认需要管理员审批）
 *   UPSTASH_REDIS_REST_URL     可选，用 Upstash 做持久化（Render 免费层文件系统会重置）
 *   UPSTASH_REDIS_REST_TOKEN
 */

const http = require('http')
const fs = require('fs')
const path = require('path')
const crypto = require('crypto')

const PORT = Number(process.env.PORT || 3000)
const ROOT = __dirname
const PUBLIC_DIR = path.join(ROOT, 'public')
const DATA_DIR = process.env.DATA_DIR || path.join(ROOT, 'data')
const DB_FILE = path.join(DATA_DIR, 'db.json')
const BLOB_DIR = path.join(DATA_DIR, 'blobs')
const AUTO_APPROVE = process.env.AUTO_APPROVE === '1'
// 账号改为用户名 + 密码后，密码本身就是身份凭证，默认不再需要人工审批。
// 想恢复邀请制：设 REQUIRE_APPROVAL=1（AUTO_APPROVE=1 仍然优先放行）。
const REQUIRE_APPROVAL = process.env.REQUIRE_APPROVAL === '1' && !AUTO_APPROVE
const KV_URL = (process.env.UPSTASH_REDIS_REST_URL || '').replace(/\/$/, '')
const KV_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN || ''
const KV_KEY = process.env.KV_KEY || 'ghostlink:db'
const KV_BLOB_KEY = process.env.KV_BLOB_KEY || 'ghostlink:blob:'
const ONLINE_MS = 45000
const BLOB_MAX_CHARS = 3.2 * 1024 * 1024
const BODY_LIMIT = 512 * 1024
const BODY_LIMIT_BLOB = 6 * 1024 * 1024

/* ------------------------------------------------------------------ 存储 */

let db = { users: {}, rooms: {}, msgs: {}, blobs: {} }
let saveTimer = null
let saving = false

function ensureShape() {
  db.users = db.users || {}
  db.rooms = db.rooms || {}
  db.msgs = db.msgs || {}
  db.blobs = db.blobs || {}
}

async function kv(command) {
  const r = await fetch(KV_URL, {
    method: 'POST',
    headers: {
      Authorization: 'Bearer ' + KV_TOKEN,
      'content-type': 'application/json'
    },
    body: JSON.stringify(command),
    // 关键：Upstash 域名写错 / 网络不通时，fetch 默认可能挂很久，
    // 会把启动流程卡死，Render 健康检查就永远等不到 200。
    signal: AbortSignal.timeout(8000)
  })
  if (!r.ok) throw new Error('kv ' + r.status)
  const j = await r.json()
  return j.result
}

let kvLoadFailed = false

async function loadDb() {
  try {
    let raw = null
    if (KV_URL && KV_TOKEN) {
      raw = await kv(['GET', KV_KEY])
    } else if (fs.existsSync(DB_FILE)) {
      raw = fs.readFileSync(DB_FILE, 'utf8')
    }
    if (raw) db = JSON.parse(raw)
  } catch (e) {
    if (KV_URL && KV_TOKEN) kvLoadFailed = true
    console.error('[db] 载入失败，使用空库：', e.message)
  }
  ensureShape()
}

function scheduleSave() {
  if (saveTimer) return
  saveTimer = setTimeout(() => {
    saveTimer = null
    flush()
  }, 400)
}

const MAX_DB_BYTES = 800 * 1024

/* ---- 图片密文：单独存，避免把 db.json 撑爆 ----
 * 服务端只拿到 { n, b, y }，全是浏览器端算好的密文与 MIME，无法还原图像。
 * 本地模式存 data/blobs/<bid>.json；Upstash 模式每个 blob 一个 key，互不影响体积上限。
 */

const BLOB_ID_RE = /^[a-f0-9]{16}$/

async function blobSave(bid, payload) {
  const raw = JSON.stringify(payload)
  if (KV_URL && KV_TOKEN) {
    await kv(['SET', KV_BLOB_KEY + bid, raw])
    return
  }
  fs.mkdirSync(BLOB_DIR, { recursive: true })
  fs.writeFileSync(path.join(BLOB_DIR, bid + '.json'), raw)
}

async function blobRead(bid) {
  if (!BLOB_ID_RE.test(bid)) return null
  try {
    if (KV_URL && KV_TOKEN) {
      const r = await kv(['GET', KV_BLOB_KEY + bid])
      return r ? JSON.parse(r) : null
    }
    const f = path.join(BLOB_DIR, bid + '.json')
    if (!fs.existsSync(f)) return null
    return JSON.parse(fs.readFileSync(f, 'utf8'))
  } catch (_) {
    return null
  }
}

async function blobDel(bid) {
  if (!BLOB_ID_RE.test(bid)) return
  delete db.blobs[bid]
  try {
    if (KV_URL && KV_TOKEN) {
      await kv(['DEL', KV_BLOB_KEY + bid])
      return
    }
    const f = path.join(BLOB_DIR, bid + '.json')
    if (fs.existsSync(f)) fs.unlinkSync(f)
  } catch (_) {}
}

function shrinkDb() {
  for (let round = 0; round < 40; round++) {
    if (JSON.stringify(db).length <= MAX_DB_BYTES) return
    const all = []
    for (const rId in db.msgs) {
      for (const m of db.msgs[rId]) all.push({ rId, at: m.at, id: m.id, bid: m.bid })
    }
    if (!all.length) return
    all.sort((a, b) => a.at - b.at)
    const drop = Math.max(1, Math.ceil(all.length * 0.1))
    const cut = all.slice(0, drop)
    const set = new Set(cut.map(x => x.rId + '/' + x.id))
    for (const rId in db.msgs) {
      db.msgs[rId] = db.msgs[rId].filter(m => !set.has(rId + '/' + m.id))
    }
    // 被裁掉的图片密文一起清，别留孤儿占空间
    cut.forEach(x => {
      if (x.bid) blobDel(x.bid)
    })
    console.warn('[db] 体积超限，已裁掉 ' + drop + ' 条最老消息')
  }
}

async function flush() {
  if (saving) return scheduleSave()
  saving = true
  try {
    shrinkDb()
    const raw = JSON.stringify(db)
    if (KV_URL && KV_TOKEN) {
      await kv(['SET', KV_KEY, raw])
    } else {
      fs.mkdirSync(DATA_DIR, { recursive: true })
      fs.writeFileSync(DB_FILE + '.tmp', raw)
      fs.renameSync(DB_FILE + '.tmp', DB_FILE)
    }
  } catch (e) {
    console.error('[db] 落盘失败：', e.message)
  } finally {
    saving = false
  }
}

process.on('SIGTERM', async () => {
  await flush()
  process.exit(0)
})
process.on('SIGINT', async () => {
  await flush()
  process.exit(0)
})

/* ------------------------------------------------------------------ 工具 */

const rid = (n = 10) => crypto.randomBytes(n).toString('hex')
const CODE_CHARS = 'ACDEFGHJKLMNPQRTUVWXY34679'

function makeCode() {
  let s = ''
  for (let i = 0; i < 6; i++) s += CODE_CHARS[crypto.randomInt(CODE_CHARS.length)]
  return s
}

function nameOf(id) {
  const u = db.users[id]
  return u && u.name ? u.name : '匿名'
}

function isOnline(uid) {
  if (streams.has(uid) && streams.get(uid).size) return true
  const u = db.users[uid]
  return !!u && Date.now() - (u.lastSeen || 0) < ONLINE_MS
}

function roomOf(id) {
  return db.rooms[id] || null
}

function inRoom(room, uid) {
  return !!room && room.members.indexOf(uid) >= 0
}

const hashToken = t => crypto.createHash('sha256').update(String(t)).digest('hex')

function userByToken(token) {
  if (!token) return null
  const h = hashToken(token)
  for (const id in db.users) if (db.users[id].tokenHash === h) return db.users[id]
  return null
}

/* ------------------------------------------------------------------ SSE */

const streams = new Map()

function push(uid, payload) {
  const set = streams.get(uid)
  if (!set || !set.size) return
  const line = 'data: ' + JSON.stringify(payload) + '\n\n'
  for (const res of set) {
    try {
      res.write(line)
    } catch (_) {}
  }
}

function pushRoom(room, payload, exceptUid) {
  room.members.forEach(uid => {
    if (uid !== exceptUid) push(uid, payload)
  })
}

// 踢下线：先推一条状态，再把该用户所有 SSE 长连接关掉
function kickUser(uid, payload) {
  if (payload) push(uid, payload)
  const set = streams.get(uid)
  if (!set) return
  for (const res of set) {
    try { res.end() } catch (_) {}
  }
  streams.delete(uid)
}

/* 阅后即焚兜底：客户端读完可能直接杀进程，来不及 POST /api/burn。
 * 服务端按 readAt + ttl 自行清理，保证密文不会无限期留在磁盘上。 */
function sweepBurns() {
  const now = Date.now()
  for (const rId in db.rooms) {
    const room = db.rooms[rId]
    const ttl = room.ttl || 0
    if (!ttl) continue
    const list = db.msgs[rId] || []
    const dead = list.filter(m => m.readAt && now >= m.readAt + ttl * 1000)
    if (!dead.length) continue
    const ids = dead.map(m => m.id)
    const deadSet = new Set(ids)
    db.msgs[rId] = list.filter(m => !deadSet.has(m.id))
    dead.forEach(m => m.bid && blobDel(m.bid))
    pushRoom(room, { type: 'burn', roomId: rId, ids })
    scheduleSave()
    console.log('[burn] 服务端兜底焚毁 ' + ids.length + ' 条（房间 ' + rId + '）')
  }
}

/* ------------------------------------------------------------------ HTTP */

function send(res, code, obj) {
  const body = JSON.stringify(obj)
  res.writeHead(code, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'access-control-allow-origin': '*',
    'access-control-allow-headers': 'authorization, content-type',
    'access-control-allow-methods': 'GET, POST, OPTIONS'
  })
  res.end(body)
}

const ok = (res, data) => send(res, 200, { ok: true, data: data === undefined ? null : data })
const fail = (res, msg, code = 400) => send(res, code, { ok: false, error: msg })

function readBody(req, limit) {
  const max = limit || BODY_LIMIT
  return new Promise(resolve => {
    let raw = ''
    let tooBig = false
    req.on('data', c => {
      raw += c
      if (raw.length > max) {
        tooBig = true
        req.destroy()
      }
    })
    req.on('end', () => {
      if (tooBig) return resolve({ __error: 'body too large' })
      if (!raw) return resolve({})
      try {
        resolve(JSON.parse(raw))
      } catch (_) {
        resolve({})
      }
    })
    req.on('error', () => resolve({}))
  })
}

/* ------------------------------------------------------------------ 业务 */

// 用户名：任意语言的字母或数字，可带下划线、点、连字符；1-64 字符
const UNAME_RE = /^[\p{L}\p{N}_.-]{1,64}$/u
const AUTH_KEY_RE = /^[A-Za-z0-9+/=]{40,64}$/
const LOGIN_MAX_FAIL = 5
const LOGIN_LOCK_MS = 60 * 1000

// 登录失败计数放内存：进程重启即清零，够挡住在线撞库，不值得落库
const loginFails = new Map()

const api = {}

function userByName(uname) {
  const key = String(uname || '').trim().toLowerCase()
  if (!key) return null
  for (const id in db.users) {
    const u = db.users[id]
    if (u.uname && u.uname === key) return u
  }
  return null
}

/**
 * 客户端不会把密码发上来，只发 PBKDF2 派生出的 authKey。
 * 服务端再套一层 scrypt 存摘要 —— 库泄露了也拿不到可直接重放的凭证。
 */
function makeVerifier(authKey) {
  const salt = crypto.randomBytes(16).toString('hex')
  const hash = crypto.scryptSync(authKey, salt, 32).toString('hex')
  return salt + ':' + hash
}

function checkVerifier(authKey, stored) {
  if (!stored || stored.indexOf(':') < 0) return false
  const i = stored.indexOf(':')
  const salt = stored.slice(0, i)
  const hash = stored.slice(i + 1)
  let got
  try {
    got = crypto.scryptSync(authKey, salt, 32).toString('hex')
  } catch (_) {
    return false
  }
  const a = Buffer.from(got, 'hex')
  const b = Buffer.from(hash, 'hex')
  if (a.length !== b.length || !a.length) return false
  return crypto.timingSafeEqual(a, b)
}

api.register = async (body, res) => {
  const uname = String(body.uname || '').trim().toLowerCase()
  if (!UNAME_RE.test(uname)) return fail(res, '用户名格式不对：1-64 位，可用中文、字母、数字、下划线、点或连字符')

  const authKey = String(body.authKey || '')
  if (!AUTH_KEY_RE.test(authKey)) return fail(res, '密码摘要格式不对')

  const pubKey = String(body.pubKey || '')
  if (!/^[A-Za-z0-9+/=]{40,64}$/.test(pubKey)) return fail(res, '密钥格式不对')

  const keyBox = body.keyBox || {}
  if (!keyBox.b || !keyBox.n) return fail(res, '缺少密钥托管数据')

  const authSalt = String(body.authSalt || '')
  const keySalt = String(body.keySalt || '')
  if (!/^[0-9a-f]{32}$/.test(authSalt) || !/^[0-9a-f]{32}$/.test(keySalt)) {
    return fail(res, '盐值格式不对，请重新加载页面')
  }

  if (userByName(uname)) return fail(res, '用户名已被占用')

  const name = String(body.name || '').trim().slice(0, 24) || uname.slice(0, 24)
  const id = rid(8)
  const token = rid(24)

  // 第一个「带密码的账号」成为管理员。老数据里没有 uname 的记录不占位，
  // 避免历史遗留记录把管理员名额永久占掉。
  const first = !Object.values(db.users).some(u => u.isAdmin && u.uname)
  const status = REQUIRE_APPROVAL && !first ? 'pending' : 'approved'

  const user = {
    id,
    name,
    uname,
    pubKey,
    authSalt,
    keySalt,
    authVerifier: makeVerifier(authKey),
    keyBox: { n: String(keyBox.n), b: String(keyBox.b) },
    tokenHash: hashToken(token),
    status,
    isAdmin: first,
    createdAt: Date.now(),
    lastSeen: Date.now()
  }
  db.users[id] = user

  // 老房间补公钥（换设备重装后）
  for (const rId in db.rooms) {
    const r = db.rooms[rId]
    if (r.members.indexOf(id) >= 0) {
      r.keys = r.keys || {}
      r.keys[id] = pubKey
    }
  }

  scheduleSave()
  ok(res, {
    id,
    token,
    name: user.name,
    uname: user.uname,
    status,
    isAdmin: !!user.isAdmin
  })
}

/* ---- 登录：客户端先用 salt 派生 authKey，服务端只比对 scrypt 摘要 ---- */

api.salt = async (body, res) => {
  const uname = String(body.uname || '').trim().toLowerCase()
  if (!UNAME_RE.test(uname)) return fail(res, '用户名格式不对：1-64 位，可用中文、字母、数字、下划线、点或连字符')

  const u = userByName(uname)
  if (u && u.authSalt && u.keySalt) {
    return ok(res, { exists: true, authSalt: u.authSalt, keySalt: u.keySalt })
  }
  // 用户名不存在时也回一份随机盐，避免这个接口变成用户名探测器；
  // 前端据 exists 决定走登录还是注册。
  return ok(res, { exists: false, authSalt: rid(16), keySalt: rid(16) })
}

api.login = async (body, res) => {
  const uname = String(body.uname || '').trim().toLowerCase()
  if (!UNAME_RE.test(uname)) return fail(res, '用户名或密码错误')

  const now = Date.now()
  const rec = loginFails.get(uname)
  if (rec && rec.until > now) {
    const left = Math.ceil((rec.until - now) / 1000)
    return fail(res, '尝试次数过多，请 ' + left + ' 秒后再试', 429)
  }

  const u = userByName(uname)
  const authKey = String(body.authKey || '')
  const pass = !!u && AUTH_KEY_RE.test(authKey) && checkVerifier(authKey, u.authVerifier)

  if (!pass) {
    const r = loginFails.get(uname) || { count: 0, until: 0 }
    r.count += 1
    if (r.count >= LOGIN_MAX_FAIL) {
      r.until = now + LOGIN_LOCK_MS
      r.count = 0
    }
    loginFails.set(uname, r)
    return fail(res, '用户名或密码错误')
  }

  loginFails.delete(uname)

  if (u.status === 'banned') return fail(res, '账号已被禁用，请联系管理员', 403)
  if (u.status === 'rejected') return fail(res, '账号已被拒绝', 403)

  const token = rid(24)
  u.tokenHash = hashToken(token)
  u.lastSeen = now
  if (u.status === 'pending' && !REQUIRE_APPROVAL) u.status = 'approved'
  scheduleSave()

  ok(res, {
    id: u.id,
    token,
    name: u.name,
    uname: u.uname,
    status: u.status,
    isAdmin: !!u.isAdmin,
    // 换设备登录要靠这两个把私钥解回来
    keySalt: u.keySalt,
    keyBox: u.keyBox,
    pubKey: u.pubKey
  })
}

api.changePass = async (body, res, ctx) => {
  const u = ctx.user
  if (!u.uname || !u.authVerifier) return fail(res, '这个账号不支持修改密码')
  const oldKey = String(body.oldAuthKey || '')
  if (!AUTH_KEY_RE.test(oldKey) || !checkVerifier(oldKey, u.authVerifier)) {
    return fail(res, '原密码不对', 403)
  }
  const newKey = String(body.newAuthKey || '')
  if (!AUTH_KEY_RE.test(newKey)) return fail(res, '新密码摘要格式不对')
  const authSalt = String(body.authSalt || '')
  const keySalt = String(body.keySalt || '')
  if (!/^[0-9a-f]{32}$/.test(authSalt) || !/^[0-9a-f]{32}$/.test(keySalt)) {
    return fail(res, '盐值格式不对，请重新打开页面')
  }
  const keyBox = body.keyBox || {}
  if (!keyBox.b || !keyBox.n) return fail(res, '缺少密钥托管数据')
  u.authSalt = authSalt
  u.keySalt = keySalt
  u.authVerifier = makeVerifier(newKey)
  u.keyBox = { n: String(keyBox.n), b: String(keyBox.b) }
  scheduleSave()
  ok(res, null)
}

api.logout = async (body, res, ctx) => {
  ctx.user.tokenHash = ''
  scheduleSave()
  ok(res, null)
}

api.me = async (body, res, ctx) => {
  ctx.user.lastSeen = Date.now()
  ok(res, {
    id: ctx.user.id,
    name: ctx.user.name,
    uname: ctx.user.uname || '',
    status: ctx.user.status,
    isAdmin: !!ctx.user.isAdmin
  })
}

api.heartbeat = async (body, res, ctx) => {
  ctx.user.lastSeen = Date.now()
  scheduleSave()
  ok(res, { at: ctx.user.lastSeen })
}

api.rooms = async (body, res, ctx) => {
  const list = []
  for (const id in db.rooms) {
    const r = db.rooms[id]
    if (r.members.indexOf(ctx.user.id) < 0) continue
    const otherId = r.members.find(m => m !== ctx.user.id) || null
    const msgs = db.msgs[id] || []
    const last = msgs[msgs.length - 1] || null
    list.push({
      id: r.id,
      code: r.code,
      ttl: r.ttl || 0,
      partner: otherId ? nameOf(otherId) : '',
      partnerId: otherId,
      online: otherId ? isOnline(otherId) : false,
      lastSeen: otherId ? (db.users[otherId] || {}).lastSeen || 0 : 0,
      lastAt: last ? last.at : r.createdAt,
      hasLast: !!last,
      joined: r.members.length > 1
    })
  }
  list.sort((a, b) => b.lastAt - a.lastAt)
  ok(res, list)
}

api.createRoom = async (body, res, ctx) => {
  if (ctx.user.status !== 'approved') return fail(res, '账号还在审核中', 403)
  const ttl = Math.max(0, Math.min(3600, Number(body.ttl) || 0))
  let code = makeCode()
  for (let i = 0; i < 5; i++) {
    const dup = Object.values(db.rooms).some(r => r.code === code)
    if (!dup) break
    code = makeCode()
  }
  const id = rid(10)
  db.rooms[id] = {
    id,
    code,
    members: [ctx.user.id],
    keys: { [ctx.user.id]: ctx.user.pubKey },
    ttl,
    createdAt: Date.now(),
    lastAt: Date.now()
  }
  db.msgs[id] = []
  scheduleSave()
  ok(res, { roomId: id, code, ttl })
}

api.joinRoom = async (body, res, ctx) => {
  if (ctx.user.status !== 'approved') return fail(res, '账号还在审核中', 403)
  const code = String(body.code || '').trim().toUpperCase()
  const room = Object.values(db.rooms).find(r => r.code === code)
  if (!room) return fail(res, '配对码无效')
  if (room.members.indexOf(ctx.user.id) < 0) {
    if (room.members.length >= 2) return fail(res, '这个会话已经满了')
    room.members.push(ctx.user.id)
    room.keys = room.keys || {}
    room.keys[ctx.user.id] = ctx.user.pubKey
    room.lastAt = Date.now()
    pushRoom(room, { type: 'peer', roomId: room.id, online: true }, ctx.user.id)
    scheduleSave()
  }
  ok(res, { roomId: room.id, ttl: room.ttl || 0 })
}

api.room = async (body, res, ctx) => {
  const room = roomOf(body.roomId)
  if (!inRoom(room, ctx.user.id)) return fail(res, '无权访问', 403)
  const otherId = room.members.find(m => m !== ctx.user.id) || null
  ok(res, {
    id: room.id,
    code: room.code,
    ttl: room.ttl || 0,
    partner: otherId ? nameOf(otherId) : '',
    partnerKey: otherId ? (room.keys || {})[otherId] || '' : '',
    partnerOnline: otherId ? isOnline(otherId) : false,
    partnerLastSeen: otherId ? (db.users[otherId] || {}).lastSeen || 0 : 0
  })
}

api.history = async (body, res, ctx) => {
  const room = roomOf(body.roomId)
  if (!inRoom(room, ctx.user.id)) return fail(res, '无权访问', 403)
  const list = (db.msgs[room.id] || []).slice(-300)
  ok(res, list)
}

// 上传图片密文。客户端已经加密，这里只当不透明字节存。
api.blob = async (body, res, ctx) => {
  if (ctx.user.status !== 'approved') return fail(res, '账号还在审核中', 403)
  const room = roomOf(body.roomId)
  if (!inRoom(room, ctx.user.id)) return fail(res, '无权访问', 403)
  const n = String(body.n || '')
  const b = String(body.b || '')
  if (!n || !b) return fail(res, '图片为空')
  if (b.length > BLOB_MAX_CHARS) return fail(res, '图片太大', 413)

  const bid = rid(8)
  await blobSave(bid, { n, b, y: String(body.y || 'image/jpeg').slice(0, 32) })
  db.blobs[bid] = { room: room.id, from: ctx.user.id, at: Date.now() }
  scheduleSave()
  ok(res, { bid, size: b.length })
}

api.send = async (body, res, ctx) => {
  if (ctx.user.status !== 'approved') return fail(res, '账号还在审核中', 403)
  const room = roomOf(body.roomId)
  if (!inRoom(room, ctx.user.id)) return fail(res, '无权访问', 403)

  const at = Date.now()
  let msg

  if (body.t === 'i') {
    const bid = String(body.bid || '')
    const meta = db.blobs[bid]
    if (!meta || meta.room !== room.id) return fail(res, '图片不存在或已焚毁')
    msg = { id: rid(8), from: ctx.user.id, t: 'i', bid, at, readAt: 0 }
  } else if (body.t === 'a') {
    const bid = String(body.bid || '')
    const meta = db.blobs[bid]
    if (!meta || meta.room !== room.id) return fail(res, '语音不存在或已焚毁')
    const dur = Math.max(1, Math.min(60, Math.round(Number(body.dur) || 0)))
    msg = { id: rid(8), from: ctx.user.id, t: 'a', bid, dur, at, readAt: 0 }
  } else {
    const n = String(body.n || '')
    const b = String(body.b || '')
    if (!n || !b) return fail(res, '消息为空')
    msg = { id: rid(8), from: ctx.user.id, n, b, at, readAt: 0 }
  }

  db.msgs[room.id] = db.msgs[room.id] || []
  db.msgs[room.id].push(msg)
  if (db.msgs[room.id].length > 400) {
    const cut = db.msgs[room.id].slice(0, db.msgs[room.id].length - 400)
    cut.forEach(m => m.bid && blobDel(m.bid))
    db.msgs[room.id] = db.msgs[room.id].slice(-400)
  }
  room.lastAt = msg.at
  pushRoom(room, { type: 'msg', roomId: room.id, msg }, ctx.user.id)
  scheduleSave()
  ok(res, { id: msg.id, at: msg.at })
}

api.read = async (body, res, ctx) => {
  const room = roomOf(body.roomId)
  if (!inRoom(room, ctx.user.id)) return fail(res, '无权访问', 403)
  const ids = Array.isArray(body.ids) ? body.ids : []
  const at = Date.now()
  let changed = 0
  ;(db.msgs[room.id] || []).forEach(m => {
    if (ids.indexOf(m.id) >= 0 && m.from !== ctx.user.id && !m.readAt) {
      m.readAt = at
      changed++
    }
  })
  if (changed) {
    pushRoom(room, { type: 'read', roomId: room.id, ids, at }, ctx.user.id)
    scheduleSave()
  }
  ok(res, { changed, at })
}

api.burn = async (body, res, ctx) => {
  const room = roomOf(body.roomId)
  if (!inRoom(room, ctx.user.id)) return fail(res, '无权访问', 403)
  const ids = Array.isArray(body.ids) ? body.ids : []
  const before = (db.msgs[room.id] || []).length
  const gone = (db.msgs[room.id] || []).filter(m => ids.indexOf(m.id) >= 0)
  db.msgs[room.id] = (db.msgs[room.id] || []).filter(m => ids.indexOf(m.id) < 0)
  if (db.msgs[room.id].length !== before) {
    // 焚毁消息里的图片密文一起物理删除
    gone.forEach(m => m.bid && blobDel(m.bid))
    pushRoom(room, { type: 'burn', roomId: room.id, ids }, ctx.user.id)
    scheduleSave()
  }
  ok(res, { removed: before - db.msgs[room.id].length })
}

api.setTtl = async (body, res, ctx) => {
  const room = roomOf(body.roomId)
  if (!inRoom(room, ctx.user.id)) return fail(res, '无权访问', 403)
  room.ttl = Math.max(0, Math.min(3600, Number(body.ttl) || 0))
  pushRoom(room, { type: 'ttl', roomId: room.id, ttl: room.ttl }, ctx.user.id)
  scheduleSave()
  ok(res, { ttl: room.ttl })
}

api.leave = async (body, res, ctx) => {
  const room = roomOf(body.roomId)
  if (!inRoom(room, ctx.user.id)) return fail(res, '无权访问', 403)
  pushRoom(room, { type: 'leave', roomId: room.id }, ctx.user.id)
  ;(db.msgs[room.id] || []).forEach(m => m.bid && blobDel(m.bid))
  delete db.msgs[room.id]
  delete db.rooms[room.id]
  scheduleSave()
  ok(res, null)
}

api.notice = async (body, res, ctx) => {
  const room = roomOf(body.roomId)
  if (!inRoom(room, ctx.user.id)) return fail(res, '无权访问', 403)
  pushRoom(room, { type: 'notice', roomId: room.id, text: '对方截取了屏幕' }, ctx.user.id)
  ok(res, null)
}

api.pending = async (body, res, ctx) => {
  if (!ctx.user.isAdmin) return fail(res, '仅管理员可操作', 403)
  const list = Object.values(db.users)
    // 没有 uname 的是改版前的老记录，没有密码永远登不进来，别占着列表
    .filter(u => u.status === 'pending' && u.uname)
    .sort((a, b) => a.createdAt - b.createdAt)
    .map(u => ({
      id: u.id,
      name: u.name,
      at: u.createdAt,
      tag: u.id.slice(-4).toUpperCase()
    }))
  ok(res, list)
}

api.approve = async (body, res, ctx) => {
  if (!ctx.user.isAdmin) return fail(res, '仅管理员可操作', 403)
  const target = db.users[body.id]
  if (!target) return fail(res, '用户不存在')
  target.status = body.pass === false ? 'rejected' : 'approved'
  push(target.id, { type: 'status', status: target.status })
  scheduleSave()
  ok(res, { id: target.id, status: target.status })
}

api.users = async (body, res, ctx) => {
  if (!ctx.user.isAdmin) return fail(res, '仅管理员可操作', 403)
  const roomCount = {}
  for (const rid in db.rooms) {
    ;(db.rooms[rid].members || []).forEach(uid => {
      roomCount[uid] = (roomCount[uid] || 0) + 1
    })
  }
  const order = { pending: 0, approved: 1, banned: 2, rejected: 3 }
  const list = Object.values(db.users)
    // 没有 uname 的是改版前的老记录，没有密码永远登不进来，不占列表
    .filter(u => u.uname)
    .map(u => ({
      id: u.id,
      uname: u.uname,
      name: u.name,
      status: u.status || 'approved',
      isAdmin: !!u.isAdmin,
      createdAt: u.createdAt || 0,
      lastSeen: u.lastSeen || 0,
      online: isOnline(u.id),
      rooms: roomCount[u.id] || 0,
      self: u.id === ctx.user.id
    }))
    .sort((a, b) => (order[a.status] - order[b.status]) || (b.createdAt - a.createdAt))
  ok(res, list)
}

api.setBan = async (body, res, ctx) => {
  if (!ctx.user.isAdmin) return fail(res, '仅管理员可操作', 403)
  const target = db.users[body.id]
  if (!target || !target.uname) return fail(res, '账号不存在')
  if (target.id === ctx.user.id) return fail(res, '不能操作当前登录账号')
  const ban = body.ban !== false
  if (ban) {
    if (target.isAdmin) {
      const others = Object.values(db.users).filter(u =>
        u.isAdmin && u.uname && u.status === 'approved' && u.id !== target.id)
      if (!others.length) return fail(res, '不能禁用最后一个管理员')
    }
    target.status = 'banned'
    target.tokenHash = ''
    kickUser(target.id, { type: 'status', status: 'banned' })
  } else {
    target.status = 'approved'
  }
  scheduleSave()
  ok(res, { id: target.id, status: target.status })
}

api.setAdmin = async (body, res, ctx) => {
  if (!ctx.user.isAdmin) return fail(res, '仅管理员可操作', 403)
  const target = db.users[body.id]
  if (!target || !target.uname) return fail(res, '账号不存在')
  const make = body.admin !== false
  if (!make && target.id === ctx.user.id) return fail(res, '不能取消自己的管理员身份')
  target.isAdmin = make
  scheduleSave()
  ok(res, { id: target.id, isAdmin: !!target.isAdmin })
}

api.removeUser = async (body, res, ctx) => {
  if (!ctx.user.isAdmin) return fail(res, '仅管理员可操作', 403)
  const target = db.users[body.id]
  if (!target || !target.uname) return fail(res, '账号不存在')
  if (target.id === ctx.user.id) return fail(res, '不能删除当前登录账号')
  if (target.isAdmin) {
    const others = Object.values(db.users).filter(u =>
      u.isAdmin && u.uname && u.status === 'approved' && u.id !== target.id)
    if (!others.length) return fail(res, '不能删除最后一个管理员')
  }
  // 账号参与的所有会话一并清理（消息与图片密文物理删除），并通知对方
  for (const rid in db.rooms) {
    const room = db.rooms[rid]
    if ((room.members || []).indexOf(target.id) < 0) continue
    ;(db.msgs[rid] || []).forEach(m => m.bid && blobDel(m.bid))
    delete db.msgs[rid]
    delete db.rooms[rid]
    room.members.forEach(uid => {
      if (uid !== target.id) push(uid, { type: 'leave', roomId: rid })
    })
  }
  delete db.users[target.id]
  kickUser(target.id, { type: 'status', status: 'deleted' })
  scheduleSave()
  ok(res, null)
}

api.online = async (body, res, ctx) => {
  const room = roomOf(body.roomId)
  if (!inRoom(room, ctx.user.id)) return fail(res, '无权访问', 403)
  const otherId = room.members.find(m => m !== ctx.user.id) || null
  ok(res, {
    online: otherId ? isOnline(otherId) : false,
    lastSeen: otherId ? (db.users[otherId] || {}).lastSeen || 0 : 0
  })
}

/* ---- 取图片密文：GET，方便 <img> 直接用 token 拉 ---- */

async function handleBlobGet(req, res, url) {
  const token = url.searchParams.get('token') || (req.headers.authorization || '').replace(/^Bearer\s+/i, '')
  const user = userByToken(token)
  if (!user) return fail(res, '登录已失效', 401)

  const bid = String(url.searchParams.get('bid') || '')
  const meta = db.blobs[bid]
  if (!meta) return fail(res, '图片已焚毁', 404)
  if (!inRoom(roomOf(meta.room), user.id)) return fail(res, '无权访问', 403)

  const payload = await blobRead(bid)
  if (!payload) return fail(res, '图片已焚毁', 404)
  res.writeHead(200, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'access-control-allow-origin': '*'
  })
  res.end(JSON.stringify({ ok: true, data: payload }))
}

/* ------------------------------------------------------------------ 静态文件 */

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.webmanifest': 'application/manifest+json'
}

function serveStatic(req, res, pathname) {
  let rel = pathname === '/' ? '/index.html' : pathname
  if (rel.indexOf('..') >= 0) return fail(res, 'bad path', 400)
  const file = path.join(PUBLIC_DIR, rel)
  if (!file.startsWith(PUBLIC_DIR)) return fail(res, 'bad path', 400)
  fs.readFile(file, (err, buf) => {
    if (err) {
      // 单页应用兜底
      return fs.readFile(path.join(PUBLIC_DIR, 'index.html'), (e2, html) => {
        if (e2) return fail(res, 'not found', 404)
        res.writeHead(200, { 'content-type': MIME['.html'], 'cache-control': 'no-cache' })
        res.end(html)
      })
    }
    const ext = path.extname(file).toLowerCase()
    // 人脸识别模型与第三方库体积较大，按路径长缓存；页面主文件仍然 no-cache
    const longCache = rel.startsWith('/models/') || rel.startsWith('/vendor/')
    res.writeHead(200, {
      'content-type': MIME[ext] || 'application/octet-stream',
      // 前端文件默认强制回源校验：发版后立刻生效，不被浏览器/WebView 的旧缓存挡住
      'cache-control': longCache ? 'public, max-age=2592000' : 'no-cache'
    })
    res.end(buf)
  })
}

/* ------------------------------------------------------------------ 路由 */

const ROUTES = {
  register: { fn: api.register, auth: false },
  salt: { fn: api.salt, auth: false },
  login: { fn: api.login, auth: false },
  logout: { fn: api.logout, auth: true },
  changePass: { fn: api.changePass, auth: true },
  me: { fn: api.me, auth: true },
  heartbeat: { fn: api.heartbeat, auth: true },
  rooms: { fn: api.rooms, auth: true },
  createRoom: { fn: api.createRoom, auth: true },
  joinRoom: { fn: api.joinRoom, auth: true },
  room: { fn: api.room, auth: true },
  history: { fn: api.history, auth: true },
  send: { fn: api.send, auth: true },
  blob: { fn: api.blob, auth: true },
  read: { fn: api.read, auth: true },
  burn: { fn: api.burn, auth: true },
  setTtl: { fn: api.setTtl, auth: true },
  leave: { fn: api.leave, auth: true },
  notice: { fn: api.notice, auth: true },
  pending: { fn: api.pending, auth: true },
  approve: { fn: api.approve, auth: true },
  users: { fn: api.users, auth: true },
  setBan: { fn: api.setBan, auth: true },
  setAdmin: { fn: api.setAdmin, auth: true },
  removeUser: { fn: api.removeUser, auth: true },
  online: { fn: api.online, auth: true }
}

function handleStream(req, res, url) {
  const token = url.searchParams.get('token') || ''
  const user = userByToken(token)
  if (!user) {
    res.writeHead(401, { 'content-type': 'text/plain' })
    return res.end('unauthorized')
  }
  if (user.status === 'banned' || user.status === 'rejected') {
    res.writeHead(403, { 'content-type': 'text/plain' })
    return res.end('forbidden')
  }
  res.writeHead(200, {
    'content-type': 'text/event-stream; charset=utf-8',
    'cache-control': 'no-cache, no-transform',
    connection: 'keep-alive',
    'x-accel-buffering': 'no',
    'access-control-allow-origin': '*'
  })
  res.write(': connected\n\n')

  if (!streams.has(user.id)) streams.set(user.id, new Set())
  streams.get(user.id).add(res)
  user.lastSeen = Date.now()

  const ping = setInterval(() => {
    try {
      res.write(': ping\n\n')
    } catch (_) {}
  }, 20000)

  const close = () => {
    clearInterval(ping)
    const set = streams.get(user.id)
    if (set) {
      set.delete(res)
      if (!set.size) streams.delete(user.id)
    }
  }
  req.on('close', close)
  req.on('error', close)
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://' + (req.headers.host || 'localhost'))

  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'access-control-allow-origin': '*',
      'access-control-allow-headers': 'authorization, content-type',
      'access-control-allow-methods': 'GET, POST, OPTIONS',
      'access-control-max-age': '86400'
    })
    return res.end()
  }

  if (url.pathname === '/healthz') {
    res.writeHead(200, { 'content-type': 'text/plain', 'cache-control': 'no-store' })
    return res.end('ok ' + (ready ? 'ready' : 'starting') + ' ' + Object.keys(db.users).length)
  }

  // 数据还没载入完：给客户端一个明确的 503，而不是误判成登录失效
  if (!ready && url.pathname.startsWith('/api/')) {
    return fail(res, '服务正在启动，请稍后重试', 503)
  }

  if (url.pathname === '/api/events') return handleStream(req, res, url)

  if (url.pathname.startsWith('/api/')) {
    const name = url.pathname.slice(5)
    if (name === 'blob' && req.method === 'GET') return handleBlobGet(req, res, url)

    const route = ROUTES[name]
    if (!route) return fail(res, '未知接口', 404)

    let body = {}
    if (req.method === 'POST') body = await readBody(req, name === 'blob' ? BODY_LIMIT_BLOB : BODY_LIMIT)
    if (body.__error) return fail(res, '内容过大', 413)

    let ctx = {}
    if (route.auth) {
      const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '') || url.searchParams.get('token')
      const user = userByToken(token)
      if (!user) return fail(res, '登录已失效', 401)
      if (user.status === 'rejected') return fail(res, '账号已被拒绝', 403)
      if (user.status === 'banned') return fail(res, '账号已被禁用，请联系管理员', 403)
      ctx.user = user
    }

    try {
      await route.fn(body, res, ctx)
    } catch (e) {
      console.error('[api]', name, e)
      if (!res.headersSent) fail(res, '服务异常', 500)
    }
    return
  }

  if (req.method !== 'GET' && req.method !== 'HEAD') return fail(res, 'method not allowed', 405)
  serveStatic(req, res, url.pathname)
})

let ready = false

setInterval(sweepBurns, 1000).unref()

// 先绑定端口、再做数据加载：Render 的健康检查必须立刻能拿到 200，
// 否则 Upstash 慢一点或写错，就会整站被判“部署失败”。
server.listen(PORT, '0.0.0.0', async () => {
  console.log('GhostLink Web 已启动 → http://localhost:' + PORT)
  console.log('存储：' + (KV_URL && KV_TOKEN ? 'Upstash Redis ' + KV_URL : '本地文件 ' + DB_FILE))
  if (AUTO_APPROVE) console.log('AUTO_APPROVE=1：新注册免审批')

  await loadDb()
  ready = true
  console.log('用户数：' + Object.keys(db.users).length)

  if (KV_URL && KV_TOKEN && !kvLoadFailed) {
    try {
      await kv(['PING'])
      console.log('[kv] Upstash 连接正常')
    } catch (e) {
      console.error('[kv] Upstash 连接失败：' + e.message +
        ' —— 检查 UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN（必须是 full access token），' +
        '当前数据只写本地临时盘，重启会丢')
    }
  }
})

process.on('unhandledRejection', e => console.error('[fatal] 未处理的 Promise 异常：', e && e.stack ? e.stack : e))
