const crypto = require('crypto')
const nacl = require('../public/nacl.js')
const BASE = process.env.BASE || 'http://localhost:3000'

const b64e = u8 => Buffer.from(u8).toString('base64')
const b64d = s => new Uint8Array(Buffer.from(s, 'base64'))
const te = new TextEncoder(), td = new TextDecoder()

async function api(name, body, token) {
  const r = await fetch(BASE + '/api/' + name, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(token ? { authorization: 'Bearer ' + token } : {}) },
    body: JSON.stringify(body || {})
  })
  const j = await r.json()
  if (!j.ok) { const e = new Error(j.error); e.status = r.status; throw e }
  return j.data
}

// 和浏览器端 derive() 等价：PBKDF2-SHA256 210000 轮
const derive = (pw, saltHex) =>
  new Promise((res, rej) =>
    crypto.pbkdf2(pw, Buffer.from(saltHex, 'hex'), 210000, 32, 'sha256', (e, k) =>
      e ? rej(e) : res(new Uint8Array(k))
    )
  )

async function mkAccount(uname, password, name) {
  const s = await api('salt', { uname })
  const kp = nacl.box.keyPair()
  const nonce = nacl.randomBytes(24)
  const sealed = nacl.secretbox(kp.secretKey, nonce, await derive(password, s.keySalt))
  const r = await api('register', {
    uname,
    name,
    pubKey: b64e(kp.publicKey),
    authSalt: s.authSalt,
    keySalt: s.keySalt,
    authKey: b64e(await derive(password, s.authSalt)),
    keyBox: { n: b64e(nonce), b: b64e(sealed) }
  })
  r.kp = kp
  return r
}

;(async () => {
  const fail = m => { throw new Error('FAIL: ' + m) }

  // 每次跑用不同用户名，免得同一个库重复执行冲突
  const tag = Date.now().toString(36).slice(-6)

  // 1. A 首个注册 → 管理员
  const A = await mkAccount('a' + tag, 'pass-a-123456', '甲')
  const ka = A.kp
  console.log('1 A 注册:', A.status, 'isAdmin=', A.isAdmin)
  if (A.status !== 'approved' || !A.isAdmin) fail('首个用户应为管理员')

  // 2. B 注册（密码即凭证，不再需要审批）
  const B = await mkAccount('b' + tag, 'pass-b-123456', '乙')
  const kb = B.kp
  console.log('2 B 注册:', B.status)
  if (B.status !== 'approved') fail('第二个用户应直接通过')

  // 3. 两个账号都能独立建房
  const probe = await api('createRoom', { ttl: 10 }, B.token)
  console.log('3 B 独立建房:', !!probe.code)
  if (!probe.code) fail('B 应该能建房')

  // 4. 用户名不可重复
  const sd = await api('salt', { uname: 'b' + tag })
  let dup = false
  try {
    await api('register', {
      uname: 'b' + tag,
      name: '乙二',
      pubKey: b64e(kb.publicKey),
      authSalt: sd.authSalt,
      keySalt: sd.keySalt,
      authKey: b64e(await derive('pass-b-123456', sd.authSalt)),
      keyBox: { n: 'AAAA', b: 'BBBB' }
    })
  } catch (e) { dup = /占用/.test(e.message) }
  console.log('4 重名被拒:', dup)
  if (!dup) fail('重名未拦截')

  // 5. A 建房
  const room = await api('createRoom', { ttl: 10 }, A.token)
  const roomId = room.roomId
  console.log('5 配对码:', room.code)

  // 6. B 加入
  const joined = await api('joinRoom', { code: room.code }, B.token)
  console.log('6 B 加入:', joined.roomId === roomId)

  // 7. 双方协商共享密钥
  const detail = await api('room', { roomId }, B.token)
  const skA = nacl.box.before(kb.publicKey, ka.secretKey)
  const skB = nacl.box.before(ka.publicKey, kb.secretKey)
  if (b64e(skA) !== b64e(skB)) fail('共享密钥不一致')
  console.log('7 共享密钥一致: true')

  // 8. A 加密发送
  const text = '今晚十点，老地方。'
  const n = nacl.randomBytes(24)
  const box = nacl.box.after(te.encode(text), n, skA)
  const sent = await api('send', { roomId, n: b64e(n), b: b64e(box) }, A.token)
  console.log('8 发送成功 id:', sent.id)

  // 9. B 拉历史并解密
  const hist = await api('history', { roomId }, B.token)
  const plain = td.decode(nacl.box.open.after(b64d(hist[0].b), b64d(hist[0].n), skB))
  console.log('9 B 解密:', JSON.stringify(plain))
  if (plain !== text) fail('解密不一致')

  // 10. 服务端密文里不含明文
  const raw = JSON.stringify(hist)
  console.log('10 服务端无明文:', raw.indexOf('老地方') < 0)

  // 11. B 已读 → A 拿到 readAt
  const rd = await api('read', { roomId, ids: [sent.id] }, B.token)
  const h2 = await api('history', { roomId }, A.token)
  console.log('11 已读回写:', h2[0].readAt > 0, 'readAt=', h2[0].readAt)

  // 12. 在线状态
  await api('heartbeat', {}, B.token)
  const on = await api('online', { roomId }, A.token)
  console.log('12 B 在线:', on.online)
  if (!on.online) fail('心跳后应在线')

  // 13. 列表
  const rooms = await api('rooms', {}, A.token)
  console.log('13 A 列表:', rooms.map(r => r.partner + ' online=' + r.online))

  // 14. 焚毁
  const burn = await api('burn', { roomId, ids: [sent.id] }, B.token)
  const h3 = await api('history', { roomId }, A.token)
  console.log('14 焚毁:', burn.removed === 1, '剩余', h3.length)

  // 15. 越权
  const C = await mkAccount('c' + tag, 'pass-c-123456', '丙')
  let denied = false
  try { await api('history', { roomId }, C.token) } catch (e) { denied = e.status === 403 || e.status === 400 }
  console.log('15 第三方越权被拦:', denied)
  if (!denied) fail('越权未拦截')

  console.log('\n✅ 全部通过')
})().catch(e => { console.error('\n❌', e.message); process.exit(1) })
