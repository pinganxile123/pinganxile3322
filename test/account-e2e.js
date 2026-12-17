/**
 * 账号链路测试：用户名 + 密码
 * 覆盖注册、登录、错误密码、限流、改名占用、跨设备拿回私钥、退出登录
 */
const crypto = require('crypto')
const nacl = require('../public/nacl.js')

const BASE = process.env.BASE || 'http://localhost:3100'
const b64e = u8 => Buffer.from(u8).toString('base64')
const b64d = s => new Uint8Array(Buffer.from(s, 'base64'))

// 和浏览器端 derive() 等价：PBKDF2-SHA256 210000 轮 → 32 字节
const derive = (password, saltHex) =>
  new Promise((res, rej) =>
    crypto.pbkdf2(password, Buffer.from(saltHex, 'hex'), 210000, 32, 'sha256', (e, k) =>
      e ? rej(e) : res(new Uint8Array(k))
    )
  )

async function api(name, body, token) {
  const r = await fetch(BASE + '/api/' + name, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(token ? { authorization: 'Bearer ' + token } : {}) },
    body: JSON.stringify(body || {})
  })
  const j = await r.json()
  if (!j.ok) {
    const e = new Error(j.error)
    e.status = r.status
    throw e
  }
  return j.data
}

const ok = (n, msg) => console.log('  ✓', n, msg === undefined ? '' : msg)
let n = 0
const step = t => console.log(++n + '. ' + t)

;(async () => {
  const fail = m => {
    console.error('  ✗ FAIL:', m)
    process.exit(1)
  }

  const U = 'tester_' + Math.random().toString(36).slice(2, 7)
  const P = 'hunter2ghost'
  const kp = nacl.box.keyPair()

  /* 1. 拿盐 */
  step('取盐')
  const s = await api('salt', { uname: U })
  if (s.exists) fail('新用户名不该存在')
  if (!/^[0-9a-f]{32}$/.test(s.authSalt)) fail('authSalt 格式不对')
  if (!/^[0-9a-f]{32}$/.test(s.keySalt)) fail('keySalt 格式不对')
  if (s.authSalt === s.keySalt) fail('两路盐必须不同')
  ok('authSalt / keySalt 各 32 hex，且不相同')

  /* 2. 注册 */
  step('注册')
  const authKey = b64e(await derive(P, s.authSalt))
  const kek = await derive(P, s.keySalt)
  const nonce = nacl.randomBytes(24)
  const sealed = nacl.secretbox(kp.secretKey, nonce, kek)
  const A = await api('register', {
    uname: U,
    name: '测试甲',
    pubKey: b64e(kp.publicKey),
    authSalt: s.authSalt,
    keySalt: s.keySalt,
    authKey,
    keyBox: { n: b64e(nonce), b: b64e(sealed) }
  })
  if (!A.token) fail('没拿到 token')
  if (A.status !== 'approved') fail('注册应直接通过，实际 ' + A.status)
  ok('status=' + A.status, 'isAdmin=' + A.isAdmin)

  /* 3. 用户名重复 */
  step('重复用户名应被拒')
  let dup = false
  try {
    await api('register', {
      uname: U, pubKey: b64e(kp.publicKey), authKey,
      authSalt: s.authSalt, keySalt: s.keySalt, keyBox: { n: b64e(nonce), b: b64e(sealed) }
    })
  } catch (e) {
    dup = /占用/.test(e.message)
  }
  if (!dup) fail('重复注册没被拒')
  ok('已拒绝「用户名已被占用」')

  /* 4. 用户名大小写归一 */
  step('用户名大小写归一')
  const s2 = await api('salt', { uname: U.toUpperCase() })
  if (!s2.exists) fail('大写用户名应能查到同一账号')
  ok('大写同样命中，返回 exists=true')

  /* 5. 错误密码 */
  step('错误密码应被拒')
  const badKey = b64e(await derive('wrong-password', s.authSalt))
  let bad = false
  try {
    await api('login', { uname: U, authKey: badKey })
  } catch (e) {
    bad = /用户名或密码错误/.test(e.message)
  }
  if (!bad) fail('错误密码竟然通过了')
  ok('已拒绝')

  /* 6. 正确密码登录 */
  step('正确密码登录')
  const authKey2 = b64e(await derive(P, s.authSalt))
  const L = await api('login', { uname: U, authKey: authKey2 })
  if (L.token === A.token) fail('登录应换发新 token')
  if (!L.keySalt || !L.keyBox) fail('登录没返回托管的私钥')
  const kek2 = await derive(P, L.keySalt)
  const sk2 = nacl.secretbox.open(b64d(L.keyBox.b), b64d(L.keyBox.n), kek2)
  if (!sk2) fail('私钥解不开')
  if (b64e(sk2) !== b64e(kp.secretKey)) fail('解出来的私钥和原私钥不一致')
  ok('新 token + 私钥逐字节还原')

  /* 7. 新 token 可用，旧 token 失效 */
  step('token 轮换')
  const me = await api('me', {}, L.token)
  if (me.uname !== U) fail('me 没返回 uname')
  let old = false
  try {
    await api('me', {}, A.token)
  } catch (e) {
    old = e.status === 401
  }
  if (!old) fail('旧 token 应失效')
  ok('新 token 有效，旧 token 401')

  /* 8. 第二个账号 + 管理员判定 */
  step('第二个账号不是管理员')
  const U2 = 'tester2_' + Math.random().toString(36).slice(2, 6)
  const s3 = await api('salt', { uname: U2 })
  const ak3 = b64e(await derive('anotherpass1', s3.authSalt))
  const kb = nacl.box.keyPair()
  const n3 = nacl.randomBytes(24)
  const b3 = nacl.secretbox(kb.secretKey, n3, await derive('anotherpass1', s3.keySalt))
  const B = await api('register', {
    uname: U2, name: '测试乙', pubKey: b64e(kb.publicKey),
    authSalt: s3.authSalt, keySalt: s3.keySalt, authKey: ak3,
    keyBox: { n: b64e(n3), b: b64e(b3) }
  })
  if (B.status !== 'approved') fail('第二个账号也该直接通过，实际 ' + B.status)
  if (B.isAdmin) fail('第二个账号不该是管理员')
  ok('status=approved，isAdmin=false')

  /* 9. 退格：退出登录后 token 作废 */
  step('退出登录')
  await api('logout', {}, B.token)
  let gone = false
  try {
    await api('me', {}, B.token)
  } catch (e) {
    gone = e.status === 401
  }
  if (!gone) fail('logout 后 token 应失效')
  ok('token 已作废')

  /* 10. 用户名与密码长度边界 —— 下限已放开，只挡非法字符和超长值 */
  step('长度边界')
  const t10 = Date.now().toString(36).slice(-5)

  // 1 位用户名可用
  const one = '甲'
  const sOne = await api('salt', { uname: one })
  let oneOk = false
  try {
    const kp1 = nacl.box.keyPair()
    const nn1 = nacl.randomBytes(24)
    const m1 = '边界一位' + t10
    await api('register', {
      uname: one, name: '甲',
      pubKey: b64e(kp1.publicKey),
      authSalt: sOne.authSalt, keySalt: sOne.keySalt,
      authKey: b64e(await derive('p', sOne.authSalt)),
      keyBox: { n: b64e(nn1), b: b64e(nacl.secretbox(kp1.secretKey, nn1, await derive('p', sOne.keySalt))) }
    })
    oneOk = true
  } catch (e) {
    if (!/占用/.test(e.message)) fail('1 位中文用户名应可用：' + e.message)
    else oneOk = true
  }
  if (!oneOk) fail('1 位中文用户名被拒')
  ok('1 位中文用户名可用（1 位密码）')

  // 64 位可用
  const u64 = 'u' + t10 + '_' + 'x'.repeat(64 - 1 - t10.length - 1)
  if (u64.length !== 64) fail('构造的 64 位用户名长度不对：' + u64.length)
  let ok64 = false
  try {
    await api('salt', { uname: u64 })
    ok64 = true
  } catch (e) { fail('64 位用户名应可用：' + e.message) }
  if (!ok64) fail('64 位用户名被拒')
  ok('64 位用户名可用')

  // 超长被拒
  let longDeny = false
  try { await api('salt', { uname: 'z'.repeat(65) }) } catch (e) { longDeny = true }
  if (!longDeny) fail('65 位用户名应被拒')
  ok('65 位用户名被拒')

  // 非法字符被拒
  for (const bad of ['a b', 'a/b', 'a@b', '']) {
    let denied = false
    try { await api('salt', { uname: bad }) } catch (e) { denied = true }
    if (!denied) fail('非法用户名应被拒："' + bad + '"')
  }
  ok('空格 / 斜杠 / @ / 空值都被拒')

  // 超长密码可注册（密码本身不上传，只影响派生耗时）
  let longPwOk = false
  try {
    const uLong = 'pw' + t10
    const sL = await api('salt', { uname: uLong })
    const kpL = nacl.box.keyPair()
    const nnL = nacl.randomBytes(24)
    const bigPw = 'P'.repeat(200)
    await api('register', {
      uname: uLong, name: '长密码',
      pubKey: b64e(kpL.publicKey),
      authSalt: sL.authSalt, keySalt: sL.keySalt,
      authKey: b64e(await derive(bigPw, sL.authSalt)),
      keyBox: { n: b64e(nnL), b: b64e(nacl.secretbox(kpL.secretKey, nnL, await derive(bigPw, sL.keySalt))) }
    })
    const lg = await api('login', { uname: uLong, authKey: b64e(await derive(bigPw, sL.authSalt)) })
    longPwOk = !!lg.token
  } catch (e) { fail('200 位密码应可用：' + e.message) }
  if (!longPwOk) fail('200 位密码注册或登录失败')
  ok('200 位密码可注册并登录')

  // 乱写的摘要仍被拒
  let badK = false
  try {
    await api('register', { uname: 'validname', pubKey: b64e(kp.publicKey), authKey: 'x', authSalt: s.authSalt, keySalt: s.keySalt, keyBox: { n: 'a', b: 'b' } })
  } catch (e) {
    badK = true
  }
  if (!badK) fail('乱写的 authKey 应被拒')
  ok('非法摘要被拒')

  /* 11. 限流 */
  step('连续失败 5 次触发锁定')
  const U3 = 'lock_' + Math.random().toString(36).slice(2, 8)
  const s4 = await api('salt', { uname: U3 })
  await api('register', {
    uname: U3, name: '锁定测试', pubKey: b64e(kp.publicKey),
    authSalt: s4.authSalt, keySalt: s4.keySalt,
    authKey: b64e(await derive('lockpass123', s4.authSalt)),
    keyBox: { n: b64e(nonce), b: b64e(sealed) }
  })
  let locked = false
  for (let i = 0; i < 6; i++) {
    try {
      await api('login', { uname: U3, authKey: b64e(await derive('nope' + i, s4.authSalt)) })
    } catch (e) {
      if (e.status === 429 || /秒后再试/.test(e.message)) locked = true
    }
  }
  if (!locked) fail('5 次失败后应锁定')
  ok('已返回 429 并给出剩余秒数')

  console.log('\n全部通过：账号链路 11 组检查')
})().catch(e => {
  console.error('ERROR', e)
  process.exit(1)
})
