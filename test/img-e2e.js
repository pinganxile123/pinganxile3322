const nacl = require('../public/nacl.js')
const crypto = require('crypto')
const fs = require('fs')
const path = require('path')
const BASE = process.env.BASE || 'http://localhost:3000'
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, '..', 'data')

const b64e = u8 => Buffer.from(u8).toString('base64')
const b64d = s => new Uint8Array(Buffer.from(s, 'base64'))

async function api(name, body, token) {
  const r = await fetch(BASE + '/api/' + name, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(token ? { authorization: 'Bearer ' + token } : {}) },
    body: JSON.stringify(body || {})
  })
  const j = await r.json().catch(() => ({ ok: false, error: 'bad json' }))
  if (!j.ok) { const e = new Error(j.error); e.status = r.status; throw e }
  return j.data
}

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

async function blobGet(bid, token) {
  const r = await fetch(BASE + '/api/blob?bid=' + encodeURIComponent(bid) + '&token=' + encodeURIComponent(token))
  const j = await r.json().catch(() => ({ ok: false }))
  return { status: r.status, body: j }
}

;(async () => {
  const fail = m => { throw new Error('FAIL: ' + m) }

  // 0. 准备（用户名密码注册，注册即通过）
  const tag = Date.now().toString(36).slice(-6)
  const A = await mkAccount('ia' + tag, 'pass-a-123456', '甲')
  const B = await mkAccount('ib' + tag, 'pass-b-123456', '乙')
  const C = await mkAccount('ic' + tag, 'pass-c-123456', '丙')
  const kpA = A.kp, kpB = B.kp, kpC = C.kp

  const room = await api('createRoom', { ttl: 10 }, A.token)
  const roomId = room.roomId
  await api('joinRoom', { code: room.code }, B.token)
  const sk = nacl.box.before(kpB.publicKey, kpA.secretKey)

  // 1. 加密上传一张真实图片
  const plain = new Uint8Array(fs.readFileSync(process.env.IMG || path.join(__dirname, 'sample.jpg')))
  const nonce = nacl.randomBytes(24)
  const cipher = nacl.box.after(plain, nonce, sk)
  console.log('1 原文', plain.length, 'B → 密文', cipher.length, 'B, base64', b64e(cipher).length)

  const upNonce = nacl.randomBytes(24)
  const up = await api('blob', {
    roomId,
    n: b64e(upNonce),
    b: b64e(nacl.box.after(plain, upNonce, sk)),
    y: 'image/jpeg'
  }, A.token)
  console.log('2 上传得到 bid:', up.bid, '大小', up.size)
  if (!/^[a-f0-9]{16}$/.test(up.bid)) fail('bid 格式不对')

  // 3. 对方拉取并解密
  const got = await blobGet(up.bid, B.token)
  console.log('3 B 拉取状态:', got.status)
  if (got.status !== 200) fail('B 拉不到图片')
  const dec = nacl.box.open.after(b64d(got.body.data.b), b64d(got.body.data.n), sk)
  const same = dec && Buffer.from(dec).equals(Buffer.from(plain))
  console.log('4 解密后字节完全一致:', same, 'MIME:', got.body.data.y)
  if (!same) fail('解密内容不一致')

  // 5. 服务端磁盘上搜不到 JPEG 明文特征
  await new Promise(r => setTimeout(r, 900))
  const raw = fs.readFileSync(path.join(DATA_DIR, 'db.json'), 'utf8')
  const blobDir = path.join(DATA_DIR, 'blobs')
  const blobFiles = fs.readdirSync(blobDir)
  const blobRaw = blobFiles.map(f => fs.readFileSync(path.join(blobDir, f), 'utf8')).join('')
  console.log('5 服务端无 JPEG 头(FFD8):', blobRaw.indexOf('/9j/') < 0, '| db 不含 bid?', raw.indexOf(up.bid) >= 0)

  // 6. 发图片消息
  const sent = await api('send', { roomId, t: 'i', bid: up.bid }, A.token)
  const hist = await api('history', { roomId }, B.token)
  const imgMsg = hist.find(m => m.id === sent.id)
  console.log('6 消息类型:', imgMsg.t, 'bid 绑定:', imgMsg.bid === up.bid, '| 无文本字段:', !imgMsg.b)
  if (imgMsg.t !== 'i') fail('消息类型不对')

  // 7. 第三方越权
  const denied = await blobGet(up.bid, C.token)
  console.log('7 第三方拉图:', denied.status, denied.body.error)
  if (denied.status !== 403) fail('越权未拦截')

  // 8. 伪造 bid 路径穿越
  const bad = await blobGet('../../db', A.token)
  console.log('8 路径穿越:', bad.status, bad.body.error)
  if (bad.status === 200) fail('路径穿越未拦截')

  // 9. 把别的房间的 bid 塞进本房间消息
  const room2 = await api('createRoom', { ttl: 0 }, A.token)
  let steal = false
  try {
    await api('send', { roomId: room2.roomId, t: 'i', bid: up.bid }, A.token)
  } catch (e) { steal = true }
  console.log('9 跨房引用图片被拦:', steal)
  if (!steal) fail('跨房引用未拦截')

  // 10. 已读 + 焚毁
  await api('read', { roomId, ids: [sent.id] }, B.token)
  const h2 = await api('history', { roomId }, A.token)
  console.log('10 已读回写:', h2.find(m => m.id === sent.id).readAt > 0)

  await api('burn', { roomId, ids: [sent.id] }, B.token)
  const after = await blobGet(up.bid, A.token)
  const stillOnDisk = fs.existsSync(path.join(blobDir, up.bid + '.json'))
  console.log('11 焚毁后拉图:', after.status, '| 磁盘文件还在:', stillOnDisk)
  if (after.status !== 404) fail('焚毁后仍能拉到图片')
  if (stillOnDisk) fail('焚毁后密文文件没删')

  // 12. 超大图拒绝
  let big = false
  try {
    await api('blob', { roomId, n: 'x', b: 'A'.repeat(3.4 * 1024 * 1024), y: 'image/jpeg' }, A.token)
  } catch (e) { big = e.status === 413 }
  console.log('12 超限图片被拒:', big)
  if (!big) fail('超限未拦截')

  console.log('\n✅ 图片链路全部通过')
})().catch(e => { console.error('\n❌', e.message); process.exit(1) })
