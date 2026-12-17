/**
 * 浏览器真人链路测试：广告页 → 游戏 → 长按每日任务进入 → 注册 → 建房 → 邀请链接
 * → 收发文字 → 已读 → 发照片 → 阅后即焚 → 刷新免登录 → 退出重登
 *
 * 用法：BASE=http://localhost:3103 node test/ui-e2e.js
 */
const { chromium } = require('playwright')
const fs = require('fs')
const path = require('path')

const BASE = process.env.BASE || 'http://localhost:3003'
const SHOT = process.env.SHOT_DIR || '/tmp/gl-shots'
const IMG = process.env.IMG || path.join(__dirname, 'sample.jpg')

const sleep = ms => new Promise(r => setTimeout(r, ms))

function attach(page, tag, errors) {
  page.on('console', m => {
    if (m.type() === 'error') errors.push(tag + ' console: ' + m.text())
  })
  page.on('pageerror', e => errors.push(tag + ' pageerror: ' + e.message))
}

async function doAuth(page, { uname, pass, name, register }) {
  if (register) {
    if (!(await page.locator('#nickRow').isVisible())) await page.locator('#authSwap').click()
    await page.locator('#nickRow').waitFor({ state: 'visible' })
    if (name) await page.locator('#nick').fill(name)
  }
  await page.locator('#uname').fill(uname)
  await page.locator('#pass').fill(pass)
  await page.locator('#authGo').click()
}

async function hardRefreshPin(page) {
  await page.locator('#quest').scrollIntoViewIfNeeded()
  const box = await page.locator('#quest').boundingBox()
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2)
  await page.mouse.down()
  await sleep(2700)
  await page.mouse.up()
}

;(async () => {
  fs.mkdirSync(SHOT, { recursive: true })
  const fail = m => { throw new Error('FAIL: ' + m) }
  const errors = []
  const browser = await chromium.launch(
    process.env.CHROME ? { executablePath: process.env.CHROME } : {}
  )

  const ctxA = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2 })
  const A = await ctxA.newPage()
  attach(A, 'A', errors)

  // 1. 广告页 → 点击跳过
  await A.goto(BASE + '/', { waitUntil: 'domcontentloaded' })
  await A.locator('#splash.active').waitFor()
  console.log('1 广告页已展示，标题:', await A.title())
  await A.screenshot({ path: path.join(SHOT, '01-ad.png') })
  await A.locator('#adSkip').click()
  await A.locator('#game.active').waitFor()
  console.log('2 进入伪装游戏页，能量值:', await A.locator('#energy').textContent())

  // 2. 长按每日任务卡片 → 注册面板
  await hardRefreshPin(A)
  await A.locator('#auth.active').waitFor()
  console.log('3 长按 2.4s 唤出注册面板')

  // 3. 注册甲（首用户即管理员）
  const TAG = Date.now().toString(36).slice(-5)
  const UA = 'demo' + TAG
  const UB = 'mate' + TAG
  const PA = 'pass-admin-123'
  await doAuth(A, { uname: UA, pass: PA, name: '甲', register: true })
  await A.locator('#list.active').waitFor({ timeout: 30000 })
  await A.screenshot({ path: path.join(SHOT, '02-list-empty.png') })
  const isAdminA = await A.evaluate(() => {
    const r = JSON.parse(localStorage.getItem('gl.v3') || '{}')
    return r.isAdmin
  })
  console.log('4 甲注册完成，管理员:', isAdminA)
  if (!isAdminA) fail('首个用户应为管理员')

  // 4. 建房，拿配对码
  await A.locator('#btnNew').click()
  await A.locator('[data-act="create"]').click()
  await A.locator('.code-big').waitFor()
  const code = (await A.locator('.code-big').textContent()).trim()
  console.log('5 生成的配对码:', code)
  await A.locator('[data-act="enter"]').click()
  await A.locator('#chat.active').waitFor()
  console.log('6 甲进入会话，等待状态:', await A.locator('#waitbar').isVisible())

  // 5. 乙从推广链接进入（?c=配对码）
  const ctxB = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2 })
  const B = await ctxB.newPage()
  attach(B, 'B', errors)
  await B.goto(BASE + '/?c=' + code, { waitUntil: 'domcontentloaded' })
  await B.locator('#game.active').waitFor()
  await B.locator('#notice').waitFor({ state: 'visible', timeout: 5000 })
  console.log('7 乙通过推广链接落地，提示可见')
  await B.screenshot({ path: path.join(SHOT, '03-invite.png') })

  // 6. 乙长按注册 → 注册即通过，直接进入会话
  await hardRefreshPin(B)
  await B.locator('#auth.active').waitFor()
  await doAuth(B, { uname: UB, pass: 'pass-mate-123', name: '乙', register: true })
  console.log('8 乙注册提交')
  await B.locator('#chat.active').waitFor({ timeout: 25000 })
  await B.locator('#waitbar').waitFor({ state: 'hidden', timeout: 15000 })
  console.log('9 乙无需审批直接加入会话，输入区可见:', await B.locator('.compose').isVisible())
  await B.screenshot({ path: path.join(SHOT, '04-joined.png') })

  // 7. 甲发文字 → 乙收到 → 乙已读
  const text = '今晚十点，老地方。'
  await A.locator('#chat.active').waitFor()
  await A.locator('#input').fill(text)
  await A.locator('#btnSend').click()
  await B.locator('.msg.their .bubble', { hasText: text }).waitFor({ timeout: 15000 })
  console.log('10 乙收到并解密文字:', await B.locator('.msg.their .bubble').last().textContent())

  await A.locator('.msg.mine .rd', { hasText: '已读' }).first().waitFor({ timeout: 10000 })
  console.log('11 甲看到已读回执:', await A.locator('.msg.mine .rd').last().textContent())
  await A.screenshot({ path: path.join(SHOT, '05-chat-text.png') })

  // 10. 乙发照片
  await B.locator('#filePick').setInputFiles(IMG)
  await B.locator('.msg.mine.img-msg img').waitFor({ timeout: 15000 })
  await A.locator('.msg.their.img-msg img').waitFor({ timeout: 20000 })
  const imgInfo = await A.locator('.msg.their.img-msg img').last().evaluate(el => ({
    w: el.naturalWidth, h: el.naturalHeight, src: el.src.slice(0, 12)
  }))
  console.log('12 甲收到照片，解码尺寸:', imgInfo.w + 'x' + imgInfo.h, 'src:', imgInfo.src)
  if (!imgInfo.w) fail('图片未成功解码')
  await A.screenshot({ path: path.join(SHOT, '06-chat-photo.png') })

  // 11. 阅后即焚 5 秒
  await A.locator('#btnMore').click()
  await A.locator('[data-ttl="5"]').click()
  await sleep(400)
  const sub = await A.locator('#chatSub').textContent()
  console.log('13 会话副标题:', sub)
  if (sub.indexOf('阅后即焚 5 秒') < 0) fail('TTL 未生效')

  const burnText = '这条会消失'
  await B.locator('#input').fill(burnText)
  await B.locator('#btnSend').click()
  await A.locator('.msg.their .bubble', { hasText: burnText }).waitFor({ timeout: 10000 })
  await sleep(1200)
  const fuse = await A.locator('.msg.their .fuse').last().textContent().catch(() => '')
  console.log('14 倒计时气泡:', fuse)
  await A.screenshot({ path: path.join(SHOT, '07-burn.png') })

  await sleep(8000)
  const aGone = await A.locator('.msg', { hasText: burnText }).count()
  const bGone = await B.locator('.msg', { hasText: burnText }).count()
  console.log('15 焚毁后残留条数 A/B:', aGone, bGone)
  if (aGone || bGone) fail('焚毁后仍有残留')

  // 12. 服务端确认已删：用前端 token 拉历史
  const token = await A.evaluate(() => JSON.parse(localStorage.getItem('gl.v3')).token)
  const hist = await A.evaluate(async tk => {
    const r = await fetch('/api/rooms', { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer ' + tk }, body: '{}' })
    const j = await r.json()
    const room = j.data[0]
    const r2 = await fetch('/api/history', { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer ' + tk }, body: JSON.stringify({ roomId: room.id }) })
    const j2 = await r2.json()
    return j2.data.length
  }, token)
  console.log('16 服务端该会话剩余消息数:', hist)
  if (hist !== 0) fail('服务端仍留有已焚毁消息')

  // 13. 刷新不掉线 → 退出登录 → 错误密码被拒 → 正确密码重登
  await A.reload({ waitUntil: 'domcontentloaded' })
  await A.locator('#list.active').waitFor({ timeout: 30000 })
  console.log('18 刷新后免登录直接回到列表')

  await A.locator('#btnNew').click()
  await A.locator('[data-act="logout"]').click()
  await A.locator('#game.active').waitFor()
  await hardRefreshPin(A)
  await A.locator('#auth.active').waitFor()
  const pre = await A.locator('#uname').inputValue()
  console.log('19 退出登录后弹出登录面板，用户名预填:', pre)
  if (pre !== UA) fail('用户名未预填')

  await A.locator('#pass').fill('wrong-password')
  await A.locator('#authGo').click()
  await A.locator('#authErr', { hasText: '用户名或密码错误' }).waitFor({ timeout: 15000 })
  console.log('20 错误密码被拒:', await A.locator('#authErr').textContent())
  // 这一条 400 是上面故意发错密码产生的：浏览器必然把非 2xx 记进 console，属预期
  const badIdx = errors.findIndex(e => /400 \(Bad Request\)/.test(e))
  if (badIdx >= 0) errors.splice(badIdx, 1)

  await A.locator('#pass').fill(PA)
  await A.locator('#authGo').click()
  await A.locator('#list.active').waitFor({ timeout: 30000 })
  console.log('21 正确密码重新登录成功')
  await A.screenshot({ path: path.join(SHOT, '08-login.png') })

  await ctxB.close()
  await ctxA.close()
  await browser.close()

  if (errors.length) {
    console.log('\n⚠️ 控制台报错:')
    errors.forEach(e => console.log('  -', e))
  } else {
    console.log('\n控制台 0 报错')
  }
  console.log('\n✅ 浏览器全链路通过')
})().catch(async e => {
  console.error('\n❌', e.message)
  process.exit(1)
})
