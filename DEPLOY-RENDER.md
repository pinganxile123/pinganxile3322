# 部署到 Render（免费层）

按顺序做，大约 20 分钟。全程不用命令行，不用装 git。

准备两个账号：**GitHub**（放代码）和 **Render**（跑服务）。都免费。

---

## 第 1 步：把代码传到 GitHub

1. 解压 `ghostlink-web.zip`，得到 `ghostlink-web` 文件夹
2. 打开 <https://github.com/new>
3. **Repository name** 随便填，比如 `gl`
4. 选 **Private**（私有，别人看不到你的代码）
5. 不要勾选任何 "Initialize this repository with..."，直接点 **Create repository**
6. 新页面点 **uploading an existing file** 这个链接
7. 把 `ghostlink-web` 文件夹**里面的内容**全选拖进去（不是拖文件夹本身，要拖 `server.js`、`public`、`package.json` 这些）
8. 等文件列表加载完，点底部绿色 **Commit changes**

传完检查一下：仓库根目录应该能直接看到 `server.js`、`package.json`、`public/`、`README.md`。
如果看到的是一个 `ghostlink-web` 子文件夹，说明拖错了层级，删掉重传。

> **最容易出问题的一步：`public/` 文件夹必须传上去。**
> GitHub 网页上传时，拖「文件夹」有时只传了根目录的文件，`public/` 会整个丢掉。
> 判断方法：仓库首页应该能看到 `public` 这一行，点进去里面有 `index.html`、`app.js`、`style.css`、`nacl.js` 四个文件。
> 如果 `public` 不存在：
> - 用 **Docker** 部署 → 构建阶段直接失败，日志是 `COPY public ./public: "/public": not found`
> - 用 **Node** 部署 → 部署显示成功，但打开网址是 `{"ok":false,"error":"not found"}`

> `data/` 目录不要传。里面是运行时数据，传上去会把本地的测试账号带到线上。

---

## 第 2 步：建一个免费 Redis（强烈建议）

不建也能跑，但 Render 免费层的硬盘是临时的：**每次重新部署或实例重启，所有账号和聊天记录都会清空**。建一个 Upstash 就彻底解决，还是免费。

1. 打开 <https://upstash.com>，用 GitHub 登录
2. **Create Database**
3. Name 随便，**Region** 选 `ap-southeast-1`（新加坡，国内访问最快）
4. Type 选 **Regional**，其余默认，Create
5. 进数据库详情页，往下找 **REST API** 区块，点 **.env** 标签
6. 你会看到两行，抄下来：

```
UPSTASH_REDIS_REST_URL=https://xxxx-xxxx.upstash.io
UPSTASH_REDIS_REST_TOKEN=AXxxASQgxxxxxxxxxxxxxxxxxx
```

> 一定要用 `.env` 里那个 token（full access）。页面上另一个 "Readonly Token" 不能用，写不进去。

---

## 第 3 步：在 Render 建服务

1. 打开 <https://render.com>，用 GitHub 登录
2. 右上 **New +** → **Web Service**
3. 选 **Build and deploy from a Git repository** → Next
4. 找到刚建的仓库，点 **Connect**
5. 填表：

| 字段 | 填什么 |
|---|---|
| Name | `gl`（这个名字会变成域名的一部分） |
| Region | **Singapore** |
| Branch | `main` |
| Root Directory | 留空 |
| Runtime | **Node** |
| Build Command | `npm install` |
| Start Command | `node server.js` |
| Instance Type | **Free** |

6. 往下展开 **Advanced** → **Add Environment Variable**，加：

| Key | Value |
|---|---|
| `UPSTASH_REDIS_REST_URL` | 第 2 步抄的第一行 |
| `UPSTASH_REDIS_REST_TOKEN` | 第 2 步抄的第二行 |

7. **Health Check Path** 填 `/healthz`
8. 点 **Create Web Service**

等 1～2 分钟，日志里出现 `GhostLink Web 已启动` 就成了。页面顶部会给你一个地址：

```
https://gl-xxxx.onrender.com
```

---

## 第 4 步：注册第一个账号（别急着发链接）

**顺序很重要。** 库里第一个注册的设备会自动成为管理员，后面的人全要你审批。

1. 用你自己的手机打开 `https://gl-xxxx.onrender.com`
2. 等 3 秒广告，进到游戏首页
3. **长按底部「限时礼包」那条广告 2.4 秒**（按住别松，会有一条进度线走完）
4. 弹出数字键盘，设 6 位口令
5. 进到「我的存档」列表页 —— 你现在是管理员了

如果你先发了链接、对方先注册，那管理员就是对方。补救办法：Render → Environment → 加一个 `AUTO_APPROVE=1`，或者进 Upstash 控制台手动把 `users` 里那个人的 `isAdmin` 改成 `true`。

---

## 第 5 步：保活（避免冷启动等 50 秒）

Render 免费实例 15 分钟没人访问就休眠，下次打开要等 30～50 秒白屏。用一个免费监控每 10 分钟戳一下就行。

1. 打开 <https://uptimerobot.com>，注册（免费档 50 个监控）
2. **Add New Monitor**
3. Monitor Type 选 **HTTP(s)**
4. Friendly Name 随便，URL 填 `https://gl-xxxx.onrender.com/healthz`
5. Monitoring Interval 选 **10 minutes**
6. Create Monitor

之后链接基本随点随开。

---

## 第 6 步：发链接

1. 在应用里点右上角 `＋` → **生成配对码**，比如 `QH694U`
2. 发给对方这个地址：

```
https://gl-xxxx.onrender.com/?c=QH694U
```

对方点开 → 广告 → 首页出现「好友邀请」气泡 → 点它 → 设 6 位口令 → 提交申请 → 你在 `＋` → **注册审核**里点通过 → 对方自动进入聊天页。

想省掉审批这一步，Render → Environment 加 `AUTO_APPROVE=1`，重新部署，之后新注册直接通过。

---

## 卡住了看这里

| 现象 | 原因 | 怎么办 |
|---|---|---|
| 打开是 502 / Application failed to start | 端口没监听 | 确认 Start Command 是 `node server.js`，没写别的前缀 |
| 日志报 `Cannot find module` | 文件层级传错了 | 仓库根目录必须直接是 `server.js`，不能套一层文件夹 |
| 重启后账号全没了 | 没配 Upstash，或 token 用了只读的 | 检查两个环境变量，token 要 full access |
| 聊天页一直「等待连接」 | SSE 被中间层缓冲 | Render 本身没问题；如果你套了 Cloudflare，关掉 Rocket Loader |
| 点进链接一直白屏 | 冷启动中 | 等 50 秒，然后按第 5 步配置保活 |
| 加密报错 `crypto.subtle is undefined` | 用了 http 访问 | 必须走 `https://`，Render 默认就是 |
| 国内打开很慢 | onrender.com 线路问题 | 在 Render 里绑自己的域名，或换 Zeabur / 香港 VPS |

---

## 关于费用

- Render 免费实例：每月 750 小时，一个月 744 小时，**刚好够一个服务全天跑**。别开第二个免费服务。
- Upstash 免费档：每天 1 万次命令。你这个场景一天几十次，用不到 1%。
- 不需要绑卡（如果 Render 提示要验证支付方式，按提示操作，或改用 Zeabur）。

---

## 想让链接好看一点

Render 支持绑自定义域名：**Settings → Custom Domains → Add**，然后去你域名商加一条 CNAME 指向 `gl-xxxx.onrender.com`。有域名的话，`https://chat.你的域名.com/?c=XXXXXX` 比 `onrender.com` 自然得多，也顺便解决了国内访问慢的问题。
