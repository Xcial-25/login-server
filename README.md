# 邮箱登录与注册 · Go 后端

Go 服务负责注册、密码校验和会话管理，并可同时提供[配套前端](https://github.com/Xcial-25/login-web)的静态页面。

## 本地运行

需要 Go 1.25 或更高版本。在同一目录下执行

```bash
git clone git@github.com:Xcial-25/login-web.git frontend
git clone git@github.com:Xcial-25/login-server.git backend
cd backend
ADDR=127.0.0.1:8080 go run .
```

打开 [本地登录页面](http://localhost:8080)。选择「注册账户」，输入邮箱和 8 至 128 个字符的密码，成功后即进入登录状态。执行 `go test ./...` 可运行后端测试。

## 配置

| 环境变量 | 默认值 | 用途 |
| --- | --- | --- |
| `ADDR` | `:8080` | HTTP 监听地址 |
| `DATA_DIR` | `./data` | 账户数据目录 |
| `FRONTEND_DIR` | `../frontend` | 前端静态文件目录 |
| `COOKIE_SECURE` | `false` | 通过 HTTPS 反向代理提供服务时设为 `true` |

相对路径从 Go 服务的工作目录解析。对外提供服务时，将前端的 `index.html`、`styles.css` 和 `app.js` 放在单独的静态目录中，并将 `FRONTEND_DIR` 指向该目录。

账户数据保存在磁盘上，密码使用独立随机盐和 PBKDF2-HMAC-SHA256 派生哈希。会话保存在内存中，有效期为 24 小时。服务重启后，用户可使用原账户重新登录。

## 接口

| 方法 | 路径 | 结果 |
| --- | --- | --- |
| POST | `/api/register` | 注册成功并设置会话 Cookie，返回 201 |
| POST | `/api/login` | 登录成功并设置会话 Cookie，返回 200 |
| GET | `/api/me` | 返回当前账户，未登录或会话过期时返回 401 |
| POST | `/api/logout` | 注销当前会话，返回 204 |

注册接收 `application/json` 格式的 `email`、`password` 与可选 `nickname`（昵称最多 32 个字符，留空时取邮箱 `@` 前缀，且不能包含换行或控制字符）。登录接收 `email` 和 `password`（若携带 `nickname` 会被忽略）。注册、登录和查询当前账户成功时均返回 `{"user":{"email":"user@example.com","nickname":"小林"}}`。

昵称不唯一，仅用于展示；旧账户无需迁移，昵称会按需从邮箱前缀派生。
