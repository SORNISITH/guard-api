# guard-api: Request limits and security headers for Gin

**[Example](https://sornisith.github.io/example/guard-api)**

Protects an app: it limits requests, blocks visitors after many bad ones, refuses requests from other websites and adds security headers. It also has short helpers for browser cache. No database needed.

## Configuration

```go
r.SetTrustedProxies([]string{"10.0.0.0/8"}) // the address of your proxy, nil without one
err := guardapi.New(guardapi.Config{Router: r, HTTPS: true, MaxBody: 2 << 20, Uploads: []string{"/api/files"}, BlockAfter: 200}).Init() // before the other routes
```

### Config

| Field | Type | Default |
| --- | --- | --- |
| `Router` | `gin.IRouter` | required |
| `PerMinute` | `int` | `300` requests of one visitor; `< 0` = no limit |
| `Burst` | `int` | `100` requests at once |
| `Key` | `func(*gin.Context) string` | `guardapi.ByIP`; `""` = no limit for this request |
| `DB` | `*sql.DB` | none; required for `Shared` |
| `Shared` | `bool` | `false`; `true` = `PerMinute` and `BlockAfter` count on all servers together in `DB` |
| `Dialect` | `string` | `"sqlite"`, `"postgres"`, `"mysql"` |
| `Table` | `string` | `"nz_guard"` |
| `Headers` | `map[string]string` | `guardapi.DefaultHeaders()`; `""` removes a header |
| `HTTPS` | `bool` | `false`; `true` = browsers use only https for a year |
| `Origins` | `[]string` | none; other websites that can send requests, `"*"` = all |
| `Scripts` | `[]string` | none, all scripts run; `"'self'"` = only script files of this website |
| `MaxBody` | `int64` | `0` = no limit; bytes of one request, over it `413` |
| `Uploads` | `[]string` | none; routes without `MaxBody`, `"/api/print/"` = all below |
| `BlockAfter` | `int` | `0` = off; bad answers (`401` `403` `404` `429`) in `BlockTime` |
| `BlockTime` | `time.Duration` | `10 * time.Minute` |
| `OnBlock` | `func(c *gin.Context, key string)` | none |

## Custom

```go
r.POST("/contact", guardapi.Limit(5, 5), contact)                  // 5 each minute
r.POST("/login", guardapi.Limit(20, 20), guardapi.LimitBy(guardapi.ByField("email"), 5, 5), login) // address and email
r.POST("/posts", guardapi.LimitBy(guardapi.ByUser(userID), 10, 10), createPost) // func userID(c *gin.Context) string
r.GET("/news", guardapi.Cache(time.Minute, time.Hour), news)       // browser, CDN
r.GET("/me", guardapi.PrivateCache(time.Minute), me)               // browser only
guardapi.Config{Key: func(c *gin.Context) string { return c.GetHeader("X-Api-Key") }}
guardapi.Config{OnBlock: func(c *gin.Context, key string) { audit.Log(c, "blocked", key, nil) }}
guardapi.Config{Headers: map[string]string{"X-Frame-Options": "DENY"}}
guardapi.Config{Scripts: []string{"'self'", "https://example.com"}} // CSP: no script inside the HTML runs
```

```go
guard := guardapi.New(guardapi.Config{Router: r, DB: db.DB, Dialect: string(db.Dialect)})
r.POST("/login", guard.Shared("login", guardapi.ByIP, 30, 30), login) // on all servers together

human := guardapi.Human(key) // 32 bytes, the same key on all servers
r.GET("/register", human, registerPage)
r.POST("/register", human, register)
```

## CSRF and CSP

| Attack | Protection |
| --- | --- |
| CSRF: another website sends a form with the login of your visitor | on by default: `POST`, `PUT`, `PATCH` and `DELETE` from other websites get `403`; no token in your forms |
| Your page inside a frame of another website | on by default: `frame-ancestors 'self'` |
| XSS: a bad script gets into your page | `Scripts: []string{"'self'"}`: only files run, `<script src="/web/page.js"></script>` |

With `Scripts`, move `<script>...</script>` and `onclick="..."` into a file. `<script type="application/json">` still works, for data.

## API

- `guardapi.New(config Config) *Module`, `(m *Module) Init() error`
- `guardapi.Limit(perMinute, burst int) gin.HandlerFunc`, `LimitBy(key, perMinute, burst) gin.HandlerFunc`
- `(m *Module) Shared(name, key, perMinute, burst) gin.HandlerFunc`: like `LimitBy`, counts on all servers together
- `guardapi.Human(key []byte) gin.HandlerFunc`: the browser solves a small task before it opens the page or sends the form, no captcha company
- `guardapi.ByIP(c) string`: IPv4 address or IPv6 /64 network
- `guardapi.ByUser(id func(c) string)`, `ByField(name string)`: keys for `LimitBy`; without a value they use `ByIP`
- `guardapi.Cache(browser, shared time.Duration) gin.HandlerFunc`, `PrivateCache(browser) gin.HandlerFunc`
- `guardapi.DefaultHeaders() map[string]string`

## Limits

- Over the limit: `429` with `Retry-After`. Every limit in memory sends `X-RateLimit-Limit` and `X-RateLimit-Remaining`.
- Requests without a browser, such as webhooks and phone apps, are not from another website.
- A limit by email alone lets others lock out a person for a minute: use a high one.
- Many phones can share one address: do not set `BlockAfter` too low.
- The counters are in memory: each server counts alone. `Config{Shared: true}` and `guard.Shared` count together.
- `Config{Shared: true}`: two short queries for each request. Without an answer of the database each server counts alone.
- `Human` needs JavaScript. It makes many fake accounts slow and expensive, it does not stop a person.
- Behind a proxy without `SetTrustedProxies` all visitors can look like one.
