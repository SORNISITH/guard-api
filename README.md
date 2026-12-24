# guard-api: Request limits and security headers for Gin

Protects an app against too many requests from one visitor and adds the usual security headers. It also has short helpers for browser cache. No database needed.

## Configuration

```go
r.SetTrustedProxies([]string{"10.0.0.0/8"}) // the address of your proxy, nil without one
err := guardapi.New(guardapi.Config{Router: r, HTTPS: true}).Init() // before the other routes
```

### Config

| Field | Type | Default |
| --- | --- | --- |
| `Router` | `gin.IRouter` | required |
| `PerMinute` | `int` | `300` requests of one visitor; `< 0` = no limit |
| `Burst` | `int` | `100` requests at once |
| `Key` | `func(*gin.Context) string` | `guardapi.ByIP`; `""` = no limit for this request |
| `Headers` | `map[string]string` | `guardapi.DefaultHeaders()`; `""` removes a header |
| `HTTPS` | `bool` | `false`; `true` = browsers use only https for a year |

## Custom

```go
r.POST("/contact", guardapi.Limit(5, 5), contact)                  // 5 each minute
r.GET("/news", guardapi.Cache(time.Minute, time.Hour), news)       // browser, CDN
r.GET("/me", guardapi.PrivateCache(time.Minute), me)               // browser only
guardapi.Config{Key: func(c *gin.Context) string { return c.GetHeader("X-Api-Key") }}
guardapi.Config{Headers: map[string]string{"X-Frame-Options": "DENY"}}
```

## API

- `guardapi.New(config Config) *Module`, `(m *Module) Init() error`
- `guardapi.Limit(perMinute, burst int) gin.HandlerFunc`, `LimitBy(key, perMinute, burst) gin.HandlerFunc`
- `guardapi.ByIP(c) string`: IPv4 address or IPv6 /64 network
- `guardapi.Cache(browser, shared time.Duration) gin.HandlerFunc`, `PrivateCache(browser) gin.HandlerFunc`
- `guardapi.DefaultHeaders() map[string]string`

## Limits

- Over the limit: `429` with `Retry-After`.
- The counters are in memory: each server counts alone.
- Behind a proxy without `SetTrustedProxies` all visitors can look like one.
