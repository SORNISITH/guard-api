// Package guardapi:
//
//	err := guardapi.New(guardapi.Config{Router: r}).Init() // before the other routes
//	r.POST("/contact", guardapi.Limit(5, 5), contact)
//	r.GET("/news", guardapi.Cache(time.Minute, time.Hour), news)
//
// Custom: Config{MaxBody: 2 << 20, BlockAfter: 200, PerMinute: 600, Key: byUser, Headers: map[string]string{"X-Frame-Options": "DENY"}}
package guardapi

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	dbtable "github.com/SORNISITH/db-table"
	"github.com/gin-gonic/gin"
)

// scriptFrom: one source of a Content-Security-Policy.
var scriptFrom = regexp.MustCompile(`^('[A-Za-z0-9+/=_-]+'|https://[^\s;,']+)$`)

// Config [Public]: settings and dependencies.
type Config struct {
	Router    gin.IRouter               // required, set it up before the other routes
	PerMinute int                       // 300 (default) requests of one visitor, < 0 off
	Burst     int                       // 100 (default) requests at once
	Key       func(*gin.Context) string // guardapi.ByIP (default); "" -> no limit for this request
	Headers   map[string]string         // {"X-Frame-Options": "DENY"} changes a header, "" removes it
	HTTPS     bool                      // true -> browsers use only https for a year
	Origins   []string                  // []string{"https://app.example.com"}: other websites that can send requests with cookies, "*" = all
	Scripts   []string                  // []string{"'self'"}: only script files of this website run, also "https://example.com"; empty (default) all
	MaxBody   int64                     // 2 << 20, bytes of one request; 0 (default) no limit
	Uploads   []string                  // []string{"/api/files", "/api/print/"}: routes with their own MaxBody, "/" at the end = all below

	BlockAfter int                              // 200, answers 401, 403, 404 and 429 in BlockTime, then the visitor is blocked; 0 (default) off
	BlockTime  time.Duration                    // 10 * time.Minute (default)
	DB         *sql.DB                          // for Shared and guard.Shared: limits that count on all servers together
	Shared     bool                             // true -> PerMinute and BlockAfter count on all servers together in DB
	Dialect    string                           // "sqlite" (default) | "postgres" | "mysql"
	Table      string                           // "nz_guard" (default)
	OnBlock    func(c *gin.Context, key string) // audit.Log(c, "blocked", key, nil)
}

// Module [Public]: limits requests, blocks bad visitors and sets security headers.
type Module struct {
	config Config
	counts dbtable.Table[count]
}

// New [Public]: creates the module.
func New(config Config) *Module {
	if config.PerMinute == 0 {
		config.PerMinute = 300
	}
	if config.Burst == 0 {
		config.Burst = 100
	}
	if config.Key == nil {
		config.Key = ByIP
	}
	if config.BlockTime == 0 {
		config.BlockTime = 10 * time.Minute
	}
	if config.Dialect == "" {
		config.Dialect = "sqlite"
	}
	if config.Table == "" {
		config.Table = "nz_guard"
	}
	return &Module{config, dbtable.Table[count]{DB: config.DB, Dialect: config.Dialect, Name: config.Table}}
}

// Init [Public]: adds the limits and headers to the router.
func (m *Module) Init() error {
	c := m.config
	if c.Router == nil {
		return errors.New("guard-api: Router is required")
	}
	if c.Burst < 1 {
		return errors.New("guard-api: Burst must be 1 or more")
	}
	for _, from := range c.Scripts {
		if !scriptFrom.MatchString(from) {
			return fmt.Errorf("guard-api: Scripts: %q, use \"'self'\" or \"https://example.com\"", from)
		}
	}
	if c.BlockAfter < 0 || c.BlockTime < time.Second || c.MaxBody < 0 {
		return errors.New("guard-api: BlockAfter and MaxBody must be 0 or more, BlockTime 1 second or more")
	}
	if c.DB != nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := m.counts.Sync(ctx); err != nil {
			return fmt.Errorf("guard-api: %w", err)
		}
	}
	if c.Shared && (c.DB == nil || c.PerMinute > 60_000) {
		return errors.New("guard-api: Shared needs DB, and PerMinute 60000 or less")
	}
	var site gin.HandlerFunc
	if !slices.Contains(c.Origins, "*") {
		var err error
		if site, err = sameSite(c.Origins); err != nil {
			return fmt.Errorf("guard-api: Origins: %w", err)
		}
	}
	c.Router.Use(m.headers())
	if c.BlockAfter > 0 {
		b := newBlocker(c)
		if c.Shared {
			b.shared = m
		}
		c.Router.Use(b.handle)
	}
	if c.PerMinute > 0 && c.Shared {
		c.Router.Use(m.together())
	} else if c.PerMinute > 0 {
		c.Router.Use(LimitBy(c.Key, c.PerMinute, c.Burst))
	}
	if site != nil {
		c.Router.Use(site)
	}
	if c.MaxBody > 0 {
		c.Router.Use(maxBody(c.MaxBody, c.Uploads))
	}
	return nil
}

// DefaultHeaders [Public]: returns the security headers.
func DefaultHeaders() map[string]string {
	return map[string]string{
		"X-Content-Type-Options":  "nosniff",
		"X-Frame-Options":         "SAMEORIGIN",
		"Referrer-Policy":         "strict-origin-when-cross-origin",
		"Permissions-Policy":      "camera=(), microphone=(), geolocation=()",
		"Content-Security-Policy": "base-uri 'self'; object-src 'none'; frame-ancestors 'self'",
	}
}

// headers [Private]: sets the security headers.
func (m *Module) headers() gin.HandlerFunc {
	headers := DefaultHeaders()
	if m.config.HTTPS {
		headers["Strict-Transport-Security"] = "max-age=31536000"
	}
	if len(m.config.Scripts) > 0 {
		headers["Content-Security-Policy"] += "; script-src " + strings.Join(m.config.Scripts, " ")
	}
	maps.Copy(headers, m.config.Headers)
	return func(c *gin.Context) {
		for name, value := range headers {
			if value != "" {
				c.Header(name, value)
			}
		}
	}
}

// ByIP [Public]: returns the address of the visitor; one IPv6 network counts as one.
func ByIP(c *gin.Context) string {
	ip, err := netip.ParseAddr(c.ClientIP())
	if err != nil {
		return "unknown"
	}
	if ip = ip.Unmap(); ip.Is6() {
		network, _ := ip.Prefix(64)
		return network.String()
	}
	return ip.String()
}

// Limit [Public]: allows burst requests at once and perMinute after that for each visitor, others get 429.
func Limit(perMinute, burst int) gin.HandlerFunc { return LimitBy(ByIP, perMinute, burst) }

// LimitBy [Public]: like Limit, for each value of key.
func LimitBy(key func(*gin.Context) string, perMinute, burst int) gin.HandlerFunc {
	if perMinute < 1 || burst < 1 {
		panic(fmt.Sprintf("guard-api: wrong limit %d, %d", perMinute, burst))
	}
	l := newLimiter(float64(perMinute)/60, burst)
	return func(c *gin.Context) {
		name := key(c)
		if name == "" {
			return
		}
		left, wait := l.take(name, time.Now())
		c.Header("X-RateLimit-Limit", strconv.Itoa(burst))
		c.Header("X-RateLimit-Remaining", strconv.Itoa(left))
		if wait > 0 {
			tooMany(c, wait)
		}
	}
}

// tooMany [Private]: answers 429 with the time to wait.
func tooMany(c *gin.Context, wait time.Duration) {
	c.Header("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
	c.Header("Cache-Control", "no-store")
	c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": "too many requests, try again later"})
}

// visitor [Private]: requests left at a time.
type visitor struct {
	left float64
	at   time.Time
}

// limiter [Private]: counts requests.
type limiter struct {
	mu               sync.Mutex
	perSecond, burst float64
	visitors         map[string]visitor
	cleaned          time.Time
}

// newLimiter [Private]: creates a limiter without visitors.
func newLimiter(perSecond float64, burst int) *limiter {
	return &limiter{perSecond: perSecond, burst: float64(burst), visitors: map[string]visitor{}}
}

// take [Private]: uses one request and returns how many are left, or the time to wait.
func (l *limiter) take(name string, now time.Time) (int, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.cleaned) > time.Minute {
		// A visitor with all requests back is the same as a new one.
		maps.DeleteFunc(l.visitors, func(_ string, v visitor) bool { return l.now(v, now) >= l.burst })
		l.cleaned = now
	}
	left := l.burst
	if v, known := l.visitors[name]; known {
		left = l.now(v, now)
	}
	if left < 1 {
		return 0, time.Duration((1 - left) / l.perSecond * float64(time.Second))
	}
	l.visitors[name] = visitor{left - 1, now}
	return int(left - 1), 0
}

// now [Private]: returns the requests left now.
func (l *limiter) now(v visitor, now time.Time) float64 {
	return min(l.burst, v.left+now.Sub(v.at).Seconds()*l.perSecond)
}

// Cache [Public]: lets browsers and servers between keep a public answer; errors are never kept.
func Cache(browser, shared time.Duration) gin.HandlerFunc {
	value := fmt.Sprintf("public, max-age=%d, s-maxage=%d", int(browser.Seconds()), int(shared.Seconds()))
	return cache(value)
}

// PrivateCache [Public]: lets only the browser of the visitor keep the answer.
func PrivateCache(browser time.Duration) gin.HandlerFunc {
	return cache(fmt.Sprintf("private, max-age=%d", int(browser.Seconds())))
}

// cache [Private]: sets Cache-Control for good answers.
func cache(value string) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Cache-Control", value)
		c.Writer = &cacheWriter{c.Writer}
	}
}

// cacheWriter [Private]: removes the cache time from errors.
type cacheWriter struct{ gin.ResponseWriter }

// WriteHeader [Public]: sets the status.
func (w *cacheWriter) WriteHeader(status int) {
	if status >= 400 {
		w.Header().Set("Cache-Control", "no-store")
	}
	w.ResponseWriter.WriteHeader(status)
}
