// Package guardapi:
//
//	err := guardapi.New(guardapi.Config{Router: r}).Init() // before the other routes
//	r.POST("/contact", guardapi.Limit(5, 5), contact)
//	r.GET("/news", guardapi.Cache(time.Minute, time.Hour), news)
//
// Custom: Config{PerMinute: 600, Key: byUser, Headers: map[string]string{"X-Frame-Options": "DENY"}}
package guardapi

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

// Config [Public]: settings and dependencies.
type Config struct {
	Router    gin.IRouter               // required, set it up before the other routes
	PerMinute int                       // 300 (default) requests of one visitor, < 0 off
	Burst     int                       // 100 (default) requests at once
	Key       func(*gin.Context) string // guardapi.ByIP (default); "" -> no limit for this request
	Headers   map[string]string         // {"X-Frame-Options": "DENY"} changes a header, "" removes it
	HTTPS     bool                      // true -> browsers use only https for a year
}

// Module [Public]: limits requests and sets security headers.
type Module struct{ config Config }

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
	return &Module{config: config}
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
	c.Router.Use(m.headers())
	if c.PerMinute > 0 {
		c.Router.Use(LimitBy(c.Key, c.PerMinute, c.Burst))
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
	l := &limiter{perSecond: float64(perMinute) / 60, burst: float64(burst), visitors: map[string]visitor{}}
	return func(c *gin.Context) {
		name := key(c)
		if name == "" {
			return
		}
		if wait := l.take(name, time.Now()); wait > 0 {
			c.Header("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
			c.Header("Cache-Control", "no-store")
			c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": "too many requests, try again later"})
		}
	}
}

// visitor [Private]: requests left at a time.
type visitor struct {
	left float64
	at   time.Time
}

// limiter [Private]: counts requests.
// shortcut: counts in one process, use a shared store such as Redis for more servers.
type limiter struct {
	mu               sync.Mutex
	perSecond, burst float64
	visitors         map[string]visitor
	cleaned          time.Time
}

// take [Private]: uses one request, or returns the time to wait.
func (l *limiter) take(name string, now time.Time) time.Duration {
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
		return time.Duration((1 - left) / l.perSecond * float64(time.Second))
	}
	l.visitors[name] = visitor{left - 1, now}
	return 0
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
