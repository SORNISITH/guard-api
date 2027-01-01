package guardapi

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

// blocker [Private]: keeps visitors out after too many bad requests.
type blocker struct {
	config Config
	shared *Module // with Config.Shared: the counters of all servers
	bad    *limiter
	mu     sync.Mutex
	until  map[string]time.Time
}

// newBlocker [Private]: allows BlockAfter bad requests in BlockTime.
func newBlocker(c Config) *blocker {
	return &blocker{config: c, bad: newLimiter(float64(c.BlockAfter)/c.BlockTime.Seconds(), c.BlockAfter), until: map[string]time.Time{}}
}

// left [Private]: returns the time until the visitor can come back.
func (b *blocker) left(key string, now time.Time) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.until[key].Sub(now)
}

// add [Private]: counts a bad request and tells if the visitor is blocked now.
func (b *blocker) add(key string, now time.Time) bool {
	if _, wait := b.bad.take(key, now); wait == 0 {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.until[key].After(now) {
		return false // another request has just blocked it
	}
	maps.DeleteFunc(b.until, func(_ string, end time.Time) bool { return end.Before(now) })
	b.until[key] = now.Add(b.config.BlockTime)
	return true
}

// handle [Private]: refuses blocked visitors and looks at the status of each answer.
func (b *blocker) handle(c *gin.Context) {
	key := b.config.Key(c)
	if key == "" {
		return
	}
	left, add := b.left, b.add
	if b.shared != nil {
		left, add = b.sharedLeft, b.sharedAdd
	}
	if wait := left(key, time.Now()); wait > 0 {
		tooMany(c, wait)
		return
	}
	c.Next()
	switch c.Writer.Status() {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusTooManyRequests:
		if add(key, time.Now()) && b.config.OnBlock != nil {
			b.config.OnBlock(c, key)
		}
	}
}

// sameSite [Private]: refuses forms and requests that another website sends with the cookies of the visitor.
func sameSite(origins []string) (gin.HandlerFunc, error) {
	protection := http.NewCrossOriginProtection()
	// The sign-in of Apple comes back as a form.
	for _, origin := range append([]string{"https://appleid.apple.com"}, origins...) {
		if err := protection.AddTrustedOrigin(origin); err != nil {
			return nil, err
		}
	}
	return func(c *gin.Context) {
		if protection.Check(c.Request) != nil {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "this request came from another website"})
		}
	}, nil
}

// maxBody [Private]: refuses a request that is too big.
func maxBody(size int64, uploads []string) gin.HandlerFunc {
	return func(c *gin.Context) {
		for _, path := range uploads {
			if c.FullPath() == path || strings.HasSuffix(path, "/") && strings.HasPrefix(c.FullPath(), path) {
				return
			}
		}
		if c.Request.ContentLength > size {
			c.AbortWithStatusJSON(http.StatusRequestEntityTooLarge, gin.H{"error": "the request is too big, " + strconv.FormatInt(size>>10, 10) + " KB at most"})
			return
		}
		if c.Request.Body != nil {
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, size)
		}
	}
}

// ByUser [Public]: counts a signed-in user on every device, others by address.
func ByUser(id func(*gin.Context) string) func(*gin.Context) string {
	return func(c *gin.Context) string {
		if user := id(c); user != "" {
			return "user:" + user
		}
		return ByIP(c)
	}
}

// ByField [Public]: counts the value of a form or JSON field, such as "email"; without it by address.
func ByField(name string) func(*gin.Context) string {
	const most = 64 << 10
	// The same type as in a handler, so both read the same value from strange JSON.
	field := reflect.StructOf([]reflect.StructField{{Name: "Value", Type: reflect.TypeFor[string](), Tag: reflect.StructTag(`json:` + strconv.Quote(name))}})
	return func(c *gin.Context) string {
		value := ""
		if body := c.Request.Body; body != nil {
			start, _ := io.ReadAll(io.LimitReader(body, most))
			c.Request.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(start), body), body}
			if text := bytes.TrimSpace(start); len(text) > 0 && text[0] == '{' {
				into := reflect.New(field)
				if json.NewDecoder(bytes.NewReader(text)).Decode(into.Interface()) != nil {
					return name + ":unreadable" // one limit for all of them
				}
				value = into.Elem().Field(0).String()
			} else {
				value = c.Request.FormValue(name)
			}
		}
		if value = strings.ToLower(strings.TrimSpace(value)); value == "" {
			return ByIP(c)
		}
		return name + ":" + value[:min(len(value), 320)]
	}
}
