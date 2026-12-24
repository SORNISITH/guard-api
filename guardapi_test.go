package guardapi

import (
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func get(r *gin.Engine, path, ip string) *httptest.ResponseRecorder {
	q := httptest.NewRequest("GET", path, nil)
	q.RemoteAddr = ip
	w := httptest.NewRecorder()
	r.ServeHTTP(w, q)
	return w
}

func TestGuard(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	if err := New(Config{Router: r, PerMinute: 1, Burst: 3, Headers: map[string]string{"X-Frame-Options": "DENY", "Permissions-Policy": ""}}).Init(); err != nil {
		t.Fatal(err)
	}
	r.GET("/", Cache(time.Minute, time.Hour), func(c *gin.Context) { c.String(200, "ok") })
	r.GET("/bad", Cache(time.Minute, time.Hour), func(c *gin.Context) { c.JSON(500, nil) })
	w := get(r, "/", "1.1.1.1:1")
	if h := w.Header(); h.Get("X-Frame-Options") != "DENY" || h.Get("Permissions-Policy") != "" || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Cache-Control") != "public, max-age=60, s-maxage=3600" {
		t.Error(h)
	}
	if w := get(r, "/bad", "1.1.1.1:1"); w.Header().Get("Cache-Control") != "no-store" {
		t.Error("an error is cached")
	}
	get(r, "/", "1.1.1.1:2")
	if w := get(r, "/", "1.1.1.1:3"); w.Code != 429 || w.Header().Get("Retry-After") != "60" {
		t.Error(w.Code, w.Header())
	}
	if w := get(r, "/", "2.2.2.2:1"); w.Code != 200 {
		t.Error("another visitor is limited")
	}
	for i := range 4 {
		if w := get(r, "/", fmt.Sprintf("[2001:db8:0:1::%d]:1", i+1)); (w.Code == 429) != (i == 3) {
			t.Error("IPv6", i, w.Code)
		}
	}
}

func TestLimiterForgets(t *testing.T) {
	l := &limiter{perSecond: 1, burst: 2, visitors: map[string]visitor{}}
	now := time.Now()
	for i := range 1000 {
		l.take(fmt.Sprint(i), now)
	}
	if l.take("a", now) != 0 || l.take("a", now) != 0 || l.take("a", now) != time.Second || l.take("a", now.Add(time.Second)) != 0 {
		t.Error("wrong count")
	}
	l.take("b", now.Add(2*time.Minute))
	if len(l.visitors) != 1 {
		t.Error("old visitors stay in memory:", len(l.visitors))
	}
}
