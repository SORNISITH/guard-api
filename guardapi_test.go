package guardapi

import (
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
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
	l := newLimiter(1, 2)
	wait := func(name string, at time.Time) time.Duration { _, w := l.take(name, at); return w }
	now := time.Now()
	for i := range 1000 {
		l.take(fmt.Sprint(i), now)
	}
	if wait("a", now) != 0 || wait("a", now) != 0 || wait("a", now) != time.Second || wait("a", now.Add(time.Second)) != 0 {
		t.Error("wrong count")
	}
	l.take("b", now.Add(2*time.Minute))
	if len(l.visitors) != 1 {
		t.Error("old visitors stay in memory:", len(l.visitors))
	}
}

func post(r *gin.Engine, path, kind, body string, headers ...string) *httptest.ResponseRecorder {
	q := httptest.NewRequest("POST", path, strings.NewReader(body))
	q.Header.Set("Content-Type", kind)
	for i := 0; i < len(headers); i += 2 {
		q.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, q)
	return w
}

func TestOtherWebsites(t *testing.T) {
	r := gin.New()
	if New(Config{Router: gin.New(), Origins: []string{"example.com"}}).Init() == nil {
		t.Error("a wrong origin is accepted")
	}
	if err := New(Config{Router: r, Origins: []string{"https://app.example.com"}, MaxBody: 10, Uploads: []string{"/big", "/many/"}}).Init(); err != nil {
		t.Fatal(err)
	}
	read := func(c *gin.Context) {
		if _, err := io.ReadAll(c.Request.Body); err != nil {
			c.Status(400)
		}
	}
	for _, path := range []string{"/", "/big", "/many/:id"} {
		r.POST(path, read)
	}
	for i, x := range []struct {
		status  int
		headers []string
	}{
		{200, nil}, // a webhook or a phone app
		{200, []string{"Sec-Fetch-Site", "same-origin"}},
		{403, []string{"Sec-Fetch-Site", "cross-site", "Origin", "https://evil.example"}},
		{403, []string{"Origin", "https://evil.example"}},
		{200, []string{"Sec-Fetch-Site", "cross-site", "Origin", "https://app.example.com"}},
		{200, []string{"Sec-Fetch-Site", "cross-site", "Origin", "https://appleid.apple.com"}},
	} {
		if w := post(r, "/", "", "x", x.headers...); w.Code != x.status {
			t.Error(i, w.Code)
		}
	}
	long := strings.Repeat("x", 11)
	for path, status := range map[string]int{"/": 413, "/big": 200, "/many/1": 200} {
		if w := post(r, path, "", long); w.Code != status {
			t.Error(path, w.Code)
		}
	}
	q := httptest.NewRequest("POST", "/", io.MultiReader(strings.NewReader(long))) // without a length
	w := httptest.NewRecorder()
	if r.ServeHTTP(w, q); w.Code != 400 {
		t.Error("no length: ", w.Code)
	}
}

func TestBlock(t *testing.T) {
	r, blocked := gin.New(), []string{}
	if err := New(Config{Router: r, BlockAfter: 3, BlockTime: time.Second, OnBlock: func(_ *gin.Context, key string) { blocked = append(blocked, key) }}).Init(); err != nil {
		t.Fatal(err)
	}
	r.GET("/", func(c *gin.Context) {})
	for range 4 {
		if w := get(r, "/.env", "1.1.1.1:1"); w.Code != 404 {
			t.Error(w.Code)
		}
	}
	if w := get(r, "/", "1.1.1.1:1"); w.Code != 429 || w.Header().Get("Retry-After") != "1" {
		t.Error("not blocked: ", w.Code, w.Header())
	}
	if w := get(r, "/", "2.2.2.2:1"); w.Code != 200 {
		t.Error("another visitor is blocked")
	}
	if fmt.Sprint(blocked) != "[1.1.1.1]" {
		t.Error(blocked)
	}
	time.Sleep(1100 * time.Millisecond)
	if w := get(r, "/", "1.1.1.1:1"); w.Code != 200 {
		t.Error("blocked for ever")
	}
}

func TestKeys(t *testing.T) {
	const form, multi = "application/x-www-form-urlencoded", "multipart/form-data; boundary=b"
	r := gin.New()
	got := ""
	r.POST("/", func(c *gin.Context) {
		got = ByField("email")(c)
		if body, _ := io.ReadAll(c.Request.Body); c.ContentType() == "application/json" && len(body) != int(c.Request.ContentLength) {
			t.Error("the handler gets another body: ", len(body))
		}
	})
	for _, x := range [][4]string{
		{"/", "application/json", `{"email":" Ann@Example.com ","password":"x"}`, "email:ann@example.com"},
		{"/", "application/json", `{"email":"other@example.com","Email":"ann@example.com"}`, "email:ann@example.com"},
		{"/", "text/plain", `{"email":"ann@example.com"}`, "email:ann@example.com"},
		{"/", "application/json", `{"x":"` + strings.Repeat("x", 70<<10) + `","email":"ann@example.com"}`, "email:unreadable"},
		{"/", form, "password=x&email=Ann%40example.com", "email:ann@example.com"},
		{"/?email=ann@example.com", form, "", "email:ann@example.com"},
		{"/", multi, "--b\r\nContent-Disposition: form-data; name=\"email\"\r\n\r\nann@example.com\r\n--b--\r\n", "email:ann@example.com"},
		{"/", form, "password=x", "192.0.2.1"},
	} {
		if post(r, x[0], x[1], x[2]); got != x[3] {
			t.Errorf("%.60s: %s", x[2], got)
		}
	}
	r.GET("/me", LimitBy(ByUser(func(c *gin.Context) string { return c.Query("user") }), 1, 2), func(c *gin.Context) {})
	if w := get(r, "/me?user=ann", "1.1.1.1:1"); w.Header().Get("X-RateLimit-Limit") != "2" || w.Header().Get("X-RateLimit-Remaining") != "1" {
		t.Error(w.Header())
	}
	get(r, "/me?user=ann", "2.2.2.2:1")
	if get(r, "/me?user=ann", "3.3.3.3:1").Code != 429 || get(r, "/me?user=bob", "3.3.3.3:1").Code != 200 {
		t.Error("the user is not counted on every device")
	}
}

func TestScripts(t *testing.T) {
	gin.SetMode(gin.TestMode)
	policy := func(scripts ...string) (string, error) {
		r := gin.New()
		err := New(Config{Router: r, Scripts: scripts}).Init()
		return get(r, "/", "1.1.1.1:1").Header().Get("Content-Security-Policy"), err
	}
	if got, err := policy(); err != nil || strings.Contains(got, "script-src") {
		t.Error("scripts are closed without Scripts: ", got, err)
	}
	if got, err := policy("'self'", "https://example.com"); err != nil || !strings.HasSuffix(got, "frame-ancestors 'self'; script-src 'self' https://example.com") {
		t.Error(got, err)
	}
	for _, wrong := range []string{"", "self", "*", "http://example.com", "'self'; default-src *", "https://a.example.com https://b.example.com"} {
		if _, err := policy(wrong); err == nil {
			t.Errorf("accepted %q", wrong)
		}
	}
}
