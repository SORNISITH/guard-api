package guardapi

import (
	"crypto/hmac"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"math/bits"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	humanCookie = "nz_human"
	humanTime   = time.Hour
	humanBits   = 17 // about 130,000 tries: a second on a phone, much work for a robot with 10,000 accounts
)

//go:embed human.html
var humanPage string

// Human [Public]: the browser solves a small task before it opens the page or sends the form; put it on both routes.
func Human(key []byte) gin.HandlerFunc {
	if len(key) < 32 {
		panic("guard-api: Human needs a key of 32 bytes or more")
	}
	uses := newLimiter(1.0/3600, 5) // one task is good for 5 forms
	return func(c *gin.Context) {
		answer, _ := c.Cookie(humanCookie)
		task, ok := solved(key, answer, time.Now())
		reads := c.Request.Method == http.MethodGet || c.Request.Method == http.MethodHead
		if ok && !reads {
			_, wait := uses.take(task, time.Now())
			ok = wait == 0
		}
		if ok {
			return
		}
		c.Header("Cache-Control", "no-store")
		if !reads {
			if strings.Contains(c.GetHeader("Accept"), "application/json") {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "open the page again, then send it"})
				return
			}
			c.Abort()
			c.String(http.StatusForbidden, "Open the page again, then send it.")
			return
		}
		page := strings.NewReplacer("@TASK@", newTask(key, time.Now()), "@BITS@", strconv.Itoa(humanBits)).Replace(humanPage)
		// The page is ours to the last letter, so its own script may run.
		c.Header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'self'")
		c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(page))
		c.Abort()
	}
}

// newTask [Private]: "time.signature", so the server saves nothing.
func newTask(key []byte, now time.Time) string {
	at := strconv.FormatInt(now.Unix(), 10)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("guard-api human " + at))
	return at + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16])
}

// solved [Private]: checks "time.signature.number" and returns the task.
func solved(key []byte, answer string, now time.Time) (string, bool) {
	cut := strings.LastIndexByte(answer, '.')
	if cut < 0 || len(answer) > 100 {
		return "", false
	}
	task := answer[:cut]
	at, _, _ := strings.Cut(task, ".")
	seconds, err := strconv.ParseInt(at, 10, 64)
	if err != nil {
		return "", false
	}
	made := time.Unix(seconds, 0)
	if age := now.Sub(made); age < -time.Minute || age > humanTime || !hmac.Equal([]byte(task), []byte(newTask(key, made))) {
		return "", false
	}
	sum := sha256.Sum256([]byte(answer))
	zeros := 0
	for _, b := range sum {
		zeros += bits.LeadingZeros8(b)
		if b != 0 {
			break
		}
	}
	return task, zeros >= humanBits
}
