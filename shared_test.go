package guardapi

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dbconnector "github.com/SORNISITH/db-connector"
	"github.com/gin-gonic/gin"
)

func TestShared(t *testing.T) {
	eachDatabase(t, func(t *testing.T, db *sql.DB, dialect, table string) {
		config := func() Config { return Config{Router: gin.New(), DB: db, Dialect: dialect, Table: table} }
		one, two := New(config()), New(config())
		if err := errors.Join(one.Init(), two.Init()); err != nil {
			t.Fatal(err)
		}
		var passed atomic.Int64
		var all sync.WaitGroup
		for i := range 20 {
			all.Go(func() {
				wait, err := []*Module{one, two}[i%2].take(t.Context(), "ann", 1000, 5, 1_000_000)
				if err != nil {
					t.Error(err)
				} else if wait == 0 {
					passed.Add(1)
				} else if wait != time.Second {
					t.Error(wait)
				}
			})
		}
		all.Wait()
		if passed.Load() != 5 {
			t.Error("two servers let ", passed.Load(), " pass, want 5")
		}
		if wait, err := one.take(t.Context(), "ann", 1000, 5, 1_001_000); wait != 0 || err != nil {
			t.Error("no request came back: ", wait, err)
		}
		r := gin.New()
		r.POST("/login", one.Shared("login", ByIP, 1, 1), func(c *gin.Context) { c.Status(204) })
		if a, b := post(r, "/login", "", "").Code, post(r, "/login", "", "").Code; a != 204 || b != 429 {
			t.Error(a, b)
		}
	})
}

func TestHuman(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	r := gin.New()
	r.Any("/join", Human(key), func(c *gin.Context) { c.String(200, "welcome") })
	ask := func(method, cookie string) *httptest.ResponseRecorder {
		q := httptest.NewRequest(method, "/join", nil)
		q.Header.Set("Cookie", humanCookie+"="+cookie)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, q)
		return w
	}
	if w := ask("GET", ""); !strings.Contains(w.Body.String(), "not a robot") || strings.Contains(w.Body.String(), "@TASK@") {
		t.Fatal(w.Body)
	}
	solve := func(task string) string {
		for n := 0; ; n++ {
			if _, ok := solved(key, task+"."+strconv.Itoa(n), time.Now()); ok {
				return task + "." + strconv.Itoa(n)
			}
		}
	}
	answer := solve(newTask(key, time.Now()))
	if w := ask("GET", answer); w.Body.String() != "welcome" {
		t.Error(w.Body)
	}
	for i := range 6 {
		if w := ask("POST", answer); (w.Code == 200) != (i < 5) {
			t.Error(i, w.Code)
		}
	}
	old := newTask(key, time.Now().Add(-2*time.Hour))
	for _, wrong := range []string{"", "1", answer + "0", "x" + answer, old + ".1", newTask([]byte("other"), time.Now()) + ".1"} {
		if w := ask("POST", wrong); w.Code != 403 {
			t.Errorf("%q: %d", wrong, w.Code)
		}
	}
}

func eachDatabase(t *testing.T, test func(t *testing.T, db *sql.DB, dialect, table string)) {
	for name, dsn := range map[string]string{
		"sqlite":   filepath.Join(t.TempDir(), "test.db"),
		"postgres": env("DB_TEST_POSTGRES_DSN", "postgres://nzshare:nzshare@127.0.0.1:5432/nzshare?sslmode=disable"),
		"mysql":    env("DB_TEST_MYSQL_DSN", "nzshare:nzshare@tcp(127.0.0.1:3306)/nzshare?parseTime=true"),
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			db, err := dbconnector.Open(ctx, dbconnector.Config{Dialect: dbconnector.Dialect(name), DSN: dsn})
			if err != nil {
				if name == "sqlite" {
					t.Fatal(err)
				}
				t.Skip("no server: ", err)
			}
			table := fmt.Sprintf("nz_test_%d", time.Now().UnixNano()%1e10)
			t.Cleanup(func() {
				if _, err := db.DB.Exec("DROP TABLE IF EXISTS " + table); err != nil {
					t.Error(err)
				}
				db.Close()
			})
			test(t, db.DB, name, table)
		})
	}
}

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
