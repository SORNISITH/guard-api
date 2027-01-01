package guardapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
)

// count [Private]: Full is the time when all requests of a visitor are back.
type count struct {
	Name string `db:"name,key,size=64"`
	Full int64  `db:"full_at,index"`
}

// Shared [Public]: like LimitBy, but counts on all servers together in Config.DB; for few important routes such as login.
func (m *Module) Shared(name string, key func(*gin.Context) string, perMinute, burst int) gin.HandlerFunc {
	if m.config.DB == nil || name == "" || perMinute < 1 || perMinute > 60_000 || burst < 1 {
		panic(fmt.Sprintf("guard-api: Shared needs DB, a name and a limit, got %q %d, %d", name, perMinute, burst))
	}
	each := int64(60_000 / perMinute) // milliseconds for one request
	return func(c *gin.Context) {
		value := key(c)
		if value == "" {
			return
		}
		wait, err := m.take(c.Request.Context(), hidden(name, value), each, int64(burst), time.Now().UnixMilli())
		if err != nil {
			slog.Error("guard-api: shared limit", "error", err)
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "try again later"})
			return
		}
		if wait > 0 {
			tooMany(c, wait)
		}
	}
}

// hidden [Private]: the name of a counter, without an address or email in the table.
func hidden(name, value string) string {
	sum := sha256.Sum256([]byte(name + "\x00" + value))
	return hex.EncodeToString(sum[:])
}

// patience: a slow database must not stop every page.
const patience = 2 * time.Second

// together [Private]: the limit of all pages on all servers; without the database each server counts alone.
func (m *Module) together() gin.HandlerFunc {
	c := m.config
	own, each := newLimiter(float64(c.PerMinute)/60, c.Burst), int64(60_000/c.PerMinute)
	return func(g *gin.Context) {
		key := c.Key(g)
		if key == "" {
			return
		}
		ctx, cancel := context.WithTimeout(g.Request.Context(), patience)
		defer cancel()
		now := time.Now()
		wait, err := m.take(ctx, hidden("all", key), each, int64(c.Burst), now.UnixMilli())
		if err != nil {
			if g.Request.Context().Err() == nil {
				slog.Error("guard-api: shared limit, this server counts alone", "error", err)
			}
			_, wait = own.take(key, now)
		}
		if wait > 0 {
			tooMany(g, wait)
		}
	}
}

// sharedLeft [Private]: like left, for a visitor that any server has blocked.
func (b *blocker) sharedLeft(key string, now time.Time) time.Duration {
	ctx, cancel := context.WithTimeout(context.Background(), patience)
	defer cancel()
	rows, err := b.shared.counts.Find(ctx, "WHERE name = ?", hidden("blocked", key))
	if err != nil {
		slog.Error("guard-api: shared block, this server counts alone", "error", err)
		return b.left(key, now)
	}
	if len(rows) == 0 {
		return 0
	}
	return time.UnixMilli(rows[0].Full).Sub(now)
}

// sharedAdd [Private]: like add, counts the bad requests of all servers; also when the visitor did not wait for the answer.
func (b *blocker) sharedAdd(key string, now time.Time) bool {
	ctx, cancel := context.WithTimeout(context.Background(), patience)
	defer cancel()
	each := max(1, b.config.BlockTime.Milliseconds()/int64(b.config.BlockAfter))
	wait, err := b.shared.take(ctx, hidden("bad", key), each, int64(b.config.BlockAfter), now.UnixMilli())
	if err != nil {
		slog.Error("guard-api: shared block, this server counts alone", "error", err)
		return b.add(key, now)
	}
	if wait == 0 {
		return false
	}
	name, until := hidden("blocked", key), now.Add(b.config.BlockTime).UnixMilli()
	n, err := b.shared.counts.Exec(ctx, "UPDATE {t} SET full_at = ? WHERE name = ? AND full_at <= ?", until, name, now.UnixMilli())
	if err == nil && n == 0 {
		err = b.shared.counts.Insert(ctx, count{name, until})
	}
	if err != nil && b.sharedLeft(key, now) <= 0 { // else another server has just blocked it
		slog.Error("guard-api: visitor not blocked", "error", err)
	}
	return err == nil
}

// take [Private]: uses one request in one statement, so two servers never count wrong.
func (m *Module) take(ctx context.Context, name string, each, burst, now int64) (time.Duration, error) {
	if rand.IntN(100) == 0 {
		if _, err := m.counts.Exec(ctx, "DELETE FROM {t} WHERE full_at < ?", now-60_000); err != nil {
			return 0, err
		}
	}
	for try := 0; ctx.Err() == nil; try++ {
		n, err := m.counts.Exec(ctx, "UPDATE {t} SET full_at = CASE WHEN full_at < ? THEN ? ELSE full_at + ? END WHERE name = ? AND full_at <= ?", now, now+each, each, name, now+(burst-1)*each)
		if err != nil || n == 1 {
			return 0, err
		}
		rows, err := m.counts.Find(ctx, "WHERE name = ?", name)
		if err != nil {
			return 0, err
		}
		if len(rows) == 1 {
			if wait := rows[0].Full - now - (burst-1)*each; wait > 0 {
				return time.Duration(wait) * time.Millisecond, nil
			}
			continue // another server has just inserted it
		}
		if err = m.counts.Insert(ctx, count{name, now + each}); err == nil || try > 10 {
			return 0, err
		}
	}
	return 0, ctx.Err()
}
