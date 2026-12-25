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
		sum := sha256.Sum256([]byte(name + "\x00" + value)) // no address or email in the table
		wait, err := m.take(c.Request.Context(), hex.EncodeToString(sum[:]), each, int64(burst), time.Now().UnixMilli())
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
