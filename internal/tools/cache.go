package tools

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sync"
)

// Cache is an in-process result cache for read-only tools. Entries are keyed
// by tool name + canonical arguments, scoped to a single audit session (the
// repository is immutable during an audit).
type Cache struct {
	mu        sync.Mutex
	enabled   bool
	max       int
	entries   map[string][]byte
	order     []string
	hits      int
	misses    int
	evictions int
}

// NewCache creates a result cache. max <= 0 defaults to 2048 entries.
func NewCache(enabled bool, max int) *Cache {
	if max <= 0 {
		max = 2048
	}
	return &Cache{enabled: enabled, max: max, entries: map[string][]byte{}}
}

// Get returns a cached JSON result.
func (c *Cache) Get(key string) ([]byte, bool) {
	if c == nil || !c.enabled {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	data, ok := c.entries[key]
	if ok {
		c.hits++
	} else {
		c.misses++
	}
	return data, ok
}

// Put stores a JSON result, evicting the oldest entry when full.
func (c *Cache) Put(key string, data []byte) {
	if c == nil || !c.enabled {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.entries[key]; exists {
		c.entries[key] = data
		return
	}
	for len(c.order) >= c.max {
		oldest := c.order[0]
		c.order = c.order[1:]
		delete(c.entries, oldest)
		c.evictions++
	}
	c.entries[key] = append([]byte(nil), data...)
	c.order = append(c.order, key)
}

// Stats reports cache counters.
func (c *Cache) Stats() map[string]any {
	if c == nil {
		return map[string]any{"enabled": false}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return map[string]any{
		"enabled":   c.enabled,
		"size":      len(c.entries),
		"max":       c.max,
		"hits":      c.hits,
		"misses":    c.misses,
		"evictions": c.evictions,
	}
}

// Hits returns the number of cache hits.
func (c *Cache) Hits() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits
}

// CacheKey builds a canonical cache key from a tool name and JSON arguments.
// JSON objects are re-marshaled so key order differences do not split entries.
func CacheKey(tool string, args json.RawMessage) string {
	var v any
	if err := json.Unmarshal(args, &v); err != nil {
		return tool + "|" + string(args)
	}
	canonical, err := json.Marshal(v)
	if err != nil {
		canonical = args
	}
	sum := sha256.Sum256(canonical)
	return tool + "|" + hex.EncodeToString(sum[:16])
}
