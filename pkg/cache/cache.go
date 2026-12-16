// Package cache implements utility routines for manipulating cache.
// It supports currently local file and redis cache.
package cache

import (
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"sync/atomic"

	ttl_map "github.com/leprosus/golang-ttl-map"
	simpleredis "github.com/maxlerebourg/simpleredis"
)

const (
	// BannedValue Banned string.
	BannedValue = "t"
	// NoBannedValue No banned string.
	NoBannedValue = "f"
	// CaptchaValue Need captcha string.
	CaptchaValue = "c"
	// CaptchaDoneValue Captcha done string.
	CaptchaDoneValue = "d"
	// CacheMiss error string when cache is miss.
	CacheMiss = "cache:miss"
	// CacheUnreachable error string when cache is unreachable.
	CacheUnreachable = "cache:unreachable"
)

//nolint:gochecknoglobals
var cache = ttl_map.New()

type localCache struct{}

func (localCache) get(key string) (string, error) {
	value, isCached := cache.Get(key)
	valueString, isValid := value.(string)
	if isCached && isValid && len(valueString) > 0 {
		return valueString, nil
	}
	return "", errors.New(CacheMiss)
}

func (localCache) set(key, value string, duration int64) {
	cache.Set(key, value, duration)
}

func (localCache) delete(key string) {
	cache.Del(key)
}

// maxLoggedValue keeps large values, such as the range snapshot, out of debug logs.
const maxLoggedValue = 64

//nolint:gochecknoglobals
var localAtomic sync.Mutex

func (lc localCache) setNX(key, value string, duration int64) (bool, error) {
	localAtomic.Lock()
	defer localAtomic.Unlock()
	if _, err := lc.get(key); err == nil {
		return false, nil
	}
	cache.Set(key, value, duration)
	return true, nil
}

func (lc localCache) incr(key string) (int64, error) {
	localAtomic.Lock()
	defer localAtomic.Unlock()
	current, _ := lc.get(key)
	n, _ := strconv.ParseInt(current, 10, 64)
	n++
	cache.Set(key, strconv.FormatInt(n, 10), 10*365*24*3600)
	return n, nil
}

type redisCache struct {
	log     *slog.Logger
	writer  *simpleredis.SimpleRedis
	readers []*simpleredis.SimpleRedis
	counter atomic.Uint64
}

func (rc *redisCache) nextReader() *simpleredis.SimpleRedis {
	n := len(rc.readers)
	if n == 0 {
		return rc.writer
	}
	idx := rc.counter.Add(1) % uint64(n)
	return rc.readers[idx]
}

func (rc *redisCache) get(key string) (string, error) {
	return readRedis(rc.nextReader(), key)
}

func readRedis(client *simpleredis.SimpleRedis, key string) (string, error) {
	value, err := client.Get(key)
	if err != nil {
		switch err.Error() {
		case simpleredis.RedisMiss:
			return "", errors.New(CacheMiss)
		case simpleredis.RedisUnreachable:
			return "", errors.New(CacheUnreachable)
		default:
			return "", err
		}
	}
	valueString := string(value)
	if len(valueString) > 0 {
		return valueString, nil
	}
	return "", errors.New(CacheMiss)
}

func (rc *redisCache) set(key, value string, duration int64) {
	if err := rc.writer.Set(key, []byte(value), duration); err != nil {
		rc.log.Error("cache:setDecisionRedisCache" + err.Error())
	}
}

// setNX and incr go to the writer: they must see the latest value.
func (rc *redisCache) setNX(key, value string, duration int64) (bool, error) {
	return rc.writer.SetNX(key, []byte(value), duration)
}

func (rc *redisCache) incr(key string) (int64, error) {
	return rc.writer.Incr(key)
}

func (rc *redisCache) delete(key string) {
	if err := rc.writer.Del(key); err != nil {
		rc.log.Error("cache:deleteDecisionRedisCache " + err.Error())
	}
}

type cacheInterface interface {
	set(key, value string, duration int64)
	get(key string) (string, error)
	delete(key string)
	setNX(key, value string, duration int64) (bool, error)
	incr(key string) (int64, error)
}

// Client Cache client.
type Client struct {
	cache cacheInterface
	log   *slog.Logger
}

// New Initialize cache client.
func (c *Client) New(log *slog.Logger, isRedis bool, writeHost string, readHosts []string, pass, database string) {
	c.log = log
	if isRedis {
		rc := &redisCache{log: log, writer: &simpleredis.SimpleRedis{}}
		rc.writer.Init(writeHost, pass, database)
		for _, h := range readHosts {
			r := &simpleredis.SimpleRedis{}
			r.Init(h, pass, database)
			rc.readers = append(rc.readers, r)
		}
		c.cache = rc
	} else {
		c.cache = &localCache{}
	}
	c.log.Debug(fmt.Sprintf("cache:New initialized isRedis:%v writeHost:%v readHosts:%v", isRedis, writeHost, readHosts))
}

// Delete delete decision in cache.
func (c *Client) Delete(key string) {
	c.log.Debug(fmt.Sprintf("cache:Delete key:%v", key))
	c.cache.delete(key)
}

// Get check in the cache if the IP has the banned / not banned value.
// Otherwise return with an error to add the IP in cache if we are on.
func (c *Client) Get(key string) (string, error) {
	c.log.Debug(fmt.Sprintf("cache:Get key:%v", key))
	return c.cache.get(key)
}

// Set update the cache with the IP as key and the value banned / not banned.
func (c *Client) Set(key string, value string, duration int64) {
	logged := value
	if len(logged) > maxLoggedValue {
		logged = fmt.Sprintf("<%d bytes>", len(value))
	}
	c.log.Debug(fmt.Sprintf("cache:Set key:%v value:%v duration:%vs", key, logged, duration))
	c.cache.set(key, value, duration)
}

// SetNX sets key only when it does not exist yet, and reports whether it did.
func (c *Client) SetNX(key, value string, duration int64) (bool, error) {
	return c.cache.setNX(key, value, duration)
}

// Incr increments the integer stored at key and returns the new value.
func (c *Client) Incr(key string) (int64, error) {
	return c.cache.incr(key)
}

// GetFromWriter reads key from the primary, for values a replica may serve stale.
func (c *Client) GetFromWriter(key string) (string, error) {
	if rc, ok := c.cache.(*redisCache); ok {
		return readRedis(rc.writer, key)
	}
	return c.cache.get(key)
}
