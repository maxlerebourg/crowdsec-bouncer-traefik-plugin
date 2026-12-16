# simpleredis
Minimal go redis with only `get`, `mget`, `set`, `setnx`, `incr` and `delete` operation.  
It supports password authentication with redis.
With **NO** external dependencies.

Connections are pooled: a command reuses an already authenticated connection when
one is idle, so `AUTH` and `SELECT` are paid once per connection instead of once
per command. A `SimpleRedis` is safe for concurrent use, and its copies share
the same pool.

## Example
```go
import simpleredis "github.com/maxlerebourg/simpleredis"

var redis simpleredis.SimpleRedis

redis.Init("redis:6379", "", "") // redisHost, redisPass, redisDatabase

err := redis.Set("test", []byte("whatever"), 60) // Set key "test" with "whatever" for 60 seconds
if err != nil {
  ...
}
val, err := redis.Get("test") // get key test
if err != nil {
  // err could be only redis:unreachable, redis:miss or redis:timeout available in simpleredis.RedisUnreachable
  ...
}
won, err := redis.SetNX("lease", []byte("node-1"), 10) // set "lease" for 10 seconds only if it does not exist
if err != nil {
  ...
}
version, err := redis.Incr("version") // increment "version", from 0 when missing, and return the new value
if err != nil {
  ...
}
err = redis.Del("test")
if err != nil {
  ...
}
```

## Author
Max Lerebourg @ [Primadviz.com](https://primadviz.com)
Mathieu Hanotaux
