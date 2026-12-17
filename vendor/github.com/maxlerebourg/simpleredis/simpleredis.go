// Package simpleredis implements utility routines for interacting.
// It supports currently the following operations: GET, SET, SET NX, DELETE,
// and support timetoleave for keys.
package simpleredis

import (
	"bufio"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Error strings for redis.
const (
	RedisUnreachable = "redis:unreachable"
	RedisMiss        = "redis:miss"
	RedisTimeout     = "redis:timeout"
	RedisNoAuth      = "redis:noauth"
	RedisIssue       = "redis:issue?"
)

const (
	maxIdleConns = 8
	idleTimeout  = 30 * time.Second
	dialTimeout  = 2 * time.Second
	ioTimeout    = 1 * time.Second
)

var (
	errUnreachable = errors.New(RedisUnreachable)
	errMiss        = errors.New(RedisMiss)
	errTimeout     = errors.New(RedisTimeout)
	errNoAuth      = errors.New(RedisNoAuth)
	errIssue       = errors.New(RedisIssue)
)

// A SimpleRedis is used to communicate with redis.
type SimpleRedis struct {
	host     string
	pass     string
	database string
	pool     *pool
}

type pool struct {
	mu   sync.Mutex
	idle []*pooledConn
}

type pooledConn struct {
	netConn  net.Conn
	reader   *bufio.Reader
	lastUsed time.Time
}

// Init sets the redisHost used to connect to redis.
func (sr *SimpleRedis) Init(host, pass, database string) {
	sr.host = host
	sr.pass = pass
	sr.database = database
	sr.pool = &pool{}
}

// Get fetches the value for key name in redis.
func (sr *SimpleRedis) Get(name string) ([]byte, error) {
	return sr.exec("GET", name)
}

// Set updates the value for key name in redis with value data for duration.
func (sr *SimpleRedis) Set(name string, data []byte, duration int64) error {
	_, err := sr.exec("SET", name, string(data), "EX", strconv.FormatInt(duration, 10))
	return err
}

// SetNX sets key name to data for duration only when the key does not exist yet,
// and reports whether it did. It is atomic, so callers can use it as a lease.
func (sr *SimpleRedis) SetNX(name string, data []byte, duration int64) (bool, error) {
	_, err := sr.exec("SET", name, string(data), "NX", "EX", strconv.FormatInt(duration, 10))
	if err == errMiss {
		return false, nil
	}
	return err == nil, err
}

// Del removes the key name in redis.
func (sr *SimpleRedis) Del(name string) error {
	_, err := sr.exec("DEL", name)
	return err
}

func (sr *SimpleRedis) exec(args ...string) ([]byte, error) {
	conn, reused, err := sr.borrow()
	if err != nil {
		return nil, err
	}
	value, err := conn.do(args...)
	sr.release(conn, err)
	if reused && err == errUnreachable { // redis closed this idle connection: retry once on a new one
		if conn, err = sr.dial(); err != nil {
			return nil, err
		}
		value, err = conn.do(args...)
		sr.release(conn, err)
	}
	return value, err
}

func (sr *SimpleRedis) borrow() (*pooledConn, bool, error) {
	if sr.pool == nil {
		return nil, false, errUnreachable
	}
	for {
		conn := sr.pool.take()
		if conn == nil {
			conn, err := sr.dial()
			return conn, false, err
		}
		if time.Since(conn.lastUsed) < idleTimeout {
			return conn, true, nil
		}
		conn.close()
	}
}

func (sr *SimpleRedis) release(conn *pooledConn, err error) {
	conn.lastUsed = time.Now()
	if err == errUnreachable || err == errTimeout || err == errIssue || !sr.pool.put(conn) { // a broken stream or a full pool
		conn.close()
	}
}

// take pops the most recently used idle connection, nil when there is none.
func (p *pool) take() *pooledConn {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := len(p.idle)
	if n == 0 {
		return nil
	}
	conn := p.idle[n-1]
	p.idle = p.idle[:n-1]
	return conn
}

// put keeps conn for reuse, and reports false when the pool is full.
func (p *pool) put(conn *pooledConn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.idle) >= maxIdleConns {
		return false
	}
	p.idle = append(p.idle, conn)
	return true
}

func (sr *SimpleRedis) dial() (*pooledConn, error) {
	netConn, err := net.DialTimeout("tcp", sr.host, dialTimeout)
	if err != nil {
		return nil, errUnreachable
	}
	conn := &pooledConn{netConn: netConn, reader: bufio.NewReader(netConn)}
	if sr.pass != "" {
		_, err = conn.do("AUTH", sr.pass)
	}
	if err == nil && sr.database != "" {
		_, err = conn.do("SELECT", sr.database)
	}
	if err != nil {
		conn.close()
		return nil, err
	}
	return conn, nil
}

func (c *pooledConn) close() {
	_ = c.netConn.Close()
}

func (c *pooledConn) do(args ...string) ([]byte, error) {
	if err := c.netConn.SetDeadline(time.Now().Add(ioTimeout)); err != nil {
		return nil, errUnreachable
	}
	command := []byte("*" + strconv.Itoa(len(args)) + "\r\n")
	for _, arg := range args {
		command = append(command, "$"+strconv.Itoa(len(arg))+"\r\n"+arg+"\r\n"...)
	}
	if _, err := c.netConn.Write(command); err != nil {
		return nil, ioError(err)
	}
	return readReply(c.reader)
}

func readReply(reader *bufio.Reader) ([]byte, error) {
	line, err := reader.ReadBytes('\n')
	if err != nil {
		return nil, ioError(err)
	}
	if len(line) < 3 || line[len(line)-2] != '\r' {
		return nil, errIssue
	}
	text := line[1 : len(line)-2]
	switch line[0] {
	case '+', ':':
		return text, nil
	case '-':
		return nil, replyError(string(text))
	case '$':
		length, err := strconv.Atoi(string(text))
		if err != nil {
			return nil, errIssue
		}
		if length < 0 {
			return nil, errMiss
		}
		data := make([]byte, length+2)
		if _, err = io.ReadFull(reader, data); err != nil {
			return nil, ioError(err)
		}
		return data[:length], nil
	}
	return nil, errIssue
}

func replyError(text string) error {
	for _, prefix := range []string{"NOAUTH", "WRONGPASS", "NOPERM", "ERR AUTH", "ERR Client sent AUTH"} {
		if strings.HasPrefix(text, prefix) {
			return errNoAuth
		}
	}
	return errors.New(text)
}

func ioError(err error) error {
	if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		return errTimeout
	}
	return errUnreachable
}
