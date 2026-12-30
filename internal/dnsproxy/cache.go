package dnsproxy

import (
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	cacheSize = 4096
	maxTTL    = 3600
)

type cached struct {
	msg     *dns.Msg
	stored  time.Time
	expires time.Time
}

type cache struct {
	mu sync.Mutex
	m  map[string]cached
}

func newCache() *cache { return &cache{m: map[string]cached{}} }

// lifetime — минимальный TTL ответа; для отрицательных ответов берётся SOA.
func lifetime(m *dns.Msg) uint32 {
	ttl := uint32(maxTTL)
	n := 0
	for _, rr := range m.Answer {
		ttl = min(ttl, rr.Header().Ttl)
		n++
	}
	if n > 0 {
		return ttl
	}
	for _, rr := range m.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			return min(ttl, soa.Hdr.Ttl, soa.Minttl)
		}
	}
	return 0
}

func (c *cache) get(key string, now time.Time) *dns.Msg {
	c.mu.Lock()
	e, ok := c.m[key]
	if ok && !now.Before(e.expires) {
		delete(c.m, key)
		ok = false
	}
	c.mu.Unlock()
	if !ok {
		return nil
	}
	m := e.msg.Copy()
	age := uint32(now.Sub(e.stored) / time.Second)
	for _, s := range [][]dns.RR{m.Answer, m.Ns} {
		for _, rr := range s {
			h := rr.Header()
			h.Ttl -= min(h.Ttl, age)
		}
	}
	return m
}

func (c *cache) put(key string, m *dns.Msg, now time.Time) {
	ttl := lifetime(m)
	if ttl == 0 || (m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= cacheSize {
		for k, e := range c.m {
			if !now.Before(e.expires) {
				delete(c.m, k)
			}
		}
		for k := range c.m {
			if len(c.m) < cacheSize {
				break
			}
			delete(c.m, k)
		}
	}
	c.m[key] = cached{m.Copy(), now, now.Add(time.Duration(ttl) * time.Second)}
}

func (c *cache) clear() {
	c.mu.Lock()
	clear(c.m)
	c.mu.Unlock()
}
