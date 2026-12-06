package guard

import (
	"container/list"
	"net/netip"
	"sync"
	"time"
)

// Call take under the owning limiter's lock. A rejected request consumes no tokens.
type bucket struct {
	tokens float64
	last   time.Time
}

func (b *bucket) take(now time.Time, rate float64, burst, cost int) bool {
	if b.last.IsZero() {
		b.tokens = float64(burst)
	} else if now.After(b.last) {
		b.tokens = min(float64(burst), b.tokens+now.Sub(b.last).Seconds()*rate)
	}
	b.last = now
	if b.tokens < float64(cost) {
		return false
	}
	b.tokens -= float64(cost)
	return true
}

type client struct {
	key    netip.Addr
	budget bucket
	long   bucket
}
type limiter struct {
	mu    sync.Mutex
	site  bucket
	peers map[netip.Addr]*list.Element
	order list.List
}
type decision int

const (
	allow decision = iota
	siteBusy
	clientBusy
	longBusy
	tableFull
)

func (l *limiter) admit(s *Site, ip netip.Addr, cost int) decision {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()

	// Share a budget across IPv6 addresses within a /64.
	if ip.Is6() {
		ip = netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	entry := l.peers[ip]
	if entry == nil {
		if len(l.peers) >= s.Clients {
			oldest := l.order.Back()
			prev := oldest.Value.(*client)
			// Reclaim only after enough idle time for a full refill.
			idle := now.Sub(prev.budget.last).Seconds()
			if idle*float64(s.PeerRate) < float64(s.PeerBurst) || (s.LongQuota != nil && idle < float64(s.LongQuota.RefillSeconds)) {
				return tableFull
			}
			delete(l.peers, prev.key)
			l.order.Remove(oldest)
		}
		entry = l.order.PushFront(&client{key: ip})
		l.peers[ip] = entry
	} else {
		l.order.MoveToFront(entry)
	}
	result := allow
	c := entry.Value.(*client)
	if !c.budget.take(now, float64(s.PeerRate), s.PeerBurst, cost) {
		result = clientBusy
	} else if q := s.LongQuota; q != nil && !c.long.take(now, float64(q.Capacity)/float64(q.RefillSeconds), q.Capacity, cost) {
		c.budget.tokens += float64(cost)
		result = longBusy
	}
	if result != allow && s.Mode == "enforce" {
		return result
	}
	if !l.site.take(now, float64(s.SiteRate), s.SiteBurst, 1) {
		return siteBusy
	}
	return result
}
