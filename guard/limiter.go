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

func (b bucket) available(now time.Time, rate float64, burst int) float64 {
	if b.last.IsZero() {
		return float64(burst)
	}
	return min(float64(burst), b.tokens+max(0.0, now.Sub(b.last).Seconds())*rate)
}

func (b *bucket) take(now time.Time, rate float64, burst, cost int) bool {
	b.tokens = b.available(now, rate, burst)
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
	slots chan struct{}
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
	candidate := client{key: ip}
	if entry != nil {
		candidate = *entry.Value.(*client)
	} else if len(l.peers) >= s.Clients {
		oldest := l.order.Back().Value.(*client)
		if oldest.budget.available(now, float64(s.PeerRate), s.PeerBurst) < float64(s.PeerBurst) {
			return tableFull
		}
		if q := s.LongQuota; q != nil && oldest.long.available(now, q.rate(), q.Capacity) < float64(q.Capacity) {
			return tableFull
		}
	}

	// Evaluate both client buckets on a copy. Only commit their charges when
	// site capacity is available and both client policies would admit the request.
	result := allow
	if !candidate.budget.take(now, float64(s.PeerRate), s.PeerBurst, cost) {
		result = clientBusy
	} else if q := s.LongQuota; q != nil && !candidate.long.take(now, q.rate(), q.Capacity, cost) {
		result = longBusy
	}
	if result != allow && s.Mode == "enforce" {
		return result
	}
	siteBudget := l.site
	if !siteBudget.take(now, float64(s.SiteRate), s.SiteBurst, 1) {
		return siteBusy
	}
	// Reserve capacity before committing either budget. Only requests dispatched
	// to the application hold a slot, including observed client rejections.
	select {
	case l.slots <- struct{}{}:
	default:
		return siteBusy
	}
	l.site = siteBudget
	if result != allow {
		return result
	}
	if entry != nil {
		*entry.Value.(*client) = candidate
		l.order.MoveToFront(entry)
	} else {
		if len(l.peers) >= s.Clients {
			old := l.order.Back()
			delete(l.peers, old.Value.(*client).key)
			l.order.Remove(old)
		}
		l.peers[ip] = l.order.PushFront(&candidate)
	}
	return allow
}
