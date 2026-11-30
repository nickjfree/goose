package utils

import (
	"sync"
	"time"
)

var RouteTable *HostRoute

func init() {
	RouteTable = newHostRoute(SetRoute, RemoveRoute)
	// handle route actions
	go RouteTable.Start()
}

// route entry
type route struct {
	target  string
	gateway string
	ref     int
}

type routeOp struct {
	target  string
	gateway string
	delete  bool
}

// host route tables
type HostRoute struct {
	mu       sync.Mutex
	rules    map[string]route
	pending  []routeOp
	notify   chan struct{}
	stop     chan struct{}
	stopOnce sync.Once
	setFn    func(network, gateway string) error
	removeFn func(network, gateway string) error
}

func newHostRoute(setFn, removeFn func(network, gateway string) error) *HostRoute {
	return &HostRoute{
		rules:    make(map[string]route),
		notify:   make(chan struct{}, 1),
		stop:     make(chan struct{}),
		setFn:    setFn,
		removeFn: removeFn,
	}
}

func (h *HostRoute) enqueueLocked(op routeOp) {
	h.pending = append(h.pending, op)
	select {
	case h.notify <- struct{}{}:
	default:
	}
}

// set route
func (h *HostRoute) SetRoute(target, gateway string) error {
	h.mu.Lock()
	defer h.mu.Unlock()

	if gateway == "" {
		gateway = defaultGateway
	}
	r, ok := h.rules[target]
	if ok {
		r.ref += 1
		r.gateway = gateway
	} else {
		r = route{
			target:  target,
			gateway: gateway,
			ref:     1,
		}
	}
	h.rules[target] = r
	h.enqueueLocked(routeOp{target: r.target, gateway: r.gateway})
	return nil
}

// delete route
func (h *HostRoute) RemoveRoute(target string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	r, ok := h.rules[target]
	if ok {
		r.ref -= 1
		if r.ref <= 0 {
			delete(h.rules, target)
			h.enqueueLocked(routeOp{target: r.target, gateway: r.gateway, delete: true})
		} else {
			h.rules[target] = r
		}
	}
	return nil
}

// Close stops the background route worker loop.
func (h *HostRoute) Close() {
	h.stopOnce.Do(func() {
		close(h.stop)
	})
}

func (h *HostRoute) drainPending() {
	h.mu.Lock()
	if len(h.pending) == 0 {
		h.mu.Unlock()
		return
	}
	ops := h.pending
	h.pending = nil
	h.mu.Unlock()

	for _, op := range ops {
		h.applyOp(op)
	}
}

func (h *HostRoute) applyOp(op routeOp) {
	if op.delete {
		logger.Printf("delete host route %s -> %s", op.target, op.gateway)
		if err := h.removeFn(op.target, op.gateway); err != nil {
			logger.Printf("error set route %s", err)
		}
		return
	}
	logger.Printf("update host route %s -> %s", op.target, op.gateway)
	if err := h.setFn(op.target, op.gateway); err != nil {
		logger.Printf("error set route %s", err)
	}
}

func (h *HostRoute) refreshAll() {
	h.mu.Lock()
	ops := make([]routeOp, 0, len(h.rules))
	for _, r := range h.rules {
		ops = append(ops, routeOp{target: r.target, gateway: r.gateway})
	}
	h.mu.Unlock()

	for _, op := range ops {
		h.applyOp(op)
	}
}

// refresh route
func (h *HostRoute) Start() error {
	// refresh route every 2 min
	ticker := time.NewTicker(time.Second * 120)
	defer ticker.Stop()

	for {
		select {
		case <-h.notify:
			h.drainPending()
		case <-ticker.C:
			h.refreshAll()
		case <-h.stop:
			h.drainPending()
			return nil
		}
	}
}
