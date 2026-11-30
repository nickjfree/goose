package utils

import (
	"reflect"
	"testing"
)

func TestHostRouteRefCountAndRefresh(t *testing.T) {
	var ops []string
	hr := newHostRoute(
		func(network, gw string) error { ops = append(ops, "set:"+network+"->"+gw); return nil },
		func(network, gw string) error { ops = append(ops, "del:"+network+"->"+gw); return nil },
	)

	_ = hr.SetRoute("10.5.207.0/24", "192.168.10.1")
	_ = hr.SetRoute("10.5.207.0/24", "192.168.10.1")
	hr.drainPending()

	// First remove drops ref from 2 to 1; OS route stays intact.
	_ = hr.RemoveRoute("10.5.207.0/24")
	hr.drainPending()

	hr.refreshAll()

	// Second remove drops ref to 0 and deletes OS route.
	_ = hr.RemoveRoute("10.5.207.0/24")
	hr.drainPending()

	want := []string{
		"set:10.5.207.0/24->192.168.10.1",
		"set:10.5.207.0/24->192.168.10.1",
		"set:10.5.207.0/24->192.168.10.1",
		"del:10.5.207.0/24->192.168.10.1",
	}
	if !reflect.DeepEqual(ops, want) {
		t.Fatalf("ops mismatch:\n got: %v\nwant: %v", ops, want)
	}
}
