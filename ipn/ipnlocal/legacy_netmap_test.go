// Local patch, not part of upstream Tailscale.

package ipnlocal

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/netmap"
)

// legacy144NetMap mirrors the fields of the Tailscale 1.44 netmap.NetworkMap
// that the old GUI reads, with 1.44's field types.
type legacy144NetMap struct {
	SelfNode      *legacy144Node
	Expiry        time.Time
	Name          string
	Addresses     []netip.Prefix
	MachineStatus tailcfg.MachineStatus
	Peers         []*legacy144Node
	User          tailcfg.UserID
	Domain        string
	UserProfiles  map[tailcfg.UserID]tailcfg.UserProfile
}

type legacy144Node struct {
	ID           tailcfg.NodeID
	Name         string
	User         tailcfg.UserID
	Addresses    []netip.Prefix
	Endpoints    []string
	Online       *bool
	ComputedName string
}

func TestLegacyNetMapWatch(t *testing.T) {
	b := newTestLocalBackend(t)
	online := true
	nm := &netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{
			ID: 1, Key: key.NewNode().Public(), Name: "self.example.ts.net.", User: 7, MachineAuthorized: true,
			KeyExpiry: time.Unix(2000000000, 0).UTC(),
			Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")},
		}).View(),
		Peers: []tailcfg.NodeView{(&tailcfg.Node{
			ID: 2, Key: key.NewNode().Public(), Name: "peer.example.ts.net.", ComputedName: "peer", User: 7, Online: &online,
			Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")},
			Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:41641")},
		}).View()},
		Domain: "example.com",
		UserProfiles: map[tailcfg.UserID]tailcfg.UserProfileView{
			7: (&tailcfg.UserProfile{ID: 7, LoginName: "user@example.com"}).View(),
		},
	}
	func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.setNetMapLocked(nm)
	}()

	if err := ipn.ValidateNotifyWatchOpt(14); err != nil {
		t.Fatalf("mask 14 (what the 1.44 GUI sends) rejected: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var got json.RawMessage
	n := 0
	b.WatchNotifications(ctx, 14, nil, func(roNotify *ipn.Notify) bool {
		n++
		if roNotify.NetMap != nil {
			// Round-trip through the wire encoding, as the GUI would see it.
			wire, err := json.Marshal(roNotify)
			if err != nil {
				t.Errorf("marshal Notify: %v", err)
			}
			var m map[string]json.RawMessage
			if err := json.Unmarshal(wire, &m); err != nil {
				t.Errorf("unmarshal Notify: %v", err)
			}
			got = m["NetMap"]
			return false
		}
		return true
	})
	if got == nil {
		t.Fatalf("no legacy NetMap received after %d notifications", n)
	}
	var lnm legacy144NetMap
	if err := json.Unmarshal(got, &lnm); err != nil {
		t.Fatalf("1.44-shaped decode failed: %v\n%s", err, got)
	}
	if lnm.SelfNode == nil || lnm.SelfNode.Name != "self.example.ts.net." || lnm.Name != "self.example.ts.net." {
		t.Errorf("self = %+v, Name = %q", lnm.SelfNode, lnm.Name)
	}
	if len(lnm.Addresses) != 1 || lnm.Addresses[0].String() != "100.64.0.1/32" {
		t.Errorf("Addresses = %v", lnm.Addresses)
	}
	if lnm.MachineStatus != tailcfg.MachineAuthorized || lnm.User != 7 || lnm.Domain != "example.com" {
		t.Errorf("status=%v user=%v domain=%q", lnm.MachineStatus, lnm.User, lnm.Domain)
	}
	if !lnm.Expiry.Equal(time.Unix(2000000000, 0)) {
		t.Errorf("Expiry = %v", lnm.Expiry)
	}
	if len(lnm.Peers) != 1 || lnm.Peers[0].ComputedName != "peer" || lnm.Peers[0].Online == nil || !*lnm.Peers[0].Online ||
		len(lnm.Peers[0].Endpoints) != 1 || lnm.Peers[0].Endpoints[0] != "192.0.2.1:41641" {
		t.Errorf("Peers = %s", got)
	}
	if lnm.UserProfiles[7].LoginName != "user@example.com" {
		t.Errorf("UserProfiles = %+v", lnm.UserProfiles)
	}

	// A watcher that doesn't ask for the legacy netmap must never get one.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel2()
	b.WatchNotifications(ctx2, ipn.NotifyInitialState|ipn.NotifyInitialPrefs, nil, func(roNotify *ipn.Notify) bool {
		if roNotify.NetMap != nil {
			t.Errorf("non-legacy watcher received a legacy NetMap")
		}
		return true
	})
}
