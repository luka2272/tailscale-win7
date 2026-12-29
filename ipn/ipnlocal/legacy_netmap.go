// Local patch, not part of upstream Tailscale.

package ipnlocal

import (
	"crypto/sha256"
	"encoding/json"
	"net/netip"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/netmap"
	"tailscale.com/version"
)

// legacyNetMapInterval is how often a legacy watcher's netmap is rebuilt and,
// if it changed, sent again.
const legacyNetMapInterval = 3 * time.Second

// legacyNetMap is the subset of the Tailscale 1.44 netmap.NetworkMap JSON
// that is still derivable today. The 1.44 Windows GUI reads its device list,
// own name, addresses and key expiry from this structure, which upstream
// removed from the IPN bus in September 2026.
type legacyNetMap struct {
	SelfNode      tailcfg.NodeView
	NodeKey       key.NodePublic
	Expiry        time.Time
	Name          string
	Addresses     []netip.Prefix
	MachineStatus tailcfg.MachineStatus
	MachineKey    key.MachinePublic
	Peers         []tailcfg.NodeView
	DNS           tailcfg.DNSConfig
	DERPMap       *tailcfg.DERPMap
	TKAEnabled    bool
	User          tailcfg.UserID
	Domain        string
	UserProfiles  map[tailcfg.UserID]tailcfg.UserProfileView
}

// legacyNetMapJSON returns nm encoded in the 1.44 shape, or nil if there is
// no netmap yet.
func legacyNetMapJSON(nm *netmap.NetworkMap) json.RawMessage {
	if nm == nil || !nm.SelfNode.Valid() {
		return nil
	}
	lnm := legacyNetMap{
		SelfNode:      nm.SelfNode,
		NodeKey:       nm.NodeKey,
		Expiry:        nm.SelfNode.KeyExpiry(),
		Name:          nm.SelfNode.Name(),
		Addresses:     nm.SelfNode.Addresses().AsSlice(),
		MachineStatus: nm.GetMachineStatus(),
		MachineKey:    nm.MachineKey,
		Peers:         nm.Peers,
		DNS:           nm.DNS,
		DERPMap:       nm.DERPMap,
		TKAEnabled:    nm.TKAEnabled,
		User:          nm.User(),
		Domain:        nm.Domain,
		UserProfiles:  nm.UserProfiles,
	}
	j, err := json.Marshal(lnm)
	if err != nil {
		return nil
	}
	return j
}

// legacyNetMapSender sends the legacy netmap to one IPN bus watcher, skipping
// the send when nothing changed since the last one.
type legacyNetMapSender struct {
	last [sha256.Size]byte
}

// send reports whether the watch should keep going. It must be called
// without b.mu held.
func (s *legacyNetMapSender) send(b *LocalBackend, fn func(*ipn.Notify) (keepGoing bool)) (keepGoing bool) {
	j := legacyNetMapJSON(b.NetMapWithPeers())
	if j == nil {
		return true
	}
	sum := sha256.Sum256(j)
	if sum == s.last {
		return true
	}
	s.last = sum
	return fn(&ipn.Notify{Version: version.Long(), NetMap: j})
}
