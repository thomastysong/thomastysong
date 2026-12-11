package privacy

import (
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// TestEmitDropsChangeDigest: the change digest discovery computes (keyed
// with the host's identity key, compared by the next scan) never leaves the
// privacy stage, under any profile, with or without a tenant key, and the
// source record keeps it for the state database.
func TestEmitDropsChangeDigest(t *testing.T) {
	const digest = "c0ffee00c0ffee00c0ffee00c0ffee00"
	sha := sha256Hex("definition")
	for _, prof := range []Profile{ProfileMinimal, ProfileStandard, ProfileFull} {
		for _, key := range [][]byte{nil, testKey} {
			for _, kind := range []event.AssetKind{event.AssetMCPServer, event.AssetHook, event.AssetRulesFile, event.AssetSkill} {
				src := event.New(event.KindInventory, event.TypeInventoryAsset, event.SourceScan)
				src.Asset = &event.Asset{ID: "a1", Kind: kind, Name: "x", SHA256: sha, ChangeDigest: digest, Change: event.ChangeChanged}
				out, ship, ok := (&Policy{Profile: prof, Key: key}).Emit(src)
				if !ok || !ship || out.Asset == nil {
					t.Fatalf("%s key=%v %s: not emitted (ship %v ok %v)", prof, key != nil, kind, ship, ok)
				}
				if out.Asset.ChangeDigest != "" {
					t.Errorf("%s key=%v %s: output keeps the change digest", prof, key != nil, kind)
				}
				if strings.Contains(line(t, out), digest) {
					t.Errorf("%s key=%v %s: the record carries the change digest", prof, key != nil, kind)
				}
				if src.Asset.ChangeDigest != digest || src.Asset.SHA256 != sha {
					t.Errorf("%s key=%v %s: the source record changed: %+v", prof, key != nil, kind, src.Asset)
				}
			}
		}
	}
}
