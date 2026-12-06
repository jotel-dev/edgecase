package assessment

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestLiveWugnotAssessment(t *testing.T) {
	if os.Getenv("EDGECASE_LIVE_RPC_TEST") != "1" {
		t.Skip("set EDGECASE_LIVE_RPC_TEST=1 to run live read-only RPC verification")
	}

	c, err := NewClient(Config{
		Network:     "testnet",
		RPCEndpoint: "https://rpc.latest.testnets.gno.land:443",
		Timeout:     20 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	res, err := c.AssessPackagePath(context.Background(), "gno.land/r/gnoland/wugnot")
	if err != nil {
		t.Fatalf("AssessPackagePath: %v", err)
	}
	if res.Meta.Status != StatusLive {
		t.Fatalf("expected live status, got %q", res.Meta.Status)
	}
	if res.Snapshot.ChainID == "" || res.Snapshot.BlockHeight <= 0 || res.Snapshot.Digest == "" {
		t.Fatalf("incomplete provenance: %+v", res.Snapshot)
	}
	if len(res.Snapshot.Files) == 0 {
		t.Fatal("expected retrieved files")
	}
	t.Logf("chain=%s height=%d pkg=%s addr=%s files=%d digest=%s gaps=%v",
		res.Snapshot.ChainID, res.Snapshot.BlockHeight, res.Snapshot.PackagePath,
		res.Snapshot.PackageAddress, len(res.Snapshot.Files), res.Snapshot.Digest, res.Snapshot.CoverageGaps)
}
