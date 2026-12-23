package joker

import (
	"context"
	"net"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

// TestLive changes real records. It runs only if JOKER_USERNAME, JOKER_PASSWORD,
// JOKER_TEST_ZONE and JOKER_TEST_LABEL are set, and removes all TXT values of
// that label.
func TestLive(t *testing.T) {
	p := &Provider{Username: os.Getenv("JOKER_USERNAME"), Password: os.Getenv("JOKER_PASSWORD")}
	zone, label := os.Getenv("JOKER_TEST_ZONE"), os.Getenv("JOKER_TEST_LABEL")
	if p.Username == "" || p.Password == "" || zone == "" || label == "" {
		t.Skip("live test variables not set")
	}

	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, "y.ns.joker.com:53")
	}}
	expect := func(want ...string) {
		t.Helper()
		var got []string
		for range 12 {
			got, _ = resolver.LookupTXT(t.Context(), label+"."+zone+".")
			slices.Sort(got)
			if slices.Equal(got, want) {
				return
			}
			time.Sleep(5 * time.Second)
		}
		t.Fatalf("expected %q, got %q", want, got)
	}

	t.Cleanup(func() {
		if _, err := p.DeleteRecords(context.Background(), zone, txt(label, "")); err != nil {
			t.Error(err)
		}
	})
	for _, v := range []string{"live-one", "live-two"} {
		if _, err := p.AppendRecords(t.Context(), zone, txt(label, v)); err != nil {
			t.Fatal(err)
		}
	}
	expect("live-one", "live-two")
	if _, err := p.DeleteRecords(t.Context(), zone, txt(label, "live-one")); err != nil {
		t.Fatal(err)
	}
	expect("live-two")
	if _, err := p.DeleteRecords(t.Context(), zone, txt(label, "live-two")); err != nil {
		t.Fatal(err)
	}
	expect()
	// SetRecords replaces whatever the name has with exactly the given values
	set := func(values ...string) {
		t.Helper()
		var recs []libdns.Record
		for _, v := range values {
			recs = append(recs, libdns.TXT{Name: label, Text: v})
		}
		if _, err := p.SetRecords(t.Context(), zone, recs); err != nil {
			t.Fatal(err)
		}
	}
	set("live-three", "live-four")
	expect("live-four", "live-three")
	set("live-five")
	expect("live-five")
}
