package joker

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/libdns/libdns"
)

// fakeJoker follows the documented /nic/replace behavior: each request
// replaces all TXT values of one label, and "value=" deletes them.
type fakeJoker struct {
	mu       sync.Mutex
	records  map[string][]string
	requests int
	fail     bool
}

func (f *fakeJoker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests++
	if err := r.ParseForm(); err != nil || r.Method != http.MethodPost || r.URL.RawQuery != "" ||
		r.PostForm.Get("username") != "user" || r.PostForm.Get("password") != "pass" ||
		r.PostForm.Get("type") != "TXT" || f.fail {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "badauth")
		return
	}
	values := slices.DeleteFunc(r.PostForm["value"], func(v string) bool { return v == "" })
	slices.Sort(values)
	f.records[r.PostForm.Get("zone")+"/"+r.PostForm.Get("label")] = values
	_, _ = fmt.Fprintf(w, "OK: %d inserted, 0 deleted", len(values))
}

func (f *fakeJoker) get(key string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.records[key], ",")
}

func setup(t *testing.T) (*fakeJoker, func() *Provider) {
	t.Helper()
	resetState()
	f := &fakeJoker{records: map[string][]string{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, func() *Provider { return &Provider{Username: "user", Password: "pass", endpoint: srv.URL} }
}

func txt(name, value string) []libdns.Record {
	return []libdns.Record{libdns.RR{Type: "TXT", Name: name, Data: value}}
}

func want(t *testing.T, f *fakeJoker, key, values string) {
	t.Helper()
	if got := f.get(key); got != values {
		t.Errorf("%s: expected %q, got %q", key, values, got)
	}
}

func count(t *testing.T, n int) func([]libdns.Record, error) {
	t.Helper()
	return func(recs []libdns.Record, err error) {
		t.Helper()
		if err != nil || len(recs) != n {
			t.Errorf("expected %d records and no error, got %d, %v", n, len(recs), err)
		}
	}
}

const key = "example.com/_acme-challenge"

func TestValuesShareOneName(t *testing.T) {
	f, newProvider := setup(t)
	ctx := context.Background()
	a, b := newProvider(), newProvider() // separate instances share the values

	count(t, 1)(a.AppendRecords(ctx, "example.com.", txt("_acme-challenge", "one")))
	count(t, 1)(b.AppendRecords(ctx, "example.com.", txt("_acme-challenge", "two")))
	want(t, f, key, "one,two")

	count(t, 1)(a.DeleteRecords(ctx, "example.com.", txt("_acme-challenge", "one")))
	want(t, f, key, "two")

	count(t, 1)(b.DeleteRecords(ctx, "example.com.", txt("_acme-challenge", "two")))
	want(t, f, key, "")
}

func TestApexName(t *testing.T) {
	f, newProvider := setup(t)
	count(t, 1)(newProvider().AppendRecords(context.Background(), "example.com.", txt("", "one")))
	want(t, f, "example.com/@", "one")
}

func TestDeleteUnknownValueSendsNothing(t *testing.T) {
	f, newProvider := setup(t)
	count(t, 0)(newProvider().DeleteRecords(context.Background(), "example.com.", txt("_acme-challenge", "other")))
	if f.requests != 0 {
		t.Errorf("expected no requests, got %d", f.requests)
	}
}

func TestDeleteWithoutValueClearsName(t *testing.T) {
	f, newProvider := setup(t)
	f.records[key] = []string{"left-over"}
	count(t, 1)(newProvider().DeleteRecords(context.Background(), "example.com.", txt("_acme-challenge", "")))
	want(t, f, key, "")
}

func TestFailedRequestKeepsState(t *testing.T) {
	f, newProvider := setup(t)
	ctx, p := context.Background(), newProvider()
	count(t, 1)(p.AppendRecords(ctx, "example.com.", txt("_acme-challenge", "one")))

	f.fail = true
	if _, err := p.AppendRecords(ctx, "example.com.", txt("_acme-challenge", "two")); err == nil {
		t.Error("append: expected error")
	}
	if _, err := p.DeleteRecords(ctx, "example.com.", txt("_acme-challenge", "one")); err == nil {
		t.Error("delete: expected error")
	}
	f.fail = false

	count(t, 1)(p.AppendRecords(ctx, "example.com.", txt("_acme-challenge", "three")))
	want(t, f, key, "one,three")
}

func TestInvalidInput(t *testing.T) {
	f, newProvider := setup(t)
	for i, tc := range []struct {
		provider *Provider
		record   libdns.RR
	}{
		{newProvider(), libdns.RR{Type: "A", Name: "www", Data: "192.0.2.1"}},
		{newProvider(), libdns.RR{Type: "TXT", Name: "x", Data: ""}},
		{newProvider(), libdns.RR{Type: "TXT", Name: "x", Data: `a"b`}},
		{newProvider(), libdns.RR{Type: "TXT", Name: "x", Data: "a\nb"}},
		{&Provider{}, libdns.RR{Type: "TXT", Name: "x", Data: "ok"}},
	} {
		if _, err := tc.provider.AppendRecords(context.Background(), "example.com.", []libdns.Record{tc.record}); err == nil {
			t.Errorf("Test %d: expected error", i)
		}
	}
	if f.requests != 0 {
		t.Errorf("expected no requests, got %d", f.requests)
	}
}

func TestConcurrentAppends(t *testing.T) {
	f, newProvider := setup(t)
	var wg sync.WaitGroup
	for _, v := range []string{"a", "b", "c", "d"} {
		wg.Go(func() {
			count(t, 1)(newProvider().AppendRecords(context.Background(), "example.com.", txt("_acme-challenge", v)))
		})
	}
	wg.Wait()
	want(t, f, key, "a,b,c,d")
}

func resetState() {
	mu.Lock()
	defer mu.Unlock()
	clear(values)
}
