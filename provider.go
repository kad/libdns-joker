// Package joker implements the libdns record appender and deleter for TXT
// records at Joker.com, using the "SVC" API that Joker offers for DNS-01
// challenges: https://joker.com/faq/books/jokercom-faq-en/page/lets-encrypt-ssl-certificates
//
// SVC can only replace all TXT values of a name at once, and cannot read them.
// The package therefore remembers, per process, the values it has set for each
// name. Values set by anyone else at the same name are overwritten.
package joker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/libdns/libdns"
)

const defaultEndpoint = "https://svc.joker.com/nic/replace"

// Provider manages TXT records in a Joker.com zone.
type Provider struct {
	// Username and Password are the "Dynamic DNS Authentication" credentials
	// of the domain, not the Joker.com account login.
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`

	endpoint string // overridden in tests
}

// The values are shared by all Provider instances, because each request
// replaces what any of them has set before.
var (
	// shortcut: one lock for all names, make it per name if many domains renew at once
	mu     sync.Mutex
	values = map[string][]string{}

	client = &http.Client{Timeout: 30 * time.Second}
)

// AppendRecords adds TXT records to the zone and returns the ones added.
func (p *Provider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	// check all records before changing any
	for _, rec := range recs {
		rr := rec.RR()
		if rr.Type != "TXT" {
			return nil, fmt.Errorf("joker: unsupported record type %q, only TXT", rr.Type)
		}
		if rr.Data == "" || strings.ContainsFunc(rr.Data, func(r rune) bool { return r < ' ' || r > '~' || r == '"' }) {
			return nil, fmt.Errorf("joker: value of %q must be printable ASCII without double quotes", rr.Name)
		}
	}

	mu.Lock()
	defer mu.Unlock()

	var added []libdns.Record
	for _, rec := range recs {
		rr := rec.RR()
		zoneName, label, key := names(zone, rr.Name)
		next := slices.Clone(values[key])
		if !slices.Contains(next, rr.Data) {
			next = append(next, rr.Data)
		}
		if err := p.replace(ctx, zoneName, label, next); err != nil {
			return added, err
		}
		values[key] = next
		added = append(added, rec)
	}
	return added, nil
}

// DeleteRecords removes TXT records from the zone and returns the ones removed.
// A record without a value removes all TXT values of its name. A value that
// this process did not set is left alone, as removing it would require knowing
// the other values of the name.
func (p *Provider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	mu.Lock()
	defer mu.Unlock()

	var deleted []libdns.Record
	for _, rec := range recs {
		rr := rec.RR()
		if rr.Type != "TXT" && rr.Type != "" {
			continue
		}
		zoneName, label, key := names(zone, rr.Name)
		var next []string
		if rr.Data != "" {
			i := slices.Index(values[key], rr.Data)
			if i < 0 {
				continue
			}
			next = slices.Delete(slices.Clone(values[key]), i, i+1)
		}
		if err := p.replace(ctx, zoneName, label, next); err != nil {
			return deleted, err
		}
		values[key] = next
		deleted = append(deleted, rec)
	}
	return deleted, nil
}

// names returns the zone and label as SVC expects them, and the key of the name.
func names(zone, name string) (string, string, string) {
	zone = strings.TrimSuffix(zone, ".")
	if name == "" {
		name = "@"
	}
	return zone, name, strings.ToLower(name + " " + zone)
}

// replace sets the TXT values of label to exactly the given ones.
func (p *Provider) replace(ctx context.Context, zone, label string, txt []string) error {
	if p.Username == "" || p.Password == "" {
		return errors.New("joker: username and password are required")
	}
	if len(txt) == 0 {
		txt = []string{""} // an empty value deletes the records
	}
	form := url.Values{
		"username": {p.Username},
		"password": {p.Password},
		"zone":     {zone},
		"label":    {label},
		"type":     {"TXT"},
		"value":    txt,
	}
	endpoint := p.endpoint
	if endpoint == "" {
		endpoint = defaultEndpoint
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("joker: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("joker: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return fmt.Errorf("joker: reading response: %w", err)
	}
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(string(body), "OK") {
		return fmt.Errorf("joker: updating %s in %s: HTTP %d: %s", label, zone, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// Interface guards
var (
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
)
