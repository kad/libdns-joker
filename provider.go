// Package joker implements the libdns record appender, setter and deleter for TXT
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
	// mu guards values. It is a channel so that waiting for it can be cancelled.
	// shortcut: one lock for all names, make it per name if many domains renew at once
	mu     = make(chan struct{}, 1)
	values = map[string][]string{}

	client = &http.Client{Timeout: 10 * time.Second}
)

const (
	attempts   = 3
	retryDelay = 500 * time.Millisecond // doubled after each attempt
)

func lock(ctx context.Context) error {
	select {
	case mu <- struct{}{}:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("joker: %w", ctx.Err())
	}
}

func unlock() { <-mu }

// AppendRecords adds TXT records to the zone and returns the ones added.
func (p *Provider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	if err := validate(recs); err != nil {
		return nil, err
	}
	if err := lock(ctx); err != nil {
		return nil, err
	}
	defer unlock()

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
		added = append(added, libdns.TXT{Name: label, TTL: rr.TTL, Text: rr.Data})
	}
	return added, nil
}

// DeleteRecords removes TXT records from the zone and returns the ones removed.
// A record without a value removes all TXT values of its name; only those set
// by this process can be returned. A value that this process did not set is left
// alone, as removing it would require knowing the other values of the name.
func (p *Provider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	if err := lock(ctx); err != nil {
		return nil, err
	}
	defer unlock()

	var deleted []libdns.Record
	for _, rec := range recs {
		rr := rec.RR()
		if rr.Type != "TXT" && rr.Type != "" {
			continue
		}
		zoneName, label, key := names(zone, rr.Name)
		var next []string
		gone := values[key] // without a value: all of them
		if rr.Data != "" {
			i := slices.Index(values[key], rr.Data)
			if i < 0 {
				continue
			}
			gone = []string{rr.Data}
			next = slices.Delete(slices.Clone(values[key]), i, i+1)
		}
		if err := p.replace(ctx, zoneName, label, next); err != nil {
			return deleted, err
		}
		values[key] = next
		for _, v := range gone {
			deleted = append(deleted, libdns.TXT{Name: label, TTL: rr.TTL, Text: v})
		}
	}
	return deleted, nil
}

// SetRecords makes the given values the only TXT records of their names, and
// returns them. Each name is changed atomically, several names are not.
func (p *Provider) SetRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	if err := validate(recs); err != nil {
		return nil, err
	}
	if err := lock(ctx); err != nil {
		return nil, err
	}
	defer unlock()

	var order []string // keys, in input order
	byName := map[string][]libdns.TXT{}
	for _, rec := range recs {
		rr := rec.RR()
		_, label, key := names(zone, rr.Name)
		if _, ok := byName[key]; !ok {
			order = append(order, key)
		}
		byName[key] = append(byName[key], libdns.TXT{Name: label, TTL: rr.TTL, Text: rr.Data})
	}

	var set []libdns.Record
	for _, key := range order {
		var next []string
		for _, r := range byName[key] {
			if !slices.Contains(next, r.Text) {
				next = append(next, r.Text)
			}
		}
		if err := p.replace(ctx, strings.TrimSuffix(zone, "."), byName[key][0].Name, next); err != nil {
			return set, err
		}
		values[key] = next
		for _, r := range byName[key] {
			set = append(set, r)
		}
	}
	return set, nil
}

// validate checks all records before any of them is changed.
func validate(recs []libdns.Record) error {
	for _, rec := range recs {
		rr := rec.RR()
		if rr.Type != "TXT" {
			return fmt.Errorf("joker: unsupported record type %q, only TXT", rr.Type)
		}
		if rr.Data == "" || strings.ContainsFunc(rr.Data, func(r rune) bool { return r < ' ' || r > '~' || r == '"' }) {
			return fmt.Errorf("joker: value of %q must be printable ASCII without double quotes", rr.Name)
		}
	}
	return nil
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
	// Replacing is idempotent, so temporary failures are safe to retry.
	delay := retryDelay
	for attempt := 1; ; attempt++ {
		retry, err := post(ctx, endpoint, form)
		if err == nil {
			return nil
		}
		if !retry || attempt == attempts {
			return fmt.Errorf("joker: updating %s in %s: %w", label, zone, err)
		}
		select {
		case <-time.After(delay):
			delay *= 2
		case <-ctx.Done():
			return fmt.Errorf("joker: %w", ctx.Err())
		}
	}
}

// post sends one request and reports whether a failure is worth retrying.
func post(ctx context.Context, endpoint string, form url.Values) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := client.Do(req)
	if err != nil {
		return ctx.Err() == nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	temporary := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= http.StatusInternalServerError
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return true, fmt.Errorf("reading response: %w", err)
	}
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(string(body), "OK") {
		return temporary, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return false, nil
}

// Interface guards
var (
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordSetter   = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
)
