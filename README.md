# joker
Joker for libdns

`AppendRecords` and `DeleteRecords` for TXT records, using the
[SVC API](https://joker.com/faq/books/jokercom-faq-en/page/lets-encrypt-ssl-certificates)
that Joker.com offers for DNS-01 challenges.

```go
p := &joker.Provider{Username: "...", Password: "..."} // Dynamic DNS credentials
_, err := p.AppendRecords(ctx, "example.com.", []libdns.Record{
	libdns.TXT{Name: "_acme-challenge", Text: "token"},
})
```

## Limitations

SVC replaces all TXT values of a name at once and cannot read them, so the
provider remembers the values it set, in memory. Therefore:

- TXT values at the same name set by anyone else are overwritten.
- Two processes (for example two servers) must not solve challenges for the same
  name at the same time.
- After a restart, deleting a value set earlier does nothing. The next append
  replaces it; deleting with an empty value removes all values of the name.
- Only TXT records. The TTL is ignored. There is no `GetRecords` or `SetRecords`.

## Tests

```sh
go test -race ./...
```

`TestLive` changes real records and removes all TXT values of the test label:

```sh
JOKER_USERNAME=... JOKER_PASSWORD=... JOKER_TEST_ZONE=example.com \
JOKER_TEST_LABEL=_acme-challenge.test go test -run TestLive -v
```

## Development

`make` runs tidy, lint, tests and build. Pushing a `v*` tag makes a release.
