Joker.com for [`libdns`](https://github.com/libdns/libdns)
=======================

[![Go Reference](https://pkg.go.dev/badge/github.com/kad/libdns-joker.svg)](https://pkg.go.dev/github.com/kad/libdns-joker)

This package implements the [libdns interfaces](https://github.com/libdns/libdns)
for [Joker.com](https://joker.com), allowing you to add, set and delete TXT records,
for example to solve ACME DNS-01 challenges. It uses the
[SVC API](https://joker.com/faq/books/jokercom-faq-en/page/lets-encrypt-ssl-certificates).

It implements `libdns.RecordAppender`, `libdns.RecordSetter` and
`libdns.RecordDeleter`.

## Configuration

```sh
go get github.com/kad/libdns-joker
```

| Field | JSON | Value |
|---|---|---|
| `Username` | `username` | "Dynamic DNS Authentication" username of the domain |
| `Password` | `password` | its password |

In Joker.com: **My Domains > DNS**, enable **Dynamic DNS**. These credentials are
per domain and are not your account login.

```go
p := &joker.Provider{Username: "...", Password: "..."}
_, err := p.AppendRecords(ctx, "example.com.", []libdns.Record{
	libdns.TXT{Name: "_acme-challenge", Text: "token"},
})
```

## Caveats

SVC replaces all TXT values of a name at once and cannot read them, so the
provider remembers the values it set, in memory. Therefore:

- TXT values at the same name set by anyone else are overwritten.
- Two processes (for example two servers) must not solve challenges for the same
  name at the same time.
- After a restart, deleting a value set earlier does nothing. The next append
  replaces it; deleting with an empty value removes all values of the name.
- Only TXT records. The TTL is ignored. There is no `GetRecords`.
- `SetRecords` is atomic for each name, but not across names.
- Temporary failures are tried up to three times.

## Development

`make` runs tidy, lint, tests and build. Pushing a `v*` tag makes a release.

`TestLive` changes real records and removes all TXT values of the test label:

```sh
JOKER_USERNAME=... JOKER_PASSWORD=... JOKER_TEST_ZONE=example.com \
JOKER_TEST_LABEL=_acme-challenge.test go test -run TestLive -v
```
