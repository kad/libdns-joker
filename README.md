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

## Testing against Joker

`go test ./...` needs no account: it runs against a fake server, and `TestLive`
is skipped.

### What you need

- A domain that uses Joker.com nameservers.
- Its Dynamic DNS credentials: in **My Domains > DNS**, enable **Dynamic DNS**
  and note the "Dynamic DNS Authentication" username and password.
- A label that nothing else uses, such as `_acme-challenge.test`. **The test
  removes all TXT values of that label.** Check that it is empty first:

  ```sh
  dig +short TXT _acme-challenge.test.example.com @y.ns.joker.com
  ```

- Outbound HTTPS to `svc.joker.com`, and DNS (port 53) to `y.ns.joker.com`,
  which the test queries directly to avoid cached answers.

### Run the live test

Read the credentials without putting them in your shell history:

```sh
read -r JOKER_USERNAME
read -rs JOKER_PASSWORD
export JOKER_USERNAME JOKER_PASSWORD
export JOKER_TEST_ZONE=example.com            # the domain
export JOKER_TEST_LABEL=_acme-challenge.test  # relative to the domain
go test -count=1 -run TestLive -v
```

It appends, deletes and sets values, and checks each step in DNS. It takes under
a minute when changes show up quickly. `--- SKIP` means a variable is missing.

### Try the API by hand

The same variables work with `curl`. Repeat `value` to store several values;
each request replaces all of them, and an empty `value=` removes them.

```sh
printf 'username=%s&password=%s&zone=%s&label=%s&type=TXT&value=one&value=two' \
    "$JOKER_USERNAME" "$JOKER_PASSWORD" "$JOKER_TEST_ZONE" "$JOKER_TEST_LABEL" |
    curl -X POST --data-binary @- https://svc.joker.com/nic/replace
```

A successful reply starts with `OK:`. The nameservers can lag behind the reply,
so `dig` may show the previous values for a short while.

For certificate tests with Caddy, use Let's Encrypt staging, as the
[examples of the Caddy module](https://github.com/kad/caddy-dns-joker/tree/master/examples)
do.
