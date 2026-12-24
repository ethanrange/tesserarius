# Tesserarius

> [The tesserarius] attends every day at sunset at the tent of the tribune, and receiving from him the watchword [the *tessera*] — that is a wooden tablet with the word inscribed on it — … passes on the watchword and tablet … to the commander of the next maniple.
>
> — Polybius, *Histories* 6.34, translated by W. R. Paton

Tesserarius handles refreshing OAuth access tokens for services returning single-use refresh tokens. It receives each new OAuth token from the provider before the old one expires, and forwards it to programs that use it.

## Why

Some providers issue single-use refresh tokens for renewing an OAuth access token. Each refresh returns a new refresh token, and the old one stops working. Whoever refreshes must save each new refresh token. Programs that only read secrets (e.g. credential-injecting proxies like [iron-proxy](https://github.com/paradigmxyz/iron-proxy)) cannot do this, so cannot refresh for themselves.

Tesserarius (by default) refreshes at 80% of the access token's lifetime, saves the new refresh token, and then writes the access token to disk. Failures are retried with a backoff. If the provider rejects the refresh token, signing in again is required: Tesserarius logs an error and waits for a new refresh token. Tokens themselves are never logged.

## Getting started

### Configuration

The following settings can be configured for Tesserarius:

| Variable | Required | Meaning |
| --- | --- | --- |
| `TESSERARIUS_TOKEN_URL` | yes | The provider's token endpoint. Must be `https`. |
| `TESSERARIUS_CLIENT_ID` | yes | The OAuth client ID. |
| `TESSERARIUS_CLIENT_SECRET_FILE` | no | A file holding the client secret. Leave unset for public clients. |
| `TESSERARIUS_CLIENT_AUTH` | no | How to send the client credentials: `post` (in the form, the default) or `basic` (HTTP Basic, which needs a client secret). |
| `TESSERARIUS_SCOPE` | no | A `scope` to send with each refresh. |
| `TESSERARIUS_RESOURCE` | no | A `resource` to send with each refresh (RFC 8707). |
| `TESSERARIUS_REFRESH_PERCENT` | no | When to refresh, as a percentage of the access token's lifetime: a whole number from 1 to 99. The default is 80. |
| `TESSERARIUS_ACCESS_TOKEN_LIFETIME` | no | How long access tokens last, such as `10m`, overriding the provider's `expires_in`. Use it if the provider's value is wrong. |
| `TESSERARIUS_REFRESH_TOKEN_FILE` | yes | The refresh token. Tesserarius rewrites it, so its directory must be writable. |
| `TESSERARIUS_ACCESS_TOKEN_FILE` | yes | Where to write the access token. Its directory must be writable. |

### Building

To build Tesserarius:

```sh
docker build -t tesserarius .
```

or, with Go installed:

```sh
go build ./cmd/tesserarius
go test -race ./...
```

### Running

```yaml
services:
  tesserarius:
    image: tesserarius
    restart: unless-stopped
    environment:
      TESSERARIUS_TOKEN_URL: https://auth.example.com/oauth/token
      TESSERARIUS_CLIENT_ID: my-client
      TESSERARIUS_REFRESH_TOKEN_FILE: /state/refresh_token
      TESSERARIUS_ACCESS_TOKEN_FILE: /out/access_token
    volumes:
      - tesserarius-state:/state
      - access-token:/out

  reader:
    image: example/proxy
    user: "65534:65534"
    volumes:
      - access-token:/run/access-token:ro

volumes:
  tesserarius-state:
  access-token:
```

The image runs as uid 65534 and writes its files at mode 0600, so the reader must run as 65534 too. Tesserarius does not perform the first sign-in - use any OAuth client (such as [oauth2c](https://github.com/cloudentity/oauth2c)) to get the refresh token. Then:

```sh
docker compose run --rm -T tesserarius sign-in < refresh_token
docker compose up -d
```

To sign in again (e.g. after a refresh rejection), run the same `sign-in` command. A running Tesserarius picks the new token up within ~10 seconds.
