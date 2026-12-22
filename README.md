# tesserarius

tesserarius keeps one OAuth sign-in alive when the provider rotates refresh tokens. It refreshes the access token before it expires, saves the new refresh token, and writes the new access token to a file for another program to read.

The name comes from the Roman *tesserarius*, the soldier who each evening took the watchword on a wooden tablet, the *tessera*, from the tribune and saw it passed along and returned (Polybius, *Histories* 6.34).

## Why

Some providers issue single-use refresh tokens. Each refresh returns a new refresh token and the old one stops working. Whoever holds the token must save each new one, or the sign-in is lost at the next refresh. Credential-injecting proxies and other programs that only read secrets can't do that.

tesserarius is the one holder of the refresh token, and the reader only ever sees access tokens. Never let two programs (or two copies of tesserarius) share a refresh token: whichever refreshes second presents a used token, and some providers then revoke the whole sign-in. tesserarius takes a lock on `<refresh token file>.lock` and refuses to start if another copy holds it.

## How it behaves

- It refreshes once at start, and then when 80% of the access token's `expires_in` has passed. `expires_in` may be a number or a string holding one; if it is missing, not a number, zero, negative or too large, the access token is taken to last 5 minutes.
- After each refresh it saves the new refresh token first and only then writes the access token. Both files are replaced atomically and are mode 0600. If the save fails, it keeps the new tokens in memory and retries the save, without refreshing again.
- An OAuth error on a 4xx response other than 429 (such as `invalid_grant`) is final for that refresh token. tesserarius logs `sign in again`, never presents that token again, and checks the file every 10 seconds for a new one.
- HTTP 429, 5xx, other unexpected responses and network errors are retried, backing off from 5 seconds to 5 minutes.
- Each request times out after 8 seconds, under Docker's 10-second stop grace period. A stop signal interrupts only the waits, never a refresh or a save.

To sign in again, write a new refresh token to the refresh token file. tesserarius picks it up within 10 seconds, without a restart.

## Configuration

All settings are environment variables.

| Variable | Required | Meaning |
| --- | --- | --- |
| `TESSERARIUS_TOKEN_URL` | yes | The provider's token endpoint. Must be `https`. |
| `TESSERARIUS_CLIENT_ID` | yes | The OAuth client ID. |
| `TESSERARIUS_CLIENT_SECRET_FILE` | no | A file holding the client secret. Leave unset for public clients. |
| `TESSERARIUS_CLIENT_AUTH` | no | How to send the client credentials: `post` (in the form, the default) or `basic` (HTTP Basic, which needs a client secret). |
| `TESSERARIUS_SCOPE` | no | A `scope` to send with each refresh. |
| `TESSERARIUS_RESOURCE` | no | A `resource` to send with each refresh (RFC 8707). |
| `TESSERARIUS_REFRESH_TOKEN_FILE` | yes | The refresh token. tesserarius reads and rewrites it, so its directory must be writable. |
| `TESSERARIUS_ACCESS_TOKEN_FILE` | yes | Where to write the access token. Its directory must be writable. |

It exits with status 2 on bad configuration and 1 if another copy holds the lock.

## Running it with Docker Compose

```yaml
services:
  tesserarius:
    image: tesserarius    # docker build -t tesserarius .
    user: "65534:65534"
    restart: unless-stopped
    environment:
      TESSERARIUS_TOKEN_URL: https://auth.example.com/oauth/token
      TESSERARIUS_CLIENT_ID: my-client
      TESSERARIUS_REFRESH_TOKEN_FILE: /state/refresh_token
      TESSERARIUS_ACCESS_TOKEN_FILE: /out/access_token
    volumes:
      - ./tesserarius:/state    # only tesserarius sees the refresh token
      - ./access-token:/out

  reader:
    image: example/proxy
    user: "65534:65534"
    volumes:
      - ./access-token:/run/access-token:ro    # reads /run/access-token/access_token
```

The files are 0600, so run tesserarius with the same uid as the reader. Create both directories, owned by that uid, before the first start, and put the first refresh token in place:

```sh
mkdir tesserarius access-token
sudo chown 65534:65534 tesserarius access-token
sudo chmod 700 tesserarius
sudo install -o 65534 -g 65534 -m 600 refresh_token tesserarius/refresh_token
```

Share the access token's directory, not the file itself. tesserarius replaces the file on each refresh, and a mount of a single file would keep showing the old one. The reader must re-read the file, not load it once.

## Limitations

- One credential per instance. Run one tesserarius for each sign-in.
- If a refresh response is lost in transit after the provider has rotated the token, the new refresh token is lost with it. The next refresh is rejected and you have to sign in again.
- It doesn't do the first sign-in. Use any OAuth client, such as [oauth2c](https://github.com/cloudentity/oauth2c), and write the refresh token it gets to the refresh token file.
- It builds only for Linux and macOS, because it uses `flock(2)`.

## Security notes

- Tokens and the client secret are never logged.
- It talks only to `TOKEN_URL` and doesn't follow redirects. It honours `HTTPS_PROXY` if that is set.
- It needs no inbound ports.
- It has no dependencies outside the Go standard library.

## Building

```sh
docker build -t tesserarius .
```

or, with Go installed, `go build`. Run the tests with `go test -race ./...`, and fuzz the token response parser with `go test -fuzz=FuzzParseReply`.

## How the code is laid out

All the decisions are in `core.go`, a pure state machine: `step` takes the current state, an event (the token was read, the provider granted or rejected a refresh, a save failed, a wait ended) and the time, and returns the next state, the lines to log and a command (read the token file, post a refresh, save these tokens, wait this long, stop). `shell.go` is the only code with effects: it runs each command and feeds the result back as the next event. `reply.go` turns the token endpoint's response into an event, `config.go` parses the environment, and `secret.go` holds the token types, which print as `[redacted]` however they are printed or logged.

The core's tests generate thousands of runs with random events and check properties over each one, for instance that a rejected token is not presented again and that nothing refreshes while tokens are unsaved. They also compare the core with a reference model of the loop it replaced. The generated tests log their seed; replay one with `go test -run TestStepProperties -args -seed=N`.

## Licence

Apache-2.0. See [LICENSE](LICENSE).
