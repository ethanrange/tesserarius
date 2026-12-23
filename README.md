# tesserarius

> From the tenth maniple … a man is chosen who is relieved from guard duty, and he attends every day at sunset at the tent of the tribune, and receiving from him the watchword — that is a wooden tablet with the word inscribed on it — takes his leave, and on returning to his quarters passes on the watchword and tablet before witnesses to the commander of the next maniple.
>
> — Polybius, *Histories* 6.34, translated by W. R. Paton

That soldier was the *tesserarius*. This one does the same for an OAuth sign-in: it fetches each new access token before the old one expires, and passes it to the program that needs it through a file.

## Why and how

Some providers issue single-use refresh tokens: each refresh returns a new one and the old one stops working. Whoever refreshes must save the new token, and only one program may hold it, so programs that only read secrets, like credential-injecting proxies, can't refresh for themselves.

tesserarius refreshes at 80% of the access token's lifetime, saves the new refresh token, and only then writes the access token. Failures are retried with backoff. If the provider rejects the refresh token, it logs `sign in again` and waits for a new one to appear in the file. Tokens are never logged, and a lock stops a second copy sharing the same refresh token.

## Getting started

### Configuration

All settings are environment variables.

| Variable | Required | Meaning |
| --- | --- | --- |
| `TESSERARIUS_TOKEN_URL` | yes | The provider's token endpoint. Must be `https`. |
| `TESSERARIUS_CLIENT_ID` | yes | The OAuth client ID. |
| `TESSERARIUS_CLIENT_SECRET_FILE` | no | A file holding the client secret. Leave unset for public clients. |
| `TESSERARIUS_CLIENT_AUTH` | no | How to send the client credentials: `post` (in the form, the default) or `basic` (HTTP Basic, which needs a client secret). |
| `TESSERARIUS_SCOPE` | no | A `scope` to send with each refresh. |
| `TESSERARIUS_RESOURCE` | no | A `resource` to send with each refresh (RFC 8707). |
| `TESSERARIUS_REFRESH_TOKEN_FILE` | yes | The refresh token. tesserarius rewrites it, so its directory must be writable. |
| `TESSERARIUS_ACCESS_TOKEN_FILE` | yes | Where to write the access token. Its directory must be writable. |

It exits with status 2 on bad configuration and 1 if another copy holds the lock.

### Building

```sh
docker build -t tesserarius .
```

or, with Go installed, `go build ./cmd/tesserarius`. Run the tests with `go test -race ./...`.

### Running

```yaml
services:
  tesserarius:
    image: tesserarius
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

tesserarius doesn't do the first sign-in. Use any OAuth client, such as [oauth2c](https://github.com/cloudentity/oauth2c), and put the refresh token it gets in place before the first start. The files are mode 0600, so run tesserarius as the reader's uid:

```sh
mkdir tesserarius access-token
sudo chown 65534:65534 tesserarius access-token
sudo chmod 700 tesserarius
sudo install -o 65534 -g 65534 -m 600 refresh_token tesserarius/refresh_token
```

Share the access token's directory, not the file: tesserarius replaces the file on each refresh, and the reader must re-read it. To sign in again, write a new refresh token to the same file; tesserarius picks it up within 10 seconds. Run one tesserarius per sign-in.
