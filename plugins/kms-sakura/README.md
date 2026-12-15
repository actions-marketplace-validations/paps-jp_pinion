# pinion-kms-sakura

A `kms/v1` plugin for Pinion ([docs/plugins/abi-v1.md](../../docs/plugins/abi-v1.md)): the keys of encrypted objects (SSE-S3 and SSE-KMS) are sealed under a key of [SAKURA Cloud KMS](https://manual.sakura.ad.jp/cloud/appliance/kms/index.html). The server stores only sealed forms. The key that opens them is in memory only, and the KMS has to open it at every start and every few minutes after, so the objects can be read only while the KMS key is enabled: suspend the key in the control panel and a stolen or seized machine cannot read them. License: MIT OR Apache-2.0, like Pinion. Standard library only.

日本語の説明は [README.ja.md](README.ja.md) にあります。

It is not shipped in the release archives or the image. Build it and put it into the plugins directory:

```sh
cd plugins/kms-sakura
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o pinion-kms-sakura .
mkdir -p /etc/pinion/plugins/kms-sakura
cp pinion-kms-sakura pinion-plugin.yaml /etc/pinion/plugins/kms-sakura/
```

```sh
export SAKURA_KMS_KEY_ID=110000000000                       # resource ID of the KMS key
export SAKURA_KMS_SERVICE_PRINCIPAL_ID=113000000000
export SAKURA_KMS_SERVICE_PRINCIPAL_KEY_ID=...              # KID of the service principal key
export SAKURA_KMS_PRIVATE_KEY_FILE=/etc/pinion/sakura-sp.pem
/etc/pinion/plugins/kms-sakura/pinion-kms-sakura check      # seals and opens a key once
PINION_PLUGINS_DIR=/etc/pinion/plugins PINION_KMS_PLUGIN=kms-sakura pinion server /data
```

## What to prepare at SAKURA Cloud

1. A KMS key (AES-256, state "enabled"). Its **resource ID** (digits) is `SAKURA_KMS_KEY_ID`; the name is not used.
2. Credentials that may encrypt and decrypt with it, one of:
   - **A service principal** (recommended). Create a service principal in the project of the key, give it the IAM role "KMS利用者" (KMS user: encrypt and decrypt only), generate an RSA key pair (2048 to 4096 bits) and register the public key as a service principal key. The plugin needs the principal's resource ID, the key's KID and the private key (PEM, PKCS #8 or PKCS #1, without a passphrase).

     ```sh
     openssl genrsa -out sakura-sp.pem 3072
     openssl rsa -in sakura-sp.pem -pubout -out sakura-sp.pub.pem   # register this one
     ```

   - **An API key** (access token and secret). Its access levels are not specific to KMS, so it can do more than the plugin needs; prefer the service principal.

The server must reach `secure.sakura.ad.jp:443`, and its clock must be right (a sign-in is valid for five minutes).

## Settings

Environment variables of the server; the manifest hands exactly these to the plugin.

| Variable | Default | Meaning |
|---|---|---|
| `SAKURA_KMS_KEY_ID` | (required) | Resource ID of the KMS key for SSE-S3 and for SSE-KMS without a key ID |
| `SAKURA_KMS_KEYS` | none | Keys for SSE-KMS key IDs: `NAME=RESOURCE_ID,NAME=RESOURCE_ID` |
| `SAKURA_KMS_ZONE` | `is1a` | Zone in the API URL (KMS keys are global; any zone in service works) |
| `SAKURA_KMS_SERVICE_PRINCIPAL_ID` | | Service principal: its resource ID |
| `SAKURA_KMS_SERVICE_PRINCIPAL_KEY_ID` | | Service principal: the KID of its key |
| `SAKURA_KMS_PRIVATE_KEY_FILE` | | Service principal: file with the private key (PEM) |
| `SAKURA_KMS_PRIVATE_KEY` | | The private key itself instead of a file (line breaks may be written as `\n`) |
| `SAKURA_KMS_ACCESS_TOKEN` | | API key: the access token |
| `SAKURA_KMS_ACCESS_TOKEN_SECRET` | | API key: the secret |
| `SAKURA_KMS_ACCESS_TOKEN_SECRET_FILE` | | A file with the secret instead |
| `SAKURA_KMS_CACHE_TTL` | `5m` | How long an intermediate key is used after the KMS opened it (`0` to `1h`). It is how long a running server reads on after the KMS key is suspended. `0`: the KMS is asked for every object, which is slow (see Notes) |
| `SAKURA_KMS_TIMEOUT` | `10s` | One call with its retries. Keep `limits.timeout` in `pinion-plugin.yaml` (15s) above it |
| `SAKURA_KMS_ENDPOINT`, `SAKURA_KMS_TOKEN_ENDPOINT` | the service | Other API and token URLs (tests). `https`, or `http` on 127.0.0.1 only |

Set either the service principal or the API key, not both. Credentials are never logged, and errors name variables, not their values.

With Docker, mount the plugin directory and the private key read-only and pass the variables:

```sh
docker run -d --name pinion -p 9000:9000 -p 9001:9001 -v /srv/pinion/data:/data \
  -v /srv/pinion/plugins:/plugins:ro -v /srv/pinion/keys/sakura-sp.pem:/keys/sakura-sp.pem:ro \
  -e PINION_PLUGINS_DIR=/plugins -e PINION_KMS_PLUGIN=kms-sakura --env-file /srv/pinion/keys/pinion.env \
  ghcr.io/paps-jp/pinion:TAG
```

The executable needs the execute bit, and the user of the container (65532 in the image) must be able to read the key file. To try the settings in the image before the server uses them:

```sh
docker run --rm --env-file /srv/pinion/keys/pinion.env -v /srv/pinion/plugins:/plugins:ro \
  -v /srv/pinion/keys/sakura-sp.pem:/keys/sakura-sp.pem:ro \
  --entrypoint /plugins/kms-sakura/pinion-kms-sakura ghcr.io/paps-jp/pinion:TAG check
```

## What it does

The KMS has no operation that makes a data key, takes seconds for a call and answers calls one after another (see Notes). So the plugin does not ask it for every object. It keeps an **intermediate key**:

- **The intermediate key** is 32 random bytes the plugin makes, one for each KMS key in use. The KMS encrypts it (AES-256-GCM); only this wrapped form is stored, in the plugin's data directory under the server's data directory. The key itself exists in memory only.
- **Write.** Pinion asks for the key-encryption key of each new object. The plugin makes 32 random bytes and seals them on the machine with a key derived from the intermediate key (HKDF-SHA256 with a fresh salt, then AES-256-GCM), bound to the bucket, object key and key ID. The sealed form is `sakura-kms:v2:<resource ID>:<salt and sealed key>:<wrapped intermediate key>`; Pinion stores it in the object's metadata. No call to the KMS.
- **Read.** Pinion hands the sealed form back. The plugin opens it with the intermediate key and returns the key only for the object it was sealed for. No call to the KMS, unless the intermediate key is not in memory: then the KMS opens the wrapped form that came with the object. So an object needs nothing but its metadata and the KMS, also on another server or after the data directory of the plugin is lost.
- **Asking the KMS again.** An intermediate key is used for `SAKURA_KMS_CACHE_TTL` (5 minutes) after the KMS last opened it. Then the plugin forgets it and the next call has the KMS open it again; if the KMS refuses, the call fails. In the second half of that time, a call also asks the KMS in the background, so a server in use does not wait and a short outage of the KMS goes unnoticed. A server that is switched off holds nothing: at its next start the KMS must open the intermediate key before any object is read.
- **Which KMS key.** New objects use `SAKURA_KMS_KEY_ID`, or the key `SAKURA_KMS_KEYS` gives for the SSE-KMS key ID of the request or the bucket (`pinion encrypt set ALIAS/BUCKET kms:NAME`); other key IDs are refused. Reads use the resource ID stored with the object, so objects stay readable after the settings point to another key, as long as the credentials may still use the old one.
- **Rotation** of the KMS key needs nothing here: the KMS decrypts ciphertexts of earlier key material.
- **At start** the plugin logs its settings (no credentials) and has the KMS open the intermediate key as a check; the result is in the server log. `pinion plugin status ALIAS` shows calls, failures and the last error.

## When the key is suspended, or the KMS cannot be reached

| Situation | A server that is running | A server that starts (after a theft, a power cut, a restart) |
|---|---|---|
| Key enabled | reads and writes | reads and writes |
| Key suspended ("一時停止中"), scheduled for deletion, or the role or credentials withdrawn | reads and writes for at most `SAKURA_KMS_CACHE_TTL` more, then both fail | reads and writes fail from the start |
| Key restricted ("制限中": decrypt only) | reads and writes | reads work; writes work if the wrapped intermediate key is in the data directory, else fail |
| KMS or network down | as with a suspended key; an outage shorter than half of `SAKURA_KMS_CACHE_TTL` is not noticed | fail until the KMS answers |

So the time that matters for a stolen machine is zero: once it lost power, nothing on its disks opens the objects until the KMS agrees. `SAKURA_KMS_CACHE_TTL` is how long a machine that is still running (and whoever can read the plugin's memory) keeps access after you suspend the key. Restarting the server ends that at once.

Nothing is lost while the key exists: enable the key again and the objects read again. **Deleting the KMS key makes every object sealed under it unreadable for good**; neither Pinion nor the plugin keeps a copy of any key. Objects that are not encrypted, SSE-C objects and objects encrypted by the built-in KMS (`PINION_KMS_SECRET_KEY`) do not involve the plugin.

No answer, HTTP 429 and 5xx are tried again (3 tries, short waits, `Retry-After` up to 2 s); other answers are not. A service principal's access token (valid an hour) is renewed a minute early, and once more at once if the service refuses it; a refused sign-in is not repeated for 10 seconds. After 5 failed calls in a row Pinion stops calling a plugin for 30 seconds (see abi-v1.md), so the first reads after the key is enabled again may still fail for up to half a minute.

## Notes

- **Do not rename the plugin** (`name:` in the manifest, `PINION_KMS_PLUGIN`) once objects are written: every object records the name of the plugin that sealed its key and is read only through a plugin of that name.
- Objects written before the plugin was configured stay as they are (plain, or sealed by the built-in KMS, which still needs `PINION_KMS_SECRET_KEY` to read them). Copy an object onto itself to seal it again with the plugin (see "Switching keys" in the encryption page).
- A server whose `PINION_KMS_PLUGIN` names a plugin that is not loaded does not start. With wrong or missing settings the plugin still starts and fails each call with the reason, so the rest of the server keeps working.
- The plugin and the settings are needed on every node of a distributed deployment.
- Text search of contents cannot index a bucket whose keys come from a KMS plugin yet. Replication and backups to another server send objects decrypted (over TLS); how they are stored there is up to that server.
- The KMS is slow, which is why the plugin does not ask it for every object. Measured in December 2026: an encrypt took about 2.3 seconds and a decrypt about 1.1 seconds, and calls made at the same time were answered one after another (16 at once all ran into the 10 second timeout). The service publishes no limits. With `SAKURA_KMS_CACHE_TTL=0` every write and every read of an object, and every part of a multipart upload, waits for one decrypt.
- The wrapped intermediate keys are in `DATA/.pinion.sys/plugin-data/kms-sakura/intermediate-<resource ID>.wrapped`, one small text file per KMS key. They are useless without the KMS and need no protection of their own. If one is lost, the server makes a new intermediate key; the objects stay readable, because each carries the wrapped key it needs. To have a new intermediate key made (for example after the KMS key was rotated), move the file away and restart the server.
- Errors of the service are passed to the server log with the HTTP status. How the service answers for a suspended key is not documented; the plugin treats every answer but 200 as a failure and does not depend on the status.

## Tests

```sh
go test ./...          # against a mock of the API (internal/sakuramock); TestWithPinion builds and starts a Pinion server
go test -short ./...   # without the server
```
