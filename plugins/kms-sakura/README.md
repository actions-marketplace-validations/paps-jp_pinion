# pinion-kms-sakura

A `kms/v1` plugin for Pinion ([docs/plugins/abi-v1.md](../../docs/plugins/abi-v1.md)): the keys of encrypted objects (SSE-S3 and SSE-KMS) are sealed by a key of [SAKURA Cloud KMS](https://manual.sakura.ad.jp/cloud/appliance/kms/index.html). The server stores only the sealed form and asks the KMS to open it on every read, so the objects can be read only while the KMS key is enabled: suspend the key in the control panel and a stolen or seized machine cannot read them. License: MIT OR Apache-2.0, like Pinion. Standard library only.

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
| `SAKURA_KMS_CACHE_TTL` | `0` | How long an opened key is kept in memory (up to `1h`). `0`: not at all |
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

- **Write.** Pinion asks for the key-encryption key of each new object. The KMS has no operation that makes a data key, so the plugin makes 32 random bytes, has the KMS encrypt them (AES-256-GCM) together with a hash of the bucket, object key and key ID, and returns the key and the sealed form `sakura-kms:v1:<resource ID>:<ciphertext>`. Pinion stores the sealed form in the object's metadata. One call to the KMS per object (or multipart upload).
- **Read.** Pinion hands the sealed form back; the plugin has the KMS decrypt it and returns the key only if the hash matches the object asked for. One call to the KMS per read (GET, a ranged GET, the source of a copy, a replication) and per part of a multipart upload (each part opens the upload's key), unless `SAKURA_KMS_CACHE_TTL` is set: with it, the parts of an upload and repeated reads of an object ask the KMS once per period.
- **Which KMS key.** New objects use `SAKURA_KMS_KEY_ID`, or the key `SAKURA_KMS_KEYS` gives for the SSE-KMS key ID of the request or the bucket (`pinion encrypt set ALIAS/BUCKET kms:NAME`); other key IDs are refused. Reads use the resource ID stored with the object, so objects stay readable after the settings point to another key, as long as the credentials may still use the old one.
- **Rotation** of the KMS key needs nothing here: the KMS decrypts ciphertexts of earlier key material.
- **At start** the plugin logs its settings (no credentials) and seals and opens one key as a check; the result is in the server log. `pinion plugin status ALIAS` shows calls, failures and the last error.

## When the key is suspended, or the KMS cannot be reached

| Situation | Reads of objects sealed by that key | Writes |
|---|---|---|
| Key enabled | work | work |
| Key restricted ("制限中") | work | fail |
| Key suspended ("一時停止中"), scheduled for deletion, or the role or credentials withdrawn | fail at once (with a cache: once the kept keys expire, at most `SAKURA_KMS_CACHE_TTL` later) | fail |
| KMS or network down | fail after 3 tries within `SAKURA_KMS_TIMEOUT` | fail |

Nothing is lost while the key exists: enable the key again and the objects read again. **Deleting the KMS key makes every object it sealed unreadable for good**; neither Pinion nor the plugin keeps a copy of any key. Objects that are not encrypted, SSE-C objects and objects encrypted by the built-in KMS (`PINION_KMS_SECRET_KEY`) do not involve the plugin.

No answer, HTTP 429 and 5xx are tried again (3 tries, short waits, `Retry-After` up to 2 s); other answers are not. A service principal's access token (valid an hour) is renewed a minute early, and once more at once if the service refuses it; a refused sign-in is not repeated for 10 seconds. After 5 failed calls in a row Pinion stops calling a plugin for 30 seconds (see abi-v1.md), so the first reads after the key is enabled again may still fail for up to half a minute.

The cache trades this for speed: with `SAKURA_KMS_CACHE_TTL=60s`, an object read in the last minute can be read for up to a minute after the key is suspended (and by whoever can read the plugin's memory). Keys are kept in memory only, at most 4096 of them, and are gone when the plugin or the machine stops.

## Notes

- **Do not rename the plugin** (`name:` in the manifest, `PINION_KMS_PLUGIN`) once objects are written: every object records the name of the plugin that sealed its key and is read only through a plugin of that name.
- Objects written before the plugin was configured stay as they are (plain, or sealed by the built-in KMS, which still needs `PINION_KMS_SECRET_KEY` to read them). Copy an object onto itself to seal it again with the plugin (see "Switching keys" in the encryption page).
- A server whose `PINION_KMS_PLUGIN` names a plugin that is not loaded does not start. With wrong or missing settings the plugin still starts and fails each call with the reason, so the rest of the server keeps working.
- The plugin and the settings are needed on every node of a distributed deployment.
- Text search of contents cannot index a bucket whose keys come from a KMS plugin yet. Replication and backups to another server send objects decrypted (over TLS); how they are stored there is up to that server.
- The service publishes no limit on the number of calls. Large migrations make one call per object and one per part; if the service starts to answer 429, set `SAKURA_KMS_CACHE_TTL` (it removes the calls per part) or lower the parallelism of the copy.
- Errors of the service are passed to the server log with the HTTP status. How the service answers for a suspended key is not documented; the plugin treats every answer but 200 as a failure and does not depend on the status.

## Tests

```sh
go test ./...          # against a mock of the API (internal/sakuramock); TestWithPinion builds and starts a Pinion server
go test -short ./...   # without the server
```
