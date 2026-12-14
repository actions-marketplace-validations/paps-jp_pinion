---
title: Encryption
description: Store objects encrypted with SSE-S3, SSE-KMS or SSE-C. How the keys work, setting the master key, bucket default encryption and external key managers.
---

Server-side encryption (SSE) means the server encrypts an object before writing it to disk and decrypts it when it is read. If a disk or a backup medium is stolen, its content cannot be read without the key. Pinion supports the same three methods as S3: SSE-S3, SSE-KMS and SSE-C. For clients nothing changes: range reads and multipart uploads work as usual.

## Three methods

| Method | Who holds the key | How it is requested | Required setup |
|---|---|---|---|
| SSE-S3 | The server (master key) | `x-amz-server-side-encryption: AES256`, or the bucket default | `PINION_KMS_SECRET_KEY` |
| SSE-KMS | The server (one named key per use) | `x-amz-server-side-encryption: aws:kms` and a key ID, or the bucket default | `PINION_KMS_SECRET_KEY` (and `pinion admin kms key create`) |
| SSE-C | The user, who sends the key with every request | `x-amz-server-side-encryption-customer-*` headers | HTTPS |

SSE-S3 encrypts with the server's default key. SSE-KMS lets you use separate named keys per team or purpose. SSE-C encrypts with a key you manage yourself; the server never stores it.

## How the keys work

- Every object (version) gets its own random 256-bit data key.
- The data is cut into 64 KiB chunks, and each chunk is encrypted with AES-256-GCM. Each chunk carries an authentication tag, so reordering or truncation is detected. A range read reads and decrypts only the chunks it needs.
- The data key is wrapped (encrypted) with a key-encryption key (KEK) and stored in the object's metadata. The wrapping is bound to the bucket and key names, so a wrapped key moved to another object is useless. The plaintext data key is never written to disk.
- For SSE-S3 and SSE-KMS, the KEK of each key name is derived from the master key with HKDF (a standard key derivation function). The named keys themselves are never stored; only the list of names is.
- For SSE-C, the KEK is derived with HKDF from the key the user sends. The server keeps only its MD5, to check that the same key is used again.

## Set the master key

SSE-S3 and SSE-KMS need a master key on the server.

1. Generate 32 random bytes and write them as `name:base64`. The name becomes the name of the default SSE-S3 key.

   ```sh
   export PINION_KMS_SECRET_KEY="my-key:$(openssl rand -base64 32)"
   ```

2. Store the same value somewhere safe (a password manager, a safe).

3. Start the server. MinIO's `MINIO_KMS_SECRET_KEY` is accepted in the same format.

   ```sh
   pinion server /data
   ```

4. Check that it is configured.

   ```sh
   pinion admin kms status local
   ```

   ```text
   KMS: configured, default key my-key
     my-key
   ```

   Without a master key it shows:

   ```text
   KMS: not configured (set PINION_KMS_SECRET_KEY=name:base64-of-32-bytes on every node to enable SSE-S3 and SSE-KMS)
   ```

| Part | Format |
|---|---|
| Value | `name:base64` (e.g. `my-key:AAAA...=`) |
| Name | Starts with a letter or digit, followed by letters, digits, `.`, `_` or `-`; up to 64 characters |
| Key | 32 bytes (256 bits) in standard base64 |

> [!WARNING]
> On a multi-node cluster, set the same value on every node. The list of named keys is shared across the cluster.

## Set a bucket's default encryption

With default encryption on a bucket, writes without SSE headers are encrypted too.

1. Set the method. `s3` is SSE-S3, `kms:KEY` is SSE-KMS. Plain `kms` uses the master key's name.

   ```sh
   pinion encrypt set local/secrets s3
   pinion encrypt set local/finance kms:team-a
   ```

   ```text
   New objects in `local/secrets` are encrypted (s3).
   New objects in `local/finance` are encrypted (kms:team-a).
   ```

2. Check the setting.

   ```sh
   pinion encrypt info local/finance
   ```

   ```text
   Default encryption of `local/finance`: SSE-KMS (key team-a)
   ```

3. Remove it with `clear`. Objects already encrypted stay encrypted.

   ```sh
   pinion encrypt clear local/secrets
   ```

   ```text
   Default encryption removed from `local/secrets` (existing objects stay encrypted).
   ```

Default encryption applies only to objects written after it is set. When a request carries SSE headers, the headers win.

## Add SSE-KMS keys

Separate keys per team or purpose let a key name stand for a scope of access.

```sh
pinion admin kms key create local team-a
pinion admin kms key ls local
```

```text
Created KMS key "team-a" (use it with SSE-KMS or `pinion encrypt set ALIAS/BUCKET kms:team-a`).
KMS: configured, default key my-key
  my-key
  team-a
```

The key itself is derived from the master key and the name, so only the name is stored on the server. A name that was never created fails with `unknown KMS key`. There is no command to delete a key.

## Request encryption per object

With the aws CLI, give the method when writing.

```sh
export AWS_ENDPOINT_URL=http://127.0.0.1:9000

aws s3 cp report.pdf s3://docs/report.pdf --sse AES256                             # SSE-S3
aws s3 cp report.pdf s3://finance/report.pdf --sse aws:kms --sse-kms-key-id team-a # SSE-KMS
aws s3api head-object --bucket finance --key report.pdf                            # check ServerSideEncryption and SSEKMSKeyId
```

Bucket default encryption can be managed from the aws CLI as well.

```sh
aws s3api put-bucket-encryption --bucket finance --server-side-encryption-configuration \
  '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"aws:kms","KMSMasterKeyID":"team-a"}}]}'
aws s3api get-bucket-encryption --bucket finance
aws s3api delete-bucket-encryption --bucket finance
```

SSE-KMS also accepts an encryption context (`x-amz-server-side-encryption-context`, base64-encoded JSON), which is bound to the data key. The key ID is a name created with `pinion admin kms key create`, such as `team-a`. Without a key ID, the master key's name is used.

## SSE-C (customer-provided keys)

With SSE-C, the user sends a 256-bit key with every write and read. The server does not store the key, so the object cannot be read without it.

1. Create a 32-byte key file and keep it safe.

   ```sh
   openssl rand 32 > sse-c.key
   ```

2. Write with the key. SSE-C works only over HTTPS.

   ```sh
   export AWS_ENDPOINT_URL=https://pinion.example.com:9000
   aws s3 cp secret.zip s3://vault/secret.zip --sse-c AES256 --sse-c-key fileb://sse-c.key
   ```

3. Read with the same key.

   ```sh
   aws s3 cp s3://vault/secret.zip ./secret.zip --sse-c AES256 --sse-c-key fileb://sse-c.key
   ```

Reading without the key fails with `InvalidRequest`, and with a different key with `AccessDenied`. For CopyObject, pass the source key in the `x-amz-copy-source-server-side-encryption-customer-*` headers.

SSE-C over plain HTTP is refused, because the key would cross the network in the clear:

```text
InvalidRequest: Requests specifying Server Side Encryption with Customer provided keys must be made over a secure connection.
```

See [Operations](/operations/) for setting up HTTPS. For tests over HTTP only, start the server with `PINION_SSEC_INSECURE=1` (always allowed with `--dev`).

> [!CAUTION]
> If you lose an SSE-C key, nobody can decrypt the object. Pinion does not keep the key, so not even an administrator can get it back.

## Use an external key manager

To manage keys in an external system such as Vault, a cloud KMS or an HSM, use a `kms/v1` plugin. The plugin issues a KEK for every object, and Pinion stores only its sealed (encrypted) form. Every read asks the plugin to unseal it.

1. Get a `kms/v1` plugin. `pinion plugin new NAME --type kms --lang go` creates a skeleton, and the Go SDK has a sample that seals keys with a master key from a file (`sdk/go/examples/kms-file`). For the KMS of SAKURA Cloud, the repository has a plugin ready to build, [`plugins/kms-sakura`](https://github.com/paps-jp/pinion/tree/main/plugins/kms-sakura): the objects can be read only while the KMS key is enabled.
2. Start the server with the plugin directory and the name of the KMS plugin in `PINION_KMS_PLUGIN`.

   ```sh
   PINION_PLUGINS_DIR=/etc/pinion/plugins PINION_KMS_PLUGIN=vault-kms pinion server /data
   ```

3. Check the plugin.

   ```sh
   pinion plugin status local
   ```

With `PINION_KMS_PLUGIN` set, the plugin issues the keys of all new SSE-S3 and SSE-KMS objects. SSE-KMS key IDs are passed to the plugin as they are. `PINION_KMS_PLUGIN` requires `PINION_PLUGINS_DIR`. Writing plugins is covered in [Plugins](/plugins/) and [docs/plugins/abi-v1.md](https://github.com/paps-jp/pinion/blob/main/docs/plugins/abi-v1.md).

> [!WARNING]
> Objects encrypted by a plugin cannot be read while that plugin is not running. If the plugin crashes or does not answer, reads and writes of those objects fail. Existing objects encrypted by the built-in KMS still need `PINION_KMS_SECRET_KEY` to be read.

## Switch keys

This release has no way to replace (rotate) the master key. Once chosen, do not change the value of `PINION_KMS_SECRET_KEY` (neither the name nor the key).

You can switch the key name an object uses. Copy the object onto itself with a new key, and it is encrypted again with a new data key and a new KEK.

```sh
pinion admin kms key create local team-b
aws s3api copy-object --bucket finance --key report.pdf --copy-source finance/report.pdf \
  --server-side-encryption aws:kms --ssekms-key-id team-b
```

In a versioned bucket, older versions keep the previous key.

## If the master key is lost

> [!CAUTION]
> If you lose the master key (the value of `PINION_KMS_SECRET_KEY`), every object encrypted with SSE-S3 or SSE-KMS becomes unreadable for good. Named keys are derived from the master key, so they are lost with it. Neither Pinion nor anyone else can recover them. Backups made with `pinion admin backup-config` do not contain the master key.

Follow these rules:

- Keep the master key somewhere safe, apart from the server.
- Write down the names of your named keys too. With the same master key, creating the same names again with `pinion admin kms key create` on a new server gives the same keys.
- Starting without `PINION_KMS_SECRET_KEY` makes reads and writes of encrypted objects fail with `InvalidRequest` (no KMS key). Starting with a different key makes them fail because they cannot be decrypted. In both cases the data is intact; restart with the right value and it can be read again.

## How it interacts with other features

| Feature | Interaction with encryption |
|---|---|
| ETag | For SSE-S3 it is the MD5 of the plaintext. For SSE-KMS and SSE-C it is not an MD5 (as in S3) |
| [Replication](/replication/) | SSE-S3 and SSE-KMS objects are decrypted and sent; whether the replica is encrypted depends on the destination bucket's settings. Reach the destination over HTTPS. SSE-C objects cannot be replicated because the server has no key (their status is FAILED) |
| `pinion verify` | On a single drive, only the size of encrypted objects is checked. Their content is authenticated with AES-GCM when read, and damaged data makes the read fail |
| [Migration](/migration/) | `pinion migrate run` reads and writes through the S3 API, so objects are encrypted again according to the target bucket's default encryption |

## Settings

| Environment variable | MinIO name | Default | Meaning |
|---|---|---|---|
| `PINION_KMS_SECRET_KEY` | `MINIO_KMS_SECRET_KEY` | none | The master key (`name:base64 of 32 bytes`); required for SSE-S3 and SSE-KMS |
| `PINION_KMS_PLUGIN` | | none | Name of the `kms/v1` plugin that issues the keys of new objects |
| `PINION_PLUGINS_DIR` | | none | Plugin directory (`--plugins-dir`); required by `PINION_KMS_PLUGIN` |
| `PINION_SSEC_INSECURE` | | none | `1` accepts SSE-C over plain HTTP (tests only; always allowed with `--dev`) |

| Command | Meaning |
|---|---|
| `pinion encrypt set ALIAS/BUCKET s3` | Sets the bucket default to SSE-S3 |
| `pinion encrypt set ALIAS/BUCKET kms[:KEY]` | Sets the bucket default to SSE-KMS |
| `pinion encrypt info ALIAS/BUCKET` | Shows the bucket's default encryption |
| `pinion encrypt clear ALIAS/BUCKET` | Removes the bucket's default encryption |
| `pinion admin kms status ALIAS` | Shows the KMS state and the keys (`kms key ls` does the same) |
| `pinion admin kms key create ALIAS NAME` | Adds an SSE-KMS key |

## Troubleshooting

| Error | Cause and fix |
|---|---|
| `InvalidRequest: Server-side encryption with SSE-S3 or SSE-KMS needs a KMS key on the server.` | The server has no `PINION_KMS_SECRET_KEY`. Set it and restart, or use SSE-C |
| `InvalidArgument: unknown KMS key "..."` | No key has that name. Create it with `pinion admin kms key create`, or check the names with `pinion admin kms status` |
| `KMS secret key: want name:base64 ...` / `the key must be 32 bytes, base64-encoded` | `PINION_KMS_SECRET_KEY` has the wrong format. After `name:`, give 32 bytes in base64 |
| `InvalidRequest: Requests specifying Server Side Encryption with Customer provided keys must be made over a secure connection.` | SSE-C needs HTTPS |
| `InvalidRequest: The object was stored using a form of Server Side Encryption. ...` | An SSE-C object was read without its key. Send the same key |
| `AccessDenied: The provided customer key does not match the key used to encrypt the object.` | The SSE-C key differs from the one used to write |
| `The object was encrypted by the KMS plugin ..., which is not configured.` | The object was encrypted by a plugin. Start with `PINION_KMS_PLUGIN` and the plugin |

## Related

- [Protect data](/data-protection/): configuration backups (they do not include the master key).
- [Operations](/operations/): setting up TLS (HTTPS).
- [Plugins](/plugins/): writing `kms/v1` plugins.
- [Environment variables](/reference/environment/), [Error codes](/reference/errors/)
