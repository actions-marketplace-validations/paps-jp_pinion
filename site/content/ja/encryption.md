---
title: 暗号化
description: SSE-S3・SSE-KMS・SSE-C でオブジェクトを暗号化して保存します。鍵の仕組み、マスター鍵の設定、バケットの既定の暗号化、外部の KMS を説明します。
---

サーバー側の暗号化（SSE：Server-Side Encryption）は、オブジェクトをディスクに書く前にサーバーが暗号化し、読み出すときに復号する仕組みです。ディスクやバックアップの媒体が盗まれても、鍵がなければ中身は読めません。Pinion は S3 と同じ 3 つの方式（SSE-S3、SSE-KMS、SSE-C）に対応しています。クライアントから見ると普通の読み書きと同じで、範囲を指定した読み出しやマルチパートアップロードもそのまま使えます。

## 3 つの方式

| 方式 | 鍵を持つもの | 指定のしかた | 必要な設定 |
|---|---|---|---|
| SSE-S3 | サーバー（マスター鍵） | `x-amz-server-side-encryption: AES256`、またはバケットの既定 | `PINION_KMS_SECRET_KEY` |
| SSE-KMS | サーバー（名前を付けた鍵ごと） | `x-amz-server-side-encryption: aws:kms` と鍵 ID、またはバケットの既定 | `PINION_KMS_SECRET_KEY`（と `pinion admin kms key create`） |
| SSE-C | 利用者。リクエストのたびに鍵を送ります | `x-amz-server-side-encryption-customer-*` ヘッダー | HTTPS |

SSE-S3 は、サーバーの既定の鍵で暗号化します。SSE-KMS は、部署や用途ごとに名前を付けた鍵を使い分けられます。SSE-C は、利用者が自分で管理する鍵で暗号化し、サーバーには鍵を保存しません。

## 鍵の仕組み

- オブジェクト（バージョン）ごとに、ランダムな 256 ビットのデータ鍵を作ります。
- データは 64 KiB ずつに区切り、それぞれを AES-256-GCM で暗号化します。区切りごとに改ざんの検知用の値が付くので、並べ替えや切り詰めにも気づけます。範囲を指定した読み出しでは、必要な区切りだけを読んで復号します。
- データ鍵は、鍵を暗号化するための鍵（KEK）で包んで（暗号化して）、オブジェクトのメタデータに保存します。包むときにバケット名とキーも結び付けるので、包んだ鍵を別のオブジェクトに移しても使えません。平文のデータ鍵はディスクに書きません。
- SSE-S3 と SSE-KMS の KEK は、マスター鍵から HKDF（鍵を導き出す標準の方法）で、鍵の名前ごとに導き出します。名前を付けた鍵の中身は保存せず、名前の一覧だけを保存します。
- SSE-C の KEK は、利用者が送った鍵から HKDF で導き出します。サーバーに残すのは、鍵が一致するかを確かめるための MD5 だけです。

## マスター鍵を設定する

SSE-S3 と SSE-KMS を使うには、サーバーにマスター鍵を設定します。

1. 32 バイトのランダムな鍵を作り、`名前:base64` の形にします。名前は SSE-S3 の既定の鍵の名前になります。

   ```sh
   export PINION_KMS_SECRET_KEY="my-key:$(openssl rand -base64 32)"
   ```

2. 同じ値を、安全な場所（パスワードマネージャーや金庫など）に控えます。

3. サーバーを起動します。MinIO と同じ `MINIO_KMS_SECRET_KEY` も同じ形式で使えます。

   ```sh
   pinion server /data
   ```

4. 設定されたかを確かめます。

   ```sh
   pinion admin kms status local
   ```

   ```text
   KMS: configured, default key my-key
     my-key
   ```

   設定がないと、次のように表示されます。

   ```text
   KMS: not configured (set PINION_KMS_SECRET_KEY=name:base64-of-32-bytes on every node to enable SSE-S3 and SSE-KMS)
   ```

| 項目 | 形式 |
|---|---|
| 値 | `名前:base64`（例 `my-key:AAAA...=`） |
| 名前 | 英数字で始まり、英数字・`.`・`_`・`-` が続く、64 文字まで |
| 鍵 | 32 バイト（256 ビット）を標準の base64 で書いたもの |

> [!WARNING]
> 複数のノードで動かすときは、すべてのノードに同じ値を設定してください。名前を付けた鍵の一覧は、クラスタ全体で共有されます。

## バケットの既定の暗号化を設定する

バケットに既定の暗号化を設定すると、SSE のヘッダーが付いていない書き込みも暗号化されます。

1. 方式を設定します。`s3` は SSE-S3、`kms:鍵の名前` は SSE-KMS です。`kms` だけを書くと、マスター鍵の名前を使います。

   ```sh
   pinion encrypt set local/secrets s3
   pinion encrypt set local/finance kms:team-a
   ```

   ```text
   New objects in `local/secrets` are encrypted (s3).
   New objects in `local/finance` are encrypted (kms:team-a).
   ```

2. 設定を確かめます。

   ```sh
   pinion encrypt info local/finance
   ```

   ```text
   Default encryption of `local/finance`: SSE-KMS (key team-a)
   ```

3. 外すときは `clear` です。すでに暗号化したオブジェクトは暗号化されたまま残ります。

   ```sh
   pinion encrypt clear local/secrets
   ```

   ```text
   Default encryption removed from `local/secrets` (existing objects stay encrypted).
   ```

既定の暗号化は、設定したあとに書くオブジェクトにだけ効きます。リクエストに SSE のヘッダーが付いているときは、ヘッダーの指定を優先します。

## SSE-KMS の鍵を追加する

部署や用途ごとに鍵を分けると、鍵の名前でアクセスの範囲を表せます。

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

鍵の中身はマスター鍵と名前から導き出すので、サーバーに保存されるのは名前だけです。作っていない名前を指定すると、`unknown KMS key` のエラーになります。鍵を消すコマンドはありません。

## オブジェクトごとに指定する

aws CLI では、書き込むときに方式を指定できます。

```sh
export AWS_ENDPOINT_URL=http://127.0.0.1:9000

aws s3 cp report.pdf s3://docs/report.pdf --sse AES256                             # SSE-S3
aws s3 cp report.pdf s3://finance/report.pdf --sse aws:kms --sse-kms-key-id team-a # SSE-KMS
aws s3api head-object --bucket finance --key report.pdf                            # ServerSideEncryption と SSEKMSKeyId を確かめる
```

バケットの既定の暗号化も、aws CLI から設定できます。

```sh
aws s3api put-bucket-encryption --bucket finance --server-side-encryption-configuration \
  '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"aws:kms","KMSMasterKeyID":"team-a"}}]}'
aws s3api get-bucket-encryption --bucket finance
aws s3api delete-bucket-encryption --bucket finance
```

SSE-KMS では、暗号化コンテキスト（`x-amz-server-side-encryption-context`、base64 で書いた JSON）も指定できます。指定したコンテキストはデータ鍵に結び付けられます。鍵 ID は、`pinion admin kms key create` で作った `team-a` のような名前で指定します。鍵 ID を省くと、マスター鍵の名前を使います。

## SSE-C（利用者が鍵を渡す）

SSE-C では、書き込みと読み出しのたびに、利用者が 256 ビットの鍵を送ります。サーバーは鍵を保存しないので、鍵を送らないと読めません。

1. 32 バイトの鍵をファイルに作り、安全に保管します。

   ```sh
   openssl rand 32 > sse-c.key
   ```

2. 鍵を付けて書き込みます。SSE-C は HTTPS で接続したときだけ使えます。

   ```sh
   export AWS_ENDPOINT_URL=https://pinion.example.com:9000
   aws s3 cp secret.zip s3://vault/secret.zip --sse-c AES256 --sse-c-key fileb://sse-c.key
   ```

3. 読み出すときも、同じ鍵を付けます。

   ```sh
   aws s3 cp s3://vault/secret.zip ./secret.zip --sse-c AES256 --sse-c-key fileb://sse-c.key
   ```

鍵を付けずに読むと `InvalidRequest`、違う鍵では `AccessDenied` になります。CopyObject では、コピー元の鍵を `x-amz-copy-source-server-side-encryption-customer-*` ヘッダーで渡します。

平文の HTTP で SSE-C を使うと、次のエラーになります。鍵がネットワークをそのまま流れてしまうためです。

```text
InvalidRequest: Requests specifying Server Side Encryption with Customer provided keys must be made over a secure connection.
```

HTTPS の設定は[本番での運用](/operations/)を見てください。テストのためだけに HTTP で試すときは、サーバーを `PINION_SSEC_INSECURE=1` で起動します（`--dev` のときは常に許可されます）。

> [!CAUTION]
> SSE-C の鍵をなくすと、そのオブジェクトは誰にも復号できません。Pinion は鍵を保存していないので、管理者でも取り戻せません。

## 外部の KMS を使う

Vault やクラウドの KMS、HSM など、外部の鍵管理システムで鍵を管理したいときは、`kms/v1` のプラグインを使います。プラグインがオブジェクトごとの KEK を発行し、Pinion は封をした（暗号化した）形だけを保存します。読み出すたびに、プラグインに封を開けてもらいます。

1. `kms/v1` のプラグインを用意します。ひな形は `pinion plugin new NAME --type kms --lang go` で作れます。Go の SDK には、ファイルのマスター鍵で封をするサンプル（`sdk/go/examples/kms-file`）があります。さくらのクラウドの KMS には、ビルドすれば使えるプラグイン [`plugins/kms-sakura`](https://github.com/paps-jp/pinion/tree/main/plugins/kms-sakura) がリポジトリにあります。KMS キーが有効な間だけ、オブジェクトを読めます。
2. プラグインのディレクトリを指定し、使う KMS プラグインの名前を `PINION_KMS_PLUGIN` に設定して起動します。

   ```sh
   PINION_PLUGINS_DIR=/etc/pinion/plugins PINION_KMS_PLUGIN=vault-kms pinion server /data
   ```

3. プラグインの状態を確かめます。

   ```sh
   pinion plugin status local
   ```

`PINION_KMS_PLUGIN` を設定すると、新しく書く SSE-S3 と SSE-KMS のオブジェクトの鍵はすべてプラグインが発行します。SSE-KMS の鍵 ID は、そのままプラグインに渡ります。`PINION_KMS_PLUGIN` には `PINION_PLUGINS_DIR` が必要です。プラグインの作り方は[プラグイン](/plugins/)と [docs/plugins/abi-v1.md](https://github.com/paps-jp/pinion/blob/main/docs/plugins/abi-v1.md) にあります。

> [!WARNING]
> プラグインで暗号化したオブジェクトは、そのプラグインが動いていないと読めません。プラグインが落ちたり応答しなかったりすると、そのオブジェクトの読み書きは失敗します。組み込みの KMS で暗号化した既存のオブジェクトを読むには、引き続き `PINION_KMS_SECRET_KEY` が必要です。

## 鍵を切り替える

現在のリリースには、マスター鍵を入れ替える（ローテーションする）機能はありません。`PINION_KMS_SECRET_KEY` の値（名前と鍵の両方）は、一度決めたら変えないでください。

使う鍵の名前を切り替えることはできます。オブジェクトを同じ場所に、新しい鍵を指定してコピーすると、新しいデータ鍵と新しい KEK で暗号化し直されます。

```sh
pinion admin kms key create local team-b
aws s3api copy-object --bucket finance --key report.pdf --copy-source finance/report.pdf \
  --server-side-encryption aws:kms --ssekms-key-id team-b
```

バケットにバージョニングがあると、古いバージョンは前の鍵のまま残ります。

## マスター鍵をなくしたとき

> [!CAUTION]
> マスター鍵（`PINION_KMS_SECRET_KEY` の値）をなくすと、SSE-S3 と SSE-KMS で暗号化したすべてのオブジェクトが、二度と読めなくなります。名前を付けた鍵もマスター鍵から導き出しているので、同時に失われます。Pinion にも、ほかの誰にも取り戻す方法はありません。`pinion admin backup-config` のバックアップにもマスター鍵は含まれません。

次のことを守ってください。

- マスター鍵は、サーバーとは別の安全な場所に控えます。
- 名前を付けた鍵の名前も控えます。マスター鍵が同じなら、新しいサーバーで `pinion admin kms key create` で同じ名前を作り直せば、同じ鍵になります。
- `PINION_KMS_SECRET_KEY` を設定せずに起動すると、暗号化したオブジェクトの読み書きは `InvalidRequest`（KMS の鍵がない）で失敗します。違う鍵で起動すると、復号できずにエラーになります。どちらもデータは壊れていないので、正しい値で起動し直せば読めます。

## ほかの機能との関係

| 機能 | 暗号化との関係 |
|---|---|
| ETag | SSE-S3 では平文の MD5 です。SSE-KMS と SSE-C では MD5 ではありません（S3 と同じ） |
| [レプリケーション](/replication/) | SSE-S3・SSE-KMS のオブジェクトは復号して送ります。複製先で暗号化するかは、複製先のバケットの設定で決まります。送り先には HTTPS で接続してください。SSE-C のオブジェクトはサーバーに鍵がないので複製できません（状態は FAILED） |
| `pinion verify` | 1 ドライブの構成では、暗号化したオブジェクトはサイズだけを確かめます。中身は読み出すときに AES-GCM で検証され、壊れていると読み出しがエラーになります |
| [移行](/migration/) | `pinion migrate run` は S3 の API で読み書きするので、移行先のバケットの既定の暗号化で暗号化し直されます |

## 設定の一覧

| 環境変数 | MinIO の名前 | 既定値 | 意味 |
|---|---|---|---|
| `PINION_KMS_SECRET_KEY` | `MINIO_KMS_SECRET_KEY` | なし | マスター鍵（`名前:base64 の 32 バイト`）。SSE-S3 と SSE-KMS に必要 |
| `PINION_KMS_PLUGIN` | | なし | 新しいオブジェクトの鍵を発行する `kms/v1` プラグインの名前 |
| `PINION_PLUGINS_DIR` | | なし | プラグインのディレクトリ（`--plugins-dir`）。`PINION_KMS_PLUGIN` に必要 |
| `PINION_SSEC_INSECURE` | | なし | `1` で、平文の HTTP でも SSE-C を受け付けます（テスト専用。`--dev` では常に許可） |

| コマンド | 意味 |
|---|---|
| `pinion encrypt set ALIAS/BUCKET s3` | バケットの既定を SSE-S3 にします |
| `pinion encrypt set ALIAS/BUCKET kms[:KEY]` | バケットの既定を SSE-KMS にします |
| `pinion encrypt info ALIAS/BUCKET` | バケットの既定の暗号化を表示します |
| `pinion encrypt clear ALIAS/BUCKET` | バケットの既定の暗号化を外します |
| `pinion admin kms status ALIAS` | KMS の状態と鍵の一覧を表示します（`kms key ls` も同じ） |
| `pinion admin kms key create ALIAS NAME` | SSE-KMS の鍵を追加します |

## トラブルシューティング

| エラー | 原因と対処 |
|---|---|
| `InvalidRequest: Server-side encryption with SSE-S3 or SSE-KMS needs a KMS key on the server.` | サーバーに `PINION_KMS_SECRET_KEY` がありません。設定して起動し直すか、SSE-C を使います |
| `InvalidArgument: unknown KMS key "..."` | その名前の鍵がありません。`pinion admin kms key create` で作るか、`pinion admin kms status` で名前を確かめます |
| `KMS secret key: want name:base64 ...` / `the key must be 32 bytes, base64-encoded` | `PINION_KMS_SECRET_KEY` の形式が違います。`名前:` のあとに、32 バイトを base64 で書いた値を続けます |
| `InvalidRequest: Requests specifying Server Side Encryption with Customer provided keys must be made over a secure connection.` | SSE-C は HTTPS が必要です |
| `InvalidRequest: The object was stored using a form of Server Side Encryption. ...` | SSE-C のオブジェクトを鍵なしで読もうとしました。同じ鍵を付けて読みます |
| `AccessDenied: The provided customer key does not match the key used to encrypt the object.` | SSE-C の鍵が、書き込んだときの鍵と違います |
| `The object was encrypted by the KMS plugin ..., which is not configured.` | プラグインで暗号化したオブジェクトです。`PINION_KMS_PLUGIN` とプラグインを設定して起動します |

## 関連

- [データを守る](/data-protection/)：設定のバックアップ（マスター鍵は含まれません）。
- [本番での運用](/operations/)：TLS（HTTPS）の設定。
- [プラグイン](/plugins/)：`kms/v1` プラグインの作り方。
- [環境変数](/reference/environment/)、[エラーコード](/reference/errors/)
