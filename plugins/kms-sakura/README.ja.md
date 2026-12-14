# pinion-kms-sakura

Pinion の `kms/v1` プラグインです（契約は [docs/plugins/abi-v1.md](../../docs/plugins/abi-v1.md)）。暗号化したオブジェクト（SSE-S3 と SSE-KMS）の鍵に、[さくらのクラウドの KMS](https://manual.sakura.ad.jp/cloud/appliance/kms/index.html) のキーで封をします。サーバーに残るのは封をした形だけで、読み出すたびに KMS に封を開けてもらいます。そのため、KMS キーが有効な間しかオブジェクトを読めません。サーバーの機械やディスクが盗まれても、コントロールパネルでキーを一時停止すれば中身は読めなくなります。ライセンスは Pinion と同じ MIT OR Apache-2.0 で、標準ライブラリだけで書いてあります。

English: [README.md](README.md)

リリースのアーカイブやイメージには入っていません。自分でビルドして、プラグインのディレクトリに置きます。

```sh
cd plugins/kms-sakura
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o pinion-kms-sakura .
mkdir -p /etc/pinion/plugins/kms-sakura
cp pinion-kms-sakura pinion-plugin.yaml /etc/pinion/plugins/kms-sakura/
```

```sh
export SAKURA_KMS_KEY_ID=110000000000                       # KMS キーのリソース ID
export SAKURA_KMS_SERVICE_PRINCIPAL_ID=113000000000
export SAKURA_KMS_SERVICE_PRINCIPAL_KEY_ID=...              # サービスプリンシパルキーの KID
export SAKURA_KMS_PRIVATE_KEY_FILE=/etc/pinion/sakura-sp.pem
/etc/pinion/plugins/kms-sakura/pinion-kms-sakura check      # 鍵に封をして開けるところまでを 1 回試します
PINION_PLUGINS_DIR=/etc/pinion/plugins PINION_KMS_PLUGIN=kms-sakura pinion server /data
```

## さくらのクラウドで用意するもの

1. KMS キー（AES-256、状態が「有効」）。`SAKURA_KMS_KEY_ID` には**リソース ID**（数字）を書きます。キーの名前は使いません。
2. そのキーで暗号化と復号ができる認証情報。次のどちらかです。
   - **サービスプリンシパル**（おすすめ）。キーと同じプロジェクトにサービスプリンシパルを作り、IAM ポリシーでロール「KMS利用者」（KMS 鍵の暗号化・復号のみ）を付けます。RSA の鍵の組（2048〜4096 ビット）を自分で作り、公開鍵をサービスプリンシパルキーとして登録します。プラグインに渡すのは、サービスプリンシパルのリソース ID、キーの KID、秘密鍵（PEM。PKCS #8 でも PKCS #1 でも可。パスフレーズなし）の 3 つです。

     ```sh
     openssl genrsa -out sakura-sp.pem 3072
     openssl rsa -in sakura-sp.pem -pubout -out sakura-sp.pub.pem   # こちらを登録します
     ```

   - **API キー**（アクセストークンとシークレット）。アクセスレベルは KMS だけに絞れないので、プラグインに必要な範囲より広い権限を持ちます。サービスプリンシパルを使えるなら、そちらにしてください。

サーバーから `secure.sakura.ad.jp:443` に届くことと、サーバーの時計が合っていることが必要です（サインインの署名は 5 分間だけ有効です）。

## 設定

サーバーの環境変数で設定します。マニフェストが、この一覧の変数だけをプラグインに渡します。

| 環境変数 | 既定値 | 意味 |
|---|---|---|
| `SAKURA_KMS_KEY_ID` | （必須） | SSE-S3 と、鍵 ID を指定しない SSE-KMS で使う KMS キーのリソース ID |
| `SAKURA_KMS_KEYS` | なし | SSE-KMS の鍵 ID ごとの KMS キー。`名前=リソースID,名前=リソースID` |
| `SAKURA_KMS_ZONE` | `is1a` | API の URL に入れるゾーン名（KMS キーはゾーンに依存しないので、提供中のどのゾーンでも同じです） |
| `SAKURA_KMS_SERVICE_PRINCIPAL_ID` | | サービスプリンシパルのリソース ID |
| `SAKURA_KMS_SERVICE_PRINCIPAL_KEY_ID` | | サービスプリンシパルキーの KID |
| `SAKURA_KMS_PRIVATE_KEY_FILE` | | 秘密鍵（PEM）のファイル |
| `SAKURA_KMS_PRIVATE_KEY` | | ファイルの代わりに、秘密鍵そのもの（改行は `\n` と書いても読みます） |
| `SAKURA_KMS_ACCESS_TOKEN` | | API キーのアクセストークン |
| `SAKURA_KMS_ACCESS_TOKEN_SECRET` | | API キーのシークレット |
| `SAKURA_KMS_ACCESS_TOKEN_SECRET_FILE` | | シークレットを書いたファイル |
| `SAKURA_KMS_CACHE_TTL` | `0` | 開けた鍵をメモリに覚えておく時間（`1h` まで）。`0` は覚えません |
| `SAKURA_KMS_TIMEOUT` | `10s` | 1 回の呼び出しにかける時間（再試行を含む）。`pinion-plugin.yaml` の `limits.timeout`（15s）より短くします |
| `SAKURA_KMS_ENDPOINT`、`SAKURA_KMS_TOKEN_ENDPOINT` | さくらの API | API とトークンの URL を変えます（試験用）。`https` か、127.0.0.1 の `http` だけを受け付けます |

サービスプリンシパルと API キーは、どちらか片方だけを設定します。認証情報はログに出しません。エラーに出るのは変数の名前で、値は出ません。

Docker では、プラグインのディレクトリと秘密鍵を読み取り専用でマウントし、環境変数を渡します。

```sh
docker run -d --name pinion -p 9000:9000 -p 9001:9001 -v /srv/pinion/data:/data \
  -v /srv/pinion/plugins:/plugins:ro -v /srv/pinion/keys/sakura-sp.pem:/keys/sakura-sp.pem:ro \
  -e PINION_PLUGINS_DIR=/plugins -e PINION_KMS_PLUGIN=kms-sakura --env-file /srv/pinion/keys/pinion.env \
  ghcr.io/paps-jp/pinion:TAG
```

実行ファイルには実行権限が要ります。秘密鍵のファイルは、コンテナのユーザー（イメージでは 65532）が読める必要があります。サーバーに使わせる前に、同じイメージの中で設定を試せます。

```sh
docker run --rm --env-file /srv/pinion/keys/pinion.env -v /srv/pinion/plugins:/plugins:ro \
  -v /srv/pinion/keys/sakura-sp.pem:/keys/sakura-sp.pem:ro \
  --entrypoint /plugins/kms-sakura/pinion-kms-sakura ghcr.io/paps-jp/pinion:TAG check
```

## 動き

- **書き込み**：Pinion は、新しいオブジェクトごとに「鍵を暗号化するための鍵」（KEK）をプラグインに求めます。さくらの KMS にはデータ鍵を作る操作がないので、プラグインが 32 バイトの乱数を作り、バケット名・キー・鍵 ID のハッシュと一緒に KMS で暗号化（AES-256-GCM）します。Pinion に返すのは、平文の鍵と、封をした形 `sakura-kms:v1:<リソース ID>:<暗号文>` です。Pinion は封をした形をオブジェクトのメタデータに保存します。KMS の呼び出しは、オブジェクト（またはマルチパートアップロード）1 つにつき 1 回です。
- **読み出し**：Pinion が封をした形を渡し、プラグインが KMS で復号します。ハッシュが、求められたオブジェクトのものと一致するときだけ鍵を返します。KMS の呼び出しは、読み出し（GET、範囲を指定した GET、コピー元、レプリケーション）1 回につき 1 回と、マルチパートアップロードのパート 1 つにつき 1 回です。`SAKURA_KMS_CACHE_TTL` を設定すると、その時間のあいだ、同じアップロードのパートや同じオブジェクトの読み出しは 1 回で済みます。
- **どの KMS キーを使うか**：新しいオブジェクトには `SAKURA_KMS_KEY_ID` のキーを使います。リクエストやバケットの既定（`pinion encrypt set ALIAS/BUCKET kms:名前`）で SSE-KMS の鍵 ID が指定されたときは、`SAKURA_KMS_KEYS` でその名前に対応するキーを使います。一覧にない鍵 ID は断ります。読み出しでは、オブジェクトと一緒に保存したリソース ID のキーを使います。あとで設定を別のキーに変えても、認証情報が古いキーを使える限り、前のオブジェクトは読めます。
- **KMS キーのローテーション**：プラグインの側ですることはありません。KMS は、前のキーマテリアルで暗号化した暗号文も復号できます。
- **起動時**：設定の要約（認証情報は含みません）をログに出し、鍵に封をして開けるところまでを 1 回試して、結果をサーバーのログに出します。`pinion plugin status ALIAS` で、呼び出しの数・失敗の数・最後のエラーが見られます。

## キーを止めたとき、KMS に届かないとき

| 状況 | そのキーで封をしたオブジェクトの読み出し | 書き込み |
|---|---|---|
| キーが有効 | できます | できます |
| キーが「制限中」 | できます | 失敗します |
| キーが「一時停止中」・削除の予約中、またはロールや認証情報を取り消した | すぐに失敗します（キャッシュがあるときは、覚えている鍵が期限切れになるまで、最長で `SAKURA_KMS_CACHE_TTL`） | 失敗します |
| KMS かネットワークが止まっている | `SAKURA_KMS_TIMEOUT` の中で 3 回試してから失敗します | 失敗します |

キーが残っている限り、データは失われません。キーを有効に戻せば、また読めます。**KMS キーを削除すると、そのキーで封をしたオブジェクトは二度と読めなくなります。**Pinion もプラグインも、鍵の写しを持っていません。暗号化していないオブジェクト、SSE-C のオブジェクト、組み込みの KMS（`PINION_KMS_SECRET_KEY`）で暗号化したオブジェクトには、プラグインは関わりません。

応答がないとき、HTTP 429、5xx のときは、短い間隔を空けて 3 回まで試します（`Retry-After` は 2 秒まで従います）。それ以外の応答では試し直しません。サービスプリンシパルのアクセストークン（1 時間有効）は、期限の 1 分前に取り直します。期限の前にさくらの側で断られたときは、その場で 1 回だけ取り直します。サインインそのものを断られたときは、10 秒間は繰り返しません。プラグインの呼び出しが 5 回続けて失敗すると、Pinion は 30 秒間そのプラグインを呼ばなくなります（abi-v1.md）。そのため、キーを有効に戻した直後の読み出しは、最長で 30 秒ほど失敗することがあります。

キャッシュは、この性質と速さの引き換えです。`SAKURA_KMS_CACHE_TTL=60s` にすると、直前の 1 分間に読んだオブジェクトは、キーを一時停止したあとも最長 1 分間は読めます（プラグインのメモリを読める人にも読めます）。覚えるのはメモリの中だけで、4096 個までです。プラグインや機械が止まれば消えます。

## 注意

- **プラグインの名前を変えないでください**（マニフェストの `name:` と `PINION_KMS_PLUGIN`）。オブジェクトには、鍵に封をしたプラグインの名前が記録されます。同じ名前のプラグインを通してしか読めません。
- プラグインを設定する前に書いたオブジェクトは、そのまま残ります（暗号化なし、または組み込みの KMS で封をした形。後者を読むには、引き続き `PINION_KMS_SECRET_KEY` が必要です）。プラグインで封をし直すには、オブジェクトを同じ場所にコピーします（暗号化のページの「鍵を切り替える」）。
- `PINION_KMS_PLUGIN` に書いた名前のプラグインが読み込めないと、サーバーは起動しません。一方、プラグインの設定が足りない・間違っているときは、プラグインは起動し、呼び出しごとに理由を付けて失敗します。サーバーのほかの部分は動き続けます。
- 複数のノードで動かすときは、すべてのノードにプラグインと設定が必要です。
- KMS プラグインが鍵を発行するバケットは、中身の全文検索の索引をまだ作れません。レプリケーションやほかのサーバーへのバックアップは、オブジェクトを復号して（TLS で）送ります。送り先でどう保存するかは、送り先のサーバーの設定で決まります。
- さくらの KMS の呼び出し回数の上限は公開されていません。大量の移行では、オブジェクトごとに 1 回、パートごとに 1 回の呼び出しになります。429 が返るようになったら、`SAKURA_KMS_CACHE_TTL` を設定する（パートごとの呼び出しがなくなります）か、コピーの並列数を下げてください。
- さくらの側のエラーは、HTTP の状態コードと一緒にサーバーのログに出ます。一時停止中のキーにどの状態コードが返るかは公開されていないので、プラグインは 200 以外をすべて失敗として扱い、状態コードには頼りません。

## 試験

```sh
go test ./...          # 模擬の API（internal/sakuramock）に対する試験。TestWithPinion は Pinion をビルドして起動します
go test -short ./...   # サーバーを起動しない試験だけ
```
