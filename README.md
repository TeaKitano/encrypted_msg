# encrypted_msg_app

Ding–Xie–Lin の RLWE 鍵交換（[IACR ePrint 2012/688](https://eprint.iacr.org/2012/688.pdf)）で共有鍵を作り、AES-256-GCM でメッセージを暗号化・復号するツールです。

**通信そのものは含みません。** 公開鍵と暗号文だけを、チャットやメールなど別の手段で相手へ渡します。秘密鍵・共有鍵・平文はディスクに書きません。

既定パラメータは **DXL-1024**（`n = 1024`, `q = 2101249`, `σ = 8`）です。抽出したビットは HKDF-SHA256 を通して 32 バイトのセッション鍵にします。

## 相手へ渡すもの / 渡さないもの

| 渡してよい | 渡してはいけない |
|---|---|
| 公開鍵（base64） | 秘密鍵 |
| 暗号文（hex） | 共有鍵 |
| | 平文 |

GitHub Pages やブラウザはファイルの配布だけです。計算は開いている端末（ブラウザまたはローカル Python）で行います。

## 全体の流れ

1. 一方が **開始側**、他方が **応答側** になる。
2. 開始側の公開鍵を応答側へ渡す。
3. 応答側の公開鍵を開始側へ返す。
4. 両方で共有鍵が揃ったら、平文を暗号化し、暗号文だけを送る。
5. 使い終わったらセッションを破棄する。

開始側と応答側は、同じ実装同士なら Python とブラウザを混ぜても使えます。

---

## 1. ブラウザ（GitHub Pages 向け）

静的ファイルは `docs/` にあります。外部 API は呼びません。

### ローカルで開く

`file://` だとモジュールが動かないことがあるので、HTTP で配信します。

```bash
python -m http.server 8000 --directory docs
```

ブラウザで http://127.0.0.1:8000/ を開きます。

### GitHub Pages で公開する

1. このリポジトリを GitHub に置く。
2. **Settings → Pages**
3. Source を **Deploy from a branch**
4. ブランチを `main`（または既定ブランチ）、フォルダを **/docs**
5. `https://<user>.github.io/<repo>/` で開く。

より安全に使うなら、Pages 上で毎回最新 JS を取るのではなく、`docs/` 一式をダウンロードしてオフラインで開いてください。配布元が改ざんされると、端末上で動くコードも差し替わります。

### 画面の操作

1. 開始側: **開始側として鍵を生成** → 公開鍵 base64 をコピーして相手へ渡す。
2. 応答側: 受け取った公開鍵を貼り、**応答側として取り込む** → 自分の公開鍵を開始側へ返す。
3. 開始側: 返ってきた公開鍵を貼り、**共有鍵を確立**。
4. 平文を入れて **暗号化**。出てきた暗号文 hex だけを相手へ送る。
5. 受け取った暗号文 hex を貼って **復号**。
6. 終わったら **セッションを破棄**。

---

## 2. Python ライブラリ

Python 3.10 以降。プロジェクトの仮想環境を使う場合:

```bash
source bin/activate          # すでにこのリポジトリが venv のとき
pip install -e .
```

別の場所の venv なら、このディレクトリで `pip install -e .` してください。依存は `cryptography` のみです。

```python
from dxl_p2p import MemorySession

alice = MemorySession.initiator()
# 他ソフトへ: alice.public_key_text（base64）

bob = MemorySession.responder_text(alice.public_key_text)
# 他ソフトへ: bob.public_key_text

alice.accept_peer_text(bob.public_key_text)

ct = alice.encrypt("hello".encode("utf-8"))
pt = bob.decrypt(ct)          # b"hello"

alice.close()
bob.close()
```

- `public_key` は生バイト、`public_key_text` はコピー用 base64 です。
- `responder_text` / `accept_peer_text` は貼り付け文字列用です（base64。古い hex も受け付けます）。
- 暗号文は `bytes` です。他ソフトへ渡すときは `.hex()` がブラウザ UI と同じ形式です。
- `with MemorySession.initiator() as alice:` のように書くと、ブロックを出るときに `close()` します。

動作確認:

```bash
python examples/p2p_memory_demo.py
```

鍵交換だけを試す場合:

```bash
PYTHONPATH=src python examples/demo_key_exchange.py
```

---

## 3. 標準入出力（他ソフトから駆動）

1 プロセス = 1 端末。鍵はプロセスメモリだけに置きます。

```bash
python -m dxl_p2p
```

1 行 1 JSON。公開鍵は base64、暗号文は hex です。

```json
{"op": "initiator"}
{"op": "responder", "peer_public_key": "<base64>"}
{"op": "accept", "peer_public_key": "<base64>"}
{"op": "encrypt", "text": "hello"}
{"op": "decrypt", "ciphertext": "<hex>"}
{"op": "public_key"}
{"op": "close"}
```

このパイプを動かしているプログラムは平文を見ます。ブラウザ UI のように「暗号文だけコピーする」境界ではありません。

---

## テスト

```bash
source bin/activate
PYTHONPATH=src python -m unittest discover -s tests -v
node tests/test_dxl_js.mjs
```

---

## 守れること / 守れないこと

論文が証明しているのは **受動的な盗聴者** に対する安全性です。

- 通信路上の記録だけをする相手から、平文と秘密鍵を隠す用途向けです。
- **中間者**（公開鍵の差し替え）は防げません。相手の本人確認はありません。
- Streamlit Cloud などのサーバ上で Python を動かすと、そのサーバに平文と鍵が見えます。Web 公開するなら `docs/` のように計算を端末側へ置いてください。
- 本番の耐量子鍵交換には ML-KEM などを使ってください。これは論文プロトコルの実装です。

## レイアウト

| 場所 | 内容 |
|---|---|
| `src/dxl_ke/` | RLWE 鍵交換 |
| `src/dxl_p2p/` | メモリ上セッションと AES-256-GCM |
| `docs/` | GitHub Pages 用のブラウザ UI |
| `examples/` | デモ |
| `tests/` | 単体テスト |

## ライセンス
本プロンプトはMITライセンスの元で公開されています。詳細はLICENSE.txtを参照してください。