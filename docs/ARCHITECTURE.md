# Kiến trúc Hệ thống & Mô hình Bảo mật — `Vi_Cardano` (`vi-cardano-airgapped`)

- **Phiên bản kiến trúc:** `0.4.0`
- **Chuẩn blockchain mục tiêu:** Cardano (CIP-1852 / Icarus, Shelley → Babbage → Conway Governance) & kiến trúc tách lớp chuẩn bị cho Midnight
- **Nguyên tắc thiết kế cốt lõi:** **Air-Gapped Trust Separation** (Ví Nóng Watch-Only `0% Private Key` ↔ Ví Lạnh Offline `0% Network Access`) kết hợp **Zero Blind Signing**

---

## 1. Tổng quan Kiến trúc 3 Thành phần & Ranh giới Tin cậy (Trust Boundaries)

Hệ thống được phân tách vật lý và tĩnh học (enforced at AST level) thành 3 bề mặt thực thi độc lập:

```mermaid
flowchart LR
    subgraph COLD["Vùng tin cậy Tối cao — Ví Lạnh (Air-Gapped / 0% Network)"]
        C_UI["ColdApp.tsx + ColdWalletScreen.tsx"]
        C_GUARD["networkGuard.ts (Khóa nếu có NetInfo)"]
        C_CRYPTO["crypto.ts (CSL BIP32 / CIP-1852)"]
        C_SIGN["coldSigner.ts (No-Blind-Signing + Multi-Path)"]
        C_QR["qrValidator.ts + multiPartQr.ts"]
        C_UI --> C_GUARD
        C_UI --> C_CRYPTO
        C_UI --> C_SIGN
        C_UI --> C_QR
    end

    subgraph HOT_MOBILE["Vùng Watch-Only — HotApp Mobile (0% Private Key)"]
        H_UI["HotApp.tsx + HotWalletScreen + StakingScreen"]
        H_XPUB["xpubDerive.ts (Pure-JS BIP32-Ed25519)"]
        H_NET["cardanoNode.ts (HTTPS Only / Koios)"]
        H_UI --> H_XPUB
        H_UI --> H_NET
    end

    subgraph EXT["Vùng Watch-Only Trình duyệt — Extension MV3 (0% Private Key)"]
        E_INJ["injected.ts (Frozen CIP-30 Provider)"]
        E_CS["contentScript.ts (Whitelist + 65k Hex Cap)"]
        E_BG["background.ts (Atomic Slot + PIN Lock)"]
        E_POP["popup.tsx (CBOR Parser + WebCrypto Ed25519)"]
        E_INJ <--> E_CS <--> E_BG <--> E_POP
    end

    C_QR -- "QR 0: CARDANO_XPUB_ACCOUNT (xPub Only)" --> H_XPUB
    C_QR -- "QR 0: CARDANO_XPUB_ACCOUNT (xPub Only)" --> E_POP
    H_UI -- "QR 1: CARDANO_RAW_TX (Unsigned CBOR)" --> C_QR
    E_POP -- "QR 1: CARDANO_RAW_TX (Unsigned CBOR)" --> C_QR
    C_QR -- "QR 2: CARDANO_SIGNED_TX (Tx + VKeyWitnesses)" --> H_UI
    C_QR -- "QR 2: CARDANO_SIGNED_TX (VKeyWitnesses / Tx)" --> E_POP
    H_NET <== "HTTPS / Preprod & Mainnet" ==> NODE["Koios / Cardano Submit API"]
    E_BG <== "HTTPS / Permission-Scoped" ==> NODE
```

### Quy tắc cách ly tĩnh bắt buộc (Enforced by `scripts/audit-core-security.mjs`)
Mọi chỉnh sửa trong repo đều phải vượt qua bộ phân tích AST (`npm run security:audit`) kiểm tra toàn bộ đồ thị `import`/`export`/call-site:
1. **`ColdApp` Runtime Closure (`src/ColdApp.tsx`, 16 files):**
   - Cấm tuyệt đối mọi `import` tới `src/services/cardanoNode.ts`, `HotApp.tsx`, `HotWalletScreen.tsx`, `StakingScreen.tsx`.
   - Cấm tuyệt đối mọi lời gọi `fetch`, `XMLHttpRequest`, `WebSocket`, `http`, `https`, `net`, `dgram` (ngoại lệ duy nhất cho `HttpLocalMidnightProverAdapter` khi hoạt động riêng ở lớp chứng minh cục bộ có chốt `assertSafeProverEndpointUrl` — không nằm trong runtime closure của `ColdApp`).
2. **`HotApp` Runtime Closure (`src/HotApp.tsx`, 16 files) & `Extension` Runtime Closure (`extension/src/background.ts` + `extension/src/popup.tsx`, 12 files):**
   - Cấm tuyệt đối mọi `import` hoặc bundle pattern tới `src/core/crypto.ts`, `src/core/coldSigner.ts`, `@scure/bip39`, `mnemonicToEntropy`, `generateMnemonic`, `.to_raw_key(`.

---

## 2. Kiến trúc Mật mã & Quản lý Khóa

### 2.1. Dẫn xuất khóa chuẩn CIP-1852 / Icarus trên Ví Lạnh (`src/core/crypto.ts`)
- **Entropy & Seed:** Dùng `@scure/bip39` (`generateMnemonic`, `mnemonicToEntropy`, `validateMnemonic`) với wordlist BIP-39 chuẩn tiếng Anh (128-bit hoặc 256-bit). Entropy và mảng từ tạm được ghi đè `fill(0)` / `fill('')` ngay sau khi sinh `Bip32PrivateKey.from_bip39_entropy`.
- **Đường dẫn CIP-1852:**
  $$\text{m} \,/\, 1852' \,/\, 1815' \,/\, \text{accountIndex}' \,/\, \text{role} \,/\, \text{addressIndex}$$
  trong đó `role ∈ {0 (External Payment), 1 (Internal Change), 2 (Staking)}`.
- **Kiểm soát an toàn WASM & chỉ số:** `assertValidDerivationIndex` chặn chỉ số âm hoặc $\ge 2^{31}$; toàn bộ khóa trung gian `purposeKey`, `coinTypeKey`, `accountKey`, `roleKey` đều được `.free()` trong khối `try/finally`. `ColdWalletScreen.tsx` tự động xóa khóa tạm khỏi state sau 3 phút bất hoạt, khi unmount, và khi chuyển đổi `mainnet` ↔ `testnet`.

### 2.2. Mô hình Watch-Only `AsyncKeyAgent` & Dẫn xuất `Account xPub` Thuần JS
Lấy cảm hứng từ kiến trúc `@cardano-sdk/key-management` (Lace Wallet) và `typhonjs`:
1. **`QrAirgappedKeyAgent` (`src/core/keyAgent.ts`):** Cài đặt giao diện `AsyncKeyAgent` với thuộc tính cứng `canHoldPrivateKeys: false`. Lớp Hot/Extension chỉ nắm giữ `AccountPublicExport` (`xPubBech32` / `xPubHex` 64 bytes = 32-byte public key + 32-byte chaincode tại cấp `m/1852'/1815'/account'`).
2. **Dẫn xuất Public Pure-JS (`extension/src/xpubDerive.ts`):**
   - Triển khai phép toán đường cong Edwards25519 và dẫn xuất khóa công khai không cứng (unhardened BIP32-Ed25519 V2) bằng `BigInt` + `@noble/hashes` (`blake2b`, `sha512`, `hmac`) mà không cần nạp WASM nặng hay chạm tới khóa bí mật.
   - **Phòng thủ Small-Subgroup / Torsion Point:** `decodePoint` kiểm tra `isIdentityPoint(scalarMulPoint(pt, 8n))` để loại bỏ ngay điểm đơn vị `(0, 1)` và mọi điểm bậc 1, 2, 4, 8 (`INVALID_ED25519_LOW_ORDER_POINT`).
   - Kết quả dẫn xuất 100 đường dẫn (`role = 0` và `role = 1`) được kiểm thử đối khớp 100% với `@emurgo/cardano-serialization-lib-nodejs` (`deriveAddressFromXpub`).
3. **Ký đa đường dẫn kiểu Typhon (`src/core/coldSigner.ts`):**
   - `signRawTransactionMultiPathOffline` sử dụng `requiredWitnessPaths` / `ownedAddresses` để quét tối đa nhiều địa chỉ (`role 0/1/2`), tự khớp `keyHash` từng input UTxO hoặc chứng chỉ staking/vote mà không giả định cứng chỉ có index `0/0`.

---

## 3. Giao thức Trao đổi QR Air-Gapped & Anti-Blind-Signing

### 3.1. Luồng dữ liệu 2 pha (`QR 0 → QR 1 → QR 2`)

```mermaid
sequenceDiagram
    autonumber
    participant Hot as "Ví Nóng / Extension (Watch-Only)"
    participant User as "Người dùng (Kiểm tra chéo)"
    participant Cold as "Ví Lạnh (Air-Gapped)"

    Cold->>User: Hiện QR 0 (CARDANO_XPUB_ACCOUNT + Base/Stake Address)
    User->>Hot: Nạp/quét xPub (0% Private Key)
    Hot->>Hot: Đồng bộ UTxO & Protocol Params qua HTTPS Koios
    Hot->>Hot: Dựng Raw Tx CBOR + gán txBodyHashHex & requiredWitnessPaths
    Hot->>User: Hiện QR 1 (CARDANO_RAW_TX)
    User->>Cold: Quét QR 1 vào Ví Lạnh (đã khóa NetInfo offline)
    Cold->>Cold: Bóc CBOR độc lập -> Kiểm tra No-Blind-Signing & Anti-Change-Hijack
    User->>Cold: Đối chiếu Người nhận / Số lượng / Token / Change / Phí / Certs -> Xác nhận ký
    Cold->>User: Hiện QR 2 (CARDANO_SIGNED_TX)
    User->>Hot: Quét QR 2 -> Kiểm tra WebCrypto Ed25519 & txHash == QR1.txBodyHashHex
    Hot->>Hot: Phát sóng lên Cardano Network & đối chiếu kết quả 64-hex txHash
```

### 3.2. Chuẩn phân mảnh Animated QR (`src/security/multiPartQr.ts`)
Khi payload vượt ngưỡng `1400` ký tự (`DEFAULT_SINGLE_QR_THRESHOLD`), hệ thống tự động phân mảnh thành các khung kích thước `900` ký tự (tối đa `64` khung):
- Định dạng khung: `VICARDANO_QR_V1|<msgId_8hex>|<part>/<total>|<crc32_8hex>|<chunk>`
- `MultiPartQrAssembler` hỗ trợ ghép khung **không theo thứ tự (out-of-order)** và xác thực CRC32 cho toàn bộ chuỗi tái hợp.

### 3.3. Chính sách Không Ký Mù (Zero Blind Signing)
Cả `inspectRawTransactionHex` (`src/core/transaction.ts`) và `inspectRawTxForCip30` (`extension/src/cardanoTxCbor.ts`) giải mã trực tiếp CBOR transaction body:
- **Được phép hiển thị & ký tường minh:** Chuyển ADA, chuyển Native Assets (`policyId.assetName`, kiểm tra overflow), Conway Certificates (`STAKE_REGISTRATION`, `STAKE_DELEGATION`, `STAKE_DEREGISTRATION`, `VOTE_DELEGATION` tới `Abstain` / `NoConfidence` / `DRepKeyHash` / `DRepScriptHash`), TTL, Auxiliary Data hash cảnh báo.
- **Chặn cứng (`canColdWalletSign = false`):** Giao dịch chứa `mint` / `burn`, Plutus scripts (`script_data_hash`), `collateral_inputs`, `collateral_return`, `required_signers`, `script_witnesses`, chứng chỉ lạ (ví dụ Pool Registration/Retirement), hoặc sai lệch `network_id` (`mainnet` vs `testnet`) giữa CBOR và JSON wrapper (`NETWORK_MISMATCH`).
- **Chống Change-Hijack (Anti-Address-Mangling):** Khi đã cấu hình `Account xPub`, mọi output đi ra địa chỉ không nằm trong tập `deriveAccountAddressPoolPure(xPub)` (nhưng được đánh dấu là tiền thối hoặc không thuộc danh sách nhận hợp lệ) đều bị gắn cờ cảnh báo nổi bật trước khi ký.

---

## 4. Kiến trúc Extension MV3 & Cầu nối CIP-30 (`extension/`)

1. **Manifest tối thiểu quyền (`extension/manifest.json`):**
   - `permissions`: chỉ xin `"storage"`.
   - `host_permissions`: cố định `https://api.koios.rest/*`, `https://preprod.koios.rest/*`, `https://submit-api.preprod.world.dev.cardano.org/*`.
   - `optional_host_permissions`: `https://*/*`, `http://127.0.0.1/*`, `http://localhost/*` — `popup.tsx` chỉ gọi `chrome.permissions.request` khi người dùng chủ động lưu Custom HTTPS Node URL.
   - `content_security_policy`: `script-src 'self'; object-src 'none'; base-uri 'none';`.
2. **4 tầng phòng thủ cầu nối dApp (`window.cardano.vicardano`):**
   - **Tầng Trang Web (`extension/src/injected.ts`):** Đóng băng sâu (`Object.freeze`) provider CIP-30 và gán `writable: false, configurable: false` trên `window.cardano.vicardano`, ngăn dApp đánh tráo hàm `enable()` / `signTx()`.
   - **Tầng Content Script (`extension/src/contentScript.ts`):** Whitelist method (`CIP30_ALLOWED_METHODS`), kiểm tra kiểu `requestId`, từ chối ngay payload hex vượt quá `65.536` ký tự (`CIP30_PAYLOAD_TOO_LARGE`) và action nội bộ (`INVALID_CIP30_BRIDGE_ACTION`).
   - **Tầng Service Worker (`extension/src/background.ts`):**
     - `isTrustedExtensionPopupSender` bắt buộc sender của `GET_PENDING_APPROVAL` / `RESOLVE_PENDING_APPROVAL` phải là `chrome-extension://<id>/popup.html?approval=1`.
     - Chốt nguyên tử `tryAcquireApprovalSlot()` từ chối tức thì `code=2` khi đang có popup chờ, chặn Race Condition spam `enable()`.
     - Tái kiểm tra cờ `canColdWalletSign === false` ngay tại handler duyệt giao dịch, không tin cậy trạng thái UI.
     - Toàn bộ thao tác PIN đi qua `withPinMutex` + `extension/src/profileLock.ts` (**600.000 vòng PBKDF2-SHA256**, salt ngẫu nhiên 16-byte, constant-time compare, exponential backoff + khóa tạm sau sai liên tiếp).
   - **Tầng Giao diện & Xác thực chữ ký (`extension/src/popup.tsx` + `extension/src/cardanoTxCbor.ts`):** Xác thực chữ ký `VKeyWitness` từ QR 2 bằng **WebCrypto `Ed25519`** trước khi ghép `witnessSet` trả về dApp hoặc trước khi phát sóng.

---

## 5. Kiến trúc Đa chuỗi Chuẩn bị cho Midnight (`src/core/chainLayers.ts`)

Để sẵn sàng hỗ trợ Midnight (bảo mật ZK-SNARK, Shielded/Unshielded/DUST) mà không làm ô nhiễm khóa Cardano:
- Tách hai lớp adapter độc lập: `CardanoWatchOnlyLayer` (`domain: 'CARDANO'`, `CIP-1852`) và `MidnightWatchOnlyLayer` (`domain: 'MIDNIGHT'`, chỉ giữ `MidnightViewingBundle` gồm viewing/encryption keys).
- Mọi dữ liệu đi qua tầng Watch-Only đều bắt buộc vượt qua `assertWatchOnlyPayloadHasNoSecrets` để chặn trường khóa bí mật (`mnemonic`, `spendSecretKey`, `shieldedSpendKey`, `zsk`, `secretKey`, v.v.).
- `HttpLocalMidnightProverAdapter` thực thi `assertSafeProverEndpointUrl` để chỉ cho phép gửi witness chứng minh ZK tới prover cục bộ (`http://127.0.0.1` / `http://localhost`) hoặc prover tin cậy dùng HTTPS, cấm rò rỉ dữ liệu giao dịch riêng tư qua HTTP công cộng.

---

## 6. Nguyên tắc Build Release & Chế độ Giả lập Trình duyệt

- **Fail-Closed Variant Resolver (`src/config/appVariant.ts`):** Ở bản build production (`!__DEV__` hoặc `NODE_ENV === 'production'`), `resolveAppBuildVariant()` ném lỗi `SECURITY_BUILD_ERROR` nếu thiếu cấu hình tường minh `COLD_ONLY` hoặc `HOT_ONLY`, tuyệt đối không rơi về `DEV_DUAL`.
- **Tách ly hoàn toàn `web-harness/`:** Các file trong `web-harness/` (`csl-browser-stub.js`, `netinfo-browser-stub.js`, `rn-web-stub.tsx`) chỉ dùng alias esbuild khi kiểm thử UI trên trình duyệt. Bản build Mobile Native không bao giờ được alias vào `web-harness/`.
- **Toàn vẹn Artifact (`extension/dist/SHA256SUMS.txt`):** Mọi bản build Extension và Harness đều được băm SHA-256 và xác thực qua `npm run verify:bundle -- --check`.
