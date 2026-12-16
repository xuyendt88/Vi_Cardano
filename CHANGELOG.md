# Nhật ký Thay đổi (`Vi_Cardano` / `vi-cardano-airgapped`)

Tất cả các mốc thay đổi được kiểm chứng bằng bộ kiểm thử tự động (`src/tests/walletFlow.test.ts`), cổng phân tích tĩnh (`scripts/audit-core-security.mjs`), kiểm tra hash SHA-256 (`scripts/verify-extension-hashes.mjs`) và các giao dịch thực nghiệm trên Cardano Preprod.

---

## [0.4.0-audit-remediation] - 2026-12-16
### Bảo mật & Kiểm toán 6 Pha (Pha 1 → Pha 6)
- **Nâng chuẩn Profile Lock (`extension/src/profileLock.ts`):** Nâng số vòng dẫn xuất PIN từ `210.000` lên **`600.000` vòng PBKDF2-SHA256** (chuẩn OWASP 2023+); bổ sung `needsPinRehash` tự nâng cấp hồ sơ cũ và `createAsyncMutex` chống race-condition đọc/ghi PIN.
- **Gia cố Extension MV3 (`extension/src/background.ts`, `contentScript.ts`, `injected.ts`):**
  - Thêm `tryAcquireApprovalSlot()` chặn race-condition spam nhiều hộp thoại `enable()` song song (`code=2`).
  - Khóa chặt sender popup bằng `isTrustedExtensionPopupSender` (`popup.html?approval=1`) và tái kiểm tra `canColdWalletSign === false` ngay phía background trước khi duyệt.
  - Đóng băng bất biến `window.cardano.vicardano` (`Object.freeze`, `writable: false`), giới hạn kích thước hex CIP-30 ở `65.536` ký tự và lọc whitelist `CIP30_ALLOWED_METHODS`.
- **Rà soát thủ công Pha 4 trên 6 file Core/React/Node:**
  - `extension/src/xpubDerive.ts`: Bổ sung kiểm tra `isIdentityPoint(scalarMulPoint(pt, 8n))` trong `decodePoint` nhằm loại bỏ điểm đơn vị và small-subgroup torsion points trên Ed25519 (`INVALID_ED25519_LOW_ORDER_POINT`).
  - `src/core/crypto.ts`: Thêm `assertValidDerivationIndex` chặn index âm hoặc $\ge 2^{31}$ và bao bọc `deriveAccountKeys` trong `try/finally` để `.free()` mọi đối tượng WASM trung gian.
  - `src/core/coldSigner.ts`: Bao bọc `signRawTransactionOffline` bằng `try/finally` + `safeFreeWasm`.
  - `src/services/cardanoNode.ts`: Cấm URL nhúng `user:pass@` trong `assertSafeNodeUrl` (`CREDENTIALS_IN_URL_FORBIDDEN`) và kiểm tra định dạng 64-hex `txHash` trong `submitSignedTransaction` (`SUBMIT_TX_INVALID_RESPONSE`).
  - `src/security/qrValidator.ts`: Kiểm tra tiền tố Bech32 (`addr1`/`addr_test1`, `stake1`/`stake_test1`) đi kèm trong `CARDANO_XPUB_ACCOUNT` khớp đúng với `network`.
  - `src/screens/ColdWalletScreen.tsx`: Tự động xóa `publicAddresses`, `showXpubQr`, `signedPayload` khi chuyển mạng `mainnet` ↔ `testnet`.
- **Vệ sinh Extension & Repo:**
  - Cập nhật `extension/manifest.json` thêm `optional_host_permissions` (`https://*/*`, `http://127.0.0.1/*`, `http://localhost/*`) và gọi `chrome.permissions.request` trong `extension/src/popup.tsx` chỉ khi người dùng lưu Custom HTTPS Node URL.
  - Tạo cổng kiểm toán tĩnh `scripts/audit-core-security.mjs` (`npm run security:audit`), `package-lock.json` và bộ Pentest dApp cục bộ `web-harness/pentest-dapp.html` (`PASS: 12 | FAIL: 0` trên Chrome/Edge).
  - Xóa file debug tạm `_dereg_check.mjs`; hoàn thiện `docs/SECURITY_AUDIT_REPORT.md` và quét CVE trực tuyến `npm audit` (0 CVE trong các thư viện runtime Cardano/Mật mã).
  - Nâng tổng số kiểm thử lên **18/18 PASS** trong `src/tests/walletFlow.test.ts`, tái build bundle và cập nhật `extension/dist/SHA256SUMS.txt`.

---

## [0.3.0-extension-cip30-conway] - 2026-12-15
### Tính năng & Kiến trúc Bảo mật Lớp Cao (A1–A3, B4, S1–S4, Conway & Ưu tiên 1)
- **Extension MV3 Watch-Only hoàn chỉnh (`extension/src/`):**
  - Triển khai đầy đủ `background.ts`, `contentScript.ts`, `injected.ts`, `popup.tsx`, `bech32Address.ts`, `qrMatrix.ts`, `qrSvg.tsx`, `profileLock.ts` với cơ chế khóa PIN hồ sơ Watch-Only và đồng bộ đa địa chỉ từ Account `xPub`.
  - Xây dựng bộ parser & builder CBOR thuần JS (`extension/src/cardanoTxCbor.ts`) kèm kiểm thử đối chiếu ngang hàng với `@emurgo/cardano-serialization-lib-nodejs` trên 100+ vector.
  - Hỗ trợ giao dịch **chuyển Native Token** trên Extension và **xác thực chữ ký Ed25519 bằng WebCrypto** cho QR 2 trước khi phát sóng hoặc trả witness cho dApp.
- **Ứng dụng chuẩn Lace, TyphonJS & Phân lớp Midnight (S1–S4):**
  - **S1/S2:** Tạo `src/core/keyAgent.ts` (`AsyncKeyAgent` / `QrAirgappedKeyAgent`, `0% Private Key`) theo mô hình Lace và nâng cấp `signRawTransactionMultiPathOffline` nhận diện đa đường dẫn (`role = 0 / 1 / 2`) theo `typhonjs`.
  - **S3:** Bổ sung kiểm tra Anti-Blind-Signing sâu cho API CIP-30 và thuật toán chọn UTxO (`selectUtxosForCip30Amount`) + chống **Change-Hijack** dựa trên `Account xPub`.
  - **S4:** Tạo `src/core/chainLayers.ts` tách ranh giới `CardanoWatchOnlyLayer` và `MidnightWatchOnlyLayer` (Viewing/Encryption Keys, DUST, `HttpLocalMidnightProverAdapter` với `assertSafeProverEndpointUrl`).
- **Hỗ trợ Kỷ nguyên Conway & Kiểm thử On-chain Preprod:**
  - Bổ sung chứng chỉ `VoteDelegation` (`Abstain`, `NoConfidence`, `DRepKeyHash`, `DRepScriptHash`) vào `src/core/staking.ts` và kịch bản gộp 1 giao dịch (`STAKE_REGISTRATION + STAKE_DELEGATION + VOTE_DELEGATION` -> Preprod Tx `49155562ed55a705aa51b95e786a8b774bcae017f7bf0148fdd82fe82af0fe64`).
  - Thực hiện thành công giao dịch QR 1 → Ví Lạnh ký offline → QR 2 từ Extension lên mạng Preprod (Tx `cfd6306cbcb47dace2f2bfc874d2cfa0601f7b268c4dc52b6470754769d06c2b`).
- **Chiến lược hệ sinh thái:** Khởi tạo `docs/CATALYST_STRATEGY.md` định vị gói mở `react-native-cardano-airgap` và adapter phần cứng `src/components/mobileQrHardware.tsx`.

---

## [0.2.0-security-hardening] - 2026-12-15
### Vá lỗi & Gia cố Lõi Ví Nóng / Ví Lạnh
- Chuẩn hóa dẫn xuất khóa CIP-1852 / Icarus trong `src/core/crypto.ts` (dùng `mnemonicToEntropy` + xóa bộ đệm entropy/password sau dùng) và bổ sung test vector đối chiếu địa chỉ chuẩn Cardano.
- Nâng cấp chống ký mù (Anti-Blind Signing) trong `src/core/transaction.ts`, `src/core/staking.ts`, `src/security/qrValidator.ts`, `src/screens/ColdWalletScreen.tsx`: giải mã Native Assets, kiểm tra `network_id` CBOR, phát hiện Address Mangling, chặn `mint`/Plutus/chứng chỉ lạ/`required_signers`, đối chiếu Stake Key tự động khi ký, hỗ trợ `addressIndex`, tắt autocomplete và tự động xóa seed khỏi RAM UI.
- Tách entry point độc lập `src/ColdApp.tsx` (không import module mạng/Ví Nóng) và `src/HotApp.tsx` (hỗ trợ Custom HTTPS Node/API Key), điều phối fail-closed qua `src/config/appVariant.ts`.
- Gia cố `src/security/networkGuard.ts`, `src/services/cardanoNode.ts` (bắt buộc HTTPS cho endpoint từ xa), và `src/screens/HotWalletScreen.tsx` (khớp hash QR2 với QR1).
- Triển khai Animated QR nhiều khung kèm CRC32 (`src/security/multiPartQr.ts`) trong `QRDisplay.tsx` và `QRScanner.tsx`.
- Kiểm thử thành công on-chain trên mạng Preprod: `STAKE_REGISTRATION + STAKE_DELEGATION` (Tx `f0902f54943956724e46926b2aaf20b42e2d9d41a5a60eb094955c36abbcba38`) và `STAKE_DEREGISTRATION` hoàn 2 ADA deposit (Tx `90683bfa393138d4e97e8e3e5a4f2a5f64e62d6ec9a5ad829bc141ead7d02950`).

---

## [0.1.0-preprod-harness] - 2026-12-14
### Khởi tạo Môi trường Mô phỏng
- Thiết lập `Preprod UI Harness` hiển thị đồng thời Ví Nóng và Ví Lạnh trên trình duyệt tại `http://127.0.0.1:4174/web-harness/index.html`.
- Bổ sung `web-harness/netinfo-browser-stub.js`, `web-harness/csl-browser-stub.js` và `web-harness/rn-web-stub.tsx` tách biệt hoàn toàn khỏi `src/`.
- Cấu hình đóng gói `web-harness/bundle.js` qua `esbuild` kèm alias tách biệt lớp giả lập trình duyệt.
