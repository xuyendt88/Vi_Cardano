# Báo cáo Kiểm toán Bảo mật Nội bộ — `Vi_Cardano` (Pha 1 → Pha 6)

- **Dự án:** `Vi_Cardano` (`vi-cardano-airgapped` v0.1.0 / Milestone `0.4.0-audit-remediation`)
- **Phạm vi kiểm toán:** Lõi Mật mã & Giao dịch (`src/core/*`, `src/security/*`, `src/services/*`), Giao diện Ví Lạnh (`src/screens/ColdWalletScreen.tsx`), Entry Points (`src/ColdApp.tsx`, `src/HotApp.tsx`, `src/config/appVariant.ts`), và Tiện ích Mở rộng Ví Nóng MV3 (`extension/src/*`, `extension/manifest.json`)
- **Ngày hoàn tất kiểm toán:** `2026-12-16`
- **Phương pháp áp dụng:** Mô hình hóa mối đe dọa **STRIDE**, kiểm toán tĩnh bằng đồ thị AST, quét lỗ hổng phụ thuộc (`npm audit`), rà soát mã nguồn thủ công từng dòng theo chuẩn OWASP ASVS / CIP-30 / CIP-1852, kiểm thử vector mật mã đối khớp chéo và Pentest trình duyệt thực tế.
- **Kết luận tổng thể:** **ĐẠT CHUẨN NỘI BỘ CHO CORE & EXTENSION MV3** — `0` lỗ hổng Critical/High tồn đọng trong mã nguồn; `18/18` bộ test tự động PASS; `12/12` bài Pentest dApp trực tiếp trên Chrome/Edge PASS; `0` CVE trong các thư viện runtime Cardano/Mật mã. *(Lưu ý: Lớp Mobile Native `android/` & `ios/` thuộc Bước 2 chưa khởi tạo nên nằm ngoài phạm vi ký duyệt Mainnet hiện tại.)*

---

## 1. Bảng Tổng hợp Kết quả 6 Pha

| Pha | Hạng mục kiểm toán | Trạng thái | Kết quả đo đạc thực tế |
| :--- | :--- | :--- | :--- |
| **Pha 1** | Phạm vi, Tài sản & Ranh giới tin cậy | **ĐẠT** | Phân tách tĩnh `ColdApp` (`16` file), `HotApp` (`16` file), `Extension` (`12` file) |
| **Pha 2** | Mô hình mối đe dọa STRIDE | **ĐẠT** | Đánh giá đủ 6 nhóm tấn công trên Kênh QR, Cầu nối CIP-30, PIN PBKDF2 & Node RPC |
| **Pha 3** | Cổng kiểm toán tĩnh & Chuỗi cung ứng (`npm audit`) | **ĐẠT** | `AUDIT_GATE_OK`; `SHA256_VERIFY_OK`; `0` CVE runtime (17 CVE chỉ ở tooling build RN/Jest) |
| **Pha 4** | Rà soát mã nguồn thủ công từng dòng | **ĐẠT** | Kiểm tra 11 file trọng yếu & xử lý dứt điểm 10/10 điểm phát hiện (`F-01` → `F-10`) |
| **Pha 5** | Kiểm thử tự động, Vector đối khớp & Pentest trình duyệt | **ĐẠT** | `tsc --noEmit` (0 lỗi), `npm test`: **18/18 PASS**, Pentest live: **PASS 12 / FAIL 0** |
| **Pha 6** | Tổng hợp khắc phục & Lộ trình Bước 2 (Native/Audit ngoài) | **ĐẠT** | Dọn repo/manifest, cập nhật `SHA256SUMS.txt` và khóa điều kiện trước Mainnet |

---

## 2. Pha 1 — Tài sản Bảo vệ (Assets) & Ranh giới Tin cậy

| Tài sản (Asset) | Nơi được phép tồn tại | Nơi BỊ CẤM tuyệt đối | Cơ chế cưỡng chế kỹ thuật |
| :--- | :--- | :--- | :--- |
| **Seed Phrase BIP-39 / Root Private Key** | Chỉ trong RAM tạm của `ColdWalletScreen.tsx` & `crypto.ts` (trên thiết bị ngoại tuyến) | `HotApp.tsx`, `HotWalletScreen.tsx`, `StakingScreen.tsx`, mọi file `extension/*`, `cardanoNode.ts` | `scripts/audit-core-security.mjs` chặn tĩnh theo AST; `verify-extension-hashes.mjs` quét chữ ký cấm trong `extension/dist/*.js` |
| **Account xPub (`m/1852'/1815'/0'`)** | `ColdApp` (xuất QR 0) và `HotApp` / `Extension` (Watch-Only) | Không mang quyền ký chi tiêu | Tầng Watch-Only chỉ giữ Public Key + Chaincode; `AsyncKeyAgent` cố định `canHoldPrivateKeys = false` |
| **Gói `CARDANO_RAW_TX` / `CARDANO_SIGNED_TX`** | Trao đổi qua QR giữa Hot ↔ Cold | Không ký khi thiếu kiểm chứng CBOR | `qrValidator.ts` đối chiếu CBOR `network_id`, `txBodyHashHex`, và HRP địa chỉ |
| **Hồ sơ Watch-Only & Mã PIN Extension** | `chrome.storage.local` | Không lưu PIN rõ | `profileLock.ts` băm bằng `600.000` vòng PBKDF2-SHA256 kèm salt 16-byte |

---

## 3. Pha 2 — Mô hình Mối đe dọa STRIDE & Biện pháp Kiểm soát

| Nhóm STRIDE | Kịch bản tấn công tiêu biểu | Kiểm soát phòng thủ đã cài đặt | Cách xác minh |
| :--- | :--- | :--- | :--- |
| **Spoofing** | Website độc hại sửa `window.cardano.vicardano`; script lạ giả mạo Popup phê duyệt hoặc thông điệp `RESOLVE_PENDING_APPROVAL` | `injected.ts` đóng băng `Object.freeze` & `writable: false`; `contentScript.ts` lọc whitelist `CIP30_ALLOWED_METHODS`; `background.ts` kiểm tra `isTrustedExtensionPopupSender` (`popup.html?approval=1`) | Live Pentest `A1`, `B2`, `B4` (`PASS`); Unit Test Pha 4 (`walletFlow.test.ts`) |
| **Tampering** | Kẻ tấn công sửa gói QR JSON giả mạng (`testnet` ↔ `mainnet`); tráo đầu ra tiền thối (Change-Hijack); sửa bundle `extension/dist/*.js` | `qrValidator.ts` đối chiếu CBOR thực tế vs JSON; `xpubDerive.ts` + `cardanoTxCbor.ts` đối chiếu Output với tập địa chỉ `Account xPub`; `SHA256SUMS.txt` chốt hash từng file `dist/*.js` | Unit Test Anti-Change-Hijack (`Priority 1`) & `npm run verify:bundle -- --check` |
| **Repudiation** | dApp gửi CBOR khác nội dung hiển thị hoặc QR 2 trả chữ ký giả / không khớp giao dịch | Ví Lạnh ký trực tiếp lên `hash_transaction(txBody)` và giải mã CBOR độc lập; Extension kiểm tra chữ ký **Ed25519 bằng WebCrypto** (`verifySignedTxWitnessesWebCrypto`) + khớp `txHash == txBodyHashHex` | Unit Test `Core Security Audit` (100+ vector) & kiểm thử Preprod thực tế |
| **Information Disclosure** | ColdApp rò rỉ Seed qua HTTP/WebSocket; URL Custom Node rò rỉ `user:pass@`; brute-force PIN Profile Lock | `ColdApp` có `0` lời gọi mạng (xác minh AST); `assertSafeNodeUrl` cấm `http://` ngoài loopback & cấm `user:pass@`; `profileLock.ts` dùng **600.000 vòng PBKDF2-SHA256** + exponential backoff | `npm run security:audit` + Unit Test `Phase 4 Audit Hardening` |
| **Denial of Service** | dApp gửi hex khổng lồ làm treo Extension; CBOR `uint64-max` gây treo parser; spam `enable()` song song gây race condition popup | `contentScript.ts` chặn chuỗi hex `> 65.536` ký tự; `cardanoTxCbor.ts` kiểm tra `Number.isSafeInteger` & biên buffer (`CBOR_EOF`); `background.ts` khóa bằng `tryAcquireApprovalSlot()` (`code=2`) & `withPinMutex` | Live Pentest `B3`, `Race Condition enable()`, `3a CBOR uint64-max` (`PASS`) |
| **Elevation of Privilege** | dApp chưa `enable()` gọi `getBalance`/`signTx`; cố ép duyệt giao dịch `Mint`/`Plutus` dù bị chặn; truyền BIP32 index âm hoặc Ed25519 torsion point | `background.ts` từ chối origin chưa cấp quyền (`code=-4`) & tái kiểm tra `canColdWalletSign === false` khi resolve; `crypto.ts` chặn index `< 0` / `>= 2^31`; `xpubDerive.ts` từ chối điểm bậc nhỏ `8 * P == Identity` | Live Pentest `B1`, `3b`, `3c` (`PASS`) & Unit Test `Phase 4 Audit Hardening` |

---

## 4. Pha 3 — Kết quả Cổng Tự động, Toàn vẹn Bundle & Chuỗi cung ứng

### 4.1. Kết quả Cổng Cách ly Tĩnh (`npm run security:audit`)
Kết quả thực thi trực tiếp sau chỉnh sửa cuối cùng:
- `ColdApp runtime closure`: `16 files` — **0 network calls, 0 Hot modules**
- `HotApp runtime closure`: `16 files` — **0 `crypto`/`bip39`/`coldSigner` modules**
- `Extension runtime closure`: `12 files` — **0 `crypto`/`bip39`/`coldSigner` modules**
- `Secret scan`: `41 source files scanned` — **0 secret matches**
- `Supply-chain lockfile & Extension SHA256SUMS`: **PASS (`AUDIT_GATE_OK`)**

### 4.2. Toàn vẹn Build Artifact (`extension/dist/SHA256SUMS.txt` — `SHA256_VERIFY_OK`)

| Artifact | Kích thước (bytes) | SHA-256 Digest |
| :--- | ---: | :--- |
| `extension/dist/background.js` | `65,879` | `f6eba2b23d3ff1dce4f6d5dd9bea83d712b158bccce8e1de02086f378503f04f` |
| `extension/dist/contentScript.js` | `1,917` | `40488f590e95258c5513e908c27e60b31d0f5d171183cfb47e61e88d68478869` |
| `extension/dist/injected.js` | `2,312` | `508db3984652f2208b98db932fdb5423e7547704b73830aabc70242d83411f5d` |
| `extension/dist/popup.js` | `248,961` | `077fdfeaea00ca78ab98cba37b8230b527e361c1069d21d400f3cb9ac7773fc9` |
| `web-harness/bundle.js` | `1,366,585` | `5851a9c3554e1e534634339bbee5219d21c9bdb55787bf5250974867a196f5a7` |

### 4.3. Kết quả Quét CVE Trực tuyến (`npm audit` trên `package-lock.json`)
Tổng cộng **17 vulnerabilities** (`16 moderate`, `1 high`, `0 critical`, `0 low`), **không có CVE nào nằm trong đường dẫn chạy thực tế của Ví Lạnh hay Extension**:

| Gói phụ thuộc | Mức độ | Advisory | Phạm vi ảnh hưởng | Đánh giá rủi ro runtime |
| :--- | :--- | :--- | :--- | :--- |
| `glob <=14.0.5` | Moderate | `GHSA-c6wh-w8c3-cv3g` | `@react-native/codegen`, `@react-native/babel-preset`, `@react-native/community-cli-plugin`, `rimraf`, `test-exclude`, `babel-jest` | **Không ảnh hưởng runtime** (chỉ chạy ở CLI/tooling build & test trên máy phát triển) |
| `image-size 0.6.3 - 2.0.2` | High | `GHSA-5p2g-fcmc-qvqq`, `GHSA-w3rx-r6r6-pgpr` | `@react-native-community/cli` asset pipeline (JXL/HEIF/ICNS parser DoS) | **Không ảnh hưởng runtime** (ứng dụng không dùng `image-size` để phân tích ảnh người dùng/mạng) |
| `@emurgo/cardano-serialization-lib-nodejs`, `@scure/bip39`, `@noble/hashes` | None | — | Toàn bộ lõi mật mã & CBOR Cardano | **0 CVE** |

---

## 5. Pha 4 — Sổ Đăng ký Phát hiện & Khắc phục Thủ công (`F-01` → `F-10`)

| Mã | Mức độ | File & Vị trí | Mô tả phát hiện | Biện pháp khắc phục đã triển khai | Trạng thái |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **F-01** | High | `extension/src/background.ts` | Thiếu khóa nguyên tử slot phê duyệt và tin tưởng thông điệp resolve không xác định rõ query popup | Thêm `tryAcquireApprovalSlot()`, `isTrustedExtensionPopupSender` (`popup.html?approval=1`), và tái kiểm tra `canColdWalletSign === false` | **ĐÃ VÁ** |
| **F-02** | High | `extension/src/profileLock.ts`, `background.ts` | Số vòng PBKDF2 dưới ngưỡng khuyến nghị OWASP 2023+ (600.000) và thiếu mutex cho chuỗi đọc-cập nhật PIN | Nâng `DEFAULT_PBKDF2_ITERATIONS = 600_000`, thêm `needsPinRehash` nâng cấp tự động và bọc bằng `createAsyncMutex` (`withPinMutex`) | **ĐÃ VÁ** |
| **F-03** | Medium | `extension/src/injected.ts`, `contentScript.ts` | Bề mặt cầu nối `window.cardano` cần khóa chống gán đè hàm và chặn payload CBOR/hex quá lớn | Dùng `Object.freeze` + `writable: false`, lọc whitelist `CIP30_ALLOWED_METHODS`, giới hạn chuỗi hex `65.536` ký tự | **ĐÃ VÁ** |
| **F-04** | Medium | `extension/src/cardanoTxCbor.ts` | Đọc độ dài uint64 trong CBOR cần chốt biên an toàn chống DoS lặp/tràn số nguyên | Kiểm tra `Number.isSafeInteger` và biên buffer (`CBOR_EOF`) trong `skipCborItem` | **ĐÃ VÁ** |
| **F-05** | Medium | `extension/src/xpubDerive.ts` | `decodePoint` chưa loại bỏ điểm đơn vị `(0, 1)` và các điểm bậc nhỏ (small-subgroup torsion points) của Ed25519 | Bổ sung kiểm tra `isIdentityPoint(scalarMulPoint(pt, 8n))` ném lỗi `INVALID_ED25519_LOW_ORDER_POINT` | **ĐÃ VÁ** |
| **F-06** | Medium | `src/core/crypto.ts` | `deriveAccountKeys` chưa chặn `accountIndex`/`addressIndex` âm hoặc $\ge 2^{31}$ và thiếu `try/finally` giải phóng toàn bộ khóa WASM trung gian | Thêm `assertValidDerivationIndex` và giải phóng toàn bộ `purposeKey`, `coinTypeKey`, `accountKey`, `roleKey` trong `finally` | **ĐÃ VÁ** |
| **F-07** | Low | `src/core/coldSigner.ts` | Các đối tượng WASM tạo trong `signRawTransactionOffline` chưa được giải phóng tường minh nếu phát sinh ngoại lệ | Bao bọc bằng `try/finally` với `safeFreeWasm` | **ĐÃ VÁ** |
| **F-08** | Low | `src/services/cardanoNode.ts` | `assertSafeNodeUrl` chưa chặn URL chứa `user:pass@`; `submitSignedTransaction` chưa kiểm tra format `txHash` node trả về | Chặn `parsed.username \|\| parsed.password` (`CREDENTIALS_IN_URL_FORBIDDEN`) và ép `/^[0-9a-f]{64}$/i` (`SUBMIT_TX_INVALID_RESPONSE`) | **ĐÃ VÁ** |
| **F-09** | Low | `src/security/qrValidator.ts`, `ColdWalletScreen.tsx` | Thiếu đối chiếu tiền tố Bech32 tùy chọn trong `CARDANO_XPUB_ACCOUNT` với `network`; UI Ví Lạnh giữ `publicAddresses` cũ khi đổi mạng | Kiểm tra `addr1`/`addr_test1` & `stake1`/`stake_test1` trong `qrValidator.ts`; thêm `useEffect([network])` xóa state địa chỉ cũ trên `ColdWalletScreen.tsx` | **ĐÃ VÁ** |
| **F-10** | Low | `extension/manifest.json`, `extension/src/popup.tsx` | Extension dùng URL Node HTTPS tùy chỉnh có thể bị Chrome MV3 chặn fetch nếu ngoài danh sách Koios cố định | Giữ tối thiểu `host_permissions`, bổ sung `optional_host_permissions` và chỉ gọi `chrome.permissions.request` khi người dùng chủ động lưu Custom Node | **ĐÃ VÁ** |

---

## 6. Pha 5 — Kiểm thử Động, Vector Mật mã & Pentest Trực tiếp

### 6.1. Bộ Kiểm thử Tự động Sau Chỉnh sửa Cuối cùng
- `npm run typecheck` (`tsc --noEmit`): **0 lỗi**
- `npx tsc -p extension/tsconfig.json --noEmit`: **0 lỗi**
- `node --test src/tests/walletFlow.test.ts`: **18/18 PASS**, **0 FAIL**, **0 SKIPPED** (`8714.36ms`)
  - Bao phủ: Vector chuẩn CIP-1852 / Icarus; luồng Transfer + Staking + Deregister + Conway `VoteDelegation`; Animated QR CRC32 out-of-order; đối khớp ngang hàng 100 đường dẫn xPub pure-JS với CSL; 100+ vector CBOR/CSL/WebCrypto Ed25519; Anti-Change-Hijack; PBKDF2 600k + race/spoof CIP-30; và regression tests cho `F-05` → `F-09`.

### 6.2. Pentest dApp Trực tiếp Trên Trình duyệt Chrome/Edge (`web-harness/pentest-dapp.html`)
Kiểm thử tương tác thật giữa trang dApp giả lập tấn công tại `http://127.0.0.1:4174/web-harness/pentest-dapp.html` và MV3 Extension:
- **Kết quả quan sát trực tiếp:** **`PASS (Chặn đúng): 12 | FAIL (Lọt lỗ hổng): 0`**
- Danh sách vector đã kiểm chứng thực tế:
  1. `A1`: `Object.freeze=true`, chặn ghi đè `enable()` / `signTx()`.
  2. `B1`: Chặn gọi API đọc khi origin chưa `enable()` (`code=-4`).
  3. `B2`: Chặn 4 method/prototype độc hại (`evalScript`, `constructor`, `__proto__`, `SET_WATCH_PROFILE`) tại `contentScript` (`INVALID_CIP30_BRIDGE_ACTION`).
  4. `B3`: Chặn payload DoS `70.000` ký tự (`CIP30_PAYLOAD_TOO_LARGE`).
  5. `B4`: Chặn gọi action nội bộ qua cầu nối dApp (`INVALID_CIP30_BRIDGE_ACTION`).
  6. Race Condition `enable()`: Yêu cầu #2 bị từ chối tức thì (`code=2`) khi #1 đang mở popup phê duyệt.
  7. `3a`: CBOR `uint64-max` DoS trong `signTx` bị từ chối với `CBOR_EOF`.
  8. `3b`: `signData` (CIP-8) bị từ chối đúng chuẩn `code=3`.
  9. `3c`: Giao dịch `Mint` mù bị popup bật cảnh báo ĐỎ, vô hiệu hóa nút ký (`canColdWalletSign=false`), trả `code=2` khi từ chối.
  10. `4`: API đọc Watch-Only hoạt động bình thường sau khi cấp quyền (`networkId=0`, `usedCount=1`, `rewardCount=1`).

---

## 7. Pha 6 — Rủi ro Tồn dư (Residual Risks) & Điều kiện Trước Khi Phát hành Mainnet

1. **Chưa có Native Mobile Build (`android/` & `ios/`):** Kho chứa hiện tại chỉ gồm mã TypeScript/React Native và Extension MV3; phần lưu trữ Seed bằng phần cứng (**Android StrongBox/Keystore**, **iOS Secure Enclave**), cờ chống chụp màn hình (`FLAG_SECURE`), gỡ quyền `INTERNET` khỏi `AndroidManifest.xml` bản Cold, và gắn Camera quét Animated QR thật sẽ được thực hiện ở **Bước 2**.
2. **Không dùng Seed thật trên môi trường trình duyệt:** Không bao giờ nhập Seed Phrase chứa tài sản Mainnet thật vào `web-harness/` hoặc bất kỳ máy tính nào đang nối mạng; Watch-Only Extension chỉ an toàn khi nhận `Account xPub` / địa chỉ công khai từ một Ví Lạnh tách rời vật lý.
3. **Khuyến nghị kiểm toán ngoài (External Audit):** Trước khi phân phối bản dựng mobile tới người dùng phổ thông hoặc gọi vốn công khai (Project Catalyst), cần tái kiểm toán lớp cấu hình Native (Gradle/Xcode/Hermes/TLS) bởi một đơn vị kiểm toán độc lập thứ ba.
