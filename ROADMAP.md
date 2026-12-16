# Lộ trình Phát triển `Vi_Cardano` (`vi-cardano-airgapped`)

Lộ trình được chia theo đúng tiến trình kiểm chứng thực tế: **Lõi mật mã & Air-Gap → Web Extension Watch-Only & Kiểm toán nội bộ → Mobile React Native CLI (Android/iOS) → Kiểm toán độc lập & Phát hành Mainnet / Catalyst**.

---

## Giai đoạn 1: Lõi Mật mã, Giao dịch Conway & Kiểm thử Preprod (Đã hoàn tất)
- [x] Chuẩn hóa dẫn xuất CIP-1852 / Icarus (`mnemonicToEntropy` + tự xóa entropy/WASM) khớp vector địa chỉ chính thức của Cardano (`src/core/crypto.ts`, `src/core/address.ts`).
- [x] Hoàn thiện lớp dựng & ký giao dịch offline qua QR (`CARDANO_XPUB_ACCOUNT`, `CARDANO_RAW_TX`, `CARDANO_SIGNED_TX`) kèm Animated Multi-Part QR CRC32 (`src/security/multiPartQr.ts`).
- [x] Triển khai chính sách **No-Blind-Signing** (hiển thị Native Token, phí, change, cảnh báo metadata/address mangling; chặn Plutus/Mint/Script/chứng chỉ lạ/`network_id` sai lệch).
- [x] Hỗ trợ đầy đủ Staking & **Conway Governance** (`STAKE_REGISTRATION`, `STAKE_DELEGATION`, `STAKE_DEREGISTRATION` hoàn 2 ADA deposit, `VOTE_DELEGATION` tới `Abstain` / `NoConfidence` / `DRep`).
- [x] Vượt qua bài test giao dịch thật on-chain trên mạng **Cardano Preprod** (chuyển tADA, Staking, Conway one-shot registration+delegation+vote, và Deregistration hoàn deposit).

---

## Giai đoạn 2: Ví Nóng Web Extension MV3 (CIP-30) & Kiểm toán Nội bộ 6 Pha (Đã hoàn tất)
- [x] Xây dựng trọn bộ Extension Watch-Only MV3 (`0% Private Key`): đồng bộ UTxO, đa địa chỉ từ Account `xPub`, chuyển ADA/Native Token, Staking và xuất/nhập QR1 ↔ QR2.
- [x] Triển khai cổng CIP-30 (`window.cardano.vicardano`) theo kiến trúc **Lace `AsyncKeyAgent`** + đa đường dẫn **TyphonJS** + chống Change-Hijack bằng `xPub` (`extension/src/xpubDerive.ts`) + xác thực chữ ký **WebCrypto Ed25519**.
- [x] Khóa hồ sơ Watch-Only bằng **PIN PBKDF2-SHA256 (600.000 vòng)** + `createAsyncMutex` (`extension/src/profileLock.ts`) + cấp quyền động `optional_host_permissions` cho Custom HTTPS Node.
- [x] Hoàn tất quy trình **Kiểm toán Bảo mật Nội bộ 6 Pha** (`docs/SECURITY_AUDIT_REPORT.md`):
  - Cổng cách ly tĩnh AST (`npm run security:audit` → `AUDIT_GATE_OK`).
  - Toàn vẹn SHA-256 (`npm run verify:bundle -- --check` → `SHA256_VERIFY_OK`).
  - Quét CVE trực tuyến `npm audit` (0 CVE ở thư viện runtime mật mã/Cardano).
  - Bộ test tự động **18/18 PASS** + Pentest trình duyệt sống Chrome/Edge **`PASS: 12 | FAIL: 0`** (`web-harness/pentest-dapp.html`).
  - Tách sẵn lớp ranh giới đa chuỗi `CardanoWatchOnlyLayer` ↔ `MidnightWatchOnlyLayer` (`src/core/chainLayers.ts`).

---

## Giai đoạn 3: Bước 2 — Khởi tạo Mobile React Native CLI Native (`android/` & `ios/`) (Đang chờ triển khai)
*Mục tiêu: Đưa kiến trúc 2 ví từ mô phỏng JS/Extension thành 2 ứng dụng di động tách biệt cài trên 2 thiết bị vật lý thật.*

- [ ] **Khởi tạo lớp Native Android/iOS (React Native CLI):**
  - Tạo thư mục `android/` và `ios/` chuẩn React Native CLI (`0.76.x`); cấu hình 2 product flavors / build targets tách biệt từ `src/ColdApp.tsx` (`COLD_ONLY`) và `src/HotApp.tsx` (`HOT_ONLY`).
  - Tuyệt đối không gắn alias `web-harness/` vào bản build native; tích hợp binding `@emurgo/cardano-serialization-lib` tương thích mobile.
- [ ] **Gia cố hệ điều hành & Phần cứng cho Ví Lạnh (`ColdApp`):**
  - Gỡ bỏ hoàn toàn quyền `<uses-permission android:name="android.permission.INTERNET" />` trong `AndroidManifest.xml` bản Cold.
  - Bật `FLAG_SECURE` trên Android (ngăn chụp màn hình / quay màn hình / lộ ảnh xem trước trong Recent Apps khi hiển thị Seed Phrase hoặc QR).
  - Nối `@react-native-community/netinfo` thật vào `networkGuard.ts` để khóa UI tức thì nếu bật Wi-Fi / 4G / Bluetooth.
  - Tích hợp lưu trữ khóa mã hóa phần cứng (`react-native-keychain` sử dụng Android StrongBox/Keystore & iOS Secure Enclave kết hợp sinh trắc học) thay thế bộ nhớ RAM tạm 3 phút cho nhu cầu giữ ví lâu dài.
- [ ] **Camera QR & Multi-Part Animated QR Thực tế:**
  - Gắn `react-native-qrcode-svg` + Camera scanner thật (ví dụ `react-native-vision-camera`) vào adapter `src/components/mobileQrHardware.tsx`.
  - Đồng bộ chế độ **Animated Multi-Part QR** (`VICARDANO_QR_V1`) giữa **Popup Extension / Hot Mobile ↔ Camera Cold Mobile** để quét mượt giao dịch nhiều UTxO và nhiều Native Token.

---

## Giai đoạn 4: Kiểm thử Thực địa Hai Máy, Audit Độc lập & Mainnet / Catalyst (Tương lai)
- [ ] **Diễn tập End-to-End 2 thiết bị vật lý trên Preprod:**
  - Chạy thực tế chuỗi Transfer, Staking, Conway `VoteDelegation`, Native Token và Deregistration giữa **Hot Mobile / Extension** ↔ **Cold Mobile offline vĩnh viễn**.
  - Thực hiện lại Audit Pha 3–5 cho lớp native (ProGuard/Hermes, certificate pinning / TLS strictness, camera & clipboard sanitization).
- [ ] **Đóng gói hệ sinh thái & Project Catalyst (`docs/CATALYST_STRATEGY.md`):**
  - Tách phần giao thức QR + CBOR framing thành thư viện mở `react-native-cardano-airgap` (Pluggable Signer cho CSL / `@scure/bip32` / Evolution SDK).
  - Thuê đơn vị kiểm toán độc lập bên thứ 3 đánh giá bản release trước khi công bố sử dụng **Cardano Mainnet** đại trà và phát hành trên Google Play / App Store.
- [ ] **Mở rộng có kiểm soát sau Mainnet:**
  - Tích hợp hiển thị/ký Conway DRep ngay trên giao diện Extension Popup tương đương Core.
  - Tích hợp **Midnight Local ZK Prover** thực tế vào `MidnightWatchOnlyLayer` khi hệ sinh thái Midnight chuẩn hóa API & prover cục bộ.
