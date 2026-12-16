# Ghi chú Chiến lược Nộp Project Catalyst (Cardano) — `Vi_Cardano`

*Ngày ghi chú: 2026-12-16*

---

## 1. Hai hướng nộp tiềm năng khi cổng Project Catalyst mở

### Hướng A — `Cardano Use Cases: Prototype & Launch` (hoặc `Concept`)
- **Mức ngân sách tham khảo:** `15.000 – 50.000 ADA` cho giai đoạn hoàn thiện MVP, kiểm thử bảo mật (security audit cơ bản) và phát hành lên Google Play / App Store.
- **Thông điệp trọng tâm thuyết phục cộng đồng vote:**
  - Tách biệt hoàn toàn **Ví Nóng (Watch-Only)** và **Ví Lạnh (Air-Gapped Offline Signing qua QR)** — giải quyết trực tiếp nỗi lo bị hack ví mềm của người dùng phổ thông mà **không tốn chi phí mua ví cứng chuyên dụng**.
  - Giải quyết đúng các nhu cầu thật on-chain: xử lý đa địa chỉ UTXO (`0/x` & `1/y`), Staking / Conway `VoteDelegation`, rút thưởng, và hủy đăng ký stake key để **hoàn 2 ADA deposit**.

### Hướng B — `Cardano Open: Developers` (tách lõi thành thư viện mã nguồn mở)
- **Nguyên tắc định vị (tránh trùng lặp với `csl-mobile-bridge`, Evolution SDK, Mesh):**
  - Không chỉ đóng gói lại `@emurgo/cardano-serialization-lib`.
  - Định vị gói thư viện là **`react-native-cardano-airgap`** (hoặc bộ chuẩn **Cardano Air-Gapped QR Protocol**) giải quyết 3 bài toán mà hệ sinh thái chưa có thư viện dùng chung:
    1. **Giao thức đóng gói & phân mảnh QR (Chunked / Animated QR Framing):**
       - Tự động nén giao dịch CBOR (hoặc chỉ truyền `TransactionBody` + `TransactionWitnessSet` để giảm kích thước), chia thành nhiều khung hình QR kèm mã kiểm tra toàn vẹn (CRC32 / SHA-256 checksum) để camera điện thoại phổ thông / đời cũ vẫn quét mượt các giao dịch phức tạp (nhiều UTXO, rút stake deposit, gửi nhiều Native Token).
    2. **Kiến trúc tách bạch Hot / Cold Payload (Watch-Only ↔ Signer):**
       - Chuẩn hóa schema dữ liệu trao đổi giữa máy online (xuất `CARDANO_XPUB_ACCOUNT` / stake key và `CARDANO_RAW_TX` chưa ký) và máy offline (giải mã & hiển thị minh bạch từng output/asset/fee/anti-mangling cho người dùng kiểm tra trước khi ký và xuất lại `VKeyWitness` CBOR / `CARDANO_SIGNED_TX`).
    3. **Tương thích đa Engine ký (Pluggable Signer):**
       - Tách hoàn toàn lớp giao thức khung truyền tải QR khỏi lõi mật mã bên dưới, cho phép lập trình viên cắm tùy ý `@emurgo/cardano-serialization-lib`, `@scure/bip32`, Evolution SDK hoặc bộ CBOR/Ed25519 thuần JS.

---

## 2. Đối chiếu nhanh với hiện trạng `Vi_Cardano` trong repo

| Hạng mục theo chiến lược | Hiện trạng đã có trong `Vi_Cardano` | Phần cần bổ sung thêm để đạt chuẩn Catalyst |
| :--- | :--- | :--- |
| **Chunked / Animated QR + Checksum** | Đã có `VICARDANO_QR_V1` + CRC32 trong `src/security/multiPartQr.ts` và `QRDisplay.tsx` / `QRScanner.tsx`. | Thêm tùy chọn nén (`deflate`/CBOR-bytes base64url) & chế độ payload gọn chỉ truyền `TxBody` + `VKeyWitnessSet`. |
| **Chuẩn Hot ↔ Cold Payload** | Đã có `CARDANO_XPUB_ACCOUNT`, `CARDANO_RAW_TX`, `CARDANO_SIGNED_TX` trong `src/security/qrValidator.ts` & `src/core/transaction.ts`. | Tách schema & validator thuần JS không phụ thuộc CSL-Nodejs thành gói npm độc lập (`react-native-cardano-airgap`). |
| **Pluggable Signer** | Đã có contract `AsyncKeyAgent` / `QrAirgappedKeyAgent` (`src/core/keyAgent.ts`) + 2 engine thực tế (CSL NodeJS và Pure-JS CBOR/WebCrypto trong `extension/src/cardanoTxCbor.ts`). | Chuẩn hóa adapter interface `AirgapSignerAdapter` cho CSL, `@scure/bip32` và Evolution SDK kèm tài liệu + ví dụ tích hợp. |
| **Use Case Prototype & Launch** | Đã chạy thực chiến trên Preprod (Transfer, Staking, Conway `VoteDelegation`, Register/Deregister, Native Token, Extension MV3 + PIN PBKDF2). | Hoàn thiện **Bước 2 (React Native CLI Native `android/` & `ios/`)**, quay video demo 2 điện thoại thật + Extension, và dự toán ngân sách Audit + Release store. |
