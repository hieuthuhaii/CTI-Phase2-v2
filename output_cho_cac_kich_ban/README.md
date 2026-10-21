# STIX đầu ra Phase 2: các kịch bản thử nghiệm

Bundle STIX 2.1 do pipeline `pipeline.py --profile final` tạo ra (RAG đa mức + bge-reranker-base +
ngưỡng logit ≥ 0, Qwen2.5-7B, prompt metadata v3 + prompt ATT&CK v2, các luật kiểm tra evidence/IoC,
ID UUIDv5 tất định). Mỗi file đều hợp lệ ngay lượt validate đầu (schema dự án + thư viện `stix2`).

| File | Bài nguồn | Nội dung chính |
|---|---|---|
| `KB1_ohiiho_diicot_ssh_botnet_stix.json` | OHIIHO Research, "Turf Wars at Scale" (2026-05-04) | actor Diicot/Outlaw; malware Diicot, XMRig, CNRig, Rete, Kinsing, Opera; 18 indicator (3 SHA-256 + 15 IP/dải mạng); 20 attack-pattern |
| `KB2_nimzaloader_stix.json` | Proofpoint, "NimzaLoader: TA800's New Initial Access Malware" (2021) | actor TA800; malware NimzaLoader; 5 indicator (2 SHA-256 + 3 domain C&C); 23 attack-pattern |

Mỗi report và indicator có `external_references` trỏ về bài gốc; mỗi indicator có `description` nêu vai trò
và câu evidence nguyên văn.

## Nhập vào MISP

Dùng chức năng nhập STIX 2.x của MISP (giao diện: *Events → Import from… → STIX 2.x*, hoặc API
`/events/upload_stix/2`). Nên nhập ở trạng thái **chưa publish**, kiểm tra rồi mới publish, vì Wazuh chỉ
nên lấy IoC từ event đã publish. Cách ánh xạ từng trường phụ thuộc phiên bản MISP / `misp-stix`; nên thử
một file trước.

## Phải kiểm tra trước khi publish (cảnh báo cho Wazuh)

1. **`valid_from` / `published` đang là thời điểm chạy pipeline**, không phải ngày của bài. KB2 thực tế là
   tháng 2/2021 (C&C đã ngừng hoạt động từ lúc đó), nên MISP và decaying model sẽ hiểu sai độ mới của IoC.
2. **KB1 có 2 dải mạng rất rộng**: `47.253.0.0/16` (Alibaba Cloud) và `171.244.0.0/16` (nhà mạng). Bài chỉ
   nêu chúng để chứa một IP của kẻ tấn công; **không được dùng để phát hiện** (bỏ cờ `to_ids` hoặc xóa).
   Tương tự `45.88.67.94` là hạ tầng cũ năm 2024.
3. **KB2: 3 domain C&C đã ngừng từ 2021**; chỉ nên dùng để dò lại log cũ, không cảnh báo thời gian thực.
   2 hash SHA-256 dùng được cho phát hiện.
4. **Chưa có** `confidence`, `valid_until`, nhãn TLP và `created_by_ref` (schema đã hỗ trợ nhưng pipeline
   chưa tự gán; cần chọn chính sách). Hãy gắn TLP và distribution trong MISP khi nhập.
5. **Phần ATT&CK có precision khoảng 27% trên benchmark**: chỉ dùng làm ngữ cảnh cho chuyên viên, không làm
   căn cứ cảnh báo.
