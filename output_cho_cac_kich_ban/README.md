# STIX đầu ra Phase 2: các kịch bản thử nghiệm

Bundle STIX 2.1 do pipeline `pipeline.py --profile final` tạo ra (RAG đa mức + bge-reranker-base +
ngưỡng logit ≥ 0, Qwen2.5-7B, prompt metadata v3 + prompt ATT&CK v2, các luật kiểm tra evidence/IoC,
ID UUIDv5 tất định). Mỗi file đều hợp lệ ngay lượt validate đầu (schema dự án + thư viện `stix2`).

Các file ở đây là **bản xuất cho công cụ ngoài** (`export_interop.py`): giống hệt `output/*_stix.json`
nhưng bỏ `spec_version` ở cấp bundle. Golden schema của dự án bắt buộc trường này, còn STIX 2.1 chuẩn
không có nó; nếu giữ lại, công cụ tự nhận phiên bản (như `stix2.parse`) sẽ đọc file thành STIX 2.0 và
từ chối ID UUIDv5. Bản xuất đã được kiểm bằng `stix2.parse` không chỉ định phiên bản.

    python export_interop.py output\kb2_nimzaloader_stix.json output_cho_cac_kich_ban\KB2_nimzaloader_stix.json

| File | Bài nguồn | Nội dung chính |
|---|---|---|
| `KB1_ohiiho_diicot_ssh_botnet_stix.json` | OHIIHO Research, "Turf Wars at Scale" (đăng 2026-05-04) | actor Diicot/Outlaw; malware Diicot, XMRig, CNRig, Rete, Kinsing, Opera; 18 indicator (3 SHA-256 + 15 IP/dải mạng); 20 attack-pattern |
| `KB2_nimzaloader_stix.json` | Proofpoint, "NimzaLoader: TA800's New Initial Access Malware" (2021) | actor TA800; malware NimzaLoader; 9 indicator (2 SHA-256 + 3 domain C&C + 4 URL C&C), tất cả `indicates` → NimzaLoader; `TA800 uses NimzaLoader`; 23 attack-pattern |

Cho mọi file:
- `report` và mọi `indicator` có `external_references` trỏ về bài gốc; mọi indicator có `description` nêu
  vai trò và câu evidence nguyên văn.
- `created` / `modified` theo quy tắc phiên bản của STIX cho ID tất định (sổ `output/stix_object_registry.json`):
  cùng ID thì `created` giữ nguyên; `modified` chỉ đổi khi nội dung object đổi; chạy lại cùng bài cho ra file
  giống hệt. Object dùng chung giữa hai kịch bản (attack-pattern T1070.006) có cùng `created`/`modified` ở cả hai file. `report.published` là ngày của bài nguồn, `indicator.valid_from`
  là ngày quan sát sớm nhất mà bài nêu:
  - KB1: `published` 2026-05-04 (dòng `Published:` của bài), `valid_from` 2026-04-27.
  - KB2: `published` 2021-03-10 (ngày đăng trên trang Proofpoint; bản crawl thiếu ngày nên đã thêm dòng
    `PUBLISHED:` vào `data/kb2_nimzaloader.txt`), `valid_from` 2021-02-03 ("On February 3rd, 2021, Proofpoint
    observed…"). Ngày 2021-02-10 trong bài là ngày hết hạn ghi cứng trong sample, không phải ngày đăng.
- `malware.is_family` theo điều bài nói về tên đó: bài nói là một binary/process cụ thể thì `false`
  (KB1: `Opera` là tên process của miner); bài nói là họ / biến thể / fork / "-class" thì `true`; không có
  căn cứ nào thì giữ câu trả lời của Qwen.
- IoC chỉ được nối `indicates` với malware khi dòng chứa IoC nêu tên malware đó, hoặc bài chỉ có một malware.
  KB1 có 6 malware và các dòng IoC không nêu tên nào, nên không có quan hệ `indicates`.

## Nhập vào MISP

Dùng chức năng nhập STIX 2.x của MISP (giao diện: *Events → Import from… → STIX 2.x*, hoặc API
`/events/upload_stix/2`). Nên nhập ở trạng thái **chưa publish**, kiểm tra rồi mới publish, vì Wazuh chỉ
nên lấy IoC từ event đã publish. Cách ánh xạ từng trường phụ thuộc phiên bản MISP / `misp-stix`; nên thử
một file trước.

## Phải kiểm tra trước khi publish (cảnh báo cho Wazuh)

1. **KB1 có 2 dải mạng rất rộng**: `47.253.0.0/16` (Alibaba Cloud) và `171.244.0.0/16` (nhà mạng). Bài chỉ
   nêu chúng để chứa một IP của kẻ tấn công; **không được dùng để phát hiện** (bỏ cờ `to_ids` hoặc xóa).
   Tương tự `45.88.67.94` là hạ tầng cũ năm 2024.
2. **KB2: domain và URL C&C đã ngừng từ 2021** (bài ghi "C&C servers were already down"); chỉ nên dùng để
   dò lại log cũ, không cảnh báo thời gian thực. 2 hash SHA-256 dùng được cho phát hiện.
3. **Chưa có** `confidence`, `valid_until`, nhãn TLP và `created_by_ref` (schema đã hỗ trợ). Thời hạn nên quản
   lý bằng decaying model của MISP; gắn TLP và distribution khi nhập.
4. **Phần ATT&CK có precision khoảng 27% trên benchmark** và chưa được review lại: chỉ dùng làm ngữ cảnh cho
   chuyên viên, không làm căn cứ cảnh báo.
