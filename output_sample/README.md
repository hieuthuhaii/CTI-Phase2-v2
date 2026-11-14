# output_sample: pipeline cuối trên bài mẫu thư mục `loader`

Nguồn: `Desktop\CTI\Data_train\dataset\loader` (884 bài). Đã chọn 10 bài có "loader" trong tên, không trùng
benchmark/KB và có IoC; bản copy đầu vào ở `data/sample_loader/`. Chạy bằng `bash run_sample.sh` (profile `final`,
extract mode); script bỏ qua bài đã có `_stix.json`.

Đã chạy đủ 10/10 bài (2026-11-04 và đêm 2026-11-04→05). Mỗi bài có `<tên>_stix.json` (bundle cuối),
`<tên>_run.log` và `<tên>_llm_debug/` (câu trả lời của Qwen). Cả 10 bundle đều VALID_DIRECT (không cần sửa).

| # | Bài | Malware / actor | Indicator (có `indicates`) | attack-pattern | `published` | Thời gian |
|---|---|---|---|---|---|---|
| 1 | Batloader | Batloader; campaign Water Minyades | 13 domain (13) | 23 | 2022-11-27 | 92 phút |
| 2 | Gootkit Loader | Gootkit Loader | 4 SHA-256 + 1 IP + 22 URL + 1 domain = 28 (28) | 25 | thời điểm chạy | 46 phút |
| 3 | Universal Rootkit Loader | FiveSys (rootkit mới chưa có tên) | 3 domain + 2 IP (0) | 27 | 2023-05-31 | 56 phút |
| 4 | NetDooka / PrivateLoader | NetDooka, PrivateLoader (`PrivateLoader drops NetDooka`) | 38 SHA-256 + 4 IP + 2 domain + 5 URL = 49 (38) | 21 | thời điểm chạy | 134 phút |
| 5 | RustyBuer | RustyBuer, Buer | 3 SHA-256 (0) | 25 | thời điểm chạy | 48 phút |
| 6 | Nozelesn / Emotet | Emotet, Nymaim, Nozelesn (`Nymaim drops Nozelesn`) | 5 SHA-256 (3) | 19 | 2019-02-07 | 41 phút |
| 7 | TA416 PlugX | PlugX; actor TA416 (aliases Mustang Panda, RedDelta) | 1 IP + 2 URL (3) | 23 | 2020-10-10 | 24 phút |
| 8 | URSNIF/EMOTET/DRIDEX/BitPaymer | 4 malware (`EMOTET drops URSNIF`, `DRIDEX drops BitPaymer`) | 4 SHA-256 (4) | 9 | thời điểm chạy | 17 phút |
| 9 | ZLoader | ZLoader | 2 domain + 2 URL (4) | 35 | 2020-04-08 | 34 phút |
| 10 | Spyder Loader | Spyder Loader; 1 campaign | 88 SHA-256 (88) | 15 | thời điểm chạy | 62 phút |

Cả 10 bài đã được dựng lại (lần cuối 2026-11-05) sau khi sửa pipeline, từ câu trả lời Qwen đã lưu, không gọi lại Qwen.
Lệnh dựng lại là `replay_extraction.py` (thêm `--meta-output` cho NetDooka) rồi `pipeline.py --draft-file`; log ở
`<tên>_replay.log`.

## Đã sửa trong pipeline (test ở `tests/test_ioc_robustness.py`)

1. **NetDooka: form meta bị cắt.** Qwen chép cả đoạn văn dài làm evidence và chạm giới hạn 5000 token, nên parser
   lấy nhầm object malware đầu tiên làm cả form. Đã sửa ba chỗ:
   - `parse_meta_output` cứu các mục hoàn chỉnh trước chỗ cắt.
   - Heading "Indicators of Compromise (IOCs)" và các tiêu đề phụ như "Domains and URLs" nay được nhận là bảng IoC.
   - Tên phát hiện của antivirus (`Trojan.Win32.STOP.EL`, …) bị loại khỏi danh sách malware.
2. **Rootkit: domain hợp lệ bị lấy làm IoC.** Guard `listed_as_non_ioc` loại domain/IP mà bài liệt kê là bị bỏ qua,
   được theo dõi hoặc là trang hợp lệ/nạn nhân. Đã loại 10 domain (baidu, so.com, sogou và 7 trang nạn nhân).
3. **Hash thật bị guard "không có ngữ cảnh hash" loại** (`hash_has_context`):
   - Spyder Loader: heading có thêm phần đuôi ("Indicators of Compromise (IOCs) – Spyder Loader"), nên cả 88
     SHA-256 bị loại (0 → 88 indicator).
   - Nozelesn: tiêu đề cột "| File Name | SHA-256 |" nằm xa hơn 3 dòng so với các hàng cuối bảng (3 → 5).
   - RustyBuer: danh sách "- OfficeVerifySign.exe (hash)" chỉ có mục cuối ghi "sha256:" (1 → 3).

   Guard nay chấp nhận heading có phần đuôi ngắn, tiêu đề cột của bảng markdown và các mục cùng danh sách. Hai chuỗi
   hex trong chuỗi check-in của Buer (Bot ID và SHA-256 của file rỗng) vẫn bị loại đúng.
4. **ZLoader: URL dính dấu ngoặc kép cong.** Regex URL lấy cả `”` ở cuối (`.../wp-config.php”`). Nay regex dừng ở
   “ ” ‘ ’ « ».

5. **IoC (đợt 2), đo trên cả 883 bài dataset `loader`, không gọi LLM.**
   - Tỷ lệ chuỗi hex được nhận là hash file tăng từ 39% lên 85%. Số bài có ≥5 hash mà bị loại quá nửa giảm từ 95 xuống 36.
     Không có hash nào trước nhận mà giờ bị loại.
   - Các dạng mới được nhận: bảng vỡ mỗi ô một dòng (NetDooka, BazarCall), nhiều hash trên một dòng, khối toàn hash
     không có tiêu đề, dòng nhãn ngắn trong mục IoC ("Connections", "BazarCall"), tên file ngay cạnh hash
     ("autorunnn.exe module (hash)").
   - Hash mà bài ghi là benign/legitimate (file hợp lệ dùng cho DLL side-loading) bị loại.
   - URL và domain defang có dấu cách ("podkowalesna [.] pl") nay được lấy đúng (Gootkit thêm 22 URL). Không còn
     domain bị cắt ("covid19.gov" từ "covid19.gov[.]gd"). Thêm các ccTLD phổ biến (au, ca, ch, at, ae…). Tên phát hiện
     antivirus kiểu "Trojan.XML.PHISH.AE" không bị lấy làm domain.
6. **Gắn IoC với malware.** Nhãn trong bảng IoC giờ được đọc cả khi bảng bị vỡ. Nhãn là tên thành phần ("Loader",
   "RAT", "Driver") được gắn vào malware mà bài viết kèm thành phần đó ("NetDooka loader") hoặc gọi là framework
   ("NetDooka Framework"). NetDooka: 0 → 38/49 indicator có `indicates`.
7. **Thực thể.**
   - `is_family` mặc định là true cho malware có tên riêng; chỉ false khi bài nói đó là một file/tiến trình cụ thể.
   - Tên chỉ gồm từ mô tả ("signed rootkit", "unknown threat actor", "backdoor Trojan") bị loại. Khi bài có một
     malware chưa đặt tên, IoC không bị gắn vào malware duy nhất có tên (ở bài Rootkit, FiveSys chỉ được nhắc để so
     sánh).
   - Alias được gộp theo danh sách alias của ATT&CK (file offline) hoặc câu "also known as / aka" trong bài. TA416,
     Mustang Panda và RedDelta thành một threat-actor có `aliases`.

Kiểm tra hồi quy trên mọi câu trả lời Qwen đã lưu (benchmark P01–P10, N01, KB2, KB3 và 10 bài này), so với code
trước khi sửa: ATT&CK không đổi ở bài nào (trừ Gootkit, xem dưới), nên điểm trên GT giữ nguyên. Benchmark chỉ đổi
`is_family` và loại tên "backdoor Trojan" (P06). Ở Gootkit, T1071.001 bị loại đúng: evidence của nó chỉ là danh sách
URL trong mục IoC.

## Còn cần duyệt trước khi đưa vào MISP

1. **Indicator chưa nối với malware.** Gồm RustyBuer (3), Rootkit (5; thuộc rootkit chưa có tên), Nozelesn (2) và 11
   IoC mạng của NetDooka. Bài không nói rõ chúng thuộc malware nào, nên pipeline không đoán.
2. **Ngày `published`.** Bài 2, 4, 5, 8 và 10 không có ngày đầy đủ trong bài, nên `published` lấy thời điểm chạy, và
   mỗi lần dựng lại sinh một version mới. Cần thêm `PUBLISHED: YYYY-MM-DD` vào đầu file, hoặc sửa pipeline để dùng
   ngày thiếu ngày trong tháng ("December 2022").
3. **ATT&CK.** Mỗi bài có 9–35 kỹ thuật (ZLoader 35), nhiều hơn mức trung bình của benchmark (khoảng 10). Với
   precision khoảng 30% trên GT, phần này chỉ là đề xuất và cần analyst duyệt.
