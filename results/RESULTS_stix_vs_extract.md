# So sánh: Qwen tự viết STIX (stix mode) và Qwen điền form, Python dựng STIX (extract mode)

Cùng mô hình (qwen2.5:7b qua Ollama), cùng RAG của profile `final`, cùng 11 bài GT v2 (P01–P10, N01).

- **stix mode:** kiểu STIXAgent, `pipeline.py --analyze-mode stix`. Qwen nhận `prompt.txt`, draft schema, ngữ cảnh
  RAG, toàn văn bài và danh sách thực thể regex, rồi viết bundle STIX. Sau đó pipeline gán UUID, chuẩn hoá,
  validate và sửa tất định như bình thường. Chạy bằng `stix_mode_eval.py` ngày 2026-11-04, 01:09–03:26, trung bình
  12,5 phút một bài.
- **extract mode:** pipeline cuối, bundle trong `debug/stixagent_eval/` (xem `RESULTS_stixagent_style.md`).

So sánh bằng `stix_mode_compare.py`; số liệu đầy đủ nằm ở `debug/stix_mode_compare.json`. Output thô của Qwen ở
`debug/stix_mode_eval/<id>/raw_output.txt`.

## Kết quả chính

| Chỉ số | extract mode | stix mode |
|---|---|---|
| Bundle cuối hợp lệ | **11/11** | **0/11** |
| Tuân thủ schema, JSON thô của mô hình (Bayes, HDI 95%) | — (mô hình không viết STIX) | 82,84 [80,52; 85,15] |
| Tuân thủ schema, bundle cuối (Bayes, HDI 95%) | 99,95 [99,02; 100,00] | 0,05 [0,00; 0,98] |
| Tên object có trong bài (Bayes, HDI 95%) | 73,83 [62,09; 85,57] | 0,05 [0,00; 0,98] |
| Lỗi validate, JSON thô | — | regex 22, khác 2 |
| Lỗi validate, bundle cuối | 0 | 11 bài không có bundle hợp lệ |
| attack-pattern (P01–P10) | 103 | 0 |
| ATT&CK trúng GT strict | 31 | 0 |
| ATT&CK precision / recall / F1 | 30,1% / 44,9% / 0,360 | 0 / 0 / 0 |
| attack-pattern ở bài đối chứng N01 | 3 | 0 |
| indicator / malware / threat-actor / relationship | 5 / 33 / 5 / 16 | 0 / 0 / 0 / 0 |

So sánh cặp các kỹ thuật GT tìm được:

- chỉ extract mode tìm được: 31;
- chỉ stix mode tìm được: 0;
- McNemar chính xác: p = 2 × 0,5³¹ ≈ 9,3 × 10⁻¹⁰.

## Qwen đã viết gì ở stix mode

Ở cả 11 bài, Qwen chỉ trả về một bundle gồm **đúng một object `report`**. Object này có `object_refs: []` và không
có malware, indicator, attack-pattern hay relationship nào. Output dài 411–486 ký tự, khoảng 170–190 token, với
`done_reason=stop`: mô hình tự dừng, không bị cắt vì `num_predict`. Prompt dài 6,6k–9,2k token, nằm trong
`num_ctx` 24576, nên cũng không bị cắt ở đầu vào.

Lỗi này không phải do prompt dựng sai. Prompt của P01 được dựng lại để kiểm tra, và có đủ mọi phần:

- quy tắc;
- draft schema;
- ngữ cảnh RAG;
- toàn văn bài;
- thực thể regex, ví dụ `truesight.sys`.

Qwen có đọc bài. Tên report phần lớn hợp lý, ví dụ "Charming Kitten Targets Multiple Victims with BellaCiao
Malware" và "APT31 Targeting Russian IT Sector", nhưng P03 và P06 không có `name`. Tuy vậy:

- Qwen không đưa ra thực thể nào, kể cả BellaCiao và APT31 mà chính nó vừa nêu trong tên report.
- `published` ở cả 11 bài là thời điểm sinh output, không phải ngày đăng bài.

Pipeline từ chối các bundle này ở tầng `stix2`, vì STIX 2.1 bắt buộc `report.object_refs` không rỗng. Repair tất
định không thể sửa được, vì không có object nào để tham chiếu.

Kết quả này khớp với các lượt stix mode trước đây trong `C:\CTI-Phase2\output`. Ở đó, `thesis_report` cũng có
0 attack-pattern và 0 indicator, kèm một relationship trỏ tới object không tồn tại.

## Đọc kết quả

1. **Điểm tuân thủ schema không đo nội dung.** JSON thô chỉ có một object `report` vẫn đạt khoảng 83%. Gần như
   toàn bộ lỗi là ID tạm `bundle--tmp-0`/`report--tmp-1`, mà prompt yêu cầu và pipeline sẽ thay bằng UUID. Nếu
   tính như STIXAgent (công cụ UUID điền ID trước khi validate), điểm này còn cao hơn. Vì vậy một bundle rỗng có
   thể đạt điểm tuân thủ cao. Đây là lý do cần thêm thước đo nội dung so với GT, như precision/recall ATT&CK ở trên.
2. **Với Qwen2.5-7B, giao việc viết STIX cho mô hình không dùng được.** Mô hình phải cùng lúc đọc bài, chọn thực
   thể và giữ đúng cú pháp STIX. Với prompt nhiều ràng buộc chống bịa đặt ("smallest evidence-grounded draft",
   "do not create…"), nó chọn phương án an toàn nhất là không đưa ra gì. Extract mode tách việc: Qwen chỉ trả lời
   các câu hỏi nhỏ (form meta và các batch ATT&CK 5 ứng viên), còn Python dựng STIX. Nhờ vậy nó có 11/11 bundle
   hợp lệ và recall ATT&CK 44,9%.
3. **Giới hạn của phép so sánh.**
   - Chỉ có một prompt cho stix mode: `prompt.txt` hiện tại của dự án, viết để chặn vòng lặp sinh placeholder.
   - Chỉ có một lần chạy cho mỗi bài.
   - STIXAgent dùng mô hình lớn hơn (GPT-4o, Gemini, DeepSeek-R1-Distill-Qwen-32B, Llama 70B) và có agent
     `fetch_missing_info` tra web.

   Vì vậy kết quả cho thấy stix mode thất bại *với mô hình 7B và phần cứng của đề tài*. Nó không chứng minh rằng
   mọi thiết kế để LLM viết STIX đều thất bại.
