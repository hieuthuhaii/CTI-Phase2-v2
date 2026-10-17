# Prompt metadata (malware / actor / IoC / quan hệ): v1 so với v2 và v3

Chạy 2026-10-17, `meta_eval.py` (một lượt gọi Qwen cho mỗi bài và mỗi prompt, không chạy phần ATT&CK). Log:
`debug/meta_eval.txt`, `debug/meta_eval_v3.txt`. Kết quả thô: `debug/meta_eval/<prompt>/<bài>.json`.

Bộ đánh giá gồm 3 bài không thuộc bộ test ATT&CK: OHIIHO (Diicot), `thesis_report`, Malaysian APT40. **Nhãn kỳ vọng
là bản nháp do Claude soạn** từ nội dung bài, chưa được duyệt. Kết quả được chấm **sau** `validate_metadata`, tức
đúng những gì đi vào STIX.

| Prompt | Malware đúng | Tên sai | Actor đúng | Quan hệ đúng | Quan hệ sai | IoC | Qwen đề xuất hash/IP làm tên |
|---|---|---|---|---|---|---|---|
| v1 `prompt_extract_meta.txt` | 4/9 | 0 | 1/2 | **3/3** | 0 | 30 | 3 |
| v2 `prompt_extract_meta_v2.txt` | **8/9** | 0 | **2/2** | 1/3 | 0 | 28 | **0** |
| v3 `prompt_extract_meta_v3.txt` | **8/9** | 0 | **2/2** | 1/3 | 0 | 30 | **0** |

v2 thêm các quy tắc: tên không bao giờ là một IoC; tên của nhóm tấn công là actor; gỡ bỏ hay diệt malware khác
không phải quan hệ; giá trị IoC lấy từ danh sách ứng viên (bài có thể viết dạng che); domain của nguồn tham khảo
không phải IoC. v3 = v2, với định nghĩa `drops` mở rộng (deploys, loads, serves as a conduit for…).

**Nhận xét**
- Bài OHIIHO: v1 không tìm được malware hay actor nào (lấy hash làm tên). v2/v3 tìm đủ XMRig, CNRig, Kinsing,
  Rete và actor Diicot/Outlaw.
- `thesis_report`: v2/v3 mất 2 quan hệ đúng (GachiLoader → Kidkadi, GachiLoader → Rhadamanthys). Mở rộng định
  nghĩa `drops` ở v3 không khôi phục được, nên nguyên nhân là hành vi của Qwen chứ không phải định nghĩa.
- Bài OHIIHO: Qwen vẫn đề xuất `Diicot → drops/uses → XMRig` dù prompt đã cấm. Quan hệ sai này bị chặn bởi bộ
  kiểm tra Python, không phải bởi prompt. Với Qwen 7B, bộ kiểm tra tất định mới là lớp bảo vệ chính.

**Lựa chọn:** v3 cho profile `final` (`profiles.py`), vì thêm 4 malware và 1 actor, không còn hash làm tên, đổi lại
mất 2 quan hệ. Profile `baseline` vẫn dùng v1. Số liệu ATT&CK của `final_eval.py` (mục 9 của file tổng hợp) được đo
với metadata v1; metadata chỉ ảnh hưởng tới ATT&CK qua danh sách tên thực thể đưa vào prompt ATT&CK. Bộ đánh giá rất
nhỏ (3 bài, nhãn nháp), nên đây là tín hiệu định hướng, không phải kết luận.
