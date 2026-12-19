# CTI-Phase2: Chuẩn hóa báo cáo CTI sang STIX 2.1 bằng LLM và RAG

Mã nguồn thực nghiệm của đồ án **"Nghiên cứu đề xuất mô hình LLM trong chuẩn hóa báo cáo CTI và phân phối IoC phục vụ cảnh báo"**.

Pipeline nhận một báo cáo Cyber Threat Intelligence (CTI) dạng văn bản và thực hiện các bước sau:
- trích xuất IoC (IPv4, domain, URL, MD5/SHA-1/SHA-256) cùng các thực thể (malware, công cụ, nhóm tấn công);
- ánh xạ hành vi sang kỹ thuật MITRE ATT&CK nhờ RAG kết hợp LLM chạy cục bộ;
- sinh STIX 2.1 Bundle đã được chuẩn hóa và kiểm tra hợp lệ.

Bundle đầu ra được đưa vào MISP rồi đồng bộ sang Wazuh để phát hiện và cảnh báo.

## Luồng xử lý

```
Báo cáo CTI (.txt / .json)
  -> Trích xuất thực thể và IoC (regex + LLM + bộ kiểm tra Python)
  -> RAG ATT&CK đa mức (chunk / câu / mệnh đề) + CrossEncoder bge-reranker-base
  -> LLM (Qwen2.5 7B qua Ollama) chọn kỹ thuật kèm bằng chứng nguyên văn
  -> Bộ kiểm tra bằng chương trình (cửa sổ bằng chứng, các guard hành vi)
  -> Bản nháp STIX -> ID UUIDv5 tất định -> chuẩn hóa
  -> Kiểm tra nhiều lớp (JSON Schema, quy tắc dự án, thư viện stix2)
       VALID_DIRECT / VALID_REPAIRED -> STIX Bundle cuối
       INVALID_FINAL                 -> giữ lại thông tin chẩn đoán
```

## Cấu trúc thư mục

| Đường dẫn | Nội dung |
|---|---|
| `crawler/` | Thu thập bài viết CTI từ RSS/sitemap và lọc bài về malware loader (xem `crawler/README.md`) |
| `pipeline.py` | Điểm chạy chính của toàn bộ pipeline |
| `profiles.py` | Cấu hình hệ thống: `final` (mặc định) và `baseline` |
| `entity_extractor.py`, `extract_report.py`, `analyze_report.py` | Trích xuất thực thể/IoC, gọi LLM, các bộ kiểm tra ATT&CK |
| `rag.py`, `rag_multigran.py`, `rag_rerank.py`, `bm25_index.py` | Truy hồi ứng viên kỹ thuật ATT&CK |
| `sourcebuild.py`, `build_rag.py` | Dựng cơ sở tri thức ATT&CK và chỉ mục Chroma |
| `uuid_generator.py`, `normalizer.py`, `validator.py`, `repair.py`, `stix_profile.py`, `stix_versioning.py` | Gán ID, chuẩn hóa, kiểm tra hợp lệ, sửa lỗi tất định, quản lý phiên bản STIX |
| `export_interop.py` | Xuất bundle theo dạng công cụ ngoài (MISP, OpenCTI) đọc được |
| `replay_extraction.py` | Dựng lại bản nháp từ câu trả lời LLM đã lưu, không gọi lại LLM |
| `prompt_*.txt` | Prompt cho LLM |
| `schemas/` | JSON Schema của STIX Bundle |
| `data/` | Báo cáo đầu vào, `manifest.json`, ground truth (`ground_truth/`, `ioc_gt/`) |
| `*_eval.py`, `retrieval_merge.py`, `validate_gt.py` | Các script đánh giá |
| `tests/` | Kiểm thử, chạy trực tiếp bằng `python`, không cần pytest |

## Cài đặt

**Yêu cầu:** Python 3.12 và [Ollama](https://ollama.com). Có thể chạy hoàn toàn trên CPU.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install chromadb sentence-transformers torch transformers numpy scipy requests jsonschema stix2
```

Phiên bản đã dùng trong thực nghiệm: chromadb 1.5.9, sentence-transformers 6.1.0, torch 2.14.0 (CPU), transformers 5.17.0, stix2 3.0.2, jsonschema 4.26.0.

**Mô hình LLM:**

```powershell
ollama pull qwen2.5:7b
```

**Cơ sở tri thức ATT&CK.** Repo không kèm file bundle ATT&CK và chỉ mục vector. Để dựng lại:

1. Tải `enterprise-attack-18.1.json` từ [mitre-attack/attack-stix-data](https://github.com/mitre-attack/attack-stix-data/tree/master/enterprise-attack) và đặt ở thư mục gốc của repo.
2. Chạy hai lệnh sau:

```powershell
python sourcebuild.py   # tạo attack_rag_db/ từ bundle ATT&CK
python build_rag.py     # nhúng bằng all-MiniLM-L6-v2, ghi vào mitre_chroma/
```

3. Sao chép `mitre_chroma/` thành `ab_test/mitre_chroma_mask/`, vì `rag.py` đọc chỉ mục từ đường dẫn này. Có thể đổi đường dẫn bằng `--chroma-dir` trong các script so sánh.

Lần chạy đầu cần mạng để tải `all-MiniLM-L6-v2` và `BAAI/bge-reranker-base` từ Hugging Face. Từ lần sau có thể đặt `HF_HUB_OFFLINE=1`.

## Sử dụng

```powershell
$env:PYTHONIOENCODING = "utf-8"

# Một báo cáo
python pipeline.py --file data\kb3_countloader.txt --output-dir output

# Cả thư mục
python pipeline.py --folder data\sample_loader --output-dir output_sample

# Cấu hình baseline để so sánh
python pipeline.py --file data\thesis_report.txt --profile baseline
```

Mỗi báo cáo `X` sinh ra các file sau trong thư mục đầu ra:

- `X_draft.json`: bản nháp STIX trước khi gán ID;
- `X_uuid.json`, `X_id_map.json`: bản sau khi gán UUIDv5 và bảng ánh xạ ID;
- `X_normalized.json`: bản sau chuẩn hóa;
- `X_validation.json`, `X_validation_final.json`: kết quả kiểm tra hợp lệ;
- `X_stix.json`: STIX Bundle cuối cùng.

Một số tùy chọn hữu ích:

| Tùy chọn | Ý nghĩa |
|---|---|
| `--repair-llm` | Cho phép LLM sửa bundle không hợp lệ, tối đa `--max-llm-attempts` lần |
| `--no-repair` | Tắt bước sửa lỗi |
| `--draft-file` | Đưa bản nháp có sẵn vào pipeline, ví dụ bản do `replay_extraction.py` tạo; không gọi LLM |
| `--summary` | In bảng tóm tắt sau khi chạy |

Biến môi trường thường dùng:

| Biến | Mặc định |
|---|---|
| `OLLAMA_URL` | `http://localhost:11434/api/generate` |
| `OLLAMA_MODEL` | `qwen2.5:7b` |
| `OLLAMA_NUM_CTX` | `24576` |
| `OLLAMA_TIMEOUT` | `900` (giây) |

### Xuất sang MISP

Golden Schema của dự án giữ `spec_version` ở cấp bundle. `export_interop.py` loại bỏ trường này để công cụ ngoài nhận đúng STIX 2.1, sau đó kiểm tra lại bundle theo cách công cụ ngoài đọc:

```powershell
python export_interop.py output\kb2_nimzaloader_stix.json output_cho_cac_kich_ban\KB2_nimzaloader_stix.json
```

Repo không lưu thông tin truy cập MISP (URL, API key).

## Đánh giá

Danh sách báo cáo nằm trong `data/manifest.json`; nhãn ATT&CK nằm trong `data/ground_truth/` (P01–P10, S01–S50). Trước khi đánh giá, kiểm tra ground truth bằng `python validate_gt.py`.

| Nhóm | Script | Nội dung |
|---|---|---|
| 1. IoC | `ioc_eval.py` | Precision/Recall/F1 theo cặp (báo cáo, loại, giá trị), so với `data/ioc_gt/labels.csv` |
| 2a. Truy hồi ATT&CK | `multireport_eval.py`, `retrieval_merge.py` | Recall@3 tại các chunk có bằng chứng, candidate recall, kiểm định McNemar |
| 2b. Giai đoạn LLM | `attack_stage_eval.py` | Kỹ thuật được chấp nhận ở mức khớp chính xác, kỹ thuật cha và tactic |
| 3. STIX | `stix_validity_eval.py` | Tỷ lệ bundle hợp lệ ở các giai đoạn draft, uuid và final |

```powershell
python ioc_eval.py
python attack_stage_eval.py
python stix_validity_eval.py --set sample=output_sample --out debug\stix_validity\summary
```

## Kiểm thử

```powershell
python tests\test_ioc_robustness.py
python tests\test_attack_batches.py
python tests\test_deterministic_ids.py
python tests\test_misp_ready.py
```

## Ghi chú

- Báo cáo S01–S50 nằm trong `data/sample_loader/`; tập P nằm trực tiếp trong `data/`. Báo cáo L01–L10 nằm trong `data/sample_leak/`: văn bản có sẵn bảng ánh xạ ATT&CK do chính tác giả báo cáo công bố, và bảng này được dùng làm nhãn. Đường dẫn của từng báo cáo được ghi trong trường `source_file` của `data/manifest.json`.
- Các báo cáo CTI trong `data/` thuộc bản quyền của các đơn vị phát hành và chỉ được dùng cho mục đích nghiên cứu.
