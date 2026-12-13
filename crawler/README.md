# Thu thập báo cáo CTI (crawler)

`crawler.py` thu thập bài viết từ các nguồn CTI công khai và chỉ giữ lại những bài có mô tả về malware loader. Các bài này là đầu vào cho pipeline chuẩn hóa ở thư mục gốc.

## Luồng xử lý

```
sources.json (RSS, sitemap, tên miền được phép)
  -> Scrapy duyệt sitemap (và RSS nếu bật)
  -> Trafilatura trích phần nội dung chính của bài
  -> Bộ lọc từ khóa loader (vai trò + hành động gần nhau)
  -> articles_txt/full/<tiêu-đề>__<sha1-url>.txt
```

## Bộ lọc loader

Một bài được giữ lại khi có ít nhất một cửa sổ văn bản thỏa cả ba điều kiện:

- chứa một từ khóa **vai trò** (`ROLE_KEYWORDS`), ví dụ loader, dropper, stager, downloader, first stage;
- chứa một từ khóa **hành động** (`ACTION_KEYWORDS`), ví dụ download, inject, execute, deploy, loads shellcode;
- hai từ khóa cách nhau không quá `STRICT_PROX_TOKENS = 15` token.

Cửa sổ mặc định là 2 câu liên tiếp (`WINDOW_SIZE`). Nếu không câu nào khớp, bộ lọc thử lại trên các cửa sổ 80 token (`TOKEN_WINDOW`). Mỗi cửa sổ khớp được tính 1 điểm; bài có điểm từ `focus_threshold = 1` trở lên được ghi ra tệp.

## Cài đặt và chạy

```powershell
pip install scrapy trafilatura feedparser
cd crawler
python crawler.py
```

Kết quả nằm trong `crawler/articles_txt/full/`. Trạng thái thời điểm xuất bản mới nhất được lưu ở `crawler/state/latest_published.json`; chế độ RSS dùng trạng thái này để chỉ lấy bài mới.

Các tham số chính ở đầu `crawler.py`:

| Tham số | Ý nghĩa |
|---|---|
| `MAX_URLS` | Số URL bài viết tối đa (0 = không giới hạn) |
| `ENABLE_RSS` | Bật spider RSS chạy định kỳ |
| `RSS_POLL_INTERVAL` | Chu kỳ đọc RSS, tính bằng giây |
| `WINDOW_SIZE`, `TOKEN_WINDOW`, `STRICT_PROX_TOKENS` | Tham số của bộ lọc loader |

Crawler tuân thủ `robots.txt`, giới hạn 4 request đồng thời cho mỗi tên miền và chờ 0,5 giây giữa các request.
