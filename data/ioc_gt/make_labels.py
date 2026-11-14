#!/usr/bin/env python3
"""
Draft IoC labels for the worksheet (proposed by Claude from the context column, to be reviewed by the author).

Convention
  1  the report presents the value as attacker IoC (C2, distribution / phishing domain, malicious URL,
     hash of a malicious or attack-package file), written as a standalone token
  0  not an IoC: version numbers, legitimate / victim / excluded sites, publisher or lure domains,
     hashes of legitimate files, crypto keys, decrypted parameters
  2  neutral: host (domain / IP) that appears ONLY inside an IoC URL; excluded from both precision and recall

Default is 1; every exception is listed below with its reason.
Writes data/ioc_gt/labels.csv (worksheet + label + note).
"""
import csv
from pathlib import Path

HERE = Path(__file__).resolve().parent

NOT_IOC = {
    ("P01", "2.0.2.0"): "số phiên bản driver TrueSight",
    ("P10", "gov.in"): "tên miền chính phủ được nhắc trong nội dung mồi nhử",
    ("P03", "leaky.pro"): "diễn đàn tội phạm nơi log Lumma được chia sẻ; không phải hạ tầng tấn công nạn nhân",
    ("S02", "wordpress.org"): "trang hợp pháp trong lời khuyên phòng thủ",
    ("S03", "angdao.com.cn"): "trang bị theo dõi/chuyển hướng (nạn nhân)",
    ("S03", "www.68chuanqi.com"): "trang bị theo dõi/chuyển hướng (nạn nhân)",
    ("S03", "www.980cq.cn"): "trang bị theo dõi/chuyển hướng (nạn nhân)",
    ("S03", "www.bairimen.com"): "trang bị theo dõi/chuyển hướng (nạn nhân)",
    ("S03", "www.newsensation.com.cn"): "trang bị theo dõi/chuyển hướng (nạn nhân)",
    ("S03", "www.ooyy.com"): "trang bị theo dõi/chuyển hướng (nạn nhân)",
    ("S03", "www.v8cq.com"): "trang bị theo dõi/chuyển hướng (nạn nhân)",
    ("S03", "www.baidu.com"): "trang hợp pháp mã độc loại trừ",
    ("S03", "e.so.com"): "trang hợp pháp mã độc loại trừ",
    ("S03", "www.sogou.com"): "trang hợp pháp mã độc loại trừ",
    ("S04", "0.0.0.0"): "địa chỉ dùng để chặn tên miền antivirus trong tệp hosts",
    ("S05", "299bc0beffe830d0871f8f6d7cadb40117208ea59f59cadd08b220b903f4e31c"): "tham số đã giải mã, không phải mã băm tệp độc hại",
    ("S05", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"): "SHA-256 của chuỗi rỗng trong tham số đã giải mã",
    ("S08", "0459e62c5444896d5be404c559c834ba455fa5cae1689c70fc8c61bc15468681"): "Adobelm.exe: tệp Adobe hợp pháp bị lợi dụng side-loading",
    ("S10", "1.0.2.0"): "số phiên bản ZLoader",
    ("S10", "1.1.21.0"): "số phiên bản ZLoader",
    ("S10", "1.1.22.0"): "số phiên bản ZLoader",
    ("S10", "1.2.24.0"): "số phiên bản ZLoader",
    ("S10", "41997b4a729e1a0175208305170752dd"): "khóa RC4, không phải mã băm",
    # S11-S20 (added 2026-11-14); S12, S13, S16 have no IoC candidates, S15 rows are all from the IoC list
    ("S11", "research.com"): "tên tệp AutoIT bị đổi tên (Research.com), không phải tên miền",
    ("S14", "wikipedia.com"): "trang hợp pháp loader dùng để kiểm tra kết nối/sandbox",
    ("S17", "thehackernews.com"): "trang nguồn của bài báo",
    ("S17", "https://thehackernews.com/2025/07/castleloader-malware-infects-469.html"): "URL nguồn của bài báo",
    ("S18", "thehackernews.com"): "trang nguồn của bài báo",
    ("S18", "https://thehackernews.com/2025/08/hackers-using-new-quirkyloader-malware.html"): "URL nguồn của bài báo",
    ("S19", "thehackernews.com"): "trang nguồn của bài báo",
    ("S19", "https://thehackernews.com/2025/11/dragon-breath-uses-roningloader-to.html"): "URL nguồn của bài báo",
    ("S20", "exploit.in"): "diễn đàn ngầm nơi Katz Stealer được quảng cáo; không phải hạ tầng tấn công (như leaky.pro)",
    ("S20", "xss.is"): "diễn đàn ngầm nơi Katz Stealer được quảng cáo; không phải hạ tầng tấn công (như leaky.pro)",
}
NEUTRAL = {
    ("S02", "covid19.gov.gd"): "host chỉ xuất hiện trong URL IoC",
    ("S02", "www.studio-lapinternet.fr"): "host chỉ xuất hiện trong URL IoC",
    ("S03", "4dpyplftay8g90qb7l.kkvgsytcw4hsn3g0nc5r.xyz"): "host chỉ xuất hiện trong URL IoC",
    ("S04", "212.193.30.21"): "host chỉ xuất hiện trong URL IoC",
    ("S04", "89.38.131.155"): "host chỉ xuất hiện trong URL IoC",
    ("S04", "data-file-data-18.com"): "host chỉ xuất hiện trong URL IoC",
    ("S04", "file-coin-coin-10.com"): "host chỉ xuất hiện trong URL IoC",
    ("S10", "ooygvpxrb.pw"): "host chỉ xuất hiện trong URL IoC",
    ("S10", "xyajbocpggsr.site"): "host chỉ xuất hiện trong URL IoC",
}
NOTES_IOC = {
    ("S08", "e3e3c28f7a96906e6c30f56e8e6b013e42b5113967d6fb054c32885501dfd1b7"):
        "Adobehelp.exe: tệp trong gói RAR độc hại của TA416 (không dùng khi chạy); trường hợp biên",
    ("S04", "93.115.21.45"): "IP C&C, đứng riêng làm tiêu đề nhóm IoC và trong URL",
    ("S04", "89.38.131.151"): "IP C&C, đứng riêng làm tiêu đề nhóm IoC",
}


def main() -> int:
    rows = list(csv.DictReader((HERE / "worksheet.csv").open(encoding="utf-8-sig")))
    for r in rows:
        key = (r["report_id"], r["value"])
        if key in NOT_IOC:
            r["label"], r["note"] = "0", NOT_IOC[key]
        elif key in NEUTRAL:
            r["label"], r["note"] = "2", NEUTRAL[key]
        else:
            r["label"], r["note"] = "1", NOTES_IOC.get(key, "")
    used = {(r["report_id"], r["value"]) for r in rows}
    for k in list(NOT_IOC) + list(NEUTRAL) + list(NOTES_IOC):
        if k not in used:
            print("WARNING: rule matches no row:", k)
    with (HERE / "labels.csv").open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    from collections import Counter
    print(Counter(r["label"] for r in rows), "->", HERE / "labels.csv")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
