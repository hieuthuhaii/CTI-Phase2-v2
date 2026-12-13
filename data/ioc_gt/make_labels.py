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
    # S21-S40 (added 2026-11-15); S22 and S28 have no IoC candidates
    ("S24", "www.skype.vbs"): "tên tệp VBS giả dạng (<filename.pdf> www.skype.vbs), không phải tên miền",
    ("S25", "liverpool.com"): "trang hợp pháp bị sao chép nội dung làm vỏ ngụy trang",
    ("S25", "cdn.discordapp.com"): "dịch vụ lưu trữ hợp pháp; URL tải trên đó mới là IoC",
    **{("S25", h): "chuỗi hex trong đường dẫn hoặc tham số URL, không phải mã băm tệp" for h in (
        "1fe8f2e05d5035c0446552639b8336b8", "40505c0917c3e190b486745f4941f177",
        "63dc49e5d8f5f50f8838551347009928", "85530e49bb23cd9dbd8461a2fc5d18a2",
        "d13b96f0619ac39b44a32d3e0a260c89", "de7c2ce9f7d38544a851414c40c46a3f",
        "e2e813e9694be43cad964c0453632f91", "ec7d4835ec6f56bd999a943fedf8d489")},
    ("S25", "@@@".join(
        "https://ahgwqrq.xyz/getrandombase64.php?get=" + g for g in (
            "E2E813E9694BE43CAD964C0453632F91", "63DC49E5D8F5F50F8838551347009928",
            "D13B96F0619AC39B44A32D3E0A260C89", "85530E49BB23CD9DBD8461A2FC5D18A2"))):
        "chuỗi cấu hình đã giải mã ghép bốn URL bằng @@@, không phải một URL hợp lệ",
    ("S27", "archive.org"): "dịch vụ lưu trữ tệp hợp pháp bị lợi dụng",
    ("S27", "discord.com"): "dịch vụ lưu trữ tệp hợp pháp bị lợi dụng",
    ("S30", "c644.php"): "tên tệp trong URL, không phải tên miền",
    ("S32", "ipinfo.io"): "dịch vụ định vị IP hợp pháp dùng để kiểm tra quốc gia",
    ("S32", "http://ipinfo.io/country"): "dịch vụ định vị IP hợp pháp dùng để kiểm tra quốc gia",
    ("S34", "github.com"): "dự án mã nguồn mở được mã độc tái sử dụng",
    ("S34", "gmail.com"): "tên miền của địa chỉ email người gửi; tên miền dịch vụ hợp pháp",
    ("S34", "25b4ebca4bbc82ab5ae2e517c29d33e7"): "giá trị dẫn xuất từ thông tin máy nạn nhân, không phải mã băm tệp",
    ("S34", "17e87f581f1df8d6129d65fd50ceb3dd6c4e1c223077cd7d4c595da6c3df92b2"): "khóa AES cố định trong luật YARA",
    ("S34", "8ffe450597cbbfa5a703e23a8b6bbdaeda76badf2b035e75de5ffdb3af07270d"): "định danh implant/chiến dịch trong cấu hình, không phải mã băm tệp",
    ("S35", "fc54e0d16d9764783542f0146a98b300"): "dấu vân tay JA3 của TLS, không phải mã băm tệp",
    ("S37", "cc.exe"): "tên tệp, không phải tên miền",
    ("S37", "cmd.exe"): "tên tệp hệ thống, không phải tên miền",
    ("S37", "hyper-info.exe"): "tên tệp, không phải tên miền",
    ("S37", "mshta.exe"): "tên tệp hệ thống, không phải tên miền",
    ("S38", "trycloudflare.com"): "dịch vụ đường hầm hợp pháp của Cloudflare",
    ("S38", "ride-fatal-italic-information.trycloudflare.com"): "ví dụ minh họa định dạng tên miền con ngẫu nhiên",
    ("S39", "md.zip"): "tên tệp trong URL, không phải tên miền",
    ("S39", "raw.githubusercontent.com"): "dịch vụ lưu trữ mã nguồn hợp pháp",
    ("S40", "image2.png"): "tên tệp trong URL, không phải tên miền",
    ("S40", "iplocation.php"): "tên tệp trong URL, không phải tên miền",
    ("S40", "s3-eu-west-1.amazonaws.com"): "dịch vụ lưu trữ hợp pháp",
    ("S40", "https://s3-eu-west-1.amazonaws.com/{random"): "mẫu URL có phần bị ẩn ({random characters}), không phải URL cụ thể",
    ("S40", "www.adobe.com"): "trang hợp pháp mà tệp giả mạo chuyển hướng tới",
    ("S40", "www.localizaip.com.br"): "dịch vụ định vị IP hợp pháp dùng để kiểm tra quốc gia",
    ("S40", "https://www.localizaip.com.br/api/iplocation.php"): "dịch vụ định vị IP hợp pháp dùng để kiểm tra quốc gia",
    ("S42", "medium.com"): "tài liệu tham khảo của bài viết, không phải hạ tầng tấn công",
    ("S42", "www.proofpoint.com"): "tài liệu tham khảo của bài viết, không phải hạ tầng tấn công",
    ("S42", "https://medium.com/walmartglobaltech/icedid-gets-loaded-af073b7b6d39"): "tài liệu tham khảo của bài viết, không phải hạ tầng tấn công",
    ("S42", "https://www.proofpoint.com/us/blog/threat-insight/latrodectus-spider-bytes-ice"): "tài liệu tham khảo của bài viết, không phải hạ tầng tấn công",
    ("S42", "www.meow123.com"): "ví dụ minh họa cấu trúc lệnh của bộ điều phối lệnh, không phải hạ tầng thật",
    ("S42", "http://www.meow123.com/dll"): "ví dụ minh họa cấu trúc lệnh của bộ điều phối lệnh, không phải hạ tầng thật",
    ("S42", "http://www.meow123.com/test"): "ví dụ minh họa cấu trúc lệnh của bộ điều phối lệnh, không phải hạ tầng thật",
    ("S42", "10.0.0.0"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "10.0.0.0/8"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "100.64.0.0"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "100.64.0.0/10"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "127.0.0.0"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "127.0.0.0/8"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "169.254.0.0"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "169.254.0.0/16"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "172.16.0.0"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "172.16.0.0/12"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "192.0.0.0"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "192.0.0.0/24"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "192.0.0.0/29"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "192.0.0.10"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "192.0.0.10/32"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "192.0.0.170"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "192.0.0.170/32"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "192.0.0.171"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "192.0.0.171/32"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "192.0.0.8"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "192.0.0.8/32"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "192.0.0.9"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "192.0.0.9/32"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "192.0.2.0"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "192.0.2.0/24"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "192.168.0.0"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "192.168.0.0/16"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "192.175.48.0"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "192.175.48.0/24"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "192.31.196.0"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "192.31.196.0/24"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "192.52.193.0"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "192.52.193.0/24"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "192.88.99.0"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "192.88.99.0/24"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "198.18.0.0"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "198.18.0.0/15"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "198.51.100.0"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "198.51.100.0/24"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "203.0.113.0"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "203.0.113.0/24"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "224.0.0.0"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "224.0.0.0/4"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "240.0.0.0"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S42", "240.0.0.0/4"): "dải IP riêng/dành riêng trong luật phát hiện EQL",
    ("S43", "thehackernews.com"): "trang/URL nguồn của bài báo",
    ("S43", "https://thehackernews.com/2025/07/hackers-use-github-repositories-to-host.html"): "trang/URL nguồn của bài báo",
    ("S46", "thehackernews.com"): "trang/URL nguồn của bài báo",
    ("S46", "https://thehackernews.com/2025/08/phishing-campaign-uses-upcrypter-in.html"): "trang/URL nguồn của bài báo",
    ("S45", "http://{domain}:8080/{random"): "mẫu URL có phần bị ẩn ({domain}/{ip}), không phải URL cụ thể",
    ("S45", "http://{ip"): "mẫu URL có phần bị ẩn ({domain}/{ip}), không phải URL cụ thể",
    ("S46", "t.co"): "dịch vụ rút gọn liên kết hợp pháp bị lạm dụng",
    ("S47", "429b39bf421c0f74463ef2a17209adaa"): "giá trị băm nhúng trong cấu hình, chưa rõ ý nghĩa; không phải mã băm tệp độc hại",
    ("S47", "6266e79288dfe2ae2c2db47563c7f93a"): "giá trị băm nhúng trong cấu hình, chưa rõ ý nghĩa; không phải mã băm tệp độc hại",
    ("S47", "de420a65bfc5f29167a85a5199065a0e"): "giá trị băm nhúng trong cấu hình, chưa rõ ý nghĩa; không phải mã băm tệp độc hại",
    ("S47", "de6df8fa2198dd77cfd93d89d8ecc62d"): "giá trị băm nhúng trong cấu hình, chưa rõ ý nghĩa; không phải mã băm tệp độc hại",
    ("S47", "e0ecdbb46b59dfab6f7cb1136e7496f5"): "giá trị băm nhúng trong cấu hình, chưa rõ ý nghĩa; không phải mã băm tệp độc hại",
    ("S47", "e1d3580c52f82af2b3596e20fb85d9f4"): "giá trị băm nhúng trong cấu hình, chưa rõ ý nghĩa; không phải mã băm tệp độc hại",
    ("S49", "snort.org"): "trang tải luật Snort hợp pháp",
    ("S50", "drive.google.com"): "dịch vụ lưu trữ hợp pháp",
    ("S50", "meta.ua"): "máy chủ thư hợp pháp dùng để gửi dữ liệu qua SMTP",
    ("S50", "rambler.ru"): "máy chủ thư hợp pháp dùng để gửi dữ liệu qua SMTP",
    ("S50", "raw.githubusercontent.com"): "dịch vụ lưu trữ mã nguồn hợp pháp",
    ("S50", "winhost.img"): "tên tệp trong URL, không phải tên miền",
    ("S50", "winhost.ver"): "tên tệp trong URL, không phải tên miền",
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
    ("S21", "manojsinghnegi.com"): "host chỉ xuất hiện trong URL IoC",
    ("S24", "reactervnamnat.com"): "host chỉ xuất hiện trong URL IoC",
    ("S25", "liverpoolofcfanclub.com"): "host chỉ xuất hiện trong URL IoC",
    ("S25", "mmwrlridbhmibnr.ml"): "host chỉ xuất hiện trong URL IoC",
    ("S30", "185.159.82.15"): "host chỉ xuất hiện trong URL IoC",
    ("S31", "www.uwaoma.info"): "host chỉ xuất hiện trong URL IoC",
    ("S34", "www.fernandestechnical.com"): "host chỉ xuất hiện trong URL IoC",
    ("S39", "lt99.ddns.net"): "host chỉ xuất hiện trong URL IoC",
    ("S39", "35.227.52.26"): "host chỉ xuất hiện trong URL IoC",
    ("S47", "eressedn27.top"): "host chỉ xuất hiện trong URL IoC",
    ("S47", "morttttq12.top"): "host chỉ xuất hiện trong URL IoC",
    ("S47", "45.147.230.58"): "host chỉ xuất hiện trong URL IoC",
}
NOTES_IOC = {
    ("S08", "e3e3c28f7a96906e6c30f56e8e6b013e42b5113967d6fb054c32885501dfd1b7"):
        "Adobehelp.exe: tệp trong gói RAR độc hại của TA416 (không dùng khi chạy); trường hợp biên",
    ("S04", "93.115.21.45"): "IP C&C, đứng riêng làm tiêu đề nhóm IoC và trong URL",
    ("S04", "89.38.131.151"): "IP C&C, đứng riêng làm tiêu đề nhóm IoC",
    ("S25", "ahgwqrq.xyz"): "tên miền DTLoader, đứng riêng trong luật ET; chuỗi URL ghép không phải URL hợp lệ",
    ("S35", "51.79.214.125"): "IP trong liên kết tải không có scheme (51.79.214.125/huna), không có ứng viên URL",
    ("S39", "https://raw.githubusercontent.com/stascorp/rdpwrap/master/res/rdpwrap.ini"):
        "tệp cấu hình RDP Wrapper; báo cáo liệt kê trong danh sách URL IoC",
    ("S48", "185.209.230.21"): "IP trong liên kết tải có tiền tố gạch dưới (_http://...), không có ứng viên URL",
    ("S48", "80.66.75.37"): "IP trong liên kết tải có tiền tố gạch dưới (_http://...), không có ứng viên URL",
    ("S42", "aee22a35cbdac3f16c3ed742c0b1bfe9739a13469cf43b36fb2c63565111028c"): "reference_sample trong luật YARA: mã băm mẫu LATRODECTUS",
    ("S47", "chrome-booster.com"): "tên miền trong IoC của CSIS, dẫn tới tải DanaBot qua chuyển hướng 302",
}


# L01-L10 (added 2026-12-05); L05 has no IoC candidates
NOT_IOC.update({
    ("L02", "rh1jcr4.exe"): "tên tệp ransomware trong URL tải, không phải tên miền",
    ("L02", "www.trendmicro.com"): "trang của nhà cung cấp bảo mật (Virus Report)",
    ("L02", "https://www.trendmicro.com/vinfo/us/threat-encyclopedia/malware/ransom.msil.agenda.thjcobd"):
        "URL tham khảo của nhà cung cấp bảo mật",
    ("L06", "brazilsouth.cloudapp.azure.com"): "miền cha của dịch vụ đám mây Azure; các tên miền con do DGA sinh ra mới là hạ tầng",
    ("L06", "github.com"): "dịch vụ lưu trữ hợp pháp; đường dẫn tài khoản trên đó mới là IoC",
    ("L06", "is.gd"): "dịch vụ rút gọn URL hợp pháp; các URL rút gọn cụ thể mới là IoC",
    ("L08", "192.168.11.2"): "IP nội bộ dải riêng, không dùng được làm IoC chia sẻ",
    ("L10", "bin.ps1"): "tên tệp PowerShell, không phải tên miền",
})
NEUTRAL.update({
    **{("L03", d): "host chỉ xuất hiện trong URL C&C" for d in ("fewifasoc.com", "hadujaza.com", "himiketiv.com")},
    ("L04", "www.synolo.ns01.biz"): "host chỉ xuất hiện trong URL C&C",
    ("L04", "118.163.105.130"): "host chỉ xuất hiện trong URL C&C",
    **{("L06", d): "host chỉ xuất hiện trong URL trang tải giả mạo hóa đơn" for d in (
        "notafiscaleletronica.nf-e.pro", "nota-fiscal.nfe-digital.top", "nfe-visualizer.app.br")},
    ("L10", "185.172.128.146"): "host chỉ xuất hiện trong URL tải bin.ps1",
})
NOTES_IOC.update({
    ("L01", "181.118.183.98"): "máy chủ C2 QBOT trong yêu cầu POST",
    ("L03", "4dcf06a5afc699bbb73650cefe4ad86a1b686a257c607e0b96dda85d69544d8a"): "tệp mồi nhử trong gói ISO tấn công",
    ("L03", "dd755395b36acfceaa0d7e9c5479df4b1c919d57837fe43068980c5fa7dd6875"): "tệp mồi nhử trong gói ISO tấn công",
    ("L06", "4.203.105.118"): "máy chủ WebDAV tải payload (search-ms URI)",
    ("L06", "191.233.248.170"): "máy chủ WebDAV tải payload (search-ms URI)",
    ("L09", "blackshelter.org"): "tên miền TDS của SocGholish",
    ("L09", "rednosehorse.com"): "tên miền TDS của SocGholish",
    ("L09", "newgoodfoodmarket.com"): "tên miền TDS của SocGholish",
    ("L10", "http://0xb9ac8092:443/bin.ps1"): "URL tải dùng IP dạng thập lục phân",
})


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
