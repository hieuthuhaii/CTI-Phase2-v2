# Nhóm 1: đánh giá trích xuất IoC

Nhãn: 466 IoC, 33 không phải IoC, 9 dòng trung tính bị loại (host chỉ nằm trong URL IoC). Đơn vị đếm: cặp (báo cáo, loại, giá trị chuẩn hóa).

| Hệ thống | TP | FP | FN | Precision | Recall | F1 | Macro-P | Macro-R |
|---|---|---|---|---|---|---|---|---|
| regex | 466 | 33 | 0 | 93.4% | 100.0% | 96.6% | 50.1% | 100.0% |
| pipeline | 453 | 6 | 13 | 98.7% | 97.2% | 97.9% | 73.5% | 87.4% |

| Loại | Hệ thống | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| ipv4 | regex | 6 | 6 | 0 | 50.0% | 100.0% | 66.7% |
| ipv4 | pipeline | 6 | 1 | 0 | 85.7% | 100.0% | 92.3% |
| domain | regex | 109 | 20 | 0 | 84.5% | 100.0% | 91.6% |
| domain | pipeline | 101 | 5 | 8 | 95.3% | 92.7% | 94.0% |
| url | regex | 32 | 3 | 0 | 91.4% | 100.0% | 95.5% |
| url | pipeline | 31 | 0 | 1 | 100.0% | 96.9% | 98.4% |
| hash | regex | 319 | 4 | 0 | 98.8% | 100.0% | 99.4% |
| hash | pipeline | 315 | 0 | 4 | 100.0% | 98.7% | 99.4% |

| Báo cáo | regex TP/FP/FN | pipeline TP/FP/FN | pipeline P | pipeline R |
|---|---|---|---|---|
| P01 | 0/1/0 | 0/1/0 | 0.0% | – |
| P03 | 0/1/0 | 0/1/0 | 0.0% | – |
| P06 | 6/0/0 | 2/0/4 | 100.0% | 33.3% |
| P10 | 0/1/0 | 0/1/0 | 0.0% | – |
| S01 | 18/0/0 | 13/0/5 | 100.0% | 72.2% |
| S02 | 27/1/0 | 27/0/0 | 100.0% | 100.0% |
| S03 | 5/10/0 | 4/0/1 | 100.0% | 80.0% |
| S04 | 45/1/0 | 45/0/0 | 100.0% | 100.0% |
| S05 | 3/2/0 | 3/0/0 | 100.0% | 100.0% |
| S06 | 5/0/0 | 5/0/0 | 100.0% | 100.0% |
| S07 | 88/0/0 | 88/0/0 | 100.0% | 100.0% |
| S08 | 6/1/0 | 3/0/3 | 100.0% | 50.0% |
| S09 | 4/0/0 | 4/0/0 | 100.0% | 100.0% |
| S10 | 2/5/0 | 2/0/0 | 100.0% | 100.0% |
| S11 | 1/1/0 | 1/1/0 | 50.0% | 100.0% |
| S14 | 0/1/0 | 0/0/0 | – | – |
| S15 | 256/0/0 | 256/0/0 | 100.0% | 100.0% |
| S17 | 0/2/0 | 0/0/0 | – | – |
| S18 | 0/2/0 | 0/0/0 | – | – |
| S19 | 0/2/0 | 0/0/0 | – | – |
| S20 | 0/2/0 | 0/2/0 | 0.0% | – |

- Pipeline loại bỏ 27 FP của regex, nhưng cũng loại nhầm 13 IoC đúng.
- IoC đúng bị loại nhầm: P06 domain cn-obsidian.com; P06 domain cn-winscp.com; P06 domain notepadplusplus.cn; P06 domain sbido.com; S01 domain anydeskofferblackfriday.com; S01 domain logmeinofferblackfriday.com; S01 domain slackcloudservices.com; S01 domain zoomofferblackfriday.com; S01 sha256 2e65cfebde138e4dd816d3e8b8105e796c4eb38cfa27015938c0445ee5be8331; S03 url http://4dpyplftay8g90qb7l.kkvgsytcw4hsn3g0nc5r.xyz:17654/api/pac/PacReback?key=10252; S08 sha256 235752f22f1a21e18e0833fc26e1cdb4834a56ee53ec7acb8a402129329c0cdd; S08 sha256 930b7a798e3279b7460e30ce2f3a2deccbc252f3ca213cb022f5b7e6a25a0867; S08 sha256 e3e3c28f7a96906e6c30f56e8e6b013e42b5113967d6fb054c32885501dfd1b7
- IoC đúng regex không bắt được: không có
- FP còn lại của pipeline: P01 ipv4 2.0.2.0 (số phiên bản driver TrueSight); P03 domain leaky.pro (diễn đàn tội phạm nơi log Lumma được chia sẻ; không phải hạ tầng tấn công nạn nhân); P10 domain gov.in (tên miền chính phủ được nhắc trong nội dung mồi nhử); S11 domain research.com (tên tệp AutoIT bị đổi tên (Research.com), không phải tên miền); S20 domain exploit.in (diễn đàn ngầm nơi Katz Stealer được quảng cáo; không phải hạ tầng tấn công (như leaky.pro)); S20 domain xss.is (diễn đàn ngầm nơi Katz Stealer được quảng cáo; không phải hạ tầng tấn công (như leaky.pro))