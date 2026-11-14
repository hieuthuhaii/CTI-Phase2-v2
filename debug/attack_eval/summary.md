# Nhóm 2b [benchmark]: kiểm chứng bằng LLM và ánh xạ ATT&CK cuối

10 báo cáo có nhãn, 69 kỹ thuật strict GT (nhãn review không tính vào mẫu số). Câu trả lời Qwen lấy từ lần chạy pipeline cuối, bộ kiểm tra Python là code hiện tại (không gọi lại LLM).

| Bước | Chỉ số | Giá trị |
|---|---|---|
| Truy hồi (đưa vào LLM) | GT có trong tập ứng viên | 63.8% (44/69) |
| LLM kiểm chứng | GT ứng viên được chấp nhận | 70.5% (31/44) |
| LLM kiểm chứng | ứng viên sai bị từ chối | 60.0% (102/170) |
| Python kiểm tra | GT bị loại sau khi LLM chấp nhận | 6 |
| Python kiểm tra | kỹ thuật sai bị loại sau khi LLM chấp nhận | 41 |
| Kết quả cuối | Recall | 44.9% (31/69) |
| Kết quả cuối | Precision (strict) | 30.1% (31/103) |
| Kết quả cuối | Precision (tính cả nhãn review) | 34.0% (35/103) |
| Kết quả cuối | F1 (strict) | 0.360 |
| Bằng chứng | GT chấp nhận có bằng chứng nằm trong đoạn GT | 71.0% (22/31) |
| Đối chứng âm N01 | ứng viên / kỹ thuật được chấp nhận (đều sai) | 15 / 3 |

| Báo cáo | GT | Ứng viên | GT trong ứng viên | GT chấp nhận | Sai | Review | Bằng chứng khớp |
|---|---|---|---|---|---|---|---|
| P01 | 4 | 19 | 2 | 2 | 5 | 1 | 1 |
| P02 | 2 | 25 | 1 | 1 | 3 | 1 | 1 |
| P03 | 7 | 18 | 2 | 1 | 5 | 0 | 0 |
| P04 | 4 | 26 | 1 | 1 | 12 | 0 | 0 |
| P05 | 6 | 18 | 2 | 0 | 6 | 0 | 0 |
| P06 | 7 | 18 | 7 | 6 | 4 | 0 | 4 |
| P07 | 7 | 20 | 5 | 3 | 5 | 2 | 1 |
| P08 | 13 | 41 | 10 | 8 | 16 | 0 | 6 |
| P09 | 7 | 12 | 5 | 4 | 2 | 0 | 4 |
| P10 | 12 | 26 | 9 | 5 | 10 | 0 | 5 |
| N01 | 0 | 15 | 0 | 0 | 3 | 0 | 0 |

GT không vào được tập ứng viên: P01 T1036.008,T1211; P02 T1586.001; P03 T1027.013,T1218.005,T1497.003,T1608.006,T1622; P04 T1027,T1204.002,T1656; P05 T1059.004,T1190,T1496,T1498; P07 T1562.001,T1572; P08 T1036.004,T1573,T1574.001; P09 T1074.001,T1190; P10 T1027,T1036.005,T1113

GT là ứng viên nhưng LLM từ chối: P03 T1204.001; P05 T1105,T1110; P06 T1005; P08 T1005; P09 T1105; P10 T1056.001

GT bị bộ kiểm tra Python loại: P07 T1105,T1543.003; P08 T1105; P10 T1105,T1204.002,T1497.001

Bundle khớp kết quả dựng lại: {'P01': True, 'P02': True, 'P03': True, 'P04': True, 'P05': True, 'P06': True, 'P07': True, 'P08': True, 'P09': True, 'P10': True, 'N01': True}


# Nhóm 2b [loader]: kiểm chứng bằng LLM và ánh xạ ATT&CK cuối

20 báo cáo có nhãn, 249 kỹ thuật strict GT (nhãn review không tính vào mẫu số). Câu trả lời Qwen lấy từ lần chạy pipeline cuối, bộ kiểm tra Python là code hiện tại (không gọi lại LLM).

| Bước | Chỉ số | Giá trị |
|---|---|---|
| Truy hồi (đưa vào LLM) | GT có trong tập ứng viên | 70.3% (175/249) |
| LLM kiểm chứng | GT ứng viên được chấp nhận | 76.0% (133/175) |
| LLM kiểm chứng | ứng viên sai bị từ chối | 59.3% (343/578) |
| Python kiểm tra | GT bị loại sau khi LLM chấp nhận | 22 |
| Python kiểm tra | kỹ thuật sai bị loại sau khi LLM chấp nhận | 133 |
| Kết quả cuối | Recall | 53.4% (133/249) |
| Kết quả cuối | Precision (strict) | 33.8% (133/394) |
| Kết quả cuối | Precision (tính cả nhãn review) | 40.4% (159/394) |
| Kết quả cuối | F1 (strict) | 0.414 |
| Bằng chứng | GT chấp nhận có bằng chứng nằm trong đoạn GT | 48.9% (65/133) |
| Đối chứng âm N01 | ứng viên / kỹ thuật được chấp nhận (đều sai) | 0 / 0 |

| Báo cáo | GT | Ứng viên | GT trong ứng viên | GT chấp nhận | Sai | Review | Bằng chứng khớp |
|---|---|---|---|---|---|---|---|
| S01 | 19 | 52 | 14 | 10 | 12 | 1 | 6 |
| S02 | 15 | 50 | 11 | 8 | 17 | 0 | 4 |
| S03 | 16 | 53 | 10 | 9 | 17 | 1 | 5 |
| S04 | 19 | 45 | 14 | 10 | 8 | 3 | 5 |
| S05 | 16 | 55 | 11 | 8 | 17 | 0 | 2 |
| S06 | 11 | 46 | 7 | 6 | 12 | 1 | 3 |
| S07 | 8 | 29 | 6 | 3 | 11 | 1 | 2 |
| S08 | 8 | 40 | 7 | 7 | 15 | 1 | 2 |
| S09 | 4 | 31 | 3 | 3 | 4 | 2 | 3 |
| S10 | 17 | 53 | 14 | 14 | 19 | 2 | 6 |
| S11 | 13 | 51 | 8 | 3 | 16 | 1 | 2 |
| S12 | 4 | 32 | 3 | 2 | 9 | 0 | 2 |
| S13 | 10 | 28 | 6 | 4 | 5 | 1 | 2 |
| S14 | 19 | 49 | 13 | 10 | 12 | 3 | 3 |
| S15 | 17 | 43 | 14 | 10 | 16 | 2 | 2 |
| S16 | 7 | 20 | 5 | 3 | 5 | 1 | 1 |
| S17 | 10 | 26 | 7 | 6 | 7 | 2 | 5 |
| S18 | 5 | 25 | 3 | 3 | 9 | 2 | 2 |
| S19 | 18 | 30 | 7 | 5 | 8 | 1 | 4 |
| S20 | 13 | 42 | 12 | 9 | 16 | 1 | 4 |

GT không vào được tập ứng viên: S01 T1033,T1036.005,T1082,T1140,T1583.008; S02 T1027.001,T1036.003,T1087.002,T1105; S03 T1008,T1027.002,T1027.011,T1546.012,T1557,T1620; S04 T1113,T1123,T1498,T1562.001,T1564.003; S05 T1033,T1059.005,T1573.001,T1614.001,T1656; S06 T1021.002,T1036.008,T1059.005,T1566.002; S07 T1027,T1480.001; S08 T1620; S09 T1140; S10 T1027,T1059.005,T1204.002; S11 T1027.013,T1036.003,T1059.010,T1140,T1518.001; S12 T1036; S13 T1204.002,T1547.001,T1608.001,T1656; S14 T1027.002,T1059.003,T1071.005,T1497.003,T1622,T1656; S15 T1041,T1059.004,T1185; S16 T1027.009,T1105; S17 T1204.002,T1497,T1608.001; S18 T1027.013,T1140; S19 T1010,T1027.009,T1027.013,T1036,T1055.001,T1056.001,T1059.003,T1105,T1115,T1562.004,T1620; S20 T1614.001

GT là ứng viên nhưng LLM từ chối: S01 T1059.003; S03 T1543.003; S04 T1056.001,T1204.002,T1543.003; S05 T1566.002; S06 T1204.002; S07 T1070.004,T1140; S11 T1027.001,T1608.001; S13 T1059.005; S14 T1059.005; S15 T1059.010,T1583.008; S16 T1027.013; S19 T1112,T1543.003; S20 T1027.003,T1105

GT bị bộ kiểm tra Python loại: S01 T1204.002,T1218.007,T1553.002; S02 T1059.007,T1204.002,T1584.004; S04 T1105; S05 T1105,T1204.002; S07 T1543.003; S11 T1059.003,T1105,T1204.002; S12 T1204.002; S13 T1105; S14 T1204.002,T1608.001; S15 T1105,T1204.002; S16 T1204.002; S17 T1105; S20 T1204.002

Bundle khớp kết quả dựng lại: {'S01': True, 'S02': True, 'S03': True, 'S04': True, 'S05': True, 'S06': True, 'S07': True, 'S08': True, 'S09': True, 'S10': True, 'S11': True, 'S12': True, 'S13': True, 'S14': True, 'S15': True, 'S16': True, 'S17': True, 'S18': True, 'S19': True, 'S20': True}


# Nhóm 2b [all]: kiểm chứng bằng LLM và ánh xạ ATT&CK cuối

30 báo cáo có nhãn, 318 kỹ thuật strict GT (nhãn review không tính vào mẫu số). Câu trả lời Qwen lấy từ lần chạy pipeline cuối, bộ kiểm tra Python là code hiện tại (không gọi lại LLM).

| Bước | Chỉ số | Giá trị |
|---|---|---|
| Truy hồi (đưa vào LLM) | GT có trong tập ứng viên | 68.9% (219/318) |
| LLM kiểm chứng | GT ứng viên được chấp nhận | 74.9% (164/219) |
| LLM kiểm chứng | ứng viên sai bị từ chối | 59.5% (445/748) |
| Python kiểm tra | GT bị loại sau khi LLM chấp nhận | 28 |
| Python kiểm tra | kỹ thuật sai bị loại sau khi LLM chấp nhận | 174 |
| Kết quả cuối | Recall | 51.6% (164/318) |
| Kết quả cuối | Precision (strict) | 33.0% (164/497) |
| Kết quả cuối | Precision (tính cả nhãn review) | 39.0% (194/497) |
| Kết quả cuối | F1 (strict) | 0.402 |
| Bằng chứng | GT chấp nhận có bằng chứng nằm trong đoạn GT | 53.0% (87/164) |
| Đối chứng âm N01 | ứng viên / kỹ thuật được chấp nhận (đều sai) | 15 / 3 |

| Báo cáo | GT | Ứng viên | GT trong ứng viên | GT chấp nhận | Sai | Review | Bằng chứng khớp |
|---|---|---|---|---|---|---|---|
| P01 | 4 | 19 | 2 | 2 | 5 | 1 | 1 |
| P02 | 2 | 25 | 1 | 1 | 3 | 1 | 1 |
| P03 | 7 | 18 | 2 | 1 | 5 | 0 | 0 |
| P04 | 4 | 26 | 1 | 1 | 12 | 0 | 0 |
| P05 | 6 | 18 | 2 | 0 | 6 | 0 | 0 |
| P06 | 7 | 18 | 7 | 6 | 4 | 0 | 4 |
| P07 | 7 | 20 | 5 | 3 | 5 | 2 | 1 |
| P08 | 13 | 41 | 10 | 8 | 16 | 0 | 6 |
| P09 | 7 | 12 | 5 | 4 | 2 | 0 | 4 |
| P10 | 12 | 26 | 9 | 5 | 10 | 0 | 5 |
| N01 | 0 | 15 | 0 | 0 | 3 | 0 | 0 |
| S01 | 19 | 52 | 14 | 10 | 12 | 1 | 6 |
| S02 | 15 | 50 | 11 | 8 | 17 | 0 | 4 |
| S03 | 16 | 53 | 10 | 9 | 17 | 1 | 5 |
| S04 | 19 | 45 | 14 | 10 | 8 | 3 | 5 |
| S05 | 16 | 55 | 11 | 8 | 17 | 0 | 2 |
| S06 | 11 | 46 | 7 | 6 | 12 | 1 | 3 |
| S07 | 8 | 29 | 6 | 3 | 11 | 1 | 2 |
| S08 | 8 | 40 | 7 | 7 | 15 | 1 | 2 |
| S09 | 4 | 31 | 3 | 3 | 4 | 2 | 3 |
| S10 | 17 | 53 | 14 | 14 | 19 | 2 | 6 |
| S11 | 13 | 51 | 8 | 3 | 16 | 1 | 2 |
| S12 | 4 | 32 | 3 | 2 | 9 | 0 | 2 |
| S13 | 10 | 28 | 6 | 4 | 5 | 1 | 2 |
| S14 | 19 | 49 | 13 | 10 | 12 | 3 | 3 |
| S15 | 17 | 43 | 14 | 10 | 16 | 2 | 2 |
| S16 | 7 | 20 | 5 | 3 | 5 | 1 | 1 |
| S17 | 10 | 26 | 7 | 6 | 7 | 2 | 5 |
| S18 | 5 | 25 | 3 | 3 | 9 | 2 | 2 |
| S19 | 18 | 30 | 7 | 5 | 8 | 1 | 4 |
| S20 | 13 | 42 | 12 | 9 | 16 | 1 | 4 |

GT không vào được tập ứng viên: P01 T1036.008,T1211; P02 T1586.001; P03 T1027.013,T1218.005,T1497.003,T1608.006,T1622; P04 T1027,T1204.002,T1656; P05 T1059.004,T1190,T1496,T1498; P07 T1562.001,T1572; P08 T1036.004,T1573,T1574.001; P09 T1074.001,T1190; P10 T1027,T1036.005,T1113; S01 T1033,T1036.005,T1082,T1140,T1583.008; S02 T1027.001,T1036.003,T1087.002,T1105; S03 T1008,T1027.002,T1027.011,T1546.012,T1557,T1620; S04 T1113,T1123,T1498,T1562.001,T1564.003; S05 T1033,T1059.005,T1573.001,T1614.001,T1656; S06 T1021.002,T1036.008,T1059.005,T1566.002; S07 T1027,T1480.001; S08 T1620; S09 T1140; S10 T1027,T1059.005,T1204.002; S11 T1027.013,T1036.003,T1059.010,T1140,T1518.001; S12 T1036; S13 T1204.002,T1547.001,T1608.001,T1656; S14 T1027.002,T1059.003,T1071.005,T1497.003,T1622,T1656; S15 T1041,T1059.004,T1185; S16 T1027.009,T1105; S17 T1204.002,T1497,T1608.001; S18 T1027.013,T1140; S19 T1010,T1027.009,T1027.013,T1036,T1055.001,T1056.001,T1059.003,T1105,T1115,T1562.004,T1620; S20 T1614.001

GT là ứng viên nhưng LLM từ chối: P03 T1204.001; P05 T1105,T1110; P06 T1005; P08 T1005; P09 T1105; P10 T1056.001; S01 T1059.003; S03 T1543.003; S04 T1056.001,T1204.002,T1543.003; S05 T1566.002; S06 T1204.002; S07 T1070.004,T1140; S11 T1027.001,T1608.001; S13 T1059.005; S14 T1059.005; S15 T1059.010,T1583.008; S16 T1027.013; S19 T1112,T1543.003; S20 T1027.003,T1105

GT bị bộ kiểm tra Python loại: P07 T1105,T1543.003; P08 T1105; P10 T1105,T1204.002,T1497.001; S01 T1204.002,T1218.007,T1553.002; S02 T1059.007,T1204.002,T1584.004; S04 T1105; S05 T1105,T1204.002; S07 T1543.003; S11 T1059.003,T1105,T1204.002; S12 T1204.002; S13 T1105; S14 T1204.002,T1608.001; S15 T1105,T1204.002; S16 T1204.002; S17 T1105; S20 T1204.002

Bundle khớp kết quả dựng lại: {'P01': True, 'P02': True, 'P03': True, 'P04': True, 'P05': True, 'P06': True, 'P07': True, 'P08': True, 'P09': True, 'P10': True, 'N01': True, 'S01': True, 'S02': True, 'S03': True, 'S04': True, 'S05': True, 'S06': True, 'S07': True, 'S08': True, 'S09': True, 'S10': True, 'S11': True, 'S12': True, 'S13': True, 'S14': True, 'S15': True, 'S16': True, 'S17': True, 'S18': True, 'S19': True, 'S20': True}

