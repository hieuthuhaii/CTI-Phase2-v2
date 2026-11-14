# Nhóm 3: đánh giá chuẩn hóa STIX 2.1

Validator hiện tại chạy lại trên ba giai đoạn: draft (định danh tạm, trước UUIDv5 và hậu xử lý), uuid (sau UUIDv5, trước hậu xử lý), final (bundle cuối). Schema Compliance Score = số object không có lỗi Golden Schema / tổng object (gộp vi mô theo object). Lớp pattern ghi N/A khi bundle không có indicator.

## Tập `benchmark` (11 báo cáo)

- Trạng thái: {'VALID_DIRECT': 11}
- Validation Success Rate: 100.0%; VALID_DIRECT: 100.0%

| Giai đoạn | Bundle hợp lệ | Object | Relationship | Indicator | Schema Compliance | Lỗi theo lớp |
|---|---|---|---|---|---|---|
| draft | 0/11 | 197 | 14 | 5 | 65.0% | golden-schema 80, id-reference-integrity 100, indicator-pattern 5, project-rules 11, stix2-library 11 |
| uuid | 0/11 | 197 | 14 | 5 | 100.0% | project-rules 11, stix2-library 11 |
| final | 11/11 | 197 | 14 | 5 | 100.0% | 0 |

- Lớp pattern (final): áp dụng 4, PASS 4, N/A (không có indicator) 7
- Relationship bị loại giữa draft và final: 0
- Cảnh báo ngữ nghĩa (final): 2 bundle; {'semantic-lint:UNMAPPED_RELATIONSHIP': 5}

| Báo cáo | Trạng thái | Object draft→final | Rel draft→final | Indicator | Lỗi draft | Lỗi uuid | Lỗi final | Cảnh báo |
|---|---|---|---|---|---|---|---|---|
| N01 | VALID_DIRECT | 6→6 | 0→0 | 0 | 6 | 2 | 0 | 0 |
| P01 | VALID_DIRECT | 15→15 | 0→0 | 1 | 15 | 2 | 0 | 0 |
| P02 | VALID_DIRECT | 20→20 | 5→5 | 0 | 40 | 2 | 0 | 0 |
| P03 | VALID_DIRECT | 12→12 | 1→1 | 1 | 15 | 2 | 0 | 0 |
| P04 | VALID_DIRECT | 23→23 | 2→2 | 0 | 22 | 2 | 0 | 0 |
| P05 | VALID_DIRECT | 10→10 | 0→0 | 0 | 8 | 2 | 0 | 0 |
| P06 | VALID_DIRECT | 21→21 | 4→4 | 2 | 28 | 2 | 0 | 4 |
| P07 | VALID_DIRECT | 15→15 | 0→0 | 0 | 10 | 2 | 0 | 0 |
| P08 | VALID_DIRECT | 42→42 | 1→1 | 0 | 37 | 2 | 0 | 0 |
| P09 | VALID_DIRECT | 12→12 | 1→1 | 0 | 13 | 2 | 0 | 1 |
| P10 | VALID_DIRECT | 21→21 | 0→0 | 1 | 13 | 2 | 0 | 0 |

Lỗi thường gặp ở draft: id-reference-integrity:ID_OR_REFERENCE (100); golden-schema:PATTERN (80); project-rules:OBJECT_REFS_COVERAGE (11); stix2-library:STIX2_PARSE (11); indicator-pattern:INVALID_PATTERN (5)

Thay đổi khi hậu xử lý (log): FIX normalized/filled created. (128); FIX normalized/filled modified. (117); FIX rebuilt object_refs with 13 non-report object IDs. (2); FIX rebuilt object_refs with 10 non-report object IDs. (2); FIX rebuilt object_refs with 19 non-report object IDs. (2); FIX rebuilt object_refs with 4 non-report object IDs. (1); FIX rebuilt object_refs with 18 non-report object IDs. (1); FIX rebuilt object_refs with 21 non-report object IDs. (1); FIX rebuilt object_refs with 8 non-report object IDs. (1); FIX rebuilt object_refs with 40 non-report object IDs. (1)

## Tập `sample` (20 báo cáo)

- Trạng thái: {'VALID_DIRECT': 20}
- Validation Success Rate: 100.0%; VALID_DIRECT: 100.0%

| Giai đoạn | Bundle hợp lệ | Object | Relationship | Indicator | Schema Compliance | Lỗi theo lớp |
|---|---|---|---|---|---|---|
| draft | 0/20 | 1161 | 194 | 462 | 70.9% | golden-schema 358, id-reference-integrity 1130, indicator-pattern 462, project-rules 20, stix2-library 20 |
| uuid | 0/20 | 1161 | 194 | 462 | 100.0% | project-rules 20, stix2-library 20 |
| final | 20/20 | 1161 | 194 | 462 | 100.0% | 0 |

- Lớp pattern (final): áp dụng 13, PASS 13, N/A (không có indicator) 7
- Relationship bị loại giữa draft và final: 0
- Cảnh báo ngữ nghĩa (final): 3 bundle; {'semantic-lint:UNMAPPED_RELATIONSHIP': 3}

| Báo cáo | Trạng thái | Object draft→final | Rel draft→final | Indicator | Lỗi draft | Lỗi uuid | Lỗi final | Cảnh báo |
|---|---|---|---|---|---|---|---|---|
| AI-Assisted Fake GitHub Repositories Fue | VALID_DIRECT | 28→28 | 0→0 | 2 | 18 | 2 | 0 | 0 |
| Batloader Malware Abuses Legitimate Tool | VALID_DIRECT | 55→55 | 14→14 | 13 | 104 | 2 | 0 | 1 |
| BazarLoader Adds Compromised Installers, | VALID_DIRECT | 15→15 | 0→0 | 0 | 8 | 2 | 0 | 0 |
| Gootkit Loader Actively Targets Australi | VALID_DIRECT | 85→85 | 28→28 | 28 | 195 | 2 | 0 | 0 |
| Hunting for A New Stealthy Universal Roo | VALID_DIRECT | 36→36 | 0→0 | 5 | 23 | 2 | 0 | 0 |
| JSSLoader_Recoded_and_Reloaded | VALID_DIRECT | 15→15 | 0→0 | 0 | 10 | 2 | 0 | 0 |
| NetDooka Framework Distributed via Priva | VALID_DIRECT | 114→114 | 39→39 | 49 | 271 | 2 | 0 | 0 |
| New_Variant_of_Buer_Loader_Written_in_Ru | VALID_DIRECT | 33→33 | 0→0 | 3 | 19 | 2 | 0 | 0 |
| Nozelesn and Emotet-Distributed Ransomwa | VALID_DIRECT | 35→35 | 5→5 | 5 | 46 | 2 | 0 | 0 |
| Out_of_the_Sandbox_WikiLoader_Digs_Sophi | VALID_DIRECT | 33→33 | 2→2 | 0 | 20 | 2 | 0 | 0 |
| phase_5__thn__castleloader_malware_infec | VALID_DIRECT | 25→25 | 0→0 | 0 | 20 | 2 | 0 | 0 |
| phase_6__thn__hackers_using_new_quirkylo | VALID_DIRECT | 25→25 | 0→0 | 0 | 22 | 2 | 0 | 0 |
| phase_9__thn__dragon_breath_uses_roningl | VALID_DIRECT | 21→21 | 0→0 | 0 | 14 | 2 | 0 | 0 |
| r00264__phase_1__securitycom__spyder_loa | VALID_DIRECT | 196→196 | 88→88 | 88 | 496 | 2 | 0 | 0 |
| r00291__phase_1__unknown__chromeloader_n | VALID_DIRECT | 287→287 | 0→0 | 256 | 566 | 2 | 0 | 0 |
| r00389__phase_6__unknown__phantomvai_loa | VALID_DIRECT | 35→35 | 3→3 | 2 | 25 | 2 | 0 | 0 |
| Security_Brief_TA571_Delivers_IcedID_For | VALID_DIRECT | 15→15 | 1→1 | 0 | 13 | 2 | 0 | 1 |
| TA416_Goes_to_Ground_and_Returns_with_a_ | VALID_DIRECT | 35→35 | 4→4 | 3 | 34 | 2 | 0 | 1 |
| URSNIF, EMOTET, DRIDEX and BitPaymer Lin | VALID_DIRECT | 26→26 | 6→6 | 4 | 50 | 2 | 0 | 0 |
| ZLoader_Loads_Again_New_ZLoader_Variant_ | VALID_DIRECT | 47→47 | 4→4 | 4 | 36 | 2 | 0 | 0 |

Lỗi thường gặp ở draft: id-reference-integrity:ID_OR_REFERENCE (1130); indicator-pattern:INVALID_PATTERN (462); golden-schema:PATTERN (358); project-rules:OBJECT_REFS_COVERAGE (20); stix2-library:STIX2_PARSE (20)

Thay đổi khi hậu xử lý (log): FIX normalized/filled created. (434); FIX normalized/filled modified. (414); FIX rebuilt object_refs with 13 non-report object IDs. (3); FIX rebuilt object_refs with 33 non-report object IDs. (3); FIX rebuilt object_refs with 31 non-report object IDs. (2); FIX rebuilt object_refs with 23 non-report object IDs. (2); FIX rebuilt object_refs with 26 non-report object IDs. (1); FIX rebuilt object_refs with 53 non-report object IDs. (1); FIX rebuilt object_refs with 83 non-report object IDs. (1); FIX rebuilt object_refs with 34 non-report object IDs. (1)

## Tập `all` (31 báo cáo)

- Trạng thái: {'VALID_DIRECT': 31}
- Validation Success Rate: 100.0%; VALID_DIRECT: 100.0%

| Giai đoạn | Bundle hợp lệ | Object | Relationship | Indicator | Schema Compliance | Lỗi theo lớp |
|---|---|---|---|---|---|---|
| draft | 0/31 | 1358 | 208 | 467 | 70.0% | golden-schema 438, id-reference-integrity 1230, indicator-pattern 467, project-rules 31, stix2-library 31 |
| uuid | 0/31 | 1358 | 208 | 467 | 100.0% | project-rules 31, stix2-library 31 |
| final | 31/31 | 1358 | 208 | 467 | 100.0% | 0 |

- Lớp pattern (final): áp dụng 17, PASS 17, N/A (không có indicator) 14
- Relationship bị loại giữa draft và final: 0
- Cảnh báo ngữ nghĩa (final): 5 bundle; {'semantic-lint:UNMAPPED_RELATIONSHIP': 8}

| Báo cáo | Trạng thái | Object draft→final | Rel draft→final | Indicator | Lỗi draft | Lỗi uuid | Lỗi final | Cảnh báo |
|---|---|---|---|---|---|---|---|---|
| N01 | VALID_DIRECT | 6→6 | 0→0 | 0 | 6 | 2 | 0 | 0 |
| P01 | VALID_DIRECT | 15→15 | 0→0 | 1 | 15 | 2 | 0 | 0 |
| P02 | VALID_DIRECT | 20→20 | 5→5 | 0 | 40 | 2 | 0 | 0 |
| P03 | VALID_DIRECT | 12→12 | 1→1 | 1 | 15 | 2 | 0 | 0 |
| P04 | VALID_DIRECT | 23→23 | 2→2 | 0 | 22 | 2 | 0 | 0 |
| P05 | VALID_DIRECT | 10→10 | 0→0 | 0 | 8 | 2 | 0 | 0 |
| P06 | VALID_DIRECT | 21→21 | 4→4 | 2 | 28 | 2 | 0 | 4 |
| P07 | VALID_DIRECT | 15→15 | 0→0 | 0 | 10 | 2 | 0 | 0 |
| P08 | VALID_DIRECT | 42→42 | 1→1 | 0 | 37 | 2 | 0 | 0 |
| P09 | VALID_DIRECT | 12→12 | 1→1 | 0 | 13 | 2 | 0 | 1 |
| P10 | VALID_DIRECT | 21→21 | 0→0 | 1 | 13 | 2 | 0 | 0 |
| AI-Assisted Fake GitHub Repositories Fue | VALID_DIRECT | 28→28 | 0→0 | 2 | 18 | 2 | 0 | 0 |
| Batloader Malware Abuses Legitimate Tool | VALID_DIRECT | 55→55 | 14→14 | 13 | 104 | 2 | 0 | 1 |
| BazarLoader Adds Compromised Installers, | VALID_DIRECT | 15→15 | 0→0 | 0 | 8 | 2 | 0 | 0 |
| Gootkit Loader Actively Targets Australi | VALID_DIRECT | 85→85 | 28→28 | 28 | 195 | 2 | 0 | 0 |
| Hunting for A New Stealthy Universal Roo | VALID_DIRECT | 36→36 | 0→0 | 5 | 23 | 2 | 0 | 0 |
| JSSLoader_Recoded_and_Reloaded | VALID_DIRECT | 15→15 | 0→0 | 0 | 10 | 2 | 0 | 0 |
| NetDooka Framework Distributed via Priva | VALID_DIRECT | 114→114 | 39→39 | 49 | 271 | 2 | 0 | 0 |
| New_Variant_of_Buer_Loader_Written_in_Ru | VALID_DIRECT | 33→33 | 0→0 | 3 | 19 | 2 | 0 | 0 |
| Nozelesn and Emotet-Distributed Ransomwa | VALID_DIRECT | 35→35 | 5→5 | 5 | 46 | 2 | 0 | 0 |
| Out_of_the_Sandbox_WikiLoader_Digs_Sophi | VALID_DIRECT | 33→33 | 2→2 | 0 | 20 | 2 | 0 | 0 |
| phase_5__thn__castleloader_malware_infec | VALID_DIRECT | 25→25 | 0→0 | 0 | 20 | 2 | 0 | 0 |
| phase_6__thn__hackers_using_new_quirkylo | VALID_DIRECT | 25→25 | 0→0 | 0 | 22 | 2 | 0 | 0 |
| phase_9__thn__dragon_breath_uses_roningl | VALID_DIRECT | 21→21 | 0→0 | 0 | 14 | 2 | 0 | 0 |
| r00264__phase_1__securitycom__spyder_loa | VALID_DIRECT | 196→196 | 88→88 | 88 | 496 | 2 | 0 | 0 |
| r00291__phase_1__unknown__chromeloader_n | VALID_DIRECT | 287→287 | 0→0 | 256 | 566 | 2 | 0 | 0 |
| r00389__phase_6__unknown__phantomvai_loa | VALID_DIRECT | 35→35 | 3→3 | 2 | 25 | 2 | 0 | 0 |
| Security_Brief_TA571_Delivers_IcedID_For | VALID_DIRECT | 15→15 | 1→1 | 0 | 13 | 2 | 0 | 1 |
| TA416_Goes_to_Ground_and_Returns_with_a_ | VALID_DIRECT | 35→35 | 4→4 | 3 | 34 | 2 | 0 | 1 |
| URSNIF, EMOTET, DRIDEX and BitPaymer Lin | VALID_DIRECT | 26→26 | 6→6 | 4 | 50 | 2 | 0 | 0 |
| ZLoader_Loads_Again_New_ZLoader_Variant_ | VALID_DIRECT | 47→47 | 4→4 | 4 | 36 | 2 | 0 | 0 |

Lỗi thường gặp ở draft: id-reference-integrity:ID_OR_REFERENCE (1230); indicator-pattern:INVALID_PATTERN (467); golden-schema:PATTERN (438); project-rules:OBJECT_REFS_COVERAGE (31); stix2-library:STIX2_PARSE (31)

Thay đổi khi hậu xử lý (log): FIX normalized/filled created. (562); FIX normalized/filled modified. (531); FIX rebuilt object_refs with 13 non-report object IDs. (5); FIX rebuilt object_refs with 19 non-report object IDs. (3); FIX rebuilt object_refs with 33 non-report object IDs. (3); FIX rebuilt object_refs with 10 non-report object IDs. (2); FIX rebuilt object_refs with 31 non-report object IDs. (2); FIX rebuilt object_refs with 23 non-report object IDs. (2); FIX rebuilt object_refs with 4 non-report object IDs. (1); FIX rebuilt object_refs with 18 non-report object IDs. (1)
