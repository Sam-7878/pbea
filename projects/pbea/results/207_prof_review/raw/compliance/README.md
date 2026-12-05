# Compliance reference files (Task 207 W06.3)

Downloaded 2026-12-06 from links published on NIST pages (no other access method):

| File | Source link (as published) | Linked from | SHA-256 |
| --- | --- | --- | --- |
| `csf2_core_informative_references.xlsx` | https://csrc.nist.gov/extensions/nudp/services/json/csf/download?olirids=all ("Download English (xlsx)") | https://www.nist.gov/informative-references | e8fd4a0e759d4c5c9405384a220ab11eb0fe650962e90e3e70c7d85d98fdd463 |
| `csf-pf-to-sp800-53r5-mappings.xlsx` | https://csrc.nist.gov/files/pubs/sp/800/53/r5/upd1/final/docs/csf-pf-to-sp800-53r5-mappings.xlsx | https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final | 8b09e8c5bd11dcfa494d2f5beec2d32d98df934285c0214712d020abefc162f1 |

- The CSF 2.0 file lists, per subcategory, informative references including "SP 800-53 Rev 5.2.0" controls and "ISO/IEC 27001:2022 Annex A" controls. `evaluation/p207/compliance_map.py` derives `generated/compliance_csf2.json` from it.
- The second file maps CSF **1.1** (not 2.0) and the Privacy Framework to SP 800-53 Rev. 5; it is kept for reference and not used for CSF 2.0 claims.
- **Missing**: the direct NIST crosswalk "SP 800-53 Rev. 5 to ISO/IEC 27001:2022 (OLIR)" (OLIR informative reference catalog, referenceId=155). Its page offers the file only through an interactive download; it has to be downloaded in a browser and placed here (author step). Until then, ISO/IEC 27001:2022 Annex A numbers appear only as relationships derived through CSF 2.0 subcategories and are labeled as such.
