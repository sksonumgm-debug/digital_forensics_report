# Test case: "Operation Northwind"

All names are fictional. All IP addresses come from the RFC 5737 documentation ranges.
To rebuild these files: `python -m experiments.build_test_case`.

| File | Type | What the app should show |
|---|---|---|
| `evidence_01_firewall_auth.csv` | Log evidence (CSV, 63 events) | **High:** repeated failed logins (12) from 203.0.113.45 · **High:** multi-port probing from 203.0.113.77 · **Medium:** large transfers (268 MB and 52 MB) from user `jmorgan` to 198.51.100.99 · Isolation Forest anomalies |
| `evidence_02_fs01_auth.log` | Log evidence (Linux auth log, 23 lines) | **High:** possible port scan (nmap SYN scan) · **High:** repeated failed logins (11) from 203.0.113.45 · sudo `tar`, `shred` and history wipe by `jmorgan` in the timeline |
| `disk_01_usb_stick.dd` | Raw disk image, 17 MB | MBR with one FAT16 partition at sector 2048 (label `NW_USB`). Deleted files: `CLIENTS.CSV` (exfiltrated client list), `UPLOAD.TXT` (drop URL), `PROJECTS/Q4PRICE.TXT` |
| `disk_02_workstation_backup.img` | Raw disk image, 1.44 MB | No partition table (analysed as a whole image); FAT12, label `WS_BACKUP`. Deleted files: `EXFIL.SH` (exfiltration script), `HISTORY.TXT`; hidden file `DESKTOP.INI` |
| `disk_03_phone_sd_card.img` | Raw disk image, 6.4 MB | MBR with **two** partitions: FAT16 `PHONE_SD` at sector 2048 and FAT12 `PHONE_BAK` at sector 10240. Deleted: `DCIM/IMG_0419.PNG` (whiteboard photo), `NOTE0419.TXT` (leaked root password), `CHAT.TXT` on partition 2 (chat with the buyer) |
| `disk_04_external_hdd.raw` | Raw disk image, 8 MB | Legacy MBR partition at sector **63**; FAT16 `HOME_EXT`. `PHOTOS/HOLIDAY.JPG` is really a ZIP (starts with `PK`) holding `clients.csv`; hidden `THUMBS.DB`. Deleted: `Q4.TGZ`, `RECEIPT.TXT` (payment for the list) |
| `disk_05_clean_reference.dd` | Raw disk image, 1.44 MB | Control image: unpartitioned FAT12 `COLLEAGUE`, **no deleted files**. Check that the app reports nothing suspicious |

On FAT, a deleted file's first letter is overwritten. The Sleuth Kit therefore lists these files as `_LIENTS.CSV`, `_XFIL.SH`, `_HAT.TXT` and so on, marked with `*`.

## Testing the case
1. Create a case, then upload both log files together and run the analysis.
2. Upload each of the five disk images on its own (one image set per upload). Analysis runs in the background job queue.
3. Click **Extract & recover files** on each image, then download `CLIENTS.CSV`, `EXFIL.SH`, `CHAT.TXT` and `RECEIPT.TXT` from the recovery manifests. Image 5 should recover nothing deleted.
4. Click **Verify integrity**, then export the PDF report. Compare the hashes with `SHA256SUMS.txt`.

Disk-image analysis needs The Sleuth Kit on `PATH`. On Windows, download the Windows build from https://www.sleuthkit.org/sleuthkit/download.php, extract it, and add its `bin` folder to `PATH`. Otherwise, run the app with Docker Compose.
