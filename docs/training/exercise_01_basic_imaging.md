# Training Exercise 1: Basic Disk Imaging

## Objective
Learn how to create forensically sound disk images and verify their integrity.

## Prerequisites
- Digital Forensics Suite installed
- Access to a test disk image or USB drive
- Basic command-line knowledge

## Scenario
You are investigating a case involving a suspect's USB flash drive. You need to create a forensic image of the drive while maintaining chain of custody and ensuring evidence integrity.

## Steps

### 1. Identify the Source Device

```bash
# List all block devices
lsblk

# Or use the suite's built-in device listing
python -c "from forensics_suite import DiskImager; imager = DiskImager(); print(imager.list_devices())"
```

Expected output:
```
/dev/sdb  - 8GB USB Drive
```

### 2. Document the Evidence

Before imaging, document:
- **Date/Time**: Current timestamp
- **Device**: /dev/sdb
- **Serial Number**: (from device info)
- **Investigator**: Your name
- **Case Number**: TRAINING-001

### 3. Create the Forensic Image

#### Option A: Raw (DD) Format

```bash
forensics-suite image \
    --source /dev/sdb \
    --output /evidence/usb_drive.dd \
    --format raw \
    --case-id TRAINING-001
```

#### Option B: E01 (EnCase) Format

```bash
forensics-suite image \
    --source /dev/sdb \
    --output /evidence/usb_drive.E01 \
    --format e01 \
    --case-id TRAINING-001
```

### 4. Verify the Image

The tool automatically verifies the image. Check the output for:

```
Image created successfully!
  MD5: 5d41402abc4b2a76b9719d911017c592
  SHA-256: 2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae
  Size: 8,000,000,000 bytes
Image verification PASSED
```

### 5. Review Metadata

```bash
cat /evidence/usb_drive.dd.metadata.json
```

Expected output:
```json
{
  "source": "/dev/sdb",
  "output": "/evidence/usb_drive.dd",
  "format": "raw",
  "size": 8000000000,
  "hashes": {
    "md5": "5d41402abc4b2a76b9719d911017c592",
    "sha1": "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d",
    "sha256": "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"
  },
  "timestamp": "2025-01-15T10:30:00Z",
  "case_id": "TRAINING-001"
}
```

### 6. Chain of Custody Documentation

Document the following:

| Field | Value |
|-------|-------|
| Evidence ID | USB-001 |
| Acquisition Date | 2025-01-15 10:30:00 UTC |
| MD5 Hash | 5d41402abc4b2a76b9719d911017c592 |
| SHA-256 Hash | 2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae |
| Acquired By | [Your Name] |
| Storage Location | /evidence/usb_drive.dd |
| Write Blocker Used | Yes (Software) |

## Questions

1. **Why is hash verification important in forensic imaging?**
   - Answer: Hashes prove that the image is an exact copy of the original and hasn't been modified.

2. **What is the difference between raw (DD) and E01 formats?**
   - Answer: DD is a simple bit-for-bit copy. E01 includes compression, metadata, and error detection.

3. **Why should you use a write blocker?**
   - Answer: To prevent any modifications to the original evidence during acquisition.

4. **What information should be included in chain of custody documentation?**
   - Answer: Evidence ID, dates/times, hashes, who handled it, where it's stored, and what actions were taken.

## Advanced Challenge

1. Create an image of a larger disk
2. Compare imaging times between different formats
3. Verify that the hash values match when re-hashing the image
4. Practice recovering the image to a different device

## Cleanup

```bash
# Remove practice images (keep metadata for learning)
rm /evidence/usb_drive.dd
# Keep: /evidence/usb_drive.dd.metadata.json for reference
```

## Next Steps

Proceed to [Exercise 2: File System Analysis](exercise_02_filesystem_analysis.md)
