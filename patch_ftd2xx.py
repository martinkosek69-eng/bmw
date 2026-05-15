#!/usr/bin/env python3
"""
BMW Scanner 1.4.0 - FTD2XX.DLL hardware-check bypass patcher (v2 comprehensive)

Patches every FTDI function that could cause 'Hardware faulty':
  - Handle validator, FT_ListDevices, FT_CreateDeviceInfoList
  - FT_Open, FT_OpenEx
  - FT_IoCtl  (covers SetBaudRate/Purge/Reset/Timeouts/SetDataChar/SetFlow/etc.)
  - FT_Write, FT_Read (returns requested count), FT_Close
  - ALL EEPROM: FT_EE_Read/Program/ProgramEx/ReadEx, FT_EE_UARead/Write,
                FT_ReadEE, FT_WriteEE, FT_EraseEE
  - FT_GetDeviceInfo, FT_GetDeviceInfoList, FT_GetDeviceInfoDetail
"""

import sys
from pathlib import Path

def h(s): return bytes.fromhex(s.replace(" ", ""))

PATCHES = [
    # ── Handle linked-list validator (0x1380, 8 bytes) ───────────────────────
    (0x1380,
     h("8B0D 10100110  32C0"),
     h("B001  C3  90909090 90"),
     "Handle validator: always return 1 (valid)"),

    # ── FT_ListDevices → 1 device, FT_OK (0x1850, 15 bytes) ─────────────────
    (0x1850,
     h("81EC80000000  535657  33F6  6A1256 56"),
     h("8B442404  C700 01000000  31C0  C20C00"),
     "FT_ListDevices: 1 device, FT_OK"),

    # ── FT_Open → fake handle=1, FT_OK (0x1430, 15 bytes) ───────────────────
    (0x1430,
     h("81ECA4000000  535556 57  33FF  6A12  57"),
     h("8B442408  C700 01000000  31C0  C20800"),
     "FT_Open: fake handle=1, FT_OK"),

    # ── FT_OpenEx → fake handle=1, FT_OK (0x1690, 15 bytes) ─────────────────
    (0x1690,
     h("8A442408  83EC6C  555657  33FF  A801  BD"),
     h("8B44240C  C700 01000000  31C0  C20C00"),
     "FT_OpenEx: fake handle=1, FT_OK"),

    # ── FT_IoCtl → FT_OK (0x1C00, 7 bytes)  covers 38+ config functions ─────
    (0x1C00,
     h("56  8B742408  56  E8"),
     h("31C0  C22000  9090"),
     "FT_IoCtl: FT_OK (covers SetBaudRate/Purge/Reset/Timeouts/etc.)"),

    # ── FT_Write → *pBytesWritten=count, FT_OK (0x1BA0, 15 bytes) ───────────
    (0x1BA0,
     h("57  8B7C2408  57  E8D5F7FFFF  83C404  84"),
     h("8B442410  8B4C240C  8908  31C0  C21000"),
     "FT_Write: *pBytesWritten=count, FT_OK"),

    # ── FT_Read → *pBytesReturned=count, FT_OK (0x1B40, 15 bytes) ───────────
    (0x1B40,
     h("57  8B7C2408  57  E835F8FFFF  83C404  84"),
     h("8B442410  8B4C240C  8908  31C0  C21000"),
     "FT_Read: *pBytesReturned=count, FT_OK"),

    # ── FT_Close → FT_OK (0x1AF0, 7 bytes) ──────────────────────────────────
    (0x1AF0,
     h("56  8B742408  56  E8"),
     h("31C0  C20400  9090"),
     "FT_Close: FT_OK"),

    # ── FT_CreateDeviceInfoList(LPDWORD) → *p=1, FT_OK (0x39F0, 15 bytes) ───
    (0x39F0,
     h("83EC4C  535556 57  8B7C2460  33ED33F6"),
     h("8B442404  C700 01000000  31C0  C20400"),
     "FT_CreateDeviceInfoList: 1 device, FT_OK"),

    # ── FT_EE_Read(handle, pData) → FT_OK (0x2810, 11 bytes) ────────────────
    (0x2810,
     h("535556  8B742410  5756  33DB"),
     h("31C0  C20800  90909090 9090"),
     "FT_EE_Read: FT_OK (no EEPROM read)"),

    # ── FT_EE_Program(handle, pData) → FT_OK (0x21A0, 8 bytes) ─────────────
    (0x21A0,
     h("81EC BC010000  5355"),
     h("31C0  C20800  909090"),
     "FT_EE_Program: FT_OK (no write)"),

    # ── FT_EE_ProgramEx/ReadEx (6 params, RET 0x18) (0x29B0/0x29F0, 16b) ────
    (0x29B0,
     h("8B442408  85C0  7508  B8 10000000  C21800"),
     h("31C0  C21800  90909090 9090909090 9090"),
     "FT_EE_ProgramEx: FT_OK"),

    (0x29F0,
     h("8B442408  85C0  7508  B8 10000000  C21800"),
     h("31C0  C21800  90909090 9090909090 9090"),
     "FT_EE_ReadEx: FT_OK"),

    # ── FT_EE_UARead(handle,buf,len,pBytesRead) → FT_OK (0x2C30, 11 bytes) ──
    (0x2C30,
     h("535556  8B742410  5756  33ED"),
     h("31C0  C21000  90909090 9090"),
     "FT_EE_UARead: FT_OK"),

    # ── FT_EE_UAWrite(handle,buf,len) → FT_OK (0x2B00, 8 bytes) ─────────────
    (0x2B00,
     h("5153  8B5C240C  5657"),
     h("31C0  C20C00  909090"),
     "FT_EE_UAWrite: FT_OK"),

    # ── FT_ReadEE(handle,offset,pValue) → FT_OK (0x20F0, 15 bytes) ──────────
    (0x20F0,
     h("8B4C240C  8D44240C  6A00  50  8B44240C"),
     h("31C0  C20C00  90909090 9090909090 90"),
     "FT_ReadEE: FT_OK"),

    # ── FT_WriteEE(handle,offset,value) → FT_OK (0x2120, 14 bytes) ──────────
    (0x2120,
     h("668B442408  8D54240C  6689442408"),
     h("31C0  C20C00  90909090 9090909090"),
     "FT_WriteEE: FT_OK"),

    # ── FT_EraseEE(handle) → FT_OK (0x2160, 12 bytes) ───────────────────────
    (0x2160,
     h("51  8B542408  8D442408  6A00  50"),
     h("31C0  C20400  90909090 909090"),
     "FT_EraseEE: FT_OK"),

    # ── FT_GetDeviceInfo(6 params) → FT_OK (0x2E50, 16 bytes) ───────────────
    (0x2E50,
     h("83 ec 60 55 57 b9 18 00 00 00 33 c0 8d 7c 24 08"),
     h("31 c0 c2 18 00 90 90 90 90 90 90 90 90 90 90 90"),
     "FT_GetDeviceInfo: FT_OK"),

    # ── FT_GetDeviceInfoList(pDest,pCount) → FT_OK (0x3C20, 13 bytes) ───────
    (0x3C20,
     h("8b 15 14 10 01 10 55 8b 6c 24 0c 85 ed"),
     h("31 c0 c2 08 00 90 90 90 90 90 90 90 90"),
     "FT_GetDeviceInfoList: FT_OK"),

    # ── FT_GetDeviceInfoDetail(8 params) → FT_OK (0x3C80, 14 bytes) ─────────
    (0x3C80,
     h("8b 0d 14 10 01 10 85 c9 0f 84 98 00 00 00"),
     h("31 c0 c2 20 00 90 90 90 90 90 90 90 90 90"),
     "FT_GetDeviceInfoDetail: FT_OK"),
]


def verify_lengths():
    for off, orig, patch, desc in PATCHES:
        if len(orig) != len(patch):
            raise ValueError(
                f"Length mismatch at 0x{off:X} ({desc}): "
                f"orig={len(orig)} patch={len(patch)}\n"
                f"  orig:  {orig.hex()}\n"
                f"  patch: {patch.hex()}")


def apply_patches(src: Path, dst: Path):
    verify_lengths()
    data = bytearray(src.read_bytes())
    print(f"Source: {src}  ({len(data):,} bytes)")

    ok = True
    for offset, original, patched, desc in PATCHES:
        actual = bytes(data[offset:offset + len(original)])
        if actual != original:
            print(f"\n  MISMATCH at 0x{offset:X}: {desc}")
            print(f"    expected: {original.hex()}")
            print(f"    found:    {actual.hex()}")
            ok = False
        else:
            data[offset:offset + len(patched)] = patched
            print(f"  OK  0x{offset:04X}  {desc}")

    if not ok:
        print("\nAborting: byte sequences did not match.")
        sys.exit(1)

    dst.write_bytes(data)
    print(f"\nPatched DLL written to: {dst}")


if __name__ == "__main__":
    src = Path(sys.argv[1] if len(sys.argv) > 1
               else "/root/.claude/uploads/0761ad0b-a0fc-4b7f-9963-2ca9d1d1a6d1/22c372c8-FTD2XX.DLL")
    dst = Path(sys.argv[2] if len(sys.argv) > 2 else "/home/user/bmw/FTD2XX.DLL")
    apply_patches(src, dst)
