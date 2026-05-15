#!/usr/bin/env python3
"""
BMW Scanner 1.4.0 - FTD2XX.DLL hardware-check bypass patcher
Patches the FTDI DLL so all USB device calls return success,
allowing the application to open without physical hardware.

Analysis summary
----------------
BMWScan140.exe is packed with a custom ".bmw" packer. At runtime it
dynamically loads FTD2XX.DLL (VID_0333/PID_0137 BMW scanner variant).
The "Hardware faulty" error fires when FT_Open / FT_OpenEx fails because
the USB device is absent.

Patched functions
-----------------
  Handle validator  0x1380  Always return valid (AL=1)
  FT_ListDevices    0x1850  Return FT_OK, write count=1 to *pvArg1
  FT_Open           0x1430  Write fake handle (=1), return FT_OK
  FT_OpenEx         0x1690  Write fake handle (=1), return FT_OK
  FT_IoCtl          0x1C00  Return FT_OK immediately
                            (covers SetBaudRate, SetDataCharacteristics,
                             Purge, ResetDevice, SetTimeouts, GetQueueStatus,
                             GetStatus, GetModemStatus, SetFlowControl, etc.)
  FT_Write          0x1BA0  Set *pBytesWritten=count, return FT_OK
  FT_Read           0x1B40  Set *pBytesReturned=0,   return FT_OK
  FT_Close          0x1AF0  Return FT_OK
"""

import sys
import struct
from pathlib import Path

# ---------------------------------------------------------------------------
# Each entry: (raw_file_offset, original_hex, patch_hex, description)
# Hex strings may contain spaces for readability; lengths MUST match.
# ---------------------------------------------------------------------------
def h(s: str) -> bytes:
    return bytes.fromhex(s.replace(" ", ""))

PATCHES = [
    # --- Handle linked-list validator ---
    # Original: MOV ECX,[0x10011010]; XOR AL,AL  (8 bytes)
    # Patch:    MOV AL,1; RET; NOP*5              (8 bytes)
    (0x1380,
     h("8B 0D 10100110  32C0"),
     h("B0 01  C3  90909090 90"),
     "Handle validator: always return AL=1 (valid)"),

    # --- FT_ListDevices(pvArg1, pvArg2, dwFlags) -> RET 0x0C ---
    # Original prologue (15 bytes): SUB ESP,0x80; PUSH EBX,ESI,EDI; XOR ESI,ESI; PUSH 0x12; PUSH ESI; PUSH ESI
    # Patch (15 bytes):
    #   8B 44 24 04        MOV EAX,[ESP+4]    ; pvArg1 (LPDWORD count in NUMBER_ONLY mode)
    #   C7 00 01 00 00 00  MOV [EAX],1        ; *pvArg1 = 1  (one device found)
    #   31 C0              XOR EAX,EAX        ; return FT_OK
    #   C2 0C 00           RET 0x0C
    (0x1850,
     h("81EC80000000  535657  33F6  6A12 56 56"),
     h("8B442404  C700 01000000  31C0  C2 0C00"),
     "FT_ListDevices: return FT_OK + 1 device"),

    # --- FT_Open(iDevice, *pHandle) -> RET 0x08 ---
    # Original prologue (15 bytes): SUB ESP,0xA4; PUSH EBX,EBP,ESI,EDI; XOR EDI,EDI; PUSH 0x12; PUSH EDI
    # Patch (15 bytes):
    #   8B 44 24 08        MOV EAX,[ESP+8]    ; pHandle (2nd param)
    #   C7 00 01 00 00 00  MOV [EAX],1        ; *pHandle = 1  (fake handle)
    #   31 C0              XOR EAX,EAX        ; return FT_OK
    #   C2 08 00           RET 0x08
    (0x1430,
     h("81ECA4000000  53 55 56 57  33FF  6A12  57"),
     h("8B442408  C700 01000000  31C0  C2 0800"),
     "FT_Open: write fake handle=1, return FT_OK"),

    # --- FT_OpenEx(pArg1, Flags, *pvHandle) -> RET 0x0C ---
    # Original prologue (15 bytes): MOV AL,[ESP+8]; SUB ESP,0x6C; PUSH EBP,ESI,EDI; XOR EDI,EDI; TEST AL,1; MOV EBP,2
    # Patch (15 bytes):
    #   8B 44 24 0C        MOV EAX,[ESP+0xC]  ; pvHandle (3rd param)
    #   C7 00 01 00 00 00  MOV [EAX],1        ; *pvHandle = 1
    #   31 C0              XOR EAX,EAX
    #   C2 0C 00           RET 0x0C
    (0x1690,
     h("8A442408  83EC6C  55 56 57  33FF  A801  BD"),
     h("8B44240C  C700 01000000  31C0  C2 0C00"),
     "FT_OpenEx: write fake handle=1, return FT_OK"),

    # --- FT_IoCtl(handle, ...) -> RET 0x20  (8 dword params) ---
    # Covers ALL hardware config: SetBaudRate, SetDataCharacteristics,
    # SetFlowControl, SetDtr/Rts, Purge, ResetDevice, SetTimeouts,
    # GetQueueStatus, GetStatus, GetModemStatus, SetEventNotification, ...
    # Original first 7 bytes: PUSH ESI; MOV ESI,[ESP+8]; PUSH ESI; CALL validator
    # Patch (7 bytes): XOR EAX,EAX; RET 0x20; NOP; NOP
    (0x1C00,
     h("56  8B742408  56  E8"),
     h("31C0  C2 2000  90 90"),
     "FT_IoCtl: return FT_OK immediately"),

    # --- FT_Write(handle, buf, count, *pWritten) -> RET 0x10 ---
    # Original first 15 bytes: PUSH EDI; MOV EDI,[ESP+8]; PUSH EDI; CALL validator; ADD ESP,4; TEST AL,AL
    # Patch (15 bytes): *pBytesWritten = count; return FT_OK
    #   8B 44 24 10        MOV EAX,[ESP+0x10]  ; pBytesWritten
    #   8B 4C 24 0C        MOV ECX,[ESP+0x0C]  ; dwBytesToWrite
    #   89 08              MOV [EAX],ECX        ; *pBytesWritten = count
    #   31 C0              XOR EAX,EAX          ; FT_OK
    #   C2 10 00           RET 0x10
    (0x1BA0,
     h("57  8B7C2408  57  E8D5F7FFFF  83C404  84"),
     h("8B442410  8B4C240C  8908  31C0  C2 1000"),
     "FT_Write: *pBytesWritten=count, return FT_OK"),

    # --- FT_Read(handle, buf, count, *pRead) -> RET 0x10 ---
    # Original first 15 bytes: same structure as FT_Write
    # Patch (15 bytes): *pBytesReturned = 0; return FT_OK
    #   8B 44 24 10        MOV EAX,[ESP+0x10]  ; pBytesReturned
    #   C7 00 00 00 00 00  MOV [EAX],0          ; *pBytesReturned = 0
    #   31 C0              XOR EAX,EAX
    #   C2 10 00           RET 0x10
    (0x1B40,
     h("57  8B7C2408  57  E835F8FFFF  83C404  84"),
     h("8B442410  C700 00000000  31C0  C2 1000"),
     "FT_Read: *pBytesReturned=0, return FT_OK"),

    # --- FT_Close(handle) -> RET 0x04 ---
    # Original first 7 bytes: PUSH ESI; MOV ESI,[ESP+8]; PUSH ESI; CALL validator
    # Patch (7 bytes): XOR EAX,EAX; RET 0x04; NOP; NOP
    (0x1AF0,
     h("56  8B742408  56  E8"),
     h("31C0  C2 0400  90 90"),
     "FT_Close: return FT_OK"),
]


def verify_lengths() -> None:
    for offset, orig, patch, desc in PATCHES:
        if len(orig) != len(patch):
            raise ValueError(
                f"Length mismatch at 0x{offset:X} ({desc}): "
                f"orig={len(orig)}, patch={len(patch)}\n"
                f"  orig:  {orig.hex()}\n"
                f"  patch: {patch.hex()}"
            )


def apply_patches(src: Path, dst: Path) -> None:
    verify_lengths()
    data = bytearray(src.read_bytes())
    print(f"Source: {src}  ({len(data):,} bytes)")

    ok = True
    for offset, original, patched, desc in PATCHES:
        actual = bytes(data[offset : offset + len(original)])
        if actual != original:
            print(f"\n  MISMATCH at 0x{offset:X}: {desc}")
            print(f"    expected: {original.hex()}")
            print(f"    found:    {actual.hex()}")
            ok = False
        else:
            data[offset : offset + len(patched)] = patched
            print(f"  OK  0x{offset:04X}  {desc}")

    if not ok:
        print("\nAborting: byte sequences did not match.")
        print("DLL may already be patched or is a different version.")
        sys.exit(1)

    dst.write_bytes(data)
    print(f"\nPatched DLL written to: {dst}")


if __name__ == "__main__":
    src = Path(
        sys.argv[1]
        if len(sys.argv) > 1
        else "/root/.claude/uploads/0761ad0b-a0fc-4b7f-9963-2ca9d1d1a6d1/22c372c8-FTD2XX.DLL"
    )
    dst = Path(sys.argv[2] if len(sys.argv) > 2 else "/home/user/bmw/FTD2XX.DLL")
    apply_patches(src, dst)
