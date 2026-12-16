rule PMA_Lab19_02 : PMA Chapter_19 {
    meta:
        author = "Nguyen Duc Tin"
        description = "Đây là một loader, thực hiện inject shellcode vào trong trình duyệt mặc định của hệ thống để tạo phiên reverse shell."
        date = "20/11/2026"
        sample = "3ba837e827a5a20cf51ec82972b5e5fe028708932bfe1e58fd1224ef2fe5bb75"

    strings:
        $p1 = "SeDebugPrivilege"
        $p2 = "LookupPrivilegeValueA"
        $p3 = "AdjustTokenPrivileges"
        $p4 = { C7 45 FC 02 00 00 }

        $i1 = "OpenProcess"
        $i2 = "VirtualAllocEx"
        $i3 = "WriteProcessMemory"
        $i4 = "CreateRemoteThread"

        $r1 = "\\http\\shell\\open\\command"

        $s1 = {
            EB 11 5F 66 68 8F 01 66 59 B0 E7 30 07 47
            67 E2 FA EB 05 E8 EA FF FF FF
        }

    $hash1 = "\x8E\x4E\x0E\xEC" xor
    $hash2 = "\x72\xFE\xB3\x16" xor
    $hash3 = "\x83\xB9\xB5\x78" xor
    $hash4 = "\xE6\x17\x8F\x7B" xor
    $hash5 = "\xCB\xED\xFC\x3B" xor
    $hash6 = "\xD9\x09\xF5\xAD" xor
    $hash7 = "\xEC\xF9\xAA\x60" xor

    condition:
        filesize <= 1MB and
        uint16(0) == 0x5A4D and
        all of ($p*) and
        3 of ($i*) and
        $r1 and
        $s1 and
        for any of ($hash*) : (
            $ in (@s1 + 24 .. @s1 + 24 + 399)
        )
}
