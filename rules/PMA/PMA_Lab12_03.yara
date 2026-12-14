rule PMA_Lab12_03 : PMA Chapter_12 {
    meta: 
        author = "Nguyen Duc Tin"
        description = "Rule phát hiện sample Lab12-03.exe. Malware là một keylogger, sử dụng SetWindowsHookExA với tham số WH_KEYBOARD_LL"
        date = "20/11/2026"
        sample = "9b683d2fda7ca7adcc043e4412271009a0e115ca55f9a718c385a3f46b57ae6b"

    strings:
        $a1 = "SetWindowsHookExA"

        $s1 = "practicalmalwareanalysis.log"
        $s2 = "[Windows:"

        $key1 = "[SHIFT]"
        $key2 = "[ENTER]"
        $key3 = "[BACKSPACE]"
        $key4 = "[CTRL]"
        $key5 = "[TAB]"
        $key6 = "[DEL]"
        $key7 = "[CAPS LOCK]"
/*
        6A 0D             push    0Dh          ; idHook 0x0D ứng với WH_KEYBOARD_LL theo dõi mọi sự kiện bàn phím.
        FF 15 B8 40 40 00 call    ds:SetWindowsHookExA
*/
        $hook_opcode = { 6A 0D FF 15 B8 40 40 00 }
    condition:
        filesize  <= 1MB and
        uint16(0) == 0x5A4D and
        $a1 and
        $hook_opcode and 
        any of ($s*) and
        any of ($key*)
}