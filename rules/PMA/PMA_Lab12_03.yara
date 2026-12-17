rule PMA_Lab12_03 : PMA Chapter_12 {
    meta: 
        author = "Nguyen Duc Tin"
        date = "2026/11/20"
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

    condtion:
        filesize  <= 1MB and
        uint16(0) == 0x5A4D and
        $a1 and
        $hook_opcode and 
        any of ($s*) and
        any of ($key*)
}
