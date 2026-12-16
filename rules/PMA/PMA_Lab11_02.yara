rule PMA_Lab11_02 : PMA Chapter_11 {
    meta: 
        author = "Nguyen Duc Tin"
        description = "Rule phát hiện sample Lab11_02.dll. Malware sử dung inline hook để thêm một địa chỉ email mỗi khi người dùng gửi mail."
        date = "20/11/2026"
        sample = "df899256c4a9fc0e550c62b84ab9cb8acd8d18683f0a41c98ba83f0487d4766e"
    strings:
        $s1 = "Lab11-02.ini"
        $s2 = "send"
        $s3 = "wsock32.dll"
        $s4 = "THEBAT.EXE"
        $s5 = "OUTLOOK.EXE"
        $s6 = "MSIMN.EXE"
        $s7 = "RCPT TO"

        $p1 = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows"
        $p2 = "AppInit_DLLs"
        $p3 = "spoolvxx32.dll"
     

    condition:
        filesize  <= 1MB and
        uint16(0) == 0x5A4D and
        all of ($s*) and
        all of ($p*)
}
