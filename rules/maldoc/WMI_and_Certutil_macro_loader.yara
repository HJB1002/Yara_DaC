rule WMI_and_Certutil_macro_loader : Maldoc OLE doc {
    meta: 
        author = "NDT"
        description = "Rule phát hiện một loader là file doc. Sử dụng macro để chạy payload nằm bên trong nội dung văn bản của tài liệu."
        date = "23/11/2026"
        sample = "dc40e48d2eb0e57cd16b1792bdccc185440f632783c7bcc87c955e1d4e88fc95"

    strings:
        $ole_doc = "WordDocument" wide

        $vba_start = {00 41 74 74 72 69 62 75 74 00 65}

        $content_decoy_paragraph = "In a free hour, when our power of choice is shrinking and when nothing prevents our being able to do what we like best"
        $content_macro_string1 = "C:\\Users\\Public\\"
        $content_macro_string2 = "winmgmts:Win32_Process"
        $content_macro_string3 = "Rundll32"
        $content_macro_string4 = "Certutil –decode"
        $content_macro_string5 = "c echo"

        $payload_file_name = "Ksh1"
        $payload_base64 = "sTVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAEAAA4fug4AtAnNIbgBTM0"
    condition:
    uint32be(0) == 0xD0CF11E0 and
    filesize <= 1MB and 
    $ole_doc and
    $vba_start and
    any of ($content_macro_string*) and
    @content_decoy_paragraph and
    any of ($payload*)
}
