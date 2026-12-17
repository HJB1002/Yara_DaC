rule Kangatang_sample : Maldoc OLE xls {
    meta: 
        author = "NDT"
        description = "Rule phát hiện sample có tên là 2.6 ủng hộ thiên tai, lũ lụt( LẦN 2).xls. Là tài liệu Excel nhiểm virus Kangatang"
        date = "23/11/2026"
        sample = "4d2939fabd19e3258129d6ef92d572b73912ee6fadd10bc55cc5909eff7e3dd2"

    strings:
        $ole_xls = "Workbook" wide

        $vba_start = {00 41 74 74 72 69 62 75 74 00 65}

        $module_name = "Kangatang"

        $persistence_copy_name = "mypersonnel.xls"
        $persistence_folder = "\\XLSTART"

    condition:
        uint32be(0) == 0xD0CF11E0 and
        filesize <= 1MB and
        $ole_xls and
        $vba_start and
        $module_name and
        any of ($persistence*)
}
