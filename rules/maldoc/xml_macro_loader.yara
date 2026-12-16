rule sample3_xlsm : Maldoc OOXML xlsx {
    meta: 
        author = "Nguyen Duc Tin"
        description = "Rule phát hiện một loader là tài liệu Excel (.xlsx). Sử dụng VBA và XML macro để tải về và thực thi payload từ bên ngoài."
        date = "24/11/2026"
        sample = "0b9ef9ef48bdb672f1a80ef444521d60d13eb299d0d873f473980492f53b50a6"

    strings:
            $macro_sheet_folder = "xl/macrosheets/"

            $vbaprojectbin = /[a-zA-Z\/]*\/?vbaProject\.bin/

             $crc_sheet1 = { 83 41 e4 af }          // CRC-32 of xl/macrosheets/sheet1.xml
        $ufs_sheet1 = { 1f 0f 00 00 }          // Uncompressed size = 3871
        $name_sheet1 = "macrosheets/sheet1.xml"

        // === sheet2.xml ===
        $crc_sheet2 = { 94 de 39 90 }          // CRC-32 of xl/macrosheets/sheet2.xml
        $ufs_sheet2 = { e7 05 00 00 }          // Uncompressed size = 1511
        $name_sheet2 = "macrosheets/sheet2.xml"

        // === sheet3.xml ===
        $crc_sheet3 = { f0 f8 a1 97 }          // CRC-32 of xl/macrosheets/sheet3.xml
        $ufs_sheet3 = { e2 05 00 00 }          // Uncompressed size = 1506
        $name_sheet3 = "macrosheets/sheet3.xml"


    condition:
        filesize <= 1MB and
        uint32be(0) == 0x504B0304 and
        $vbaprojectbin and
        for any i in (1..#vbaprojectbin): ((uint32be(@vbaprojectbin[i] - 30) == 0x504B0304) and
                                           (!vbaprojectbin[i] == uint16(@vbaprojectbin[i] - 4))
                                           ) and
        $macro_sheet_folder and 

        $ufs_sheet1 at @crc_sheet1[1] + 8 and
        $name_sheet1 at @crc_sheet1[1] + uint16(@crc_sheet1[1] + 12) + 16 - 22 and

        $ufs_sheet2 at @crc_sheet2[1] + 8 and
        $name_sheet2 at @crc_sheet2[1] + uint16(@crc_sheet2[1] + 12) + 16 - 22 and

        $ufs_sheet3 at @crc_sheet3[1] + 8 and
        $name_sheet3 at @crc_sheet3[1] + uint16(@crc_sheet3[1] + 12) + 16 - 22
}
