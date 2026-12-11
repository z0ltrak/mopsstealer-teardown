rule MopsStealer_Loader_RustStub {
    meta:
        description = "MopsStealer Rust-based PE loader stub (pe_stub)"
        author = "z0ltrak"
        date = "2026-12-10"
        family = "MopsStealer"
        campaign = "TrojanPony"
        hash = "e48a1031c76f840907f8eb9a5d2f83d29daab854ee23b673bb63f6a05c309216"

    strings:
        $expl_magic = "EXPL" ascii
        $pdb = "pe_stub.pdb" ascii
        $loadpe = "loadpe (self-hollow, no drop)" ascii
        $inproc = "inproc map" ascii
        $disk_shell = "disk shell ok ->" ascii
        $bundle_rs = "bundle_deploy.rs" ascii
        $loadpe_rs = "loadpe_child.rs" ascii
        $aes_gcm = "AESChainingModeGCM" ascii wide
        $bcrypt = "BCryptOpenAlgorithmProvider" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize > 500KB and
        $expl_magic and
        $pdb and
        2 of ($loadpe, $inproc, $disk_shell, $bundle_rs, $loadpe_rs) and
        $aes_gcm
}

rule MopsStealer_Payload {
    meta:
        description = "MopsStealer decrypted payload (RAT/Stealer loader)"
        author = "z0ltrak"
        date = "2026-12-10"
        family = "MopsStealer"
        hash = "4faac2f71572f7c8af7838c1dcd327ecd870cc1d1385adfca3f50d72dc246256"

    strings:
        $strenc_section = ".strenc" ascii
        $cfg_section = ".00cfg" ascii
        $ver_info_int = "taskhostw" wide
        $ver_info_prod = "Performance Monitor Agent" wide

        // Encrypted string patterns (pre-decrypt, .rdata constants)
        $mutex_enc = { 8A 65 09 48 36 B6 F3 72 1D 23 24 FE 94 05 DA 60 56 B4 7A 2F 55 44 00 00 }

        // COM UAC bypass GUID
        $com_uac = "{3E5FC7F9-9A51-4367-9063-A120244FBEC7}" wide
        $elevation = "Elevation:Administrator!new:" wide

        // IWebBrowser2 GUID (COM)
        $iwebbrowser = "{4590F811-1D3A-11D0-891F-00AA004B2E24}" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize > 500KB and filesize < 2MB and
        $strenc_section and
        $cfg_section and
        2 of ($ver_info_int, $ver_info_prod, $com_uac, $elevation, $iwebbrowser)
}