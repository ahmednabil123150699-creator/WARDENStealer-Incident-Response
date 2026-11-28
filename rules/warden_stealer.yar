rule MAL_Win64_WARDENStealer_Iquudio_Masquerade {
    meta:
        description = "Detects WARDENStealer InfoStealer masquerading as Iquudio Helper with TempleOS anti-VM checks"
        author = "Ahmed Nabil - SOC / Incident Response Analyst"
        date = "2026-11-27"
        version = "1.0"
        hash = "dbf0e7250b18b436349d5f58931d56bd466a327e3513f7fffc752b31a6f8ad5f"
        mitre_attack = "T1036.005, T1497.001, T1083, T1115"
        severity = "High"
        reference = "https://github.com/ahmednabil123150699-creator/WARDENStealer-Incident-Response"

    strings:
        $meta_desc  = "Iquudio Helper" wide ascii
        $meta_comp  = "Sliscefet Systems LLC" wide ascii
        $meta_orig  = "iquudio-app.exe" wide ascii
        $pdb_str    = "iquudio.pdb" ascii
        $antivm_1   = "TempleOS Notification" wide ascii
        $antivm_2   = "CONGRATULATIONS. YOU ARE IN A VIRTUAL MACHINE" wide ascii
        $antivm_3   = "TempleOS is still in the walls" wide ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize < 2MB and
        (
            2 of ($meta_*, $pdb_str) or
            1 of ($antivm_*)
        )
}
