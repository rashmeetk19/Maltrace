
rule MALTRACE_PE_Header
{
    meta:
        description = "Identifies a Windows PE-style MZ header"
        author = "MALTRACE"

    condition:
        uint16(0) == 0x5A4D
}

rule MALTRACE_Test_Marker
{
    meta:
        description = "Detects a MALTRACE test marker"

    strings:
        $marker = "MALTRACE_YARA_TEST" ascii

    condition:
        $marker
}
