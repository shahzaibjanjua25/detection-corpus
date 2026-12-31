rule LNX_Backdoor_Anacron_CVE_2026_159651_Binary
{
    meta:
        description = "Detects a Debian/Ubuntu anacron build containing the CVE-2026-159651 backdoor, identified by the base64-encoded SHA-256 trigger digest embedded in the err_msgs[] array in readtab.c"
        author = "Shah Zaib Sajid"
        date = "2026-12-31"
        reference = "https://nvd.nist.gov/vuln/detail/CVE-2026-159651"
        cve = "CVE-2026-159651"
        affected = "Debian anacron 2.3-46 through 2.3-53; Ubuntu 2.3-50ubuntu1"
        fixed = "Debian 2.3-53.1; Ubuntu 2.3-50ubuntu1.1 and 2.3-53.1ubuntu1"
        score = 80

    strings:
        // Base64-encoded trigger digest, disguised as a sample -H hash in an
        // error-message string. Present in the affected builds only.
        $marker = "AAAAAAABKCDX8ts7Ik86X-Q2VTTTxku_iT9TKb6r1pjTxl-5OWTQHS91c3Ivc2Jpbi9hbmFjcm9u" ascii

        // Symbols introduced by the backdoor commit.
        $sym1 = "check_hash_env" ascii
        $sym2 = "env_hash_line" ascii
        $sym3 = "message_id_header" ascii
        $sym4 = "sen_job_rec" ascii

    condition:
        uint32(0) == 0x464c457f
        and filesize < 1MB
        and ($marker or 3 of ($sym*))
}

rule LNX_Backdoor_Anacron_CVE_2026_159651_Triggered_File
{
    meta:
        description = "Detects an anacron backdoor trigger file in /tmp that has already fired, identified by the Message-ID mail header anacron appends to the file after executing the payload as root"
        author = "Shah Zaib Sajid"
        date = "2026-12-31"
        reference = "https://nvd.nist.gov/vuln/detail/CVE-2026-159651"
        cve = "CVE-2026-159651"
        note = "A file of exactly 4096 bytes is a pre-trigger candidate; roughly 4300 bytes with this header indicates the payload ran. Absence proves nothing, as the file can be unlinked afterwards."
        score = 90

    strings:
        $msgid = "Message-ID:1_LbOyJPOl_kNlU008ZLv4k_Uym-q9aY08ZfuTlk0B0=" ascii

    condition:
        filesize > 4KB and filesize < 16KB and $msgid
}
