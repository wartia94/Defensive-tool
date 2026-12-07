/*
   Regole di esempio per verificare che la scansione YARA funzioni.
   Per l'uso reale aggiungere set di regole mantenuti, ad esempio:
     - https://github.com/Neo23x0/signature-base
     - https://github.com/elastic/protections-artifacts
*/

rule EICAR_Test_File
{
    meta:
        description = "File di test antivirus EICAR (innocuo)"
        severity = "info"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule Suspicious_PowerShell_Download_Cradle
{
    meta:
        description = "Script con download ed esecuzione in memoria tramite PowerShell"
        severity = "high"
    strings:
        $a1 = "DownloadString" nocase
        $a2 = "DownloadData" nocase
        $a3 = "Net.WebClient" nocase
        $b1 = "IEX" nocase fullword
        $b2 = "Invoke-Expression" nocase
        $c1 = "FromBase64String" nocase
    condition:
        filesize < 2MB and (1 of ($a*)) and (1 of ($b*) or $c1)
}

rule Linux_Reverse_Shell_OneLiner
{
    meta:
        description = "One-liner di reverse shell bash/netcat in script o crontab"
        severity = "high"
    strings:
        $s1 = /bash\s+-i\s+>&\s*\/dev\/tcp\/[0-9.]+\/[0-9]+/
        $s2 = /\bnc(at)?\s+(-[a-z]*e[a-z]*\s+\/bin\/(ba)?sh|[0-9.]+\s+[0-9]+\s+-e\s+\/bin\/(ba)?sh)/
        $s3 = "socket.socket" nocase
        $s4 = "pty.spawn" nocase
    condition:
        filesize < 1MB and ($s1 or $s2 or ($s3 and $s4))
}
