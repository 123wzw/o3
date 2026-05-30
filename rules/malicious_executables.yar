rule Malicious_Reverse_Shell {
    meta:
        description = "Detects potential reverse shell commands"
        severity = "high"
        category = "malware"

    strings:
        $nc_e = "nc -e"
        $nc_exec = "nc --exec"
        $bash_i = "bash -i"
        $sh_i = "/bin/sh -i"
        $python_rev = "import socket,subprocess,os"
        $perl_rev = "use Socket;"
        $php_rev = "fsockopen"

    condition:
        any of them
}

rule Suspicious_Netcat {
    meta:
        description = "Detects netcat with suspicious options"
        severity = "medium"
        category = "suspicious"

    strings:
        $nc_listen = "nc -l"
        $nc_port = "-p "
        $nc_verbose = "-v"

    condition:
        ($nc_listen and $nc_port) or ($nc_e and $nc_port)
}

rule Known_Malware_Binaries {
    meta:
        description = "Detects known malware binary names"
        severity = "critical"
        category = "malware"

    strings:
        $mimikatz = "mimikatz"
        $cobaltstrike = "cobaltstrike"
        $meterpreter = "meterpreter"
        $empire = "empire"
        $msfvenom = "msfvenom"
        $bloodhound = "bloodhound"

    condition:
        any of them
}
